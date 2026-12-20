'use strict';

/**
 * Machine API for on-prem agents. Token-authenticated (no cookies/CSRF).
 * Mounted before the session/CSRF middleware. All calls are agent-initiated.
 */

const express = require('express');
const { z } = require('zod');
const agent = require('../services/agent/service');
const { query } = require('../db/pool');
const { audit } = require('../services/audit');
const { planForOrg, withinLimit } = require('../services/billing/plans');
const { inGoodStanding, countFor } = require('../services/billing/entitlements');
const { config } = require('../config');

const router = express.Router();

// Enroll: exchange a one-time token for a permanent secret.
router.post('/enroll', async (req, res) => {
  const parsed = z.object({ token: z.string().min(8).max(200), version: z.string().max(60).optional() }).safeParse(req.body || {});
  if (!parsed.success) return res.status(400).json({ error: 'token required' });
  try {
    const creds = await agent.enroll(parsed.data);
    res.json(creds);
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
});

// Everything below requires a valid agent bearer token.
async function requireAgent(req, res, next) {
  try {
    const a = await agent.authenticate(req.get('authorization'));
    if (!a) return res.status(401).json({ error: 'invalid agent credentials' });
    req.agent = a;
    next();
  } catch (err) { next(err); }
}

// Long-poll for the next job. 200 with a job, or 204 when idle.
router.get('/jobs', requireAgent, async (req, res, next) => {
  try {
    await agent.touch(req.agent.id, req.get('x-agent-version'));
    const deadline = Date.now() + 25000;
    for (;;) {
      const job = await agent.leaseNext(req.agent.id, req.agent.agent_secret_hash);
      if (job === 'revoked') return res.status(401).json({ error: 'credentials replaced' });
      if (job) return res.json({ job });
      if (Date.now() > deadline) return res.status(204).end();
      await new Promise((r) => setTimeout(r, 1000));
    }
  } catch (err) { next(err); }
});

// Submit a job result.
router.post('/jobs/:id/result', requireAgent, async (req, res, next) => {
  try {
    const parsed = z.object({
      status: z.enum(['done', 'failed']),
      result: z.any().optional(),
      error: z.string().max(2000).optional(),
    }).safeParse(req.body || {});
    if (!parsed.success) return res.status(400).json({ error: 'bad result' });
    const ok = await agent.complete(req.agent.id, req.params.id, parsed.data);
    if (!ok) return res.status(404).json({ error: 'no such leased job for this agent' });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// --- Firewalls registered from the agent's local setup page -----------------
// The agent generates and keeps each firewall's API key; these calls carry
// only what the portal shows (name, address, serial…), never a key or password.

const mgmtAddress = z.string().trim().min(1).max(255).regex(/^[a-zA-Z0-9.:\-\[\]]+$/, 'host name or IP, optionally host:port');
const fwName = z.string().trim().min(1).max(80);
const opt = (max) => z.string().trim().max(max).optional().nullable();

async function orgFor(agentRow) {
  const { rows } = await query(
    `SELECT o.id, o.status, o.plan, o.trial_ends_at,
            (SELECT s.status FROM subscriptions s WHERE s.org_id = o.id) AS sub_status
     FROM organizations o WHERE o.id = $1`, [agentRow.org_id]);
  return rows[0] || null;
}

/** A firewall this registration should reconnect instead of creating: same org, same serial. */
async function findReattach(orgId, serial) {
  if (!serial) return null;
  const { rows } = await query('SELECT id, name FROM firewalls WHERE org_id = $1 AND serial = $2 LIMIT 1', [orgId, serial]);
  return rows[0] || null;
}

async function precheck(agentRow, { name, serial = null }) {
  const org = await orgFor(agentRow);
  if (!org || org.status !== 'active') return { status: 403, error: 'Your FirewallCerts organization is suspended.' };
  if (config.billing.enabled && !inGoodStanding(org)) return { status: 402, error: 'Your FirewallCerts subscription is not active. Renew it on the Billing page to add firewalls.' };
  const reattach = await findReattach(org.id, serial);
  const { rows: clash } = await query('SELECT id FROM firewalls WHERE org_id = $1 AND lower(name) = lower($2)', [org.id, name]);
  if (clash.length && (!reattach || clash[0].id !== reattach.id)) {
    return { status: 409, error: `A firewall named "${name}" already exists in FirewallCerts. Choose another name.` };
  }
  if (!reattach) {
    const plan = planForOrg(org);
    if (!withinLimit(plan, 'firewalls', await countFor(plan, 'firewalls', org.id))) {
      return {
        status: 402,
        error: config.selfHosted
          ? require('../services/license/client').limitMessage('firewalls', plan)
          : `Your ${plan.label} plan includes ${plan.limits.firewalls} firewall(s). Upgrade on the Billing page in FirewallCerts to add more.`,
      };
    }
  }
  return { org, reattach };
}

// Firewalls assigned to this agent (for its setup page).
router.get('/firewalls', requireAgent, async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT id, name, mgmt_address, verify_tls, api_username, hostname, serial, panos_version, status, last_seen
       FROM firewalls WHERE agent_id = $1 ORDER BY name`, [req.agent.id]);
    res.json({ firewalls: rows });
  } catch (err) { next(err); }
});

// Early validation before the agent signs in to the firewall.
router.post('/firewalls/check', requireAgent, async (req, res, next) => {
  try {
    const parsed = z.object({ name: fwName, mgmtAddress }).safeParse(req.body || {});
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0].message });
    const r = await precheck(req.agent, { name: parsed.data.name });
    if (r.error) return res.status(r.status).json({ error: r.error });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// Register a firewall the agent has just connected to (or reconnect one by serial).
router.post('/firewalls', requireAgent, async (req, res, next) => {
  try {
    const parsed = z.object({
      name: fwName, mgmtAddress, verifyTls: z.boolean(),
      apiUsername: opt(120), hostname: opt(255), serial: opt(64), model: opt(120), swVersion: opt(60), haPeerAddress: opt(255),
    }).safeParse(req.body || {});
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0].message });
    const b = parsed.data;
    const r = await precheck(req.agent, { name: b.name, serial: b.serial });
    if (r.error) return res.status(r.status).json({ error: r.error });

    let id;
    if (r.reattach) {
      id = r.reattach.id;
      await query(
        `UPDATE firewalls SET agent_id = $2, name = $3, mgmt_address = $4, verify_tls = $5, api_username = $6,
           hostname = $7, panos_version = $8, ha_peer_address = coalesce($9, ha_peer_address),
           api_key_encrypted = NULL, status = 'ok', last_seen = now()
         WHERE id = $1`,
        [id, req.agent.id, b.name, b.mgmtAddress, b.verifyTls, b.apiUsername || null, b.hostname || null, b.swVersion || null, b.haPeerAddress || null]);
    } else {
      const { rows } = await query(
        `INSERT INTO firewalls (org_id, agent_id, name, mgmt_address, verify_tls, api_username, hostname, serial,
           panos_version, ha_peer_address, status, last_seen)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'ok',now()) RETURNING id`,
        [r.org.id, req.agent.id, b.name, b.mgmtAddress, b.verifyTls, b.apiUsername || null, b.hostname || null,
         b.serial || null, b.swVersion || null, b.haPeerAddress || null]);
      id = rows[0].id;
    }
    await audit({
      orgId: r.org.id, action: r.reattach ? 'firewall.reconnected' : 'firewall.created', targetType: 'firewall', targetId: id,
      detail: { name: b.name, mgmt: b.mgmtAddress, serial: b.serial, viaAgent: req.agent.name },
    });
    res.json({ id, name: b.name, reattached: !!r.reattach });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'A firewall with that name already exists in FirewallCerts. Choose another name.' });
    next(err);
  }
});

// The agent re-entered a firewall's login and checked it.
router.post('/firewalls/:id/connected', requireAgent, async (req, res, next) => {
  try {
    const parsed = z.object({ apiUsername: opt(120), hostname: opt(255), serial: opt(64), swVersion: opt(60) }).safeParse(req.body || {});
    if (!parsed.success || !/^[0-9a-f-]{36}$/i.test(req.params.id)) return res.status(400).json({ error: 'bad request' });
    const b = parsed.data;
    const { rowCount } = await query(
      `UPDATE firewalls SET api_username = coalesce($3, api_username), hostname = coalesce($4, hostname),
         serial = coalesce($5, serial), panos_version = coalesce($6, panos_version),
         api_key_encrypted = NULL, status = 'ok', last_seen = now()
       WHERE id = $1 AND agent_id = $2`,
      [req.params.id, req.agent.id, b.apiUsername || null, b.hostname || null, b.serial || null, b.swVersion || null]);
    if (!rowCount) return res.status(404).json({ error: 'That firewall is no longer assigned to this agent.' });
    await audit({ orgId: req.agent.org_id, action: 'firewall.login_updated', targetType: 'firewall', targetId: req.params.id, detail: { viaAgent: req.agent.name } });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

module.exports = router;
