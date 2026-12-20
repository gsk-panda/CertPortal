'use strict';

/**
 * Firewalls in the portal. Firewalls are added from an on-prem agent's local
 * setup page (agent/setup.js), which generates and keeps the API key; the
 * portal never asks for or stores one. Here an operator can see firewalls,
 * test them, adjust deployment settings, and remove them.
 */

const express = require('express');
const { z } = require('zod');

const { query } = require('../db/pool');
const { requireOrgWrite, scopedRow } = require('../middleware/auth');
const { panosHint } = require('../services/panos/hints');
const { auditReq } = require('../services/audit');
const { validateBody } = require('../middleware/validate');
const { runOp, forgetOnAgent, NoAgentError } = require('../services/agent/dispatch');

const router = express.Router();

async function orgAgents(orgId) {
  return (await query(
    `SELECT id, name, status, last_seen, (enrollment_token_hash IS NOT NULL AND agent_secret_hash IS NULL) AS awaiting_enrollment
     FROM agents WHERE org_id = $1 ORDER BY name`, [orgId])).rows;
}

router.get('/', async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT f.id, f.name, f.mgmt_address, f.panos_version, f.serial, f.hostname, f.ha_peer_address,
              f.verify_tls, f.partial_commit, f.last_seen, f.status, f.created_at, a.name AS agent_name
       FROM firewalls f LEFT JOIN agents a ON a.id = f.agent_id
       WHERE f.org_id = $1 ORDER BY f.name`, [req.orgId]);
    res.render('firewalls/list', { title: 'Firewalls', firewalls: rows });
  } catch (err) { next(err); }
});

// How to add a firewall: from the agent, not here.
router.get('/new', requireOrgWrite, async (req, res, next) => {
  try {
    res.render('firewalls/new', { title: 'Add firewall', agents: await orgAgents(req.orgId) });
  } catch (err) { next(err); }
});

router.post('/:id/test', validateBody(z.object({ _csrf: z.string() })), async (req, res, next) => {
  try {
    const fw = await scopedRow(req, 'firewalls', req.params.id);
    if (!fw) return res.status(404).render('error', { title: 'Not found', message: 'No such firewall.', status: 404 });
    try {
      const { info, ha } = await runOp(fw, 'system_info');
      await query(
        `UPDATE firewalls SET last_seen = now(), status = 'ok', hostname = $2, serial = $3, panos_version = $4,
           ha_peer_address = coalesce($5, ha_peer_address)
         WHERE id = $1`,
        [fw.id, info.hostname, info.serial, info.swVersion, ha.enabled ? ha.peerAddress : null]
      );
      await auditReq(req, 'firewall.test_ok', 'firewall', fw.id, { hostname: info.hostname, serial: info.serial, version: info.swVersion, ha: ha.enabled });
      req.session.flash = { type: 'success', message: `Connected: ${info.hostname} (${info.model || 'PAN-OS'} ${info.swVersion}, S/N ${info.serial})${ha.enabled ? ` — HA ${ha.localState}` : ''}` };
    } catch (err) {
      const status = err instanceof NoAgentError ? 'no_agent'
        : /no API key for/i.test(err.message) ? 'needs_login'
        : /Invalid API key|403/i.test(err.message) ? 'auth_failed' : 'unreachable';
      await query(`UPDATE firewalls SET status = $2 WHERE id = $1`, [fw.id, status]);
      await auditReq(req, 'firewall.test_failed', 'firewall', fw.id, { error: err.message });
      const hint = status === 'auth_failed'
        ? "Re-enter the admin login on the agent's firewall page."
        : panosHint(err.message);
      req.session.flash = { type: 'error', message: `Connectivity test failed: ${err.message}` + (hint ? ` — ${hint}` : '') };
    }
    res.redirect('/firewalls');
  } catch (err) { next(err); }
});

router.get('/:id/edit', requireOrgWrite, async (req, res, next) => {
  try {
    const fw = await scopedRow(req, 'firewalls', req.params.id);
    if (!fw) return res.status(404).render('error', { title: 'Not found', message: 'No such firewall.', status: 404 });
    const agent = fw.agent_id ? (await query('SELECT name FROM agents WHERE id = $1', [fw.agent_id])).rows[0] : null;
    res.render('firewalls/form', { title: `Edit ${fw.name}`, fw, agentName: agent ? agent.name : null });
  } catch (err) { next(err); }
});

// Connection details (address, login, TLS check) are set on the agent;
// the portal edits only how FirewallCerts deploys to this firewall.
router.post('/:id', requireOrgWrite, validateBody(z.object({
  name: z.string().trim().min(1).max(80),
  ha_peer_address: z.string().trim().max(255).optional().or(z.literal('')),
  partial_commit: z.string().optional(),
  _csrf: z.string(),
})), async (req, res, next) => {
  try {
    const fw = await scopedRow(req, 'firewalls', req.params.id);
    if (!fw) return res.status(404).render('error', { title: 'Not found', message: 'No such firewall.', status: 404 });
    const b = req.body;
    await query(
      `UPDATE firewalls SET name = $2, ha_peer_address = $3, partial_commit = $4 WHERE id = $1 AND org_id = $5`,
      [fw.id, b.name, b.ha_peer_address || null, b.partial_commit === 'on', req.orgId]
    );
    await auditReq(req, 'firewall.updated', 'firewall', fw.id, { name: b.name });
    req.session.flash = { type: 'success', message: 'Firewall updated.' };
    res.redirect('/firewalls');
  } catch (err) {
    if (err.code === '23505') {
      req.session.flash = { type: 'error', message: 'A firewall with that name already exists.' };
      return res.redirect(`/firewalls/${req.params.id}/edit`);
    }
    next(err);
  }
});

router.post('/:id/delete', requireOrgWrite, validateBody(z.object({ _csrf: z.string() })), async (req, res, next) => {
  try {
    const fw = await scopedRow(req, 'firewalls', req.params.id);
    const { rowCount } = await query('DELETE FROM firewalls WHERE id = $1 AND org_id = $2', [req.params.id, req.orgId]);
    if (rowCount) {
      await auditReq(req, 'firewall.deleted', 'firewall', req.params.id);
      if (fw) await forgetOnAgent(fw); // agent deletes its stored key
    }
    res.redirect('/firewalls');
  } catch (err) { next(err); }
});

module.exports = router;
