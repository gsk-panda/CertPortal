'use strict';

const express = require('express');
const { z } = require('zod');

const { query } = require('../db/pool');
const { requireOrgWrite } = require('../middleware/auth');
const { validateBody } = require('../middleware/validate');
const { createAgent, reissueToken } = require('../services/agent/service');
const { auditReq } = require('../services/audit');

const router = express.Router();

// Agents are shown on the Firewalls page with the firewalls each one reaches.
router.get('/', (req, res) => res.redirect('/firewalls'));

router.post('/', requireOrgWrite,
  validateBody(z.object({ name: z.string().trim().min(1).max(80), _csrf: z.string() })),
  async (req, res, next) => {
    try {
      const { agentId, enrollmentToken } = await createAgent(req.orgId, req.body.name);
      await auditReq(req, 'agent.created', 'agent', agentId, { name: req.body.name });
      // shown once so the operator can install the agent
      req.session.newAgent = { name: req.body.name, token: enrollmentToken, reinstall: false };
      res.redirect('/firewalls');
    } catch (err) {
      if (err.code === '23505') {
        req.session.flash = { type: 'error', message: 'An agent with that name already exists.' };
        return res.redirect('/firewalls');
      }
      next(err);
    }
  });

// New one-time token for reinstalling an agent (or one never installed).
router.post('/:id/reinstall', requireOrgWrite, validateBody(z.object({ _csrf: z.string() })), async (req, res, next) => {
  try {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) return res.redirect('/firewalls');
    const r = await reissueToken(req.orgId, req.params.id);
    if (!r) return res.redirect('/firewalls');
    await auditReq(req, 'agent.token_reissued', 'agent', req.params.id, { name: r.name });
    req.session.newAgent = { name: r.name, token: r.enrollmentToken, reinstall: true };
    res.redirect('/firewalls');
  } catch (err) { next(err); }
});

router.post('/:id/delete', requireOrgWrite, validateBody(z.object({ _csrf: z.string() })), async (req, res, next) => {
  try {
    // its firewalls stay (with their certificates and history) but can't be
    // reached until they're re-added from another agent, which reconnects
    // them by serial number
    await query(`UPDATE firewalls SET agent_id = NULL, status = 'no_agent' WHERE agent_id = $1 AND org_id = $2`, [req.params.id, req.orgId]);
    const { rowCount } = await query('DELETE FROM agents WHERE id = $1 AND org_id = $2', [req.params.id, req.orgId]);
    if (rowCount) await auditReq(req, 'agent.deleted', 'agent', req.params.id);
    res.redirect('/firewalls');
  } catch (err) { next(err); }
});

module.exports = router;
