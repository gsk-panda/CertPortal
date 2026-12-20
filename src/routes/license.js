'use strict';

/** Self-hosted install: the platform admin's License page. */

const express = require('express');
const { z } = require('zod');

const lic = require('../services/license/client');
const { auditReq } = require('../services/audit');
const { validateBody } = require('../middleware/validate');
const { LicenseError } = require('../services/license/format');
const { config } = require('../config');

const router = express.Router();

router.get('/', async (req, res, next) => {
  try {
    const state = await lic.load();
    res.render('license/index', {
      title: 'License', lic: state, usage: await lic.usage(),
      serverUrl: config.license.serverUrl,
    });
  } catch (err) { next(err); }
});

router.post('/', validateBody(z.object({ license: z.string().max(8000), _csrf: z.string() })), async (req, res, next) => {
  try {
    const state = await lic.install(req.body.license);
    await auditReq(req, 'license.installed', 'license', state.payload.lid, { customer: state.payload.customer });
    req.session.flash = state.row.last_checkin_ok === false
      ? { type: 'error', message: `License added, but it could not check in with FirewallCerts: ${state.row.last_error}. It keeps working until ${state.payload.expires.slice(0, 10)}; allow outbound HTTPS to ${new URL(config.license.serverUrl).host}.` }
      : { type: 'success', message: `License for ${state.payload.customer} added.` };
    res.redirect('/license');
  } catch (err) {
    if (!(err instanceof LicenseError)) return next(err);
    req.session.flash = { type: 'error', message: err.message };
    res.redirect('/license');
  }
});

router.post('/check', async (req, res, next) => {
  try {
    const state = await lic.checkin();
    req.session.flash = state.row.last_checkin_ok
      ? { type: 'success', message: 'Checked in with FirewallCerts.' }
      : { type: 'error', message: `Check-in failed: ${state.row.last_error || 'no license to check'}` };
    res.redirect('/license');
  } catch (err) { next(err); }
});

module.exports = router;
