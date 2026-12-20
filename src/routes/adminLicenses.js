'use strict';

/** Hosted portal, platform admins: sell and manage self-hosted licenses. */

const express = require('express');
const { z } = require('zod');

const { query } = require('../db/pool');
const { auditReq } = require('../services/audit');
const { validateBody } = require('../middleware/validate');
const issuer = require('../services/license/issuer');

const router = express.Router();

const limit = z.string().trim().regex(/^\d*$/, 'a whole number, or blank for unlimited').max(7)
  .transform((v) => (v === '' ? null : Number(v)));
const LicenseForm = z.object({
  customer: z.string().trim().min(2).max(160),
  contact_email: z.string().trim().max(200).email().or(z.literal('')),
  plan: z.string().trim().min(1).max(60),
  paid_through: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'a date'),
  limit_firewalls: limit,
  limit_domains: limit,
  limit_certificates: limit,
  offline: z.literal('on').optional(),
  status: z.enum(['active', 'suspended', 'canceled']).optional(),
  notes: z.string().max(2000).optional(),
  _csrf: z.string(),
});

const values = (b) => [
  b.customer, b.contact_email || null, b.plan,
  JSON.stringify({ firewalls: b.limit_firewalls, domains: b.limit_domains, certificates: b.limit_certificates }),
  `${b.paid_through}T23:59:59Z`, b.offline === 'on', b.notes || null,
];

router.get('/', async (req, res, next) => {
  try {
    const { rows } = await query(`
      SELECT l.*, c.instances, c.last_seen_at, c.usage, c.version
      FROM licenses l
      LEFT JOIN LATERAL (
        SELECT count(*) OVER ()::int AS instances, last_seen_at, usage, version
        FROM license_checkins WHERE license_id = l.id ORDER BY last_seen_at DESC LIMIT 1) c ON true
      ORDER BY l.created_at DESC`);
    res.render('admin/licenses', { title: 'Licenses', licenses: rows, enabled: issuer.enabled(), lic: null });
  } catch (err) { next(err); }
});

router.post('/', validateBody(LicenseForm), async (req, res, next) => {
  try {
    if (!issuer.enabled()) throw new Error('LICENSE_SIGNING_KEY is not set on this server.');
    const { rows } = await query(`INSERT INTO licenses (customer, contact_email, plan, limits, paid_through, offline, notes)
      VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, values(req.body));
    await auditReq(req, 'license.created', 'license', rows[0].id, { customer: req.body.customer });
    req.session.flash = { type: 'success', message: `License created for ${req.body.customer}. Send them the license below.` };
    res.redirect(`/admin/licenses/${rows[0].id}`);
  } catch (err) { next(err); }
});

async function load(id) {
  if (!/^[0-9a-f-]{36}$/i.test(id)) return null;
  const { rows } = await query('SELECT * FROM licenses WHERE id = $1', [id]);
  return rows[0] || null;
}

router.get('/:id', async (req, res, next) => {
  try {
    const lic = await load(req.params.id);
    if (!lic) return next();
    const { rows: checkins } = await query(
      'SELECT * FROM license_checkins WHERE license_id = $1 ORDER BY last_seen_at DESC', [lic.id]);
    res.render('admin/licenses', {
      title: lic.customer, licenses: null, enabled: issuer.enabled(), lic, checkins,
      file: issuer.issue(lic), expires: issuer.expiresFor(lic), graceDays: issuer.GRACE_DAYS,
    });
  } catch (err) { next(err); }
});

router.post('/:id', validateBody(LicenseForm.extend({ status: z.enum(['active', 'suspended', 'canceled']) })), async (req, res, next) => {
  try {
    const lic = await load(req.params.id);
    if (!lic) return next();
    await query(`UPDATE licenses SET customer=$1, contact_email=$2, plan=$3, limits=$4, paid_through=$5, offline=$6,
      notes=$7, status=$8, updated_at=now() WHERE id=$9`, [...values(req.body), req.body.status, lic.id]);
    await auditReq(req, 'license.updated', 'license', lic.id, { status: req.body.status, paid_through: req.body.paid_through });
    req.session.flash = { type: 'success', message: 'License updated. Online installs pick it up at their next check-in.' };
    res.redirect(`/admin/licenses/${lic.id}`);
  } catch (err) { next(err); }
});

router.get('/:id/file', async (req, res, next) => {
  try {
    const lic = await load(req.params.id);
    if (!lic) return next();
    const file = issuer.issue(lic);
    if (!file) {
      req.session.flash = { type: 'error', message: 'This license is not active or is past its paid period, so there is no file to give.' };
      return res.redirect(`/admin/licenses/${lic.id}`);
    }
    const name = lic.customer.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '').toLowerCase() || 'customer';
    res.set('content-type', 'text/plain; charset=utf-8');
    res.set('content-disposition', `attachment; filename="firewallcerts-${name}.lic"`);
    res.send(file + '\n');
  } catch (err) { next(err); }
});

module.exports = router;
