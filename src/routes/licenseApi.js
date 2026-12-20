'use strict';

/**
 * Hosted portal: self-hosted installs check their license in here.
 * The license file itself is the credential; its signature is checked against
 * this portal's own key before anything is looked up.
 */

const express = require('express');
const rateLimit = require('express-rate-limit');
const { z } = require('zod');

const { query } = require('../db/pool');
const { verify } = require('../services/license/format');
const { trustedKeys } = require('../services/license/keys');
const issuer = require('../services/license/issuer');

const router = express.Router();

router.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false }));
router.use(express.json({ limit: '32kb' }));

const count = z.number().int().min(0).max(1e7);
const Body = z.object({
  license: z.string().min(10).max(8000),
  instanceId: z.string().uuid(),
  version: z.string().max(40).optional(),
  usage: z.object({ firewalls: count, domains: count, certificates: count, agents: count.optional() }).partial().optional(),
});

const MESSAGES = {
  suspended: 'This FirewallCerts license is suspended. Existing certificates keep renewing until the license expires; contact FirewallCerts to restore it.',
  canceled: 'This FirewallCerts license has been canceled. Existing certificates keep renewing until the license expires.',
  lapsed: 'This FirewallCerts license is past its paid period. Renew it to keep adding firewalls and certificates.',
};

router.post('/checkin', async (req, res) => {
  if (!issuer.enabled()) return res.status(404).json({ error: 'Licensing is not set up on this server.' });
  const parsed = Body.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Malformed check-in.' });
  let payload;
  try {
    ({ payload } = verify(parsed.data.license, trustedKeys()));
  } catch (err) {
    return res.status(403).json({ error: err.message });
  }
  try {
    const { rows } = await query('SELECT * FROM licenses WHERE id = $1', [payload.lid]);
    const row = rows[0];
    if (!row) return res.status(403).json({ error: 'This license is not known to FirewallCerts.' });

    await query(`INSERT INTO license_checkins (license_id, instance_id, version, usage, remote_ip)
      VALUES ($1, $2, $3, $4, $5)
      ON CONFLICT (license_id, instance_id) DO UPDATE SET version = EXCLUDED.version, usage = EXCLUDED.usage,
        remote_ip = EXCLUDED.remote_ip, last_seen_at = now()`,
    [row.id, parsed.data.instanceId, parsed.data.version || null, parsed.data.usage || null, req.ip]);

    const license = row.offline ? null : issuer.issue(row);
    let status = row.status;
    if (status === 'active' && !license && !row.offline) status = 'lapsed';
    res.json({ status, message: MESSAGES[status] || null, license });
  } catch (err) {
    console.error('[license] check-in error:', err.message);
    res.status(500).json({ error: 'Check-in failed on the server.' });
  }
});

module.exports = router;
