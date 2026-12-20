'use strict';

/** Settings: the pages people need now and then, gathered in one place. */

const express = require('express');
const { query } = require('../db/pool');

const router = express.Router();

router.get('/', async (req, res, next) => {
  try {
    const { rows } = await query(`SELECT
      (SELECT count(*) FROM domains WHERE org_id = $1)::int AS domains,
      (SELECT count(*) FROM domains WHERE org_id = $1 AND NOT ownership_verified)::int AS unverified,
      (SELECT count(*) FROM dns_providers WHERE org_id = $1 AND type <> 'acme_dns_cname')::int AS providers,
      (SELECT count(*) FROM users WHERE org_id = $1)::int AS users`, [req.orgId]);
    res.render('settings/index', { title: 'Settings', counts: rows[0] });
  } catch (err) { next(err); }
});

module.exports = router;
