'use strict';

/**
 * Issuing licenses on the hosted portal. An online license is signed for 30
 * days at a time and re-signed at every check-in, but never past the paid-
 * through date plus a 14-day grace period. A suspended or canceled license
 * gets no new file, so the install's copy runs out on its own date: there is
 * no remote switch that stops a customer's renewals.
 */

const { config } = require('../../config');
const { sign } = require('./format');

const ONLINE_DAYS = 30;
const GRACE_DAYS = 14;
const DAY = 864e5;

function enabled() {
  return !!config.license.signingKey;
}

function expiresFor(row, now = Date.now()) {
  const paidEnd = new Date(row.paid_through).getTime();
  if (row.offline) return new Date(paidEnd);
  return new Date(Math.min(now + ONLINE_DAYS * DAY, paidEnd + GRACE_DAYS * DAY));
}

function limitsOf(row) {
  const l = row.limits || {};
  const n = (v) => (v === null || v === undefined || v === '' ? null : Number(v));
  return { firewalls: n(l.firewalls), domains: n(l.domains), certificates: n(l.certificates) };
}

/** A freshly signed license file for this row, or null if it has none to give. */
function issue(row) {
  if (!enabled() || row.status !== 'active') return null;
  const expires = expiresFor(row);
  if (expires <= new Date()) return null;
  return sign({
    v: 1,
    lid: row.id,
    customer: row.customer,
    plan: row.plan,
    limits: limitsOf(row),
    issued: new Date().toISOString(),
    expires: expires.toISOString(),
    checkin: !row.offline,
  }, config.license.signingKey);
}

module.exports = { enabled, issue, expiresFor, limitsOf, ONLINE_DAYS, GRACE_DAYS };
