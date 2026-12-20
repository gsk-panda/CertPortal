'use strict';

/**
 * The license on a self-hosted install.
 *
 * What a license controls: adding firewalls, domains and certificates. What it
 * never controls: renewing and deploying certificates that already exist. A
 * lapsed license must not turn into expired certificates and outages.
 *
 * Online licenses check in with firewallcerts.com every few hours. Each
 * check-in sends the license, this install's id, the app version and how many
 * firewalls, domains, certificates and agents it has (nothing else), and gets
 * back a freshly signed license good for another 30 days. So if
 * firewallcerts.com can't be reached, the install keeps working for up to 30
 * days. Offline licenses never check in; they run to their expiry date and are
 * renewed by pasting a new file.
 */

const axios = require('axios');
const { config } = require('../../config');
const { query } = require('../../db/pool');
const { verify, LicenseError } = require('./format');
const { trustedKeys } = require('./keys');
const { version } = require('../../../package.json');

const EXPIRING_DAYS = 7;
let cached = null;          // { state, payload, row }

function describe(row) {
  const base = { row, payload: null, state: 'unlicensed', error: null };
  if (!row || !row.license_text) return base;
  try {
    const { payload } = verify(row.license_text, trustedKeys());
    const msLeft = new Date(payload.expires).getTime() - Date.now();
    let state = 'active';
    if (msLeft <= 0) state = 'expired';
    else if (msLeft < EXPIRING_DAYS * 864e5) state = 'expiring';
    return { ...base, payload, state };
  } catch (err) {
    return { ...base, state: 'invalid', error: err.message };
  }
}

async function load() {
  const { rows } = await query('SELECT * FROM license_install WHERE id = 1');
  cached = describe(rows[0]);
  return cached;
}

/** Last known license state (sync; refreshed by load()). */
function current() {
  return cached ? describe(cached.row) : describe(null);
}

/** Does the license allow adding things right now? */
function allowsAdding(lic = current()) {
  return lic.state === 'active' || lic.state === 'expiring';
}

async function usage() {
  const { rows } = await query(`SELECT
    (SELECT count(*) FROM firewalls)::int    AS firewalls,
    (SELECT count(*) FROM domains)::int      AS domains,
    (SELECT count(*) FROM certificates)::int AS certificates,
    (SELECT count(*) FROM agents)::int       AS agents`);
  return rows[0];
}

/** Store a license pasted or uploaded by the admin, then check it in. */
async function install(text) {
  const { payload, text: clean } = verify(text, trustedKeys());
  if (new Date(payload.expires) <= new Date()) throw new LicenseError(`This license expired on ${payload.expires.slice(0, 10)}.`);
  await query(`UPDATE license_install SET license_text = $1, last_error = NULL, server_status = NULL,
    server_message = NULL, last_checkin_ok = NULL, updated_at = now() WHERE id = 1`, [clean]);
  await load();
  if (payload.checkin) await checkin();
  return current();
}

async function remove() {
  await query(`UPDATE license_install SET license_text = NULL, last_checkin_at = NULL, last_checkin_ok = NULL,
    last_error = NULL, server_status = NULL, server_message = NULL, updated_at = now() WHERE id = 1`);
  return load();
}

/** Check in with firewallcerts.com and take the fresh license it returns. */
async function checkin() {
  const lic = await load();
  if (!lic.payload || !lic.payload.checkin) return lic;
  try {
    const res = await axios.post(`${config.license.serverUrl}/api/license/checkin`, {
      license: lic.row.license_text,
      instanceId: lic.row.instance_id,
      version,
      usage: await usage(),
    }, { timeout: 20000, validateStatus: () => true, headers: { 'user-agent': `FirewallCerts/${version}` } });
    const body = res.data && typeof res.data === 'object' ? res.data : {};
    if (res.status !== 200) throw new Error(body.error || `firewallcerts.com answered HTTP ${res.status}`);
    let fresh = null;
    if (body.license) {
      // only take a license that is ours and newer than the one we hold
      const { payload, text } = verify(body.license, trustedKeys());
      if (payload.lid === lic.payload.lid && payload.issued > lic.payload.issued) fresh = text;
    }
    await query(`UPDATE license_install SET license_text = COALESCE($1, license_text), last_checkin_at = now(),
      last_checkin_ok = true, last_error = NULL, server_status = $2, server_message = $3, updated_at = now() WHERE id = 1`,
    [fresh, body.status || null, body.message || null]);
  } catch (err) {
    await query(`UPDATE license_install SET last_checkin_at = now(), last_checkin_ok = false, last_error = $1,
      updated_at = now() WHERE id = 1`, [String(err.message).slice(0, 500)]);
    console.warn(`[license] check-in failed: ${err.message}`);
  }
  return load();
}

/** Plan object in the shape services/billing/plans.js uses. */
function planFromLicense() {
  const lic = current();
  if (allowsAdding(lic)) {
    const l = lic.payload.limits || {};
    return {
      key: 'licensed', label: `${lic.payload.plan || 'Self-hosted'} license`, order: 99, paid: true, priceId: null,
      limits: { firewalls: l.firewalls ?? null, panoramas: null, domains: l.domains ?? null, certificates: l.certificates ?? null },
      features: { monitoring: true, panovision: true, change_mgmt: true },
      installWide: true,
    };
  }
  const label = { unlicensed: 'unlicensed install', expired: 'expired license', invalid: 'invalid license' }[lic.state] || 'license';
  return {
    key: 'unlicensed', label, order: -1, paid: false, priceId: null,
    limits: { firewalls: 0, panoramas: 0, domains: 0, certificates: 0 },
    features: { monitoring: false, panovision: false, change_mgmt: false },
    installWide: true,
  };
}

/** Message for an add that the license doesn't allow. */
function limitMessage(resource, plan) {
  const lic = current();
  if (!allowsAdding(lic)) {
    const why = { unlicensed: 'This FirewallCerts install has no license yet', expired: 'The FirewallCerts license has expired', invalid: 'The FirewallCerts license is not valid' }[lic.state];
    return `${why}. Existing certificates keep renewing, but nothing new can be added until a platform admin adds a license on the License page.`;
  }
  return `The FirewallCerts license covers ${plan.limits[resource]} ${resource}. Contact FirewallCerts to raise the limit.`;
}

let timer = null;
function startLicenseChecks() {
  if (timer) return;
  const run = () => checkin().catch((err) => console.warn(`[license] ${err.message}`));
  load().then(run).catch((err) => console.warn(`[license] ${err.message}`));
  // every 6 hours, plus a refresh of the cached state every minute so an
  // expiry takes effect without a restart
  timer = setInterval(run, 6 * 3600e3);
  setInterval(() => load().catch(() => {}), 60e3).unref();
  timer.unref();
}

module.exports = {
  load, current, allowsAdding, install, remove, checkin, usage,
  planFromLicense, limitMessage, startLicenseChecks, EXPIRING_DAYS,
};
