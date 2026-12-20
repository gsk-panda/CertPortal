'use strict';

/**
 * License file format:  FWC1.<payload>.<signature>
 * payload   = base64url(JSON)
 * signature = base64url(Ed25519 signature over "FWC1.<payload>")
 *
 * Payload fields:
 *   v         1
 *   lid       license id (uuid)
 *   customer  customer name shown in the app
 *   plan      plan label
 *   limits    { firewalls, domains, certificates } — null means unlimited
 *   issued    ISO time this file was signed
 *   expires   ISO time after which the license no longer allows adding things
 *   checkin   true: the install checks in with firewallcerts.com daily and gets
 *             a fresh file each time; false: an offline license
 */

const crypto = require('crypto');

const PREFIX = 'FWC1';

const b64u = (buf) => Buffer.from(buf).toString('base64url');

function toKey(pemOrB64, kind) {
  let text = String(pemOrB64 || '').trim();
  if (text && !text.includes('-----BEGIN')) text = Buffer.from(text, 'base64').toString('utf8');
  return kind === 'private' ? crypto.createPrivateKey(text) : crypto.createPublicKey(text);
}

function sign(payload, privateKey) {
  const key = typeof privateKey === 'string' ? toKey(privateKey, 'private') : privateKey;
  const body = `${PREFIX}.${b64u(JSON.stringify(payload))}`;
  return `${body}.${b64u(crypto.sign(null, Buffer.from(body), key))}`;
}

class LicenseError extends Error {}

/** Verify a license file against trusted public keys; returns the payload. */
function verify(text, publicKeys) {
  const clean = String(text || '').replace(/\s+/g, '');
  const parts = clean.split('.');
  if (parts.length !== 3 || parts[0] !== PREFIX) throw new LicenseError('This is not a FirewallCerts license.');
  const body = `${parts[0]}.${parts[1]}`;
  const sig = Buffer.from(parts[2], 'base64url');
  const ok = publicKeys.some((k) => {
    try { return crypto.verify(null, Buffer.from(body), typeof k === 'string' ? toKey(k, 'public') : k, sig); } catch { return false; }
  });
  if (!ok) throw new LicenseError('The license signature is not valid. Copy the whole license again from firewallcerts.com.');
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); } catch { throw new LicenseError('The license is damaged.'); }
  if (payload.v !== 1 || !payload.lid || !payload.expires) throw new LicenseError('This license needs a newer version of FirewallCerts.');
  return { payload, text: clean };
}

function publicKeyFromPrivate(privateKey) {
  const key = typeof privateKey === 'string' ? toKey(privateKey, 'private') : privateKey;
  return crypto.createPublicKey(key).export({ type: 'spki', format: 'pem' });
}

module.exports = { sign, verify, LicenseError, toKey, publicKeyFromPrivate };
