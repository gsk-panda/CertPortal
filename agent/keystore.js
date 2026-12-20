'use strict';

/**
 * Firewall API keys, kept on the agent only. FirewallCerts (the cloud portal)
 * never receives or stores them: the agent generates a key on the LAN from
 * the admin login typed into the local setup page, stores it here, and looks
 * it up by firewall id whenever a job arrives.
 *
 * Storage: <data dir>/firewalls.json, each key sealed with AES-256-GCM under a
 * random 32-byte key in <data dir>/keystore.key. Both live in the agent's data
 * folder, which the installer restricts to SYSTEM, Administrators and the
 * service account (and the Docker volume on Linux), so the folder ACL is what
 * keeps them private; the encryption keeps keys out of casual reads, backups
 * of firewalls.json alone, and logs.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function createKeystore(dataDir) {
  const storeFile = path.join(dataDir, 'firewalls.json');
  const keyFile = path.join(dataDir, 'keystore.key');

  function writeFileAtomic(file, data) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    fs.renameSync(tmp, file);
  }

  function masterKey() {
    try {
      const k = fs.readFileSync(keyFile);
      if (k.length === 32) return k;
    } catch { /* first use */ }
    const k = crypto.randomBytes(32);
    writeFileAtomic(keyFile, k);
    return k;
  }

  function seal(plain) {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', masterKey(), iv);
    const body = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
    return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), body.toString('base64')].join(':');
  }

  function open(sealed) {
    const [v, iv, tag, body] = String(sealed).split(':');
    if (v !== 'v1') throw new Error('unknown key format');
    const d = crypto.createDecipheriv('aes-256-gcm', masterKey(), Buffer.from(iv, 'base64'));
    d.setAuthTag(Buffer.from(tag, 'base64'));
    return Buffer.concat([d.update(Buffer.from(body, 'base64')), d.final()]).toString('utf8');
  }

  function load() {
    try { return JSON.parse(fs.readFileSync(storeFile, 'utf8')); } catch { return {}; }
  }
  function save(all) { writeFileAtomic(storeFile, JSON.stringify(all, null, 2)); }

  return {
    /** Store (or replace) the key for a firewall, plus what the page shows. */
    put(firewallId, { apiKey, name, mgmtAddress, apiUsername }) {
      const all = load();
      all[firewallId] = {
        name: name || all[firewallId]?.name || null,
        mgmtAddress: mgmtAddress || all[firewallId]?.mgmtAddress || null,
        apiUsername: apiUsername || all[firewallId]?.apiUsername || null,
        key: seal(apiKey),
        storedAt: new Date().toISOString(),
      };
      save(all);
    },
    has(firewallId) { return !!load()[firewallId]; },
    /** The API key for a firewall, or null if this agent doesn't hold one. */
    getKey(firewallId) {
      const e = load()[firewallId];
      return e ? open(e.key) : null;
    },
    remove(firewallId) {
      const all = load();
      if (!all[firewallId]) return false;
      delete all[firewallId];
      save(all);
      return true;
    },
    /** Metadata only, never keys. */
    list() {
      return Object.entries(load()).map(([id, e]) => ({
        id, name: e.name, mgmtAddress: e.mgmtAddress, apiUsername: e.apiUsername, storedAt: e.storedAt,
      }));
    },
  };
}

module.exports = { createKeystore };
