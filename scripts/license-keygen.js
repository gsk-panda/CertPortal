#!/usr/bin/env node
'use strict';

/**
 * Make the Ed25519 key pair that signs self-hosted licenses.
 *   node scripts/license-keygen.js <private-key-file>
 * Writes the private key (mode 0600) to the file and prints only the public
 * key, which goes into TRUSTED in src/services/license/keys.js. The private key
 * becomes LICENSE_SIGNING_KEY on the hosted portal; it must never be in git.
 */
const crypto = require('crypto');
const fs = require('fs');

const out = process.argv[2];
if (!out) { console.error('usage: node scripts/license-keygen.js <private-key-file>'); process.exit(2); }
if (fs.existsSync(out)) { console.error(`${out} already exists; not overwriting a signing key`); process.exit(1); }
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
fs.writeFileSync(out, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
process.stdout.write(publicKey.export({ type: 'spki', format: 'pem' }));
