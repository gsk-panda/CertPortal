'use strict';

/**
 * Public keys that self-hosted installs trust for license files. The matching
 * private key lives only on the hosted portal (LICENSE_SIGNING_KEY). To rotate,
 * add the new key here first, ship a release, then switch the signing key.
 */
const { config } = require('../../config');
const { publicKeyFromPrivate } = require('./format');

const TRUSTED = [
  // FirewallCerts license key 1 (added when the signing key is generated)
];

function trustedKeys() {
  const keys = [...TRUSTED];
  // the hosted portal checks licenses it issued itself
  if (config.license.signingKey) keys.push(publicKeyFromPrivate(config.license.signingKey));
  // development and tests only: never honoured in a production build
  if (config.env !== 'production' && process.env.LICENSE_TEST_PUBLIC_KEY) keys.push(process.env.LICENSE_TEST_PUBLIC_KEY);
  return keys;
}

module.exports = { trustedKeys, TRUSTED };
