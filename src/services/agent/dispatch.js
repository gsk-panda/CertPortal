'use strict';

/**
 * Run a PAN-OS operation for a firewall through its on-prem agent.
 *
 * Every firewall is reached via an agent, and the agent holds the firewall's
 * API key: jobs carry the firewall id, never a key. The one exception is a
 * firewall added before keys moved to agents: its key is sent once, and when
 * the agent reports it has stored it, FirewallCerts deletes its own copy.
 */

const { query } = require('../../db/pool');
const { decrypt } = require('../../crypto/envelope');
const agent = require('./service');

class NoAgentError extends Error {}

/** Run an op for a firewall row (needs id, org_id, agent_id, name, mgmt_address, verify_tls). */
async function runOp(firewall, op, params = {}) {
  if (!firewall.agent_id) {
    throw new NoAgentError(`${firewall.name || 'This firewall'} isn't connected to an agent. `
      + 'Re-add it from the firewall page of an agent in its network.');
  }
  const payload = {
    op,
    firewallId: firewall.id,
    firewallName: firewall.name,
    mgmtAddress: firewall.mgmt_address,
    verifyTls: firewall.verify_tls,
    apiUsername: firewall.api_username || null,
    params,
  };
  const legacyKey = firewall.api_key_encrypted || null;
  if (legacyKey) payload.apiKey = decrypt(legacyKey);

  const jobId = await agent.enqueue(firewall.agent_id, firewall.org_id, op, payload);
  const result = await agent.awaitResult(jobId);

  if (result && typeof result === 'object' && 'keyStored' in result) {
    const { keyStored, ...rest } = result;
    if (keyStored && legacyKey) {
      await query('UPDATE firewalls SET api_key_encrypted = NULL WHERE id = $1 AND api_key_encrypted = $2', [firewall.id, legacyKey]);
      console.log(`[agent] ${firewall.name}: agent now holds the API key; removed FirewallCerts's copy`);
    }
    return rest;
  }
  return result;
}

/** Tell the agent to delete its key for a firewall being removed. Best effort, not awaited. */
async function forgetOnAgent(firewall) {
  if (!firewall.agent_id) return;
  try {
    await agent.enqueue(firewall.agent_id, firewall.org_id, 'forget', { op: 'forget', firewallId: firewall.id });
  } catch (err) {
    console.warn(`[agent] could not queue key removal for ${firewall.id}: ${err.message}`);
  }
}

module.exports = { runOp, forgetOnAgent, NoAgentError };
