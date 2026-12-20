'use strict';

/**
 * FirewallCerts on-prem agent.
 *
 * Runs inside the customer network. Connects OUTBOUND to the control plane,
 * long-polls for jobs, executes them against firewalls/Panorama over the LAN
 * using the shared PAN-OS ops, and returns results. Nothing inbound is ever
 * opened — not to the agent, not to the firewall.
 *
 * Config (env, or the config file — env wins):
 *   CONTROL_PLANE_URL   portal address (default: defaultControlPlane in package.json)
 *   ENROLL_TOKEN        optional one-time enrollment token for unattended installs;
 *                       normally the token is typed into the agent's /connect page
 *   AGENT_NAME          informational
 *   AGENT_STATE_FILE    where to persist credentials (default <data dir>/agent.json)
 *   AGENT_CONFIG_FILE   JSON file holding any of these keys (default <data dir>/config.json)
 *   CONTROL_PLANE_INSECURE  "true" to skip TLS verify to the control plane (self-signed)
 *   FIREWALL_CA_BUNDLE  PEM to authenticate firewall mgmt certs (verify_tls)
 *   AGENT_STATUS_PORT   local status + firewall setup page on 127.0.0.1 (default
 *                       47801; "off" disables, which also disables adding firewalls)
 *   AGENT_STATUS_BIND   address the page listens on (default 127.0.0.1; the Docker
 *                       image uses 0.0.0.0 and is published on the host's loopback)
 *
 * Firewall API keys are generated and kept here, never in FirewallCerts: see
 * keystore.js and the setup page in setup.js.
 *
 * The data dir is /data (docker volume) or %ProgramData%\FirewallCerts\Agent on
 * Windows, where the MSI writes config.json via `firewallcerts-agent configure`.
 *
 * Commands:
 *   (none)      run the agent
 *   configure   --url <u> [--token <t>] [--name <n>] [--insecure] — write the
 *               config file and lock its folder down (Windows installer uses this)
 *   purge       delete the data dir (Windows uninstaller uses this)
 *   set-recovery  make the Windows service restart after failures (installer)
 *   status      print the running agent's status (from its status page)
 *   --version   print the version
 */

const fs = require('fs');
const path = require('path');
const https = require('https');
const { execFileSync } = require('child_process');

const VERSION = require('./package.json').version;
// the portal this build connects to unless the config or /connect page says otherwise
const DEFAULT_CONTROL_PLANE = require('./package.json').defaultControlPlane || 'https://app.firewallcerts.com';
const IS_WINDOWS = process.platform === 'win32';
const DATA_DIR = IS_WINDOWS
  ? path.join(process.env.ProgramData || 'C:\\ProgramData', 'FirewallCerts', 'Agent')
  : '/data';
// where agents installed under the product's earlier name (CertPortal) kept their data
const LEGACY_DATA_DIR = IS_WINDOWS
  ? path.join(process.env.ProgramData || 'C:\\ProgramData', 'CertPortal', 'Agent') : null;
const LEGACY_CONTROL_PLANES = ['https://certportal.azotech.net'];
const CONFIG_FILE = process.env.AGENT_CONFIG_FILE || path.join(DATA_DIR, 'config.json');
const CONFIG_KEYS = ['CONTROL_PLANE_URL', 'ENROLL_TOKEN', 'AGENT_NAME', 'AGENT_STATE_FILE',
  'CONTROL_PLANE_INSECURE', 'FIREWALL_CA_BUNDLE', 'AGENT_STATUS_PORT', 'AGENT_STATUS_BIND'];

function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
}
function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 2), { mode: 0o600 });
}

// On Windows the 0600 file mode is ignored, so the data folder's ACL is what
// protects the agent secret: SYSTEM + Administrators full, LocalService (the
// service account) modify, nothing inherited. SIDs avoid localized names.
function lockDownDataDir(dir) {
  if (!IS_WINDOWS) return fs.mkdirSync(dir, { recursive: true });
  // ProgramData lets any user pre-create this folder, and a failed install
  // leaves ours behind, so take ownership of one that exists. If that fails
  // the folder can't be trusted: start it afresh (as SYSTEM, so we own it).
  if (fs.existsSync(dir)) {
    try {
      run('icacls', [dir, '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q']);
    } catch (err) {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.mkdirSync(dir, { recursive: true });
      installerLog(`recreated ${dir}: could not take ownership of the old one (${err.message})`);
    }
  } else {
    fs.mkdirSync(dir, { recursive: true });
  }
  // Set the folder's own ACL, then make everything already in it inherit
  // from it. (Applying the folder ACL with /T would strip what files inherit
  // and grant them nothing, as (OI)(CI) entries only apply to folders.)
  run('icacls', [dir, '/inheritance:r', '/grant:r',
    '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-19:(OI)(CI)M', '/Q']);
  if (fs.readdirSync(dir).length) run('icacls', [path.join(dir, '*'), '/reset', '/T', '/C', '/Q']);
}

// The installer runs these commands with no console, where writing to stdout
// can itself fail, so they report to a log file instead and never inherit stdio.
// Only configure creates the data folder; the other commands log only if it's there.
function installerLog(message, { create = true } = {}) {
  const line = `${new Date().toISOString()} ${message}\n`;
  try {
    if (!create && !fs.existsSync(DATA_DIR)) return;
    const dir = path.join(DATA_DIR, 'logs');
    fs.mkdirSync(dir, { recursive: true });
    fs.appendFileSync(path.join(dir, 'installer.log'), line);
  } catch {
    // e.g. the data folder is unusable: fall back to SYSTEM's temp folder
    try { fs.appendFileSync(path.join(require('os').tmpdir(), 'firewallcerts-agent-installer.log'), line); } catch { /* nowhere left */ }
  }
}

function run(cmd, args) {
  try {
    execFileSync(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
  } catch (err) {
    const out = `${err.stdout || ''}${err.stderr || ''}`.trim();
    throw new Error(`${cmd} ${args.join(' ')} failed (${err.status ?? err.code}): ${out || err.message}`);
  }
}

function installerCommand(name, fn, opts) {
  try {
    fn();
    installerLog(`${name}: ok`, opts);
  } catch (err) {
    installerLog(`${name} failed: ${err.stack || err.message}`, opts);
    process.exitCode = 1;
  }
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--insecure') out.insecure = true;
    else if (a.startsWith('--')) out[a.slice(2)] = argv[++i];
  }
  return out;
}

function configure(argv) {
  const args = parseArgs(argv);
  const current = readJson(CONFIG_FILE) || {};
  if (args.url) current.CONTROL_PLANE_URL = args.url;
  if (args.token) {
    // a new token means a fresh enrollment: drop any credentials from before
    current.ENROLL_TOKEN = args.token;
    fs.rmSync(current.AGENT_STATE_FILE || path.join(DATA_DIR, 'agent.json'), { force: true });
  }
  if (args.name) current.AGENT_NAME = args.name;
  if (args.insecure) current.CONTROL_PLANE_INSECURE = 'true';
  lockDownDataDir(path.dirname(CONFIG_FILE));
  writeJson(CONFIG_FILE, current);
}

// Upgrading from the CertPortal-named agent: the old MSI is removed first
// (keeping its data), then this moves its credentials, firewall keys and
// config into the new folder so the agent stays connected with its firewalls.
function migrateLegacy() {
  if (!LEGACY_DATA_DIR || !fs.existsSync(LEGACY_DATA_DIR)) return;
  if (!fs.existsSync(path.join(DATA_DIR, 'agent.json'))) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    for (const name of ['agent.json', 'config.json', 'firewalls.json', 'keystore.key']) {
      const from = path.join(LEGACY_DATA_DIR, name);
      if (fs.existsSync(from)) fs.copyFileSync(from, path.join(DATA_DIR, name));
    }
    const cfg = readJson(CONFIG_FILE);
    if (cfg && LEGACY_CONTROL_PLANES.includes(String(cfg.CONTROL_PLANE_URL || '').replace(/\/+$/, ''))) {
      cfg.CONTROL_PLANE_URL = DEFAULT_CONTROL_PLANE;
      writeJson(CONFIG_FILE, cfg);
    }
    lockDownDataDir(DATA_DIR);
    installerLog(`migrate: moved data from ${LEGACY_DATA_DIR}`);
  }
  fs.rmSync(path.dirname(LEGACY_DATA_DIR), { recursive: true, force: true });
}

// Service recovery: restart 10s after any failure, including a clean exit with
// an error code (failureflag), which is how WinSW reports the agent dying.
function setRecovery() {
  if (!IS_WINDOWS) throw new Error('set-recovery is only used by the Windows installer');
  run('sc.exe', ['failure', 'FirewallCertsAgent', 'reset=', '86400', 'actions=', 'restart/10000/restart/10000/restart/10000']);
  run('sc.exe', ['failureflag', 'FirewallCertsAgent', '1']);
}

// uninstall: remove the config, credentials and logs
function purge() {
  if (!IS_WINDOWS) throw new Error('purge is only used by the Windows uninstaller');
  fs.rmSync(DATA_DIR, { recursive: true, force: true });
}

// Config file values fill in anything not set in the environment. They go into
// process.env because the shared PAN-OS modules read their settings from there.
function loadConfig() {
  const file = readJson(CONFIG_FILE) || {};
  for (const key of CONFIG_KEYS) {
    if (process.env[key] === undefined && file[key] !== undefined && file[key] !== '') {
      process.env[key] = String(file[key]);
    }
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function statusPort() {
  const v = String(process.env.AGENT_STATUS_PORT ?? '47801').toLowerCase();
  const port = parseInt(v, 10);
  return v === 'off' || !(port > 0) ? null : port;
}

async function printStatus() {
  loadConfig();
  const port = statusPort() || 47801;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/status.json`);
    console.log(JSON.stringify(await res.json(), null, 2));
  } catch (err) {
    console.error(`agent not reachable on 127.0.0.1:${port} (${err.message}) — is the service running?`);
    process.exit(1);
  }
}

function agent() {
  loadConfig();
  const normalizeUrl = (u) => String(u || '').trim().replace(/\/+$/, '');
  let CONTROL_PLANE = normalizeUrl(process.env.CONTROL_PLANE_URL || DEFAULT_CONTROL_PLANE);
  const STATE_FILE = process.env.AGENT_STATE_FILE || path.join(DATA_DIR, 'agent.json');

  const { executeOp } = require('../src/services/panos/ops');
  const { createStatus, startStatusServer } = require('./status');
  const { createSetup } = require('./setup');
  const { createKeystore } = require('./keystore');
  const keystore = createKeystore(path.dirname(STATE_FILE));
  const status = createStatus({ version: VERSION, controlPlane: CONTROL_PLANE, agentName: process.env.AGENT_NAME || null });
  const refreshCount = () => { try { status.set({ firewallCount: keystore.list().length }); } catch { /* unreadable store */ } };
  refreshCount();
  let bearer = null; // set once enrolled
  const port = statusPort();
  if (port) {
    const setup = createSetup({ port, actions: setupActions(), connect: connectActions() });
    startStatusServer(status, port, { setup, bind: process.env.AGENT_STATUS_BIND || '127.0.0.1' });
  }

  // With a status page, stay up on a fatal error so the page can say what went
  // wrong (and the service doesn't restart-loop on a bad token); otherwise exit.
  function fatal(message) {
    console.error(`[agent] ${message}`);
    if (!port) process.exit(1);
    status.set({ phase: 'stopped' });
    status.error(message);
    setInterval(() => {}, 1 << 30);
  }

  // allow self-signed control-plane TLS when explicitly opted in
  if (String(process.env.CONTROL_PLANE_INSECURE).toLowerCase() === 'true') {
    https.globalAgent.options.rejectUnauthorized = false;
  }

  async function api(pathname, { method = 'GET', body, auth, timeoutMs = 30000 } = {}) {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(CONTROL_PLANE + pathname, {
        method,
        headers: {
          'content-type': 'application/json',
          ...(auth ? { authorization: `Bearer ${auth}` } : {}),
          'x-agent-version': VERSION,
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      return res;
    } finally { clearTimeout(t); }
  }

  // --- firewall setup (local page) ------------------------------------------

  async function portal(pathname, opts = {}) {
    if (!bearer) throw new Error('The agent is not connected to FirewallCerts yet. Check the status page and try again.');
    let res;
    try {
      res = await api(pathname, { ...opts, auth: bearer });
    } catch (err) {
      throw new Error(`Can't reach FirewallCerts: ${err.cause?.message || err.message}`);
    }
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || `FirewallCerts returned HTTP ${res.status}`);
    return body;
  }

  const normalizeMgmt = (a) => String(a || '').trim().replace(/^\w+:\/\//i, '').replace(/\/+$/, '');

  // keygen + a read-only check, both over the LAN; the password goes nowhere else
  async function connect({ mgmtAddress, username, password, verifyTls }) {
    if (!mgmtAddress || !/^[a-zA-Z0-9.:\-\[\]]+$/.test(mgmtAddress)) throw new Error('Enter the management address as a host name or IP (optionally host:port).');
    if (!username || !password) throw new Error('Enter the admin username and password.');
    let key;
    try {
      ({ key } = await executeOp({ op: 'keygen', mgmtAddress, verifyTls, params: { username, password } }));
    } catch (err) {
      throw new Error(`Couldn't sign in to ${mgmtAddress}: ${err.message}`);
    }
    const { info, ha } = await executeOp({ op: 'system_info', mgmtAddress, verifyTls, apiKey: key });
    return { key, info, ha };
  }

  const summary = (info) => `${info.hostname} (${info.model || 'PAN-OS'} ${info.swVersion}, S/N ${info.serial})`;

  function setupActions() {
    return {
      async listFirewalls() {
        const { firewalls } = await portal('/api/agent/firewalls');
        // the portal is the source of truth: drop keys for firewalls deleted there
        const ids = new Set(firewalls.map((f) => f.id));
        for (const local of keystore.list()) if (!ids.has(local.id)) keystore.remove(local.id);
        refreshCount();
        return firewalls.map((f) => ({ ...f, hasKey: keystore.has(f.id) }));
      },

      async addFirewall({ name, mgmtAddress, username, password, verifyTls }) {
        name = String(name || '').trim();
        mgmtAddress = normalizeMgmt(mgmtAddress);
        if (!name) throw new Error('Enter a name for the firewall.');
        await portal('/api/agent/firewalls/check', { method: 'POST', body: { name, mgmtAddress } });
        const { key, info, ha } = await connect({ mgmtAddress, username, password, verifyTls });
        const fw = await portal('/api/agent/firewalls', {
          method: 'POST',
          body: {
            name, mgmtAddress, verifyTls, apiUsername: username,
            hostname: info.hostname, serial: info.serial, model: info.model, swVersion: info.swVersion,
            haPeerAddress: ha && ha.enabled ? ha.peerAddress || null : null,
          },
        });
        keystore.put(fw.id, { apiKey: key, name: fw.name, mgmtAddress, apiUsername: username });
        refreshCount();
        console.log(`[agent] firewall ${fw.name} (${fw.id}) ${fw.reattached ? 'reconnected' : 'added'}; key stored locally`);
        return { ...fw, summary: summary(info) };
      },

      async updateLogin(firewallId, { username, password }) {
        const { firewalls } = await portal('/api/agent/firewalls');
        const fw = firewalls.find((f) => f.id === firewallId);
        if (!fw) throw new Error('That firewall is no longer assigned to this agent.');
        const { key, info } = await connect({ mgmtAddress: fw.mgmt_address, username, password, verifyTls: fw.verify_tls });
        keystore.put(fw.id, { apiKey: key, name: fw.name, mgmtAddress: fw.mgmt_address, apiUsername: username });
        await portal(`/api/agent/firewalls/${fw.id}/connected`, {
          method: 'POST',
          body: { apiUsername: username, hostname: info.hostname, serial: info.serial, swVersion: info.swVersion },
        });
        refreshCount();
        console.log(`[agent] firewall ${fw.name} (${fw.id}) login updated; key stored locally`);
        return { name: fw.name, summary: summary(info) };
      },
    };
  }

  // --- jobs ------------------------------------------------------------------

  /**
   * Run a job. Firewall jobs carry the firewall id; the API key comes from the
   * local keystore. A portal that still holds a key from before keys moved to
   * agents sends it once: the agent keeps it and reports keyStored so the
   * portal can delete its copy.
   */
  async function runJob(job) {
    const p = job.payload || {};
    if (job.op === 'forget') {
      if (p.firewallId) keystore.remove(p.firewallId);
      refreshCount();
      return { forgotten: true };
    }
    let apiKey = null;
    if (p.firewallId) {
      apiKey = keystore.getKey(p.firewallId);
      if (!apiKey && p.apiKey) {
        keystore.put(p.firewallId, { apiKey: p.apiKey, name: p.firewallName, mgmtAddress: p.mgmtAddress, apiUsername: p.apiUsername });
        apiKey = p.apiKey;
        refreshCount();
        console.log(`[agent] took over the API key for firewall ${p.firewallName || p.firewallId}`);
      }
      if (!apiKey) {
        throw new Error(`This agent has no API key for ${p.firewallName || 'this firewall'}. `
          + 'Open the agent\'s firewall page on the machine running it and enter the admin login.');
      }
    } else {
      apiKey = p.apiKey || null;
    }
    const result = await executeOp({ ...p, apiKey });
    return p.firewallId ? { ...result, keyStored: keystore.has(p.firewallId) } : result;
  }

  // --- enrollment -------------------------------------------------------------

  let enrollWaiter = null;   // resolves with creds when a token is entered on /connect
  let needsReason = null;

  function saveControlPlane(url) {
    const file = readJson(CONFIG_FILE) || {};
    file.CONTROL_PLANE_URL = url;
    delete file.ENROLL_TOKEN;
    try { writeJson(CONFIG_FILE, file); } catch (err) { console.warn(`[agent] could not update ${CONFIG_FILE}: ${err.message}`); }
  }

  /** One enrollment attempt. Throws a readable error; err.retry marks network/5xx problems. */
  async function enrollOnce(url, token) {
    let res;
    const prev = CONTROL_PLANE;
    CONTROL_PLANE = url;
    try {
      res = await api('/api/agent/enroll', { method: 'POST', body: { token, version: VERSION } });
    } catch (err) {
      CONTROL_PLANE = prev;
      throw Object.assign(new Error(`Can't reach the portal at ${url}: ${err.cause?.message || err.message}`), { retry: true });
    }
    if (res.ok) {
      const creds = await res.json(); // { agentId, agentSecret }
      fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true });
      writeJson(STATE_FILE, creds);
      saveControlPlane(url);
      status.set({ controlPlane: url });
      console.log(`[agent] enrolled as ${creds.agentId} with ${url}`);
      return creds;
    }
    CONTROL_PLANE = prev;
    if (res.status < 500) {
      throw new Error('The portal rejected that enrollment token: it may be mistyped or already used. '
        + 'In the portal, choose Reinstall on the agent to get a new one.');
    }
    throw Object.assign(new Error(`The portal returned HTTP ${res.status}; try again shortly.`), { retry: true });
  }

  // Unattended installs may supply ENROLL_TOKEN; network errors are retried
  // because the machine may boot before its network is up.
  async function enrollFromEnv(token) {
    status.set({ phase: 'enrolling' });
    let backoff = 1000;
    for (;;) {
      try {
        return await enrollOnce(CONTROL_PLANE, token);
      } catch (err) {
        if (!err.retry) throw err;
        console.error(`[agent] enrollment: ${err.message}; retrying in ${Math.round(backoff / 1000)}s`);
        status.error(err.message);
        await sleep(backoff);
        backoff = Math.min(backoff * 2, 30000);
      }
    }
  }

  // Wait for someone to enter a token on the local page.
  function waitForToken(reason) {
    needsReason = reason || null;
    status.set({ phase: 'needs_enrollment' });
    if (reason) status.error(reason);
    console.log(`[agent] waiting for an enrollment token on http://127.0.0.1:${port}/connect${reason ? ` (${reason})` : ''}`);
    return new Promise((resolve) => { enrollWaiter = resolve; });
  }

  function connectActions() {
    return {
      state: () => ({ connected: !!bearer, controlPlane: CONTROL_PLANE, reason: needsReason }),
      async enroll({ url, token }) {
        url = normalizeUrl(url);
        token = String(token || '').trim();
        if (!/^https?:\/\/[^\s/]+/i.test(url)) throw new Error('Enter the portal address, e.g. https://firewallcerts.com');
        if (!token) throw new Error('Enter the enrollment token.');
        status.set({ phase: 'enrolling' });
        let creds;
        try {
          creds = await enrollOnce(url, token);
        } catch (err) {
          status.set({ phase: bearer ? 'running' : 'needs_enrollment' });
          throw err;
        }
        bearer = `${creds.agentId}.${creds.agentSecret}`;
        needsReason = null;
        status.set({ phase: 'running', agentId: creds.agentId, lastError: null });
        if (enrollWaiter) { const w = enrollWaiter; enrollWaiter = null; w(creds); }
        return creds;
      },
    };
  }

  async function runOnce() {
    // long-poll for a job
    if (!bearer) { await sleep(1000); return; }  // being re-enrolled from the page
    let res;
    try {
      res = await api('/api/agent/jobs', { auth: bearer, timeoutMs: 35000 });
    } catch (err) {
      if (err.name === 'AbortError') return; // poll window elapsed; loop again
      throw err;
    }
    if (res.status === 401) throw Object.assign(new Error('unauthorized'), { reauth: true });
    if (!res.ok && res.status !== 204) throw new Error(`poll failed: HTTP ${res.status}`);
    status.contact();
    if (res.status === 204) return;                // idle

    const { job } = await res.json();
    console.log(`[agent] job ${job.id} op=${job.op}`);
    let outcome;
    try {
      const result = await runJob(job);
      outcome = { status: 'done', result };
    } catch (err) {
      outcome = { status: 'failed', error: err.message };
      console.warn(`[agent] job ${job.id} failed: ${err.message}`);
    }
    status.job(job, outcome);
    await api(`/api/agent/jobs/${job.id}/result`, { method: 'POST', auth: bearer, body: outcome });
  }

  async function obtainCreds(reason) {
    if (!reason && process.env.ENROLL_TOKEN) {
      try {
        return await enrollFromEnv(process.env.ENROLL_TOKEN);
      } catch (err) {
        if (!port) throw err;
        return waitForToken(err.message);
      }
    }
    if (!port) throw new Error(reason || 'not enrolled: set ENROLL_TOKEN or enable the status page (AGENT_STATUS_PORT) to enter a token');
    return waitForToken(reason);
  }

  async function main() {
    let creds = readJson(STATE_FILE);
    if (!creds) creds = await obtainCreds();
    bearer = `${creds.agentId}.${creds.agentSecret}`;
    status.set({ phase: 'running', agentId: creds.agentId });
    console.log(`[agent] agent ${VERSION} → ${CONTROL_PLANE} (agent ${creds.agentId})`);

    let backoff = 1000;
    for (;;) {
      try {
        await runOnce();
        backoff = 1000; // reset on success
      } catch (err) {
        if (err.reauth) {
          // deleted in the portal, or reinstalled elsewhere with a new token
          bearer = null;
          creds = await obtainCreds('The portal no longer accepts this agent\'s credentials (it was deleted, or reconnected on another machine). Enter a new enrollment token to reconnect.');
          bearer = `${creds.agentId}.${creds.agentSecret}`;
          status.set({ phase: 'running', agentId: creds.agentId });
          continue;
        }
        console.error(`[agent] ${err.message}; retrying in ${Math.round(backoff / 1000)}s`);
        status.error(err.cause?.message ? `can't reach the portal: ${err.cause.message}` : err.message);
        await sleep(backoff);
        backoff = Math.min(backoff * 2, 30000);
      }
    }
  }

  main().catch((err) => fatal(err.message));
}

const [cmd, ...rest] = process.argv.slice(2);
if (cmd === '--version' || cmd === 'version') console.log(VERSION);
else if (cmd === 'configure') installerCommand('configure', () => configure(rest));
else if (cmd === 'purge') purge(); // logging here would recreate the folder it just removed
else if (cmd === 'migrate') installerCommand('migrate', migrateLegacy)
else if (cmd === 'set-recovery') installerCommand('set-recovery', setRecovery, { create: false });
else if (cmd === 'status') printStatus();
else agent();
