'use strict';

/**
 * Local status page for the agent: http://127.0.0.1:<port>/ (HTML, refreshes
 * itself) and /status.json, plus the firewall setup page at /firewalls
 * (setup.js). Bound to loopback; the status part is read-only and shows no
 * secrets. On Windows the MSI adds a Start menu shortcut to it.
 */

const http = require('http');
const { STYLES, esc } = require('./ui');

const CONNECTED_WITHIN_MS = 90 * 1000; // a long-poll returns at least every ~35s

function createStatus(info) {
  const state = {
    ...info,                 // version, controlPlane, agentName
    startedAt: new Date().toISOString(),
    phase: 'starting',       // starting | needs_enrollment | enrolling | running | stopped
    agentId: null,
    lastContactAt: null,     // last successful response from the portal
    lastError: null,
    lastErrorAt: null,
    jobsDone: 0,
    jobsFailed: 0,
    lastJob: null,
    firewallCount: null,     // firewalls whose API key this agent holds
  };

  return {
    set(fields) { Object.assign(state, fields); },
    contact() { state.lastContactAt = new Date().toISOString(); },
    error(message) { state.lastError = message; state.lastErrorAt = new Date().toISOString(); },
    job(job, outcome) {
      if (outcome.status === 'done') state.jobsDone++; else state.jobsFailed++;
      state.lastJob = { id: job.id, op: job.op, status: outcome.status, error: outcome.error || null, at: new Date().toISOString() };
    },
    snapshot() {
      const connected = !!state.lastContactAt
        && Date.now() - Date.parse(state.lastContactAt) < CONNECTED_WITHIN_MS;
      return { connected, ...state };
    },
  };
}

function ago(iso) {
  if (!iso) return 'never';
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  const rel = s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : `${Math.round(s / 3600)} h ago`;
  return `${rel} <span class="dim">(${esc(iso.replace('T', ' ').slice(0, 19))} UTC)</span>`;
}

function headline(s) {
  if (s.connected) return ['ok', 'Connected', 'The agent is talking to FirewallCerts and waiting for work.'];
  if (s.phase === 'needs_enrollment') return ['warn', 'Not connected yet', s.lastError || 'Enter the enrollment token from the portal to connect this agent.'];
  if (s.phase === 'enrolling') return ['warn', 'Enrolling', 'Registering this agent with FirewallCerts using the enrollment token.'];
  if (s.phase === 'starting') return ['warn', 'Starting', 'The agent is starting up.'];
  if (s.phase === 'stopped') return ['bad', 'Stopped', s.lastError || 'The agent has stopped.'];
  return ['bad', 'Not connected', s.lastError ? `Last error: ${s.lastError}` : 'The agent has not reached FirewallCerts yet.'];
}

function page(s) {
  const [tone, title, detail] = headline(s);
  const job = s.lastJob
    ? `${esc(s.lastJob.op)} — ${esc(s.lastJob.status)}${s.lastJob.error ? `: ${esc(s.lastJob.error)}` : ''}, ${ago(s.lastJob.at)}`
    : 'none yet';
  const rows = [
    ['Portal', `<span class="mono">${esc(s.controlPlane)}</span>`],
    ['Agent', `${esc(s.agentName || '—')} <span class="dim mono">${esc(s.agentId || '')}</span>`],
    ['Version', esc(s.version)],
    ['Last contact', ago(s.lastContactAt)],
    ['Jobs', `${s.jobsDone} done, ${s.jobsFailed} failed`],
    ['Last job', job],
    ['Last error', s.lastError ? `${esc(s.lastError)}, ${ago(s.lastErrorAt)}` : 'none'],
    ['Firewalls', s.firewallCount == null ? '—' : `${s.firewallCount} stored on this machine`],
    ['Running since', ago(s.startedAt)],
  ].map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join('');

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="5">
<title>FirewallCerts Agent — ${esc(title)}</title>
<style>${STYLES}
  .state { display:flex; align-items:center; gap:10px; font-size:22px; font-weight:650; }
  .dot { width:12px; height:12px; border-radius:50%; background:var(--${tone}); box-shadow:0 0 0 4px color-mix(in srgb, var(--${tone}) 20%, transparent); }
  .detail { color:var(--dim); margin:4px 0 16px 22px; }
  .setup { display:inline-block; margin-top:14px; font-weight:600; }
</style></head>
<body><main>
  <div class="card">
    <h1>FIREWALLCERTS AGENT</h1>
    <div class="state"><span class="dot"></span>${esc(title)}</div>
    <div class="detail">${esc(detail)}</div>
    <table>${rows}</table>
    ${s.phase === 'needs_enrollment'
      ? '<a class="setup" href="/connect">Connect this agent →</a>'
      : '<a class="setup" href="/firewalls">Add or manage firewalls →</a> &nbsp; <a class="dim" href="/connect">Use a new enrollment token</a>'}
  </div>
  <footer>Updates every 5 seconds. Shown only on this machine.</footer>
</main></body></html>`;
}

// Loopback only (AGENT_STATUS_BIND may widen it inside a container, where the
// host publishes it on its own loopback). The Host check stops a web page from
// reading this through DNS rebinding; the setup page adds its own protection
// for the forms that change things.
function startStatusServer(status, port, { setup = null, bind = '127.0.0.1' } = {}) {
  const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]);
  const server = http.createServer((req, res) => {
    const headers = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY' };
    if (!allowedHosts.has(String(req.headers.host).toLowerCase())) { res.writeHead(403, headers); return res.end(); }
    if (setup && /^\/(firewalls|connect)(\/|$|\?)/.test(req.url)) {
      return setup.handle(req, res, { ...headers, 'referrer-policy': 'no-referrer' }).then((handled) => {
        if (!handled) { res.writeHead(404, headers); res.end(); }
      }).catch((err) => {
        console.warn(`[agent] setup page: ${err.message}`);
        if (!res.headersSent) res.writeHead(500, headers);
        res.end();
      });
    }
    if (req.method !== 'GET') { res.writeHead(405, headers); return res.end(); }
    const s = status.snapshot();
    if (req.url === '/status.json') {
      res.writeHead(200, { ...headers, 'content-type': 'application/json' });
      return res.end(JSON.stringify(s, null, 2));
    }
    if (req.url === '/' || req.url.startsWith('/?')) {
      res.writeHead(200, { ...headers, 'content-type': 'text/html; charset=utf-8' });
      return res.end(page(s));
    }
    res.writeHead(404, headers); res.end();
  });
  server.on('error', (err) => console.warn(`[agent] status page unavailable on 127.0.0.1:${port}: ${err.message}`));
  server.listen(port, bind, () => console.log(`[agent] status page at http://127.0.0.1:${port}/`));
  // keeps the process alive while it waits for a token to be entered here
  return server;
}

module.exports = { createStatus, startStatusServer };
