'use strict';

/**
 * Local firewall setup page: http://127.0.0.1:<port>/firewalls
 *
 * This is where a customer adds a firewall. They type its address and a
 * PAN-OS admin login; the agent generates the API key on the LAN, checks it,
 * registers the firewall with FirewallCerts (name, address, serial — never the
 * key or password) and keeps the key in its local keystore. The password is
 * used for that one request and is not stored anywhere.
 *
 * The page is served only on loopback. Because it changes things, every POST
 * must carry this process's random form token and come from the page's own
 * origin, so other websites open in the same browser can't submit to it.
 */

const crypto = require('crypto');
const { STYLES, esc } = require('./ui');

const MAX_BODY = 16 * 1024;

function createSetup({ actions, port, connect }) {
  const formToken = crypto.randomBytes(24).toString('base64url');
  const allowedOrigins = new Set([`http://127.0.0.1:${port}`, `http://localhost:${port}`, `http://[::1]:${port}`]);
  // A form post from this page carries our own Origin. Some browsers send
  // "Origin: null" instead (privacy settings, older referrer policies); then
  // Sec-Fetch-Site, which pages can't set, says whether it came from this site.
  const sameOrigin = (req) => {
    const origin = String(req.headers.origin || '').toLowerCase();
    if (allowedOrigins.has(origin)) return true;
    return (origin === '' || origin === 'null') && req.headers['sec-fetch-site'] === 'same-origin';
  };
  let flash = null; // one local user; a single pending message is enough

  function readForm(req) {
    return new Promise((resolve, reject) => {
      let size = 0;
      const chunks = [];
      req.on('data', (c) => {
        size += c.length;
        if (size > MAX_BODY) { reject(new Error('form too large')); req.destroy(); return; }
        chunks.push(c);
      });
      req.on('end', () => resolve(Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString('utf8')))));
      req.on('error', reject);
    });
  }

  function tokenOk(given) {
    const a = Buffer.from(String(given || ''));
    const b = Buffer.from(formToken);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  function redirect(res, headers, to = '/firewalls') {
    res.writeHead(303, { ...headers, location: to });
    res.end();
  }

  function page(view) {
    const msg = flash ? `<div class="flash ${flash.type}">${esc(flash.message)}</div>` : '';
    flash = null;
    const tokenField = `<input type="hidden" name="token" value="${formToken}">`;

    let list;
    if (view.error) {
      list = `<p class="dim">${esc(view.error)}</p>`;
    } else if (!view.firewalls.length) {
      list = '<p class="dim">No firewalls yet. Add your first one below.</p>';
    } else {
      list = view.firewalls.map((f) => `
        <details class="fw">
          <summary>
            <span><strong>${esc(f.name)}</strong> <span class="mono dim">${esc(f.mgmt_address)}</span></span>
            <span class="badge ${f.hasKey ? (f.status === 'ok' ? 'ok' : 'warn') : 'bad'}">${f.hasKey ? esc(f.status) : 'login needed'}</span>
          </summary>
          <p class="dim">${f.hasKey
            ? `Key stored on this machine${f.api_username ? ` for admin <span class="mono">${esc(f.api_username)}</span>` : ''}. Re-enter the login if the admin's password or account changed.`
            : 'This agent has no API key for this firewall yet. Enter its admin login to connect it.'}</p>
          <form method="post" action="/firewalls/${esc(f.id)}/login" class="stack">
            ${tokenField}
            <div class="row">
              <label>Admin username <input name="username" required autocomplete="off" value="${esc(f.api_username || '')}"></label>
              <label>Password <input name="password" type="password" required autocomplete="new-password"></label>
            </div>
            <button type="submit">Update login</button>
          </form>
        </details>`).join('');
    }

    return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FirewallCerts Agent — Firewalls</title>
<style>${STYLES}</style></head>
<body><main>
  <p><a href="/">← Agent status</a></p>
  ${msg}
  <div class="card">
    <h1>FIREWALLS ON THIS AGENT</h1>
    ${list}
  </div>

  <div class="card">
    <h1>ADD A FIREWALL</h1>
    <p class="dim">Use a dedicated PAN-OS admin with the <strong>Superuser</strong> role (needed to import certificates with
    their private keys). The agent generates an API key from this login and keeps it on this machine; the password is used
    once and isn't saved. Neither is sent to FirewallCerts.</p>
    <form method="post" action="/firewalls" class="stack">
      ${tokenField}
      <label>Name <input name="name" required maxlength="80" placeholder="e.g. HQ firewall"></label>
      <label>Management address <input name="mgmt_address" required maxlength="255" placeholder="192.168.1.1 or fw01.corp.local"></label>
      <div class="row">
        <label>Admin username <input name="username" required autocomplete="off"></label>
        <label>Password <input name="password" type="password" required autocomplete="new-password"></label>
      </div>
      <label class="check"><input type="checkbox" name="verify_tls"> <span>Verify the firewall's management certificate
        <span class="dim">(leave off if it uses the default self-signed certificate)</span></span></label>
      <button type="submit">Add firewall</button>
    </form>
  </div>
  <footer>Shown only on this machine.</footer>
</main></body></html>`;
  }

  function connectPage() {
    const msg = flash ? `<div class="flash ${flash.type}">${esc(flash.message)}</div>` : '';
    flash = null;
    const st = connect.state();
    const head = st.connected
      ? `<p>This agent is connected to <span class="mono">${esc(st.controlPlane)}</span>. Use this form only if you were given a
         <strong>new</strong> enrollment token, for example after reinstalling.</p>`
      : `<p>${st.reason ? esc(st.reason) + ' ' : ''}In the portal, go to <strong>Agents</strong>, add an agent (or choose
         <strong>Reinstall</strong> on an existing one), and copy the enrollment token it shows.</p>`;
    return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent — Connect</title>
<style>${STYLES}</style></head>
<body><main>
  <p><a href="/">← Agent status</a></p>
  ${msg}
  <div class="card">
    <h1>CONNECT THIS AGENT</h1>
    ${head}
    <form method="post" action="/connect" class="stack">
      <input type="hidden" name="token" value="${formToken}">
      <label>Portal address <input name="url" required maxlength="255" value="${esc(st.controlPlane)}"></label>
      <label>Enrollment token <input name="enroll_token" required maxlength="200" autocomplete="off" spellcheck="false" class="mono"></label>
      <button type="submit">${st.connected ? 'Reconnect' : 'Connect'}</button>
    </form>
  </div>
  <footer>Shown only on this machine. The token works once.</footer>
</main></body></html>`;
  }

  async function handleConnect(req, res, headers) {
    if (req.method === 'GET') {
      res.writeHead(200, { ...headers, 'content-type': 'text/html; charset=utf-8' });
      res.end(connectPage());
      return true;
    }
    if (req.method !== 'POST') { res.writeHead(405, headers); res.end(); return true; }
    if (!sameOrigin(req)) { res.writeHead(403, headers); res.end('cross-origin request refused'); return true; }
    let form;
    try { form = await readForm(req); } catch { res.writeHead(413, headers); res.end(); return true; }
    if (!tokenOk(form.token)) { res.writeHead(403, headers); res.end('form expired; reload the page'); return true; }
    try {
      await connect.enroll({ url: form.url, token: form.enroll_token });
      flash = { type: 'ok', message: 'Connected. You can now add firewalls.' };
      redirect(res, headers, '/firewalls');
    } catch (err) {
      flash = { type: 'bad', message: err.message };
      redirect(res, headers, '/connect');
    }
    return true;
  }

  /** Handle /firewalls and /connect routes. Returns false when the URL isn't ours. */
  async function handle(req, res, headers) {
    const url = new URL(req.url, 'http://local');
    if (/^\/connect\/?$/.test(url.pathname)) return handleConnect(req, res, headers);
    if (!connect.state().connected && req.method === 'GET') { redirect(res, headers, '/connect'); return true; }
    const m = url.pathname.match(/^\/firewalls(?:\/([0-9a-f-]{36})\/login)?\/?$/i);
    if (!m) return false;

    if (req.method === 'GET' && !m[1]) {
      let view;
      try { view = { firewalls: await actions.listFirewalls() }; } catch (err) { view = { error: err.message, firewalls: [] }; }
      res.writeHead(200, { ...headers, 'content-type': 'text/html; charset=utf-8' });
      res.end(page(view));
      return true;
    }
    if (req.method !== 'POST') { res.writeHead(405, headers); res.end(); return true; }

    // Only this page may submit: same origin + this process's token.
    if (!sameOrigin(req)) { res.writeHead(403, headers); res.end('cross-origin request refused'); return true; }
    let form;
    try { form = await readForm(req); } catch { res.writeHead(413, headers); res.end(); return true; }
    if (!tokenOk(form.token)) { res.writeHead(403, headers); res.end('form expired; reload the page'); return true; }

    try {
      if (m[1]) {
        const fw = await actions.updateLogin(m[1], { username: form.username, password: form.password });
        flash = { type: 'ok', message: `Updated the login for ${fw.name}. Connected: ${fw.summary}` };
      } else {
        const fw = await actions.addFirewall({
          name: form.name, mgmtAddress: form.mgmt_address, username: form.username, password: form.password,
          verifyTls: form.verify_tls === 'on',
        });
        flash = { type: 'ok', message: `${fw.reattached ? 'Reconnected' : 'Added'} ${fw.name}. Connected: ${fw.summary}. It now appears in FirewallCerts.` };
      }
    } catch (err) {
      flash = { type: 'bad', message: err.message };
    }
    redirect(res, headers);
    return true;
  }

  return { handle };
}

module.exports = { createSetup };
