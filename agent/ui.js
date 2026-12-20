'use strict';

/** Shared look for the agent's local pages (status and firewall setup). */

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const STYLES = `
  :root { --bg:#f6f7f9; --card:#fff; --text:#1c2230; --dim:#6b7280; --line:#e5e7eb; --ok:#15803d; --warn:#b45309; --bad:#b91c1c; --accent:#2563eb; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0f1115; --card:#181b22; --text:#e6e8ee; --dim:#9aa3b2; --line:#2a2f3a; --ok:#4ade80; --warn:#fbbf24; --bad:#f87171; --accent:#60a5fa; } }
  body { margin:0; background:var(--bg); color:var(--text); font:15px/1.5 system-ui, "Segoe UI", sans-serif; }
  main { max-width:640px; margin:40px auto; padding:0 16px; }
  a { color:var(--accent); }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:20px 24px; margin-bottom:16px; }
  h1 { font-size:14px; font-weight:600; color:var(--dim); margin:0 0 12px; letter-spacing:.02em; }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:8px 0; border-top:1px solid var(--line); vertical-align:top; }
  th { width:130px; color:var(--dim); font-weight:500; }
  .mono { font-family:ui-monospace, Consolas, monospace; font-size:13px; }
  .dim { color:var(--dim); font-size:13px; }
  footer { color:var(--dim); font-size:12px; margin-top:12px; }
  form.stack { display:flex; flex-direction:column; gap:10px; margin-top:8px; }
  .row { display:flex; gap:10px; } .row label { flex:1; }
  label { display:flex; flex-direction:column; gap:4px; font-size:13px; color:var(--dim); }
  label.check { flex-direction:row; align-items:flex-start; gap:8px; }
  input[type=text], input:not([type]), input[type=password] { font:inherit; color:var(--text); background:var(--bg); border:1px solid var(--line); border-radius:6px; padding:7px 9px; }
  button { font:inherit; font-weight:600; color:#fff; background:var(--accent); border:0; border-radius:6px; padding:8px 14px; cursor:pointer; align-self:flex-start; }
  .flash { border-radius:8px; padding:10px 14px; margin-bottom:16px; border:1px solid var(--line); background:var(--card); }
  .flash.ok { border-color:var(--ok); } .flash.bad { border-color:var(--bad); }
  details.fw { border-top:1px solid var(--line); padding:10px 0; }
  details.fw summary { cursor:pointer; display:flex; justify-content:space-between; gap:10px; list-style:none; }
  .badge { font-size:12px; font-weight:600; padding:1px 8px; border-radius:999px; border:1px solid currentColor; white-space:nowrap; }
  .badge.ok { color:var(--ok); } .badge.warn { color:var(--warn); } .badge.bad { color:var(--bad); }
`;

module.exports = { STYLES, esc };
