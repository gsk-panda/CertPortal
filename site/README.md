# firewallcerts.com

The product website: one static page (`index.html`), screenshots in `img/`
and self-hosted IBM Plex fonts in `fonts/` (SIL Open Font License, `fonts/OFL.txt`).
Nothing is loaded from other sites.

Caddy serves this folder at `https://firewallcerts.com` (see
`deploy/aws/Caddyfile`); `www` redirects there. A deploy picks up changes.

- **Prices** are in the `.plans` block of `index.html`.
- **Screenshots** come from the demo data: seed a database with
  `scripts/demo-seed.js`, sign in as the demo client admin and capture at
  1360×860 with a device scale of 2, then save as WebP.
