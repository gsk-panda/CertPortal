# FirewallCerts

Multi-tenant automation of the SSL/TLS certificate lifecycle for Palo Alto
Networks firewalls, built for the 47-day-certificate era (CA/B Forum SC-081).
Let's Encrypt (DNS-01 only) → automatic renewal → PAN-OS keypair import →
commit → post-deploy TLS validation. Zero manual steps after onboarding.

## How it fits together

```mermaid
flowchart LR
  subgraph cloud["FirewallCerts (cloud or on-prem host)"]
    portal["Portal app<br/>web UI · scheduler · job queue"]
    db[("Postgres<br/>certs · domains · audit")]
    portal --- db
  end
  subgraph lan["Customer network"]
    agent["FirewallCerts agent<br/>Windows service or Docker<br/>holds firewall API keys"]
    fw["PAN-OS firewall<br/>management API"]
    admin(["Admin on the agent's machine"])
  end
  le["Let's Encrypt<br/>(ACME)"]
  dns["DNS provider API<br/>or CNAME delegation"]
  users(["Portal users<br/>browser + 2FA"])

  users -- "HTTPS" --> portal
  agent -- "outbound HTTPS only:<br/>enroll · long-poll jobs · results" --> portal
  agent -- "LAN: keygen · import · commit" --> fw
  admin -- "127.0.0.1:47801<br/>add firewall" --> agent
  portal -- "issue / renew" --> le
  portal -- "DNS-01 TXT records" --> dns
```

- **The portal never connects to a firewall.** Every firewall is reached
  through an agent inside its network, which opens every connection itself:
  nothing inbound to the customer network or the firewall.
- **Firewall API keys stay on the agent.** Firewalls are added on the agent's
  local page; it creates the key over the LAN and keeps it. The portal stores
  only the firewall's name, address and serial.
- **The portal handles the certificate side**: ACME orders, DNS-01 records,
  renewal scheduling, and the encrypted private keys it sends to the agent for
  each deployment.

A renewal, end to end:

```mermaid
sequenceDiagram
  autonumber
  participant S as Portal scheduler
  participant LE as Let's Encrypt
  participant D as DNS provider
  participant A as Agent (LAN)
  participant F as Firewall
  S->>LE: new order (66% of lifetime elapsed)
  LE-->>S: DNS-01 challenge
  S->>D: create _acme-challenge TXT
  S->>LE: validate, finalize (new key + CSR)
  LE-->>S: certificate + chain
  S->>A: deploy job (cert + encrypted key, firewall id)
  A->>F: import keypair as firewallcerts-fqdn, using its own API key
  A->>F: commit, poll job
  A->>F: TLS connect to the validation endpoint, compare serial
  A-->>S: result (commit job, validation ok)
  S->>S: record deployment, notify on failure
```

## Quick start (docker compose)

```bash
cp .env.example .env
# generate secrets
node -e "console.log('MASTER_KEK='+require('crypto').randomBytes(32).toString('base64'))"
node -e "console.log('SESSION_SECRET='+require('crypto').randomBytes(24).toString('hex'))"
# edit .env: MASTER_KEK, SESSION_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD

docker compose up -d --build
# → http://localhost:3000  (migrations run automatically; platform admin seeded from env)
```

Sign in with `ADMIN_EMAIL` / `ADMIN_PASSWORD` (you'll be asked to set up 2FA),
create an organization, open it, and onboard: DNS provider → domain (verify
ownership) → agent (install it in the network) → firewall (added on the agent's
page) → certificate.

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | HTTP listen port |
| `BASE_URL` | `http://localhost:3000` | Absolute URL used in emails |
| `DATABASE_URL` | — | Postgres connection string |
| `MASTER_KEK` | — (required) | 32 bytes base64; encrypts all secrets at rest |
| `MASTER_KEK_PREVIOUS` | — | Old KEK, set only during rotation |
| `SESSION_SECRET` | — (required) | Session cookie signing |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | — | Platform admin seeded on first boot |
| `ACME_DIRECTORY` | `staging` | `staging` \| `production` \| raw URL |
| `ACME_DIRECTORY_URL` | — | Overrides the above (Pebble in tests) |
| `ACME_INSECURE` | `false` | Skip ACME TLS verification (**Pebble only**) |
| `ACME_DNS_ZONE` | `acme.firewallcerts.example` | CNAME-delegation validation zone |
| `ACME_DNS_PUBLIC_IP` | `192.0.2.1` | A record for `ns1.<zone>` |
| `ACME_DNS_PORT` | `0` (off) | UDP port of the built-in DNS responder |
| `VERIFY_DNS_SERVER` | — | Override resolver for TXT checks (tests) |
| `MOCK_PANOS` / `MOCK_PANOS_PORT` | `false` / `9443` | Embedded fake PAN-OS API |
| `RENEWAL_CRON` | `0 * * * *` | Renewal sweep schedule |
| `RENEWAL_DEFAULT_PERCENT` | `66` | Default renewal threshold (also per-org) |
| `DOMAIN_REVERIFY_DAYS` | `90` | Ownership re-verification interval |
| `SMTP_HOST/PORT/USER/PASS/FROM` | — | Global fallback mail transport |
| `COOKIE_SECURE` | `true` in example | Secure flag on session cookie |
| `REQUIRE_MFA` | `true` | Every user must enroll TOTP 2FA before using the portal |
| `AGENT_MSI_URL` | latest GitHub release | Download link for the Windows agent shown on the Firewalls page |
| `BILLING_ENABLED` / `SIGNUP_ENABLED` | `false` / `false` | SaaS billing and public self-signup (see `.env.example`) |
| `DISABLE_SCHEDULER` | `false` | Turn off cron (tests) |

## Switching Let's Encrypt staging → production

Everything defaults to the **staging** directory (untrusted test certs, high
rate limits). When onboarding is proven:

1. Set `ACME_DIRECTORY=production` and restart.
2. Existing certs renew on their normal schedule against production (a new
   ACME account per org is registered automatically for the new directory);
   use **Renew now** on a cert to switch it immediately.
3. Watch the rate-limit warnings in the certificate wizard (50 certs /
   registered domain / week; 5 duplicates / week).

## Network placement

**The portal** must reach:
- **Outbound 443** to the ACME directory (`acme-v02.api.letsencrypt.org` /
  staging equivalent) and to DNS provider APIs (Cloudflare/AWS/Azure/GoDaddy).
- **Outbound 53** for authoritative DNS lookups (ownership verification and
  propagation checks query the domains' own nameservers directly).
- If CNAME delegation is used, **inbound UDP 53** to the validation zone
  responder (see below).
- Inbound 443 from its users and agents. It needs **no route to any firewall**.

**Each agent** (in the customer network) must reach:
- **Outbound 443** to the portal (`CONTROL_PLANE_URL`), directly or via
  `HTTPS_PROXY`.
- **The firewall management interface** (HTTPS, usually 443) over the LAN. If
  the management interface has a *permitted IP* list, it must include the
  agent's machine (not the portal).
- **The post-deploy validation endpoint** you configure (e.g.
  `vpn.client.com:443`): the agent opens the TLS connection from inside the
  LAN after each commit.

Nothing needs to be opened inbound to the customer network.

## PAN-OS admin account for FirewallCerts

**Importing a certificate keypair (certificate + private key) via the XML API
requires the Superuser role.** PAN-OS deliberately gates private-key import
behind Superuser; there is no narrower admin-role privilege that permits it —
a custom role can authenticate, run operational requests, and commit, but the
keypair import step fails with *"You need superuser privileges to do that."*

Recommended setup:

- Create a **dedicated** administrator (Device → Administrators) with
  **Role = Superuser**, used only by FirewallCerts. Do not reuse an interactive
  admin login. Enter its username/password once on the agent's local firewall
  page — the agent calls `type=keygen` over the LAN and keeps the API key on
  its own machine; neither the key nor the password reaches FirewallCerts.
- The key stays inside the customer network and every action is in the audit
  log, so a dedicated automation Superuser is the standard trade-off for cert
  automation.
- Commit scope: if other admins work on the box, enable **partial commit
  scoped to the API user** on the firewall entry in FirewallCerts so only its own
  changes are committed.

Diagnosing role errors:

| Symptom in FirewallCerts | Cause | Fix |
|---|---|---|
| Test: *"not authorized for user role"* | Role lacks XML API Operational Requests | Grant it, or use Superuser |
| Deploy: *"You need superuser privileges to do that"* | Account is not a Superuser | Set the account's role to Superuser and commit |
| Test/Deploy: *"Invalid Credential"* | Wrong/mangled API key, or key from a different device | **Update login** on the agent's firewall page |

## CNAME delegation zone setup (acme-dns pattern)

For clients who will not hand over DNS API credentials: they create **one**
permanent CNAME per domain and never touch DNS again.

1. Pick a zone you control, e.g. `acme.firewallcerts.example`, and set
   `ACME_DNS_ZONE=acme.firewallcerts.example`, `ACME_DNS_PORT=5353`,
   `ACME_DNS_PUBLIC_IP=<public IP of this app>`.
2. Publish (in the `firewallcerts.example` zone at your DNS host):
   ```
   acme.firewallcerts.example.      NS   ns1.acme.firewallcerts.example.
   ns1.acme.firewallcerts.example.  A    <public IP of this app>
   ```
3. Expose UDP 53 → the app's `ACME_DNS_PORT` (compose: uncomment the
   `53:5353/udp` port mapping; systemd: `AmbientCapabilities=CAP_NET_BIND_SERVICE`
   and `ACME_DNS_PORT=53`).
4. In FirewallCerts the client adds a DNS provider of type **CNAME delegation**,
   registers the domain, and creates the CNAME shown on the domain page:
   ```
   _acme-challenge.vpn.client.com.  CNAME  <uuid>.acme.firewallcerts.example.
   ```
   The **Check CNAME** button validates it. All future TXT validations happen
   inside the platform zone.

Alternative: run [acme-dns](https://github.com/joohoi/acme-dns) and point the
delegation there; the built-in responder simply removes that dependency.

## Rotating MASTER_KEK

1. Generate a new key: `node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"`
2. Set `MASTER_KEK=<new>` and `MASTER_KEK_PREVIOUS=<old>`; restart the app
   (decryption transparently falls back to the previous KEK).
3. Run `node scripts/rotate-kek.js` — re-wraps every stored secret's DEK under
   the new KEK (cheap; bulk data untouched).
4. Remove `MASTER_KEK_PREVIOUS`, restart. Store the old key offline until
   backups made under it have aged out.

## Backup & restore

- **Postgres is the only state.** `pg_dump certportal` on a schedule; restore
  with `pg_restore`/`psql` into a fresh database, then start the app (migrations
  are idempotent).
- A database backup is only useful together with the `MASTER_KEK` in use when
  it was taken — store the KEK in a secret manager, separately from the dumps.
- Private keys, DNS credentials, TOTP seeds and ACME account keys are all
  encrypted in the dump; everything else is plaintext. Firewall API keys are
  not in it: they live on the agents.
- The `session` table can be excluded (`--exclude-table-data session`).

## Mock mode & tests

```bash
# unit tests (needs the compose db running)
docker compose up -d db
npm test

# full E2E: Pebble (local ACME CA) + challtestsrv (DNS) + mock PAN-OS
docker compose --profile test up -d db pebble challtestsrv
npm run test:e2e     # prints PASS/FAIL per stage
```

No Docker? The same stack runs natively: Postgres on `localhost:5432`
(user/pass/db `certportal`), plus the official Windows/Linux release binaries of
[pebble](https://github.com/letsencrypt/pebble/releases):

```bash
pebble-challtestsrv -dnsserver :8053 -http01 "" -https01 "" -tlsalpn01 "" -doh "" -management :8055
PEBBLE_VA_NOSLEEP=1 pebble -config <config with local cert paths> -dnsserver 127.0.0.1:8053 -strict=false
npm run test:e2e
```

`MOCK_PANOS=true` on a normal run starts the embedded fake PAN-OS XML API
(https on `MOCK_PANOS_PORT`, fake GP portal TLS on port+1) so the whole
lifecycle can be demonstrated with no hardware: create an agent, run it on the
same machine (`node agent/index.js` with `CONTROL_PLANE_URL` and the
enrollment token), then on `http://127.0.0.1:47801/firewalls` add the firewall
as `localhost:9443` with any username/password except `wrong` (verify TLS off),
and use `localhost:9444` as the post-deploy validation endpoint.

## Internal (on-prem) deployment

To run FirewallCerts entirely inside your network — no external site with API
access, no inbound connections — use the internal kit in
[`deploy/internal/`](deploy/internal/README.md). It runs the portal and an
agent side by side on one host: the agent reaches the firewall over the LAN and
keeps its API key, the app makes only outbound 443/53 connections (Let's
Encrypt + DNS API), and the portal is served over HTTPS from Caddy's internal
CA. Set `FIREWALL_CA_BUNDLE` on the agent to authenticate the firewall's
management certificate.

## RHEL 9 / systemd (no Docker)

See `deploy/firewallcerts.service` — install Node 22 + PostgreSQL 15/16, create
the `certportal` user, `npm ci --omit=dev`, fill `.env`, enable the unit. Run
an agent (Docker image or `node agent/index.js` as its own service) wherever it
can reach the firewalls.

## Hosted deployment (AWS)

`deploy/aws/` holds the single-instance setup used for
`app.firewallcerts.com`: Caddy + app + Postgres in Docker on EC2, secrets in
SSM Parameter Store. Update with `sudo /opt/certportal/deploy/aws/deploy.sh`
(backs up the database, deploys `origin/main`, renders `.env` from Parameter
Store, waits for the health check and rolls back automatically on failure).
Nightly database dumps go to S3 (`certportal-backup.timer`).

## Architecture notes

- DNS-01 is mandatory (GP portals can't serve HTTP-01; wildcards need DNS-01).
- Renewal threshold defaults to 66% of lifetime (≈ day 31 for 47-day certs);
  configurable per organization.
- PAN-OS deployments overwrite a fixed certificate object name
  (`firewallcerts-<fqdn>`) so SSL/TLS Service Profiles never need editing on
  renewal. If an overwrite is ever rejected, fall back to versioned names +
  a `config action=set` of `<certificate>` on the profile (the client library
  already exposes `setSslTlsProfileCert`).
- See `DECISIONS.md` for every default and trade-off.
