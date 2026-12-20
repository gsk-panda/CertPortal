# FirewallCerts — internal (on-prem) deployment

Runs FirewallCerts entirely inside your network as a Docker container. Designed to
satisfy IT security: **no external site has API access, and no inbound
connections are required.**

## Security model

```mermaid
flowchart LR
  subgraph lan["Internal LAN"]
    subgraph host["Docker host"]
      caddy["Caddy :443<br/>internal CA"]
      app["FirewallCerts app :3000"]
      db[("Postgres")]
      agent["Agent<br/>firewall API keys"]
      caddy --> app
      app --- db
      agent -- "jobs (compose network)" --> app
    end
    users(["LAN users"]) -- "HTTPS" --> caddy
    hostadmin(["Admin on the host"]) -- "127.0.0.1:47801" --> agent
    agent -- "HTTPS (LAN)" --> fw["PAN-OS firewall<br/>mgmt API"]
  end
  app -- "outbound only" --> inet["Internet<br/>Let's Encrypt · DNS provider API (443)<br/>DNS resolvers (53)"]
```

- **No inbound from the internet.** Only Caddy's 80/443 are open, and only to
  LAN users browsing the portal. The agent's page is published on the host's
  loopback (`127.0.0.1:47801`) only.
- **The firewall is reached over the LAN by the agent**, which also keeps its
  API key (in the `agent_data` volume). The app never connects to a firewall
  and stores no firewall keys or passwords. The management interface is never
  exposed publicly.
- **Outbound egress to allow** from the Docker host:
  - TCP 443 → `app.firewallcerts.com` (license check-in; not needed with an
    offline license)
  - TCP 443 → `acme-v02.api.letsencrypt.org` (+ staging) and your DNS provider's
    API host (e.g. `api.cloudflare.com`)
  - UDP/TCP 53 → DNS (ownership + propagation checks)
  - TCP 443 (or your mgmt port) → the firewall management interface, on the LAN
  - optional: your internal SMTP relay

## Prerequisites

- A Linux (or Windows) host with Docker Engine + Compose v2.
- An internal DNS name for the portal (e.g. `firewallcerts.corp.example`) pointing
  at this host, and a **public** DNS provider account (Cloudflare/Route53/…) for
  the domains whose certificates you manage — DNS-01 validation uses its API.

## Setup

```bash
cd deploy/internal
cp .env.internal.example .env

# generate secrets
node -e "console.log('MASTER_KEK='+require('crypto').randomBytes(32).toString('base64'))"
node -e "console.log('SESSION_SECRET='+require('crypto').randomBytes(24).toString('hex'))"
# edit .env: paste those, set POSTGRES_PASSWORD, ADMIN_*, PORTAL_HOSTNAME, BASE_URL

docker compose up -d --build
```

Browse to `https://<PORTAL_HOSTNAME>`, sign in with `ADMIN_EMAIL` /
`ADMIN_PASSWORD` and set up 2FA (required).

### Start the agent

1. In the portal, create an organization, open it, and go to **Agents → Add
   agent**. Copy the one-time enrollment token it shows.
2. Put it in `.env` as `ENROLL_TOKEN=...` (optionally set `AGENT_NAME`).
3. Start the agent:
   ```bash
   docker compose --profile agent up -d --build
   ```
   It enrolls with the app over the compose network and shows as active on
   the Agents page. The token is single-use; you can clear it from `.env`
   afterwards.
4. On the Docker host, open `http://127.0.0.1:47801/firewalls` (for example
   through an SSH tunnel: `ssh -L 47801:127.0.0.1:47801 <host>`) and add each
   firewall: name, management address and the dedicated Superuser login.

Later `docker compose ...` commands should include `--profile agent` so the
agent is updated and restarted with the rest.

### Trusting the portal certificate

Caddy issues the portal's cert from its own internal CA. To make browsers trust
it, distribute Caddy's root once (or click through the warning on the LAN):

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./firewallcerts-root.crt
# push firewallcerts-root.crt to clients via GPO / MDM, or import manually
```

## Secure connection to the firewall (recommended)

By default a firewall added with "verify TLS" **off** connects over HTTPS but
doesn't authenticate the mgmt certificate. To authenticate it:

1. Export the firewall's **management certificate** (Device → Certificate
   Management → Certificates → export the cert serving the mgmt interface), or
   your internal CA that signed it, as PEM.
2. Save it to `deploy/internal/ca/firewall-ca.pem`.
3. In `.env`, set `FIREWALL_CA_BUNDLE=/ca/firewall-ca.pem` and
   `docker compose --profile agent up -d` (the agent reads it).
4. When adding the firewall on the agent's page, tick **Verify the firewall's
   management certificate**.
   The mgmt cert's CN/SAN must match the address you use (use the hostname the
   cert is issued for; if you connect by IP the cert needs an IP SAN).

Best long-term option: once FirewallCerts is running, issue a certificate for the
firewall's management FQDN and deploy it to the mgmt interface, then verify
against a public root.

## PAN-OS account

The firewall account FirewallCerts uses must be a **dedicated Superuser** (PAN-OS
requires Superuser to import a certificate keypair). Enter its username and
password once on the agent's page — the agent calls keygen and keeps only the
resulting key, in its `agent_data` volume. See the main README for the
admin-account details.

## License

This kit runs FirewallCerts entirely on your network. The one thing it needs
from FirewallCerts is a license.

1. Sign in as the platform admin and open **License**.
2. Paste the license you received (it starts with `FWC1.`) or choose the
   `.lic` file, and save.

Until a license is added, and after one expires, FirewallCerts keeps renewing
and deploying the certificates it already manages but won't add new firewalls,
domains or certificates.

- **Online license (the usual kind):** every 6 hours the app sends the license,
  this install's id, its version and how many firewalls, domains, certificates
  and agents it has to `https://app.firewallcerts.com/api/license/checkin`, and
  gets back a new copy good for 30 days. Nothing else is sent: no certificates,
  keys, firewall addresses or logins. Allow outbound TCP 443 to
  `app.firewallcerts.com` from the Docker host. If it can't get through, the
  license keeps working until the date shown on the License page.
- **Offline license (no outbound connection at all):** never checks in. It is
  good until its end date; paste the renewed license before then.

## Backup

State lives in the `pgdata` volume plus your `MASTER_KEK`. Schedule
`docker compose exec db pg_dump -U certportal certportal` and store the dump
together with a copy of `MASTER_KEK` kept in a separate secret store.

The `agent_data` volume holds the agent's credentials and firewall API keys.
You don't need to back it up: if it's lost, create a new agent and re-add the
firewalls on its page; they're matched by serial and keep their history.

## Staging → production

`ACME_DIRECTORY=staging` by default (untrusted test certs, high limits). When
onboarding is proven, set `ACME_DIRECTORY=production`, `docker compose up -d`,
and click **Renew now** on each certificate.
