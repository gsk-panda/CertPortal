# FirewallCerts on-prem agent

A lightweight connector you run **inside the customer network**. It lets the
FirewallCerts control plane manage firewalls it cannot reach directly — with **no
inbound access to the network or the firewall**.

## How it works

```mermaid
flowchart LR
  subgraph lan["Customer network"]
    subgraph host["Agent machine (Windows service or Docker)"]
      agent["firewallcerts-agent"]
      page["Local page 127.0.0.1:47801<br/>status · add firewalls"]
      store[("Data folder<br/>agent credentials<br/>firewalls.json (sealed API keys)")]
      agent --- page
      agent --- store
    end
    fw["PAN-OS firewall<br/>management API (LAN only)"]
    admin(["Admin on this machine"])
  end
  cp["FirewallCerts control plane<br/>/api/agent/enroll · /jobs · /jobs/:id/result<br/>/api/agent/firewalls"]

  admin -- "browser" --> page
  agent -- "outbound HTTPS, agent-initiated" --> cp
  agent -- "HTTPS (LAN)" --> fw
```

The agent authenticates with a one-time enrollment token, receives a long-lived
secret, then repeatedly asks the control plane "any work for me?". When a job
arrives (test a firewall, deploy a certificate…) it looks up that firewall's API
key in its own store, runs the job over the LAN and posts the result back.
Every connection to the control plane is opened *by the agent*, and firewall
keys never leave it.

Adding a firewall, step by step:

```mermaid
sequenceDiagram
  autonumber
  actor Admin as Admin (on the agent's machine)
  participant P as Agent page (127.0.0.1)
  participant A as Agent
  participant F as Firewall
  participant C as FirewallCerts
  Admin->>P: name, address, admin username + password
  A->>C: check name and plan limit
  A->>F: keygen (username + password)
  F-->>A: API key
  A->>F: show system info (test the key)
  A->>C: register firewall: name, address, serial, model, version
  C-->>A: firewall id (or the existing one, matched by serial)
  A->>A: seal key in firewalls.json under that id
  Note over A,C: The password is discarded. Neither it nor the key is sent to FirewallCerts
```

## Run it

1. Create an agent in the portal (**Agents → Add agent**). It shows the portal
   address and a one-time **enrollment token**.
2. Install the agent (Windows MSI or Docker, below). No options are needed.
3. Open the agent's page on that machine (**FirewallCerts Agent Status** in the
   Start menu, or `http://127.0.0.1:47801/`), choose **Connect this agent**,
   paste the portal address and token, and select **Connect**.
4. Add your firewalls on the same page (below).

**Reinstalling** (broken install, new machine, lost token): choose
**Reinstall** on the agent in the portal to get a new token, install the agent
again and connect it with that token. It keeps the same identity and firewall
assignments. The old installation keeps working until the new token is used,
then the portal stops accepting it and its page asks for a new token. If the
new installation is on another machine, re-enter each firewall's login on its
firewall page (the keys stayed on the old machine). Firewalls show
**login needed** until then.

## Adding firewalls

Firewalls are added **on the agent**, not in the portal. Open the agent's
page on the machine it runs on — **FirewallCerts Agent Status** in the Start
menu, or `http://127.0.0.1:47801/` — and choose **Add or manage firewalls**.
Enter the firewall's name, management address and the login of a dedicated
PAN-OS Superuser admin. The agent:

1. signs in to the firewall over the LAN and generates an API key (`keygen`),
2. checks it (`show system info`),
3. registers the firewall with FirewallCerts — name, address, serial, model and
   version only,
4. stores the key in `firewalls.json` in its data folder, sealed with
   AES-256-GCM under a random key in `keystore.key` beside it.

The password is used for that one request and never saved; neither it nor
the key is sent to FirewallCerts. Jobs from FirewallCerts name the firewall and the
agent looks its key up locally. **Update login** on the same page replaces a
key after a password change. Deleting the firewall in FirewallCerts tells the
agent to delete its key, and the page also drops keys for firewalls that
FirewallCerts no longer lists. Firewalls added before keys moved to agents are
handed over automatically: FirewallCerts sends the old key once with the next
job, the agent stores it, and FirewallCerts deletes its copy.

The page is protected like this: it listens only on loopback, rejects
requests whose `Host` isn't its own address, and every form submission must
come from the page's own origin and carry a random token that changes each
time the agent starts. Anyone who can sign in to the machine and open the
page can add or update firewalls, so run the agent on a machine only your
administrators use.

### Windows (MSI)

Download `firewallcerts-agent.msi` (linked from the Firewalls page; built by the
`Windows agent MSI` workflow and attached to `agent-v*` releases) and open it.
Then connect it on its page as described above.

The MSI isn't code-signed yet, so when it's opened from a browser download
Windows SmartScreen shows **Windows protected your PC**. Choose **More info →
Run anyway**, or before opening it right-click the file → **Properties** → tick
**Unblock** → OK. Installs through Intune, Group Policy, SCCM or `msiexec` (below)
don't show the warning: SmartScreen only checks files marked as downloaded from
the internet. Or use the Docker image, which needs no Windows install at all.

For unattended installs (Intune, SCCM) you can pass the values instead, so the
agent connects by itself:

```powershell
msiexec /i firewallcerts-agent.msi ENROLL_TOKEN=<one-time-token> AGENT_NAME="datacenter-1" /qn
```

(`CONTROL_PLANE_URL=<url>` too, if it isn't the build's default portal.) The MSI:

- installs `firewallcerts-agent.exe` (the agent with its own Node runtime, no
  prerequisites) and the WinSW service wrapper to `C:\Program Files\FirewallCerts\Agent`
- registers and starts the **FirewallCerts Agent** service (automatic start,
  `LocalService` account, restarts 10s after any crash)
- writes the portal address (and `ENROLL_TOKEN` / `AGENT_NAME` if given) to
  `C:\ProgramData\FirewallCerts\Agent\config.json` and restricts that folder to
  SYSTEM, Administrators and LocalService. A token passed this way is removed
  from the file once the agent enrolls and is kept out of the install log.
- trusts the Windows certificate store (corporate CAs, TLS-inspecting proxies)
  and honours a machine-wide `HTTPS_PROXY`

To check on it, open **FirewallCerts Agent Status** from the Start menu. It
shows whether the agent is connected to the portal, when it last checked in,
the jobs it has run and the last error, and refreshes every 5 seconds. The page
is served by the agent on `http://127.0.0.1:47801/` (this machine only; set
`AGENT_STATUS_PORT` in `config.json` to change it or `off` to disable), and
`firewallcerts-agent status` prints the same thing as JSON. Logs are in
`C:\ProgramData\FirewallCerts\Agent\logs`. Installing a newer MSI
upgrades in place and keeps the enrollment; passing a new `ENROLL_TOKEN`
re-enrolls. Uninstalling (Apps & features, or `msiexec /x`) removes the service
and the ProgramData folder, credentials and firewall API keys included; delete
the agent in the portal as well. To move an agent to a new machine, install it
there with a new agent and re-add the firewalls on its page: they're matched by
serial number and keep their certificates and history.

Build it yourself on Linux or macOS with Node 24 and msitools
(`apt install wixl msitools`):

```bash
cd agent && npm install && node windows/build.js --msi   # -> windows/dist/firewallcerts-agent.msi
```

`agent/windows/test/install-test.ps1` installs the MSI against a mock control
plane and checks enrollment, permissions, crash restart and uninstall. CI runs
it on every change.

### Docker

The image is published to the GitHub container registry for `linux/amd64` and
`linux/arm64`, tagged with the agent version and `latest`.

```bash
docker run -d --name firewallcerts-agent --restart unless-stopped \
  -p 127.0.0.1:47801:47801 \
  -v firewallcerts-agent:/data \
  ghcr.io/gsk-panda/firewallcerts-agent:latest
```

Then open `http://127.0.0.1:47801/` on the Docker host, connect it with the
token, and add firewalls. (Unattended: add `-e ENROLL_TOKEN=<token>` and
`-e CONTROL_PLANE_URL=<url>`.) The `/data` volume persists the agent's
credentials and firewall keys across restarts. Publish the page on the host's
**loopback only** as above.

## Configuration

| Env | Purpose |
|---|---|
| `CONTROL_PLANE_URL` | Portal address. Default: `defaultControlPlane` in `agent/package.json`; saved to `config.json` when you connect on the page |
| `ENROLL_TOKEN` | One-time enrollment token (first run only) |
| `AGENT_NAME` | Informational label |
| `AGENT_STATE_FILE` | Credential store (default `/data/agent.json`, Windows `%ProgramData%\FirewallCerts\Agent\agent.json`) |
| `AGENT_STATUS_PORT` | Local status + firewall setup page (default `47801`; `off` disables it, and with it adding firewalls) |
| `AGENT_STATUS_BIND` | Address the page listens on (default `127.0.0.1`; the Docker image sets `0.0.0.0` and you publish it on the host's loopback) |
| `AGENT_CONFIG_FILE` | Optional JSON file with any of these keys; env wins (default `config.json` next to the state file) |
| `CONTROL_PLANE_INSECURE` | `true` to accept a self-signed control-plane cert |
| `FIREWALL_CA_BUNDLE` | PEM to authenticate firewall mgmt certs when verify-TLS is on |

## Security

- Outbound-only to FirewallCerts. The only listener is the local status and
  firewall setup page on `127.0.0.1`; it shows no secrets, rejects requests for
  other host names, and accepts form posts only from its own page with a
  per-start token (see *Adding firewalls*).
- Agent credentials and firewall API keys are stored `0600` in the state volume
  (on Windows, in a folder only SYSTEM, Administrators and the service account
  can read); the keys are additionally sealed with AES-256-GCM.
- Firewall API keys never leave the agent. Certificate material is sent to the
  agent per-job over TLS and dropped from the control plane's job record once
  the job completes.
- Build the image yourself from this repo to review exactly what runs.
