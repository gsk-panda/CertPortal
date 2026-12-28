# FirewallCerts on-prem agent image. Build from the repo root:
#   docker build -f agent/Dockerfile -t firewallcerts-agent .
# Published as ghcr.io/gsk-panda/firewallcerts-agent by .github/workflows/agent-image.yml
FROM node:22-alpine

WORKDIR /app
ENV NODE_ENV=production

# install only the agent's runtime deps at the image root so shared modules
# under /app/src resolve them
COPY agent/package.json ./package.json
RUN npm install --omit=dev

# shared PAN-OS ops (kept in sync with the control plane) + the agent
COPY src/config.js ./src/config.js
COPY src/services/panos ./src/services/panos
COPY agent ./agent

# Local status + firewall setup page. It listens on all interfaces inside the
# container; publish it on the host's loopback only: -p 127.0.0.1:47801:47801
ENV AGENT_STATUS_PORT=47801 AGENT_STATUS_BIND=0.0.0.0
EXPOSE 47801

USER node
VOLUME ["/data"]
CMD ["node", "agent/index.js"]
