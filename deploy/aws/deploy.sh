#!/bin/bash
# Deploy a git ref of FirewallCerts on the AWS instance.
#   sudo /opt/certportal/deploy/aws/deploy.sh [git-ref]     (default: origin/main)
# Takes a database backup first, rebuilds, and rolls back to the previous
# commit automatically if the app does not become healthy.
set -euo pipefail
APP_DIR=${APP_DIR:-/opt/certportal}
REF=${1:-origin/main}
COMPOSE=(docker compose -f docker-compose.yml -f deploy/aws/docker-compose.aws.yml)
cd "$APP_DIR"

echo "== backup"
systemctl start certportal-backup.service

echo "== fetch $REF"
git fetch --quiet origin
PREV=$(git rev-parse HEAD)
git checkout --quiet --detach "$REF"
NEW=$(git rev-parse HEAD)
echo "deploying $NEW (previous $PREV)"

"$APP_DIR/deploy/aws/render-env.sh"

# Caddy mounts the Caddyfile as a single file. git replaces that file rather
# than editing it, so the running container keeps the old copy until restarted.
up() { "${COMPOSE[@]}" up -d --build --remove-orphans; docker restart certportal-caddy-1 >/dev/null; }
healthy() {
  for _ in $(seq 1 30); do
    s=$(docker inspect -f '{{.State.Health.Status}}' certportal-app-1 2>/dev/null || echo none)
    [ "$s" = healthy ] && return 0
    sleep 4
  done
  return 1
}

up
if healthy; then
  docker image prune -f >/dev/null
  logger -t certportal-deploy "deployed $NEW"
  echo "== deployed $NEW"
else
  echo "!! app not healthy; rolling back to $PREV" >&2
  docker logs --tail 40 certportal-app-1 >&2 || true
  git checkout --quiet --detach "$PREV"
  up
  logger -t certportal-deploy "deploy of $NEW failed; rolled back to $PREV"
  exit 1
fi
