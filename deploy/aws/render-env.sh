#!/bin/bash
# Render /opt/certportal/.env from SSM Parameter Store (/certportal/*).
# Secrets live only in Parameter Store; this file is regenerated on every deploy.
# Non-secret settings are kept here so they are reviewed in git.
set -euo pipefail
REGION=${REGION:-us-east-1}
APP_DIR=${APP_DIR:-/opt/certportal}
PUBLIC_IP=${PUBLIC_IP:-$(TOKEN=$(curl -sX PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60') && curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)}

p()  { aws ssm get-parameter --region "$REGION" --with-decryption --name "$1" --query Parameter.Value --output text; }
po() { p "$1" 2>/dev/null || true; }

umask 077
tmp=$(mktemp "$APP_DIR/.env.XXXXXX")
cat > "$tmp" <<EOF
MASTER_KEK=$(p /certportal/master_kek)
SESSION_SECRET=$(p /certportal/session_secret)
POSTGRES_PASSWORD=$(p /certportal/db_password)
ADMIN_EMAIL=$(po /certportal/admin_email)
BASE_URL=https://app.firewallcerts.com
COOKIE_SECURE=true
REQUIRE_MFA=true
ACME_DIRECTORY=production
ACME_DNS_ZONE=acme.certportal.azotech.net
ACME_DNS_PUBLIC_IP=$PUBLIC_IP
ACME_DNS_PORT=5353
PORTAL_PUBLIC_IP=$PUBLIC_IP
SMTP_HOST=email-smtp.$REGION.amazonaws.com
SMTP_PORT=587
SMTP_USER=$(po /certportal/smtp_user)
SMTP_PASS=$(po /certportal/smtp_pass)
SMTP_FROM=noreply@firewallcerts.com
# signs self-hosted licenses (Ed25519 private key, PEM in base64)
LICENSE_SIGNING_KEY=$(po /certportal/license_signing_key)
EOF
# ADMIN_PASSWORD is deliberately omitted: it is only used to seed the first
# platform admin, which already exists.
grep -q '^MASTER_KEK=.\+' "$tmp" && grep -q '^SESSION_SECRET=.\+' "$tmp" && grep -q '^POSTGRES_PASSWORD=.\+' "$tmp" \
  || { echo "render-env: required parameter missing" >&2; rm -f "$tmp"; exit 1; }
mv "$tmp" "$APP_DIR/.env"
chmod 600 "$APP_DIR/.env"
echo "render-env: wrote $APP_DIR/.env"
