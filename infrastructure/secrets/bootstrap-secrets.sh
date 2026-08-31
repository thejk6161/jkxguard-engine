#!/usr/bin/env bash
# theJkxguard engine — local secret material bootstrap.
# In dev/staging/prod these files are projected by AWS Secrets Manager, GCP Secret
# Manager, or IBM Secrets Manager via CSI driver. This script exists ONLY so a
# local `docker compose up` is reproducible without committing credentials.
#
# Usage:  ./infrastructure/secrets/bootstrap-secrets.sh

set -Eeuo pipefail
IFS=$'\n\t'

SECRETS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
umask 077

gen() { openssl rand -base64 48 | tr -d '\n=+/' | cut -c1-48; }

if [[ -f "${SECRETS_DIR}/redis_password" ]]; then
  echo "[skip] secrets already present in ${SECRETS_DIR}; delete them to rotate." >&2
  exit 0
fi

REDIS_PASSWORD="$(gen)"
HMAC_SECRET="$(gen)"

printf '%s' "${REDIS_PASSWORD}" > "${SECRETS_DIR}/redis_password"
printf '%s' "${HMAC_SECRET}"    > "${SECRETS_DIR}/webhook_hmac_secret"
printf 'requirepass %s\n'  "${REDIS_PASSWORD}" > "${SECRETS_DIR}/redis_auth.conf"

chmod 0400 "${SECRETS_DIR}/redis_password" \
           "${SECRETS_DIR}/webhook_hmac_secret" \
           "${SECRETS_DIR}/redis_auth.conf"

cat >&2 <<EOF
[ok] generated 3 secret files (mode 0400) in ${SECRETS_DIR}
     - redis_password        -> JKX_REDIS_PASSWORD
     - webhook_hmac_secret   -> JKX_WEBHOOK_HMAC_SECRET
     - redis_auth.conf       -> included by redis.conf
     These are gitignored. Rotate by deleting the files and re-running.
EOF
