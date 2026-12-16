#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
#
# Configures a LOCAL DEV OpenBao (make openbao-up) for QSafe encryption at rest:
#   1. enables the Transit engine (QSAFE_OPENBAO_TRANSIT_MOUNT, default transit)
#   2. creates the KEK  qsafe-kek  (aes256-gcm96, exportable=false,
#      allow_plaintext_backup=false, deletion_allowed=false) and the
#      blind-index key qsafe-hmac (type hmac, same flags)
#   3. writes the qsafe-runtime and qsafe-operator policies (scripts/openbao/*.hcl)
#   4. enables AppRole and creates role qsafe-ingest bound to qsafe-runtime only
#   5. prints QSAFE_OPENBAO_* lines for .env: role_id, a new secret_id and a
#      short-lived operator token (qsafe-operator policy)
#
# Idempotent: re-running keeps the keys and prints a fresh secret_id.
# Uses the dev root token only here, against a loopback address; QSafe itself
# never gets it. Progress goes to stderr, the .env lines to stdout.
#
#   scripts/openbao-dev-setup.sh                 # .env lines
#   scripts/openbao-dev-setup.sh --export        # export lines, e.g. eval "$(...)"
#   scripts/openbao-dev-setup.sh --secret-id-file .data/openbao-secret-id
#
# Environment: BAO_ADDR (default http://127.0.0.1:58200), BAO_TOKEN (default
# the compose dev placeholder qsafe-dev-root-token-not-secret).
set -euo pipefail
cd "$(dirname "$0")/.."

BAO_ADDR="${BAO_ADDR:-http://127.0.0.1:58200}"
BAO_TOKEN="${BAO_TOKEN:-${QSAFE_OPENBAO_DEV_ROOT_TOKEN:-qsafe-dev-root-token-not-secret}}"
MOUNT="${QSAFE_OPENBAO_TRANSIT_MOUNT:-transit}"
KEK="${QSAFE_OPENBAO_KEK_NAME:-qsafe-kek}"
HMAC_KEY="${QSAFE_OPENBAO_HMAC_KEY_NAME:-qsafe-hmac}"
ROLE=qsafe-ingest
EXPORT=""
SECRET_ID_FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --export) EXPORT="export " ;;
    --secret-id-file) SECRET_ID_FILE="$2"; shift ;;
    *) echo "usage: $0 [--export] [--secret-id-file PATH]" >&2; exit 2 ;;
  esac
  shift
done

case "$BAO_ADDR" in
  http://127.0.0.1:* | http://localhost:* | http://\[::1\]:*) ;;
  *) echo "refusing: $0 is for a local dev OpenBao on a loopback address (BAO_ADDR=$BAO_ADDR)" >&2; exit 1 ;;
esac
if [ "$KEK" != qsafe-kek ] || [ "$HMAC_KEY" != qsafe-hmac ]; then
  echo "note: the policy files name qsafe-kek/qsafe-hmac; custom key names need edited policies" >&2
  exit 1
fi

log() { printf '%s\n' "$*" >&2; }
# api METHOD PATH [JSON] -> body on stdout; fails on HTTP >= 400.
api() {
  local method=$1 path=$2 data=${3:-}
  local args=(-sS -X "$method" -H "X-Vault-Token: $BAO_TOKEN" -H "X-Vault-Request: true" -w '\n%{http_code}')
  [ -n "$data" ] && args+=(-H 'Content-Type: application/json' --data-binary "$data")
  local out code
  out="$(curl "${args[@]}" "$BAO_ADDR/v1/$path")"
  code="${out##*$'\n'}"
  out="${out%$'\n'*}"
  if [ "$code" -ge 400 ]; then
    log "OpenBao $method $path: HTTP $code: $out"
    return 1
  fi
  printf '%s' "$out"
}
json() { python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d=d[k]
print(json.dumps(d) if isinstance(d,(dict,list,bool)) else d)' "$1"; }
json_str() { python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'; }

log "OpenBao at $BAO_ADDR"
for _ in $(seq 1 30); do
  curl -sf -o /dev/null "$BAO_ADDR/v1/sys/health" && break
  sleep 1
done
curl -sf -o /dev/null "$BAO_ADDR/v1/sys/health" || { log "OpenBao not healthy at $BAO_ADDR (make openbao-up)"; exit 1; }

if api GET sys/mounts | json "data" | python3 -c "import json,sys; sys.exit(0 if '$MOUNT/' in json.load(sys.stdin) else 1)"; then
  log "transit engine already mounted at $MOUNT/"
else
  api POST "sys/mounts/$MOUNT" '{"type":"transit"}' >/dev/null
  log "enabled transit at $MOUNT/"
fi

ensure_key() {
  local name=$1 body=$2
  if api GET "$MOUNT/keys/$name" >/dev/null 2>&1; then
    log "key $name exists"
  else
    api POST "$MOUNT/keys/$name" "$body" >/dev/null
    log "created key $name"
  fi
  api POST "$MOUNT/keys/$name/config" '{"deletion_allowed":false}' >/dev/null
  local info
  info="$(api GET "$MOUNT/keys/$name")"
  for flag in exportable allow_plaintext_backup deletion_allowed; do
    if [ "$(json "data.$flag" <<<"$info")" != "false" ]; then
      log "key $name has $flag=true; it must be false (exportable/backup cannot be turned off again: delete the dev container and start over)"
      exit 1
    fi
  done
}
ensure_key "$KEK" '{"type":"aes256-gcm96","exportable":false,"allow_plaintext_backup":false}'
ensure_key "$HMAC_KEY" '{"type":"hmac","key_size":32,"exportable":false,"allow_plaintext_backup":false}'

for p in qsafe-runtime qsafe-operator; do
  policy="$(sed "s|\"transit/|\"$MOUNT/|" "scripts/openbao/$p.hcl" | json_str)"
  api PUT "sys/policies/acl/$p" "{\"policy\":$policy}" >/dev/null
  log "wrote policy $p"
done

if api GET sys/auth | json "data" | python3 -c "import json,sys; sys.exit(0 if 'approle/' in json.load(sys.stdin) else 1)"; then
  log "approle auth already enabled"
else
  api POST sys/auth/approle '{"type":"approle"}' >/dev/null
  log "enabled approle auth"
fi
api POST "auth/approle/role/$ROLE" '{"token_policies":["qsafe-runtime"],"token_no_default_policy":true,"token_type":"service","token_ttl":"1h","token_max_ttl":"24h","secret_id_ttl":"720h","bind_secret_id":true}' >/dev/null
log "role $ROLE bound to policy qsafe-runtime"

ROLE_ID="$(api GET "auth/approle/role/$ROLE/role-id" | json data.role_id)"
SECRET_ID="$(api POST "auth/approle/role/$ROLE/secret-id" '{}' | json data.secret_id)"
OPERATOR_TOKEN="$(api POST auth/token/create '{"policies":["qsafe-operator"],"no_default_policy":true,"ttl":"8h","display_name":"qsafe-operator-dev"}' | json auth.client_token)"

echo "${EXPORT}QSAFE_OPENBAO_ADDR=$BAO_ADDR"
echo "${EXPORT}QSAFE_OPENBAO_AUTH=approle"
echo "${EXPORT}QSAFE_OPENBAO_ROLE_ID=$ROLE_ID"
if [ -n "$SECRET_ID_FILE" ]; then
  mkdir -p "$(dirname "$SECRET_ID_FILE")"
  (umask 077 && printf '%s\n' "$SECRET_ID" >"$SECRET_ID_FILE")
  echo "${EXPORT}QSAFE_OPENBAO_SECRET_ID_FILE=$SECRET_ID_FILE"
else
  echo "${EXPORT}QSAFE_OPENBAO_SECRET_ID=$SECRET_ID"
fi
echo "${EXPORT}QSAFE_OPENBAO_TRANSIT_MOUNT=$MOUNT"
echo "# operator token (qsafe-operator policy, 8h) for 'qsafe crypto rotate-kek' / 'set-min-version' only"
echo "${EXPORT}QSAFE_OPENBAO_OPERATOR_TOKEN=$OPERATOR_TOKEN"
log "done. Add the lines above to .env and set QSAFE_ENCRYPTION_ENABLED=true to turn encryption on."
