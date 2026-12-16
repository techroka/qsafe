#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
# QSafe end-to-end check.
#
#  1. starts the qsafe-dev compose project (Postgres + SeaweedFS S3) if it is not running
#  2. applies migrations
#  3. starts qsafe ingest on 127.0.0.1:8080 (PID recorded in .e2e/ingest.pid)
#  4. creates an agent identity under .e2e/, registers its public key
#  5. copies testdata/e2e-sample to .e2e/sample, writing wg0.conf from its
#     template with a FAKE WireGuard PrivateKey generated at runtime (random
#     32 bytes, base64; no key is committed), and runs the agent over the copy
#     (Syft via docker fallback if no binary)
#  6. prints Postgres row counts, the API listings, replay rejection, and proves
#     the generated FAKE PrivateKey never reached the job, S3 or Postgres
#  7. checks the network-scan authorisation gate with dry runs (Zeek import
#     from testdata/zeek: disabled by default, refused without confirmation on
#     a non-TTY, allowed with --i-am-authorised and recorded in an audit log)
#
# Only processes started by this script are stopped, after re-checking the PID's
# command line. The compose project is brought down only if this script started
# it (set E2E_KEEP_COMPOSE=1 to keep it). E2E_GRYPE=1 also runs Grype.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
E2E="$ROOT/.e2e"
mkdir -p "$E2E"

if [ -f .env ]; then set -a; . ./.env; set +a; fi
export QSAFE_DATABASE_URL="${QSAFE_DATABASE_URL:-postgres://qsafe:qsafe-dev-password@127.0.0.1:55432/qsafe?sslmode=disable}"
export QSAFE_S3_ENDPOINT="${QSAFE_S3_ENDPOINT:-http://127.0.0.1:58333}"
export QSAFE_S3_BUCKET="${QSAFE_S3_BUCKET:-qsafe-raw}"
export QSAFE_S3_ACCESS_KEY="${QSAFE_S3_ACCESS_KEY:-qsafe-dev-access}"
export QSAFE_S3_SECRET_KEY="${QSAFE_S3_SECRET_KEY:-qsafe-dev-secret}"
export QSAFE_BLOB_DIR="${QSAFE_BLOB_DIR:-$ROOT/.data/blobs}"
PG_USER="${QSAFE_PG_USER:-qsafe}"
PG_DB="${QSAFE_PG_DB:-qsafe}"
ADDR=127.0.0.1:8080
COMPOSE=(docker compose -p qsafe-dev)
SAMPLE_SRC=testdata/e2e-sample
SAMPLE="$E2E/sample"
AUDIT_LOG="$E2E/audit.log"
INGEST_PID=""
INGEST_CMD=""
STARTED_COMPOSE=0
FAILURES=0

log() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*"; FAILURES=$((FAILURES + 1)); }
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
psql_q() { "${COMPOSE[@]}" exec -T postgres psql -U "$PG_USER" -d "$PG_DB" -v ON_ERROR_STOP=1 "$@"; }

cleanup() {
  if [ -n "$INGEST_PID" ]; then
    current="$(ps -p "$INGEST_PID" -o args= 2>/dev/null || true)"
    if [ -n "$current" ] && [ "$current" = "$INGEST_CMD" ]; then
      echo "stopping ingest PID $INGEST_PID ($current)"
      kill "$INGEST_PID"
      wait "$INGEST_PID" 2>/dev/null || true
    else
      echo "ingest PID $INGEST_PID no longer runs the recorded command; leaving it alone"
    fi
  fi
  if [ "$STARTED_COMPOSE" = 1 ] && [ "${E2E_KEEP_COMPOSE:-0}" != 1 ]; then
    echo "bringing down compose project qsafe-dev (started by this script)"
    "${COMPOSE[@]}" down
  fi
}
trap cleanup EXIT

[ -x bin/qsafe ] || { echo "bin/qsafe missing: run 'make build' first"; exit 1; }

log "sample tree with a runtime-generated FAKE WireGuard key"
FAKE_WG_KEY="$(head -c 32 /dev/urandom | base64)"
rm -rf "$SAMPLE"
cp -R "$SAMPLE_SRC" "$SAMPLE"
WG_TEMPLATE="$SAMPLE/etc/wireguard/wg0.conf.template"
sed "s|__QSAFE_E2E_FAKE_KEY__|$FAKE_WG_KEY|" "$WG_TEMPLATE" >"$SAMPLE/etc/wireguard/wg0.conf"
chmod 600 "$SAMPLE/etc/wireguard/wg0.conf"
rm -f "$WG_TEMPLATE"
echo "wrote $SAMPLE/etc/wireguard/wg0.conf (fake key generated for this run only)"
grep -q "PrivateKey = $FAKE_WG_KEY" "$SAMPLE/etc/wireguard/wg0.conf" || { echo "could not render wg0.conf"; exit 1; }

log "compose (project qsafe-dev)"
if [ -z "$("${COMPOSE[@]}" ps -q 2>/dev/null)" ]; then
  STARTED_COMPOSE=1
  echo "starting compose project qsafe-dev"
fi
"${COMPOSE[@]}" up -d --wait
"${COMPOSE[@]}" ps --format '{{.Name}}  {{.Status}}  {{.Ports}}'

log "migrate"
./bin/qsafe migrate up

log "ingest on $ADDR"
if curl -s -o /dev/null --max-time 2 "http://$ADDR/healthz"; then
  echo "something is already listening on $ADDR; refusing to continue"; exit 1
fi
./bin/qsafe ingest serve -addr "$ADDR" >"$E2E/ingest.log" 2>&1 &
INGEST_PID=$!
sleep 0.3
INGEST_CMD="$(ps -p "$INGEST_PID" -o args= 2>/dev/null || true)"
echo "$INGEST_PID $INGEST_CMD" >"$E2E/ingest.pid"
echo "started ingest PID $INGEST_PID: $INGEST_CMD"
for _ in $(seq 1 50); do
  curl -s -o /dev/null --max-time 1 "http://$ADDR/healthz" && break
  sleep 0.2
done
curl -s "http://$ADDR/healthz"; echo
grep -E 'S3|local directory|listening' "$E2E/ingest.log" | sed 's/^/  ingest: /' || true

log "agent identity + registration"
ID_OUT="$(./bin/qsafe agent identity -identity "$E2E/agent_ed25519.pem")"
AGENT_ID="$(sed -n 's/^agent_id=//p' <<<"$ID_OUT")"
PUB="$(sed -n 's/^public_key=//p' <<<"$ID_OUT")"
printf '%s\n' "$ID_OUT" | ./bin/qsafe ingest register-agent e2e-demo-agent

log "agent scan of $SAMPLE"
GRYPE_FLAG=()
[ "${E2E_GRYPE:-0}" = 1 ] && GRYPE_FLAG=(-grype)
./bin/qsafe agent scan -root "$SAMPLE" -identity "$E2E/agent_ed25519.pem" -ingest-url "http://$ADDR" \
  -org "Demo Org" -host e2e-demo-host -app e2e-demo-payments -owner platform-team -env dev \
  -out "$E2E/job.json" ${GRYPE_FLAG[@]+"${GRYPE_FLAG[@]}"} >"$E2E/response.json"
python3 -m json.tool "$E2E/response.json"
JOB_ID="$(python3 -I "$ROOT/scripts/e2e_report.py" field job_id "$E2E/response.json")"

log "replay of the same signed job (expect HTTP 409)"
if ./bin/qsafe agent submit -file "$E2E/job.json" -identity "$E2E/agent_ed25519.pem" -ingest-url "http://$ADDR" >"$E2E/replay.txt" 2>&1; then
  fail "replayed job was accepted"
fi
cat "$E2E/replay.txt"
grep -q 'HTTP 409' "$E2E/replay.txt" || fail "replay was not rejected with 409"

log "Postgres row counts"
psql_q -c "SELECT 'organisations' AS table, count(*) FROM organisations UNION ALL
  SELECT 'owners', count(*) FROM owners UNION ALL SELECT 'assets', count(*) FROM assets UNION ALL
  SELECT 'agents', count(*) FROM agents UNION ALL SELECT 'scan_jobs', count(*) FROM scan_jobs UNION ALL
  SELECT 'snapshots', count(*) FROM snapshots UNION ALL SELECT 'crypto_components', count(*) FROM crypto_components UNION ALL
  SELECT 'component_occurrences', count(*) FROM component_occurrences UNION ALL
  SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'vulnerabilities', count(*) FROM vulnerabilities;"
psql_q -c "SELECT coalesce(c.quantum_risk, '(library)') AS quantum_risk, count(*) FROM crypto_components c
  JOIN snapshots s ON s.id = c.snapshot_id WHERE s.scan_job_id = '$JOB_ID' GROUP BY 1 ORDER BY 2 DESC;"

log "API listings"
REPORT=(python3 -I "$ROOT/scripts/e2e_report.py")
curl -s "http://$ADDR/v1/assets" | "${REPORT[@]}" assets
curl -s "http://$ADDR/v1/components" | "${REPORT[@]}" components
curl -s "http://$ADDR/v1/findings" | "${REPORT[@]}" findings
CORS="$(curl -s -o /dev/null -D - -H 'Origin: http://127.0.0.1:5173' "http://$ADDR/v1/assets" | tr -d '\r' | grep -i '^access-control-allow-origin' || true)"
echo "CORS for dashboard origin: ${CORS:-<missing>}"

log "private key check (sample wg0.conf contains a runtime-generated FAKE PrivateKey)"
echo "occurrences of the fake key in the sample input:   $(grep -c "$FAKE_WG_KEY" "$SAMPLE/etc/wireguard/wg0.conf")"
./bin/qsafe ingest blob-get -key "jobs/$AGENT_ID/$JOB_ID.json" >"$E2E/stored-payload.json" 2>"$E2E/blob-get.log"
RAW_URI="$(python3 -I "$ROOT/scripts/e2e_report.py" field raw_uri "$E2E/response.json")"
echo "stored raw payload: $RAW_URI ($(wc -c <"$E2E/stored-payload.json") bytes)"
n_payload="$(grep -c "$FAKE_WG_KEY" "$E2E/stored-payload.json" || true)"
n_job="$(grep -c "$FAKE_WG_KEY" "$E2E/job.json" || true)"
n_pem="$(grep -c 'PRIVATE KEY' "$E2E/stored-payload.json" || true)"
n_db="$(psql_q -At -c "SELECT (SELECT count(*) FROM snapshots WHERE cbom::text LIKE '%$FAKE_WG_KEY%')
  + (SELECT count(*) FROM findings WHERE params::text LIKE '%$FAKE_WG_KEY%' OR coalesce(evidence,'') LIKE '%$FAKE_WG_KEY%');")"
echo "occurrences in signed job sent by agent:          $n_job"
echo "occurrences in stored raw payload (object store): $n_payload"
echo "occurrences in Postgres (cbom + findings):        $n_db"
echo "'PRIVATE KEY' markers in stored payload:          $n_pem"
[ "$n_payload" = 0 ] && [ "$n_job" = 0 ] && [ "$n_db" = 0 ] && [ "$n_pem" = 0 ] || fail "private key material reached storage"
"${REPORT[@]}" stored "$E2E/stored-payload.json"

log "network-scan authorisation gate (dry runs, Zeek import of testdata/zeek)"
GATE=(./bin/qsafe agent scan -root "$SAMPLE" -identity "$E2E/agent_ed25519.pem" -no-syft -no-cbomkit -dry-run -audit-log "$AUDIT_LOG")
rm -f "$AUDIT_LOG"
if "${GATE[@]}" -zeek-log-dir testdata/zeek </dev/null >"$E2E/gate1.txt" 2>&1; then
  fail "Zeek import ran without -enable-zeek"
fi
echo "without -enable-zeek:        $(tail -n1 "$E2E/gate1.txt")"
grep -q 'disabled' "$E2E/gate1.txt" || fail "missing 'disabled' error without -enable-zeek"
if "${GATE[@]}" -enable-zeek -zeek-log-dir testdata/zeek -zeek-scope 192.0.2.0/24 </dev/null >"$E2E/gate2.txt" 2>&1; then
  fail "Zeek import ran on a non-TTY without confirmation"
fi
echo "non-TTY, no confirmation:    $(tail -n1 "$E2E/gate2.txt")"
grep -q -- '--i-am-authorised' "$E2E/gate2.txt" || fail "non-TTY run was not refused up front"
grep -q 'Type "yes"' "$E2E/gate2.txt" && fail "non-TTY run showed the interactive prompt"
[ ! -e "$AUDIT_LOG" ] || fail "refused run wrote an audit log"
if "${GATE[@]}" -enable-zeek -zeek-log-dir testdata/zeek -zeek-scope 192.0.2.0/24 --i-am-authorised </dev/null >"$E2E/gate3.txt" 2>&1; then
  echo "with --i-am-authorised:      $(grep -E 'authorised|zeek' "$E2E/gate3.txt" | tr '\n' ' ')"
else
  cat "$E2E/gate3.txt"; fail "authorised Zeek import failed"
fi
if [ -f "$AUDIT_LOG" ]; then
  echo "audit log $AUDIT_LOG (mode $(file_mode "$AUDIT_LOG")):"
  sed 's/^/  /' "$AUDIT_LOG"
  [ "$(file_mode "$AUDIT_LOG")" = 600 ] || fail "audit log mode is not 600"
  [ "$(wc -l <"$AUDIT_LOG" | tr -d ' ')" = 1 ] && grep -q '"scanner":"zeek"' "$AUDIT_LOG" && grep -q '"authorised_by":"flag"' "$AUDIT_LOG" \
    || fail "unexpected audit log content"
else
  fail "no audit log written for the authorised run"
fi

if [ "$FAILURES" -gt 0 ]; then
  log "E2E FAILED ($FAILURES check(s))"; exit 1
fi
log "E2E PASSED"
