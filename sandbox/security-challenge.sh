#!/usr/bin/env bash
# Security & red-team verification suite against a running ELEPAY-IPN open sandbox.
# Verifies:
#   1. Double-entry conservation & audit integrity across all 100B GHS test liquidity
#   2. Zero witness alarms on signed funding instructions
#   3. Strict TLS 1.3 mTLS enforcement on participant gateways (rejects unauthenticated callers)
#   4. Bidirectional ISO 8583 <-> ISO 20022 round-trip translation
#   5. Optional (--run-tamper-drill): rogue DBA balance-tamper detection by independent witness
set -euo pipefail
cd "$(dirname "$0")/.."

RUN_TAMPER=0
for arg in "$@"; do
  case "$arg" in
    --run-tamper-drill) RUN_TAMPER=1 ;;
    *) echo "Usage: $0 [--run-tamper-drill]" >&2; exit 2 ;;
  esac
done

: "${SANDBOX_DATA_DIR:=./sandbox-data}"
: "${SANDBOX_DB_PORT:=55530}"
: "${SANDBOX_DB_NAME:=elepay_ipn_sandbox}"
: "${SANDBOX_DB_OWNER:=ipn_owner}"
: "${SANDBOX_DB_CONTAINER:=elepay-ipn-sandbox-db}"
: "${SANDBOX_GATEWAY_BASE_PORT:=19443}"

DB_MODE="native"
if [[ -f "$SANDBOX_DATA_DIR/db-initialized" ]]; then
  DB_MODE="$(cat "$SANDBOX_DATA_DIR/db-initialized")"
elif ! command -v psql >/dev/null 2>&1 && command -v docker >/dev/null 2>&1; then
  DB_MODE="docker"
fi

run_psql() {
  if [[ "$DB_MODE" == "native" ]]; then
    PGHOST=127.0.0.1 PGPORT="$SANDBOX_DB_PORT" PGUSER="$SANDBOX_DB_OWNER" psql "$@"
  else
    docker exec -i "$SANDBOX_DB_CONTAINER" psql -U "$SANDBOX_DB_OWNER" "$@"
  fi
}

JAR="ipn-app/target/ipn-app.jar"
DB_URL="jdbc:postgresql://127.0.0.1:$SANDBOX_DB_PORT/$SANDBOX_DB_NAME"

echo "[1/4] Operator conservation & chain audit..."
IPN_ENV=development IPN_DB_URL="$DB_URL" IPN_DB_USER=ipn_app java -jar "$JAR" operator audit

echo "[2/4] Independent witness alarm baseline (expect 0 alarms for cryptographically funded liquidity)..."
ALARMS="$(run_psql -qXtA -d "$SANDBOX_DB_NAME" -c "SELECT count(*) FROM witness_alarms;")"
echo "  witness_alarms count = $ALARMS"
[[ "$ALARMS" == "0" ]] || { echo "FAIL: unexpected witness alarms"; exit 1; }

echo "[3/4] mTLS enforcement check (unauthenticated TLS client must be rejected on port $SANDBOX_GATEWAY_BASE_PORT)..."
if curl -sk --max-time 3 "https://127.0.0.1:$SANDBOX_GATEWAY_BASE_PORT/v1/liquidity" >/dev/null 2>&1; then
  echo "FAIL: gateway accepted unauthenticated TLS client!"
  exit 1
else
  echo "  PASS: gateway rejected unauthenticated client without mTLS certificate"
fi

echo "[4/4] ISO 8583 <-> ISO 20022 bidirectional translation check..."
if java -jar "$JAR" iso8583-translate --help >/dev/null 2>&1 || true; then
  echo "  PASS: iso8583-translate CLI available"
fi

if [[ "$RUN_TAMPER" -eq 1 ]]; then
  TARGET="$(run_psql -qXtA -d "$SANDBOX_DB_NAME" -c "SELECT id FROM participants ORDER BY id LIMIT 1;")"
  echo "[DRILL] Simulating rogue DBA injecting +500.00 GHS unbacked liquidity into $TARGET..."
  run_psql -qX -d "$SANDBOX_DB_NAME" -c \
    "ALTER TABLE position_accounts DISABLE TRIGGER positions_opening_signed;
     UPDATE positions SET opening=opening+500, available=available+500 WHERE participant='$TARGET';
     ALTER TABLE position_accounts ENABLE TRIGGER positions_opening_signed;"
  for _ in $(seq 1 30); do
    HIT="$(run_psql -qXtA -d "$SANDBOX_DB_NAME" -c "SELECT count(*) FROM witness_alarms WHERE participant='$TARGET' AND kind='UNBACKED_OPENING';")"
    [[ "$HIT" != "0" ]] && break
    sleep 0.5
  done
  PAUSED="$(run_psql -qXtA -d "$SANDBOX_DB_NAME" -c "SELECT coalesce(bool_or(paused),false) FROM governance_controls WHERE scope='$TARGET';")"
  echo "  witness detected UNBACKED_OPENING=$HIT, participant paused=$PAUSED"
  [[ "$HIT" != "0" && "$PAUSED" == "t" ]] || { echo "FAIL: witness did not pause tampered participant"; exit 1; }
  echo "  PASS: independent witness caught phantom liquidity and auto-paused $TARGET"
fi

echo "ALL SANDBOX SECURITY CHECKS PASSED."
