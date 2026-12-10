#!/usr/bin/env bash
# Bootstraps and runs a full ELEPAY-IPN open sandbox with cryptographically signed test liquidity
# (default: 100,000,000,000.0000 GHS across 4 test institutions), real separate processes, mTLS 1.3
# gateways, independent authority, and live witness tamper detection.
#
# Supports both native PostgreSQL 18 (initdb/pg_ctl) and Docker (postgres:18) automatically.
#
# Usage:
#   ./sandbox/bootstrap-sandbox.sh [--env sandbox/sandbox.env] [--reset] [--daemon]
#
# Zero hard-coded values: override any SANDBOX_* or IPN_* setting via env file or environment.
set -euo pipefail
cd "$(dirname "$0")/.."

ENV_FILE=""
RESET=0
DAEMON=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --env) ENV_FILE="$2"; shift 2 ;;
    --reset) RESET=1; shift ;;
    --daemon) DAEMON=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -n "$ENV_FILE" ]]; then
  set -a; source "$ENV_FILE"; set +a
elif [[ -f sandbox/sandbox.env ]]; then
  set -a; source sandbox/sandbox.env; set +a
fi

: "${SANDBOX_DATA_DIR:=./sandbox-data}"
: "${SANDBOX_DB_PORT:=55530}"
: "${SANDBOX_DB_NAME:=elepay_ipn_sandbox}"
: "${SANDBOX_DB_OWNER:=ipn_owner}"
: "${SANDBOX_DB_CONTAINER:=elepay-ipn-sandbox-db}"
: "${SANDBOX_POSTGRES_IMAGE:=postgres:18}"
: "${SANDBOX_GATEWAY_BASE_PORT:=19443}"
: "${SANDBOX_SCHEME_KEY_ID:=scheme-sandbox}"
: "${SANDBOX_KEY_VALID_DAYS:=30}"
: "${SANDBOX_CERT_VALID_DAYS:=30}"
: "${SANDBOX_TLS_HOST:=localhost}"
: "${SANDBOX_TLS_IP:=127.0.0.1}"
: "${SANDBOX_PARTICIPANTS:=BANK-ALPHA:BANK:Sandbox Commercial Bank Alpha:25000000000.0000;BANK-BETA:BANK:Sandbox Commercial Bank Beta:25000000000.0000;WALLET-GAMMA:MOBILE_MONEY:Sandbox Mobile Money Gamma:25000000000.0000;SL-DELTA:SAVINGS_AND_LOANS:Sandbox Savings and Loans Delta:25000000000.0000}"
: "${SANDBOX_FLOOD_COUNT:=500}"
: "${SANDBOX_WITNESS_POLL_MS:=1000}"
: "${SANDBOX_JVM_XMX:=256m}"
: "${SANDBOX_NAME_CONFIRMATION_REQUIRED:=1}"

# Add /usr/lib/postgresql/*/bin to PATH if installed on Ubuntu/Debian
for pgbin in /usr/lib/postgresql/*/bin; do
  [[ -d "$pgbin" ]] && PATH="$pgbin:$PATH"
done

DB_MODE=""
if command -v initdb >/dev/null 2>&1 && command -v pg_ctl >/dev/null 2>&1 && command -v psql >/dev/null 2>&1; then
  DB_MODE="native"
elif command -v docker >/dev/null 2>&1; then
  DB_MODE="docker"
else
  echo "ERROR: Neither PostgreSQL (initdb/pg_ctl/psql) nor Docker was found." >&2
  exit 1
fi

JAR="ipn-app/target/ipn-app.jar"
if [[ ! -f "$JAR" ]]; then
  echo "Building ipn-app.jar (mvn -B -q -DskipTests package)..."
  mvn -B -q -DskipTests package
fi

mkdir -p "$SANDBOX_DATA_DIR"
SANDBOX_DATA_DIR="$(cd "$SANDBOX_DATA_DIR" && pwd)"
KEYS_DIR="$SANDBOX_DATA_DIR/keys"
DB_DIR="$SANDBOX_DATA_DIR/db"
LOGS_DIR="$SANDBOX_DATA_DIR/logs"
PIDS_FILE="$SANDBOX_DATA_DIR/pids.txt"

if [[ "$RESET" -eq 1 ]]; then
  echo "Resetting existing sandbox state in $SANDBOX_DATA_DIR..."
  if [[ -f "$PIDS_FILE" ]]; then
    while read -r pid; do kill "$pid" 2>/dev/null || true; done < "$PIDS_FILE"
  fi
  if [[ "$DB_MODE" == "native" && -d "$DB_DIR" ]]; then
    pg_ctl -D "$DB_DIR" -m immediate stop >/dev/null 2>&1 || true
  elif [[ "$DB_MODE" == "docker" ]]; then
    docker rm -f "$SANDBOX_DB_CONTAINER" >/dev/null 2>&1 || true
  fi
  rm -rf "$KEYS_DIR" "$DB_DIR" "$LOGS_DIR" "$PIDS_FILE" "$SANDBOX_DATA_DIR/sandbox-manifest.json" "$SANDBOX_DATA_DIR/db-initialized"
fi

mkdir -p "$KEYS_DIR" "$LOGS_DIR"

run_psql() {
  if [[ "$DB_MODE" == "native" ]]; then
    PGHOST=127.0.0.1 PGPORT="$SANDBOX_DB_PORT" PGUSER="$SANDBOX_DB_OWNER" psql "$@"
  else
    docker exec -i "$SANDBOX_DB_CONTAINER" psql -U "$SANDBOX_DB_OWNER" "$@"
  fi
}

# 1. Start PostgreSQL 18 (native or Docker)
if [[ ! -f "$SANDBOX_DATA_DIR/db-initialized" ]]; then
  if [[ "$DB_MODE" == "native" ]]; then
    initdb -D "$DB_DIR" -A trust -U "$SANDBOX_DB_OWNER" --no-locale -E UTF8 >/dev/null
    pg_ctl -D "$DB_DIR" -l "$LOGS_DIR/postgres.log" -o "-h 127.0.0.1 -k '' -p $SANDBOX_DB_PORT" -w start >/dev/null
    PGHOST=127.0.0.1 PGPORT="$SANDBOX_DB_PORT" PGUSER="$SANDBOX_DB_OWNER" createdb "$SANDBOX_DB_NAME"
  else
    docker rm -f "$SANDBOX_DB_CONTAINER" >/dev/null 2>&1 || true
    docker run -d --name "$SANDBOX_DB_CONTAINER" \
      -p "127.0.0.1:$SANDBOX_DB_PORT:5432" \
      -e "POSTGRES_USER=$SANDBOX_DB_OWNER" \
      -e "POSTGRES_DB=$SANDBOX_DB_NAME" \
      -e "POSTGRES_HOST_AUTH_METHOD=trust" \
      "$SANDBOX_POSTGRES_IMAGE" >/dev/null
    for _ in $(seq 1 60); do
      docker exec "$SANDBOX_DB_CONTAINER" pg_isready -h 127.0.0.1 -p 5432 -U "$SANDBOX_DB_OWNER" -d "$SANDBOX_DB_NAME" >/dev/null 2>&1 && break
      sleep 0.5
    done
  fi

  run_psql -qX -d "$SANDBOX_DB_NAME" -v ON_ERROR_STOP=1 -c \
    "CREATE ROLE ipn_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE; CREATE ROLE ipn_maker NOLOGIN; CREATE ROLE ipn_checker NOLOGIN; CREATE ROLE ipn_emergency NOLOGIN;"
  for m in ipn-schema/src/main/resources/db/migration/V*.sql; do
    run_psql -qX -v ON_ERROR_STOP=1 --single-transaction -d "$SANDBOX_DB_NAME" < "$m" >/dev/null
  done
  run_psql -qX -v ON_ERROR_STOP=1 -d "$SANDBOX_DB_NAME" -c \
    "GRANT USAGE ON SCHEMA public TO ipn_app;
     GRANT EXECUTE ON FUNCTION lock_ipn_participants(text,text), lock_participant_event_cursors(text[]) TO ipn_app;
     GRANT SELECT ON participants,positions,position_stripes,transfers,journal,chain_head,journal_heads,participant_event,participant_event_cursor TO ipn_app;
     UPDATE ipn_settings SET value=$SANDBOX_NAME_CONFIRMATION_REQUIRED WHERE key='name_confirmation_required';"

  # 2. Generate ephemeral keys, mTLS certs, and register participants
  java sandbox/SandboxKeygen.java "$KEYS_DIR" "$SANDBOX_TLS_HOST" "$SANDBOX_TLS_IP" "$SANDBOX_CERT_VALID_DAYS" "$SANDBOX_PARTICIPANTS"
  run_psql -qX -v ON_ERROR_STOP=1 -d "$SANDBOX_DB_NAME" < "$KEYS_DIR/register-participants.sql" >/dev/null

  # 3. Scheme authority + Settlement agent + IVSP (all ephemeral test keys)
  export IPN_ENV="${IPN_ENV:-development}"
  java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" scheme-authority keygen "$KEYS_DIR/sa" >/dev/null
  java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" settlement-agent keygen "$KEYS_DIR/agent" >/dev/null
  java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" scheme-authority attest "$KEYS_DIR/sa" "$SANDBOX_SCHEME_KEY_ID" \
    SETTLEMENT-AGENT agent-1 "$KEYS_DIR/agent/agent-pq.spki" "$KEYS_DIR/agent/agent-ec.spki" "$SANDBOX_KEY_VALID_DAYS" \
    > "$KEYS_DIR/agent/attestation"
  java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" identity-provider keygen "$KEYS_DIR/ivsp" >/dev/null
  java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" scheme-authority attest "$KEYS_DIR/sa" "$SANDBOX_SCHEME_KEY_ID" \
    IVSP-SANDBOX ivsp-1 "$KEYS_DIR/ivsp/ivsp-pq.spki" "$KEYS_DIR/ivsp/ivsp-ec.spki" "$SANDBOX_KEY_VALID_DAYS" \
    > "$KEYS_DIR/ivsp/attestation"

  # 4. Attest each participant's signing keys and apply signed funding instructions
  IFS=';' read -ra ENTRIES <<< "$SANDBOX_PARTICIPANTS"
  for entry in "${ENTRIES[@]}"; do
    [[ -z "${entry// }" ]] && continue
    IFS=':' read -r pid ptype pname pfund <<< "$entry"
    slug="$(echo "$pid" | tr '[:upper:]-' '[:lower:]_')"
    att="$(java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" scheme-authority attest "$KEYS_DIR/sa" "$SANDBOX_SCHEME_KEY_ID" \
      "$pid" sandbox-1 "$KEYS_DIR/participant-$slug-pq.spki" "$KEYS_DIR/participant-$slug-ec.spki" "$SANDBOX_KEY_VALID_DAYS")"
    run_psql -qX -v ON_ERROR_STOP=1 -d "$SANDBOX_DB_NAME" -c \
      "INSERT INTO participant_key_attestations(participant,key_id,attestation) VALUES ('$pid','sandbox-1','$att');" >/dev/null
    fund_line="$(java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" settlement-agent fund "$KEYS_DIR/agent" agent-1 \
      "$KEYS_DIR/agent/attestation" "$pid" FUND "$pfund")"
    run_psql -qX -v ON_ERROR_STOP=1 -d "$SANDBOX_DB_NAME" -c \
      "SELECT ipn_apply_funding('$fund_line');" >/dev/null
    run_psql -qX -v ON_ERROR_STOP=1 -d "$SANDBOX_DB_NAME" -c \
      "INSERT INTO customer_risk_policy(participant,flood_count) VALUES ('$pid',$SANDBOX_FLOOD_COUNT) ON CONFLICT (participant) DO UPDATE SET flood_count=$SANDBOX_FLOOD_COUNT;" >/dev/null
  done
  echo "$DB_MODE" > "$SANDBOX_DATA_DIR/db-initialized"
else
  if [[ "$DB_MODE" == "native" ]]; then
    pg_ctl -D "$DB_DIR" status >/dev/null 2>&1 || \
      pg_ctl -D "$DB_DIR" -l "$LOGS_DIR/postgres.log" -o "-h 127.0.0.1 -k '' -p $SANDBOX_DB_PORT" -w start >/dev/null
  else
    docker start "$SANDBOX_DB_CONTAINER" >/dev/null
  fi
fi

DB_URL="jdbc:postgresql://127.0.0.1:$SANDBOX_DB_PORT/$SANDBOX_DB_NAME"
DB_PASS="$(cat "$KEYS_DIR/db.pass")"
export IPN_ENV="${IPN_ENV:-development}"

: > "$PIDS_FILE"
pids=()
start_role() {
  local name="$1"; shift
  ( env "$@" ) > "$LOGS_DIR/$name.log" 2>&1 &
  local p=$!
  pids+=("$p")
  echo "$p" >> "$PIDS_FILE"
}

cleanup() {
  if [[ "$DAEMON" -eq 0 ]]; then
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    if [[ "$DB_MODE" == "native" ]]; then
      pg_ctl -D "$DB_DIR" -m fast stop >/dev/null 2>&1 || true
    else
      docker stop "$SANDBOX_DB_CONTAINER" >/dev/null 2>&1 || true
    fi
  fi
}
trap cleanup EXIT

# 5. Start authority + independent witness + per-participant clearing & mTLS gateway
start_role authority \
  IPN_AUTHORITY_DB_URL="$DB_URL" IPN_AUTHORITY_DB_USER=sandbox_authority IPN_AUTHORITY_DB_PASSWORD="$DB_PASS" \
  IPN_AUTHORITY_ANCHOR_KEY_ID="$SANDBOX_SCHEME_KEY_ID" \
  IPN_AUTHORITY_ANCHOR_PQ="$KEYS_DIR/sa/authority-pq.spki" \
  IPN_AUTHORITY_ANCHOR_EC="$KEYS_DIR/sa/authority-ec.spki" \
  java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" authority

start_role witness \
  IPN_WITNESS_DB_URL="$DB_URL" IPN_WITNESS_DB_USER=sandbox_witness IPN_WITNESS_DB_PASSWORD="$DB_PASS" \
  IPN_WITNESS_ANCHOR_KEY_ID="$SANDBOX_SCHEME_KEY_ID" \
  IPN_WITNESS_ANCHOR_PQ="$KEYS_DIR/sa/authority-pq.spki" \
  IPN_WITNESS_ANCHOR_EC="$KEYS_DIR/sa/authority-ec.spki" \
  IPN_WITNESS_LOG="$LOGS_DIR/witness-trail.log" \
  IPN_WITNESS_POLL_MS="$SANDBOX_WITNESS_POLL_MS" \
  java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" witness

port="$SANDBOX_GATEWAY_BASE_PORT"
manifest_rows=()
IFS=';' read -ra ENTRIES <<< "$SANDBOX_PARTICIPANTS"
for entry in "${ENTRIES[@]}"; do
  [[ -z "${entry// }" ]] && continue
  IFS=':' read -r pid ptype pname pfund <<< "$entry"
  slug="$(echo "$pid" | tr '[:upper:]-' '[:lower:]_')"
  start_role "clearing-$slug" \
    IPN_DB_URL="$DB_URL" IPN_DB_USER=ipn_app \
    java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" clearing "$pid"
  start_role "gateway-$slug" \
    IPN_GATEWAY_BIND="${SANDBOX_GATEWAY_BIND:-0.0.0.0}" \
    IPN_GATEWAY_DB_URL="$DB_URL" IPN_GATEWAY_DB_USER="sbx_gw_$slug" IPN_GATEWAY_DB_PASSWORD="$DB_PASS" \
    IPN_TLS_KEYSTORE="$KEYS_DIR/server.p12" \
    IPN_TLS_TRUSTSTORE="$KEYS_DIR/gateway-trust-$slug.p12" \
    IPN_TLS_KEY_PASSWORD_FILE="$KEYS_DIR/store.pass" \
    IPN_TLS_TRUST_PASSWORD_FILE="$KEYS_DIR/store.pass" \
    IPN_RESPONSE_BACKEND=development-file \
    IPN_RESPONSE_PQ_PKCS8="$KEYS_DIR/resp-$slug-pq.pk8" \
    IPN_RESPONSE_EC_PKCS8="$KEYS_DIR/resp-$slug-ec.pk8" \
    IPN_RESPONSE_KEY_ID=resp-1 \
    java -Xmx"$SANDBOX_JVM_XMX" -jar "$JAR" gateway "$pid" "$port"
  manifest_rows+=("{\"id\":\"$pid\",\"type\":\"$ptype\",\"name\":\"$pname\",\"gatewayUrl\":\"https://$SANDBOX_TLS_HOST:$port\",\"initialLiquidityGhs\":\"$pfund\",\"clientKeystore\":\"$KEYS_DIR/client-$slug.p12\",\"clientTruststore\":\"$KEYS_DIR/client-trust.p12\",\"signingPqKey\":\"$KEYS_DIR/participant-$slug-pq.key\",\"signingEcKey\":\"$KEYS_DIR/participant-$slug-ec.key\"}")
  port=$((port + 1))
done

# Wait for the last gateway port to accept TCP
last_port=$((port - 1))
gw_ready=0
for _ in $(seq 1 60); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$last_port") 2>/dev/null; then gw_ready=1; break; fi
  sleep 0.5
done
if [[ "$gw_ready" -ne 1 ]]; then
  echo "ERROR: Gateway port $last_port did not open. Check $LOGS_DIR/gateway-*.log" >&2
  exit 1
fi

# Write manifest
{
  echo "{"
  echo "  \"mode\": \"open-sandbox\","
  echo "  \"dbMode\": \"$DB_MODE\","
  echo "  \"dbUrl\": \"$DB_URL\","
  echo "  \"dbPort\": $SANDBOX_DB_PORT,"
  echo "  \"dbName\": \"$SANDBOX_DB_NAME\","
  echo "  \"keysDir\": \"$KEYS_DIR\","
  echo "  \"logsDir\": \"$LOGS_DIR\","
  echo "  \"participants\": ["
  for i in "${!manifest_rows[@]}"; do
    comma=","
    [[ "$i" -eq $((${#manifest_rows[@]} - 1)) ]] && comma=""
    echo "    ${manifest_rows[$i]}$comma"
  done
  echo "  ]"
  echo "}"
} > "$SANDBOX_DATA_DIR/sandbox-manifest.json"

TOTAL_GHS="$(run_psql -qXtA -d "$SANDBOX_DB_NAME" -c "SELECT sum(available) FROM positions;")"
echo "======================================================================"
echo " ELEPAY-IPN OPEN SANDBOX READY ($DB_MODE PostgreSQL)"
echo " Total funded liquidity: $TOTAL_GHS GHS (all settlement-agent signed)"
echo " Manifest: $SANDBOX_DATA_DIR/sandbox-manifest.json"
echo " Logs:     $LOGS_DIR"
echo "======================================================================"
run_psql -d "$SANDBOX_DB_NAME" -c "SELECT p.id, p.institution_type, pos.opening AS opening_ghs, pos.available AS available_ghs FROM participants p JOIN positions pos ON pos.participant = p.id ORDER BY p.id;"

if [[ "$DAEMON" -eq 1 ]]; then
  echo "Running in daemon mode. PIDs saved to $PIDS_FILE."
  exit 0
fi

echo "Press Ctrl+C to stop the sandbox."
wait
