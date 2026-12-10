#!/usr/bin/env bash
# Starts the live ELEPAY-IPN institutional portal frontend (portals/) connected over mTLS
# to your running sandbox gateway.
#
# Usage:
#   ./sandbox/start-portal.sh [--env sandbox/sandbox.env] [--daemon]
#
# Zero hard-coded settings: override SANDBOX_PORTAL_BIND, SANDBOX_PORTAL_PORT,
# SANDBOX_PORTAL_PARTICIPANT, SANDBOX_PORTAL_GATEWAY_URL, or SANDBOX_PORTAL_TIMEOUT_SECONDS.
set -euo pipefail
cd "$(dirname "$0")/.."

ENV_FILE=""
DAEMON=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --env) ENV_FILE="$2"; shift 2 ;;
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
: "${SANDBOX_GATEWAY_BASE_PORT:=19443}"
: "${SANDBOX_TLS_HOST:=localhost}"
: "${SANDBOX_PORTAL_BIND:=0.0.0.0}"
: "${SANDBOX_PORTAL_PORT:=8080}"
: "${SANDBOX_PORTAL_PARTICIPANT:=BANK-ALPHA}"
: "${SANDBOX_PORTAL_GATEWAY_URL:=https://127.0.0.1:${SANDBOX_GATEWAY_BASE_PORT}}"
: "${SANDBOX_PORTAL_TIMEOUT_SECONDS:=15}"
: "${SANDBOX_JVM_XMX:=256m}"

SANDBOX_DATA_DIR="$(cd "$SANDBOX_DATA_DIR" && pwd)"
KEYS_DIR="$SANDBOX_DATA_DIR/keys"
LOGS_DIR="$SANDBOX_DATA_DIR/logs"
CP="ipn-app/target/ipn-app.jar:ipn-app/target/lib/*"

if [[ ! -d "$KEYS_DIR" ]]; then
  echo "ERROR: $KEYS_DIR not found. Run ./sandbox/bootstrap-sandbox.sh first." >&2
  exit 1
fi

if [[ "$DAEMON" -eq 1 ]]; then
  nohup java -Xmx"$SANDBOX_JVM_XMX" -cp "$CP" sandbox/SandboxPortal.java \
    "$SANDBOX_PORTAL_BIND" "$SANDBOX_PORTAL_PORT" "$SANDBOX_PORTAL_PARTICIPANT" \
    "$SANDBOX_PORTAL_GATEWAY_URL" "$KEYS_DIR" "$SANDBOX_PORTAL_TIMEOUT_SECONDS" \
    > "$LOGS_DIR/portal.log" 2>&1 &
  echo $! > "$SANDBOX_DATA_DIR/portal.pid"
  ready=0
  for _ in $(seq 1 40); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$SANDBOX_PORTAL_PORT") 2>/dev/null; then ready=1; break; fi
    sleep 0.5
  done
  cat "$LOGS_DIR/portal.log"
  if [[ "$ready" -ne 1 ]]; then
    echo "ERROR: Portal did not open port $SANDBOX_PORTAL_PORT. Check $LOGS_DIR/portal.log" >&2
    exit 1
  fi
  echo "Portal running in background (PID $(cat "$SANDBOX_DATA_DIR/portal.pid")). Log: $LOGS_DIR/portal.log"
else
  exec java -Xmx"$SANDBOX_JVM_XMX" -cp "$CP" sandbox/SandboxPortal.java \
    "$SANDBOX_PORTAL_BIND" "$SANDBOX_PORTAL_PORT" "$SANDBOX_PORTAL_PARTICIPANT" \
    "$SANDBOX_PORTAL_GATEWAY_URL" "$KEYS_DIR" "$SANDBOX_PORTAL_TIMEOUT_SECONDS"
fi
