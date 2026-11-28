#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PID_FILE="${PID_FILE:-$SCRIPT_DIR/cf-edge-standalone.pid}"
LOG_FILE="${LOG_FILE:-$SCRIPT_DIR/cf-edge-standalone.log}"

find_bin() {
  local candidates=(
    "$SCRIPT_DIR/cf-edge-standalone"
    "$SCRIPT_DIR/target/release/cf-edge-standalone"
    "$SCRIPT_DIR/target/x86_64-unknown-linux-musl/release/cf-edge-standalone"
    "$SCRIPT_DIR/target/aarch64-unknown-linux-musl/release/cf-edge-standalone"
    "$SCRIPT_DIR/target/debug/cf-edge-standalone"
  )
  for c in "${candidates[@]}"; do
    if [[ -x "$c" ]]; then
      echo "$c"
      return 0
    fi
  done
  if command -v cf-edge-standalone >/dev/null 2>&1; then
    command -v cf-edge-standalone
    return 0
  fi
  echo "Error: cf-edge-standalone binary not found. Run 'cargo build --release' first." >&2
  exit 1
}

ACTION="${1:-status}"
if [[ $# -gt 0 ]]; then
  shift
fi

case "$ACTION" in
  start|stop|restart|status|run)
    BIN="$(find_bin)"
    exec "$BIN" "$ACTION" --pid-file "$PID_FILE" --log-file "$LOG_FILE" "$@"
    ;;
  logs)
    if [[ ! -f "$LOG_FILE" ]]; then
      echo "Log file not found: $LOG_FILE"
      exit 1
    fi
    tail -n 50 -f "$LOG_FILE"
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status|logs|run} [extra options...]"
    exit 1
    ;;
esac
