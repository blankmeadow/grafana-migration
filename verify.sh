#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${CONFIG_FILE:-$SCRIPT_DIR/config.env}"

has_config=0
for arg in "$@"; do
  if [[ "$arg" == "--config" || "$arg" == --config=* ]]; then
    has_config=1
    break
  fi
done

if [[ "$has_config" -eq 0 ]]; then
  exec python3 "$SCRIPT_DIR/grafana_migrate.py" verify --config "$CONFIG_FILE" "$@"
else
  exec python3 "$SCRIPT_DIR/grafana_migrate.py" verify "$@"
fi
