#!/usr/bin/env bash
set -euo pipefail

# 默认以只读 dry-run 模式运行，不会对目标端发起任何 POST 写入。
# 仅在显式传入 --apply 时才执行创建目录与创建仪表盘（永不覆盖或删除）。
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
  exec python3 "$SCRIPT_DIR/grafana_migrate.py" migrate --config "$CONFIG_FILE" "$@"
else
  exec python3 "$SCRIPT_DIR/grafana_migrate.py" migrate "$@"
fi
