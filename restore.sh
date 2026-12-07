#!/usr/bin/env bash
set -euo pipefail

# 从 backup.sh 生成的快照恢复缺失的自定义仪表盘与目录（仅需配置 TARGET_*）。
# 默认以只读 dry-run 模式运行；仅在显式传入 --apply 时才执行 create-only 写入。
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
  exec python3 "$SCRIPT_DIR/grafana_migrate.py" restore --config "$CONFIG_FILE" "$@"
else
  exec python3 "$SCRIPT_DIR/grafana_migrate.py" restore "$@"
fi
