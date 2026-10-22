#!/usr/bin/env bash
# teleporter 网关（tgateway）卸载脚本。
# 默认保留配置与身份/状态（重装无缝）；--purge 同时删除配置、状态缓存与身份密钥。
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$SCRIPT_DIR"

CONFIG_DIR=/etc/teleporter
CONFIG_FILE=$CONFIG_DIR/tgateway.yaml
UNIT_FILE=/etc/systemd/system/tgateway.service
BIN=/usr/local/bin/tgateway
STATE_DIR=/var/lib/teleporter
STATE_CACHE=$STATE_DIR/state.json
IDENTITY_KEY=$STATE_DIR/tgateway.key

PURGE=0

die() {
  printf '错误：%s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
用法：sudo ./uninstall.sh [选项]

默认行为：停止并禁用 tgateway.service，删除单元与二进制；
          保留 /etc/teleporter/tgateway.yaml 与 /var/lib/teleporter（身份/缓存，重装无需新 token）。

选项：
  --purge   同时删除配置、state.json 与身份密钥 tgateway.key。
            删除身份等于新节点，重新入网需要新 token；如需吊销请在控制台操作。
  -h, --help  显示本帮助
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --purge)
      PURGE=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      die "未知参数：$1（使用 --help 查看用法）"
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  die "需要 root 权限运行（请使用 sudo ./uninstall.sh ...）"
fi

printf '%s\n' "== 停止并禁用 tgateway.service =="
systemctl disable --now tgateway >/dev/null 2>&1 || systemctl stop tgateway >/dev/null 2>&1 || true

if [ -f "$UNIT_FILE" ]; then
  rm -f "$UNIT_FILE"
  printf '%s\n' "已删除 $UNIT_FILE"
fi
systemctl daemon-reload 2>/dev/null || true

if [ -f "$BIN" ]; then
  rm -f "$BIN"
  printf '%s\n' "已删除 $BIN"
fi

if [ "$PURGE" -eq 1 ]; then
  rm -f "$CONFIG_FILE" "$STATE_CACHE" "$IDENTITY_KEY"
  printf '%s\n' "已删除配置：$CONFIG_FILE"
  printf '%s\n' "已删除状态缓存与身份密钥：$STATE_CACHE, $IDENTITY_KEY"
  printf '%s\n' "注意：身份已删除，重新入网需要新的 enroll token；如需吊销请在控制台操作。"
else
  printf '%s\n' "已保留配置与身份/状态：$CONFIG_FILE, $STATE_DIR"
  printf '%s\n' "重装时若凭据仍有效可免 token（known_peers）；如需彻底清除请使用 --purge。"
fi

printf '%s\n' "卸载完成。"
