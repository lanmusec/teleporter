#!/bin/bash
# Standalone macOS uninstaller for tporter.
#
# It stops the overlay engine and its on-demand root net-helper, removes the
# TUN/routes/journal, unloads the legacy proxy helper LaunchDaemons, and deletes
# the app, user data, tokens and Electron safeStorage Keychain item.
#
# Run as the logged-in user (not with sudo). It requests administrator rights
# once for the privileged cleanup. The center-side device record is not removed.
#
# Usage:
#   ./porter/uninstall-macos.sh [--dry-run] [--yes] [--app PATH]
#   Double-click porter/uninstall-tporter.command for the same flow.
#
# This operation is destructive and cannot be undone; a fresh bind is required
# to use tporter again.
set -uo pipefail

BUNDLE_ID='io.lanmusec.teleporter'
APP_PATH='/Applications/tporter.app'
ASSUME_YES=0
DRY_RUN=0

usage() {
  cat <<'EOF'
tporter macOS uninstaller

Usage: uninstall-macos.sh [options]

  --dry-run      Show what would be removed; make no changes.
  --yes          Do not ask for interactive confirmation.
  --app PATH     App bundle path (default: /Applications/tporter.app).
  -h, --help     Show this help.

The script must not be run with sudo; it calls sudo internally once and
removes the app, local device identity, tokens, helper state and the legacy
proxy helper LaunchDaemons. The tcenter device record is left untouched.
EOF
}

die() {
  printf '错误: %s\n' "$*" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      ;;
    --yes|-y)
      ASSUME_YES=1
      ;;
    --app)
      shift
      [ "$#" -gt 0 ] || die "--app 需要路径"
      APP_PATH=$1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "未知参数: $1（使用 --help 查看用法）"
      ;;
  esac
  shift
done

[ "$(uname -s)" = 'Darwin' ] || die '本脚本只适用于 macOS'
APP_PATH=${APP_PATH%/}
case "$APP_PATH" in
  /*) ;;
  *) die 'APP_PATH 必须是绝对路径' ;;
esac
case "$APP_PATH" in
  *.app|*.app/) ;;
  *) die 'APP_PATH 必须以 .app 结尾' ;;
esac

if [ "$(id -u)" -eq 0 ]; then
  if [ -n "${SUDO_USER:-}" ]; then
    TARGET_USER=$SUDO_USER
  else
    TARGET_USER=$(stat -f %Su /dev/console 2>/dev/null || true)
  fi
else
  TARGET_USER=$(id -un)
fi
case "$TARGET_USER" in
  ''|root|loginwindow|_mbsetupuser)
    die '无法确定当前桌面用户；请以登录用户运行，或在 sudo 中保留 SUDO_USER'
    ;;
esac
TARGET_UID=$(id -u "$TARGET_USER" 2>/dev/null || true)
case "$TARGET_UID" in
  ''|*[!0-9]*) die "无法解析用户 $TARGET_USER 的 UID" ;;
esac
TARGET_HOME=$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
if [ -z "$TARGET_HOME" ] || [ ! -d "$TARGET_HOME" ]; then
  TARGET_HOME=$(eval echo "~$TARGET_USER")
fi
[ -d "$TARGET_HOME" ] || die "无法解析用户 $TARGET_USER 的 home 目录"

if [ -d "$APP_PATH" ]; then
  INSTALLED_BUNDLE=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' \
    "$APP_PATH/Contents/Info.plist" 2>/dev/null || true)
  if [ -n "$INSTALLED_BUNDLE" ] && [ "$INSTALLED_BUNDLE" != "$BUNDLE_ID" ]; then
    die "$APP_PATH 的 bundle id 是 $INSTALLED_BUNDLE，不是 $BUNDLE_ID"
  fi
fi

LEGACY_DAEMONS=(
  /Library/LaunchDaemons/io.lanmusec.teleporter.helper.plist
  /Library/LaunchDaemons/io.lanmusec.teleporter.nethelper.plist
)
LEGACY_BINARIES=(
  /Library/PrivilegedHelperTools/io.lanmusec.teleporter.helper
  /Library/PrivilegedHelperTools/io.lanmusec.teleporter.nethelper
)
LEGACY_RUNTIME=(
  /var/run/io.lanmusec.teleporter.helper.sock
  /var/run/io.lanmusec.teleporter.nethelper.sock
)
LEGACY_STATE=(
  /var/db/io.lanmusec.teleporter.helper
  /var/db/io.lanmusec.teleporter.nethelper
)
LEGACY_LOGS=(
  /Library/Logs/io.lanmusec.teleporter.helper.log
  /Library/Logs/io.lanmusec.teleporter.nethelper.log
)
USER_PATHS=(
  "$TARGET_HOME/Library/Application Support/tporter"
  "$TARGET_HOME/Library/Preferences/io.lanmusec.teleporter.plist"
  "$TARGET_HOME/Library/Caches/tporter"
  "$TARGET_HOME/Library/Caches/io.lanmusec.teleporter"
  "$TARGET_HOME/Library/Saved Application State/io.lanmusec.teleporter.savedState"
  "$TARGET_HOME/Library/Logs/tporter"
  "$TARGET_HOME/Library/Logs/io.lanmusec.teleporter"
  "$TARGET_HOME/Library/WebKit/io.lanmusec.teleporter"
  "$TARGET_HOME/Library/HTTPStorages/io.lanmusec.teleporter"
  "$TARGET_HOME/Library/HTTPStorages/io.lanmusec.teleporter.binarycookies"
)
SYSTEM_PATHS=(
  "/Library/Application Support/tporter"
  "/Library/Preferences/io.lanmusec.teleporter.plist"
  "/var/db/tporter-nethelper-$TARGET_UID"
)

printf 'tporter 卸载器\n'
printf '  用户: %s (uid=%s)\n' "$TARGET_USER" "$TARGET_UID"
printf '  App : %s\n' "$APP_PATH"
printf '  本地身份/token: %s\n' "$TARGET_HOME/Library/Application Support/tporter"
printf '  Keychain: tporter Safe Storage / tporter Key\n'
printf '  旧代理 helper: io.lanmusec.teleporter.helper, io.lanmusec.teleporter.nethelper\n'
printf '\n'

if [ "$DRY_RUN" -eq 1 ]; then
  printf '将停止的进程:\n'
  pgrep -fl 'tporter|net-helper' 2>/dev/null | sed 's/^/  /' || true
  printf '将删除的文件/目录:\n'
  for p in "$APP_PATH" "${USER_PATHS[@]}" "${SYSTEM_PATHS[@]}" "${LEGACY_DAEMONS[@]}" \
    "${LEGACY_BINARIES[@]}" "${LEGACY_RUNTIME[@]}" "${LEGACY_STATE[@]}" "${LEGACY_LOGS[@]}"; do
    [ -e "$p" ] && printf '  %s\n' "$p"
  done
  TEMP_HINT=$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null || printf '/var/folders/.../T')
  printf '  %s/tporter-nethelper-%s（运行时 socket 目录，若存在）\n' \
    "${TEMP_HINT%/}" "$TARGET_UID"
  printf '\n将卸载旧 LaunchDaemon、删除 App、用户数据、Keychain 和 root helper。\n'
  printf 'dry-run 完成：未修改任何文件。\n'
  exit 0
fi

if [ "$ASSUME_YES" -ne 1 ]; then
  cat <<EOF
警告：
  - 将删除 App、本地设备身份/凭据、token、日志、TUN/路由和旧代理特权服务。
  - 本机将退出登录绑定；再次使用需要重新入网。
  - 中心侧的设备记录不会被删除，需要在控制台设备页另行撤销。
  - 不会修改其他 App、其他 utun/VPN、默认路由或系统 DNS。

如确认卸载，请输入 uninstall：
EOF
  read -r answer
  [ "$answer" = 'uninstall' ] || { printf '已取消。\n'; exit 1; }
fi

if [ "$(id -u)" -ne 0 ]; then
  printf '\n需要管理员权限以停止 root helper 并删除系统服务。\n'
  sudo -v || die '未获得管理员权限'
fi

as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

as_user() {
  if [ "$(id -u)" -eq 0 ]; then
    sudo -u "$TARGET_USER" "$@"
  else
    "$@"
  fi
}

FAILED=0
remove_path() {
  local p=$1
  if [ -e "$p" ] || [ -L "$p" ]; then
    printf '  删除 %s\n' "$p"
    if ! as_root rm -rf -- "$p"; then
      printf '  删除失败: %s\n' "$p" >&2
      FAILED=1
    fi
  fi
}

wait_gone_name() {
  local name=$1
  local i=0
  while [ "$i" -lt 50 ]; do
    pgrep -x "$name" >/dev/null 2>&1 || return 0
    sleep 0.2
    i=$((i + 1))
  done
  return 1
}

printf '\n== 停止 App、engine 和 net-helper ==\n'
if pgrep -x tporter >/dev/null 2>&1; then
  as_user pkill -TERM -x tporter >/dev/null 2>&1 || true
fi
if pgrep -x tporter-engine >/dev/null 2>&1; then
  as_user pkill -TERM -x tporter-engine >/dev/null 2>&1 || true
fi
sleep 2
if pgrep -x tporter >/dev/null 2>&1 || pgrep -x tporter-engine >/dev/null 2>&1; then
  printf '  进程未在 2 秒内退出，强制结束 App/engine\n'
  as_root pkill -KILL -x tporter >/dev/null 2>&1 || true
  as_root pkill -KILL -x tporter-engine >/dev/null 2>&1 || true
fi

HELPER_NAME='tporter-net-helper'
if pgrep -x "$HELPER_NAME" >/dev/null 2>&1; then
  printf '  向 root net-helper 发送 SIGTERM\n'
  as_root pkill -TERM -x "$HELPER_NAME" >/dev/null 2>&1 || true
  if ! wait_gone_name "$HELPER_NAME"; then
    printf '  helper 未在 10 秒内退出，强制结束（可能残留 TUN/路由）\n'
    as_root pkill -KILL -x "$HELPER_NAME" >/dev/null 2>&1 || true
    FAILED=1
  fi
else
  printf '  未发现当前 net-helper\n'
fi

printf '\n== 卸载旧代理 helper 服务 ==\n'
for plist in "${LEGACY_DAEMONS[@]}"; do
  if [ -f "$plist" ]; then
    printf '  bootout %s\n' "$plist"
    as_root launchctl bootout system "$plist" >/dev/null 2>&1 || true
  fi
done
# If bootout fails, also remove the job from the system domain so KeepAlive cannot restart it.
for label in io.lanmusec.teleporter.helper io.lanmusec.teleporter.nethelper; do
  as_root launchctl remove "$label" >/dev/null 2>&1 || true
done
# Then terminate leftover processes by binary path.
for bin in "${LEGACY_BINARIES[@]}"; do
  if pgrep -f "^$bin run$" >/dev/null 2>&1; then
    as_root pkill -TERM -f "^$bin run$" >/dev/null 2>&1 || true
    sleep 1
    as_root pkill -KILL -f "^$bin run$" >/dev/null 2>&1 || true
  fi
done
for p in "${LEGACY_DAEMONS[@]}" "${LEGACY_BINARIES[@]}" "${LEGACY_RUNTIME[@]}" \
  "${LEGACY_STATE[@]}" "${LEGACY_LOGS[@]}"; do
  remove_path "$p"
done

printf '\n== 删除 App 和本地数据 ==\n'
remove_path "$APP_PATH"
for p in "${USER_PATHS[@]}" "${SYSTEM_PATHS[@]}"; do
  remove_path "$p"
done

# Chromium/Electron preferences cache (may be absent).
as_user defaults delete "$BUNDLE_ID" >/dev/null 2>&1 || true

# Remove the safeStorage key after identity.bin is gone.
printf '  删除 Keychain: tporter Safe Storage / tporter Key\n'
as_user /usr/bin/security delete-generic-password -s 'tporter Safe Storage' -a 'tporter Key' >/dev/null 2>&1 || true

# Runtime sockets live under the user's per-boot temp directory.
if [ -n "${TMPDIR:-}" ] && [ "$(id -u)" -eq "$TARGET_UID" ]; then
  TEMPROOT=${TMPDIR%/}
else
  TEMPROOT=$(as_user /usr/bin/getconf DARWIN_USER_TEMP_DIR 2>/dev/null || true)
  TEMPROOT=${TEMPROOT%/}
fi
if [ -n "${TEMPROOT:-}" ]; then
  remove_path "$TEMPROOT/tporter-nethelper-$TARGET_UID"
fi

printf '\n== 检查残留 ==\n'
LEFTOVER=0
check_leftover() {
  local p=$1
  if [ -e "$p" ] || [ -L "$p" ]; then
    printf '  残留: %s\n' "$p"
    LEFTOVER=1
  fi
}
check_leftover "$APP_PATH"
for p in "${USER_PATHS[@]}" "${SYSTEM_PATHS[@]}" "${LEGACY_DAEMONS[@]}" \
  "${LEGACY_BINARIES[@]}" "${LEGACY_RUNTIME[@]}" "${LEGACY_STATE[@]}" "${LEGACY_LOGS[@]}"; do
  check_leftover "$p"
done
if pgrep -x "$HELPER_NAME" >/dev/null 2>&1; then
  printf '  残留进程: net-helper\n'
  LEFTOVER=1
fi
if pgrep -x tporter >/dev/null 2>&1 || pgrep -x tporter-engine >/dev/null 2>&1; then
  printf '  残留进程: App/engine\n'
  LEFTOVER=1
fi
if launchctl list 2>/dev/null | grep -qiE 'lanmusec|tporter'; then
  printf '  残留 LaunchService 条目:\n'
  launchctl list 2>/dev/null | grep -iE 'lanmusec|tporter' | sed 's/^/    /'
  LEFTOVER=1
fi
if as_user /usr/bin/security find-generic-password -s 'tporter Safe Storage' -a 'tporter Key' >/dev/null 2>&1; then
  printf '  残留 Keychain: tporter Safe Storage / tporter Key\n'
  LEFTOVER=1
fi
ROUTES=$(netstat -rn -f inet 2>/dev/null | awk '$1 ~ /^10\.24[01]/ {print "  " $0}')
if [ -n "$ROUTES" ]; then
  printf '  残留 overlay 路由（helper 可能未正常清理；不要直接删其他 utun）：\n%s\n' "$ROUTES"
  LEFTOVER=1
fi
DEFAULT_IFACE=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
printf '  默认路由接口: %s\n' "${DEFAULT_IFACE:-unknown}"

printf '\n'
if [ "$LEFTOVER" -eq 0 ] && [ "$FAILED" -eq 0 ]; then
  printf 'tporter 已卸载完成。\n'
  printf '中心设备记录仍需在控制台设备页撤销（本机身份已删除，无法自动撤销）。\n'
  exit 0
fi
printf '卸载已执行，但检测到残留项；请根据上面的路径/进程手工清理，必要时重启后复查。\n' >&2
exit 1
