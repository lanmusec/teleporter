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
  printf 'Error: %s\n' "$*" >&2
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
      [ "$#" -gt 0 ] || die "--app requires a path"
      APP_PATH=$1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (see --help)"
      ;;
  esac
  shift
done

[ "$(uname -s)" = 'Darwin' ] || die 'this script only runs on macOS'
APP_PATH=${APP_PATH%/}
case "$APP_PATH" in
  /*) ;;
  *) die 'APP_PATH must be an absolute path' ;;
esac
case "$APP_PATH" in
  *.app|*.app/) ;;
  *) die 'APP_PATH must end with .app' ;;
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
    die 'cannot determine the current desktop user; run as the logged-in user or preserve SUDO_USER'
    ;;
esac
TARGET_UID=$(id -u "$TARGET_USER" 2>/dev/null || true)
case "$TARGET_UID" in
  ''|*[!0-9]*) die "cannot resolve UID for user $TARGET_USER" ;;
esac
TARGET_HOME=$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
if [ -z "$TARGET_HOME" ] || [ ! -d "$TARGET_HOME" ]; then
  TARGET_HOME=$(eval echo "~$TARGET_USER")
fi
[ -d "$TARGET_HOME" ] || die "cannot resolve home directory for user $TARGET_USER"

if [ -d "$APP_PATH" ]; then
  INSTALLED_BUNDLE=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' \
    "$APP_PATH/Contents/Info.plist" 2>/dev/null || true)
  if [ -n "$INSTALLED_BUNDLE" ] && [ "$INSTALLED_BUNDLE" != "$BUNDLE_ID" ]; then
    die "$APP_PATH has bundle id $INSTALLED_BUNDLE, expected $BUNDLE_ID"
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

printf 'tporter uninstaller\n'
printf '  User: %s (uid=%s)\n' "$TARGET_USER" "$TARGET_UID"
printf '  App : %s\n' "$APP_PATH"
printf '  Local identity/tokens: %s\n' "$TARGET_HOME/Library/Application Support/tporter"
printf '  Keychain: tporter Safe Storage / tporter Key\n'
printf '  Legacy proxy helpers: io.lanmusec.teleporter.helper, io.lanmusec.teleporter.nethelper\n'
printf '\n'

if [ "$DRY_RUN" -eq 1 ]; then
  printf 'Processes to stop:\n'
  pgrep -fl 'tporter|net-helper' 2>/dev/null | sed 's/^/  /' || true
  printf 'Files/directories to remove:\n'
  for p in "$APP_PATH" "${USER_PATHS[@]}" "${SYSTEM_PATHS[@]}" "${LEGACY_DAEMONS[@]}" \
    "${LEGACY_BINARIES[@]}" "${LEGACY_RUNTIME[@]}" "${LEGACY_STATE[@]}" "${LEGACY_LOGS[@]}"; do
    [ -e "$p" ] && printf '  %s\n' "$p"
  done
  TEMP_HINT=$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null || printf '/var/folders/.../T')
  printf '  %s/tporter-nethelper-%s (runtime socket directory, if present)\n' \
    "${TEMP_HINT%/}" "$TARGET_UID"
  printf '\nThis will unload legacy LaunchDaemons and remove the app, user data, Keychain items, and root helper.\n'
  printf 'dry-run complete: no files were modified.\n'
  exit 0
fi

if [ "$ASSUME_YES" -ne 1 ]; then
  cat <<EOF
Warning:
  - The app, local device identity/credential, tokens, logs, TUN/routes, and legacy privileged proxy services will be removed.
  - This device will be signed out; using tporter again requires re-enrollment.
  - The center-side device record is not removed; revoke it separately from the console devices page.
  - Other apps, other utun/VPN interfaces, the default route, and system DNS are not modified.

Type uninstall to confirm:
EOF
  read -r answer
  [ "$answer" = 'uninstall' ] || { printf 'Cancelled.\n'; exit 1; }
fi

if [ "$(id -u)" -ne 0 ]; then
  printf '\nAdministrator privileges are required to stop the root helper and remove system services.\n'
  sudo -v || die 'administrator privileges were not granted'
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
    printf '  removing %s\n' "$p"
    if ! as_root rm -rf -- "$p"; then
      printf '  failed to remove: %s\n' "$p" >&2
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

printf '\n== Stopping the app, engine, and net-helper ==\n'
if pgrep -x tporter >/dev/null 2>&1; then
  as_user pkill -TERM -x tporter >/dev/null 2>&1 || true
fi
if pgrep -x tporter-engine >/dev/null 2>&1; then
  as_user pkill -TERM -x tporter-engine >/dev/null 2>&1 || true
fi
sleep 2
if pgrep -x tporter >/dev/null 2>&1 || pgrep -x tporter-engine >/dev/null 2>&1; then
  printf '  processes did not exit within 2 seconds; forcing app/engine termination\n'
  as_root pkill -KILL -x tporter >/dev/null 2>&1 || true
  as_root pkill -KILL -x tporter-engine >/dev/null 2>&1 || true
fi

HELPER_NAME='tporter-net-helper'
if pgrep -x "$HELPER_NAME" >/dev/null 2>&1; then
  printf '  sending SIGTERM to the root net-helper\n'
  as_root pkill -TERM -x "$HELPER_NAME" >/dev/null 2>&1 || true
  if ! wait_gone_name "$HELPER_NAME"; then
    printf '  helper did not exit within 10 seconds; forcing termination (TUN/routes may remain)\n'
    as_root pkill -KILL -x "$HELPER_NAME" >/dev/null 2>&1 || true
    FAILED=1
  fi
else
  printf '  no running net-helper found\n'
fi

printf '\n== Unloading legacy proxy helper services ==\n'
for plist in "${LEGACY_DAEMONS[@]}"; do
  if [ -f "$plist" ]; then
    printf '  bootout %s\n' "$plist"
    as_root launchctl bootout system "$plist" >/dev/null 2>&1 || true
  fi
done
# If bootout fails, remove the job from the system domain so KeepAlive cannot restart it.
for label in io.lanmusec.teleporter.helper io.lanmusec.teleporter.nethelper; do
  as_root launchctl remove "$label" >/dev/null 2>&1 || true
done
# Terminate leftover processes by binary path as well.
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

printf '\n== Removing the app and local data ==\n'
remove_path "$APP_PATH"
for p in "${USER_PATHS[@]}" "${SYSTEM_PATHS[@]}"; do
  remove_path "$p"
done

# Chromium/Electron preferences cache (may be absent).
as_user defaults delete "$BUNDLE_ID" >/dev/null 2>&1 || true

# Remove the safeStorage key after identity.bin is gone.
printf '  removing Keychain items: tporter Safe Storage / tporter Key\n'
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

printf '\n== Checking for leftovers ==\n'
LEFTOVER=0
check_leftover() {
  local p=$1
  if [ -e "$p" ] || [ -L "$p" ]; then
    printf '  leftover: %s\n' "$p"
    LEFTOVER=1
  fi
}
check_leftover "$APP_PATH"
for p in "${USER_PATHS[@]}" "${SYSTEM_PATHS[@]}" "${LEGACY_DAEMONS[@]}" \
  "${LEGACY_BINARIES[@]}" "${LEGACY_RUNTIME[@]}" "${LEGACY_STATE[@]}" "${LEGACY_LOGS[@]}"; do
  check_leftover "$p"
done
if pgrep -x "$HELPER_NAME" >/dev/null 2>&1; then
  printf '  leftover process: net-helper\n'
  LEFTOVER=1
fi
if pgrep -x tporter >/dev/null 2>&1 || pgrep -x tporter-engine >/dev/null 2>&1; then
  printf '  leftover process: app/engine\n'
  LEFTOVER=1
fi
if launchctl list 2>/dev/null | grep -qiE 'lanmusec|tporter'; then
  printf '  leftover LaunchService entries:\n'
  launchctl list 2>/dev/null | grep -iE 'lanmusec|tporter' | sed 's/^/    /'
  LEFTOVER=1
fi
if as_user /usr/bin/security find-generic-password -s 'tporter Safe Storage' -a 'tporter Key' >/dev/null 2>&1; then
  printf '  leftover Keychain items: tporter Safe Storage / tporter Key\n'
  LEFTOVER=1
fi
ROUTES=$(netstat -rn -f inet 2>/dev/null | awk '$1 ~ /^10\.24[01]/ {print "  " $0}')
if [ -n "$ROUTES" ]; then
  printf '  leftover overlay routes (the helper may not have cleaned up; do not delete other utun interfaces):\n%s\n' "$ROUTES"
  LEFTOVER=1
fi
DEFAULT_IFACE=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
printf '  default route interface: %s\n' "${DEFAULT_IFACE:-unknown}"

printf '\n'
if [ "$LEFTOVER" -eq 0 ] && [ "$FAILED" -eq 0 ]; then
  printf 'tporter has been uninstalled.\n'
  printf 'The center device record must still be revoked from the console devices page (the local identity is gone, so it cannot be revoked automatically).\n'
  exit 0
fi
printf 'Uninstall completed, but leftovers were detected; clean them up manually using the paths/processes above and re-check after a reboot if needed.\n' >&2
exit 1
