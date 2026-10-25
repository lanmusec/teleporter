#!/bin/bash
# Privileged macOS utun/route/traffic smoke test.
#
# Must run as root on the macOS test machine. Requires an isolated test center
# and gateway; never point CENTER at production. The script creates only:
#   - a temporary utun and the center-authorized virtual-prefix route
#   - /var/db/tporter-nethelper-smoke-<uid>-<runid>
#   - a temporary directory under /tmp
# and removes them on exit. It does not touch an installed tporter helper,
# existing utun devices, or the system default route.
#
# Required environment:
#   CENTER           test center multiaddr (/ip4/.../tcp/.../p2p/...)
#   TP_CENTER_PASS   test account password (never commit it)
#   DRIVER_BIN       host tporter-client-driver binary
#   HELPER_BIN       host tporter-net-helper binary
# Optional:
#   CENTER_USER      default admin
#   TARGET_USER      user to run the engine as (default console user)
#   TARGET_OFFSET    virtual target offset, default 80
#   DNS_OFFSET       virtual DNS target offset, default 1
#   SMOKE_KEEP=1     preserve temp logs/ready output for debugging
set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "macos-smoke.sh: must run as root" >&2
  exit 2
fi
for name in CENTER TP_CENTER_PASS DRIVER_BIN HELPER_BIN; do
  if [ -z "${!name:-}" ]; then
    echo "macos-smoke.sh: $name is required" >&2
    exit 2
  fi
done
if [ ! -x "$DRIVER_BIN" ] || [ ! -x "$HELPER_BIN" ]; then
  echo "macos-smoke.sh: DRIVER_BIN/HELPER_BIN must be executable" >&2
  exit 2
fi
CENTER_USER=${CENTER_USER:-admin}
TARGET_USER=${TARGET_USER:-$(stat -f %Su /dev/console)}
case "$TARGET_USER" in ""|root|loginwindow|_mbsetupuser) echo "macos-smoke.sh: cannot determine target user" >&2; exit 2;; esac
if ! TARGET_UID=$(id -u "$TARGET_USER" 2>/dev/null) || [ -z "$TARGET_UID" ]; then
  echo "macos-smoke.sh: unknown target user $TARGET_USER" >&2
  exit 2
fi
TARGET_OFFSET=${TARGET_OFFSET:-80}
DNS_OFFSET=${DNS_OFFSET:-1}
case "$TARGET_OFFSET" in ''|*[!0-9]*) echo "macos-smoke.sh: TARGET_OFFSET must be numeric" >&2; exit 2;; esac
case "$DNS_OFFSET" in ''|*[!0-9]*) echo "macos-smoke.sh: DNS_OFFSET must be numeric" >&2; exit 2;; esac
PYTHON=$(command -v python3 2>/dev/null || true)
if [ -z "$PYTHON" ]; then
  echo "macos-smoke.sh: python3 is required" >&2
  exit 2
fi
BASE=$(mktemp -d /tmp/tporter-mac-smoke.XXXXXX) || exit 1
RUNID=$(basename "$BASE")
RT="$BASE/rt"
TOKEN="$BASE/token"
STATE_DIR="/var/db/tporter-nethelper-smoke-$TARGET_UID-$RUNID"
RESULT="$BASE/result.txt"
HELPER_LOG="$BASE/helper.log"
CLIENT_LOG="$BASE/client.log"
PING_LOG="$BASE/ping.log"
CURL_LOG="$BASE/curl.log"
UDP_LOG="$BASE/udp.log"
READY="$BASE/ready.json"
STATE="$BASE/state.json"
DRIVER_PIDFILE="$BASE/driver.pid"
HELPER_PID=
HELPER_WATCHDOG=
DRIVER_PID=
DRIVER_SUDO_PID=
IFACE=
VIP=
ROUTE=
TARGET=
DNS=
DEFAULT_BEFORE=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')

say() { printf '%s\n' "$*" | tee -a "$RESULT"; }
fail() { say "SMOKE_FAIL: $*"; }
cleanup() {
  set +e
  if [ -n "$DRIVER_PID" ] && kill -0 "$DRIVER_PID" 2>/dev/null; then
    kill -TERM "$DRIVER_PID" 2>/dev/null
    n=0
    while [ "$n" -lt 150 ] && kill -0 "$DRIVER_PID" 2>/dev/null; do n=$((n + 1)); sleep 0.1; done
    kill -9 "$DRIVER_PID" 2>/dev/null
  fi
  if [ -n "$DRIVER_SUDO_PID" ] && kill -0 "$DRIVER_SUDO_PID" 2>/dev/null; then
    kill -TERM "$DRIVER_SUDO_PID" 2>/dev/null
    n=0
    while [ "$n" -lt 50 ] && kill -0 "$DRIVER_SUDO_PID" 2>/dev/null; do n=$((n + 1)); sleep 0.1; done
    kill -9 "$DRIVER_SUDO_PID" 2>/dev/null
    wait "$DRIVER_SUDO_PID" 2>/dev/null
  fi
  if [ -n "$HELPER_PID" ]; then
    if kill -0 "$HELPER_PID" 2>/dev/null; then
      kill -TERM "$HELPER_PID" 2>/dev/null
      # The helper is a direct child; wait for it so its journal cleanup
      # completes and no zombie is mistaken for a live process.
      ( sleep 15; kill -9 "$HELPER_PID" 2>/dev/null ) &
      HELPER_WATCHDOG=$!
    fi
    wait "$HELPER_PID" 2>/dev/null
    if [ -n "$HELPER_WATCHDOG" ]; then
      kill "$HELPER_WATCHDOG" 2>/dev/null
      wait "$HELPER_WATCHDOG" 2>/dev/null
    fi
  fi
  # Keep the journal if the helper died before it could remove the capture:
  # a later helper start with this state dir can recover it. Never keep the
  # device credential or the caller token.
  if [ -f "$STATE_DIR/capture.json" ]; then
    say "SMOKE_RESIDUAL_JOURNAL=$STATE_DIR/capture.json"
  else
    rm -rf "$STATE_DIR"
  fi
  if [ -n "$IFACE" ] && ifconfig "$IFACE" >/dev/null 2>&1; then
    say "SMOKE_RESIDUAL_IFACE=$IFACE (remove the utun before rerunning)"
  fi
  rm -rf "$RT"
  rm -f "$STATE" "$TOKEN"
  if [ "${SMOKE_KEEP:-0}" = "1" ]; then
    chmod -R go-rwx "$BASE" 2>/dev/null
    say "SMOKE_ARTIFACTS=$BASE"
  else
    rm -rf "$BASE"
  fi
}
trap cleanup EXIT
chmod 700 "$BASE"
mkdir -p "$RT"
chown "$TARGET_USER" "$BASE" "$RT"
openssl rand -hex 32 > "$TOKEN"
chown "$TARGET_USER" "$TOKEN"
chmod 600 "$TOKEN"

say "target_user=$TARGET_USER uid=$TARGET_UID default_interface_before=$DEFAULT_BEFORE"
say "center=$CENTER"

# Isolate from a production helper: use a per-run state dir and socket, but the
# same privileged helper binary.
"$HELPER_BIN" run --state-dir "$STATE_DIR" --socket "$RT/control.sock" \
  --conduit "$RT/conduit.sock" --token-file "$TOKEN" --allow-uid "$TARGET_UID" \
  --log-level debug > "$HELPER_LOG" 2>&1 &
HELPER_PID=$!
chmod 644 "$HELPER_LOG" 2>/dev/null
n=0
while [ "$n" -lt 150 ] && [ ! -S "$RT/control.sock" ]; do n=$((n + 1)); sleep 0.1; done
if [ ! -S "$RT/control.sock" ]; then
  fail "net-helper control socket did not appear"
  tail -40 "$HELPER_LOG"
  exit 1
fi
say "net_helper_pid=$HELPER_PID"

ATTEMPT=0
while [ "$ATTEMPT" -lt 3 ]; do
  ATTEMPT=$((ATTEMPT + 1))
  rm -f "$READY" "$STATE" "$DRIVER_PIDFILE"
  # The sh wrapper records the exact driver PID so cleanup can never signal an
  # unrelated process that happens to share the binary path.
  /usr/bin/sudo -n -u "$TARGET_USER" env TP_CENTER_PASS="$TP_CENTER_PASS" \
    /bin/sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$DRIVER_PIDFILE" \
    "$DRIVER_BIN" -center "$CENTER" -user "$CENTER_USER" -device-name "mac-smoke" \
    -state "$STATE" -ready "$READY" \
    -helper-socket "$RT/control.sock" -helper-token-file "$TOKEN" \
    -tun tpovl0 -mtu 1350 -timeout 180s -log-level debug > "$CLIENT_LOG" 2>&1 &
  DRIVER_SUDO_PID=$!
  n=0
  while [ "$n" -lt 100 ] && [ ! -s "$DRIVER_PIDFILE" ]; do n=$((n + 1)); sleep 0.05; done
  DRIVER_PID=$(tr -d '[:space:]' < "$DRIVER_PIDFILE" 2>/dev/null || true)
  n=0
  while [ "$n" -lt 600 ] && [ ! -f "$READY" ]; do
    if [ -n "$DRIVER_PID" ] && ! kill -0 "$DRIVER_PID" 2>/dev/null; then break; fi
    if [ -z "$DRIVER_PID" ] && ! kill -0 "$DRIVER_SUDO_PID" 2>/dev/null; then break; fi
    n=$((n + 1))
    sleep 0.1
  done
  [ -f "$READY" ] && break
  say "client_attempt_${ATTEMPT}_failed"
  tail -12 "$CLIENT_LOG"
  if [ -n "$DRIVER_PID" ]; then
    kill -TERM "$DRIVER_PID" 2>/dev/null
    n=0
    while [ "$n" -lt 100 ] && kill -0 "$DRIVER_PID" 2>/dev/null; do n=$((n + 1)); sleep 0.1; done
    kill -9 "$DRIVER_PID" 2>/dev/null
  fi
  wait "$DRIVER_SUDO_PID" 2>/dev/null
  DRIVER_PID=
  DRIVER_SUDO_PID=
  sleep 2
done
if [ ! -f "$READY" ]; then
  fail "client did not become ready after 3 attempts"
  tail -60 "$CLIENT_LOG"
  exit 1
fi
chmod 644 "$CLIENT_LOG" 2>/dev/null
VIP=$("$PYTHON" -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$READY" 2>/dev/null)
ROUTE=$("$PYTHON" -c 'import json,sys;print(json.load(open(sys.argv[1]))["routes"][0])' "$READY" 2>/dev/null)
CAP=$("$PYTHON" -c 'import json,sys;print(json.load(open(sys.argv[1])).get("capture_state") or "")' "$READY" 2>/dev/null)
RELAY=$("$PYTHON" -c 'import json,sys;print(json.load(open(sys.argv[1])).get("active_relay") or "")' "$READY" 2>/dev/null)
IFACE=${CAP#helper:}
TARGET=$("$PYTHON" -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1],strict=False).network_address + int(sys.argv[2]))' "$ROUTE" "$TARGET_OFFSET" 2>/dev/null)
DNS=$("$PYTHON" -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1],strict=False).network_address + int(sys.argv[2]))' "$ROUTE" "$DNS_OFFSET" 2>/dev/null)
say "client_pid=${DRIVER_PID:-unknown} vip=$VIP route=$ROUTE iface=$IFACE relay=$RELAY"
say "target=$TARGET dns=$DNS"
if [ -z "$VIP" ] || [ -z "$ROUTE" ] || [ -z "$IFACE" ] || [ "$IFACE" = "$CAP" ] || [ -z "$RELAY" ]; then
  fail "ready state missing VIP/route/capture/relay"
  exit 1
fi
if ! "$PYTHON" -c 'import ipaddress,sys
n = ipaddress.ip_network(sys.argv[1], strict=False)
raise SystemExit(0 if ipaddress.ip_address(sys.argv[2]) in n and ipaddress.ip_address(sys.argv[3]) in n else 1)' \
    "$ROUTE" "$TARGET" "$DNS"; then
  fail "TARGET_OFFSET/DNS_OFFSET fall outside $ROUTE"
  exit 1
fi

IFCONFIG_OUT=$(ifconfig "$IFACE" 2>&1)
if ! printf '%s' "$IFCONFIG_OUT" | grep -q "inet $VIP "; then
  fail "utun interface does not carry VIP"
  printf '%s\n' "$IFCONFIG_OUT"
  exit 1
fi
say "utun_ok=$IFACE inet=$VIP"

ROUTE_INFO=$(route -n get "$TARGET" 2>&1)
if ! printf '%s' "$ROUTE_INFO" | grep -q "interface: $IFACE"; then
  fail "virtual target is not routed via $IFACE"
  printf '%s\n' "$ROUTE_INFO"
  exit 1
fi
say "route_ok=$IFACE"

DEFAULT_AFTER=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
if [ "$DEFAULT_AFTER" = "$IFACE" ] || printf '%s' "$DEFAULT_AFTER" | grep -q '^utun'; then
  fail "default route unexpectedly uses $IFACE"
  exit 1
fi
if [ "$DEFAULT_BEFORE" != "$DEFAULT_AFTER" ]; then
  fail "default interface changed: $DEFAULT_BEFORE -> $DEFAULT_AFTER"
  exit 1
fi
say "default_route_ok=$DEFAULT_AFTER"

if ! ping -S "$VIP" -c 3 -W 3000 "$TARGET" > "$PING_LOG" 2>&1; then
  fail "ICMP through overlay failed"
  tail -20 "$PING_LOG"
  exit 1
fi
if ! grep -Eq '3 packets received|0\.0% packet loss' "$PING_LOG"; then
  fail "ICMP through overlay lost packets"
  tail -20 "$PING_LOG"
  exit 1
fi
chmod 644 "$PING_LOG" 2>/dev/null
say "icmp_ok=$(tail -2 "$PING_LOG" | tr '\n' ' ')"

CURL_CODE=$(curl -k -sS --interface "$VIP" --max-time 15 -o /dev/null -w '%{http_code}' "https://$TARGET/" 2>"$CURL_LOG")
chmod 644 "$CURL_LOG" 2>/dev/null
if [ "$CURL_CODE" != "200" ]; then
  fail "HTTPS through overlay returned $CURL_CODE"
  tail -10 "$CURL_LOG"
  exit 1
fi
say "https_ok=$CURL_CODE"

if ! /usr/bin/sudo -n -u "$TARGET_USER" "$PYTHON" - "$VIP" "$DNS" > "$UDP_LOG" 2>&1 <<'PY'
import socket, sys
vip, dns = sys.argv[1], sys.argv[2]
q = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((vip, 0)); s.settimeout(5)
s.sendto(q, (dns, 53))
data, _ = s.recvfrom(2048)
if len(data) < 12 or data[:2] != q[:2]:
    raise SystemExit(1)
print("udp_dns_ok", len(data))
PY
then
  fail "UDP DNS through overlay failed"
  tail -20 "$UDP_LOG"
  exit 1
fi
chmod 644 "$UDP_LOG" 2>/dev/null
say "udp_ok=$(tail -1 "$UDP_LOG")"

kill -TERM "$DRIVER_PID" 2>/dev/null
n=0
while [ "$n" -lt 300 ] && kill -0 "$DRIVER_PID" 2>/dev/null; do n=$((n + 1)); sleep 0.1; done
if kill -0 "$DRIVER_PID" 2>/dev/null; then
  fail "client did not exit after SIGTERM"
  kill -9 "$DRIVER_PID" 2>/dev/null
  exit 1
fi
wait "$DRIVER_SUDO_PID" 2>/dev/null
say "client_exited=ok"
n=0
while [ "$n" -lt 200 ]; do
  if ! ifconfig "$IFACE" >/dev/null 2>&1 && [ ! -f "$STATE_DIR/capture.json" ]; then break; fi
  n=$((n + 1))
  sleep 0.1
done
if ifconfig "$IFACE" >/dev/null 2>&1; then
  fail "utun interface remained after client exit"
  exit 1
fi
if [ -f "$STATE_DIR/capture.json" ]; then
  fail "helper journal remained after client exit"
  exit 1
fi
ROUTE_AFTER=$(route -n get "$TARGET" 2>/dev/null | awk '/interface:/{print $2}')
if [ "$ROUTE_AFTER" = "$IFACE" ]; then
  fail "virtual route remained after client exit"
  exit 1
fi
DRIVER_PID=
DRIVER_SUDO_PID=
say "cleanup_ok=utun_and_route_and_journal_removed"
say "SMOKE_PASS"
exit 0
