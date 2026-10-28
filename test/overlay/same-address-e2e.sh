#!/usr/bin/env bash
# Isolated B-2 E2E: two sites expose the same real /32. The center must mark
# both targets as conflicting/virtual, the client must install no real route,
# and both distinct virtual addresses must reach their own LAN target.
#
# The test owns a dedicated bridge, two gateway/LAN namespaces, one client
# namespace, one in-memory tcenter, one trelay and unique ports. It does not
# modify host sysctls, routes, DNS, or any production service.
#
# Required environment:
#   TP_CENTER_PASS   password for the temporary admin account
#   TCENTER_BIN, TRELAY_BIN, TGATEWAY_BIN, CLIENT_BIN, NETHELPER_BIN
#
# Optional:
#   ADMIN_USER, KEEP_LOGS
#
# This script must run as root on Linux. It prints SAME_ADDRESS_E2E_OK only
# after cleanup and the final production-port/DNS checks have succeeded.
set -u
umask 077

TCENTER_BIN=${TCENTER_BIN:-/root/tp-multisite-e2e/bin/tcenter}
TRELAY_BIN=${TRELAY_BIN:-/root/tp-multisite-e2e/bin/trelay}
TGATEWAY_BIN=${TGATEWAY_BIN:-/root/tp-multisite-e2e/bin/tgateway}
CLIENT_BIN=${CLIENT_BIN:-/root/tp-multisite-e2e/bin/tporter-client-driver}
NETHELPER_BIN=${NETHELPER_BIN:-/root/tp-multisite-e2e/bin/tporter-net-helper}
ADMIN_USER=${ADMIN_USER:-e2e-same-address-admin}
KEEP_LOGS=${KEEP_LOGS:-0}

BR=tpb2-br
CLI_NS=tpb2-cli
HOST_IP=10.250.0.1
CLI_IP=10.250.5.2
CENTER_PORT=47201
HTTP_PORT=47202
RELAY_PORT=47203
GW_P2P_PORTS=(46101 46102)
REAL_PREFIX=192.168.121.0/24
REAL_TARGET=192.168.121.2
LAN_GWS=(192.168.121.1 192.168.121.3)
TRANSITS=(10.250.1.2 10.250.2.2)
MTU=1350

GW_NS=(tpb2-gw1 tpb2-gw2)
LAN_NS=(tpb2-lan1 tpb2-lan2)
GW_PIDS=()
GW_LOG=()
GW_PEER=()
ENROLL_TOKENS=()
SERVER_PIDS=()
CENTER_PID=
RELAY_PID=
HELPER_PID=
CLIENT_PID=
CLEANED=0
PROD_SNAPSHOT=
DNS_SNAPSHOT=

TMP=$(mktemp -d /tmp/tp-same-address-e2e.XXXXXX) || { echo "mktemp failed" >&2; exit 1; }
CENTER_LOG=$TMP/tcenter.log
RELAY_LOG=$TMP/trelay.log
HELPER_LOG=$TMP/helper.log
CLIENT_LOG=$TMP/client.log
COOKIE=$TMP/cookies.txt
READY=$TMP/client-ready.json
HELPER_STATE=$TMP/helper-state
HELPER_SOCK=$TMP/helper.sock
HELPER_TOKEN=$TMP/helper.token
ADMIN_BASE="http://127.0.0.1:$HTTP_PORT"
NETWORK_ID=e2e-same-address
NETWORK_NAME="same-address conflict e2e"

log() { printf '== %s ==\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
note() { printf 'INFO: %s\n' "$*"; }

cleanup() {
  [ "$CLEANED" -eq 1 ] && return 0
  CLEANED=1
  local pid ns
  for pid in "$CLIENT_PID" "$HELPER_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  for pid in "${SERVER_PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  for pid in "${GW_PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null
  [ -n "$CENTER_PID" ] && kill "$CENTER_PID" 2>/dev/null
  sleep 1
  for pid in "$CLIENT_PID" "$HELPER_PID" "${SERVER_PIDS[@]:-}" "${GW_PIDS[@]:-}" "$RELAY_PID" "$CENTER_PID"; do
    [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
  done
  for ns in "$CLI_NS" "${GW_NS[@]:-}" "${LAN_NS[@]:-}"; do
    [ -n "$ns" ] && ip netns del "$ns" 2>/dev/null
  done
  ip link del "$BR" 2>/dev/null
  if [ "$KEEP_LOGS" != "1" ]; then
    rm -rf "$TMP"
  else
    echo "kept logs in $TMP" >&2
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

collect_debug() {
  local idx
  echo "== diagnostics ==" >&2
  [ -f "$CENTER_LOG" ] && { echo "-- center --" >&2; tail -60 "$CENTER_LOG" >&2; }
  [ -f "$RELAY_LOG" ] && { echo "-- relay --" >&2; tail -60 "$RELAY_LOG" >&2; }
  for idx in 0 1; do
    local logf="${GW_LOG[$idx]:-}"
    [ -n "$logf" ] && [ -f "$logf" ] && { echo "-- gateway $((idx+1)) --" >&2; tail -100 "$logf" >&2; }
  done
  [ -f "$HELPER_LOG" ] && { echo "-- helper --" >&2; tail -60 "$HELPER_LOG" >&2; }
  [ -f "$CLIENT_LOG" ] && { echo "-- client --" >&2; tail -100 "$CLIENT_LOG" >&2; }
  for idx in 0 1; do
    local ns=${GW_NS[$idx]}
    echo "-- gateway $((idx+1)) routes/nft --" >&2
    ip netns exec "$ns" ip -4 route show 2>&1 | tail -20 >&2
    ip netns exec "$ns" nft list ruleset 2>&1 | tail -40 >&2
  done
  echo "-- client routes --" >&2
  ip netns exec "$CLI_NS" ip -4 route show 2>&1 | tail -30 >&2
}

fail() {
  echo "FAIL: $*" >&2
  collect_debug
  cleanup
  echo "SAME_ADDRESS_E2E_FAIL: $*" >&2
  exit 1
}

wait_until() {
  local desc=$1 timeout=$2
  shift 2
  local end=$((SECONDS + timeout))
  while [ "$SECONDS" -lt "$end" ]; do
    if "$@"; then return 0; fi
    sleep 0.5
  done
  echo "timeout after ${timeout}s waiting for $desc" >&2
  return 1
}

retry_cmd() {
  local desc=$1 timeout=$2
  shift 2
  local end=$((SECONDS + timeout)) out rc
  while [ "$SECONDS" -lt "$end" ]; do
    out=$("$@" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ]; then
      pass "$desc"
      [ -n "$out" ] && printf '%s\n' "$out"
      return 0
    fi
    sleep 1
  done
  echo "FAIL: $desc" >&2
  [ -n "${out:-}" ] && echo "$out" >&2
  return 1
}

wait_pid_gone() {
  local pid=$1 end=$((SECONDS + 30))
  while [ "$SECONDS" -lt "$end" ]; do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.2
  done
  return 1
}

prod_listeners() {
  ss -H -lnut 2>/dev/null | grep -E ':(4001|4002|80|443|9101)\b' | sort
}

dns_snapshot() {
  local f
  for f in /etc/resolv.conf /etc/hosts /etc/nsswitch.conf /etc/systemd/resolved.conf; do
    [ -f "$f" ] || continue
    printf '%s ' "$f"
    sha256sum "$f" | awk '{print $1}'
  done
}

preflight() {
  [ "$(id -u)" -eq 0 ] || fail "must run as root"
  [ -c /dev/net/tun ] || fail "/dev/net/tun is missing"
  : "${TP_CENTER_PASS:?TP_CENTER_PASS is required}"
  local tool bin
  for tool in ip nft python3 curl ping timeout ss sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing tool: $tool"
  done
  for bin in "$TCENTER_BIN" "$TRELAY_BIN" "$TGATEWAY_BIN" "$CLIENT_BIN" "$NETHELPER_BIN"; do
    [ -x "$bin" ] || fail "binary is not executable: $bin"
  done
  local ns
  for ns in "$CLI_NS" "${GW_NS[@]}" "${LAN_NS[@]}"; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then fail "leftover netns: $ns"; fi
  done
  if ip link show "$BR" >/dev/null 2>&1; then fail "leftover bridge: $BR"; fi
  if ip -4 addr show | grep -q '10\.250\.'; then fail "10.250.0.0/16 address already configured on host"; fi
  if ip -4 route show | grep -qE '(^| )10\.250\.'; then fail "10.250.0.0/16 route already configured on host"; fi
  local ports
  ports=$(ss -H -lnut 2>/dev/null | grep -E ':4720[123]\b' || true)
  [ -z "$ports" ] || fail "test ports already in use: $ports"
  PROD_SNAPSHOT=$(prod_listeners)
  DNS_SNAPSHOT=$(dns_snapshot)
  note "production listener baseline: $(printf '%s' "$PROD_SNAPSHOT" | grep -c . || true) socket(s)"
  log "preflight complete; workdir $TMP"
}

write_python_helpers() {
  cat > "$TMP/lan_server.py" <<'PY'
#!/usr/bin/env python3
import argparse, signal, socket, socketserver, threading

parser = argparse.ArgumentParser()
parser.add_argument("--tcp-ports", default="8080,22")
parser.add_argument("--udp-port", type=int, default=9090)
parser.add_argument("--udp-addresses", default="")
parser.add_argument("--log", required=True)
parser.add_argument("--ready", required=True)
args = parser.parse_args()
lock = threading.Lock()
stop = threading.Event()

def record(line):
    with lock:
        with open(args.log, "a", encoding="utf-8") as f:
            f.write(line + "\n")

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        peer_ip, peer_port = self.request.getpeername()
        local_ip, local_port = self.request.getsockname()
        record(f"tcp {peer_ip} {peer_port} {local_ip} {local_port}")
        self.request.settimeout(120)
        data = bytearray()
        try:
            while len(data) <= 8 * 1024 * 1024:
                chunk = self.request.recv(65536)
                if not chunk:
                    break
                data.extend(chunk)
            if data:
                self.request.sendall(data)
        except Exception as exc:
            record(f"tcp-error {peer_ip} {local_ip} {local_port} {exc!r}")
        finally:
            try:
                self.request.close()
            except OSError:
                pass

class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

def udp_loop(port, bind_addr):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_addr, port))
    sock.settimeout(1.0)
    while not stop.is_set():
        try:
            data, peer = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        record(f"udp {peer[0]} {peer[1]} {bind_addr} {port}")
        try:
            sock.sendto(data, peer)
        except OSError:
            pass
    sock.close()

servers = []
for raw in args.tcp_ports.split(","):
    port = int(raw)
    srv = TCPServer(("0.0.0.0", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    servers.append(srv)
for addr in [a.strip() for a in args.udp_addresses.split(",") if a.strip()]:
    threading.Thread(target=udp_loop, args=(args.udp_port, addr), daemon=True).start()
with open(args.ready, "w", encoding="utf-8") as f:
    f.write("ready\n")

def _stop(_signum, _frame):
    stop.set()

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
stop.wait()
for srv in servers:
    srv.shutdown()
    srv.server_close()
PY

  cat > "$TMP/lancheck.py" <<'PY'
#!/usr/bin/env python3
import argparse, socket, sys

def payload(size):
    pattern = bytes(range(256))
    return (pattern * (size // len(pattern) + 1))[:size]

def tcp(args):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((args.src, 0))
    s.settimeout(args.connect_timeout)
    try:
        s.connect((args.dst, args.port))
    except OSError as exc:
        if args.deny:
            print(f"denied-by-gateway {type(exc).__name__}")
            return 0
        raise
    if args.deny:
        print("unexpected TCP accept on denied port")
        return 1
    s.settimeout(180)
    body = payload(args.size)
    s.sendall(body)
    s.shutdown(socket.SHUT_WR)
    received = bytearray()
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        received.extend(chunk)
    s.close()
    if bytes(received) != body:
        print(f"TCP echo mismatch: sent={len(body)} got={len(received)}")
        return 1
    print(f"tcp-ok src={args.src} dst={args.dst}:{args.port} bytes={len(body)}")
    return 0

def udp(args):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((args.src, 0))
    s.settimeout(5)
    body = payload(args.size)
    s.sendto(body, (args.dst, args.port))
    data, _ = s.recvfrom(65535)
    s.close()
    if data != body:
        print(f"UDP echo mismatch: sent={len(body)} got={len(data)}")
        return 1
    print(f"udp-ok src={args.src} dst={args.dst}:{args.port} bytes={len(body)}")
    return 0

parser = argparse.ArgumentParser()
parser.add_argument("mode", choices=["tcp", "udp"])
parser.add_argument("--src", required=True)
parser.add_argument("--dst", required=True)
parser.add_argument("--port", type=int, required=True)
parser.add_argument("--size", type=int, default=256)
parser.add_argument("--connect-timeout", type=float, default=5.0)
parser.add_argument("--deny", action="store_true")
args = parser.parse_args()
try:
    sys.exit(tcp(args) if args.mode == "tcp" else udp(args))
except Exception as exc:
    print(f"{args.mode} failed: {exc!r}")
    sys.exit(1)
PY

  cat > "$TMP/ready_field.py" <<'PY'
#!/usr/bin/env python3
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
key = sys.argv[2]
if key.startswith("target:"):
    real = key.split(":", 1)[1]
    field = sys.argv[3] if len(sys.argv) > 3 else "access_address"
    for target in d.get("access_grants") or []:
        if target.get("real_address") == real:
            print(target.get(field, ""))
            sys.exit(0)
    sys.exit(1)
value = d.get(key)
if isinstance(value, list):
    print(len(value))
elif isinstance(value, bool):
    print("true" if value else "false")
else:
    print(value if value is not None else "")
PY

  cat > "$TMP/target_by_gw.py" <<'PY'
#!/usr/bin/env python3
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
gw, field = sys.argv[2], sys.argv[3]
for target in d.get("access_grants") or []:
    if target.get("gateway_peer") == gw:
        print(target.get(field, ""))
        sys.exit(0)
sys.exit(1)
PY

  cat > "$TMP/check_peer.py" <<'PY'
#!/usr/bin/env python3
import sys

path, proto, peer, dst, port, minimum = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
count = 0
try:
    lines = open(path, encoding="utf-8").read().splitlines()
except FileNotFoundError:
    lines = []
for line in lines:
    parts = line.split()
    if len(parts) >= 5 and parts[0] == proto and parts[1] == peer and parts[3] == dst and parts[4] == port:
        count += 1
if count < minimum:
    print(f"{path}: {proto} {peer}->{dst}:{port} count={count} want>={minimum}")
    sys.exit(1)
print(f"{path}: {proto} {peer}->{dst}:{port} count={count}")
PY

  cat > "$TMP/check_overlay_b2.py" <<'PY'
#!/usr/bin/env python3
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
relay = sys.argv[2]
sites = d.get("gateways") or []
errors = []
if len(sites) != 2:
    errors.append(f"gateways={len(sites)} want 2")
virtuals = []
for site in sites:
    caps = set(site.get("capabilities") or [])
    if "access-grant-real-v1" not in caps:
        errors.append(f"{site.get('peer_id')}: missing access-grant-real-v1")
    mappings = site.get("mappings") or []
    if len(mappings) != 1:
        errors.append(f"{site.get('peer_id')}: mappings={len(mappings)} want 1")
        continue
    mapping = mappings[0]
    if mapping.get("real_prefix") != "192.168.121.0/24":
        errors.append(f"{site.get('peer_id')}: real_prefix={mapping.get('real_prefix')}")
    if mapping.get("mode") != "virtual":
        errors.append(f"{site.get('peer_id')}: conflicting mapping mode={mapping.get('mode')} want virtual")
    virtuals.append(mapping.get("virtual_prefix"))
    for raw in site.get("relay_addrs") or []:
        if f"/p2p/{relay}" not in raw:
            errors.append(f"{site.get('peer_id')}: relay not pinned to {relay}: {raw}")
if len(set(virtuals)) != len(virtuals) or any(not v for v in virtuals):
    errors.append(f"virtual prefixes not distinct: {virtuals}")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"center overlay ok: 2 sites on the same real prefix with distinct virtual prefixes {virtuals}")
PY

  cat > "$TMP/check_center_b2.py" <<'PY'
#!/usr/bin/env python3
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
peers = set(sys.argv[2:])
targets = d.get("access_grants") or []
errors = []
if len(targets) != 2:
    errors.append(f"targets={len(targets)} want 2")
virtuals = set()
groups = set()
for t in targets:
    if t.get("real_prefix") != "192.168.121.2/32":
        errors.append(f"{t.get('name')}: real_prefix={t.get('real_prefix')}")
    if t.get("gateway_peer_id") not in peers:
        errors.append(f"{t.get('name')}: gateway={t.get('gateway_peer_id')}")
    if not t.get("conflict"):
        errors.append(f"{t.get('name')}: not marked conflict")
    if t.get("recommended_mode") != "virtual":
        errors.append(f"{t.get('name')}: recommended_mode={t.get('recommended_mode')}")
    if not t.get("site_online"):
        errors.append(f"{t.get('name')}: site_online=false")
    if t.get("unavailable_reason"):
        errors.append(f"{t.get('name')}: unavailable={t.get('unavailable_reason')}")
    vp = t.get("virtual_prefix", "")
    if not vp:
        errors.append(f"{t.get('name')}: missing virtual_prefix")
    virtuals.add(vp)
    groups.add(t.get("conflict_group", ""))
    if t.get("recommended_address") != vp.split("/")[0]:
        errors.append(f"{t.get('name')}: recommended_address={t.get('recommended_address')} virtual={vp}")
if len(virtuals) != 2:
    errors.append(f"virtual prefixes not distinct: {sorted(virtuals)}")
if len(groups) != 1 or "" in groups:
    errors.append(f"conflict groups={sorted(groups)}")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"center targets ok: {len(targets)} conflicting targets, both recommended virtual")
for t in targets:
    print(f"  {t.get('name')}: real={t.get('real_prefix')} virtual={t.get('virtual_prefix')} "
          f"group={t.get('conflict_group')} site={t.get('region')}")
PY

  cat > "$TMP/check_client_b2.py" <<'PY'
#!/usr/bin/env python3
import ipaddress, json, sys

path, center_path = sys.argv[1], sys.argv[2]
d = json.load(open(path, encoding="utf-8"))
center = json.load(open(center_path, encoding="utf-8"))
targets = d.get("access_grants") or []
routes = d.get("routes") or []
gateways = d.get("gateways") or []
errors = []
if len(gateways) != 2:
    errors.append(f"gateways={len(gateways)} want 2")
if len(routes) != 2:
    errors.append(f"routes={len(routes)} want 2")
if len(targets) != 2:
    errors.append(f"targets={len(targets)} want 2")
if not d.get("virtual_ip"):
    errors.append("empty virtual_ip")
if not d.get("active_relay"):
    errors.append("empty active_relay")
center_by_peer = {t.get("gateway_peer_id"): t for t in center.get("access_grants") or []}
virtuals = set()
for t in targets:
    if t.get("real_address") != "192.168.121.2":
        errors.append(f"{t.get('name')}: real_address={t.get('real_address')}")
    if not t.get("conflict"):
        errors.append(f"{t.get('name')}: client conflict=false")
    if t.get("access_mode") != "virtual":
        errors.append(f"{t.get('name')}: access_mode={t.get('access_mode')}")
    if t.get("access_address") != t.get("virtual_address"):
        errors.append(f"{t.get('name')}: access={t.get('access_address')} virtual={t.get('virtual_address')}")
    if t.get("route_state") != "active":
        errors.append(f"{t.get('name')}: route_state={t.get('route_state')} reason={t.get('reason')}")
    if t.get("reason"):
        errors.append(f"{t.get('name')}: unexpected reason={t.get('reason')}")
    virtual = t.get("virtual_address", "")
    virtuals.add(virtual)
    if not any(ipaddress.ip_address(virtual) in ipaddress.ip_network(prefix) for prefix in routes):
        errors.append(f"{t.get('name')}: virtual {virtual} outside client routes {routes}")
    owner = center_by_peer.get(t.get("gateway_peer"), {}).get("virtual_prefix", "").split("/")[0]
    if not owner or owner != virtual:
        errors.append(f"{t.get('name')}: client virtual {virtual} != center virtual {owner}")
if len(virtuals) != 2:
    errors.append(f"client virtual addresses not distinct: {sorted(virtuals)}")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"client targets ok: both conflicting targets use distinct virtual addresses")
for t in targets:
    print(f"  gw={t.get('gateway_peer')} real={t.get('real_address')} virtual={t.get('virtual_address')} "
          f"mode={t.get('access_mode')} state={t.get('route_state')}")
PY

  cat > "$TMP/gw_status_check.py" <<'PY'
#!/usr/bin/env python3
import json, sys

kind = sys.argv[1]
d = json.load(sys.stdin)
if kind == "ready":
    sys.exit(0 if d.get("ready") and len(d.get("relays") or []) >= 1 else 1)
if kind == "sessions":
    sys.exit(0 if d.get("sessions") == 1 else 1)
print(f"unknown check {kind}", file=sys.stderr)
sys.exit(2)
PY
}

setup_network() {
  log "creating isolated bridge and same-address namespaces"
  ip link add "$BR" type bridge || fail "create bridge"
  ip addr add "$HOST_IP/16" dev "$BR" || fail "bridge address"
  ip link set "$BR" up || fail "bridge up"

  local idx n gw lan
  for idx in 0 1; do
    n=$((idx + 1))
    gw=${GW_NS[$idx]}
    lan=${LAN_NS[$idx]}
    ip netns add "$gw" || fail "create $gw"
    ip netns add "$lan" || fail "create $lan"
    ip -n "$gw" link set lo up || fail "$gw lo"
    ip -n "$lan" link set lo up || fail "$lan lo"

    ip link add "tpb2-b${n}t" type veth peer name "tpb2-g${n}t" || fail "veth transit $n"
    ip link set "tpb2-g${n}t" netns "$gw" || fail "move transit $n"
    ip link set "tpb2-b${n}t" master "$BR" || fail "bridge transit $n"
    ip link set "tpb2-b${n}t" up || fail "up transit $n"
    ip -n "$gw" link set "tpb2-g${n}t" name transit0 || fail "rename transit $n"
    ip -n "$gw" addr add "${TRANSITS[$idx]}/16" dev transit0 || fail "addr transit $n"
    ip -n "$gw" link set transit0 up || fail "up transit $n"

    ip link add "tpb2-l${n}g" type veth peer name "tpb2-g${n}l" || fail "veth lan $n"
    ip link set "tpb2-g${n}l" netns "$gw" || fail "move gw lan $n"
    ip link set "tpb2-l${n}g" netns "$lan" || fail "move lan $n"
    ip -n "$gw" link set "tpb2-g${n}l" name lan0 || fail "gw rename lan $n"
    ip -n "$gw" addr add "${LAN_GWS[$idx]}/24" dev lan0 || fail "gw lan addr $n"
    ip -n "$gw" link set lan0 up || fail "gw lan up $n"
    ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1 || fail "gw forward $n"
    for f in all default lan0; do
      ip netns exec "$gw" sysctl -qw "net.ipv4.conf.$f.rp_filter=0" || fail "gw rp_filter $n ($f)"
    done

    ip -n "$lan" link set "tpb2-l${n}g" name lan0 || fail "lan rename $n"
    ip -n "$lan" addr add "$REAL_TARGET/24" dev lan0 || fail "lan target addr $n"
    ip -n "$lan" link set lan0 up || fail "lan up $n"
    ip -n "$lan" route add default via "${LAN_GWS[$idx]}" dev lan0 || fail "lan default $n"
  done

  ip netns add "$CLI_NS" || fail "create client ns"
  ip link add tpb2-c1h type veth peer name tpb2-c1c || fail "client veth"
  ip link set tpb2-c1c netns "$CLI_NS" || fail "move client veth"
  ip link set tpb2-c1h master "$BR" || fail "attach client veth"
  ip link set tpb2-c1h up || fail "up client veth"
  ip -n "$CLI_NS" link set lo up || fail "client lo"
  ip -n "$CLI_NS" link set tpb2-c1c name transit0 || fail "client rename"
  ip -n "$CLI_NS" addr add "$CLI_IP/16" dev transit0 || fail "client address"
  ip -n "$CLI_NS" link set transit0 up || fail "client link"
  ip -n "$CLI_NS" route add default via "$HOST_IP" dev transit0 || fail "client default"
  pass "two LAN namespaces share $REAL_PREFIX and target $REAL_TARGET"
}

start_target_servers() {
  local idx n lan ready logf
  for idx in 0 1; do
    n=$((idx + 1))
    lan=${LAN_NS[$idx]}
    ready=$TMP/lan$n.ready
    logf=$TMP/lan$n-peer.log
    : > "$logf"
    ip netns exec "$lan" python3 "$TMP/lan_server.py" \
      --tcp-ports 8080,22 --udp-port 9090 \
      --udp-addresses "$REAL_TARGET" \
      --log "$logf" --ready "$ready" \
      > "$TMP/lan$n-server.log" 2>&1 &
    SERVER_PIDS+=("$!")
    wait_until "LAN$n target server" 10 test -f "$ready" || fail "LAN$n server did not bind"
    pass "LAN$n target server bound $REAL_TARGET (tcp/8080,tcp/22,udp/9090)"
  done
}

start_center() {
  log "starting in-memory tcenter"
  cat > "$TMP/tcenter.yaml" <<EOF
tcenter:
  listen: [/ip4/$HOST_IP/udp/$CENTER_PORT/quic-v1]
  identity_key: $TMP/tcenter.key
  http_listen: 127.0.0.1:$HTTP_PORT
  lease_ttl: 60s
  overlay:
    pool: 10.240.0.0/12
    client_pool: 10.240.0.0/16
    network_pool: 10.241.0.0/16
    reserved: [10.240.255.0/24]
    renew_interval: 2s
    lease_ttl: 6s
    access_grant_real_access: true
  store:
    dsn: ""
  admin_user: $ADMIN_USER
  admin_password: "$TP_CENTER_PASS"
  log: {level: info}
EOF
  "$TCENTER_BIN" -c "$TMP/tcenter.yaml" > "$CENTER_LOG" 2>&1 &
  CENTER_PID=$!
  wait_until "tcenter healthz" 30 curl -fsS "$ADMIN_BASE/v1/healthz" > "$TMP/health.json" || fail "tcenter did not start"
  CENTER_PEER=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$TMP/health.json")
  [ -n "$CENTER_PEER" ] || fail "tcenter peer id missing"
  pass "tcenter ready peer=$CENTER_PEER"

  local code
  code=$(curl -sS -o "$TMP/login.json" -w '%{http_code}' -c "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' "$ADMIN_USER" "$TP_CENTER_PASS")" \
    "$ADMIN_BASE/v1/auth/local/login")
  [ "$code" = "200" ] || fail "admin login failed: $code"
  code=$(curl -sS -o "$TMP/network.json" -w '%{http_code}' -b "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -d "{\"id\":\"$NETWORK_ID\",\"name\":\"$NETWORK_NAME\"}" "$ADMIN_BASE/v1/networks")
  [ "$code" = "200" ] || fail "network create failed: $code $(cat "$TMP/network.json")"
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID" > "$TMP/network-detail.json" || fail "network detail failed"
  ADMIN_USER_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["network"]["owner_user_id"])' "$TMP/network-detail.json")
  [ -n "$ADMIN_USER_ID" ] || fail "admin user id missing"
  pass "network ready; gateway invites are created per gateway (admin_user_id=$ADMIN_USER_ID)"
}

create_gateway_invite() {
  local idx=$1 code id out
  out=$TMP/gateway-invite-$((idx + 1)).json
  code=$(curl -sS -o "$out" -w '%{http_code}' -b "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -d '{}' "$ADMIN_BASE/v1/networks/$NETWORK_ID/gateway-invites")
  [ "$code" = "201" ] || fail "gateway$((idx + 1)) invite create failed: $code $(cat "$out")"
  ENROLL_TOKENS[$idx]=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["plaintext"])' "$out")
  id=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["invite"]["id"])' "$out")
  [ -n "${ENROLL_TOKENS[$idx]}" ] && [ -n "$id" ] || fail "gateway$((idx + 1)) invite response incomplete"
  pass "gateway$((idx + 1)) one-time invite created id=$id"
}

relay_ready_count() { grep -c 'trelay relay service ready' "$RELAY_LOG" 2>/dev/null || true; }

relay_ready_after() { [ "$(relay_ready_count)" -gt "$1" ]; }

relay_peer_from_log() {
  python3 - "$RELAY_LOG" <<'PY'
import json, sys
peer = ""
try:
    lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
except FileNotFoundError:
    lines = []
for line in lines:
    try:
        event = json.loads(line)
    except Exception:
        continue
    if event.get("msg") == "trelay host ready" and event.get("peer_id"):
        peer = event["peer_id"]
print(peer)
PY
}

relay_peer_ready() { [ -n "$(relay_peer_from_log)" ]; }

start_relay() {
  log "starting trelay"
  local ready_before=0
  if [ -n "$RELAY_PID" ]; then
    ready_before=$(relay_ready_count)
    kill "$RELAY_PID" 2>/dev/null
    wait_pid_gone "$RELAY_PID" || kill -9 "$RELAY_PID" 2>/dev/null
    RELAY_PID=
  fi
  cat > "$TMP/trelay.yaml" <<EOF
trelay:
  listen: [/ip4/$HOST_IP/udp/$RELAY_PORT/quic-v1]
  identity_key: $TMP/trelay.key
  tcenter_endpoints: [/ip4/$HOST_IP/udp/$CENTER_PORT/quic-v1/p2p/$CENTER_PEER]
  register_interval: 2s
  announce_addrs: [/ip4/$HOST_IP/udp/$RELAY_PORT/quic-v1]
  limits:
    max_circuits: 1024
    reservation_ttl: 1h
    buffer_size: 2048
  log: {level: info}
EOF
  "$TRELAY_BIN" -c "$TMP/trelay.yaml" >> "$RELAY_LOG" 2>&1 &
  RELAY_PID=$!
  if ! wait_until "trelay ready" 30 relay_ready_after "$ready_before"; then
    fail "trelay did not start"
  fi
  if ! wait_until "trelay peer id" 10 relay_peer_ready; then
    fail "trelay peer id missing"
  fi
  RELAY_PEER=$(relay_peer_from_log)
  [ -n "$RELAY_PEER" ] || fail "trelay peer id missing"
  pass "trelay ready peer=$RELAY_PEER"
}

gateway_config() {
  local idx=$1 n=$(( $1 + 1 )) dir=$TMP/gateway$n
  mkdir -p "$dir" || fail "create gateway$n state dir"
  [ -n "${ENROLL_TOKENS[$idx]:-}" ] || create_gateway_invite "$idx"
  GW_LOG[$idx]=$TMP/gateway$n.log
  cat > "$TMP/gateway$n.yaml" <<EOF
tgateway:
  enroll_token: "${ENROLL_TOKENS[$idx]}"
  identity_key: $dir/identity.key
  listen: [/ip4/${TRANSITS[$idx]}/udp/${GW_P2P_PORTS[$idx]}/quic-v1]
  tcenter_endpoints: [/ip4/$HOST_IP/udp/$CENTER_PORT/quic-v1/p2p/$CENTER_PEER]
  region: site$n
  real_prefixes: [$REAL_PREFIX]
  lan_iface: lan0
  snat_address: ${LAN_GWS[$idx]}
  tun: {name: tpgw0, mtu: $MTU}
  relay:
    addrs: [/ip4/$HOST_IP/udp/$RELAY_PORT/quic-v1/p2p/$RELAY_PEER]
    max_reservations: 2
    discovery_interval: 1h
    health_interval: 2s
  sync: {wait: 1s, retry_interval: 500ms}
  site_mesh:
    enabled: false
  state_cache: $dir/state.json
  metrics_listen: 127.0.0.1:9102
  health_listen: 127.0.0.1:9103
  log: {level: debug}
EOF
}

start_gateway() {
  local idx=$1 n=$(( $1 + 1 )) gw_ns=${GW_NS[$1]}
  gateway_config "$idx"
  ip netns exec "$gw_ns" "$TGATEWAY_BIN" -c "$TMP/gateway$n.yaml" >> "${GW_LOG[$idx]}" 2>&1 &
  GW_PIDS[$idx]=$!
  wait_until "gateway$n ready" 60 gateway_ready "$idx" || fail "gateway$n did not become ready"
  wait_until "gateway$n relay reservation" 60 gateway_relays "$idx" || fail "gateway$n has no relay reservation"
  GW_PEER[$idx]=$(gateway_peer "$idx")
  [ -n "${GW_PEER[$idx]}" ] || fail "gateway$n peer missing"
  pass "gateway$n ready region=site$n peer=${GW_PEER[$idx]}"
}

gateway_ready() {
  ip netns exec "${GW_NS[$1]}" curl -fsS "http://127.0.0.1:9103/readyz" >/dev/null 2>&1
}

gateway_status() {
  ip netns exec "${GW_NS[$1]}" curl -fsS "http://127.0.0.1:9103/status" 2>/dev/null
}

gateway_relays() {
  gateway_status "$1" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if len(d.get("relays") or []) >= 1 else 1)'
}

gateway_peer() {
  gateway_status "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("peer_id",""))'
}

start_gateways() {
  start_gateway 0
  start_gateway 1
  wait_until "center overlay shows 2 sites" 60 center_overlay_ready || fail "center did not show two sites"
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" > "$TMP/overlay.json" || fail "overlay API failed"
  python3 "$TMP/check_overlay_b2.py" "$TMP/overlay.json" "$RELAY_PEER" || fail "center overlay contract check failed"
  pass "center overlay: two sites share the real prefix with distinct virtual prefixes"
}

center_overlay_ready() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" 2>/dev/null |
    python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(1)
sys.exit(0 if len(d.get("gateways") or []) == 2 else 1)'
}

install_targets() {
  log "creating two targets with the same real /32 but different owners"
  local body code idx
  body=$(python3 - "$ADMIN_USER_ID" "${GW_PEER[0]}" "${GW_PEER[1]}" "$REAL_TARGET" <<'PY'
import json, sys
admin = int(sys.argv[1])
peers = sys.argv[2:4]
real = sys.argv[4]
targets = []
for i, peer in enumerate(peers, start=1):
    targets.append({
        "name": f"site{i}-same-address",
        "real_prefix": f"{real}/32",
        "gateway_peer_id": peer,
        "allowed_user_ids": [admin],
        "permissions": [
            {"protocol": "icmp"},
            {"protocol": "tcp", "ports": "8080"},
            {"protocol": "udp", "ports": "9090"},
        ],
        "enabled": True,
    })
print(json.dumps({"access_grants": targets}, separators=(",", ":")))
PY
)
  code=$(curl -sS -o "$TMP/access-grants.json" -w '%{http_code}' -b "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -X PUT -d "$body" "$ADMIN_BASE/v1/networks/$NETWORK_ID/access-grants")
  [ "$code" = "200" ] || fail "access-grant PUT failed: $code $(cat "$TMP/access-grants.json")"
  python3 "$TMP/check_center_b2.py" "$TMP/access-grants.json" "${GW_PEER[0]}" "${GW_PEER[1]}" ||
    fail "center target conflict view check failed"
  for idx in 0 1; do
    if ! wait_until "gateway $((idx+1)) real access grant applied" 90 grep -q '"real_access_grants":1[,}]' "${GW_LOG[$idx]}"; then
      fail "gateway $((idx+1)) did not apply its real access grant"
    fi
    pass "gateway $((idx+1)) datapath has 1 real access grant"
  done
}

start_helper() {
  mkdir -p "$HELPER_STATE"
  python3 -c 'import secrets; print(secrets.token_hex(32))' > "$HELPER_TOKEN"
  chmod 600 "$HELPER_TOKEN"
  ip netns exec "$CLI_NS" "$NETHELPER_BIN" run \
    --state-dir "$HELPER_STATE" --socket "$HELPER_SOCK" --token-file "$HELPER_TOKEN" \
    --allow-uid 0 --log-level debug > "$HELPER_LOG" 2>&1 &
  HELPER_PID=$!
  wait_until "net-helper socket" 20 test -S "$HELPER_SOCK" || fail "net-helper did not start"
  pass "net-helper ready in client netns"
}

start_client() {
  log "starting tporter engine with net-helper capture"
  rm -f "$READY"
  ip netns exec "$CLI_NS" env TP_CENTER_PASS="$TP_CENTER_PASS" "$CLIENT_BIN" \
    -center "/ip4/$HOST_IP/udp/$CENTER_PORT/quic-v1/p2p/$CENTER_PEER" \
    -user "$ADMIN_USER" -device-name "same-address-e2e-client" \
    -state "$TMP/client-state.json" -ready "$READY" \
    -helper-socket "$HELPER_SOCK" -helper-token-file "$HELPER_TOKEN" \
    -tun tporter0 -mtu "$MTU" -ready-timeout 120s -timeout 0 -log-level debug \
    > "$CLIENT_LOG" 2>&1 &
  CLIENT_PID=$!
  wait_until "client ready" 150 test -f "$READY" || fail "client did not become ready"
  kill -0 "$CLIENT_PID" 2>/dev/null || fail "client exited before ready"
  pass "client ready"
}

client_targets_ok() {
  python3 "$TMP/check_client_b2.py" "$READY" "$TMP/access-grants.json" >/dev/null 2>&1
}

wait_client_targets() {
  wait_until "client conflict target state" 150 client_targets_ok || fail "client target state did not converge"
  python3 "$TMP/check_client_b2.py" "$READY" "$TMP/access-grants.json"
}

verify_client_routes() {
  log "checking client routes, no real /32 install and DNS stability"
  local routes vip idx virtual
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  [ -n "$vip" ] || fail "client VIP missing"
  routes=$(ip netns exec "$CLI_NS" ip -4 route show)
  if printf '%s\n' "$routes" | grep -qE '^default .*dev tporter0'; then
    fail "client installed a default route on tporter0"
  fi
  if printf '%s\n' "$routes" | grep -qE '(^|[[:space:]])192\.168\.121\.(2|0/24)[[:space:]]+dev tporter0'; then
    fail "client installed a real route for the conflicting target/prefix"
  fi
  if ip netns exec "$CLI_NS" ip -4 route get "$REAL_TARGET" | grep -q 'dev tporter0'; then
    fail "client sends $REAL_TARGET through the overlay"
  fi
  local prefix count=0
  while IFS= read -r prefix; do
    [ -n "$prefix" ] || continue
    printf '%s\n' "$routes" | grep -qF "$prefix dev tporter0" ||
      fail "client missing virtual prefix route $prefix"
    count=$((count + 1))
  done < <(python3 - "$READY" <<'PY2'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for prefix in d.get("routes") or []:
    print(prefix)
PY2
)
  [ "$count" = "2" ] || fail "client virtual prefix list is not 2"
  for idx in 0 1; do
    virtual=$(python3 "$TMP/target_by_gw.py" "$READY" "${GW_PEER[$idx]}" virtual_address)
    [ -n "$virtual" ] || fail "site$((idx+1)) virtual target missing"
    ip netns exec "$CLI_NS" ip -4 route get "$virtual" | grep -q "dev tporter0" ||
      fail "client route get $virtual is not via tporter0"
    ip netns exec "$CLI_NS" ip -4 route get "$virtual" | grep -q "src $vip" ||
      fail "client route get $virtual does not use VIP source"
  done
  pass "client routes: 2 virtual prefixes, no real /32 or /24 route, no default route"
  local dns_after
  dns_after=$(dns_snapshot)
  [ "$dns_after" = "$DNS_SNAPSHOT" ] || fail "host resolver files changed while the client was running"
  if ip netns exec "$CLI_NS" grep -qE '^(nameserver|search|domain)[[:space:]]+.*(10\.24[01]\.|tporter)' /etc/resolv.conf; then
    fail "client resolver configuration contains an overlay address"
  fi
  pass "DNS unchanged: resolver files byte-identical and no overlay nameserver/search entry"

  [ "$(python3 "$TMP/ready_field.py" "$READY" access_grants)" = "2" ] || fail "client access-grant count is not 2"
  [ "$(python3 "$TMP/ready_field.py" "$READY" gateways)" = "2" ] || fail "client gateway count is not 2"
  [ "$(python3 "$TMP/ready_field.py" "$READY" routes)" = "2" ] || fail "client route prefix count is not 2"
}

verify_gateway_nft() {
  local idx n gw out
  log "checking gateway nft tables for the conflicting target"
  for idx in 0 1; do
    n=$((idx + 1))
    gw=${GW_NS[$idx]}
    out=$(ip netns exec "$gw" nft list table ip tpgw) || fail "gateway$n nft list failed"
    printf '%s\n' "$out" | grep -q 'dnat ip prefix' || fail "gateway$n missing virtual DNAT map"
    printf '%s\n' "$out" | grep -q 'active_src' || fail "gateway$n missing active_src"
    printf '%s\n' "$out" | grep -q 'deny-unmapped-dst' ||
      fail "gateway$n missing deny-unmapped-dst"
    printf '%s\n' "$out" | grep -q 'deny-unbound-src' ||
      fail "gateway$n missing deny-unbound-src"
    if printf '%s\n' "$out" | grep -qE 'acl[-_]d(ynamic|efault)'; then
      fail "gateway$n nft still contains legacy ACL chains"
    fi
    ip netns exec "$gw" nft get element ip tpgw local_real "{ $REAL_PREFIX }" >/dev/null 2>&1 ||
      fail "gateway$n local_real lacks $REAL_PREFIX"
    if ip netns exec "$gw" ip -4 route show dev tpgw0 | grep -qF '192.168.121.0/24 '; then
      fail "gateway$n routed the local real prefix into its TUN"
    fi
    pass "gateway$n nft DNAT/session-source gate and local-real routing verified"
  done
}

wait_ping() {
  local desc=$1 ns=$2 src=$3 dst=$4
  wait_until "$desc" 120 ip netns exec "$ns" ping -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ||
    fail "$desc failed"
  pass "$desc"
}

lan_tcp() { ip netns exec "$1" python3 "$TMP/lancheck.py" tcp --src "$2" --dst "$3" --port "$4" --size "${5:-256}"; }
lan_udp() { ip netns exec "$1" python3 "$TMP/lancheck.py" udp --src "$2" --dst "$3" --port "$4" --size "${5:-256}"; }
lan_deny() { ip netns exec "$1" python3 "$TMP/lancheck.py" tcp --deny --src "$2" --dst "$3" --port "$4" --connect-timeout 2; }

gateway_metric() {
  local idx=$1 metric=$2 body value
  body=$(ip netns exec "${GW_NS[$idx]}" \
    curl -fsS "http://127.0.0.1:9102/metrics" 2>/dev/null) || return 1
  value=$(printf '%s\n' "$body" |
    awk -v key="$metric" '$1 == key {print $2; exit}')
  printf '%s\n' "${value:-0}"
}

test_conflicting_access() {
  local idx n vip virtual before after
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  log "testing ICMP/TCP/UDP to both virtual addresses and gateway ACL default deny"
  for idx in 0 1; do
    n=$((idx + 1))
    virtual=$(python3 "$TMP/target_by_gw.py" "$READY" "${GW_PEER[$idx]}" virtual_address)
    [ -n "$virtual" ] || fail "site$n virtual target missing"
    wait_ping "client ICMP virtual site$n $virtual" "$CLI_NS" "$vip" "$virtual"
    retry_cmd "client TCP virtual site$n $virtual:8080" 90 lan_tcp "$CLI_NS" "$vip" "$virtual" 8080 65536 ||
      fail "TCP virtual site$n failed"
    retry_cmd "client UDP virtual site$n $virtual:9090" 90 lan_udp "$CLI_NS" "$vip" "$virtual" 9090 512 ||
      fail "UDP virtual site$n failed"
    python3 "$TMP/check_peer.py" "$TMP/lan$n-peer.log" tcp "${LAN_GWS[$idx]}" "$REAL_TARGET" 8080 1 ||
      fail "site$n did not observe the client TCP after DNAT/SNAT"
    python3 "$TMP/check_peer.py" "$TMP/lan$n-peer.log" udp "${LAN_GWS[$idx]}" "$REAL_TARGET" 9090 1 ||
      fail "site$n did not observe the client UDP after DNAT/SNAT"

    before=$(gateway_metric "$idx" 'tgateway_drops_total{reason="destination_denied"}') ||
      fail "gateway$n destination_denied metric unavailable"
    if ! retry_cmd "client TCP deny virtual site$n $virtual:22" 15 lan_deny "$CLI_NS" "$vip" "$virtual" 22; then
      fail "denied TCP port 22 unexpectedly succeeded on site$n"
    fi
    sleep 1
    after=$(gateway_metric "$idx" 'tgateway_drops_total{reason="destination_denied"}') ||
      fail "gateway$n destination_denied metric unavailable after probe"
    [ "$after" -gt "$before" ] ||
      fail "gateway$n destination_denied did not increase ($before -> $after)"
    pass "gateway$n default-deny dropped TCP/22 (destination_denied $before -> $after)"
    if python3 "$TMP/check_peer.py" "$TMP/lan$n-peer.log" tcp "${LAN_GWS[$idx]}" "$REAL_TARGET" 22 1 >/dev/null 2>&1; then
      fail "site$n target accepted TCP/22 from the client"
    fi
    pass "site$n target saw no TCP/22 from the client"
  done
  pass "both same-address targets are reachable only through their distinct virtual addresses"
}

test_netns_absent() {
  local ns
  for ns in "$CLI_NS" "${GW_NS[@]}" "${LAN_NS[@]}"; do
    ip netns list | awk '{print $1}' | grep -qx "$ns" && return 1
  done
  return 0
}

test_links_absent() { ! ip -o link show | grep -q ' tpb2-'; }
test_bridge_absent() { ! ip link show "$BR" >/dev/null 2>&1; }
test_host_addr_absent() { ! ip -4 addr show | grep -q '10\.250\.'; }
test_host_route_absent() { ! ip -4 route show | grep -qE '(^| )10\.250\.'; }
test_ports_absent() { ! ss -H -lnut 2>/dev/null | grep -qE ':4720[123]\b'; }

verify_host_state() {
  log "verifying host isolation and cleanup"
  local prod_after
  wait_until "test netns removal" 30 test_netns_absent || fail "leftover test namespaces"
  wait_until "test link removal" 30 test_links_absent || fail "leftover test links"
  wait_until "test bridge removal" 30 test_bridge_absent || fail "leftover bridge $BR"
  wait_until "test host address removal" 30 test_host_addr_absent || fail "leftover 10.250 host address"
  wait_until "test host route removal" 30 test_host_route_absent || fail "leftover 10.250 host route"
  wait_until "test listener removal" 30 test_ports_absent || fail "leftover test listener on 4720x"
  prod_after=$(prod_listeners)
  if [ "$PROD_SNAPSHOT" != "$prod_after" ]; then
    printf 'production listeners before:\n%s\nafter:\n%s\n' "$PROD_SNAPSHOT" "$prod_after" >&2
    fail "production listeners changed during the test"
  fi
  [ "$(dns_snapshot)" = "$DNS_SNAPSHOT" ] || fail "host resolver files changed during the test"
  if [ -n "$prod_after" ]; then
    pass "production listeners unchanged on 4001/4002/80/443/9101"
  else
    note "no production listeners matched the expected 4001/4002/80/443/9101 snapshot"
  fi
  pass "host resolver files unchanged; isolated bridge/netns/links/ports removed"
}

main() {
  preflight
  write_python_helpers
  setup_network
  start_target_servers
  start_center
  start_relay
  start_gateways
  install_targets
  start_helper
  start_client
  wait_client_targets
  verify_client_routes
  verify_gateway_nft
  test_conflicting_access
  cleanup
  verify_host_state
  log "B-2 same-address conflict E2E complete"
  echo "SAME_ADDRESS_E2E_OK"
}

main "$@"
