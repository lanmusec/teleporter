#!/usr/bin/env bash
# Isolated multi-site E2E for Phase B (real tporter targets) and Phase C
# (real LAN-to-LAN site mesh) over one trelay Circuit Relay v2.
#
# The test owns a dedicated bridge, three gateway/LAN network namespaces, one
# client namespace, one in-memory tcenter, one trelay and unique ports. It does
# not modify host sysctls, routes, DNS, the production tcenter, production
# trelay, or the production tgateway on 192.168.31.90.
#
# Required environment:
#   TP_CENTER_PASS   password for the temporary admin account
#   TCENTER_BIN, TRELAY_BIN, TGATEWAY_BIN, CLIENT_BIN, NETHELPER_BIN
#
# Optional:
#   ADMIN_USER, RUN_FAILURE, RUN_RELAY_RESTART, RUN_CENTER_RESTART, KEEP_LOGS
#   STORE_DSN        isolated Postgres DSN; enables the tcenter restart test
#   RUN_CENTER_RESTART=auto|0|1 (default auto: 1 when STORE_DSN is set)
#
# This script must run as root on Linux. It prints MULTI_SITE_E2E_OK only after
# cleanup and the final production-port check have succeeded.
set -u
umask 077

TCENTER_BIN=${TCENTER_BIN:-/root/tp-multisite-e2e/bin/tcenter}
TRELAY_BIN=${TRELAY_BIN:-/root/tp-multisite-e2e/bin/trelay}
TGATEWAY_BIN=${TGATEWAY_BIN:-/root/tp-multisite-e2e/bin/tgateway}
CLIENT_BIN=${CLIENT_BIN:-/root/tp-multisite-e2e/bin/tporter-client-driver}
NETHELPER_BIN=${NETHELPER_BIN:-/root/tp-multisite-e2e/bin/tporter-net-helper}
ADMIN_USER=${ADMIN_USER:-e2e-multisite-admin}
RUN_FAILURE=${RUN_FAILURE:-1}
RUN_RELAY_RESTART=${RUN_RELAY_RESTART:-1}
STORE_DSN=${STORE_DSN:-}
RUN_CENTER_RESTART=${RUN_CENTER_RESTART:-auto}
KEEP_LOGS=${KEEP_LOGS:-0}
if [ "$RUN_CENTER_RESTART" = "auto" ]; then
  if [ -n "$STORE_DSN" ]; then RUN_CENTER_RESTART=1; else RUN_CENTER_RESTART=0; fi
fi

BR=tpe2e-br
CLI_NS=tpe2e-cli
HOST_IP=10.249.0.1
CLI_IP=10.249.5.2
CENTER_PORT=47101
HTTP_PORT=47102
RELAY_PORT=47103
GW_P2P_PORTS=(46001 46002 46003)
LAN_NETS=(192.168.101.0/24 192.168.102.0/24 192.168.103.0/24)
LAN_BASES=(192.168.101 192.168.102 192.168.103)
LAN_GWS=(192.168.101.1 192.168.102.1 192.168.103.1)
TRANSITS=(10.249.1.2 10.249.2.2 10.249.3.2)
MTU=1350

GW_NS=()
LAN_NS=()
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

TMP=$(mktemp -d /tmp/tp-multisite-e2e.XXXXXX) || { echo "mktemp failed" >&2; exit 1; }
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
NETWORK_ID=e2e-multisite
NETWORK_NAME="multi-site e2e"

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
  for idx in 0 1 2; do
    local logf="${GW_LOG[$idx]:-}"
    [ -n "$logf" ] && [ -f "$logf" ] && { echo "-- gateway $((idx+1)) --" >&2; tail -100 "$logf" >&2; }
  done
  [ -f "$HELPER_LOG" ] && { echo "-- helper --" >&2; tail -60 "$HELPER_LOG" >&2; }
  [ -f "$CLIENT_LOG" ] && { echo "-- client --" >&2; tail -100 "$CLIENT_LOG" >&2; }
  for idx in 0 1 2; do
    local ns="${GW_NS[$idx]:-}"
    [ -n "$ns" ] && ip netns list | awk '{print $1}' | grep -qx "$ns" || continue
    echo "-- gw$((idx+1)) status --" >&2
    ip netns exec "$ns" curl -fsS --connect-timeout 2 --max-time 5 "http://127.0.0.1:9103/status" 2>/dev/null | head -c 4000 >&2
    echo >&2
    echo "-- gw$((idx+1)) routes --" >&2
    ip netns exec "$ns" ip -4 route show >&2 2>&1
    echo "-- gw$((idx+1)) nft counters --" >&2
    ip netns exec "$ns" nft list table ip tpgw 2>/dev/null |
      grep -E 'active_src|allowed_dst|site_acl|deny-unmapped|deny-unbound|site-dst' >&2
  done
  for idx in 0 1 2; do
    [ -f "$TMP/lan$((idx+1))-peer.log" ] && { echo "-- lan$((idx+1)) target log --" >&2; tail -40 "$TMP/lan$((idx+1))-peer.log" >&2; }
  done
}

fail() {
  echo "FAIL: $*" >&2
  collect_debug
  cleanup
  echo "MULTI_SITE_E2E_FAIL: $*" >&2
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
  [ "$RUN_CENTER_RESTART" = "1" ] && [ -z "$STORE_DSN" ] &&
    fail "RUN_CENTER_RESTART=1 requires STORE_DSN"
  local tool bin
  for tool in ip nft python3 curl ping timeout ss sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing tool: $tool"
  done
  for bin in "$TCENTER_BIN" "$TRELAY_BIN" "$TGATEWAY_BIN" "$CLIENT_BIN" "$NETHELPER_BIN"; do
    [ -x "$bin" ] || fail "binary is not executable: $bin"
  done
  local ns
  for ns in "$CLI_NS" tpe2e-gw1 tpe2e-gw2 tpe2e-gw3 tpe2e-lan1 tpe2e-lan2 tpe2e-lan3; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then fail "leftover netns: $ns"; fi
  done
  if ip link show "$BR" >/dev/null 2>&1; then fail "leftover bridge: $BR"; fi
  if ip -4 addr show | grep -q '10\.249\.'; then fail "10.249.0.0/16 address already configured on host"; fi
  if ip -4 route show | grep -qE '(^| )10\.249\.'; then fail "10.249.0.0/16 route already configured on host"; fi
  local ports
  ports=$(ss -H -lnut 2>/dev/null | grep -E ':4710[123]\b' || true)
  [ -z "$ports" ] || fail "test ports already in use: $ports"
  PROD_SNAPSHOT=$(prod_listeners)
  DNS_SNAPSHOT=$(dns_snapshot)
  note "production listener baseline: $(printf '%s' "$PROD_SNAPSHOT" | grep -c . || true) socket(s)"
  if [ "$RUN_CENTER_RESTART" = "1" ]; then
    note "tcenter restart test enabled (Postgres-backed store)"
  else
    note "tcenter restart test disabled (no STORE_DSN)"
  fi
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
    wildcard = bind_addr == "0.0.0.0"
    pktinfo = False
    if wildcard:
        try:
            # Linux in_pktinfo lets the server log the actual destination address
            # when one socket serves every test target.
            sock.setsockopt(socket.IPPROTO_IP, 8, 1)  # IP_PKTINFO
            pktinfo = True
        except OSError:
            pass
    sock.bind((bind_addr, port))
    sock.settimeout(1.0)
    while not stop.is_set():
        try:
            if pktinfo:
                data, anc, _flags, peer = sock.recvmsg(65535, 256)
                local_ip = bind_addr
                for level, kind, cdata in anc:
                    if level == socket.IPPROTO_IP and kind == 8 and len(cdata) >= 12:
                        local_ip = socket.inet_ntoa(cdata[8:12])
                        break
            else:
                data, peer = sock.recvfrom(65535)
                local_ip = bind_addr
        except socket.timeout:
            continue
        except OSError:
            break
        record(f"udp {peer[0]} {peer[1]} {local_ip} {port}")
        try:
            # A separate socket per target address keeps the reply source
            # equal to the destination conntrack expects after DNAT.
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
udp_addrs = [addr.strip() for addr in args.udp_addresses.split(",") if addr.strip()]
if not udp_addrs:
    udp_addrs = ["0.0.0.0"]
for addr in udp_addrs:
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

  cat > "$TMP/check_targets.py" <<'PY'
#!/usr/bin/env python3
import json, sys

path = sys.argv[1]
expect = sys.argv[2:]
if len(expect) % 3 != 0:
    raise SystemExit("expected gateway/real-active/real-virtual triples")
d = json.load(open(path, encoding="utf-8"))
targets = d.get("access_grants") or []
gateways = d.get("gateways") or []
routes = d.get("routes") or []
want = len(expect) // 3 * 2
errors = []
if len(gateways) != len(expect) // 3:
    errors.append(f"gateways={len(gateways)} want {len(expect)//3}")
if len(routes) != len(expect) // 3:
    errors.append(f"routes={len(routes)} want {len(expect)//3}")
if len(targets) != want:
    errors.append(f"targets={len(targets)} want {want}")
if not d.get("virtual_ip"):
    errors.append("empty virtual_ip")
if not d.get("active_relay"):
    errors.append("empty active_relay")
for i in range(0, len(expect), 3):
    gw, real_active, real_virtual = expect[i:i+3]
    active = [t for t in targets if t.get("gateway_peer") == gw and t.get("real_address") == real_active]
    if len(active) != 1:
        errors.append(f"missing unique active target {real_active} on {gw}")
    else:
        t = active[0]
        if t.get("access_mode") != "real" or t.get("route_state") != "active" or t.get("access_address") != real_active:
            errors.append(f"active target {real_active}: mode={t.get('access_mode')} state={t.get('route_state')} access={t.get('access_address')}")
        if not t.get("virtual_address"):
            errors.append(f"active target {real_active}: no virtual address")
    virtual = [t for t in targets if t.get("gateway_peer") == gw and t.get("real_address") == real_virtual]
    if len(virtual) != 1:
        errors.append(f"missing unique fallback target {real_virtual} on {gw}")
    else:
        t = virtual[0]
        if t.get("access_mode") != "virtual" or t.get("route_state") != "fallback":
            errors.append(f"fallback target {real_virtual}: mode={t.get('access_mode')} state={t.get('route_state')}")
        if t.get("reason") != "local_route_conflict":
            errors.append(f"fallback target {real_virtual}: reason={t.get('reason')}")
        if not t.get("access_address") or t.get("access_address") == real_virtual:
            errors.append(f"fallback target {real_virtual}: access={t.get('access_address')}")
        if t.get("access_address") != t.get("virtual_address"):
            errors.append(f"fallback target {real_virtual}: access != virtual")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"client access grants ok: {len(targets)} access grants, {len(routes)} prefixes, {len(gateways)} gateways")
for t in sorted(targets, key=lambda x: (x.get("real_address", ""), x.get("id", 0))):
    print(f"  {t.get('name')}: real={t.get('real_address')} virtual={t.get('virtual_address')} "
          f"access={t.get('access_address')} mode={t.get('access_mode')} state={t.get('route_state')} "
          f"gw={t.get('gateway_peer')} region={t.get('region')}")
PY

  cat > "$TMP/check_overlay.py" <<'PY'
#!/usr/bin/env python3
import json, sys

path, relay_peer = sys.argv[1], sys.argv[2]
d = json.load(open(path, encoding="utf-8"))
gws = d.get("gateways") or []
errors = []
if len(gws) != 3:
    errors.append(f"gateways={len(gws)} want 3")
for gw in gws:
    caps = set(gw.get("capabilities") or [])
    for cap in ("access-grant-real-v1", "site-mesh-v1"):
        if cap not in caps:
            errors.append(f"{gw.get('peer_id')}: missing capability {cap}")
    mappings = gw.get("mappings") or []
    if len(mappings) != 1:
        errors.append(f"{gw.get('peer_id')}: mappings={len(mappings)} want 1")
    for mapping in mappings:
        if mapping.get("mode") != "real":
            errors.append(f"{gw.get('peer_id')}: mode={mapping.get('mode')} want real")
        if not mapping.get("real_prefix") or not mapping.get("virtual_prefix"):
            errors.append(f"{gw.get('peer_id')}: empty mapping")
    relays = gw.get("relay_addrs") or []
    if not relays:
        errors.append(f"{gw.get('peer_id')}: no relay addresses")
    for raw in relays:
        if f"/p2p/{relay_peer}" not in raw:
            errors.append(f"{gw.get('peer_id')}: relay address is not pinned to {relay_peer}: {raw}")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"center overlay ok: {len(gws)} sites, all real mappings and relay-only relay addrs")
for gw in gws:
    mapping = gw["mappings"][0]
    print(f"  {gw.get('region')}: {gw.get('peer_id')} {mapping['real_prefix']} -> {mapping['virtual_prefix']} "
          f"caps={','.join(gw.get('capabilities') or [])} relay={gw['relay_addrs'][0]}")
PY

  cat > "$TMP/check_center_access_grants.py" <<'PY'
#!/usr/bin/env python3
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
peers = set(sys.argv[2:])
targets = d.get("access_grants") or []
views = d.get("target_views") if isinstance(d, dict) else None
errors = []
if len(targets) != 6:
    errors.append(f"targets={len(targets)} want 6")
for t in targets:
    if t.get("recommended_mode") != "real":
        errors.append(f"{t.get('name')}: recommended_mode={t.get('recommended_mode')}")
    if not t.get("site_online"):
        errors.append(f"{t.get('name')}: site_online=false")
    if t.get("conflict"):
        errors.append(f"{t.get('name')}: unexpected conflict")
    if t.get("unavailable_reason"):
        errors.append(f"{t.get('name')}: unavailable={t.get('unavailable_reason')}")
    if t.get("gateway_peer_id") not in peers:
        errors.append(f"{t.get('name')}: unexpected gateway {t.get('gateway_peer_id')}")
    if not t.get("real_prefix") or not t.get("virtual_prefix"):
        errors.append(f"{t.get('name')}: missing real/virtual prefix")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"center access grants ok: {len(targets)} access grants, all recommended real/virtual-fallback-ready")
for t in targets:
    print(f"  {t.get('name')}: {t.get('real_prefix')} / {t.get('virtual_prefix')} "
          f"site={t.get('region')} mode={t.get('recommended_mode')} online={t.get('site_online')}")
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

  cat > "$TMP/gw_status_check.py" <<'PY'
#!/usr/bin/env python3
import json, sys

kind = sys.argv[1]
d = json.load(sys.stdin)
sites = d.get("sites") or []
if kind == "ready":
    sys.exit(0 if d.get("ready") and d.get("site_mesh") and len(d.get("relays") or []) >= 1 else 1)
if kind == "sites":
    ok = len(sites) == 2 and all(s.get("connected") for s in sites) and d.get("site_routes") == 2
    sys.exit(0 if ok else 1)
if kind == "sites-one":
    ok = len(sites) == 1 and sites[0].get("connected") and d.get("site_routes") == 1
    sys.exit(0 if ok else 1)
if kind == "sites-down-one":
    ok = len(sites) == 2 and sum(1 for s in sites if s.get("connected")) == 1
    sys.exit(0 if ok else 1)
if kind == "sites-zero":
    sys.exit(0 if len(sites) == 2 and not any(s.get("connected") for s in sites) else 1)
if kind == "sessions":
    sys.exit(0 if d.get("sessions") == 1 else 1)
if kind == "client-and-sites":
    sys.exit(0 if d.get("sessions") == 1 and len(sites) == 2 and all(s.get("connected") for s in sites) else 1)
print(f"unknown check {kind}", file=sys.stderr)
sys.exit(2)
PY
}

setup_network() {
  log "creating isolated bridge and namespaces"
  ip link add "$BR" type bridge || fail "create bridge"
  ip addr add "$HOST_IP/16" dev "$BR" || fail "bridge address"
  ip link set "$BR" up || fail "bridge up"

  local i n gw lan
  for i in 0 1 2; do
    n=$((i + 1))
    gw="tpe2e-gw$n"
    lan="tpe2e-lan$n"
    GW_NS+=("$gw")
    LAN_NS+=("$lan")
    ip netns add "$gw" || fail "create $gw"
    ip netns add "$lan" || fail "create $lan"
    ip -n "$gw" link set lo up || fail "$gw lo"
    ip -n "$lan" link set lo up || fail "$lan lo"

    ip link add "tpe2e-b${n}t" type veth peer name "tpe2e-g${n}t" || fail "veth transit $n"
    ip link set "tpe2e-g${n}t" netns "$gw" || fail "move transit $n"
    ip link set "tpe2e-b${n}t" master "$BR" || fail "bridge transit $n"
    ip link set "tpe2e-b${n}t" up || fail "up transit $n"
    ip -n "$gw" link set "tpe2e-g${n}t" name transit0 || fail "rename transit $n"
    ip -n "$gw" addr add "${TRANSITS[$i]}/16" dev transit0 || fail "addr transit $n"
    ip -n "$gw" link set transit0 up || fail "up transit $n"

    ip link add "tpe2e-l${n}g" type veth peer name "tpe2e-g${n}l" || fail "veth lan $n"
    ip link set "tpe2e-g${n}l" netns "$gw" || fail "move gw lan $n"
    ip link set "tpe2e-l${n}g" netns "$lan" || fail "move lan $n"
    ip -n "$gw" link set "tpe2e-g${n}l" name lan0 || fail "gw rename lan $n"
    ip -n "$gw" addr add "${LAN_GWS[$i]}/24" dev lan0 || fail "gw lan addr $n"
    ip -n "$gw" link set lan0 up || fail "gw lan up $n"
    ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1 || fail "gw forward $n"
    # Keep the isolated test's reverse-path filter from hiding the gateway's
    # own spoof checks; only this netns is changed.
    for f in all default lan0; do
      ip netns exec "$gw" sysctl -qw "net.ipv4.conf.$f.rp_filter=0" || fail "gw rp_filter $n ($f)"
    done

    ip -n "$lan" link set "tpe2e-l${n}g" name lan0 || fail "lan rename $n"
    ip -n "$lan" addr add "${LAN_BASES[$i]}.2/24" dev lan0 || fail "lan .2 addr $n"
    ip -n "$lan" addr add "${LAN_BASES[$i]}.4/24" dev lan0 || fail "lan .4 addr $n"
    ip -n "$lan" link set lan0 up || fail "lan up $n"
    ip -n "$lan" route add default via "${LAN_GWS[$i]}" dev lan0 || fail "lan default $n"
  done

  ip netns add "$CLI_NS" || fail "create client ns"
  ip link add tpe2e-c1h type veth peer name tpe2e-c1c || fail "client veth"
  ip link set tpe2e-c1c netns "$CLI_NS" || fail "move client veth"
  ip link set tpe2e-c1h master "$BR" || fail "attach client veth"
  ip link set tpe2e-c1h up || fail "up client veth"
  ip -n "$CLI_NS" link set lo up || fail "client lo"
  ip -n "$CLI_NS" link set tpe2e-c1c name transit0 || fail "client rename"
  ip -n "$CLI_NS" addr add "$CLI_IP/16" dev transit0 || fail "client address"
  ip -n "$CLI_NS" link set transit0 up || fail "client link"
  ip -n "$CLI_NS" route add default via "$HOST_IP" dev transit0 || fail "client default"

  # These pre-existing host routes make the helper choose the virtual address
  # for the .4 target. They stay inside the client netns and are removed with it.
  for i in 0 1 2; do
    ip -n "$CLI_NS" route add "${LAN_BASES[$i]}.4/32" via "$HOST_IP" dev transit0 || fail "client conflict route $i"
  done
}

start_target_servers() {
  local i n lan ready logf
  for i in 0 1 2; do
    n=$((i + 1))
    lan="tpe2e-lan$n"
    ready=$TMP/lan$n.ready
    logf=$TMP/lan$n-peer.log
    : > "$logf"
    ip netns exec "$lan" python3 "$TMP/lan_server.py" \
      --tcp-ports 8080,22 --udp-port 9090 \
      --udp-addresses "${LAN_BASES[$i]}.2,${LAN_BASES[$i]}.4" \
      --log "$logf" --ready "$ready" \
      > "$TMP/lan$n-server.log" 2>&1 &
    SERVER_PIDS+=("$!")
    wait_until "LAN$n target server" 10 test -f "$ready" || fail "LAN$n server did not bind"
    pass "LAN$n target server bound .2 and .4 (tcp/8080,tcp/22,udp/9090)"
  done
}

write_center_config() {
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
    # Short gateway lease so the failure test observes lease expiry, site
    # removal and re-registration within the E2E runtime.
    gateway_lease_ttl: 6s
    access_grant_real_access: true
  store:
    dsn: "$STORE_DSN"
  admin_user: $ADMIN_USER
  admin_password: "$TP_CENTER_PASS"
  log: {level: info}
EOF
}

start_center_process() {
  "$TCENTER_BIN" -c "$TMP/tcenter.yaml" >> "$CENTER_LOG" 2>&1 &
  CENTER_PID=$!
  wait_until "tcenter healthz" 30 curl -fsS "$ADMIN_BASE/v1/healthz" > "$TMP/health.json" || fail "tcenter did not start"
  CENTER_PEER=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$TMP/health.json")
  [ -n "$CENTER_PEER" ] || fail "tcenter peer id missing"
  pass "tcenter ready peer=$CENTER_PEER"
}

login_admin() {
  local code
  code=$(curl -sS -o "$TMP/login.json" -w '%{http_code}' -c "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' "$ADMIN_USER" "$TP_CENTER_PASS")" \
    "$ADMIN_BASE/v1/auth/local/login")
  [ "$code" = "200" ] || fail "admin login failed: $code"
}

provision_center() {
  local code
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

start_center() {
  local store=memory
  [ -n "$STORE_DSN" ] && store=postgres
  log "starting tcenter (store=$store)"
  write_center_config
  : > "$CENTER_LOG"
  start_center_process
  login_admin
  provision_center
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

gateway_relay_renewal_count() {
  grep -cE 'relay re-reserved|relay reservation refreshed|relay recovered' "$1" 2>/dev/null || true
}

gateway_relay_renewed() { [ "$(gateway_relay_renewal_count "$1")" -gt "$2" ]; }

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
  local idx=$1 mesh=${2:-true} n=$(( $1 + 1 )) gw=${GW_NS[$1]} logf=$TMP/gateway$(( $1 + 1 )).log dir=$TMP/gateway$n
  mkdir -p "$dir" || fail "create gateway$n state dir"
  [ -n "${ENROLL_TOKENS[$idx]:-}" ] || create_gateway_invite "$idx"
  GW_LOG[$idx]=$logf
  cat > "$TMP/gateway$n.yaml" <<EOF
tgateway:
  enroll_token: "${ENROLL_TOKENS[$idx]}"
  identity_key: $dir/identity.key
  listen: [/ip4/${TRANSITS[$idx]}/udp/${GW_P2P_PORTS[$idx]}/quic-v1]
  tcenter_endpoints: [/ip4/$HOST_IP/udp/$CENTER_PORT/quic-v1/p2p/$CENTER_PEER]
  region: site$n
  real_prefixes: [${LAN_NETS[$idx]}]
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
    enabled: $mesh
    connect_timeout: 10s
    min_backoff: 1s
    max_backoff: 5s
    queue_size: 512
  state_cache: $dir/state.json
  metrics_listen: 127.0.0.1:9102
  health_listen: 127.0.0.1:9103
  log: {level: debug}
EOF
}

start_gateway() {
  local idx=$1 mesh=${2:-true} n=$(( $1 + 1 )) gw_ns=${GW_NS[$1]}
  gateway_config "$idx" "$mesh"
  if [ -f "${GW_LOG[$idx]}" ]; then
    echo "==== gateway restart $(date -u +%FT%TZ) ====" >> "${GW_LOG[$idx]}"
  fi
  ip netns exec "$gw_ns" "$TGATEWAY_BIN" -c "$TMP/gateway$n.yaml" >> "${GW_LOG[$idx]}" 2>&1 &
  GW_PIDS[$idx]=$!
  wait_until "gateway$n ready" 60 gateway_ready "$idx" || fail "gateway$n did not become ready"
  wait_until "gateway$n relay reservation" 60 gateway_relays "$idx" || fail "gateway$n has no relay reservation"
  gateway_peer "$idx" >/dev/null || fail "gateway$n status unavailable"
  pass "gateway$n ready region=site$n peer=$(gateway_peer "$idx")"
}

gateway_ready() {
  ip netns exec "${GW_NS[$1]}" curl -fsS "http://127.0.0.1:9103/readyz" >/dev/null 2>&1
}

gateway_status() {
  ip netns exec "${GW_NS[$1]}" curl -fsS --connect-timeout 2 --max-time 5 "http://127.0.0.1:9103/status" 2>/dev/null
}

gateway_relays() {
  gateway_status "$1" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if len(d.get("relays") or []) >= 1 else 1)'
}

gateway_peer() {
  gateway_status "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("peer_id",""))'
}

gateway_sites_ok() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" sites; }
gateway_site_one_ok() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" sites-one; }
gateway_site_down_one() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" sites-down-one; }
# gateway_site_lost accepts either the transient "one of two sites
# disconnected" view or the later center-driven removal of the lost site.
gateway_site_lost() {
  gateway_status "$1" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sites = d.get("sites") or []
if len(sites) == 2:
    ok = sum(1 for s in sites if s.get("connected")) == 1
elif len(sites) == 1:
    ok = bool(sites[0].get("connected"))
else:
    ok = False
sys.exit(0 if ok else 1)
'
}
gateway_site_all_down() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" sites-zero; }
gateway_sessions_ok() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" sessions; }
gateway_client_and_sites_ok() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" client-and-sites; }

# gateway_site_removed verifies that an expired site is gone from the gateway
# site table and that its route and all nft references were withdrawn.
gateway_site_removed() {
  local idx=$1 prefix=$2 gw=${GW_NS[$1]}
  gateway_site_one_ok "$idx" || return 1
  if ip netns exec "$gw" ip -4 route show dev tpgw0 | grep -qF "$prefix "; then
    return 1
  fi
  if ip netns exec "$gw" nft list table ip tpgw 2>/dev/null | grep -qF "$prefix"; then
    return 1
  fi
  return 0
}

# gateway_site_mesh_disabled verifies that a gateway restarted with
# site_mesh.enabled=false withdrew every remote wire route/NAT rule while its
# tporter target path stayed available.
gateway_site_mesh_disabled() {
  local idx=$1 gw=${GW_NS[$1]} out
  gateway_status "$idx" | python3 -c '
import json, sys
d = json.load(sys.stdin)
ok = (d.get("ready") and not d.get("site_mesh") and
      d.get("site_translation") == "disabled" and
      d.get("site_routes") == 0 and not (d.get("sites") or []))
sys.exit(0 if ok else 1)
' || return 1
  out=$(ip netns exec "$gw" ip -4 route show dev tpgw0) || return 1
  if printf '%s\n' "$out" | grep -qE '(^| )192\.168\.10[123]\.0/24 '; then
    return 1
  fi
  out=$(ip netns exec "$gw" nft list table ip tpgw 2>/dev/null) || return 1
  if printf '%s\n' "$out" | grep -qE 'snat ip prefix|remote_(real|virtual).*\{ [0-9]'; then
    return 1
  fi
  return 0
}

start_gateways() {
  local idx
  for idx in 0 1 2; do start_gateway "$idx"; done
  wait_until "center overlay shows 3 sites" 60 center_overlay_ready || fail "center did not show three sites"
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" > "$TMP/overlay.json" || fail "overlay API failed"
  python3 "$TMP/check_overlay.py" "$TMP/overlay.json" "$RELAY_PEER" || fail "center overlay contract check failed"
  pass "center overlay: 3 sites, real mappings, relay-pinned addresses"

  for idx in 0 1 2; do
    GW_PEER[$idx]=$(gateway_peer "$idx")
    [ -n "${GW_PEER[$idx]}" ] || fail "gateway $((idx+1)) peer missing"
  done

  for idx in 0 1 2; do
    wait_until "gateway $((idx+1)) site mesh connected" 180 gateway_sites_ok "$idx" || fail "gateway $((idx+1)) site mesh did not converge"
    pass "gateway $((idx+1)) has 2 relayed site streams and 2 remote prefix routes"
  done
}

center_overlay_ready() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" 2>/dev/null |
    python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(1)
sys.exit(0 if len(d.get("gateways") or []) == 3 else 1)'
}

center_overlay_revision() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" 2>/dev/null |
    python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit(1)
print(d.get("revision") or 0)' 2>/dev/null
}

# center_overlay_expired confirms exactly two sites remain and the named
# gateway is gone after its lease expired.
center_overlay_expired() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" \
    -o "$TMP/overlay-lease.json" 2>/dev/null || return 1
  python3 - "$TMP/overlay-lease.json" "$1" <<'PY'
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
peer = sys.argv[2]
gateways = d.get("gateways") or []
if len(gateways) != 2:
    sys.exit(1)
if any(g.get("peer_id") == peer for g in gateways):
    sys.exit(1)
PY
}

# center_targets_unavailable verifies targets owned by the expired site stay
# configured but lose their mapping and are marked unavailable.
center_targets_unavailable() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/access-grants" \
    -o "$TMP/access-grants-lease.json" 2>/dev/null || return 1
  python3 - "$TMP/access-grants-lease.json" "$1" <<'PY'
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
peer = sys.argv[2]
targets = d.get("access_grants") or []
expired = [t for t in targets if t.get("gateway_peer_id") == peer]
if len(targets) != 6 or len(expired) != 2:
    sys.exit(1)
for t in expired:
    if t.get("site_online") or t.get("recommended_mode") != "unavailable":
        sys.exit(1)
    if not t.get("unavailable_reason"):
        sys.exit(1)
    if t.get("virtual_prefix") or t.get("recommended_address"):
        sys.exit(1)
for t in targets:
    if t.get("gateway_peer_id") != peer and not t.get("site_online"):
        sys.exit(1)
PY
}

center_targets_recovered() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/access-grants" \
    -o "$TMP/access-grants-lease-recovered-owners.json" 2>/dev/null || return 1
  python3 - "$TMP/access-grants-lease-recovered-owners.json" "$1" <<'PY'
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
peer = sys.argv[2]
targets = d.get("access_grants") or []
if len(targets) != 6:
    sys.exit(1)
owned = [t for t in targets if t.get("gateway_peer_id") == peer]
if len(owned) != 2:
    sys.exit(1)
for t in targets:
    if not t.get("site_online") or t.get("unavailable_reason"):
        sys.exit(1)
    if t.get("recommended_mode") not in ("real", "virtual"):
        sys.exit(1)
for t in owned:
    if not t.get("virtual_prefix") or not t.get("recommended_address"):
        sys.exit(1)
PY
}

center_gateway_expiry_log_count() {
  grep -c 'overlay gateway leases expired' "$CENTER_LOG" 2>/dev/null || true
}

center_gateway_expired_after() { [ "$(center_gateway_expiry_log_count)" -gt "$1" ]; }

# client_matches_center_targets verifies the client followed the center's
# current virtual mapping after re-registration (which may change the prefix).
client_matches_center_targets() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/access-grants" \
    -o "$TMP/access-grants-lease-recovered.json" 2>/dev/null || return 1
  python3 - "$READY" "$TMP/access-grants-lease-recovered.json" <<'PY'
import json, sys

client = json.load(open(sys.argv[1], encoding="utf-8"))
center = json.load(open(sys.argv[2], encoding="utf-8"))
views = {t.get("name"): t for t in center.get("access_grants") or []}
targets = client.get("access_grants") or []
if len(targets) != 6:
    sys.exit(1)
for t in targets:
    view = views.get(t.get("name"))
    if view is None or view.get("gateway_peer_id") != t.get("gateway_peer"):
        sys.exit(1)
    if not view.get("site_online"):
        sys.exit(1)
    virtual = (view.get("virtual_prefix") or "").split("/")[0]
    if not virtual or virtual != t.get("virtual_address"):
        sys.exit(1)
PY
}

# client_site_removed verifies the client dropped the expired site's gateway,
# targets and virtual route while keeping the two healthy sites.
client_site_removed() {
  python3 - "$READY" "$1" <<'PY'
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
peer = sys.argv[2]
if len(d.get("gateways") or []) != 2 or len(d.get("routes") or []) != 2:
    sys.exit(1)
if len(d.get("access_grants") or []) != 4:
    sys.exit(1)
if any(g.get("peer_id") == peer for g in d.get("gateways") or []):
    sys.exit(1)
if any(t.get("gateway_peer") == peer for t in d.get("access_grants") or []):
    sys.exit(1)
PY
}

center_targets_restored() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/access-grants" \
    -o "$TMP/center-restart-access-grants.json" 2>/dev/null || return 1
  python3 "$TMP/check_center_access_grants.py" "$TMP/center-restart-access-grants.json" \
    "${GW_PEER[0]}" "${GW_PEER[1]}" "${GW_PEER[2]}" >/dev/null 2>&1
}

center_restored_log_count() {
  grep -c 'overlay state restored' "$CENTER_LOG" 2>/dev/null || true
}

center_restored_after() { [ "$(center_restored_log_count)" -gt "$1" ]; }

center_down() { ! curl -fsS "$ADMIN_BASE/v1/healthz" >/dev/null 2>&1; }

stop_center() {
  [ -n "$CENTER_PID" ] || return 0
  local pid=$CENTER_PID
  kill "$pid" 2>/dev/null
  if ! wait_pid_gone "$pid"; then kill -9 "$pid" 2>/dev/null; fi
  wait "$pid" 2>/dev/null
  CENTER_PID=
}

install_targets() {
  log "creating six Phase B targets (real .2 and virtual-fallback .4 per site)"
  ACCESS_GRANTS_BODY=$(python3 - "$ADMIN_USER_ID" "${GW_PEER[0]}" "${GW_PEER[1]}" "${GW_PEER[2]}" <<'PY'
import json, sys
admin = int(sys.argv[1])
peers = sys.argv[2:5]
nets = ["192.168.101", "192.168.102", "192.168.103"]
targets = []
for i, (peer, base) in enumerate(zip(peers, nets), start=1):
    for host, label in ((2, "real"), (4, "fallback")):
        targets.append({
            "name": f"site{i}-{label}",
            "real_prefix": f"{base}.{host}/32",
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
  local code
  code=$(curl -sS -o "$TMP/access-grants.json" -w '%{http_code}' -b "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -X PUT -d "$ACCESS_GRANTS_BODY" "$ADMIN_BASE/v1/networks/$NETWORK_ID/access-grants")
  [ "$code" = "200" ] || fail "access-grant PUT failed: $code $(cat "$TMP/access-grants.json")"
  python3 "$TMP/check_center_access_grants.py" "$TMP/access-grants.json" "${GW_PEER[@]}" || fail "center access-grant view check failed"
  pass "center access-grant views: six real recommendations, no conflicts, all sites online"

  local idx n
  for idx in 0 1 2; do
    n=$((idx + 1))
    if ! wait_until "gateway$n access-grant ACL" 90 grep -q '"real_access_grants":2[,}]' "${GW_LOG[$idx]}"; then
      fail "gateway$n did not apply two real access grants"
    fi
    pass "gateway$n datapath has 2 real access grants and remote site ACLs"
  done
}

verify_gateway_nft() {
  local idx n gw ip_real2 ip_real4 other out
  log "checking gateway nft sets, session-source gate and default-deny counters"
  for idx in 0 1 2; do
    n=$((idx + 1))
    gw=${GW_NS[$idx]}
    ip_real2="${LAN_BASES[$idx]}.2"
    ip_real4="${LAN_BASES[$idx]}.4"
    out=$(ip netns exec "$gw" nft list table ip tpgw) || fail "gateway$n nft list failed"
    printf '%s\n' "$out" | grep -q 'chain site_acl' || fail "gateway$n missing site_acl"
    printf '%s\n' "$out" | grep -Eq 'ip daddr @local_real .*accept' ||
      fail "gateway$n missing site_acl local-real accept"
    printf '%s\n' "$out" | grep -Eq 'ip daddr @local_virtual .*accept' ||
      fail "gateway$n missing site_acl local-virtual accept"
    printf '%s\n' "$out" | grep -q 'site-dst-not-local' ||
      fail "gateway$n missing site_acl default drop"
    printf '%s\n' "$out" | grep -q 'active_src' || fail "gateway$n missing active_src"
    printf '%s\n' "$out" | grep -q 'deny-unmapped-dst' ||
      fail "gateway$n missing deny-unmapped-dst"
    printf '%s\n' "$out" | grep -q 'deny-unbound-src' ||
      fail "gateway$n missing deny-unbound-src"
    if printf '%s\n' "$out" | grep -qE 'acl[-_]d(ynamic|efault)'; then
      fail "gateway$n nft still contains legacy ACL chains"
    fi
    ip netns exec "$gw" nft get element ip tpgw allowed_dst "{ $ip_real2 }" >/dev/null 2>&1 ||
      fail "gateway$n allowed_dst lacks $ip_real2"
    ip netns exec "$gw" nft get element ip tpgw allowed_dst "{ $ip_real4 }" >/dev/null 2>&1 ||
      fail "gateway$n allowed_dst lacks $ip_real4"
    if ip netns exec "$gw" nft get element ip tpgw allowed_dst "{ ${LAN_BASES[$idx]}.3 }" >/dev/null 2>&1; then
      fail "gateway$n allowed_dst unexpectedly contains .3"
    fi
    ip netns exec "$gw" nft get element ip tpgw local_real "{ ${LAN_NETS[$idx]} }" >/dev/null 2>&1 ||
      fail "gateway$n local_real missing local prefix"
    out=$(ip netns exec "$gw" ip -4 route show dev tpgw0)
    for other in 0 1 2; do
      [ "$other" = "$idx" ] && continue
      printf '%s\n' "$out" | grep -qF "${LAN_NETS[$other]} " ||
        fail "gateway$n missing remote site$((other + 1)) TUN route"
      ip netns exec "$gw" nft get element ip tpgw remote_real "{ ${LAN_NETS[$other]} }" >/dev/null 2>&1 ||
        fail "gateway$n remote_real missing site$((other + 1)) prefix"
    done
    if printf '%s\n' "$out" | grep -qF "${LAN_NETS[$idx]} "; then
      fail "gateway$n routes its own local prefix into the TUN"
    fi
    pass "gateway$n nft local/remote sets, session-source gate and 2 remote TUN routes verified"
  done
}

start_helper() {
  mkdir -p "$HELPER_STATE"
  # Keep the existing token across helper restarts so the already-running
  # engine can reconnect with the credential it loaded at startup.
  if [ ! -s "$HELPER_TOKEN" ]; then
    python3 -c 'import secrets; print(secrets.token_hex(32))' > "$HELPER_TOKEN"
  fi
  chmod 600 "$HELPER_TOKEN"
  ip netns exec "$CLI_NS" "$NETHELPER_BIN" run \
    --state-dir "$HELPER_STATE" --socket "$HELPER_SOCK" --token-file "$HELPER_TOKEN" \
    --allow-uid 0 --log-level debug >> "$HELPER_LOG" 2>&1 &
  HELPER_PID=$!
  wait_until "net-helper socket" 20 test -S "$HELPER_SOCK" || fail "net-helper did not start"
  pass "net-helper ready in client netns"
}

start_client() {
  log "starting tporter engine with net-helper capture"
  rm -f "$READY"
  ip netns exec "$CLI_NS" env TP_CENTER_PASS="$TP_CENTER_PASS" "$CLIENT_BIN" \
    -center "/ip4/$HOST_IP/udp/$CENTER_PORT/quic-v1/p2p/$CENTER_PEER" \
    -user "$ADMIN_USER" -device-name "multisite-e2e-client" \
    -state "$TMP/client-state.json" -ready "$READY" \
    -helper-socket "$HELPER_SOCK" -helper-token-file "$HELPER_TOKEN" \
    -tun tporter0 -mtu "$MTU" -ready-timeout 120s -timeout 0 -log-level debug \
    > "$CLIENT_LOG" 2>&1 &
  CLIENT_PID=$!
  wait_until "client ready" 150 test -f "$READY" || fail "client did not become ready"
  kill -0 "$CLIENT_PID" 2>/dev/null || fail "client exited before ready"
  pass "client ready"
}

site_stream_ready_count() {
  local idx total=0
  for idx in 0 1 2; do
    total=$((total + $(grep -c 'site stream ready' "${GW_LOG[$idx]}" 2>/dev/null || true)))
  done
  echo "$total"
}

site_streams_grew() { [ "$(site_stream_ready_count)" -gt "$1" ]; }

client_stream_count() { grep -c 'overlay data stream ready' "$CLIENT_LOG" 2>/dev/null || true; }

client_streams_grew() { [ "$(client_stream_count)" -gt "$1" ]; }

wait_client_targets() {
  wait_until "client access-grant state" 150 client_targets_ok || fail "client access-grant list/route state did not converge"
  python3 "$TMP/check_targets.py" "$READY" \
    "${GW_PEER[0]}" "${LAN_BASES[0]}.2" "${LAN_BASES[0]}.4" \
    "${GW_PEER[1]}" "${LAN_BASES[1]}.2" "${LAN_BASES[1]}.4" \
    "${GW_PEER[2]}" "${LAN_BASES[2]}.2" "${LAN_BASES[2]}.4"
}

client_targets_ok() {
  python3 "$TMP/check_targets.py" "$READY" \
    "${GW_PEER[0]}" "${LAN_BASES[0]}.2" "${LAN_BASES[0]}.4" \
    "${GW_PEER[1]}" "${LAN_BASES[1]}.2" "${LAN_BASES[1]}.4" \
    "${GW_PEER[2]}" "${LAN_BASES[2]}.2" "${LAN_BASES[2]}.4" >/dev/null 2>&1
}

verify_client_routes() {
  log "checking client routes, access-grant list and controller join view"
  local routes vip out idx prefix real fallback vprefixes
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  [ -n "$vip" ] || fail "client VIP missing"
  routes=$(ip netns exec "$CLI_NS" ip -4 route show)
  if printf '%s\n' "$routes" | grep -qE '^default .*dev tporter0'; then fail "client installed a default route on tporter0"; fi
  vprefixes=$(python3 - "$READY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for prefix in d.get("routes") or []:
    print(prefix)
PY
)
  [ "$(printf '%s\n' "$vprefixes" | wc -l)" = "3" ] || fail "client virtual prefix list is not 3"
  while IFS= read -r prefix; do
    [ -n "$prefix" ] || continue
    printf '%s\n' "$routes" | grep -qF "$prefix dev tporter0" ||
      fail "client missing virtual prefix route $prefix"
  done <<< "$vprefixes"
  for idx in 0 1 2; do
    real="${LAN_BASES[$idx]}.2"
    fallback="${LAN_BASES[$idx]}.4"
    printf '%s\n' "$routes" | grep -qF "$real dev tporter0" || fail "client missing real /32 route $real"
    if printf '%s\n' "$routes" | grep -qF "$fallback dev tporter0"; then
      fail "client installed fallback .4 real /32 $fallback"
    fi
  done
  out=$(ip netns exec "$CLI_NS" ip -4 route get "${LAN_BASES[0]}.2")
  printf '%s\n' "$out" | grep -q "src $vip" || fail "real access-grant route does not use VIP source"
  out=$(ip netns exec "$CLI_NS" ip -4 route get \
    "$(python3 "$TMP/ready_field.py" "$READY" "target:${LAN_BASES[0]}.4" virtual_address)")
  printf '%s\n' "$out" | grep -q "src $vip" || fail "virtual target route does not use VIP source"
  pass "client routes: 3 real .2 /32 routes, 3 virtual prefix routes, fallback stays virtual, no default route"
  local dns_after
  dns_after=$(dns_snapshot)
  [ "$dns_after" = "$DNS_SNAPSHOT" ] || fail "host resolver files changed while the client was running"
  if ip netns exec "$CLI_NS" grep -qE '^(nameserver|search|domain)[[:space:]]+.*(10\.24[01]\.|tporter)' /etc/resolv.conf; then
    fail "client resolver configuration contains an overlay address"
  fi
  pass "DNS unchanged: resolver files byte-identical and no overlay nameserver/search entry"
  printf '%s\n' "$routes" | grep -E '192\.168\.|10\.24[01]\.' || true
  [ "$(python3 "$TMP/ready_field.py" "$READY" access_grants)" = "6" ] || fail "client access-grant count is not 6"
  [ "$(python3 "$TMP/ready_field.py" "$READY" gateways)" = "3" ] || fail "client gateway count is not 3"
  [ "$(python3 "$TMP/ready_field.py" "$READY" routes)" = "3" ] || fail "client route prefix count is not 3"
  if python3 - "$READY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for t in d.get("access_grants") or []:
    if t.get("real_address", "").endswith(".3"):
        raise SystemExit(0)
raise SystemExit(1)
PY
  then fail "client exposes unauthorized .3 target"; fi
  for idx in 0 1 2; do
    wait_until "gateway $((idx+1)) client session" 60 gateway_sessions_ok "$idx" || fail "gateway $((idx+1)) missing client session"
  done
  pass "all 3 gateways have the client session"
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" > "$TMP/overlay-joined.json" || fail "overlay API failed after join"
  python3 - "$TMP/overlay-joined.json" <<'PY' || fail "center did not report the online client"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("online_clients") != 1 or len(d.get("clients") or []) != 1:
    raise SystemExit(1)
client = d["clients"][0]
if not client.get("virtual_ip"):
    raise SystemExit(1)
print(f"center joined view: online_clients=1 vip={client['virtual_ip']} peer={client.get('peer_id')}")
PY
}

# helper_access_grant_routes_ok verifies the helper reinstalled the access-grant plan after
# a capture rebuild: real .2 /32 routes present, fallback .4 stays virtual.
helper_access_grant_routes_ok() {
  local routes idx
  routes=$(ip netns exec "$CLI_NS" ip -4 route show) || return 1
  for idx in 0 1 2; do
    printf '%s\n' "$routes" | grep -qF "${LAN_BASES[$idx]}.2 dev tporter0" || return 1
    if printf '%s\n' "$routes" | grep -qF "${LAN_BASES[$idx]}.4 dev tporter0"; then
      return 1
    fi
  done
  [ "$(printf '%s\n' "$routes" | grep -c ' dev tporter0')" -ge 6 ] || return 1
}

test_relay_baseline() {
  local src="${LAN_BASES[0]}.2" dst="${LAN_BASES[1]}.2" start end ms mbit rtt
  log "recording relay throughput/latency baseline (not a capacity acceptance)"
  start=$(date +%s%N)
  lan_tcp tpe2e-lan1 "$src" "$dst" 8080 2097152 || fail "relay baseline TCP transfer failed"
  end=$(date +%s%N)
  ms=$(( (end - start) / 1000000 ))
  mbit=$(python3 -c 'import sys; ms=int(sys.argv[1]); print(f"{2097152*8/(ms/1000)/1e6:.2f}" if ms > 0 else "n/a")' "$ms")
  rtt=$(ip netns exec tpe2e-lan1 ping -c 5 -W 3 -I "$src" "$dst" 2>/dev/null |
    awk -F'/' '/min\/avg\/max\/mdev/ {print $5}')
  [ -n "$rtt" ] || fail "relay baseline ICMP RTT measurement failed"
  note "relay baseline: LAN1->LAN2 2 MiB TCP ${ms} ms (~${mbit} Mbit/s), ICMP avg RTT ${rtt} ms"
  pass "relay throughput/latency baseline recorded"
}

test_helper_crash() {
  local idx vip fallback
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  log "SIGKILLing net-helper and verifying capture plus access-grant plan recovery"
  # A route owned by another process must survive journal recovery.
  ip -n "$CLI_NS" route add 203.0.113.0/24 dev lo || fail "add unrelated client route"
  kill -9 "$HELPER_PID" 2>/dev/null
  wait_pid_gone "$HELPER_PID" || fail "net-helper did not stop"
  HELPER_PID=
  rm -f "$HELPER_SOCK"
  start_helper
  wait_until "client capture after helper crash" 180 grep -q 'local capture recovered' "$CLIENT_LOG" ||
    fail "engine did not rebuild its capture after helper crash"
  wait_until "helper journal recovery after crash" 60 grep -q 'recovering stale net-helper capture' "$HELPER_LOG" ||
    fail "restarted helper did not recover its stale capture journal"
  if ! wait_until "client access-grant routes after helper crash" 180 helper_access_grant_routes_ok; then
    echo "-- client routes after helper crash --" >&2
    ip netns exec "$CLI_NS" ip -4 route show >&2 2>&1 || true
    echo "-- client tporter0 routes after helper crash --" >&2
    ip netns exec "$CLI_NS" ip -4 route show dev tporter0 >&2 2>&1 || true
    echo "-- client fallback route probe after helper crash --" >&2
    ip netns exec "$CLI_NS" ip -j -4 route show match "${LAN_BASES[0]}.4/32" >&2 2>&1 || true
    echo "-- helper namespace --" >&2
    readlink "/proc/$HELPER_PID/ns/net" >&2 2>&1 || true
    ip netns exec "$CLI_NS" readlink /proc/self/ns/net >&2 2>&1 || true
    echo "-- helper log after helper crash --" >&2
    tail -40 "$HELPER_LOG" >&2 2>&1 || true
    fail "restarted helper did not reapply the target route plan"
  fi
  if ! ip -n "$CLI_NS" route show | grep -q '^203\.0\.113\.0/24 dev lo'; then
    fail "helper journal recovery removed an unrelated route"
  fi
  wait_until "client access-grant list after helper crash" 180 client_targets_ok ||
    fail "client access-grant list did not recover after helper crash"
  wait_ping "client real site1 after helper crash" "$CLI_NS" "$vip" "${LAN_BASES[0]}.2"
  wait_ping "client real site2 after helper crash" "$CLI_NS" "$vip" "${LAN_BASES[1]}.2"
  for idx in 0 1 2; do
    fallback=$(python3 "$TMP/ready_field.py" "$READY" "target:${LAN_BASES[$idx]}.4" virtual_address)
    wait_ping "client virtual site$((idx + 1)) after helper crash" "$CLI_NS" "$vip" "$fallback"
  done
  pass "helper restarted, rebuilt capture/access-grant routes, preserved unrelated routes and carried real+virtual traffic"
}

ping_ok() { ip netns exec "$1" ping -c 1 -W 2 -I "$2" "$3" >/dev/null 2>&1; }
wait_ping() {
  local desc=$1 ns=$2 src=$3 dst=$4
  wait_until "$desc" 60 ping_ok "$ns" "$src" "$dst" || fail "$desc"
  pass "$desc"
}
ping_fails() {
  local ns=$1 src=$2 dst=$3 i
  for i in 1 2 3 4 5; do
    if ping_ok "$ns" "$src" "$dst"; then return 1; fi
    sleep 1
  done
  return 0
}

lan_tcp() { ip netns exec "$1" python3 "$TMP/lancheck.py" tcp --src "$2" --dst "$3" --port "$4" --size "${5:-256}"; }
lan_udp() { ip netns exec "$1" python3 "$TMP/lancheck.py" udp --src "$2" --dst "$3" --port "$4" --size "${5:-256}"; }
lan_deny() { ip netns exec "$1" python3 "$TMP/lancheck.py" tcp --deny --src "$2" --dst "$3" --port "$4" --connect-timeout 2; }

test_tporter_access() {
  local idx n vip real fallback before after
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  log "testing tporter real access, virtual fallback and gateway-enforced ACL"
  for idx in 0 1 2; do
    n=$((idx + 1))
    real="${LAN_BASES[$idx]}.2"
    fallback=$(python3 "$TMP/ready_field.py" "$READY" "target:${LAN_BASES[$idx]}.4" virtual_address)
    [ -n "$fallback" ] || fail "site$n virtual fallback address missing"
    wait_ping "client ICMP real site$n $real" "$CLI_NS" "$vip" "$real"
    retry_cmd "client TCP real site$n $real:8080" 60 lan_tcp "$CLI_NS" "$vip" "$real" 8080 131072 || fail "TCP real site$n failed"
    retry_cmd "client UDP real site$n $real:9090" 60 lan_udp "$CLI_NS" "$vip" "$real" 9090 512 || fail "UDP real site$n failed"
    wait_ping "client ICMP virtual fallback site$n $fallback" "$CLI_NS" "$vip" "$fallback"
    retry_cmd "client TCP virtual fallback site$n $fallback:8080" 60 lan_tcp "$CLI_NS" "$vip" "$fallback" 8080 65536 || fail "TCP virtual fallback site$n failed"
    retry_cmd "client UDP virtual fallback site$n $fallback:9090" 60 lan_udp "$CLI_NS" "$vip" "$fallback" 9090 512 || fail "UDP virtual fallback site$n failed"
  done

  for idx in 0 1 2; do
    n=$((idx + 1))
    real="${LAN_BASES[$idx]}.2"
    before=$(gateway_metric "$idx" 'tgateway_drops_total{reason="destination_denied"}') ||
      fail "gateway$n destination_denied metric unavailable"
    if ! retry_cmd "client TCP deny site$n $real:22" 15 lan_deny "$CLI_NS" "$vip" "$real" 22; then
      fail "denied TCP port 22 unexpectedly succeeded on site$n"
    fi
    sleep 1
    after=$(gateway_metric "$idx" 'tgateway_drops_total{reason="destination_denied"}') ||
      fail "gateway$n destination_denied metric unavailable after probe"
    [ "$after" -gt "$before" ] ||
      fail "gateway$n destination_denied did not increase ($before -> $after)"
    pass "gateway$n default-deny dropped TCP/22 (destination_denied $before -> $after)"
    if python3 "$TMP/check_peer.py" "$TMP/lan$n-peer.log" tcp "${LAN_GWS[$idx]}" "$real" 22 1 >/dev/null 2>&1; then
      fail "site$n target accepted TCP/22 from the client"
    fi
    pass "site$n target saw no TCP/22 from the client"
  done

  for idx in 0 1 2; do
    n=$((idx + 1))
    real="${LAN_BASES[$idx]}.2"
    fallback="${LAN_BASES[$idx]}.4"
    python3 "$TMP/check_peer.py" "$TMP/lan$n-peer.log" tcp "${LAN_GWS[$idx]}" "$real" 8080 1 || fail "site$n did not observe client real TCP source"
    python3 "$TMP/check_peer.py" "$TMP/lan$n-peer.log" udp "${LAN_GWS[$idx]}" "$real" 9090 1 || fail "site$n did not observe client real UDP source"
    python3 "$TMP/check_peer.py" "$TMP/lan$n-peer.log" tcp "${LAN_GWS[$idx]}" "$fallback" 8080 1 || fail "site$n did not observe client virtual-fallback TCP after DNAT"
    python3 "$TMP/check_peer.py" "$TMP/lan$n-peer.log" udp "${LAN_GWS[$idx]}" "$fallback" 9090 1 || fail "site$n did not observe client virtual-fallback UDP after DNAT"
  done
  pass "client access is SNATed to the owner gateway and virtual access is DNATed to .4"
}

nft_counter_packets() {
  local idx=$1 comment=$2
  ip netns exec "${GW_NS[$idx]}" nft list table ip tpgw 2>/dev/null |
    awk -v c="comment \"$comment\"" 'index($0, c) { for (i = 1; i <= NF; i++) if ($i == "packets") { print $(i+1); exit } }'
}

gateway_metric() {
  local idx=$1 metric=$2 body value
  body=$(ip netns exec "${GW_NS[$idx]}" \
    curl -fsS "http://127.0.0.1:9102/metrics" 2>/dev/null) || return 1
  value=$(printf '%s\n' "$body" |
    awk -v key="$metric" '$1 == key {print $2; exit}')
  printf '%s\n' "${value:-0}"
}

test_site_mesh() {
  local a b na nb src dst
  log "testing LAN-to-LAN real routing (ICMP/TCP/UDP, all ordered pairs, source preservation)"
  for a in 0 1 2; do
    for b in 0 1 2; do
      [ "$a" = "$b" ] && continue
      na=$((a + 1)); nb=$((b + 1))
      src="${LAN_BASES[$a]}.2"
      dst="${LAN_BASES[$b]}.2"
      wait_ping "LAN$na $src -> LAN$nb $dst ICMP" "tpe2e-lan$na" "$src" "$dst"
      retry_cmd "LAN$na -> LAN$nb TCP 8080" 60 lan_tcp "tpe2e-lan$na" "$src" "$dst" 8080 65536 || fail "site TCP $na->$nb failed"
      retry_cmd "LAN$na -> LAN$nb UDP 9090" 60 lan_udp "tpe2e-lan$na" "$src" "$dst" 9090 512 || fail "site UDP $na->$nb failed"
    done
  done

  for b in 0 1 2; do
    nb=$((b + 1))
    dst="${LAN_BASES[$b]}.2"
    for a in 0 1 2; do
      [ "$a" = "$b" ] && continue
      src="${LAN_BASES[$a]}.2"
      python3 "$TMP/check_peer.py" "$TMP/lan$nb-peer.log" tcp "$src" "$dst" 8080 1 ||
        fail "LAN$nb target did not observe real source $src"
      python3 "$TMP/check_peer.py" "$TMP/lan$nb-peer.log" udp "$src" "$dst" 9090 1 ||
        fail "LAN$nb target did not observe real UDP source $src"
    done
  done
  pass "all ordered LAN pairs passed; target servers observed the original LAN source addresses"
}

test_mtu_and_spoof() {
  local src dst before after
  src="${LAN_BASES[0]}.2"
  dst="${LAN_BASES[1]}.2"
  log "testing MTU/MSS with a 2 MiB transfer and a 1200-byte DF ICMP probe"
  retry_cmd "site1 -> site2 2 MiB TCP" 120 lan_tcp tpe2e-lan1 "$src" "$dst" 8080 2097152 || fail "large site TCP failed"
  if ! ip netns exec tpe2e-lan1 ping -c 2 -W 3 -M do -s 1200 -I "$src" "$dst" >/dev/null 2>&1; then
    fail "1200-byte DF ICMP exceeded path MTU"
  fi
  pass "large TCP and 1200-byte DF ICMP passed the relay/TUN path"

  log "testing spoofed site source rejection"
  before=$(nft_counter_packets 0 deny-new-inbound)
  [ -n "$before" ] || fail "gateway1 deny-new-inbound counter unavailable"
  ip -n tpe2e-lan1 addr add "${LAN_BASES[1]}.2/32" dev lo || fail "add spoof source address"
  if ip netns exec tpe2e-lan1 ping -c 1 -W 2 -I "${LAN_BASES[1]}.2" "${LAN_BASES[1]}.4" >/dev/null 2>&1; then
    ip -n tpe2e-lan1 addr del "${LAN_BASES[1]}.2/32" dev lo
    fail "gateway forwarded a packet with a spoofed site source"
  fi
  sleep 1
  after=$(nft_counter_packets 0 deny-new-inbound)
  [ -n "$after" ] || fail "gateway1 deny-new-inbound counter unavailable after probe"
  [ "$after" -gt "$before" ] || fail "gateway did not drop the spoofed LAN->TUN packet ($before -> $after)"
  ip -n tpe2e-lan1 addr del "${LAN_BASES[1]}.2/32" dev lo
  pass "gateway rejected the spoofed site source at the nft forward boundary ($before -> $after)"
}

test_gateway_failure() {
  local idx=1 vip real prefix virtual_before revision_before expiry_logs revision_after virtual_after
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  real="${LAN_BASES[1]}.2"
  prefix=${LAN_NETS[1]}
  virtual_before=$(python3 "$TMP/ready_field.py" "$READY" "target:${real}" virtual_address)
  revision_before=$(center_overlay_revision)
  expiry_logs=$(center_gateway_expiry_log_count)
  log "freezing gateway2 and verifying immediate fail-closed behavior"
  kill -STOP "${GW_PIDS[$idx]}" || fail "suspend gateway2"
  # A frozen process keeps its relayed site streams open, so peer gateways do
  # not mark it disconnected; the center lease is the liveness backstop. Data
  # must still fail closed immediately and stay down until lease expiry.
  if ping_ok tpe2e-lan1 "${LAN_BASES[0]}.2" "$real"; then fail "LAN1->LAN2 still passed with gateway2 suspended"; fi
  if ping_ok "$CLI_NS" "$vip" "$real"; then fail "client real access grant site2 still passed with gateway2 suspended"; fi
  wait_ping "unaffected site3 still reachable from LAN1" tpe2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[2]}.2"
  wait_ping "unaffected site1 still reachable from the client" "$CLI_NS" "$vip" "${LAN_BASES[0]}.2"
  pass "site2 traffic fail-closed while site1/site3 stayed available"

  log "waiting for the center gateway lease to expire site2"
  wait_until "center removed expired gateway2" 90 center_overlay_expired "${GW_PEER[1]}" ||
    fail "center did not expire gateway2"
  wait_until "center marked site2 access grants unavailable" 60 center_targets_unavailable "${GW_PEER[1]}" ||
    fail "site2 targets did not become unavailable"
  wait_until "center logged gateway lease expiry" 20 center_gateway_expired_after "$expiry_logs" ||
    fail "center did not log the gateway lease expiry"
  revision_after=$(center_overlay_revision)
  [ -n "$revision_after" ] && [ "$revision_after" -gt "$revision_before" ] ||
    fail "revision did not increase on lease expiry ($revision_before -> $revision_after)"
  pass "center expired site2, released its mapping and kept 2 access grants unavailable (revision $revision_before -> $revision_after)"

  wait_until "gateway1 withdrew site2 route/nft" 90 gateway_site_removed 0 "$prefix" ||
    fail "gateway1 retained site2 route or nft state"
  wait_until "gateway3 withdrew site2 route/nft" 90 gateway_site_removed 2 "$prefix" ||
    fail "gateway3 retained site2 route or nft state"
  pass "gateway1/3 removed the expired site route and nft entries"

  wait_until "client dropped expired site2" 90 client_site_removed "${GW_PEER[1]}" ||
    fail "client retained expired site2 gateway, access grants or routes"
  if ping_ok tpe2e-lan1 "${LAN_BASES[0]}.2" "$real"; then fail "LAN1->LAN2 passed after lease expiry"; fi
  if ping_ok "$CLI_NS" "$vip" "$real"; then fail "client real site2 passed after lease expiry"; fi
  pass "client access-grant list/routes updated and expired site traffic stayed fail-closed"

  log "resuming gateway2 and verifying automatic re-registration after expiry"
  kill -CONT "${GW_PIDS[$idx]}" || fail "resume gateway2"
  wait_until "center sees re-registered gateway2" 120 center_overlay_ready || fail "center did not accept gateway2 re-registration"
  wait_until "center access grants recovered after re-registration" 60 center_targets_recovered "${GW_PEER[1]}" ||
    fail "center access-grant views did not recover after re-registration"
  wait_until "gateway1 site2 reconnected" 180 gateway_sites_ok 0 || fail "gateway1 did not recover site2"
  wait_until "gateway3 site2 reconnected" 180 gateway_sites_ok 2 || fail "gateway3 did not recover site2"
  wait_until "gateway2 site mesh recovered" 180 gateway_sites_ok 1 || fail "gateway2 did not recover its site mesh"
  wait_until "client access-grant list after re-registration" 180 client_targets_ok ||
    fail "client access-grant list did not recover after re-registration"
  wait_until "client followed center mapping after re-registration" 90 client_matches_center_targets ||
    fail "client target mapping does not match the center after re-registration"
  virtual_after=$(python3 "$TMP/ready_field.py" "$READY" "target:${real}" virtual_address)
  note "site2 target virtual address before lease expiry=$virtual_before after re-registration=$virtual_after (may change)"
  verify_client_routes
  wait_ping "LAN1 -> LAN2 recovered after lease expiry" tpe2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[1]}.2"
  retry_cmd "LAN3 -> LAN2 TCP recovered after lease expiry" 90 lan_tcp tpe2e-lan3 "${LAN_BASES[2]}.2" "${LAN_BASES[1]}.2" 8080 32768 ||
    fail "LAN3->LAN2 TCP did not recover after lease expiry"
  wait_ping "client real site2 recovered after lease expiry" "$CLI_NS" "$vip" "$real"
  retry_cmd "client real site2 TCP recovered after lease expiry" 90 lan_tcp "$CLI_NS" "$vip" "$real" 8080 32768 ||
    fail "client site2 TCP did not recover after lease expiry"
  pass "gateway2 re-registered without restart and client/site traffic recovered"

  log "restarting gateway2 and verifying clean datapath rebuild"
  kill "${GW_PIDS[$idx]}" || fail "kill gateway2"
  wait_pid_gone "${GW_PIDS[$idx]}" || fail "gateway2 did not stop"
  GW_PIDS[$idx]=
  wait_until "gateway1 sees site2 stream loss" 10 gateway_site_lost 0 ||
    fail "gateway1 kept a healthy site2 stream after gateway2 exited"
  wait_until "gateway3 sees site2 stream loss" 10 gateway_site_lost 2 ||
    fail "gateway3 kept a healthy site2 stream after gateway2 exited"
  if ping_ok tpe2e-lan1 "${LAN_BASES[0]}.2" "$real"; then fail "LAN1->LAN2 passed after gateway2 stopped"; fi
  pass "gateway1/3 withdrew the site2 stream and traffic stayed fail-closed"
  start_gateway "$idx"
  wait_until "center sees restarted gateway2" 90 center_overlay_ready || fail "center lost gateway2 after restart"
  wait_until "gateway1 site2 after restart" 180 gateway_sites_ok 0 || fail "gateway1 did not recover site2 after restart"
  wait_until "gateway2 site mesh after restart" 180 gateway_sites_ok 1 || fail "gateway2 did not rebuild its site mesh"
  wait_ping "LAN1 -> LAN2 after gateway2 restart" tpe2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[1]}.2"
  retry_cmd "client real site2 after gateway2 restart" 90 lan_tcp "$CLI_NS" "$vip" "$real" 8080 32768 ||
    fail "client site2 TCP did not recover after gateway2 restart"
  pass "gateway2 restarted with rebuilt site routes and working access-grant traffic"
}

test_relay_restart() {
  local before_gw before_client old_relay idx
  local before_relay1 before_relay2 before_relay3
  log "restarting trelay and verifying re-reservation plus relayed stream recovery"
  before_gw=$(site_stream_ready_count)
  before_client=$(client_stream_count)
  old_relay=$RELAY_PEER
  before_relay1=$(gateway_relay_renewal_count "${GW_LOG[0]}")
  before_relay2=$(gateway_relay_renewal_count "${GW_LOG[1]}")
  before_relay3=$(gateway_relay_renewal_count "${GW_LOG[2]}")
  note "site stream ready baseline=$before_gw client stream baseline=$before_client"
  start_relay
  [ "$RELAY_PEER" = "$old_relay" ] || fail "relay PeerID changed across restart"

  local renew_before=("$before_relay1" "$before_relay2" "$before_relay3")
  for idx in 0 1 2; do
    if ! wait_until "gateway $((idx+1)) relay renewal event" 120 gateway_relay_renewed "${GW_LOG[$idx]}" "${renew_before[$idx]}"; then
      fail "gateway $((idx+1)) did not renew its relay reservation"
    fi
    if ! wait_until "gateway $((idx+1)) relay re-reservation" 120 gateway_relays "$idx"; then
      fail "gateway $((idx+1)) did not recover its relay reservation"
    fi
  done
  pass "all gateways re-reserved the restarted relay"
  for idx in 0 1 2; do
    if ! wait_until "gateway $((idx+1)) site mesh after relay restart" 240 gateway_sites_ok "$idx"; then
      fail "gateway $((idx+1)) site mesh did not recover after relay restart"
    fi
  done
  if ! wait_until "new relayed site streams" 120 site_streams_grew "$before_gw"; then
    fail "site streams did not re-establish after relay restart"
  fi
  pass "site streams re-established after relay restart ($before_gw -> $(site_stream_ready_count))"
  if ! wait_until "new client relayed stream" 120 client_streams_grew "$before_client"; then
    fail "client relayed stream did not re-establish after relay restart"
  fi
  pass "client relayed data stream re-established ($before_client -> $(client_stream_count))"
  wait_until "gateway1 client session after relay restart" 60 gateway_sessions_ok 0 || fail "client session did not recover on gateway1"
  wait_until "gateway2 client session after relay restart" 60 gateway_sessions_ok 1 || fail "client session did not recover on gateway2"
  wait_until "gateway3 client session after relay restart" 60 gateway_sessions_ok 2 || fail "client session did not recover on gateway3"
  wait_ping "client real site1 after relay restart" "$CLI_NS" "$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)" "${LAN_BASES[0]}.2"
  wait_ping "client real site2 after relay restart" "$CLI_NS" "$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)" "${LAN_BASES[1]}.2"
  wait_ping "client real site3 after relay restart" "$CLI_NS" "$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)" "${LAN_BASES[2]}.2"
  wait_ping "LAN1 -> LAN3 after relay restart" tpe2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[2]}.2"
  pass "client and LAN traffic recovered after relay restart"
}

test_center_restart() {
  [ "$RUN_CENTER_RESTART" = "1" ] || { note "skipping tcenter restart test (disabled)"; return 0; }
  local old_peer before_restored idx vip
  log "restarting Postgres-backed tcenter and verifying multi-site state recovery"
  sleep 2 # let the periodic saver observe the final targets/client binding
  old_peer=$CENTER_PEER
  before_restored=$(center_restored_log_count)
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  [ -n "$vip" ] || fail "client VIP missing before center restart"

  stop_center
  wait_until "tcenter stopped" 15 center_down || fail "tcenter still serving after stop"
  pass "tcenter stopped"

  # Existing policy must keep working while the center is unavailable; no new
  # permissions may appear. The client heartbeat/sync failures only degrade
  # control-plane freshness.
  wait_ping "client real site1 during center outage" "$CLI_NS" "$vip" "${LAN_BASES[0]}.2"
  wait_ping "LAN1 -> LAN3 during center outage" tpe2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[2]}.2"
  retry_cmd "client TCP site3 during center outage" 60 lan_tcp "$CLI_NS" "$vip" "${LAN_BASES[2]}.2" 8080 16384 ||
    fail "client TCP site3 failed while tcenter was unavailable"
  pass "installed policy and site data paths stayed active while tcenter was unavailable"

  start_center_process
  [ "$CENTER_PEER" = "$old_peer" ] || fail "tcenter PeerID changed across restart"
  wait_until "overlay state restored log" 30 center_restored_after "$before_restored" ||
    fail "tcenter did not report restored overlay state"
  pass "tcenter restarted with stable peer=$CENTER_PEER and restored overlay state"

  login_admin
  wait_until "restored overlay with 3 sites" 60 center_overlay_ready || fail "center overlay did not recover 3 sites"
  wait_until "restored access-grant views" 60 center_targets_restored || fail "center access grants did not recover"
  pass "center overlay and six access-grant views restored from Postgres"

  for idx in 0 1 2; do
    wait_until "gateway $((idx+1)) site mesh after center restart" 240 gateway_sites_ok "$idx" ||
      fail "gateway $((idx+1)) site mesh did not recover after center restart"
  done
  pass "all gateways re-synced and site mesh is healthy after center restart"

  wait_until "client access-grant re-sync after center restart" 180 client_targets_ok ||
    fail "client target state did not re-sync after center restart"
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  [ -n "$vip" ] || fail "client VIP missing after center restart"
  verify_client_routes
  wait_ping "client real site1 after center restart" "$CLI_NS" "$vip" "${LAN_BASES[0]}.2"
  wait_ping "client real site2 after center restart" "$CLI_NS" "$vip" "${LAN_BASES[1]}.2"
  wait_ping "client real site3 after center restart" "$CLI_NS" "$vip" "${LAN_BASES[2]}.2"
  retry_cmd "client TCP site1 after center restart" 90 lan_tcp "$CLI_NS" "$vip" "${LAN_BASES[0]}.2" 8080 32768 ||
    fail "client TCP site1 did not recover after center restart"
  retry_cmd "client UDP site3 after center restart" 90 lan_udp "$CLI_NS" "$vip" "${LAN_BASES[2]}.2" 9090 512 ||
    fail "client UDP site3 did not recover after center restart"
  wait_ping "LAN1 -> LAN3 after center restart" tpe2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[2]}.2"
  retry_cmd "LAN3 -> LAN1 TCP after center restart" 90 lan_tcp tpe2e-lan3 "${LAN_BASES[2]}.2" "${LAN_BASES[0]}.2" 8080 32768 ||
    fail "LAN3->LAN1 TCP did not recover after center restart"
  pass "client real/virtual and LAN-to-LAN traffic recovered after center restart"
}

test_site_mesh_disable() {
  local idx=2 vip real prefix
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  real="${LAN_BASES[$idx]}.2"
  prefix=${LAN_NETS[$idx]}
  log "disabling site mesh on gateway3 and verifying remote route/NAT cleanup"
  kill "${GW_PIDS[$idx]}" || fail "stop gateway3 before disabling site mesh"
  wait_pid_gone "${GW_PIDS[$idx]}" || fail "gateway3 did not stop"
  GW_PIDS[$idx]=
  start_gateway "$idx" false
  wait_until "gateway3 site mesh disabled" 60 gateway_site_mesh_disabled "$idx" ||
    fail "gateway3 retained site routes or NAT after site_mesh was disabled"
  pass "gateway3 withdrew all remote site routes and prefix NAT; local access-grant path remains"

  wait_until "gateway1 withdrew site3 wire route" 120 gateway_site_removed 0 "$prefix" ||
    fail "gateway1 retained the site3 wire route/NAT after gateway3 disabled site mesh"
  wait_ping "client access grant site3 after site mesh disable" "$CLI_NS" "$vip" "$real"
  retry_cmd "client access grant site3 TCP after site mesh disable" 90 lan_tcp "$CLI_NS" "$vip" "$real" 8080 32768 ||
    fail "client target path to gateway3 broke after site mesh was disabled"
  pass "tporter target access kept working while site mesh was disabled"
}

test_center_outage() {
  [ "$RUN_CENTER_RESTART" = "1" ] && return 0
  local vip
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  log "stopping the in-memory tcenter and verifying the installed policy keeps working"
  stop_center
  wait_until "tcenter stopped" 15 center_down || fail "tcenter still serving after stop"
  wait_ping "client real site1 during center outage" "$CLI_NS" "$vip" "${LAN_BASES[0]}.2"
  wait_ping "LAN1 -> LAN2 during center outage" tpe2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[1]}.2"
  retry_cmd "client TCP site2 during center outage" 60 lan_tcp "$CLI_NS" "$vip" "${LAN_BASES[1]}.2" 8080 16384 ||
    fail "client TCP site2 failed while tcenter was unavailable"
  pass "installed ACL/routes stayed active while tcenter was unavailable; no new policy could be applied"
}

test_client_cleanup() {
  local vip before after
  vip=$(python3 "$TMP/ready_field.py" "$READY" virtual_ip)
  before=$(grep -c 'net-helper capture stopped' "$HELPER_LOG" 2>/dev/null || true)
  log "stopping tporter with SIGTERM and verifying local resource cleanup"
  [ -n "$CLIENT_PID" ] || fail "client was already stopped"
  kill "$CLIENT_PID" || fail "stop tporter"
  wait_pid_gone "$CLIENT_PID" || fail "tporter did not shut down gracefully"
  CLIENT_PID=
  wait_until "client TUN/route and helper journal cleanup" 30 client_cleanup_ok ||
    fail "client shutdown left a TUN, route, conduit, or journal behind"
  after=$(grep -c 'net-helper capture stopped' "$HELPER_LOG" 2>/dev/null || true)
  [ "$after" -gt "$before" ] || fail "net-helper did not log the capture stop"
  pass "tporter shutdown removed the TUN, access-grant routes, conduit, and journal; helper stayed running inactive"
  note "client VIP $vip and target state remained only in center policy; no host resolver or default route was installed"
}

client_cleanup_ok() {
  ! ip netns exec "$CLI_NS" ip link show tporter0 >/dev/null 2>&1 || return 1
  ! ip netns exec "$CLI_NS" ip -4 route show | grep -qF 'dev tporter0' || return 1
  [ ! -e "$HELPER_STATE/capture.json" ] || return 1
  [ ! -e "$TMP/conduit.sock" ] || return 1
  kill -0 "$HELPER_PID" 2>/dev/null || return 1
}

test_netns_absent() {
  local ns
  for ns in "$CLI_NS" tpe2e-gw1 tpe2e-gw2 tpe2e-gw3 tpe2e-lan1 tpe2e-lan2 tpe2e-lan3; do
    ip netns list | awk '{print $1}' | grep -qx "$ns" && return 1
  done
  return 0
}

test_links_absent() { ! ip -o link show | grep -q ' tpe2e-'; }
test_bridge_absent() { ! ip link show "$BR" >/dev/null 2>&1; }
test_host_addr_absent() { ! ip -4 addr show | grep -q '10\.249\.'; }
test_host_route_absent() { ! ip -4 route show | grep -qE '(^| )10\.249\.'; }
test_ports_absent() { ! ss -H -lnut 2>/dev/null | grep -qE ':4710[123]\b'; }

verify_host_state() {
  log "verifying host isolation and cleanup"
  local prod_after
  wait_until "test netns removal" 30 test_netns_absent || fail "leftover test namespaces"
  wait_until "test link removal" 30 test_links_absent || fail "leftover test links"
  wait_until "test bridge removal" 30 test_bridge_absent || fail "leftover bridge $BR"
  wait_until "test host address removal" 30 test_host_addr_absent || fail "leftover 10.249 host address"
  wait_until "test host route removal" 30 test_host_route_absent || fail "leftover 10.249 host route"
  wait_until "test listener removal" 30 test_ports_absent || fail "leftover test listener on 4710x"
  prod_after=$(prod_listeners)
  if [ "$PROD_SNAPSHOT" != "$prod_after" ]; then
    printf 'production listeners before:\n%s\nafter:\n%s\n' "$PROD_SNAPSHOT" "$prod_after" >&2
    fail "production listeners changed during the test"
  fi
  [ "$(dns_snapshot)" = "$DNS_SNAPSHOT" ] || fail "host resolver files changed during the test"
  pass "host resolver files unchanged"
  if [ -n "$prod_after" ]; then
    pass "production listeners unchanged on 4001/4002/80/443/9101"
  else
    note "no production listeners matched the expected 4001/4002/80/443/9101 snapshot"
  fi
  pass "isolated bridge/netns/links/ports removed; host firewall and sysctls untouched"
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
  test_tporter_access
  test_site_mesh
  test_mtu_and_spoof
  test_relay_baseline
  test_helper_crash
  [ "$RUN_FAILURE" = "1" ] && test_gateway_failure
  [ "$RUN_RELAY_RESTART" = "1" ] && test_relay_restart
  test_center_restart
  test_site_mesh_disable
  test_center_outage
  test_client_cleanup
  cleanup
  verify_host_state
  log "Phase B/C multi-site E2E complete"
  echo "MULTI_SITE_E2E_OK"
}

main "$@"
