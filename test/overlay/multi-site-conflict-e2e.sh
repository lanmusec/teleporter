#!/usr/bin/env bash
# Isolated Phase D E2E: LAN-to-LAN virtual interop for overlapping site
# prefixes, endpoint-mode translation, mixed real/virtual sites, mode switch
# and tporter conflicting access grants over one trelay Circuit Relay v2.
#
# Topology:
#   site1/LAN1 192.168.121.0/24 (gateway .1)
#   site2/LAN2 192.168.122.0/24 (gateway .1)
#   site3/LAN3 192.168.121.0/24 (gateway .3, started after the real phase)
#
# site1+site2 start first and are verified in real mode. site3 then joins with
# the same real prefix as site1, so the center marks both prefixes virtual and
# assigns distinct, same-mask virtual prefixes. The script verifies virtual
# source/destination translation, host-bit preservation, mixed real/virtual
# flows, security boundaries, tporter conflicting access grants, and the revert to real
# after site3 is revoked.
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
#   ADMIN_USER, KEEP_LOGS
#
# This script must run as root on Linux. It prints
# MULTI_SITE_CONFLICT_E2E_OK only after cleanup and the final production-port
# check have succeeded.
set -u
umask 077

TCENTER_BIN=${TCENTER_BIN:-/root/tp-conflict-e2e/bin/tcenter}
TRELAY_BIN=${TRELAY_BIN:-/root/tp-conflict-e2e/bin/trelay}
TGATEWAY_BIN=${TGATEWAY_BIN:-/root/tp-conflict-e2e/bin/tgateway}
CLIENT_BIN=${CLIENT_BIN:-/root/tp-conflict-e2e/bin/tporter-client-driver}
NETHELPER_BIN=${NETHELPER_BIN:-/root/tp-conflict-e2e/bin/tporter-net-helper}
ADMIN_USER=${ADMIN_USER:-e2e-conflict-admin}
KEEP_LOGS=${KEEP_LOGS:-0}

BR=tpc2e-br
CLI_NS=tpc2e-cli
HOST_IP=10.248.0.1
CLI_IP=10.248.5.2
CENTER_PORT=47201
HTTP_PORT=47202
RELAY_PORT=47203
GW_P2P_PORTS=(46101 46102 46103)
LAN_NETS=(192.168.121.0/24 192.168.122.0/24 192.168.121.0/24)
LAN_BASES=(192.168.121 192.168.122 192.168.121)
LAN_GWS=(192.168.121.1 192.168.122.1 192.168.121.3)
TRANSITS=(10.248.1.2 10.248.2.2 10.248.3.2)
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
REV_REAL=
REV_CONFLICT=
V1=
V2=
V3=

TMP=$(mktemp -d /tmp/tp-conflict-e2e.XXXXXX) || { echo "mktemp failed" >&2; exit 1; }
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
NETWORK_ID=e2e-multisite-conflict
NETWORK_NAME="multi-site conflict e2e"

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
  local idx n logf ns
  echo "== diagnostics ==" >&2
  [ -f "$CENTER_LOG" ] && { echo "-- center --" >&2; tail -60 "$CENTER_LOG" >&2; }
  [ -f "$RELAY_LOG" ] && { echo "-- relay --" >&2; tail -60 "$RELAY_LOG" >&2; }
  for idx in 0 1 2; do
    logf="${GW_LOG[$idx]:-}"
    [ -n "$logf" ] && [ -f "$logf" ] && { echo "-- gateway $((idx+1)) --" >&2; tail -120 "$logf" >&2; }
  done
  [ -f "$HELPER_LOG" ] && { echo "-- helper --" >&2; tail -60 "$HELPER_LOG" >&2; }
  [ -f "$CLIENT_LOG" ] && { echo "-- client --" >&2; tail -120 "$CLIENT_LOG" >&2; }
  for idx in 0 1 2; do
    ns="${GW_NS[$idx]:-}"
    [ -n "$ns" ] || continue
    ip netns list | awk '{print $1}' | grep -qx "$ns" || continue
    n=$((idx + 1))
    echo "-- gw$n status --" >&2
    ip netns exec "$ns" curl -fsS "http://127.0.0.1:9103/status" 2>/dev/null | head -c 8000 >&2
    echo >&2
    echo "-- gw$n routes --" >&2
    ip netns exec "$ns" ip -4 route show >&2 2>&1
    echo "-- gw$n nft --" >&2
    ip netns exec "$ns" nft -nn list table ip tpgw 2>/dev/null |
      grep -E 'prefix|active_src|allow-site-lan|deny-|site-' >&2
  done
  for idx in 0 1 2; do
    n=$((idx + 1))
    [ -f "$TMP/lan$n-peer.log" ] && { echo "-- lan$n target log --" >&2; tail -60 "$TMP/lan$n-peer.log" >&2; }
  done
}

fail() {
  echo "FAIL: $*" >&2
  collect_debug
  cleanup
  echo "MULTI_SITE_CONFLICT_E2E_FAIL: $*" >&2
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
  local tool bin ns
  for tool in ip nft python3 curl ping timeout ss sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing tool: $tool"
  done
  for bin in "$TCENTER_BIN" "$TRELAY_BIN" "$TGATEWAY_BIN" "$CLIENT_BIN" "$NETHELPER_BIN"; do
    [ -x "$bin" ] || fail "binary is not executable: $bin"
  done
  for ns in "$CLI_NS" tpc2e-gw1 tpc2e-gw2 tpc2e-gw3 tpc2e-lan1 tpc2e-lan2 tpc2e-lan3; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then fail "leftover netns: $ns"; fi
  done
  if ip link show "$BR" >/dev/null 2>&1; then fail "leftover bridge: $BR"; fi
  if ip -4 addr show | grep -q '10\.248\.'; then fail "10.248.0.0/16 address already configured on host"; fi
  if ip -4 route show | grep -qE '(^| )10\.248\.'; then fail "10.248.0.0/16 route already configured on host"; fi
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
    wildcard = bind_addr == "0.0.0.0"
    pktinfo = False
    if wildcard:
        try:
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

  cat > "$TMP/virt_addr.py" <<'PY'
#!/usr/bin/env python3
import ipaddress, sys

network = ipaddress.ip_network(sys.argv[1], strict=False)
offset = int(sys.argv[2])
print(network[offset])
PY

  cat > "$TMP/ready_target.py" <<'PY'
#!/usr/bin/env python3
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
peer, real = sys.argv[2], sys.argv[3]
field = sys.argv[4] if len(sys.argv) > 4 else "access_address"
items = [t for t in d.get("access_grants") or []
         if t.get("gateway_peer") == peer and t.get("real_address") == real]
if len(items) != 1:
    print(f"targets matching {peer}/{real}: {len(items)}", file=sys.stderr)
    sys.exit(1)
value = items[0].get(field)
if isinstance(value, bool):
    print("true" if value else "false")
else:
    print(value if value is not None else "")
PY

  cat > "$TMP/check_client.py" <<'PY'
#!/usr/bin/env python3
import json, sys

path = sys.argv[1]
want_gateways = int(sys.argv[2])
want_routes = int(sys.argv[3])
specs = sys.argv[4:]
d = json.load(open(path, encoding="utf-8"))
targets = d.get("access_grants") or []
gateways = d.get("gateways") or []
routes = d.get("routes") or []
errors = []
if len(gateways) != want_gateways:
    errors.append(f"gateways={len(gateways)} want {want_gateways}")
if len(routes) != want_routes:
    errors.append(f"routes={len(routes)} want {want_routes}")
if len(targets) != len(specs):
    errors.append(f"targets={len(targets)} want {len(specs)}")
if not d.get("virtual_ip"):
    errors.append("empty virtual_ip")
if not d.get("active_relay"):
    errors.append("empty active_relay")
for spec in specs:
    peer, real, mode = spec.split("|")
    matches = [t for t in targets
               if t.get("gateway_peer") == peer and t.get("real_address") == real]
    if len(matches) != 1:
        errors.append(f"target {peer}/{real}: matches={len(matches)}")
        continue
    t = matches[0]
    if mode == "real":
        if t.get("access_mode") != "real" or t.get("route_state") != "active":
            errors.append(f"{peer}/{real}: mode={t.get('access_mode')} state={t.get('route_state')} want real/active")
        if t.get("access_address") != real:
            errors.append(f"{peer}/{real}: access={t.get('access_address')} want real address")
    elif mode == "virtual":
        if t.get("access_mode") != "virtual" or t.get("route_state") != "active":
            errors.append(f"{peer}/{real}: mode={t.get('access_mode')} state={t.get('route_state')} want virtual/active")
        if not t.get("virtual_address"):
            errors.append(f"{peer}/{real}: missing virtual_address")
        if t.get("access_address") != t.get("virtual_address") or t.get("access_address") == real:
            errors.append(f"{peer}/{real}: access={t.get('access_address')} virtual={t.get('virtual_address')}")
        if not t.get("conflict"):
            errors.append(f"{peer}/{real}: conflict flag is false")
    else:
        errors.append(f"{peer}/{real}: unknown expected mode {mode}")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"client ok: {len(targets)} targets, {len(routes)} prefixes, {len(gateways)} gateways")
for t in sorted(targets, key=lambda x: (x.get("real_address", ""), x.get("id", 0))):
    print(f"  {t.get('name')}: real={t.get('real_address')} virtual={t.get('virtual_address')} "
          f"access={t.get('access_address')} mode={t.get('access_mode')} state={t.get('route_state')} "
          f"conflict={t.get('conflict')} gw={t.get('gateway_peer')}")
PY

  cat > "$TMP/check_center_access_grants.py" <<'PY'
#!/usr/bin/env python3
import ipaddress, json, sys

phase = sys.argv[1]
path = sys.argv[2]
sites = [("site1", "192.168.121"), ("site2", "192.168.122")]
if phase == "conflict":
    sites.append(("site3", "192.168.121"))
peers = sys.argv[3:3 + len(sites)]
virtuals = sys.argv[3 + len(sites):]
if len(peers) != len(sites) or len(virtuals) != len(sites):
    raise SystemExit("usage: check_center_access_grants.py phase path peers... virtual-prefixes...")
by_peer = {site: peer for (site, _), peer in zip(sites, peers)}
site_virtual = {site: ipaddress.ip_network(prefix, strict=False)
                for (site, _), prefix in zip(sites, virtuals)}
d = json.load(open(path, encoding="utf-8"))
targets = d.get("access_grants") or []
want = len(sites) * 2
errors = []
if len(targets) != want:
    errors.append(f"targets={len(targets)} want {want}")

def expected_virtual(site, real, base):
    real_addr = ipaddress.ip_address(real)
    real_network = ipaddress.ip_network(f"{base}.0/24")
    network = site_virtual[site]
    if network.prefixlen != real_network.prefixlen:
        raise SystemExit(f"{site}: virtual mask {network.prefixlen} != real mask {real_network.prefixlen}")
    real_offset = int(real_addr) - int(real_network.network_address)
    return str(network.network_address + real_offset)

groups = {}
for site, base in sites:
    for host in (2, 4):
        real = f"{base}.{host}"
        peer = by_peer[site]
        matches = [t for t in targets
                   if t.get("gateway_peer_id") == peer and t.get("real_prefix") == f"{real}/32"]
        if len(matches) != 1:
            errors.append(f"{site}/{real}: matches={len(matches)}")
            continue
        t = matches[0]
        if not t.get("site_online"):
            errors.append(f"{site}/{real}: site_online=false")
        if t.get("unavailable_reason"):
            errors.append(f"{site}/{real}: unavailable={t.get('unavailable_reason')}")
        if not t.get("enabled"):
            errors.append(f"{site}/{real}: not enabled")
        virtual = expected_virtual(site, real, base)
        if t.get("virtual_prefix") != virtual + "/32":
            errors.append(f"{site}/{real}: virtual_prefix={t.get('virtual_prefix')} want {virtual}/32")
        if phase == "conflict" and site in ("site1", "site3"):
            if t.get("recommended_mode") != "virtual":
                errors.append(f"{site}/{real}: recommended_mode={t.get('recommended_mode')} want virtual")
            if not t.get("conflict"):
                errors.append(f"{site}/{real}: conflict=false")
            group = t.get("conflict_group") or ""
            if group != f"same-address:{real}/32":
                errors.append(f"{site}/{real}: conflict_group={group!r} want same-address:{real}/32")
            groups.setdefault(real, {})[site] = group
            if t.get("recommended_address") != virtual:
                errors.append(f"{site}/{real}: recommended_address={t.get('recommended_address')} "
                              f"want host-preserving {virtual}")
        else:
            if t.get("recommended_mode") != "real":
                errors.append(f"{site}/{real}: recommended_mode={t.get('recommended_mode')} want real")
            if t.get("conflict"):
                errors.append(f"{site}/{real}: unexpected conflict")
            if t.get("recommended_address") != real:
                errors.append(f"{site}/{real}: recommended_address={t.get('recommended_address')}")
if phase == "conflict":
    for real, members in groups.items():
        if len(members) != 2:
            errors.append(f"{real}: conflict members={len(members)}")
            continue
        values = list(members.values())
        if values[0] != values[1]:
            errors.append(f"{real}: site1/site3 groups differ {values}")
    if len(groups) == 2:
        real_values = list(groups)
        if len({groups[real]["site1"] for real in real_values}) != 2:
            errors.append("target conflict groups were reused across distinct /32s")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"center access grants ok ({phase}): {len(targets)} access grants")
for t in sorted(targets, key=lambda x: (x.get("real_address", ""), x.get("gateway_peer_id", ""))):
    print(f"  {t.get('name')}: real={t.get('real_prefix')} virtual={t.get('virtual_prefix')} "
          f"mode={t.get('recommended_mode')} access={t.get('recommended_address')} "
          f"conflict={t.get('conflict')} group={t.get('conflict_group')} site={t.get('region')}")
PY

  cat > "$TMP/check_overlay.py" <<'PY'
#!/usr/bin/env python3
import ipaddress, json, sys

phase = sys.argv[1]
path = sys.argv[2]
relay_peer = sys.argv[3]
d = json.load(open(path, encoding="utf-8"))
gateways = d.get("gateways") or []
want = 3 if phase == "conflict" else 2
errors = []
if len(gateways) != want:
    errors.append(f"gateways={len(gateways)} want {want}")
real121 = [gw for gw in gateways
           if any(m.get("real_prefix") == "192.168.121.0/24" for m in gw.get("mappings") or [])]
real122 = [gw for gw in gateways
           if any(m.get("real_prefix") == "192.168.122.0/24" for m in gw.get("mappings") or [])]
want121 = 2 if phase == "conflict" else 1
if len(real121) != want121 or len(real122) != 1:
    errors.append(f"gateway mappings: 192.168.121={len(real121)} want {want121}, 192.168.122={len(real122)} want 1")
for gw in gateways:
    caps = set(gw.get("capabilities") or [])
    for cap in ("access-grant-real-v1", "site-mesh-v1", "site-mesh-virtual-v1"):
        if cap not in caps:
            errors.append(f"{gw.get('peer_id')}: missing capability {cap}")
    relays = gw.get("relay_addrs") or []
    if not relays:
        errors.append(f"{gw.get('peer_id')}: no relay addresses")
    for raw in relays:
        if f"/p2p/{relay_peer}" not in raw:
            errors.append(f"{gw.get('peer_id')}: relay address is not pinned: {raw}")
virtuals = {}
groups = {}
for gw in real121:
    mapping = next(m for m in gw["mappings"] if m.get("real_prefix") == "192.168.121.0/24")
    virtuals[gw.get("peer_id")] = mapping.get("virtual_prefix", "")
    if phase == "conflict":
        if mapping.get("mode") != "virtual":
            errors.append(f"{gw.get('peer_id')}: 192.168.121 mode={mapping.get('mode')} want virtual")
        if not mapping.get("conflict_group"):
            errors.append(f"{gw.get('peer_id')}: empty conflict_group")
        groups[gw.get("peer_id")] = mapping.get("conflict_group")
        vp = ipaddress.ip_network(mapping.get("virtual_prefix", ""), strict=False)
        rp = ipaddress.ip_network(mapping.get("real_prefix", ""), strict=False)
        if vp.prefixlen != rp.prefixlen:
            errors.append(f"{gw.get('peer_id')}: virtual mask {vp.prefixlen} != real mask {rp.prefixlen}")
        print(f"mapping {gw.get('region')}: {mapping.get('real_prefix')} -> "
              f"{mapping.get('virtual_prefix')} mode={mapping.get('mode')} "
              f"group={mapping.get('conflict_group')} host2={vp[2]} host4={vp[4]}", file=sys.stderr)
    else:
        if mapping.get("mode") != "real":
            errors.append(f"{gw.get('peer_id')}: mode={mapping.get('mode')} want real")
        if mapping.get("conflict_group"):
            errors.append(f"{gw.get('peer_id')}: unexpected conflict_group={mapping.get('conflict_group')}")
        print(f"mapping {gw.get('region')}: {mapping.get('real_prefix')} -> "
              f"{mapping.get('virtual_prefix')} mode={mapping.get('mode')}", file=sys.stderr)
if phase == "conflict" and len(real121) == 2:
    values = list(virtuals.values())
    if len(set(values)) != len(values):
        errors.append(f"virtual prefixes reused: {values}")
    if len(set(groups.values())) != 1:
        errors.append(f"conflict groups differ: {groups}")
if len(real122) == 1:
    mapping = next(m for m in real122[0]["mappings"] if m.get("real_prefix") == "192.168.122.0/24")
    if mapping.get("mode") != "real":
        errors.append(f"192.168.122 mode={mapping.get('mode')} want real")
    if mapping.get("conflict_group"):
        errors.append("192.168.122 unexpectedly conflicting")
    if phase == "conflict":
        print(f"mapping {real122[0].get('region')}: {mapping.get('real_prefix')} -> "
              f"{mapping.get('virtual_prefix')} mode={mapping.get('mode')}", file=sys.stderr)
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"center overlay ok ({phase}): {len(gateways)} sites, modes and relay pinning verified")
PY

  cat > "$TMP/overlay_query.py" <<'PY'
#!/usr/bin/env python3
import json, sys

d = json.load(open(sys.argv[1], encoding="utf-8"))
kind = sys.argv[2]
if kind == "revision":
    print(d.get("revision", ""))
    sys.exit(0)
if kind == "gateways":
    print(len(d.get("gateways") or []))
    sys.exit(0)
if kind == "mapping":
    peer, real, field = sys.argv[3:6]
    for gw in d.get("gateways") or []:
        if gw.get("peer_id") != peer:
            continue
        matches = [m for m in gw.get("mappings") or [] if m.get("real_prefix") == real]
        if len(matches) != 1:
            print(f"mappings matching {peer}/{real}: {len(matches)}", file=sys.stderr)
            sys.exit(1)
        value = matches[0].get(field)
        print(value if value is not None else "")
        sys.exit(0)
print(f"peer {peer} not found", file=sys.stderr)
sys.exit(1)
PY

  cat > "$TMP/gw_status_check.py" <<'PY'
#!/usr/bin/env python3
import json, sys

kind = sys.argv[1]
d = json.load(sys.stdin)
sites = d.get("sites") or []
local = d.get("local_prefixes") or []
if kind == "ready":
    ok = (d.get("ready") and d.get("site_mesh") and
          len(d.get("relays") or []) >= 1 and
          d.get("site_translation") == "nft-prefix")
    sys.exit(0 if ok else 1)
if kind == "sites":
    want = int(sys.argv[2])
    ok = (len(sites) == want and all(s.get("connected") for s in sites) and
          d.get("site_routes") == want)
    sys.exit(0 if ok else 1)
if kind == "local-mode":
    mode = sys.argv[2]
    ok = bool(local) and all(p.get("mode") == mode for p in local)
    sys.exit(0 if ok else 1)
if kind == "local-virtual":
    prefix = sys.argv[2]
    ok = (len(local) == 1 and local[0].get("mode") == "virtual" and
          local[0].get("virtual_prefix") == prefix)
    sys.exit(0 if ok else 1)
if kind == "wire":
    peer, real, wire = sys.argv[2:5]
    mode = sys.argv[5] if len(sys.argv) > 5 else ""
    matches = [s for s in sites if s.get("peer_id") == peer]
    if len(matches) != 1:
        sys.exit(1)
    prefixes = [p for p in matches[0].get("prefixes") or [] if p.get("real_prefix") == real]
    if len(prefixes) != 1:
        sys.exit(1)
    prefix = prefixes[0]
    ok = prefix.get("wire_prefix") == wire
    if mode:
        ok = ok and prefix.get("mode") == mode
    sys.exit(0 if ok else 1)
if kind == "no-wire":
    wire = sys.argv[2]
    sys.exit(0 if all(p.get("wire_prefix") != wire for s in sites for p in s.get("prefixes") or []) else 1)
print(f"unknown check {kind}", file=sys.stderr)
sys.exit(2)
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

  cat > "$TMP/peer_count.py" <<'PY'
#!/usr/bin/env python3
import sys

path, proto, peer, dst, port = sys.argv[1:6]
count = 0
try:
    lines = open(path, encoding="utf-8").read().splitlines()
except FileNotFoundError:
    lines = []
for line in lines:
    parts = line.split()
    if len(parts) >= 5 and parts[0] == proto and parts[1] == peer and parts[3] == dst and parts[4] == port:
        count += 1
print(count)
PY

  cat > "$TMP/metric_value.py" <<'PY'
#!/usr/bin/env python3
import re, sys

path, name = sys.argv[1], sys.argv[2]
wanted = {}
if len(sys.argv) > 3 and sys.argv[3]:
    for item in sys.argv[3].split(","):
        key, value = item.split("=", 1)
        wanted[key] = value
total = None
try:
    lines = open(path, encoding="utf-8").read().splitlines()
except FileNotFoundError:
    sys.exit(1)
for line in lines:
    if not line or line.startswith("#"):
        continue
    if line.startswith(name + "{"):
        labels_raw, _, value = line[len(name) + 1:].partition("}")
        labels = dict(re.findall(r'([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"', labels_raw))
    elif line.startswith(name + " "):
        labels, value = {}, line[len(name) + 1:]
    else:
        continue
    if any(labels.get(k) != v for k, v in wanted.items()):
        continue
    total = (total or 0.0) + float(value.split()[0])
if total is None:
    sys.exit(1)
print(int(total) if total == int(total) else total)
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
    gw="tpc2e-gw$n"
    lan="tpc2e-lan$n"
    GW_NS+=("$gw")
    LAN_NS+=("$lan")
    ip netns add "$gw" || fail "create $gw"
    ip netns add "$lan" || fail "create $lan"
    ip -n "$gw" link set lo up || fail "$gw lo"
    ip -n "$lan" link set lo up || fail "$lan lo"

    ip link add "tpc2e-b${n}t" type veth peer name "tpc2e-g${n}t" || fail "veth transit $n"
    ip link set "tpc2e-g${n}t" netns "$gw" || fail "move transit $n"
    ip link set "tpc2e-b${n}t" master "$BR" || fail "bridge transit $n"
    ip link set "tpc2e-b${n}t" up || fail "up transit $n"
    ip -n "$gw" link set "tpc2e-g${n}t" name transit0 || fail "rename transit $n"
    ip -n "$gw" addr add "${TRANSITS[$i]}/16" dev transit0 || fail "addr transit $n"
    ip -n "$gw" link set transit0 up || fail "up transit $n"

    ip link add "tpc2e-l${n}g" type veth peer name "tpc2e-g${n}l" || fail "veth lan $n"
    ip link set "tpc2e-g${n}l" netns "$gw" || fail "move gw lan $n"
    ip link set "tpc2e-l${n}g" netns "$lan" || fail "move lan $n"
    ip -n "$gw" link set "tpc2e-g${n}l" name lan0 || fail "gw rename lan $n"
    ip -n "$gw" addr add "${LAN_GWS[$i]}/24" dev lan0 || fail "gw lan addr $n"
    ip -n "$gw" link set lan0 up || fail "gw lan up $n"
    ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1 || fail "gw forward $n"
    for f in all default lan0; do
      ip netns exec "$gw" sysctl -qw "net.ipv4.conf.$f.rp_filter=0" || fail "gw rp_filter $n ($f)"
    done

    ip -n "$lan" link set "tpc2e-l${n}g" name lan0 || fail "lan rename $n"
    ip -n "$lan" addr add "${LAN_BASES[$i]}.2/24" dev lan0 || fail "lan .2 addr $n"
    ip -n "$lan" addr add "${LAN_BASES[$i]}.4/24" dev lan0 || fail "lan .4 addr $n"
    ip -n "$lan" link set lan0 up || fail "lan up $n"
    ip -n "$lan" route add default via "${LAN_GWS[$i]}" dev lan0 || fail "lan default $n"
  done

  ip netns add "$CLI_NS" || fail "create client ns"
  ip link add tpc2e-c1h type veth peer name tpc2e-c1c || fail "client veth"
  ip link set tpc2e-c1c netns "$CLI_NS" || fail "move client veth"
  ip link set tpc2e-c1h master "$BR" || fail "attach client veth"
  ip link set tpc2e-c1h up || fail "up client veth"
  ip -n "$CLI_NS" link set lo up || fail "client lo"
  ip -n "$CLI_NS" link set tpc2e-c1c name transit0 || fail "client rename"
  ip -n "$CLI_NS" addr add "$CLI_IP/16" dev transit0 || fail "client address"
  ip -n "$CLI_NS" link set transit0 up || fail "client link"
  ip -n "$CLI_NS" route add default via "$HOST_IP" dev transit0 || fail "client default"
}

start_target_servers() {
  local i n lan ready logf
  for i in 0 1 2; do
    n=$((i + 1))
    lan="tpc2e-lan$n"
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
    access_grant_real_access: true
  store:
    dsn: ""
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
  log "starting in-memory tcenter"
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

start_relay() {
  log "starting trelay"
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
  wait_until "trelay ready" 30 relay_ready_after 0 || fail "trelay did not start"
  wait_until "trelay peer id" 10 relay_peer_ready || fail "trelay peer id missing"
  RELAY_PEER=$(relay_peer_from_log)
  [ -n "$RELAY_PEER" ] || fail "trelay peer id missing"
  pass "trelay ready peer=$RELAY_PEER"
}

gateway_config() {
  # Assign after declaring: in `local a=$1 b=$((a+1))` the RHS of b sees the
  # outer/global `a`, not the new local (bash evaluates RHS before binding).
  local idx=$1 n dir
  n=$((idx + 1))
  dir=$TMP/gateway$n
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
    enabled: true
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
  local idx=$1 n gw_ns
  n=$((idx + 1))
  gw_ns=${GW_NS[$idx]}
  gateway_config "$idx"
  if [ -f "${GW_LOG[$idx]}" ]; then
    echo "==== gateway restart $(date -u +%FT%TZ) ====" >> "${GW_LOG[$idx]}"
  fi
  ip netns exec "$gw_ns" "$TGATEWAY_BIN" -c "$TMP/gateway$n.yaml" >> "${GW_LOG[$idx]}" 2>&1 &
  GW_PIDS[$idx]=$!
  wait_until "gateway$n ready" 90 gateway_ready "$idx" || fail "gateway$n did not become ready"
  wait_until "gateway$n relay reservation" 60 gateway_relays "$idx" || fail "gateway$n has no relay reservation"
  gateway_peer "$idx" >/dev/null || fail "gateway$n status unavailable"
  pass "gateway$n ready region=site$n peer=$(gateway_peer "$idx")"
}

stop_gateway() {
  local idx=$1 pid=${GW_PIDS[$1]:-}
  [ -n "$pid" ] || return 0
  kill "$pid" 2>/dev/null
  wait_pid_gone "$pid" || fail "gateway $((idx+1)) did not stop"
  GW_PIDS[$idx]=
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

gateway_ready_ok() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" ready; }
gateway_sites_ok() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" sites "$2"; }
gateway_local_mode() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" local-mode "$2"; }
gateway_local_virtual() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" local-virtual "$2"; }
gateway_wire() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" wire "$2" "$3" "$4" "$5"; }
gateway_no_wire() { gateway_status "$1" | python3 "$TMP/gw_status_check.py" no-wire "$2"; }
gateway_sessions_ok() {
  gateway_status "$1" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("sessions") == 1 else 1)'
}

start_initial_gateways() {
  local idx
  for idx in 0 1; do start_gateway "$idx"; done
  wait_until "center overlay shows 2 sites" 60 center_overlay_ready 2 || fail "center did not show two sites"
  for idx in 0 1; do
    GW_PEER[$idx]=$(gateway_peer "$idx")
    [ -n "${GW_PEER[$idx]}" ] || fail "gateway $((idx+1)) peer missing"
    wait_until "gateway $((idx+1)) real site mesh" 180 gateway_phase_ok "$idx" initial ||
      fail "gateway $((idx+1)) real site mesh did not converge"
    pass "gateway $((idx+1)) has one relayed site stream and real local mode"
  done
  fetch_overlay "$TMP/overlay-initial.json"
  python3 "$TMP/check_overlay.py" initial "$TMP/overlay-initial.json" "$RELAY_PEER" || fail "initial overlay contract check failed"
  REV_REAL=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-initial.json" revision)
  [ -n "$REV_REAL" ] || fail "initial overlay revision missing"
  V1=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-initial.json" mapping "${GW_PEER[0]}" "${LAN_NETS[0]}" virtual_prefix)
  V2=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-initial.json" mapping "${GW_PEER[1]}" "${LAN_NETS[1]}" virtual_prefix)
  [ -n "$V1" ] && [ -n "$V2" ] || fail "initial virtual prefix missing"
  [ "$V1" != "$V2" ] || fail "site1/site2 share virtual prefix $V1"
  pass "center overlay: 2 real sites, revision=$REV_REAL, virtual prefixes $V1 and $V2"
}

start_conflict_site() {
  local revision_before=$REV_REAL v1_before=$V1 v2_before=$V2
  log "starting site3 with the same real prefix as site1"
  start_gateway 2
  GW_PEER[2]=$(gateway_peer 2)
  [ -n "${GW_PEER[2]}" ] || fail "gateway3 peer missing"
  wait_until "center overlay shows 3 sites" 90 center_overlay_ready 3 || fail "center did not show three sites"
  fetch_overlay "$TMP/overlay-conflict.json"
  python3 "$TMP/check_overlay.py" conflict "$TMP/overlay-conflict.json" "$RELAY_PEER" || fail "conflict overlay contract check failed"
  REV_CONFLICT=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-conflict.json" revision)
  [ -n "$REV_CONFLICT" ] || fail "conflict overlay revision missing"
  [ "$REV_CONFLICT" -gt "$revision_before" ] || fail "revision did not increase when the conflict appeared ($revision_before -> $REV_CONFLICT)"
  V1=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-conflict.json" mapping "${GW_PEER[0]}" "${LAN_NETS[0]}" virtual_prefix)
  V2=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-conflict.json" mapping "${GW_PEER[1]}" "${LAN_NETS[1]}" virtual_prefix)
  V3=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-conflict.json" mapping "${GW_PEER[2]}" "${LAN_NETS[2]}" virtual_prefix)
  [ -n "$V1" ] && [ -n "$V2" ] && [ -n "$V3" ] || fail "virtual prefix missing"
  [ "$V1" = "$v1_before" ] || fail "site1 virtual prefix changed when the conflict appeared ($v1_before -> $V1)"
  [ "$V2" = "$v2_before" ] || fail "site2 virtual prefix changed when the conflict appeared ($v2_before -> $V2)"
  [ "$V1" != "$V3" ] || fail "conflicting sites share virtual prefix $V1"
  [ "${V1#*/}" = "24" ] && [ "${V3#*/}" = "24" ] || fail "virtual masks are not /24: $V1 $V3"
  pass "conflict contract: site1 $V1, site3 $V3, site2 $V2, revision $REV_REAL -> $REV_CONFLICT"
}

center_overlay_ready() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" 2>/dev/null |
    python3 -c 'import json,sys
want=int(sys.argv[1])
try: d=json.load(sys.stdin)
except Exception: sys.exit(1)
sys.exit(0 if len(d.get("gateways") or []) == want else 1)' "$1"
}

fetch_overlay() {
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay" -o "$1" || fail "overlay API failed"
}

install_targets() {
  local phase=$1 peer3=${GW_PEER[2]:-} code
  log "installing targets ($phase)"
  ACCESS_GRANTS_BODY=$(python3 - "$phase" "$ADMIN_USER_ID" "${GW_PEER[0]}" "${GW_PEER[1]}" "$peer3" <<'PY'
import json, sys
phase, admin, peers = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
sites = [(1, peers[0], "192.168.121"), (2, peers[1], "192.168.122")]
if phase == "conflict":
    sites.append((3, peers[2], "192.168.121"))
targets = []
for site, peer, base in sites:
    for host in (2, 4):
        targets.append({
            "name": f"site{site}-host{host}",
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
  code=$(curl -sS -o "$TMP/access-grants-$phase.json" -w '%{http_code}' -b "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -X PUT -d "$ACCESS_GRANTS_BODY" "$ADMIN_BASE/v1/networks/$NETWORK_ID/access-grants")
  [ "$code" = "200" ] || fail "access-grant PUT failed: $code $(cat "$TMP/access-grants-$phase.json")"
  if [ "$phase" = "conflict" ]; then
    python3 "$TMP/check_center_access_grants.py" conflict "$TMP/access-grants-$phase.json" \
      "${GW_PEER[0]}" "${GW_PEER[1]}" "${GW_PEER[2]}" "$V1" "$V2" "$V3" ||
      fail "center conflict access-grant view check failed"
  else
    python3 "$TMP/check_center_access_grants.py" "$phase" "$TMP/access-grants-$phase.json" \
      "${GW_PEER[0]}" "${GW_PEER[1]}" "$V1" "$V2" ||
      fail "center access-grant view check failed ($phase)"
  fi
  pass "center access grants ($phase) match expected modes and host-preserving virtual addresses"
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
    -user "$ADMIN_USER" -device-name "conflict-e2e-client" \
    -state "$TMP/client-state.json" -ready "$READY" \
    -helper-socket "$HELPER_SOCK" -helper-token-file "$HELPER_TOKEN" \
    -tun tporter0 -mtu "$MTU" -ready-timeout 120s -timeout 0 -log-level debug \
    > "$CLIENT_LOG" 2>&1 &
  CLIENT_PID=$!
  wait_until "client ready" 150 test -f "$READY" || fail "client did not become ready"
  kill -0 "$CLIENT_PID" 2>/dev/null || fail "client exited before ready"
  pass "client ready"
}

client_specs() {
  local phase=$1
  case "$phase" in
    conflict)
      printf '%s|%s|%s\n' \
        "${GW_PEER[0]}" "${LAN_BASES[0]}.2" virtual \
        "${GW_PEER[0]}" "${LAN_BASES[0]}.4" virtual \
        "${GW_PEER[1]}" "${LAN_BASES[1]}.2" real \
        "${GW_PEER[1]}" "${LAN_BASES[1]}.4" real \
        "${GW_PEER[2]}" "${LAN_BASES[2]}.2" virtual \
        "${GW_PEER[2]}" "${LAN_BASES[2]}.4" virtual
      ;;
    initial|reverted)
      printf '%s|%s|%s\n' \
        "${GW_PEER[0]}" "${LAN_BASES[0]}.2" real \
        "${GW_PEER[0]}" "${LAN_BASES[0]}.4" real \
        "${GW_PEER[1]}" "${LAN_BASES[1]}.2" real \
        "${GW_PEER[1]}" "${LAN_BASES[1]}.4" real
      ;;
  esac
}

client_check() {
  local phase=$1 n=2 specs=()
  [ "$phase" = "conflict" ] && n=3
  mapfile -t specs < <(client_specs "$phase")
  python3 "$TMP/check_client.py" "$READY" "$n" "$n" "${specs[@]}"
}

wait_client_phase() {
  wait_until "client target state ($1)" 180 client_check_ok "$1" || fail "client target state did not converge ($1)"
}

client_check_ok() { client_check "$1" >/dev/null 2>&1; }

gateway_phase_ok() {
  local idx=$1 phase=$2
  case "$phase" in
    initial|reverted) gateway_sites_ok "$idx" 1 && gateway_local_mode "$idx" real ;;
    conflict)
      if [ "$idx" = "1" ]; then
        gateway_sites_ok "$idx" 2 && gateway_local_mode "$idx" real
      else
        gateway_sites_ok "$idx" 2 && gateway_local_mode "$idx" virtual
      fi
      ;;
    *) return 1 ;;
  esac
}

gateway_tun_routes() {
  # Do not filter with "dev tpgw0": iproute2 omits the device on each line in
  # that form, while the assertions below match the full route entry.
  ip netns exec "${GW_NS[$1]}" ip -4 route show 2>/dev/null
}

tun_route_has() { gateway_tun_routes "$1" | grep -qF "$2 dev tpgw0"; }

tun_route_absent() { ! tun_route_has "$1" "$2"; }

nft_list() {
  ip netns exec "${GW_NS[$1]}" nft -nn list table ip tpgw 2>/dev/null
}

nft_has() { nft_list "$1" | grep -qF "$2"; }

nft_absent() { ! nft_has "$1" "$2"; }

nft_element() {
  ip netns exec "${GW_NS[$1]}" nft get element ip tpgw "$2" "{ $3 }" >/dev/null 2>&1
}

nft_counter_packets() {
  local idx=$1 comment=$2
  nft_list "$idx" |
    awk -v c="comment \"$comment\"" 'index($0, c) { for (i = 1; i <= NF; i++) if ($i == "packets") { print $(i+1); exit } }'
}

refresh_metrics() {
  local idx=$1 n
  n=$((idx + 1))
  ip netns exec "${GW_NS[$idx]}" curl -fsS "http://127.0.0.1:9102/metrics" > "$TMP/gw$n.metrics" 2>/dev/null
}

metric_value() {
  local idx=$1 name=$2 labels=${3:-}
  refresh_metrics "$idx" || return 1
  python3 "$TMP/metric_value.py" "$TMP/gw$((idx + 1)).metrics" "$name" "$labels"
}

metric_eq() {
  local value
  value=$(metric_value "$1" "$2" "${4:-}") || return 1
  awk -v a="$value" -v b="$3" 'BEGIN { exit !(a == b) }'
}

metric_gt_zero() {
  local value
  value=$(metric_value "$1" "$2" "${3:-}") || return 1
  awk -v a="$value" 'BEGIN { exit !(a > 0) }'
}

metric_absent() {
  local idx=$1 n
  n=$((idx + 1))
  refresh_metrics "$idx" || return 1
  ! python3 "$TMP/metric_value.py" "$TMP/gw$n.metrics" "$2" "${3:-}" >/dev/null 2>&1
}

gateway_drop_count() {
  local idx=$1 value
  refresh_metrics "$idx" || return 1
  value=$(python3 "$TMP/metric_value.py" "$TMP/gw$((idx + 1)).metrics" \
    tgateway_drops_total 'reason=destination_denied' 2>/dev/null) || value=0
  printf '%s\n' "${value:-0}"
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

verify_initial_client() {
  log "verifying initial tporter access-grant state and routes"
  wait_client_phase initial
  client_check initial
  pass "client initial state: 4 real access grants, 2 virtual prefixes, 2 gateways"
  local vip routes prefix
  vip=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("virtual_ip",""))' "$READY")
  [ -n "$vip" ] || fail "client VIP missing"
  routes=$(ip netns exec "$CLI_NS" ip -4 route show)
  if printf '%s\n' "$routes" | grep -qE '^default .*dev tporter0'; then fail "client installed a default route on tporter0"; fi
  [ "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("routes") or []))' "$READY")" = "2" ] ||
    fail "client initial virtual prefix count is not 2"
  for prefix in $(python3 - "$READY" <<'PY'
import json, sys
for prefix in json.load(open(sys.argv[1], encoding="utf-8")).get("routes") or []:
    print(prefix)
PY
  ); do
    printf '%s\n' "$routes" | grep -qF "$prefix dev tporter0" || fail "client missing virtual prefix route $prefix"
  done
  for idx in 0 1; do
    printf '%s\n' "$routes" | grep -qF "${LAN_BASES[$idx]}.2 dev tporter0" ||
      fail "client missing real /32 route for site$((idx+1)) .2"
    printf '%s\n' "$routes" | grep -qF "${LAN_BASES[$idx]}.4 dev tporter0" ||
      fail "client missing real /32 route for site$((idx+1)) .4"
  done
  pass "client routes: 2 virtual prefixes and 4 real /32 routes, no default route"
}

verify_initial_gateways() {
  local idx
  log "verifying initial real gateway routing and nft state"
  for idx in 0 1; do
    wait_until "gateway $((idx+1)) ready" 60 gateway_ready_ok "$idx" || fail "gateway $((idx+1)) not ready"
    wait_until "gateway $((idx+1)) real site" 60 gateway_phase_ok "$idx" initial ||
      fail "gateway $((idx+1)) real site state unavailable"
    pass "gateway $((idx+1)) real local mode with one remote site"
  done
  gateway_wire 0 "${GW_PEER[1]}" "${LAN_NETS[1]}" "${LAN_NETS[1]}" real || fail "gateway1 real wire mapping missing"
  gateway_wire 1 "${GW_PEER[0]}" "${LAN_NETS[0]}" "${LAN_NETS[0]}" real || fail "gateway2 real wire mapping missing"
  tun_route_has 0 "${LAN_NETS[1]}" || fail "gateway1 missing site2 TUN route"
  tun_route_absent 0 "${LAN_NETS[0]}" || fail "gateway1 routed its own prefix into the TUN"
  tun_route_has 1 "${LAN_NETS[0]}" || fail "gateway2 missing site1 TUN route"
  tun_route_absent 1 "${LAN_NETS[1]}" || fail "gateway2 routed its own prefix into the TUN"
  nft_element 0 local_real "${LAN_NETS[0]}" || fail "gateway1 local_real missing"
  nft_element 0 remote_real "${LAN_NETS[1]}" || fail "gateway1 remote_real missing"
  nft_absent 0 "snat ip prefix" || fail "gateway1 unexpectedly has site SNAT in real mode"
  nft_element 1 local_real "${LAN_NETS[1]}" || fail "gateway2 local_real missing"
  nft_element 1 remote_real "${LAN_NETS[0]}" || fail "gateway2 remote_real missing"
  nft_absent 1 "snat ip prefix" || fail "gateway2 unexpectedly has site SNAT in real mode"
  pass "initial nft: no site SNAT, real remote sets and routes only"
}

test_initial_traffic() {
  local vip src dst
  vip=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("virtual_ip",""))' "$READY")
  [ -n "$vip" ] || fail "client VIP missing"
  log "testing initial real tporter and LAN-to-LAN traffic"
  for idx in 0 1; do
    src="${LAN_BASES[0]}.2"
    dst="${LAN_BASES[$idx]}.2"
    wait_ping "client real site$((idx+1)) $dst" "$CLI_NS" "$vip" "$dst"
    retry_cmd "client TCP site$((idx+1))" 60 lan_tcp "$CLI_NS" "$vip" "$dst" 8080 65536 ||
      fail "client TCP site$((idx+1)) failed"
    retry_cmd "client UDP site$((idx+1))" 60 lan_udp "$CLI_NS" "$vip" "$dst" 9090 512 ||
      fail "client UDP site$((idx+1)) failed"
  done
  src="${LAN_BASES[0]}.2"
  dst="${LAN_BASES[1]}.2"
  wait_ping "LAN1 real -> LAN2" tpc2e-lan1 "$src" "$dst"
  retry_cmd "LAN1 -> LAN2 real TCP" 60 lan_tcp tpc2e-lan1 "$src" "$dst" 8080 65536 || fail "LAN1->LAN2 real TCP failed"
  retry_cmd "LAN1 -> LAN2 real UDP" 60 lan_udp tpc2e-lan1 "$src" "$dst" 9090 512 || fail "LAN1->LAN2 real UDP failed"
  retry_cmd "LAN2 -> LAN1 real TCP" 60 lan_tcp tpc2e-lan2 "$dst" "$src" 8080 65536 || fail "LAN2->LAN1 real TCP failed"
  python3 "$TMP/check_peer.py" "$TMP/lan2-peer.log" tcp "$src" "$dst" 8080 1 ||
    fail "LAN2 did not observe the real LAN1 source"
  python3 "$TMP/check_peer.py" "$TMP/lan1-peer.log" tcp "$dst" "$src" 8080 1 ||
    fail "LAN1 did not observe the real LAN2 source"
  pass "initial real LAN1<->LAN2 traffic preserved source addresses"
}

verify_conflict_gateways() {
  local idx
  log "verifying virtual endpoint modes, wire routes and nft translation"
  for idx in 0 1 2; do
    wait_until "gateway $((idx+1)) conflict state" 180 gateway_phase_ok "$idx" conflict ||
      fail "gateway $((idx+1)) did not apply conflict modes"
    if [ "$idx" = "1" ]; then
      gateway_local_mode 1 real || fail "gateway2 local mode is not real"
    else
      if [ "$idx" = "0" ]; then
        gateway_local_virtual 0 "$V1" || fail "gateway1 local virtual prefix mismatch"
      else
        gateway_local_virtual 2 "$V3" || fail "gateway3 local virtual prefix mismatch"
      fi
    fi
    pass "gateway $((idx+1)) conflict mode and two remote sites"
  done
  gateway_wire 0 "${GW_PEER[1]}" "${LAN_NETS[1]}" "${LAN_NETS[1]}" real || fail "gateway1 site2 wire mode/prefix mismatch"
  gateway_wire 0 "${GW_PEER[2]}" "${LAN_NETS[2]}" "$V3" virtual || fail "gateway1 site3 virtual wire mismatch"
  gateway_wire 1 "${GW_PEER[0]}" "${LAN_NETS[0]}" "$V1" virtual || fail "gateway2 site1 virtual wire mismatch"
  gateway_wire 1 "${GW_PEER[2]}" "${LAN_NETS[2]}" "$V3" virtual || fail "gateway2 site3 virtual wire mismatch"
  gateway_wire 2 "${GW_PEER[0]}" "${LAN_NETS[0]}" "$V1" virtual || fail "gateway3 site1 virtual wire mismatch"
  gateway_wire 2 "${GW_PEER[1]}" "${LAN_NETS[1]}" "${LAN_NETS[1]}" real || fail "gateway3 site2 real wire mismatch"
  gateway_no_wire 0 "${LAN_NETS[0]}" || fail "gateway1 retains the conflicting nominal real wire route"
  gateway_no_wire 2 "${LAN_NETS[2]}" || fail "gateway3 retains the conflicting nominal real wire route"

  tun_route_has 0 "$V3" || fail "gateway1 missing site3 virtual TUN route"
  tun_route_has 0 "${LAN_NETS[1]}" || fail "gateway1 missing site2 real TUN route"
  tun_route_absent 0 "${LAN_NETS[0]}" || fail "gateway1 routed the nominal conflicting real prefix"
  tun_route_has 1 "$V1" || fail "gateway2 missing site1 virtual TUN route"
  tun_route_has 1 "$V3" || fail "gateway2 missing site3 virtual TUN route"
  tun_route_absent 1 "${LAN_NETS[1]}" || fail "gateway2 routed its own real prefix"
  tun_route_has 2 "$V1" || fail "gateway3 missing site1 virtual TUN route"
  tun_route_has 2 "${LAN_NETS[1]}" || fail "gateway3 missing site2 real TUN route"
  tun_route_absent 2 "${LAN_NETS[2]}" || fail "gateway3 routed the nominal conflicting real prefix"

  nft_element 0 local_virtual "$V1" || fail "gateway1 local_virtual missing"
  nft_element 0 local_virtual_mode_real "${LAN_NETS[0]}" || fail "gateway1 SNAT source set missing"
  nft_element 0 remote_virtual "$V3" || fail "gateway1 remote_virtual missing"
  nft_element 0 remote_real "${LAN_NETS[1]}" || fail "gateway1 remote_real missing"
  nft_has 0 "${LAN_NETS[0]} : $V1" || fail "gateway1 SNAT map missing"
  nft_has 0 "$V1 : ${LAN_NETS[0]}" || fail "gateway1 DNAT map missing"
  nft_element 2 local_virtual "$V3" || fail "gateway3 local_virtual missing"
  nft_element 2 local_virtual_mode_real "${LAN_NETS[2]}" || fail "gateway3 SNAT source set missing"
  nft_element 2 remote_virtual "$V1" || fail "gateway3 remote_virtual missing"
  nft_element 2 remote_real "${LAN_NETS[1]}" || fail "gateway3 remote_real missing"
  nft_has 2 "${LAN_NETS[2]} : $V3" || fail "gateway3 SNAT map missing"
  nft_has 2 "$V3 : ${LAN_NETS[2]}" || fail "gateway3 DNAT map missing"
  nft_element 1 local_virtual "$V2" || fail "gateway2 local_virtual missing"
  nft_element 1 remote_virtual "$V1" || fail "gateway2 remote_virtual site1 missing"
  nft_element 1 remote_virtual "$V3" || fail "gateway2 remote_virtual site3 missing"
  nft_absent 1 "snat ip prefix" || fail "gateway2 real local prefix unexpectedly SNATs"
  pass "conflict nft: per-mode SNAT/DNAT maps, wire sets and no conflicting real routes"

  wait_until "gateway1 prefix metrics" 60 metric_eq 0 tgateway_site_prefixes 1 "side=local,mode=virtual" ||
    fail "gateway1 local virtual prefix metric missing"
  wait_until "gateway1 remote virtual metric" 60 metric_eq 0 tgateway_site_prefixes 1 "side=remote,mode=virtual" ||
    fail "gateway1 remote virtual prefix metric missing"
  metric_eq 0 tgateway_site_prefixes 1 "side=remote,mode=real" || fail "gateway1 remote real metric mismatch"
  metric_eq 0 tgateway_site_routes 2 || fail "gateway1 site route metric mismatch"
  metric_eq 0 tgateway_datapath_apply_errors_total 0 || fail "gateway1 datapath apply errors"
  metric_eq 1 tgateway_site_prefixes 2 "side=remote,mode=virtual" || fail "gateway2 remote virtual metric mismatch"
  metric_eq 1 tgateway_site_prefixes 0 "side=local,mode=virtual" || fail "gateway2 local virtual metric mismatch"
  metric_eq 1 tgateway_site_prefixes 1 "side=local,mode=real" || fail "gateway2 local real metric mismatch"
  metric_eq 2 tgateway_site_prefixes 1 "side=local,mode=virtual" || fail "gateway3 local virtual metric mismatch"
  pass "gateway site prefix, wire route and apply-error metrics match conflict modes"
}

test_conflict_data() {
  local src dst ns flow i=0 failed=0
  log "testing LAN1<->LAN3 virtual ICMP/TCP/UDP in both directions"
  src="${LAN_BASES[0]}.2"
  dst="${V3%.*}.2"
  wait_ping "LAN1 $src -> LAN3 virtual $dst" tpc2e-lan1 "$src" "$dst"
  retry_cmd "LAN1 -> LAN3 virtual TCP .2" 60 lan_tcp tpc2e-lan1 "$src" "$dst" 8080 65536 ||
    fail "LAN1->LAN3 virtual TCP .2 failed"
  retry_cmd "LAN1 -> LAN3 virtual UDP .2" 60 lan_udp tpc2e-lan1 "$src" "$dst" 9090 512 ||
    fail "LAN1->LAN3 virtual UDP .2 failed"
  retry_cmd "LAN3 -> LAN1 virtual TCP .2" 60 lan_tcp tpc2e-lan3 "$src" "${V1%.*}.2" 8080 65536 ||
    fail "LAN3->LAN1 virtual TCP .2 failed"
  retry_cmd "LAN3 -> LAN1 virtual UDP .2" 60 lan_udp tpc2e-lan3 "$src" "${V1%.*}.2" 9090 512 ||
    fail "LAN3->LAN1 virtual UDP .2 failed"
  python3 "$TMP/check_peer.py" "$TMP/lan3-peer.log" tcp "${V1%.*}.2" "${LAN_BASES[2]}.2" 8080 1 ||
    fail "LAN3 did not observe the site1 virtual TCP source"
  python3 "$TMP/check_peer.py" "$TMP/lan3-peer.log" udp "${V1%.*}.2" "${LAN_BASES[2]}.2" 9090 1 ||
    fail "LAN3 did not observe the site1 virtual UDP source"
  python3 "$TMP/check_peer.py" "$TMP/lan1-peer.log" tcp "${V3%.*}.2" "${LAN_BASES[0]}.2" 8080 1 ||
    fail "LAN1 did not observe the site3 virtual TCP source"
  python3 "$TMP/check_peer.py" "$TMP/lan1-peer.log" udp "${V3%.*}.2" "${LAN_BASES[0]}.2" 9090 1 ||
    fail "LAN1 did not observe the site3 virtual UDP source"
  pass "LAN1/LAN3 targets observed only virtual peer sources (.2 offset)"

  src="${LAN_BASES[0]}.4"; dst="${V3%.*}.4"
  wait_ping "LAN1 .4 -> LAN3 virtual .4" tpc2e-lan1 "$src" "$dst"
  retry_cmd "LAN1 .4 -> LAN3 virtual .4 TCP" 60 lan_tcp tpc2e-lan1 "$src" "$dst" 8080 32768 ||
    fail "LAN1 .4 -> LAN3 virtual .4 TCP failed"
  retry_cmd "LAN3 .4 -> LAN1 virtual .4 TCP" 60 lan_tcp tpc2e-lan3 "$src" "${V1%.*}.4" 8080 32768 ||
    fail "LAN3 .4 -> LAN1 virtual .4 TCP failed"
  python3 "$TMP/check_peer.py" "$TMP/lan3-peer.log" tcp "${V1%.*}.4" "${LAN_BASES[2]}.4" 8080 1 ||
    fail "LAN3 .4 did not observe the host-preserving virtual source"
  pass "host-bit offsets .4 mapped 1:1 on both conflicting sites"

  log "testing concurrent virtual flows"
  local pids=() flows=() pid
  flows=(
    "tpc2e-lan1|${LAN_BASES[0]}.2|${V3%.*}.2"
    "tpc2e-lan1|${LAN_BASES[0]}.4|${V3%.*}.4"
    "tpc2e-lan3|${LAN_BASES[2]}.2|${V1%.*}.2"
    "tpc2e-lan3|${LAN_BASES[2]}.4|${V1%.*}.4"
  )
  for flow in "${flows[@]}"; do
    IFS='|' read -r ns src dst <<< "$flow"
    ip netns exec "$ns" python3 "$TMP/lancheck.py" tcp --src "$src" \
      --dst "$dst" --port 8080 --size 131072 > "$TMP/concurrent-$i.log" 2>&1 &
    pids+=("$!")
    i=$((i + 1))
  done
  for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
  if [ "$failed" -ne 0 ]; then
    cat "$TMP"/concurrent-*.log >&2
    fail "one or more concurrent virtual TCP flows failed"
  fi
  pass "4 concurrent virtual flows across both directions and host offsets"

  log "testing MTU/MSS on the virtual path"
  retry_cmd "LAN1 -> LAN3 virtual 2 MiB TCP" 120 lan_tcp tpc2e-lan1 "${LAN_BASES[0]}.2" "${V3%.*}.2" 8080 2097152 ||
    fail "2 MiB virtual TCP failed"
  if ! ip netns exec tpc2e-lan1 ping -c 2 -W 3 -M do -s 1200 -I "${LAN_BASES[0]}.2" "${V3%.*}.2" >/dev/null 2>&1; then
    fail "1200-byte DF ICMP failed on the virtual path"
  fi
  pass "2 MiB TCP and 1200-byte DF ICMP passed the virtual NAT/relay path"

  src="${LAN_BASES[0]}.2"
  wait_until "gateway1 virtual outbound counter" 60 metric_gt_zero 0 tgateway_site_virtual_packets_out_total ||
    fail "gateway1 virtual outbound counter did not increase"
  wait_until "gateway1 virtual inbound counter" 60 metric_gt_zero 0 tgateway_site_virtual_packets_in_total ||
    fail "gateway1 virtual inbound counter did not increase"
  pass "virtual translation counters increased on gateway1"
}

test_mixed_data() {
  local l1="${LAN_BASES[0]}.2" l2="${LAN_BASES[1]}.2" l3="${LAN_BASES[2]}.2"
  log "testing mixed real/virtual endpoint combinations"
  wait_ping "LAN1 virtual-local -> LAN2 real" tpc2e-lan1 "$l1" "$l2"
  retry_cmd "LAN1 -> LAN2 mixed TCP" 60 lan_tcp tpc2e-lan1 "$l1" "$l2" 8080 65536 ||
    fail "LAN1 -> LAN2 mixed TCP failed"
  retry_cmd "LAN1 -> LAN2 mixed UDP" 60 lan_udp tpc2e-lan1 "$l1" "$l2" 9090 512 ||
    fail "LAN1 -> LAN2 mixed UDP failed"
  python3 "$TMP/check_peer.py" "$TMP/lan2-peer.log" tcp "${V1%.*}.2" "$l2" 8080 1 ||
    fail "LAN2 did not observe the site1 virtual source"
  python3 "$TMP/check_peer.py" "$TMP/lan2-peer.log" udp "${V1%.*}.2" "$l2" 9090 1 ||
    fail "LAN2 did not observe the site1 virtual UDP source"

  retry_cmd "LAN2 real -> LAN1 virtual-local TCP" 60 lan_tcp tpc2e-lan2 "$l2" "${V1%.*}.2" 8080 65536 ||
    fail "LAN2 -> LAN1 mixed TCP failed"
  retry_cmd "LAN2 real -> LAN1 virtual-local UDP" 60 lan_udp tpc2e-lan2 "$l2" "${V1%.*}.2" 9090 512 ||
    fail "LAN2 -> LAN1 mixed UDP failed"
  python3 "$TMP/check_peer.py" "$TMP/lan1-peer.log" tcp "$l2" "$l1" 8080 1 ||
    fail "LAN1 did not observe the preserved real site2 source"
  python3 "$TMP/check_peer.py" "$TMP/lan1-peer.log" udp "$l2" "$l1" 9090 1 ||
    fail "LAN1 did not observe the preserved real site2 UDP source"

  retry_cmd "LAN3 virtual-local -> LAN2 real TCP" 60 lan_tcp tpc2e-lan3 "$l3" "$l2" 8080 65536 ||
    fail "LAN3 -> LAN2 mixed TCP failed"
  python3 "$TMP/check_peer.py" "$TMP/lan2-peer.log" tcp "${V3%.*}.2" "$l2" 8080 1 ||
    fail "LAN2 did not observe the site3 virtual source"
  retry_cmd "LAN2 real -> LAN3 virtual-local TCP" 60 lan_tcp tpc2e-lan2 "$l2" "${V3%.*}.2" 8080 65536 ||
    fail "LAN2 -> LAN3 mixed TCP failed"
  python3 "$TMP/check_peer.py" "$TMP/lan3-peer.log" tcp "$l2" "$l3" 8080 1 ||
    fail "LAN3 did not observe the preserved real site2 source"
  pass "mixed real/virtual flows: virtual sources SNATed, real sources preserved"
}

test_tporter_conflict() {
  local vip before after idx peer real addr
  vip=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("virtual_ip",""))' "$READY")
  log "testing tporter access to conflicting targets via virtual addresses"
  for idx in 0 2; do
    peer=${GW_PEER[$idx]}
    real="${LAN_BASES[$idx]}.2"
    addr=$(python3 "$TMP/ready_target.py" "$READY" "$peer" "$real" access_address)
    [ "$addr" = "$(python3 "$TMP/ready_target.py" "$READY" "$peer" "$real" virtual_address)" ] ||
      fail "site$((idx+1)) conflict target is not using its virtual address"
    wait_ping "client virtual target site$((idx+1)) $addr" "$CLI_NS" "$vip" "$addr"
    retry_cmd "client TCP virtual target site$((idx+1))" 60 lan_tcp "$CLI_NS" "$vip" "$addr" 8080 65536 ||
      fail "client TCP virtual target site$((idx+1)) failed"
    retry_cmd "client UDP virtual target site$((idx+1))" 60 lan_udp "$CLI_NS" "$vip" "$addr" 9090 512 ||
      fail "client UDP virtual target site$((idx+1)) failed"
    python3 "$TMP/check_peer.py" "$TMP/lan$((idx+1))-peer.log" tcp "${LAN_GWS[$idx]}" "$real" 8080 1 ||
      fail "site$((idx+1)) target did not observe gateway SNAT after virtual DNAT"
    python3 "$TMP/check_peer.py" "$TMP/lan$((idx+1))-peer.log" udp "${LAN_GWS[$idx]}" "$real" 9090 1 ||
      fail "site$((idx+1)) target did not observe gateway SNAT after virtual UDP DNAT"
  done
  pass "tporter conflicting access grants used virtual addresses and DNATed to real .2"

  real="${LAN_BASES[1]}.2"
  addr=$(python3 "$TMP/ready_target.py" "$READY" "${GW_PEER[1]}" "$real" access_address)
  [ "$addr" = "$real" ] || fail "site2 target unexpectedly uses $addr instead of real address"
  wait_ping "client real access grant site2" "$CLI_NS" "$vip" "$real"
  retry_cmd "client real site2 TCP" 60 lan_tcp "$CLI_NS" "$vip" "$real" 8080 65536 ||
    fail "client real site2 TCP failed"
  pass "tporter site2 real access grant remains unaffected"

  for idx in 0 2; do
    addr=$(python3 "$TMP/ready_target.py" "$READY" "${GW_PEER[$idx]}" "${LAN_BASES[$idx]}.2" access_address)
    before=$(gateway_drop_count "$idx") ||
      fail "gateway$((idx+1)) metrics endpoint unavailable"
    if ! retry_cmd "client TCP deny site$((idx+1)) :22" 15 lan_deny "$CLI_NS" "$vip" "$addr" 22; then
      fail "denied TCP/22 unexpectedly succeeded on site$((idx+1))"
    fi
    sleep 1
    after=$(gateway_drop_count "$idx") ||
      fail "gateway$((idx+1)) metrics endpoint unavailable after probe"
    [ "$after" -gt "$before" ] ||
      fail "gateway$((idx+1)) destination_denied did not increase ($before -> $after)"
    if python3 "$TMP/check_peer.py" "$TMP/lan$((idx+1))-peer.log" tcp "${LAN_GWS[$idx]}" "${LAN_BASES[$idx]}.2" 22 1 >/dev/null 2>&1; then
      fail "site$((idx+1)) target accepted TCP/22 from the client"
    fi
    pass "gateway$((idx+1)) default-denied TCP/22 on the conflict target ($before -> $after)"
  done

  retry_cmd "client virtual target 2 MiB TCP" 120 lan_tcp "$CLI_NS" "$vip" \
    "$(python3 "$TMP/ready_target.py" "$READY" "${GW_PEER[0]}" "${LAN_BASES[0]}.2" access_address)" 8080 2097152 ||
    fail "client virtual target large TCP failed"
  pass "client virtual target large TCP passed MTU/MSS"
}

verify_client_routes_conflict() {
  local routes prefix real
  log "verifying client conflict route plan"
  routes=$(ip netns exec "$CLI_NS" ip -4 route show)
  for prefix in "$V1" "$V2" "$V3"; do
    printf '%s\n' "$routes" | grep -qF "$prefix dev tporter0" ||
      fail "client missing virtual prefix route $prefix"
  done
  for real in "${LAN_BASES[1]}.2" "${LAN_BASES[1]}.4"; do
    printf '%s\n' "$routes" | grep -qF "$real dev tporter0" ||
      fail "client missing real /32 route $real"
  done
  for real in "${LAN_BASES[0]}.2" "${LAN_BASES[0]}.4"; do
    if printf '%s\n' "$routes" | grep -qF "$real dev tporter0"; then
      fail "client installed a real conflict /32 route $real"
    fi
  done
  if printf '%s\n' "$routes" | grep -qE '^default .*dev tporter0'; then fail "client installed a default route on tporter0"; fi
  [ "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1])).get("routes") or []))' "$READY")" = "3" ] ||
    fail "client conflict virtual prefix count is not 3"
  pass "client routes: 3 virtual prefixes, site2 real /32s only, no conflicting real /32"
}

test_security() {
  local before after idx lan3_before lan3_after unknown_after
  local -a unknown_before=()
  log "testing conflicting-address, unknown-prefix and spoofing boundaries"

  # LAN1 and LAN3 share 192.168.121.0/24, including host .4. Traffic from LAN1
  # .2 to .4 must resolve inside LAN1: it may not traverse the gateway TUN or
  # appear in LAN3's target log.
  lan3_before=$(python3 "$TMP/peer_count.py" "$TMP/lan3-peer.log" tcp "${LAN_BASES[0]}.2" "${LAN_BASES[2]}.4" 8080)
  retry_cmd "LAN1 same-address TCP" 20 lan_tcp tpc2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[2]}.4" 8080 4096 ||
    fail "LAN1 local same-address TCP to .4 failed"
  lan3_after=$(python3 "$TMP/peer_count.py" "$TMP/lan3-peer.log" tcp "${LAN_BASES[0]}.2" "${LAN_BASES[2]}.4" 8080)
  [ "$lan3_before" = "$lan3_after" ] ||
    fail "LAN1 same-address traffic leaked to site3 ($lan3_before -> $lan3_after)"
  python3 "$TMP/check_peer.py" "$TMP/lan1-peer.log" tcp "${LAN_BASES[0]}.2" "${LAN_BASES[0]}.4" 8080 1 ||
    fail "LAN1 same-address traffic did not stay on the local LAN"
  if printf '%s\n' "$(ip netns exec tpc2e-lan1 ip -4 route get "${LAN_BASES[2]}.4")" | grep -q 'via'; then
    fail "LAN1 local same-address route unexpectedly uses a gateway"
  fi
  pass "LAN1 same-address real traffic stays on LAN1 and never reaches site3"

  # 10.242.250.2 is outside every allocated prefix. The gateway has no route
  # for it, so it can never enter the site data path. Force a temporary TUN
  # route to prove the nft forward boundary is fail-closed as well.
  if ping_ok tpc2e-lan1 "${LAN_BASES[0]}.2" "10.242.250.2"; then
    fail "unknown virtual prefix was forwarded"
  fi
  before=$(nft_counter_packets 0 deny-new-inbound)
  [ -n "$before" ] || fail "gateway1 deny-new-inbound counter unavailable"
  ip -n tpc2e-gw1 route add 10.242.250.2/32 dev tpgw0 ||
    fail "add temporary unknown-prefix TUN route"
  if ping_ok tpc2e-lan1 "${LAN_BASES[0]}.2" "10.242.250.2"; then
    ip -n tpc2e-gw1 route del 10.242.250.2/32 dev tpgw0
    fail "unknown virtual prefix crossed the TUN forward boundary"
  fi
  ip -n tpc2e-gw1 route del 10.242.250.2/32 dev tpgw0 ||
    fail "remove temporary unknown-prefix TUN route"
  sleep 1
  after=$(nft_counter_packets 0 deny-new-inbound)
  [ -n "$after" ] || fail "gateway1 deny-new-inbound counter unavailable after probe"
  [ "$after" -gt "$before" ] || fail "gateway1 did not drop the unknown virtual destination ($before -> $after)"
  pass "unknown virtual prefix has no route and is dropped at the forward boundary ($before -> $after)"

  before=$after
  ip -n tpc2e-lan1 addr add "${V1%.*}.99/32" dev lo || fail "add local virtual spoof address"
  if ping_ok tpc2e-lan1 "${V1%.*}.99" "${V3%.*}.2"; then
    ip -n tpc2e-lan1 addr del "${V1%.*}.99/32" dev lo
    fail "a spoofed local virtual source was forwarded"
  fi
  ip -n tpc2e-lan1 addr del "${V1%.*}.99/32" dev lo
  sleep 1
  after=$(nft_counter_packets 0 deny-new-inbound)
  [ -n "$after" ] || fail "gateway1 deny-new-inbound counter unavailable"
  [ "$after" -gt "$before" ] || fail "gateway1 did not drop the spoofed virtual source ($before -> $after)"
  pass "spoofed local virtual source dropped at the forward boundary ($before -> $after)"

  before=$after
  ip -n tpc2e-lan1 addr add "${V3%.*}.99/32" dev lo || fail "add remote virtual spoof address"
  if ping_ok tpc2e-lan1 "${V3%.*}.99" "${V3%.*}.2"; then
    ip -n tpc2e-lan1 addr del "${V3%.*}.99/32" dev lo
    fail "a spoofed remote virtual source was forwarded"
  fi
  ip -n tpc2e-lan1 addr del "${V3%.*}.99/32" dev lo
  sleep 1
  after=$(nft_counter_packets 0 deny-new-inbound)
  [ -n "$after" ] || fail "gateway1 deny-new-inbound counter unavailable"
  [ "$after" -gt "$before" ] || fail "gateway1 did not drop the remote virtual spoof ($before -> $after)"
  pass "spoofed remote virtual source dropped at the forward boundary ($before -> $after)"

  before=$after
  ip -n tpc2e-lan1 addr add "192.168.122.99/32" dev lo || fail "add cross-site spoof address"
  if ping_ok tpc2e-lan1 "192.168.122.99" "${V3%.*}.2"; then
    ip -n tpc2e-lan1 addr del "192.168.122.99/32" dev lo
    fail "a cross-site real source was forwarded"
  fi
  ip -n tpc2e-lan1 addr del "192.168.122.99/32" dev lo
  sleep 1
  after=$(nft_counter_packets 0 deny-new-inbound)
  [ -n "$after" ] || fail "gateway1 deny-new-inbound counter unavailable"
  [ "$after" -gt "$before" ] || fail "gateway1 did not drop the cross-site source ($before -> $after)"
  pass "cross-site real source dropped at the forward boundary ($before -> $after)"

  for idx in 0 1 2; do
    if grep -q 'site connection is not relayed' "${GW_LOG[$idx]}"; then
      fail "gateway $((idx+1)) attempted a non-relayed site stream"
    fi
    if ! metric_absent "$idx" tgateway_site_drops_total "reason=inbound_not_relayed"; then
      fail "gateway $((idx+1)) observed a non-relayed inbound site stream"
    fi
    # A new or reconfiguring site can receive a stream from a peer that is
    # already in the center's site table but has not applied its own snapshot
    # yet. Such streams are rejected (inbound_unknown_site) and the dialer
    # retries, so the counter is not required to stay at zero. Require instead
    # that all expected known-site streams are accepted and that no unknown
    # stream keeps arriving once every site has converged.
    unknown_before[$idx]=$(metric_value "$idx" tgateway_site_drops_total "reason=inbound_unknown_site" 2>/dev/null || echo 0)
  done
  for idx in 0 1 2; do
    if ! metric_eq "$idx" tgateway_site_inbound_streams 2; then
      fail "gateway $((idx+1)) does not hold both known-site inbound streams"
    fi
  done
  sleep 3
  for idx in 0 1 2; do
    unknown_after=$(metric_value "$idx" tgateway_site_drops_total "reason=inbound_unknown_site" 2>/dev/null || echo 0)
    [ "$unknown_after" = "${unknown_before[$idx]}" ] ||
      fail "gateway $((idx+1)) kept rejecting unknown-site streams after convergence (${unknown_before[$idx]} -> $unknown_after)"
  done
  pass "site streams stayed relayed; known-site inbound streams accepted and no unknown-site stream arrived after convergence"
}

test_mode_switch() {
  local revision_before=$REV_CONFLICT revision_after before_count after_count vip
  vip=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("virtual_ip",""))' "$READY")
  log "stopping and revoking site3 to remove the conflict"
  stop_gateway 2
  local code
  code=$(curl -sS -o "$TMP/revoke.json" -w '%{http_code}' -b "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -X POST \
    "$ADMIN_BASE/v1/networks/$NETWORK_ID/nodes/${GW_PEER[2]}/revoke")
  [ "$code" = "200" ] || fail "gateway3 revoke failed: $code $(cat "$TMP/revoke.json")"
  wait_until "center overlay drops back to 2 sites" 60 center_overlay_ready 2 || fail "center kept site3"
  fetch_overlay "$TMP/overlay-reverted.json"
  python3 "$TMP/check_overlay.py" reverted "$TMP/overlay-reverted.json" "$RELAY_PEER" ||
    fail "reverted overlay contract check failed"
  revision_after=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-reverted.json" revision)
  [ "$revision_after" -gt "$revision_before" ] ||
    fail "revision did not increase after revocation ($revision_before -> $revision_after)"
  local v1_after v2_after
  v1_after=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-reverted.json" mapping "${GW_PEER[0]}" "${LAN_NETS[0]}" virtual_prefix)
  v2_after=$(python3 "$TMP/overlay_query.py" "$TMP/overlay-reverted.json" mapping "${GW_PEER[1]}" "${LAN_NETS[1]}" virtual_prefix)
  [ "$v1_after" = "$V1" ] || fail "site1 virtual prefix changed after revocation ($V1 -> $v1_after)"
  [ "$v2_after" = "$V2" ] || fail "site2 virtual prefix changed after revocation ($V2 -> $v2_after)"
  pass "site3 revoked; revision $revision_before -> $revision_after, site1 back to real, virtual prefixes stable"

  for idx in 0 1; do
    wait_until "gateway $((idx+1)) real mode after revoke" 180 gateway_phase_ok "$idx" reverted ||
      fail "gateway $((idx+1)) did not return to real mode"
    pass "gateway $((idx+1)) returned to real mode with one remote site"
  done
  gateway_wire 0 "${GW_PEER[1]}" "${LAN_NETS[1]}" "${LAN_NETS[1]}" real || fail "gateway1 reverted wire mismatch"
  gateway_wire 1 "${GW_PEER[0]}" "${LAN_NETS[0]}" "${LAN_NETS[0]}" real || fail "gateway2 reverted wire mismatch"
  tun_route_absent 0 "$V3" || fail "gateway1 retained the old virtual route $V3"
  tun_route_absent 0 "${LAN_NETS[0]}" || fail "gateway1 installed the nominal real prefix"
  tun_route_has 0 "${LAN_NETS[1]}" || fail "gateway1 lost the site2 real route"
  tun_route_absent 1 "$V1" || fail "gateway2 retained the old virtual route $V1"
  tun_route_has 1 "${LAN_NETS[0]}" || fail "gateway2 missing the site1 real route"
  nft_absent 0 "snat ip prefix" || fail "gateway1 retained site SNAT after reverting"
  nft_absent 1 "snat ip prefix" || fail "gateway2 retained site SNAT after reverting"
  nft_absent 0 "${LAN_NETS[0]} :" || fail "gateway1 retained the virtual SNAT map"
  nft_element 0 local_real "${LAN_NETS[0]}" || fail "gateway1 lost its local real set"
  nft_element 1 local_real "${LAN_NETS[1]}" || fail "gateway2 lost its local real set"
  pass "old virtual routes/SNAT withdrawn; only the real wire route remains"

  install_targets reverted
  wait_client_phase reverted
  pass "client conflicting access grants reverted to real addresses"

  before_count=$(python3 "$TMP/peer_count.py" "$TMP/lan2-peer.log" tcp "${LAN_BASES[0]}.2" "${LAN_BASES[1]}.2" 8080)
  retry_cmd "LAN1 -> LAN2 real TCP after revert" 90 lan_tcp tpc2e-lan1 "${LAN_BASES[0]}.2" "${LAN_BASES[1]}.2" 8080 65536 ||
    fail "LAN1->LAN2 real TCP did not recover"
  after_count=$(python3 "$TMP/peer_count.py" "$TMP/lan2-peer.log" tcp "${LAN_BASES[0]}.2" "${LAN_BASES[1]}.2" 8080)
  [ "$after_count" -gt "$before_count" ] || fail "LAN2 did not observe a new real LAN1 source after revert"
  wait_ping "client real site1 after revert" "$CLI_NS" "$vip" "${LAN_BASES[0]}.2"
  retry_cmd "client real site1 TCP after revert" 90 lan_tcp "$CLI_NS" "$vip" "${LAN_BASES[0]}.2" 8080 32768 ||
    fail "client real site1 TCP did not recover"
  if ping_ok tpc2e-lan1 "${LAN_BASES[0]}.2" "${V3%.*}.2"; then
    fail "removed site3 virtual address is still reachable"
  fi
  pass "new real connections recover; removed site3 virtual address is unreachable"

  metric_eq 0 tgateway_site_routes 1 || fail "gateway1 site route metric did not revert"
  metric_eq 0 tgateway_site_prefixes 0 "side=local,mode=virtual" || fail "gateway1 local virtual metric did not revert"
  metric_eq 0 tgateway_site_prefixes 0 "side=remote,mode=virtual" || fail "gateway1 remote virtual metric did not revert"
  metric_eq 0 tgateway_site_prefixes 1 "side=remote,mode=real" || fail "gateway1 remote real metric did not revert"
  pass "metrics reverted to a single real wire route"
}

test_netns_absent() {
  local ns
  for ns in "$CLI_NS" tpc2e-gw1 tpc2e-gw2 tpc2e-gw3 tpc2e-lan1 tpc2e-lan2 tpc2e-lan3; do
    ip netns list | awk '{print $1}' | grep -qx "$ns" && return 1
  done
  return 0
}

test_links_absent() { ! ip -o link show | grep -q ' tpc2e-'; }
test_bridge_absent() { ! ip link show "$BR" >/dev/null 2>&1; }
test_host_addr_absent() { ! ip -4 addr show | grep -q '10\.248\.'; }
test_host_route_absent() { ! ip -4 route show | grep -qE '(^| )10\.248\.'; }
test_ports_absent() { ! ss -H -lnut 2>/dev/null | grep -qE ':4720[123]\b'; }

verify_host_state() {
  log "verifying host isolation and cleanup"
  local prod_after
  wait_until "test netns removal" 30 test_netns_absent || fail "leftover test namespaces"
  wait_until "test link removal" 30 test_links_absent || fail "leftover test links"
  wait_until "test bridge removal" 30 test_bridge_absent || fail "leftover bridge $BR"
  wait_until "test host address removal" 30 test_host_addr_absent || fail "leftover 10.248 host address"
  wait_until "test host route removal" 30 test_host_route_absent || fail "leftover 10.248 host route"
  wait_until "test listener removal" 30 test_ports_absent || fail "leftover test listener on 4720x"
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
  start_initial_gateways
  install_targets initial
  start_helper
  start_client
  verify_initial_client
  verify_initial_gateways
  test_initial_traffic
  start_conflict_site
  install_targets conflict
  wait_client_phase conflict
  client_check conflict
  verify_client_routes_conflict
  verify_conflict_gateways
  test_conflict_data
  test_mixed_data
  test_tporter_conflict
  test_security
  test_mode_switch
  cleanup
  verify_host_state
  log "Phase D conflict multi-site E2E complete"
  echo "MULTI_SITE_CONFLICT_E2E_OK"
}

main "$@"
