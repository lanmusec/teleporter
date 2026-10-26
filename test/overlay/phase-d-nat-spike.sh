#!/usr/bin/env bash
# Phase D0: isolated nftables prefix-NAT spike for conflicting sites.
#
# This tests the exact translation shape planned for Phase D:
#   snat ip prefix to ip saddr map { REAL : LOCAL_VIRTUAL }
#   dnat ip prefix to ip daddr map { REMOTE_VIRTUAL : LOCAL_REAL }
#
# Two gateway netns own the same real /24. Two LAN netns own disjoint hosts in
# that /24. A userspace bridge relays TUN packets between the gateways and
# validates IPv4/TCP/UDP/ICMP checksums after translation. No host route,
# sysctl, firewall, DNS, production service, or production center is touched.
#
# This script is for a disposable Linux test host/VM only. It must run as root
# and requires iproute2, nftables, python3 and /dev/net/tun.
#
# Optional:
#   TUN_MTU   TUN MTU used by both gateways (default 1400)
#   KEEP_LOGS=1 keep the work directory
#
# The script prints PHASE_D_NAT_SPIKE_OK only after all required checks and
# cleanup succeeded. Large non-DF UDP is exercised as a kernel/NAT
# characterization; the gateway's overlay framing intentionally rejects IPv4
# fragments, so this spike reports that path explicitly instead of treating it
# as a product-level pass.
set -u
umask 077

[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }

TUN_MTU=${TUN_MTU:-1400}
KEEP_LOGS=${KEEP_LOGS:-0}
GW1_NS=tpd0-gw1
GW2_NS=tpd0-gw2
LAN1_NS=tpd0-lan1
LAN2_NS=tpd0-lan2
TUN=tun0
GW1_ADDR=192.168.121.1
GW2_ADDR=192.168.121.3
LAN1_ADDR=192.168.121.2
LAN1_ALT=192.168.121.10
LAN2_ADDR=192.168.121.4
LAN2_ALT=192.168.121.20
REAL=192.168.121.0/24
SITE1_VIRTUAL=10.241.0.0/24
SITE2_VIRTUAL=10.241.1.0/24
SITE1_VIP=10.241.0.2
SITE1_VIP_ALT=10.241.0.10
SITE2_VIP=10.241.1.4
SITE2_VIP_ALT=10.241.1.20
TCP_FWD_PORT=18080
TCP_REV_PORT=18081
UDP_FWD_PORT=19090
UDP_REV_PORT=19091
UDP_CLOSED_PORT=19999

TMP=$(mktemp -d /tmp/tp-phase-d0.XXXXXX) || { echo "mktemp failed" >&2; exit 1; }
RELAY_PID=
SERVER1_PID=
SERVER2_PID=
CLEANED=0
HOST_ROUTES_BEFORE=
HOST_NFT_BEFORE=
PASS_COUNT=0

log() { printf '== %s ==\n' "$*"; }
pass() { PASS_COUNT=$((PASS_COUNT + 1)); printf 'PASS: %s\n' "$*"; }
info() { printf 'INFO: %s\n' "$*"; }
note() { printf 'NOTE: %s\n' "$*"; }

collect_debug() {
  echo "== D0 diagnostics ==" >&2
  local ns
  for ns in "$GW1_NS" "$GW2_NS" "$LAN1_NS" "$LAN2_NS"; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
      echo "-- $ns addresses/routes --" >&2
      ip -n "$ns" -4 addr show >&2 2>&1 || true
      ip -n "$ns" -4 route show >&2 2>&1 || true
      echo "-- $ns nft --" >&2
      ip netns exec "$ns" nft list table ip tpd0 >&2 2>&1 || true
      echo "-- $ns conntrack --" >&2
      if command -v conntrack >/dev/null 2>&1; then
        ip netns exec "$ns" conntrack -L >&2 2>&1 | head -40 || true
      else
        ip netns exec "$ns" cat /proc/net/nf_conntrack >&2 2>&1 | head -40 || true
      fi
    fi
  done
  local f
  for f in relay.stdout relay.stderr bridge-gw1.log bridge-gw2.log lan1-server.log lan2-server.log lan1.log lan2.log; do
    [ -f "$TMP/$f" ] && { echo "-- $f --" >&2; tail -120 "$TMP/$f" >&2; }
  done
  [ -f "$TMP/stats.json" ] && { echo "-- relay stats --" >&2; cat "$TMP/stats.json" >&2; }
}

cleanup() {
  [ "$CLEANED" -eq 1 ] && return 0
  CLEANED=1
  local pid ns
  for pid in "$SERVER1_PID" "$SERVER2_PID" "$RELAY_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  sleep 0.5
  for pid in "$SERVER1_PID" "$SERVER2_PID" "$RELAY_PID"; do
    [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
  done
  for pid in "$SERVER1_PID" "$SERVER2_PID" "$RELAY_PID"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null
  done
  for ns in "$GW1_NS" "$GW2_NS" "$LAN1_NS" "$LAN2_NS"; do
    ip netns del "$ns" 2>/dev/null
  done
  if [ "$KEEP_LOGS" != "1" ]; then
    rm -rf "$TMP"
  else
    echo "kept logs in $TMP" >&2
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() {
  echo "FAIL: $*" >&2
  collect_debug
  cleanup
  echo "PHASE_D_NAT_SPIKE_FAIL: $*" >&2
  exit 1
}

wait_until() {
  local desc=$1 timeout=$2
  shift 2
  local end=$((SECONDS + timeout))
  while [ "$SECONDS" -lt "$end" ]; do
    if "$@"; then return 0; fi
    sleep 0.2
  done
  fail "timeout waiting for $desc"
}

run_expect() {
  local desc=$1
  shift
  local out rc
  out=$("$@" 2>&1)
  rc=$?
  if [ "$rc" -eq 0 ]; then
    pass "$desc"
    [ -n "$out" ] && printf '%s\n' "$out"
    return 0
  fi
  [ -n "$out" ] && printf '%s\n' "$out" >&2
  fail "$desc"
}

write_helpers() {
  cat > "$TMP/tun_bridge.py" <<'PY'
#!/usr/bin/env python3
import fcntl, os, select, socket, struct, sys

IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
TUNSETIFF = 0x400454ca

def open_tun(name):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    return fd

if len(sys.argv) != 3:
    raise SystemExit("usage: tun_bridge.py TUN FD")
name, fdno = sys.argv[1], int(sys.argv[2])
sock = socket.socket(fileno=fdno)
tun = open_tun(name)
sock.send(b"READY")
while True:
    readable, _, _ = select.select([sock, tun], [], [])
    for ready in readable:
        if ready == sock:
            packet = sock.recv(65535)
            if not packet:
                raise SystemExit(0)
            written = os.write(tun, packet)
            if written != len(packet):
                raise SystemExit("short TUN write")
        else:
            packet = os.read(tun, 65535)
            if packet:
                sock.send(packet)
PY

  cat > "$TMP/relay.py" <<'PY'
#!/usr/bin/env python3
import argparse, json, os, signal, socket, struct, subprocess, sys, threading, time

parser = argparse.ArgumentParser()
parser.add_argument("--child", required=True)
parser.add_argument("--ready", required=True)
parser.add_argument("--stats", required=True)
parser.add_argument("--ns1", required=True)
parser.add_argument("--ns2", required=True)
parser.add_argument("--logging", required=True)
parser.add_argument("--tun", default="tun0")
args = parser.parse_args()

D1 = "gw1_to_gw2"
D2 = "gw2_to_gw1"
stop = threading.Event()
lock = threading.Lock()
stats = {
    "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "packets": {D1: 0, D2: 0},
    "bytes": {D1: 0, D2: 0},
    "fragments": {D1: 0, D2: 0},
    "bad_ipv4": [], "bad_l4": [], "bad_total": 0,
    "non_ipv4": {D1: 0, D2: 0},
    "zero_udp_checksums": 0,
    "icmp_types": {D1: {}, D2: {}},
    "max_ip_len": {D1: 0, D2: 0},
    "samples": {D1: [], D2: []},
}

def fold(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total

def checksum_ok(data):
    return fold(data) == 0xffff

def ipstr(raw):
    return socket.inet_ntoa(raw)

def observe(direction, packet):
    issue = None
    sample = None
    with lock:
        stats["packets"][direction] += 1
        stats["bytes"][direction] += len(packet)
        stats["max_ip_len"][direction] = max(stats["max_ip_len"][direction], len(packet))
    if len(packet) < 20:
        issue = ("bad_ipv4", "short packet %d" % len(packet))
    elif packet[0] >> 4 != 4:
        # TUN devices can emit IPv6 ND/MLD noise. Overlay v1 and this spike
        # accept only IPv4; drop non-IPv4 before it crosses the other TUN.
        with lock:
            stats["non_ipv4"][direction] += 1
        return False
    else:
        ihl = (packet[0] & 0x0f) * 4
        total = struct.unpack("!H", packet[2:4])[0]
        if ihl < 20 or ihl > len(packet) or total != len(packet):
            issue = ("bad_ipv4", "ihl=%d total=%d len=%d" % (ihl, total, len(packet)))
        elif not checksum_ok(packet[:ihl]):
            issue = ("bad_ipv4", "header checksum")
        else:
            frag = (packet[6] & 0x20) or (packet[6] & 0x1f) or packet[7]
            proto = packet[9]
            src, dst = ipstr(packet[12:16]), ipstr(packet[16:20])
            if frag:
                with lock:
                    stats["fragments"][direction] += 1
                sample = {"proto": proto, "src": src, "dst": dst, "fragment": True}
            else:
                l4 = packet[ihl:total]
                csum_field = None
                sport = dport = None
                icmp_type = icmp_code = None
                if proto == 6:
                    if len(l4) < 20:
                        issue = ("bad_l4", "short TCP %d" % len(l4))
                    else:
                        sport, dport = struct.unpack("!HH", l4[:4])
                        csum_field = l4[16:18]
                elif proto == 17:
                    if len(l4) < 8:
                        issue = ("bad_l4", "short UDP %d" % len(l4))
                    else:
                        sport, dport, ulen, csum = struct.unpack("!HHHH", l4[:8])
                        if ulen != len(l4):
                            issue = ("bad_l4", "UDP length %d != %d" % (ulen, len(l4)))
                        elif csum == 0:
                            with lock:
                                stats["zero_udp_checksums"] += 1
                        else:
                            csum_field = l4[6:8]
                elif proto == 1:
                    if len(l4) < 8:
                        issue = ("bad_l4", "short ICMP %d" % len(l4))
                    else:
                        icmp_type, icmp_code = l4[0], l4[1]
                        csum_field = l4[2:4]
                if issue is None and csum_field is not None:
                    if proto == 1:
                        # ICMP's checksum covers the ICMP message only; unlike
                        # TCP/UDP it has no IPv4 pseudo-header.
                        if not checksum_ok(l4):
                            issue = ("bad_l4", "ICMP checksum")
                    else:
                        pseudo = packet[12:20] + b"\x00" + bytes([proto]) + struct.pack("!H", len(l4))
                        if not checksum_ok(pseudo + l4):
                            issue = ("bad_l4", "proto %d checksum" % proto)
                if proto == 1:
                    with lock:
                        bucket = stats["icmp_types"][direction]
                        key = "%d/%d" % (icmp_type, icmp_code)
                        bucket[key] = bucket.get(key, 0) + 1
                sample = {
                    "proto": proto, "src": src, "dst": dst,
                    "sport": sport, "dport": dport,
                    "icmp_type": icmp_type, "icmp_code": icmp_code,
                    "len": len(packet),
                }
    if issue:
        with lock:
            stats["bad_total"] += 1
            bucket = stats[issue[0]]
            if len(bucket) < 32:
                bucket.append({"why": issue[1], "len": len(packet)})
    with lock:
        samples = stats["samples"][direction]
        if sample is not None and len(samples) < 64:
            key = (sample.get("proto"), sample.get("src"), sample.get("dst"),
                   sample.get("sport"), sample.get("dport"), sample.get("icmp_type"),
                   sample.get("icmp_code"), sample.get("fragment"))
            seen = {(s.get("proto"), s.get("src"), s.get("dst"), s.get("sport"),
                     s.get("dport"), s.get("icmp_type"), s.get("icmp_code"),
                     s.get("fragment")) for s in samples}
            if key not in seen:
                samples.append(sample)
    return True

def dump_stats():
    with lock:
        payload = dict(stats)
        payload["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    tmp = args.stats + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, sort_keys=True)
        f.write("\n")
    os.replace(tmp, args.stats)

def spawn(ns, label):
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    log = open(os.path.join(args.logging, "bridge-%s.log" % label), "ab", buffering=0)
    proc = subprocess.Popen(
        ["ip", "netns", "exec", ns, sys.executable, args.child, args.tun, str(child.fileno())],
        pass_fds=(child.fileno(),), stdout=log, stderr=log, close_fds=True,
    )
    child.close()
    parent.settimeout(10.0)
    hello = parent.recv(16)
    parent.settimeout(None)
    if hello != b"READY":
        raise SystemExit("bridge %s did not become ready: %r" % (label, hello))
    return proc, parent

def pump(src, dst, direction):
    while not stop.is_set():
        try:
            packet = src.recv(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        if not packet:
            break
        try:
            if observe(direction, packet):
                dst.send(packet)
        except OSError:
            break

try:
    p1, s1 = spawn(args.ns1, "gw1")
    p2, s2 = spawn(args.ns2, "gw2")
except Exception as exc:
    print("relay setup failed: %s" % exc, file=sys.stderr, flush=True)
    raise SystemExit(2)

with open(args.ready, "w", encoding="utf-8") as f:
    json.dump({"gw1_pid": p1.pid, "gw2_pid": p2.pid}, f)
    f.write("\n")

threads = [
    threading.Thread(target=pump, args=(s1, s2, D1), daemon=True),
    threading.Thread(target=pump, args=(s2, s1, D2), daemon=True),
]
for thread in threads:
    thread.start()
dump_stats()

def _stop(_signum, _frame):
    stop.set()

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

try:
    while not stop.wait(0.5):
        dump_stats()
finally:
    stop.set()
    dump_stats()
    for proc in (p1, p2):
        try:
            proc.terminate()
        except OSError:
            pass
    deadline = time.monotonic() + 3
    for proc in (p1, p2):
        try:
            proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        except Exception:
            try:
                proc.kill()
            except OSError:
                pass
    for sock in (s1, s2):
        try:
            sock.close()
        except OSError:
            pass
PY

  cat > "$TMP/lan_server.py" <<'PY'
#!/usr/bin/env python3
import argparse, signal, socket, socketserver, threading

parser = argparse.ArgumentParser()
parser.add_argument("--tcp-ports", required=True)
parser.add_argument("--udp-ports", required=True)
parser.add_argument("--udp-addresses", required=True)
parser.add_argument("--log", required=True)
parser.add_argument("--ready", required=True)
args = parser.parse_args()
lock = threading.Lock()
stop = threading.Event()

def record(line):
    with lock:
        with open(args.log, "a", encoding="utf-8") as f:
            f.write(line + "\n")

def payload(size):
    pattern = bytes(range(256))
    return (pattern * (size // len(pattern) + 1))[:size]

def recv_exact(sock, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(min(65536, remaining))
        if not chunk:
            raise EOFError("short request")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        peer_ip, _peer_port = self.request.getpeername()
        local_ip, local_port = self.request.getsockname()
        mss = self.request.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
        self.request.settimeout(30)
        try:
            line = b""
            while not line.endswith(b"\n"):
                ch = self.request.recv(1)
                if not ch:
                    raise EOFError("request line")
                line += ch
            size = int(line.split()[1])
            data = recv_exact(self.request, size)
            record("tcp peer=%s local=%s port=%d mss=%d bytes=%d" %
                   (peer_ip, local_ip, local_port, mss, size))
            header = ("PEER %s %s MSS %d\n" % (peer_ip, local_ip, mss)).encode()
            self.request.sendall(header + data)
        except Exception as exc:
            record("tcp-error peer=%s local=%s port=%d %r" % (peer_ip, local_ip, local_port, exc))
        finally:
            try:
                self.request.close()
            except OSError:
                pass

class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

def udp_loop(port, bind_addr):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_addr, port))
    sock.settimeout(0.5)
    while not stop.is_set():
        try:
            data, peer = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            first, body = data.split(b"\n", 1)
            size = int(first.split()[1])
            if len(body) != size:
                raise ValueError("request size %d != %d" % (len(body), size))
            record("udp peer=%s local=%s port=%d bytes=%d" %
                   (peer[0], bind_addr, port, size))
            header = ("PEER %s %s MSS 0\n" % (peer[0], bind_addr)).encode()
            sock.sendto(header + body, peer)
        except Exception as exc:
            record("udp-error peer=%s local=%s port=%d %r" % (peer[0], bind_addr, port, exc))
    sock.close()

servers = []
for raw in args.tcp_ports.split(","):
    srv = TCPServer(("0.0.0.0", int(raw)), TCPHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    servers.append(srv)
for addr in [a.strip() for a in args.udp_addresses.split(",") if a.strip()]:
    for raw in args.udp_ports.split(","):
        threading.Thread(target=udp_loop, args=(int(raw), addr), daemon=True).start()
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

  cat > "$TMP/d0check.py" <<'PY'
#!/usr/bin/env python3
import argparse, socket, sys, threading

IP_MTU_DISCOVER = 10
IP_PMTUDISC_DO = 2

def payload(size):
    pattern = bytes(range(256))
    return (pattern * (size // len(pattern) + 1))[:size]

def read_line(sock, rest=b""):
    line = rest
    while b"\n" not in line:
        chunk = sock.recv(1)
        if not chunk:
            raise EOFError("header")
        line += chunk
    head, tail = line.split(b"\n", 1)
    return head.decode(), tail

def parse_header(header):
    parts = header.split()
    if len(parts) != 5 or parts[0] != "PEER":
        raise ValueError("bad response header %r" % header)
    return parts[1], parts[2], int(parts[4])

def recv_exact(sock, size, initial=b""):
    chunks = [initial] if initial else []
    remaining = size - len(initial)
    while remaining > 0:
        chunk = sock.recv(min(65536, remaining))
        if not chunk:
            raise EOFError("short echo")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

def tcp_once(src, dst, port, size, expect_peer, expect_local, need_mss=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(30)
    sock.bind((src, 0))
    sock.connect((dst, port))
    mss = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    sock.sendall(("ECHO %d\n" % size).encode() + payload(size))
    header, tail = read_line(sock)
    peer, local, server_mss = parse_header(header)
    data = recv_exact(sock, size, tail)
    sock.close()
    if peer != expect_peer:
        raise AssertionError("target saw source %s, want %s" % (peer, expect_peer))
    if local != expect_local:
        raise AssertionError("target local address %s, want %s" % (local, expect_local))
    if data != payload(size):
        raise AssertionError("TCP echo payload mismatch")
    if need_mss and (mss <= 0 or mss > 1360 or server_mss <= 0 or server_mss > 1360):
        raise AssertionError("MSS not clamped: client=%d server=%d" % (mss, server_mss))
    return mss, server_mss

def udp_once(src, dst, port, size, expect_peer, expect_local, df=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(10)
    if df:
        sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
    sock.bind((src, 0))
    sock.connect((dst, port))
    sock.send(("ECHO %d\n" % size).encode() + payload(size))
    data = sock.recv(65535)
    sock.close()
    raw_header, body = data.split(b"\n", 1)
    peer, local, _mss = parse_header(raw_header.decode())
    if peer != expect_peer:
        raise AssertionError("target saw source %s, want %s" % (peer, expect_peer))
    if local != expect_local:
        raise AssertionError("target local address %s, want %s" % (local, expect_local))
    if body != payload(size):
        raise AssertionError("UDP echo payload mismatch")
    return len(data)

def udp_closed(src, dst, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    sock.bind((src, 0))
    sock.connect((dst, port))
    for _ in range(3):
        sock.send(b"closed-port-probe")
        try:
            data = sock.recv(512)
            raise AssertionError("unexpected response from closed port: %r" % data)
        except ConnectionRefusedError:
            sock.close()
            return True
        except socket.timeout:
            continue
    sock.close()
    raise AssertionError("no ICMP port-unreachable was delivered")

def parallel_tcp(src, dst, port, streams, size, expect_peer, expect_local):
    errors = []
    lock = threading.Lock()
    def one(_index):
        try:
            tcp_once(src, dst, port, size, expect_peer, expect_local)
        except Exception as exc:
            with lock:
                errors.append(repr(exc))
    threads = [threading.Thread(target=one, args=(i,)) for i in range(streams)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise AssertionError("; ".join(errors[:4]))

parser = argparse.ArgumentParser()
sub = parser.add_subparsers(dest="command", required=True)

p = sub.add_parser("tcp")
p.add_argument("--src", required=True)
p.add_argument("--dst", required=True)
p.add_argument("--port", type=int, required=True)
p.add_argument("--bytes", type=int, default=256)
p.add_argument("--expect-peer", required=True)
p.add_argument("--expect-local", required=True)
p.add_argument("--need-mss", action="store_true")

p = sub.add_parser("udp")
p.add_argument("--src", required=True)
p.add_argument("--dst", required=True)
p.add_argument("--port", type=int, required=True)
p.add_argument("--bytes", type=int, default=256)
p.add_argument("--df", action="store_true")
p.add_argument("--expect-peer", required=True)
p.add_argument("--expect-local", required=True)

p = sub.add_parser("udp-closed")
p.add_argument("--src", required=True)
p.add_argument("--dst", required=True)
p.add_argument("--port", type=int, required=True)

p = sub.add_parser("parallel")
p.add_argument("--src", required=True)
p.add_argument("--dst", required=True)
p.add_argument("--port", type=int, required=True)
p.add_argument("--streams", type=int, default=16)
p.add_argument("--bytes", type=int, default=65536)
p.add_argument("--expect-peer", required=True)
p.add_argument("--expect-local", required=True)

args = parser.parse_args()
try:
    if args.command == "tcp":
        mss, smss = tcp_once(args.src, args.dst, args.port, args.bytes,
                             args.expect_peer, args.expect_local, args.need_mss)
        print("tcp-ok src=%s dst=%s:%d peer=%s local=%s mss=%d/%d bytes=%d" %
              (args.src, args.dst, args.port, args.expect_peer, args.expect_local,
               mss, smss, args.bytes))
    elif args.command == "udp":
        size = udp_once(args.src, args.dst, args.port, args.bytes,
                        args.expect_peer, args.expect_local, args.df)
        print("udp-ok src=%s dst=%s:%d peer=%s local=%s wire_udp=%d" %
              (args.src, args.dst, args.port, args.expect_peer, args.expect_local, size))
    elif args.command == "udp-closed":
        udp_closed(args.src, args.dst, args.port)
        print("udp-closed-ok src=%s dst=%s:%d icmp-unreachable-delivered" %
              (args.src, args.dst, args.port))
    elif args.command == "parallel":
        parallel_tcp(args.src, args.dst, args.port, args.streams, args.bytes,
                     args.expect_peer, args.expect_local)
        print("parallel-ok src=%s dst=%s:%d streams=%d bytes=%d" %
              (args.src, args.dst, args.port, args.streams, args.bytes))
except Exception as exc:
    print("probe failed: %s" % exc, file=sys.stderr)
    raise SystemExit(1)
PY
}

write_ruleset() {
  # $1=path $2=local real $3=local virtual $4=remote virtual
  cat > "$1" <<EOF
table ip tpd0 {
  set local_real {
    type ipv4_addr
    flags interval
    auto-merge
    elements = { $2 }
  }
  set local_virtual {
    type ipv4_addr
    flags interval
    auto-merge
    elements = { $3 }
  }
  set remote_virtual {
    type ipv4_addr
    flags interval
    auto-merge
    elements = { $4 }
  }
  chain acl {
    type filter hook prerouting priority raw; policy accept;
    iifname "$TUN" ip saddr @remote_virtual ip daddr @local_virtual counter accept
    iifname "$TUN" counter drop comment "d0-tun-source"
    iifname "lan0" ip saddr @local_real counter accept
  }
  chain dnat_chain {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "$TUN" ip daddr @local_virtual counter dnat ip prefix to ip daddr map { $3 : $2 }
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    ct state established,related counter accept comment "d0-established"
    iifname "$TUN" oifname "lan0" counter accept
    iifname "lan0" oifname "$TUN" ip saddr @local_real ip daddr @remote_virtual counter accept
    counter drop
  }
  chain mss {
    type filter hook forward priority mangle; policy accept;
    iifname "$TUN" oifname "lan0" tcp flags syn tcp option maxseg size set $((TUN_MTU - 40))
    iifname "lan0" oifname "$TUN" tcp flags syn tcp option maxseg size set $((TUN_MTU - 40))
  }
  chain snat_chain {
    type nat hook postrouting priority srcnat; policy accept;
    iifname "lan0" oifname "$TUN" ip saddr @local_real counter snat ip prefix to ip saddr map { $2 : $3 }
  }
}
EOF
}

host_route_snapshot() {
  ip -4 route show
  # IPv6 RA/address lifetimes keep counting down between snapshots; the
  # expires field is environment noise, not a route change caused by the spike.
  ip -6 route show | sed -E 's/ expires [0-9]+sec//'
}

preflight() {
  log "preflight"
  local cmd ns
  for cmd in ip nft python3 ping; do
    command -v "$cmd" >/dev/null 2>&1 || fail "missing command: $cmd"
  done
  [ -c /dev/net/tun ] || fail "/dev/net/tun is missing"
  for ns in "$GW1_NS" "$GW2_NS" "$LAN1_NS" "$LAN2_NS"; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
      fail "namespace $ns already exists"
    fi
  done
  if ip link show | grep -qE 'tpd0-'; then
    fail "leftover tpd0 links exist"
  fi
  [ "$TUN_MTU" -ge 1200 ] && [ "$TUN_MTU" -le 9000 ] || fail "invalid TUN_MTU $TUN_MTU"
  HOST_ROUTES_BEFORE=$(host_route_snapshot)
  HOST_NFT_BEFORE=$(nft list tables)
  cat /proc/version
  nft --version
  ip -V | head -1
  python3 --version
  note "TUN_MTU=$TUN_MTU real=$REAL site1-virtual=$SITE1_VIRTUAL site2-virtual=$SITE2_VIRTUAL"
  info "host ip_forward=$(cat /proc/sys/net/ipv4/ip_forward) (unchanged; forwarding is enabled only in gateway netns)"
}

setup_namespaces() {
  log "creating isolated namespaces and LAN links"
  ip netns add "$GW1_NS" || fail "create $GW1_NS"
  ip netns add "$GW2_NS" || fail "create $GW2_NS"
  ip netns add "$LAN1_NS" || fail "create $LAN1_NS"
  ip netns add "$LAN2_NS" || fail "create $LAN2_NS"
  local ns
  for ns in "$GW1_NS" "$GW2_NS" "$LAN1_NS" "$LAN2_NS"; do
    ip -n "$ns" link set lo up || fail "loopback $ns"
  done

  ip link add tpd0-l1g type veth peer name tpd0-g1l || fail "veth lan1"
  ip link set tpd0-g1l netns "$GW1_NS"
  ip link set tpd0-l1g netns "$LAN1_NS"
  ip -n "$GW1_NS" link set tpd0-g1l name lan0
  ip -n "$LAN1_NS" link set tpd0-l1g name lan0
  ip -n "$GW1_NS" addr add "$GW1_ADDR/24" dev lan0
  ip -n "$LAN1_NS" addr add "$LAN1_ADDR/24" dev lan0
  ip -n "$LAN1_NS" addr add "$LAN1_ALT/24" dev lan0
  ip -n "$GW1_NS" link set lan0 up
  ip -n "$LAN1_NS" link set lan0 up
  ip -n "$LAN1_NS" route add default via "$GW1_ADDR" dev lan0
  ip -n "$LAN1_NS" route add "$SITE2_VIRTUAL" via "$GW1_ADDR" dev lan0

  ip link add tpd0-l2g type veth peer name tpd0-g2l || fail "veth lan2"
  ip link set tpd0-g2l netns "$GW2_NS"
  ip link set tpd0-l2g netns "$LAN2_NS"
  ip -n "$GW2_NS" link set tpd0-g2l name lan0
  ip -n "$LAN2_NS" link set tpd0-l2g name lan0
  ip -n "$GW2_NS" addr add "$GW2_ADDR/24" dev lan0
  ip -n "$LAN2_NS" addr add "$LAN2_ADDR/24" dev lan0
  ip -n "$LAN2_NS" addr add "$LAN2_ALT/24" dev lan0
  ip -n "$GW2_NS" link set lan0 up
  ip -n "$LAN2_NS" link set lan0 up
  ip -n "$LAN2_NS" route add default via "$GW2_ADDR" dev lan0
  ip -n "$LAN2_NS" route add "$SITE1_VIRTUAL" via "$GW2_ADDR" dev lan0

  ip netns exec "$GW1_NS" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "$GW2_NS" sysctl -q -w net.ipv4.ip_forward=1
  pass "namespaces, veth LAN links and per-netns forwarding ready"
}

start_tuns() {
  log "starting TUN bridge and checksum validator"
  write_helpers
  mkdir -p "$TMP/log"
  python3 "$TMP/relay.py" \
    --child "$TMP/tun_bridge.py" \
    --ready "$TMP/relay.ready" \
    --stats "$TMP/stats.json" \
    --ns1 "$GW1_NS" --ns2 "$GW2_NS" --tun "$TUN" \
    --logging "$TMP/log" > "$TMP/relay.stdout" 2> "$TMP/relay.stderr" &
  RELAY_PID=$!
  wait_until "TUN bridge ready" 15 test -f "$TMP/relay.ready"
  ip netns exec "$GW1_NS" sysctl -q -w "net.ipv6.conf.$TUN.disable_ipv6=1" || fail "disable IPv6 on gw1 TUN"
  ip netns exec "$GW2_NS" sysctl -q -w "net.ipv6.conf.$TUN.disable_ipv6=1" || fail "disable IPv6 on gw2 TUN"
  ip -n "$GW1_NS" link set "$TUN" up mtu "$TUN_MTU" || fail "up $TUN in $GW1_NS"
  ip -n "$GW2_NS" link set "$TUN" up mtu "$TUN_MTU" || fail "up $TUN in $GW2_NS"
  ip -n "$GW1_NS" route add "$SITE2_VIRTUAL" dev "$TUN" || fail "gw1 TUN route"
  ip -n "$GW2_NS" route add "$SITE1_VIRTUAL" dev "$TUN" || fail "gw2 TUN route"
  ip -n "$GW1_NS" link show "$TUN" | grep -q "UP" || fail "gw1 TUN is not up"
  ip -n "$GW2_NS" link show "$TUN" | grep -q "UP" || fail "gw2 TUN is not up"
  ip -n "$GW1_NS" route show | grep -q "^$SITE2_VIRTUAL dev $TUN" || fail "gw1 remote virtual route missing"
  ip -n "$GW2_NS" route show | grep -q "^$SITE1_VIRTUAL dev $TUN" || fail "gw2 remote virtual route missing"
  pass "TUNs at MTU $TUN_MTU and remote virtual routes installed"
}

install_nft() {
  log "validating and installing prefix NAT rules"
  write_ruleset "$TMP/gw1.nft" "$REAL" "$SITE1_VIRTUAL" "$SITE2_VIRTUAL"
  write_ruleset "$TMP/gw2.nft" "$REAL" "$SITE2_VIRTUAL" "$SITE1_VIRTUAL"
  ip netns exec "$GW1_NS" nft -c -f "$TMP/gw1.nft" || fail "nft -c gw1 prefix NAT"
  ip netns exec "$GW2_NS" nft -c -f "$TMP/gw2.nft" || fail "nft -c gw2 prefix NAT"
  pass "nft -c accepted both prefix SNAT/DNAT maps"
  ip netns exec "$GW1_NS" nft -f "$TMP/gw1.nft" || fail "nft -f gw1"
  ip netns exec "$GW2_NS" nft -f "$TMP/gw2.nft" || fail "nft -f gw2"
  pass "prefix NAT rules installed in both gateways"
}

start_servers() {
  log "starting LAN echo servers"
  : > "$TMP/lan1.log"
  : > "$TMP/lan2.log"
  ip netns exec "$LAN1_NS" python3 "$TMP/lan_server.py" \
    --tcp-ports "$TCP_FWD_PORT,$TCP_REV_PORT" \
    --udp-ports "$UDP_FWD_PORT,$UDP_REV_PORT" \
    --udp-addresses "$LAN1_ADDR,$LAN1_ALT" \
    --log "$TMP/lan1.log" --ready "$TMP/lan1.ready" \
    > "$TMP/lan1-server.log" 2>&1 &
  SERVER1_PID=$!
  wait_until "LAN1 echo server" 10 test -f "$TMP/lan1.ready"
  ip netns exec "$LAN2_NS" python3 "$TMP/lan_server.py" \
    --tcp-ports "$TCP_FWD_PORT,$TCP_REV_PORT" \
    --udp-ports "$UDP_FWD_PORT,$UDP_REV_PORT" \
    --udp-addresses "$LAN2_ADDR,$LAN2_ALT" \
    --log "$TMP/lan2.log" --ready "$TMP/lan2.ready" \
    > "$TMP/lan2-server.log" 2>&1 &
  SERVER2_PID=$!
  wait_until "LAN2 echo server" 10 test -f "$TMP/lan2.ready"
  pass "LAN echo servers ready on TCP $TCP_FWD_PORT/$TCP_REV_PORT and UDP $UDP_FWD_PORT/$UDP_REV_PORT"
}

client() {
  local ns=$1
  shift
  ip netns exec "$ns" python3 "$TMP/d0check.py" "$@"
}

run_traffic_tests() {
  log "testing ICMP echo through prefix NAT"
  run_expect "LAN1 $LAN1_ADDR -> LAN2 $SITE2_VIP ICMP" \
    ip netns exec "$LAN1_NS" ping -c 3 -W 3 -I "$LAN1_ADDR" "$SITE2_VIP"
  run_expect "LAN2 $LAN2_ADDR -> LAN1 $SITE1_VIP ICMP" \
    ip netns exec "$LAN2_NS" ping -c 3 -W 3 -I "$LAN2_ADDR" "$SITE1_VIP"

  log "testing TCP with host-bit-preserving SNAT/DNAT"
  run_expect "LAN1 .2 -> LAN2 virtual .4 TCP (MSS clamped)" \
    client "$LAN1_NS" tcp --src "$LAN1_ADDR" --dst "$SITE2_VIP" --port "$TCP_FWD_PORT" \
      --bytes 131072 --expect-peer "$SITE1_VIP" --expect-local "$LAN2_ADDR" --need-mss
  run_expect "LAN2 .4 -> LAN1 virtual .2 TCP (MSS clamped)" \
    client "$LAN2_NS" tcp --src "$LAN2_ADDR" --dst "$SITE1_VIP" --port "$TCP_REV_PORT" \
      --bytes 131072 --expect-peer "$SITE2_VIP" --expect-local "$LAN1_ADDR" --need-mss
  run_expect "LAN1 .10 -> LAN2 virtual .20 TCP (offset preserved)" \
    client "$LAN1_NS" tcp --src "$LAN1_ALT" --dst "$SITE2_VIP_ALT" --port "$TCP_FWD_PORT" \
      --bytes 4096 --expect-peer "$SITE1_VIP_ALT" --expect-local "$LAN2_ALT"
  run_expect "LAN2 .20 -> LAN1 virtual .10 TCP (offset preserved)" \
    client "$LAN2_NS" tcp --src "$LAN2_ALT" --dst "$SITE1_VIP_ALT" --port "$TCP_REV_PORT" \
      --bytes 4096 --expect-peer "$SITE2_VIP_ALT" --expect-local "$LAN1_ALT"

  log "testing UDP"
  run_expect "LAN1 .2 -> LAN2 virtual .4 UDP" \
    client "$LAN1_NS" udp --src "$LAN1_ADDR" --dst "$SITE2_VIP" --port "$UDP_FWD_PORT" \
      --bytes 512 --expect-peer "$SITE1_VIP" --expect-local "$LAN2_ADDR"
  run_expect "LAN2 .4 -> LAN1 virtual .2 UDP" \
    client "$LAN2_NS" udp --src "$LAN2_ADDR" --dst "$SITE1_VIP" --port "$UDP_REV_PORT" \
      --bytes 512 --expect-peer "$SITE2_VIP" --expect-local "$LAN1_ADDR"
  run_expect "LAN1 .10 -> LAN2 virtual .20 UDP (offset preserved)" \
    client "$LAN1_NS" udp --src "$LAN1_ALT" --dst "$SITE2_VIP_ALT" --port "$UDP_FWD_PORT" \
      --bytes 512 --expect-peer "$SITE1_VIP_ALT" --expect-local "$LAN2_ALT"
  run_expect "LAN2 .20 -> LAN1 virtual .10 UDP (offset preserved)" \
    client "$LAN2_NS" udp --src "$LAN2_ALT" --dst "$SITE1_VIP_ALT" --port "$UDP_REV_PORT" \
      --bytes 512 --expect-peer "$SITE2_VIP_ALT" --expect-local "$LAN1_ALT"

  log "testing concurrency and bulk transfers"
  run_expect "16 concurrent LAN1 -> LAN2 TCP streams" \
    client "$LAN1_NS" parallel --src "$LAN1_ADDR" --dst "$SITE2_VIP" --port "$TCP_FWD_PORT" \
      --streams 16 --bytes 65536 --expect-peer "$SITE1_VIP" --expect-local "$LAN2_ADDR"
  run_expect "16 concurrent LAN2 -> LAN1 TCP streams" \
    client "$LAN2_NS" parallel --src "$LAN2_ADDR" --dst "$SITE1_VIP" --port "$TCP_REV_PORT" \
      --streams 16 --bytes 65536 --expect-peer "$SITE2_VIP" --expect-local "$LAN1_ADDR"
  run_expect "2 MiB TCP LAN1 -> LAN2 through prefix NAT" \
    client "$LAN1_NS" tcp --src "$LAN1_ADDR" --dst "$SITE2_VIP" --port "$TCP_FWD_PORT" \
      --bytes 2097152 --expect-peer "$SITE1_VIP" --expect-local "$LAN2_ADDR"
  run_expect "2 MiB TCP LAN2 -> LAN1 through prefix NAT" \
    client "$LAN2_NS" tcp --src "$LAN2_ADDR" --dst "$SITE1_VIP" --port "$TCP_REV_PORT" \
      --bytes 2097152 --expect-peer "$SITE2_VIP" --expect-local "$LAN1_ADDR"

  log "testing near-MTU DF, IP fragments, ICMP errors"
  run_expect "near-MTU DF UDP LAN1 -> LAN2" \
    client "$LAN1_NS" udp --src "$LAN1_ADDR" --dst "$SITE2_VIP" --port "$UDP_FWD_PORT" \
      --bytes 1200 --df --expect-peer "$SITE1_VIP" --expect-local "$LAN2_ADDR"
  run_expect "near-MTU DF UDP LAN2 -> LAN1" \
    client "$LAN2_NS" udp --src "$LAN2_ADDR" --dst "$SITE1_VIP" --port "$UDP_REV_PORT" \
      --bytes 1200 --df --expect-peer "$SITE2_VIP" --expect-local "$LAN1_ADDR"

  local out rc
  if out=$(client "$LAN1_NS" udp --src "$LAN1_ADDR" --dst "$SITE2_VIP" --port "$UDP_FWD_PORT" \
      --bytes 3000 --expect-peer "$SITE1_VIP" --expect-local "$LAN2_ADDR" 2>&1); then
    pass "non-DF 3000-byte UDP traverses the nft prefix maps (fragment characterization)"
    printf '%s\n' "$out"
  else
    printf '%s\n' "$out" >&2
    note "non-DF 3000-byte UDP failed; nft fragment handling is not usable"
  fi

  run_expect "ICMP port-unreachable is translated back to LAN1" \
    client "$LAN1_NS" udp-closed --src "$LAN1_ADDR" --dst "$SITE2_VIP" --port "$UDP_CLOSED_PORT"
  run_expect "ICMP port-unreachable is translated back to LAN2" \
    client "$LAN2_NS" udp-closed --src "$LAN2_ADDR" --dst "$SITE1_VIP" --port "$UDP_CLOSED_PORT"

  out=$(ip netns exec "$LAN1_NS" ping -M do -s 1400 -c 1 -W 3 -I "$LAN1_ADDR" "$SITE2_VIP" 2>&1)
  rc=$?
  info "oversize DF ping LAN1->LAN2 rc=$rc: $(printf '%s' "$out" | tr '\n' ' ')"
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -Eq 'Frag needed|Message too long|fragmentation needed'; then
    pass "gateway-local DF oversize returned a translated ICMP frag-needed error"
  else
    note "gateway-local DF oversize did not return a usable ICMP frag-needed error (rc=$rc)"
  fi
}

verify_target_view() {
  log "checking target LAN source visibility and no double NAT"
  local logf bad
  for logf in "$TMP/lan1.log" "$TMP/lan2.log"; do
    [ -s "$logf" ] || fail "empty target log $logf"
    echo "-- $(basename "$logf") --"
    head -40 "$logf"
  done
  bad=$(cat "$TMP/lan1.log" "$TMP/lan2.log" | grep -E 'peer=192\.168\.121\.' || true)
  [ -z "$bad" ] || fail "target saw a real LAN source instead of a virtual source: $bad"
  grep -q "peer=$SITE1_VIP local=$LAN2_ADDR" "$TMP/lan2.log" || fail "LAN2 target did not observe virtual LAN1 source"
  grep -q "peer=$SITE1_VIP_ALT local=$LAN2_ALT" "$TMP/lan2.log" || fail "LAN2 target did not observe virtual source for offset .10"
  grep -q "peer=$SITE2_VIP local=$LAN1_ADDR" "$TMP/lan1.log" || fail "LAN1 target did not observe virtual LAN2 source"
  grep -q "peer=$SITE2_VIP_ALT local=$LAN1_ALT" "$TMP/lan1.log" || fail "LAN1 target did not observe virtual source for offset .20"
  pass "targets observed virtual sources with host-bit offsets preserved; no real source leaked"
}

verify_wire_and_checksums() {
  log "checking wire samples, conntrack and nft counters"
  sleep 1
  [ -s "$TMP/stats.json" ] || fail "relay stats missing"
  python3 - "$TMP/stats.json" "$TUN_MTU" "$TCP_FWD_PORT" "$TCP_REV_PORT" "$UDP_FWD_PORT" "$UDP_REV_PORT" <<'PY' || fail "wire/checksum assertions failed"
import json, sys
path, mtu, tcp_fwd, tcp_rev, udp_fwd, udp_rev = sys.argv[1], int(sys.argv[2]), *map(int, sys.argv[3:7])
s = json.load(open(path))
d1, d2 = "gw1_to_gw2", "gw2_to_gw1"
failures = []
if s["bad_total"]:
    failures.append("bad checksums/packets: %r" % s)
if s["packets"][d1] < 20 or s["packets"][d2] < 20:
    failures.append("too few packets: %r" % s["packets"])
if s["fragments"][d1] < 1 and s["fragments"][d2] < 1:
    failures.append("non-DF large UDP did not produce fragments on the wire")
if s["max_ip_len"][d1] > mtu or s["max_ip_len"][d2] > mtu:
    failures.append("wire packet exceeded TUN MTU: %r" % s["max_ip_len"])
expected = [
    (d1, 6, "10.241.0.2", "10.241.1.4", tcp_fwd),
    (d2, 6, "10.241.1.4", "10.241.0.2", tcp_fwd),
    (d2, 6, "10.241.1.4", "10.241.0.2", tcp_rev),
    (d1, 6, "10.241.0.2", "10.241.1.4", tcp_rev),
    (d1, 17, "10.241.0.2", "10.241.1.4", udp_fwd),
    (d2, 17, "10.241.1.4", "10.241.0.2", udp_fwd),
    (d2, 17, "10.241.1.4", "10.241.0.2", udp_rev),
    (d1, 17, "10.241.0.2", "10.241.1.4", udp_rev),
]
for direction, proto, src, dst, port in expected:
    found = False
    for sample in s["samples"][direction]:
        if sample.get("fragment") or sample.get("proto") != proto or sample.get("src") != src or sample.get("dst") != dst:
            continue
        if port in (sample.get("sport"), sample.get("dport")):
            found = True
            break
    if not found:
        failures.append("missing wire tuple %s proto=%d %s -> %s port=%d" % (direction, proto, src, dst, port))
for direction in (d1, d2):
    for sample in s["samples"][direction]:
        if sample.get("fragment"):
            continue
        for key in ("src", "dst"):
            if not sample[key].startswith("10.241."):
                failures.append("wire address is not virtual (%s): %r" % (direction, sample))
                break
if not (s["icmp_types"][d1].get("8/0", 0) and s["icmp_types"][d2].get("0/0", 0)):
    failures.append("ICMP echo request/reply not observed: %r" % s["icmp_types"])
if not (s["icmp_types"][d1].get("3/3", 0) and s["icmp_types"][d2].get("3/3", 0)):
    failures.append("ICMP port-unreachable not observed on the wire: %r" % s["icmp_types"])
print("relay stats: packets=%r fragments=%r non_ipv4=%r bad=%d udp_zero_csum=%d max_len=%r" %
      (s["packets"], s["fragments"], s.get("non_ipv4"), s["bad_total"],
       s["zero_udp_checksums"], s["max_ip_len"]))
print("ICMP types: %r" % s["icmp_types"])
if failures:
    print("FAILURES:", file=sys.stderr)
    for failure in failures:
        print(" - " + failure, file=sys.stderr)
    raise SystemExit(1)
PY
  pass "wire uses only virtual addresses, host offsets are correct, IPv4/L4 checksums are valid"

  local ns line snat dnat established
  for ns in "$GW1_NS" "$GW2_NS"; do
    line=$(ip netns exec "$ns" nft list table ip tpd0)
    printf '%s\n' "$line" | grep -q 'snat ip prefix to ip saddr map' || fail "$ns SNAT prefix map missing"
    printf '%s\n' "$line" | grep -q 'dnat ip prefix to ip daddr map' || fail "$ns DNAT prefix map missing"
    snat=$(printf '%s\n' "$line" | awk '/snat ip prefix/ {for(i=1;i<=NF;i++) if($i=="packets"){print $(i+1); exit}}')
    dnat=$(printf '%s\n' "$line" | awk '/dnat ip prefix/ {for(i=1;i<=NF;i++) if($i=="packets"){print $(i+1); exit}}')
    established=$(printf '%s\n' "$line" | awk '/d0-established/ {for(i=1;i<=NF;i++) if($i=="packets"){print $(i+1); exit}}')
    [ -n "$snat" ] && [ "$snat" -gt 0 ] || fail "$ns SNAT counter did not increment ($snat)"
    [ -n "$dnat" ] && [ "$dnat" -gt 0 ] || fail "$ns DNAT counter did not increment ($dnat)"
    [ -n "$established" ] && [ "$established" -gt 0 ] || fail "$ns conntrack established counter did not increment ($established)"
    if command -v conntrack >/dev/null 2>&1; then
      ip netns exec "$ns" conntrack -L > "$TMP/$ns.conntrack" 2>/dev/null || true
    else
      ip netns exec "$ns" cat /proc/net/nf_conntrack > "$TMP/$ns.conntrack" 2>/dev/null || true
    fi
    if [ -s "$TMP/$ns.conntrack" ]; then
      grep -Eq 'src=(10\.241\.0\.[0-9]+|10\.241\.1\.[0-9]+)' "$TMP/$ns.conntrack" || fail "$ns conntrack has no virtual tuple"
      info "$ns nft SNAT=$snat DNAT=$dnat established=$established conntrack=$(wc -l < "$TMP/$ns.conntrack") entries"
      head -5 "$TMP/$ns.conntrack" | sed 's/^/  /'
    else
      info "$ns nft SNAT=$snat DNAT=$dnat established=$established; conntrack CLI/proc unavailable in this kernel build"
    fi
  done
  pass "nft SNAT/DNAT counters and conntrack established state incremented"
}

verify_after_cleanup() {
  log "verifying cleanup and host isolation"
  local ns
  for ns in "$GW1_NS" "$GW2_NS" "$LAN1_NS" "$LAN2_NS"; do
    if ip netns list | awk '{print $1}' | grep -qx "$ns"; then
      fail "namespace $ns remains"
    fi
  done
  if ip link show | grep -qE 'tpd0-'; then
    fail "leftover tpd0 veth link remains"
  fi
  [ "$(host_route_snapshot)" = "$HOST_ROUTES_BEFORE" ] || fail "host routes changed"
  [ "$(nft list tables)" = "$HOST_NFT_BEFORE" ] || fail "host nft tables changed"
  pass "namespaces/links removed; host routes and nft tables unchanged"
}

main() {
  preflight
  setup_namespaces
  start_tuns
  install_nft
  start_servers
  run_traffic_tests
  verify_target_view
  verify_wire_and_checksums
  cleanup
  verify_after_cleanup
  log "Phase D0 nft prefix-NAT spike complete ($PASS_COUNT PASS)"
  echo "PHASE_D_NAT_SPIKE_OK"
}

main
