#!/usr/bin/env bash
# 无 TUN 代理链路验收：真实 tcenter + tgateway + tporter-engine + 本地 SOCKS5/HTTP。
# 覆盖：设备 Enroll、TCP CONNECT、UDP ASSOCIATE、HTTP 普通请求、HTTP CONNECT、ACL 拒绝、设备吊销。
# 依赖：bin/tcenter、bin/tgateway、porter/bin/tporter-engine、python3、curl、iproute2。
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
WORK=$(mktemp -d /tmp/teleporter-proxy-XXXXXX)
CENTER_HTTP=28090
CENTER_P2P=24001
GATEWAY_P2P=24002
SOCKS_PORT=21080
HTTP_PROXY_PORT=21081
HTTP_TARGET=28099
UNREACHABLE_TARGET=28097
UDP_TARGET=28098
ADMIN_USER=admin
ADMIN_PASS=tp-proxy-acceptance-$(date +%s)
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

die() { printf '失败：%s\n' "$*" >&2; exit 1; }
log() { printf '\n== %s ==\n' "$*"; }

for bin in tcenter tgateway; do
  [ -x "$ROOT/bin/$bin" ] || die "缺少 bin/$bin，请先执行 make build"
done
[ -x "$ROOT/porter/bin/tporter-engine" ] || die "缺少 porter/bin/tporter-engine，请先执行 make build"
command -v python3 >/dev/null || die "需要 python3"

HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')
[ -n "$HOST_IP" ] || HOST_IP=$(hostname -I | awk '{print $1}')
[ -n "$HOST_IP" ] || die "无法确定非回环 IPv4 地址"
log "使用出口目标 IP $HOST_IP"

TUN_BEFORE=$(ip -o link show type tun 2>/dev/null | wc -l || true)

mkdir -p "$WORK"/{center,gateway}

cat >"$WORK/center/tcenter.yaml" <<EOF
tcenter:
  listen:
    - /ip4/127.0.0.1/tcp/$CENTER_P2P
  identity_key: $WORK/center/tcenter.key
  http_listen: 127.0.0.1:$CENTER_HTTP
  lease_ttl: 30s
  store: {}
  admin_user: $ADMIN_USER
  admin_password: "$ADMIN_PASS"
  log:
    level: warn
EOF

"$ROOT/bin/tcenter" -c "$WORK/center/tcenter.yaml" >"$WORK/center.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$CENTER_HTTP/v1/healthz" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -fsS "http://127.0.0.1:$CENTER_HTTP/v1/healthz" >/dev/null || die "tcenter 未就绪"
CENTER_ID=$(curl -fsS "http://127.0.0.1:$CENTER_HTTP/v1/healthz" | python3 -c 'import json,sys; print(json.load(sys.stdin)["peer_id"])')
ORIGIN="http://127.0.0.1:$CENTER_HTTP"
COOKIE_JAR=$WORK/cookies.txt
curl -fsS -c "$COOKIE_JAR" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}" \
  "$ORIGIN/v1/auth/local/login" >/dev/null
curl -fsS -b "$COOKIE_JAR" -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -d '{"id":"proxy-acceptance","name":"Proxy Acceptance"}' "$ORIGIN/v1/networks" >/dev/null

# 网络默认续约 5s，加速网关 Sync（设备吊销验证）。
curl -fsS -b "$COOKIE_JAR" -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -X PUT -d '{"egress_cidrs":null,"renew_interval_sec":5,"proxy_max_streams":64,"proxy_idle_timeout_sec":30,"proxy_udp_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}' \
  "$ORIGIN/v1/networks/proxy-acceptance/config" >/dev/null

add_acl() {
  curl -fsS -b "$COOKIE_JAR" -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
    -d "$1" "$ORIGIN/v1/networks/proxy-acceptance/proxy-acl" >/dev/null
}
add_acl "{\"dest_cidr\":\"$HOST_IP/32\",\"protocol\":\"tcp\",\"ports\":\"$HTTP_TARGET\",\"enabled\":true}"
add_acl "{\"dest_cidr\":\"$HOST_IP/32\",\"protocol\":\"tcp\",\"ports\":\"$UNREACHABLE_TARGET\",\"enabled\":true}"
add_acl "{\"dest_cidr\":\"$HOST_IP/32\",\"protocol\":\"udp\",\"ports\":\"$UDP_TARGET\",\"enabled\":true}"

TOKEN_JSON=$(curl -fsS -b "$COOKIE_JAR" -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -d '{"network":"proxy-acceptance","ttl_sec":3600,"uses":1}' "$ORIGIN/v1/tokens")
TOKEN=$(printf '%s' "$TOKEN_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["plaintext"])')
[ -n "$TOKEN" ] || die "令牌签发失败"

cat >"$WORK/gateway/tgateway.yaml" <<EOF
tgateway:
  enroll_token: "$TOKEN"
  listen:
    - /ip4/127.0.0.1/tcp/$GATEWAY_P2P
  identity_key: $WORK/gateway/tgateway.key
  tcenter_endpoints:
    - /ip4/127.0.0.1/tcp/$CENTER_P2P/p2p/$CENTER_ID
  egress_cidrs:
    - $HOST_IP/32
  proxy:
    max_streams: 64
    idle_timeout_sec: 30
    udp_enabled: true
  state_cache: $WORK/gateway/state.json
  log:
    level: info
EOF

"$ROOT/bin/tgateway" -c "$WORK/gateway/tgateway.yaml" >"$WORK/gateway.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 80); do
  grep -q 'registered with tcenter' "$WORK/gateway.log" 2>/dev/null && break
  sleep 0.25
done
grep -q 'registered with tcenter' "$WORK/gateway.log" || {
  tail -30 "$WORK/gateway.log" >&2
  die "网关未注册"
}

cat >"$WORK/http_target.py" <<'PY'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/payload':
            data = b'x' * (4 << 20)
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'proxy-ok')
    def log_message(self, *args):
        pass
ThreadingHTTPServer(('0.0.0.0', 28099), H).serve_forever()
PY
cat >"$WORK/udp_target.py" <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', 28098))
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(b'udp:' + data, addr)
PY
python3 "$WORK/http_target.py" >/dev/null 2>&1 &
PIDS+=($!)
python3 "$WORK/udp_target.py" >/dev/null 2>&1 &
PIDS+=($!)

SOCKET=$WORK/engine.sock
"$ROOT/porter/bin/tporter-engine" --control "$SOCKET" --socks-listen "127.0.0.1:$SOCKS_PORT" \
  --http-listen "127.0.0.1:$HTTP_PROXY_PORT" --log-level warn \
  >"$WORK/engine.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do
  [ -S "$SOCKET" ] && break
  sleep 0.1
done
[ -S "$SOCKET" ] || die "engine 控制 socket 未创建"

log "控制通道 Enroll + TCP/UDP/HTTP/ACL/吊销验收"
COOKIE_VALUE=$(awk '$6=="tcenter_session" {print "tcenter_session=" $7}' "$COOKIE_JAR")
[ -n "$COOKIE_VALUE" ] || die "无法读取会话 Cookie"
COOKIE="$COOKIE_VALUE" ORIGIN="$ORIGIN" CENTER_ID="$CENTER_ID" CENTER_P2P="$CENTER_P2P" \
ADMIN_USER="$ADMIN_USER" ADMIN_PASS="$ADMIN_PASS" HOST_IP="$HOST_IP" SOCKS_PORT="$SOCKS_PORT" HTTP_PROXY_PORT="$HTTP_PROXY_PORT" \
HTTP_TARGET="$HTTP_TARGET" UNREACHABLE_TARGET="$UNREACHABLE_TARGET" UDP_TARGET="$UDP_TARGET" \
SOCKET="$SOCKET" WORK="$WORK" python3 - <<'PY'
import http.client, json, os, socket, struct, sys, time, urllib.request

HOST = os.environ['HOST_IP']
SOCKS = ('127.0.0.1', int(os.environ['SOCKS_PORT']))
HTTP_PROXY = ('127.0.0.1', int(os.environ['HTTP_PROXY_PORT']))
CTRL = os.environ['SOCKET']
ORIGIN = os.environ['ORIGIN']
COOKIE = os.environ['COOKIE']

def send(sock, obj):
    body = json.dumps(obj).encode()
    sock.sendall(struct.pack('!I', len(body)) + body)

def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError('connection closed')
        buf += chunk
    return buf

def recv_msg(sock):
    n = struct.unpack('!I', recv_exact(sock, 4))[0]
    return json.loads(recv_exact(sock, n))

def request(sock, req_id, method, params=None):
    msg = {'id': req_id, 'method': method}
    if params is not None:
        msg['params'] = params
    send(sock, msg)
    while True:
        resp = recv_msg(sock)
        if 'event' in resp:
            continue
        if resp.get('id') != req_id:
            continue
        if 'error' in resp:
            raise RuntimeError(f"{method}: {resp['error']}")
        return resp.get('result')

ctrl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
for _ in range(50):
    try:
        ctrl.connect(CTRL)
        break
    except OSError:
        time.sleep(0.1)
else:
    sys.exit('control connect failed')

hello = request(ctrl, 1, 'hello', {'protocol_version': '1.0', 'app_version': 'acceptance', 'nonce': 'n'})
assert hello['protocol_version'] == '1.0', hello
center = f"/ip4/127.0.0.1/tcp/{os.environ['CENTER_P2P']}/p2p/{os.environ['CENTER_ID']}"
result = request(ctrl, 2, 'enroll', {
    'center': center,
    'username': os.environ.get('ADMIN_USER', 'admin'),
    'password': os.environ.get('ADMIN_PASS', ''),
    'device_name': 'acceptance-pc',
    'platform': 'linux',
})
status = result['status']
assert status['state'] == 'online', status
assert status['socks_addr'].endswith(str(os.environ['SOCKS_PORT'])), status
assert status['http_addr'].endswith(str(os.environ['HTTP_PROXY_PORT'])), status

# 网关延迟上报（engine 异步探测 RTT）。
latency = 0
for i in range(40):
    st = request(ctrl, 100 + i, 'status')
    gws = st.get('gateways') or []
    if gws and gws[0].get('latency_ms'):
        latency = gws[0]['latency_ms']
        break
    time.sleep(0.25)
assert latency > 0, 'gateway latency not reported'
print(f'gateway latency: {latency}ms')

def socks_connect(host, port):
    t = socket.create_connection(SOCKS, timeout=5)
    t.sendall(b'\x05\x01\x00')
    if recv_exact(t, 2) != b'\x05\x00':
        t.close(); raise RuntimeError('socks greeting failed')
    t.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(host) + struct.pack('!H', port))
    rep = recv_exact(t, 10)
    if rep[1] != 0:
        t.close(); return None, rep[1]
    return t, 0

# TCP CONNECT（IP 目标）
conn, rep = socks_connect(HOST, int(os.environ['HTTP_TARGET']))
assert conn is not None, f'connect rep={rep}'
conn.sendall(b'GET / HTTP/1.1\r\nHost: acceptance\r\nConnection: close\r\n\r\n')
data = b''
while True:
    chunk = conn.recv(4096)
    if not chunk:
        break
    data += chunk
conn.close()
assert b'proxy-ok' in data, data[:200]
print('TCP CONNECT: ok')


def http_proxy_get(port, path='/'):
    conn = http.client.HTTPConnection(*HTTP_PROXY, timeout=10)
    try:
        conn.request('GET', f'http://{HOST}:{port}{path}', headers={'Host': f'{HOST}:{port}'})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


# 本地 HTTP 代理：普通 HTTP 请求。
code, body = http_proxy_get(int(os.environ['HTTP_TARGET']))
assert code == 200 and b'proxy-ok' in body, (code, body[:200])
print('HTTP proxy GET: ok')

# 本地 HTTP 代理：CONNECT 隧道（HTTPS 走同一 CONNECT 路径）。
tunnel = http.client.HTTPConnection(*HTTP_PROXY, timeout=10)
tunnel.set_tunnel(HOST, int(os.environ['HTTP_TARGET']))
tunnel.request('GET', '/', headers={'Host': 'acceptance'})
resp = tunnel.getresponse()
body = resp.read()
assert resp.status == 200 and b'proxy-ok' in body, (resp.status, body[:200])
tunnel.close()
print('HTTP CONNECT: ok')

# ACL 拒绝：未授权端口 → 403。
code, body = http_proxy_get(int(os.environ['HTTP_TARGET']) + 1)
assert code == 403, (code, body[:200])
print('HTTP ACL deny: ok')

# 目标不可达：ACL 放行但无监听端口 → 502。
code, body = http_proxy_get(int(os.environ['UNREACHABLE_TARGET']))
assert code == 502, (code, body[:200])
print('HTTP unreachable: ok')

# 本机吞吐基线（4 MiB 下载；非正式基准，仅记录链路边界）。
conn, rep = socks_connect(HOST, int(os.environ['HTTP_TARGET']))
assert conn is not None, f'bench connect rep={rep}'
started = time.time()
conn.sendall(b'GET /payload HTTP/1.1\r\nHost: bench\r\nConnection: close\r\n\r\n')
total = 0
while True:
    chunk = conn.recv(65536)
    if not chunk:
        break
    total += len(chunk)
conn.close()
elapsed = max(time.time() - started, 0.001)
print(f'tcp throughput: {total * 8 / elapsed / 1e6:.1f} Mbps ({total} bytes)')

# ACL 拒绝（未授权端口）
_, rep = socks_connect(HOST, int(os.environ['HTTP_TARGET']) + 1)
assert rep != 0, 'ACL should deny unlisted port'
print('ACL deny: ok')

# 出口 CIDR 拒绝（目标在 ACL 之外且不属于网关 egress）。
_, rep = socks_connect('192.0.2.1', 80)
assert rep != 0, 'egress CIDR should deny outside target'
print('egress deny: ok')

# 并发下载：8 条代理流，验证并发与聚合吞吐。
import threading
results = []
lock = threading.Lock()

def fetch_once():
    c, r = socks_connect(HOST, int(os.environ['HTTP_TARGET']))
    if c is None:
        with lock:
            results.append(None)
        return
    c.sendall(b'GET /payload HTTP/1.1\r\nHost: bench\r\nConnection: close\r\n\r\n')
    n = 0
    while True:
        chunk = c.recv(65536)
        if not chunk:
            break
        n += len(chunk)
    c.close()
    with lock:
        results.append(n)

started = time.time()
threads = [threading.Thread(target=fetch_once) for _ in range(8)]
for th in threads: th.start()
for th in threads: th.join()
elapsed = max(time.time() - started, 0.001)
assert all(n and n > 4 << 20 for n in results), results
print(f'concurrent 8x4MiB: {sum(results) * 8 / elapsed / 1e6:.1f} Mbps')

# 域名目标（可选：依赖外部 DNS；解析到本机出口时验证网关 DNS + 逐 IP ACL）。
domain = f'{HOST}.nip.io'
try:
    resolved = {ai[4][0] for ai in socket.getaddrinfo(domain, None, socket.AF_INET)}
except OSError:
    resolved = set()
if HOST in resolved:
    t = socket.create_connection(SOCKS, timeout=5)
    t.sendall(b'\x05\x01\x00')
    assert recv_exact(t, 2) == b'\x05\x00'
    host_b = domain.encode()
    t.sendall(b'\x05\x01\x00\x03' + bytes([len(host_b)]) + host_b + struct.pack('!H', int(os.environ['HTTP_TARGET'])))
    rep = recv_exact(t, 10)
    assert rep[1] == 0, rep
    t.sendall(b'GET / HTTP/1.1\r\nHost: acceptance\r\nConnection: close\r\n\r\n')
    body = b''
    while True:
        chunk = t.recv(4096)
        if not chunk:
            break
        body += chunk
    t.close()
    assert b'proxy-ok' in body, body[:120]
    print('domain DNS: ok')
else:
    print('domain DNS: skipped (nickname did not resolve to test host)')

# UDP ASSOCIATE（echo）
ctrl2 = socket.create_connection(SOCKS, timeout=5)
ctrl2.sendall(b'\x05\x01\x00'); assert recv_exact(ctrl2, 2) == b'\x05\x00'
ctrl2.sendall(b'\x05\x03\x00\x01' + b'\x00' * 6)
rep = recv_exact(ctrl2, 10)
assert rep[1] == 0, rep
bind = (socket.inet_ntoa(rep[4:8]), struct.unpack('!H', rep[8:10])[0])
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(5)
pkt = b'\x00\x00\x00\x01' + socket.inet_aton(HOST) + struct.pack('!H', int(os.environ['UDP_TARGET'])) + b'ping'
udp.sendto(pkt, bind)
data, _ = udp.recvfrom(65535)
assert data[10:] == b'udp:ping', data
latencies = []
received = 0
for i in range(50):
    payload = f'p{i}'.encode()
    pkt = b'\x00\x00\x00\x01' + socket.inet_aton(HOST) + struct.pack('!H', int(os.environ['UDP_TARGET'])) + payload
    t0 = time.time()
    udp.sendto(pkt, bind)
    data, _ = udp.recvfrom(65535)
    latencies.append((time.time() - t0) * 1000)
    if data[10:] == b'udp:' + payload:
        received += 1
latencies.sort()
print(f'udp echo: {received}/50, p50={latencies[len(latencies)//2]:.2f} ms')
assert received == 50, f'udp loss: {50 - received}/50'
udp.close(); ctrl2.close()
print('UDP ASSOCIATE: ok')

# 中心全局审计：网关通过 registry libp2p 上报 proxy.connect/close。
def admin_get(path):
    req = urllib.request.Request(ORIGIN + path, headers={'Cookie': COOKIE})
    return json.load(urllib.request.urlopen(req, timeout=5))

audit = []
for _ in range(30):
    time.sleep(0.5)
    audit = admin_get('/v1/audit?action=proxy.close&limit=20').get('events') or []
    if audit:
        break
assert audit, 'central proxy audit not recorded'
print('central proxy audit: ok')

# 设备吊销：管理员 API 吊销后，网关 Sync 拒绝新连接。
device_id = status['device_id']
req = urllib.request.Request(
    f'{ORIGIN}/v1/devices/{device_id}', method='DELETE',
    headers={'Cookie': COOKIE, 'Origin': ORIGIN},
)
urllib.request.urlopen(req, timeout=5).read()
time.sleep(8)
_, rep = socks_connect(HOST, int(os.environ['HTTP_TARGET']))
assert rep != 0, 'revoked device should be rejected'
print('device revoke: ok')
ctrl.close()
PY

TUN_AFTER=$(ip -o link show type tun 2>/dev/null | wc -l || true)
[ "$TUN_BEFORE" = "$TUN_AFTER" ] || die "验收期间创建了 TUN 设备"

log "通过：TCP/UDP/HTTP 代理、ACL 拒绝、设备吊销；未使用 TUN"
