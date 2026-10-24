#!/bin/bash
# Two-region overlapping-LAN E2E:
#   network B: physical 192.168.31.0/24 -> 10.241.0.0/24 (host gateway)
#   network C: isolated 192.168.31.0/24 -> 10.241.1.0/24 (netns gateway)
#   multi-client join both; one stream per virtual prefix.
#
# Requires root and iproute2, nftables, python3, openssl.
# Example:
#   BIN=/root/tp-overlay-gateway-poc CENTER_BIN=/root/overlay-center-poc \
#   TARGET_REAL=192.168.31.80 LAN_IF=ens160 test/overlay/two-region-e2e.sh
set +e

BIN=${BIN:-}
CENTER_BIN=${CENTER_BIN:-}
LAN_IF=${LAN_IF:-ens160}
TARGET_REAL=${TARGET_REAL:-192.168.31.80}
LANC_TARGET=${LANC_TARGET:-192.168.31.80}
REAL_PREFIX=${REAL_PREFIX:-192.168.31.0/24}
GATEWAY_B_LAN=${GATEWAY_B_LAN:-192.168.31.90}
GATEWAY_C_LAN=${GATEWAY_C_LAN:-192.168.31.91}
EXPECTED_VIP=${EXPECTED_VIP:-10.240.0.1}
NETWORK_B=${NETWORK_B:-100}
NETWORK_C=${NETWORK_C:-101}
CENTER_PORT=${CENTER_PORT:-14501}
RELAY_PORT=${RELAY_PORT:-47011}
CLIENT_NS=${CLIENT_NS:-tpclient2}
GWC_NS=${GWC_NS:-tpgwc}
LANC_NS=${LANC_NS:-tplanc}
CLIENT_HOST_IF=${CLIENT_HOST_IF:-tp-gw0}
CLIENT_IF=${CLIENT_IF:-tp-cl0}
GWC_HOST_IF=${GWC_HOST_IF:-tp-gwc}
GWC_IF=${GWC_IF:-tp-cwc}
GLAN_IF=${GLAN_IF:-tp-glan}
LAN_IF_NETNS=${LAN_IF_NETNS:-tp-lan}
CLIENT_GW_IP=${CLIENT_GW_IP:-192.168.99.1}
CLIENT_IP_ADDR=${CLIENT_IP_ADDR:-192.168.99.2}
GWC_GW_IP=${GWC_GW_IP:-192.168.98.1}
GWC_IP_ADDR=${GWC_IP_ADDR:-192.168.98.2}
MTU=${MTU:-1350}
TIMEOUT=${TIMEOUT:-90}
SPOOF_IP=${SPOOF_IP:-10.240.99.99}
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then echo "BIN must point to the overlay-gateway-poc binary" >&2; exit 2; fi
if [ -z "$CENTER_BIN" ] || [ ! -x "$CENTER_BIN" ]; then echo "CENTER_BIN must point to the overlay-center-poc binary" >&2; exit 2; fi
if [ "$(id -u)" -ne 0 ]; then echo "must run as root" >&2; exit 2; fi
for cmd in python3 openssl; do command -v "$cmd" >/dev/null 2>&1 || { echo "$cmd is required" >&2; exit 2; }; done
TMP=$(mktemp -d /tmp/tp-overlay-two-region.XXXXXX)
CENTER_STATE=$TMP/center.json
B_STATE=$TMP/gateway-b.json
C_STATE=$TMP/gateway-c.json
B_BINDINGS=$TMP/bindings-b.json
C_BINDINGS=$TMP/bindings-c.json
CLIENT_READY=$TMP/client.json
CENTER_LOG=$TMP/center.log
B_LOG=$TMP/gateway-b.log
C_LOG=$TMP/gateway-c.log
CLOG=$TMP/client.log
LANLOG=$TMP/lanc.log
PING_B_FILE=$TMP/ping-b.txt
PING_C_FILE=$TMP/ping-c.txt
CURL_B_FILE=$TMP/curl-b.txt
CURL_C_FILE=$TMP/curl-c.txt
DENY_B_FILE=$TMP/deny-b.txt
DENY_C_FILE=$TMP/deny-c.txt
SPOOF_FILE=$TMP/spoof.txt
NFT_B_FILE=$TMP/nft-b.txt
NFT_C_FILE=$TMP/nft-c.txt
BODY_B_FILE=$TMP/body-b.txt
BODY_C_FILE=$TMP/body-c.txt

cleanup() {
  set +e
  for pid in "$CLPID" "$GWC_PID" "$GWPID" "$LANPID" "$CENTER_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  sleep 0.8
  for pid in "$CLPID" "$GWC_PID" "$GWPID" "$LANPID" "$CENTER_PID"; do
    [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
  done
  ip netns del "$CLIENT_NS" 2>/dev/null
  ip netns del "$GWC_NS" 2>/dev/null
  ip netns del "$LANC_NS" 2>/dev/null
  ip link del "$CLIENT_HOST_IF" 2>/dev/null
  ip link del "$GWC_HOST_IF" 2>/dev/null
  nft delete table ip tpovl 2>/dev/null
  ip route del 10.240.0.0/16 dev tpovl0 2>/dev/null
  ip link del tpovl0 2>/dev/null
  sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1
}
trap cleanup EXIT
cleanup
rm -f "$CENTER_STATE" "$B_STATE" "$C_STATE" "$B_BINDINGS" "$C_BINDINGS" "$CLIENT_READY" "$CENTER_LOG" "$B_LOG" "$C_LOG" "$CLOG" "$LANLOG"
# center
# Short lease: the client heartbeat keeps the VIP while running; after the
# client dies the sweeper expires it and both gateways drop the binding.
${CENTER_BIN:-} -listen "/ip4/0.0.0.0/udp/$CENTER_PORT/quic-v1" \
  -identity-key "$TMP/center.key" -state-file "$CENTER_STATE" \
  -networks "$NETWORK_B,$NETWORK_C" -renew 2s -lease-ttl 6s -sweep-interval 1s > "$CENTER_LOG" 2>&1 &
CENTER_PID=$!
for _ in $(seq 1 100); do [ -f "$CENTER_STATE" ] && break; sleep 0.1; done
[ -f "$CENTER_STATE" ] || { echo "center not ready"; cat "$CENTER_LOG"; exit 1; }

# netns/veth setup
ip netns add "$CLIENT_NS"
ip netns add "$GWC_NS"
ip netns add "$LANC_NS"

ip link add "$CLIENT_HOST_IF" type veth peer name "$CLIENT_IF"
ip link set "$CLIENT_IF" netns "$CLIENT_NS"
ip addr add "$CLIENT_GW_IP/24" dev "$CLIENT_HOST_IF"
ip link set "$CLIENT_HOST_IF" up
ip netns exec "$CLIENT_NS" ip link set lo up
ip netns exec "$CLIENT_NS" ip link set "$CLIENT_IF" up
ip netns exec "$CLIENT_NS" ip addr add "$CLIENT_IP_ADDR/24" dev "$CLIENT_IF"
ip netns exec "$CLIENT_NS" ip route add default via "$CLIENT_GW_IP" dev "$CLIENT_IF"

ip link add "$GWC_HOST_IF" type veth peer name "$GWC_IF"
ip link set "$GWC_IF" netns "$GWC_NS"
ip addr add "$GWC_GW_IP/24" dev "$GWC_HOST_IF"
ip link set "$GWC_HOST_IF" up
ip netns exec "$GWC_NS" ip link set lo up
ip netns exec "$GWC_NS" ip link set "$GWC_IF" up
ip netns exec "$GWC_NS" ip addr add "$GWC_IP_ADDR/24" dev "$GWC_IF"
ip netns exec "$GWC_NS" ip route add default via "$GWC_GW_IP" dev "$GWC_IF"
# Route only the center addresses to the host; keep the isolated 31.0/24 LAN.
for ip in $(python3 -c 'import json,re,sys
for a in json.load(open(sys.argv[1]))["addrs"]:
    m=re.search(r"/ip4/([^/]+)/", a)
    if m:
        print(m.group(1))' "$CENTER_STATE"); do
  ip netns exec "$GWC_NS" ip route add "$ip/32" via "$GWC_GW_IP" dev "$GWC_IF" 2>/dev/null
done

ip link add "$GLAN_IF" type veth peer name "$LAN_IF_NETNS"
ip link set "$GLAN_IF" netns "$GWC_NS"
ip link set "$LAN_IF_NETNS" netns "$LANC_NS"
ip netns exec "$GWC_NS" ip link set "$GLAN_IF" up
ip netns exec "$GWC_NS" ip addr add "$GATEWAY_C_LAN/24" dev "$GLAN_IF"
ip netns exec "$LANC_NS" ip link set lo up
ip netns exec "$LANC_NS" ip link set "$LAN_IF_NETNS" up
ip netns exec "$LANC_NS" ip addr add "$LANC_TARGET/24" dev "$LAN_IF_NETNS"

# region C target HTTPS server
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/lanc.key" -out "$TMP/lanc.crt" \
  -days 1 -subj "/CN=$LANC_TARGET" >/dev/null 2>&1
ip netns exec "$LANC_NS" python3 -u -c '
import http.server, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=b"teleporter-overlay-region-c\n"
        self.send_response(200)
        self.send_header("Content-Type","text/plain")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self,*a): pass
srv=http.server.HTTPServer((sys.argv[3],443),H)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1],sys.argv[2])
srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
print("lanc https ready",flush=True)
srv.serve_forever()
' "$TMP/lanc.crt" "$TMP/lanc.key" "$LANC_TARGET" > "$LANLOG" 2>&1 &
LANPID=$!
for _ in $(seq 1 100); do grep -q 'lanc https ready' "$LANLOG" && break; sleep 0.1; done

# gateway B (host, physical LAN)
${BIN:-} -mode gateway \
  -center-state "$CENTER_STATE" -network "$NETWORK_B" \
  -real-prefix "$REAL_PREFIX" -target-real "$TARGET_REAL" \
  -gateway-ip "$GATEWAY_B_LAN" \
  -lan-if "$LAN_IF" -tun tpovl0 -mtu "$MTU" \
  -relay-listen "/ip4/$CLIENT_GW_IP/udp/$RELAY_PORT/quic-v1" \
  -state-file "$B_STATE" -bindings-file "$B_BINDINGS" -sync-interval 500ms \
  -timeout "${TIMEOUT}s" > "$B_LOG" 2>&1 &
GWPID=$!
for _ in $(seq 1 150); do [ -f "$B_STATE" ] && break; sleep 0.1; done
[ -f "$B_STATE" ] || { echo "gateway B not ready"; cat "$B_LOG"; exit 1; }

# gateway C (netns, isolated LAN with the same real prefix)
ip netns exec "$GWC_NS" ${BIN:-} -mode gateway \
  -center-state "$CENTER_STATE" -network "$NETWORK_C" \
  -real-prefix "$REAL_PREFIX" -target-real "$LANC_TARGET" \
  -gateway-ip "$GATEWAY_C_LAN" \
  -lan-if "$GLAN_IF" -tun tpovl0 -mtu "$MTU" \
  -relay-listen "/ip4/$GWC_IP_ADDR/udp/$RELAY_PORT/quic-v1" \
  -state-file "$C_STATE" -bindings-file "$C_BINDINGS" -sync-interval 500ms \
  -timeout "${TIMEOUT}s" > "$C_LOG" 2>&1 &
GWC_PID=$!
for _ in $(seq 1 150); do [ -f "$C_STATE" ] && break; sleep 0.1; done
[ -f "$C_STATE" ] || { echo "gateway C not ready"; cat "$C_LOG"; exit 1; }

# multi-region client
ip netns exec "$CLIENT_NS" ${BIN:-} -mode multi-client \
  -center-state "$CENTER_STATE" -networks "$NETWORK_B,$NETWORK_C" \
  -ready-file "$CLIENT_READY" -tun tpovl0 -mtu "$MTU" -timeout "${TIMEOUT}s" > "$CLOG" 2>&1 &
CLPID=$!
for _ in $(seq 1 200); do [ -f "$CLIENT_READY" ] && break; sleep 0.1; done
[ -f "$CLIENT_READY" ] || { echo "client not ready"; cat "$CLOG"; echo "== B =="; cat "$B_LOG"; echo "== C =="; cat "$C_LOG"; exit 1; }

read_json() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }
B_TARGET=$(read_json "$B_STATE" target_virtual)
C_TARGET=$(read_json "$C_STATE" target_virtual)
B_PREFIX=$(read_json "$B_STATE" virtual_prefix)
C_PREFIX=$(read_json "$C_STATE" virtual_prefix)
VIP=$(read_json "$CLIENT_READY" virtual_ip)
echo "B: target=$B_TARGET prefix=$B_PREFIX"
echo "C: target=$C_TARGET prefix=$C_PREFIX"
echo "client: vip=$VIP"
[ "$VIP" = "$EXPECTED_VIP" ] || { echo "unexpected VIP $VIP"; exit 1; }
[ "$B_PREFIX" != "$C_PREFIX" ] || { echo "overlapping prefixes not separated"; exit 1; }

wait_binding() {
  local file=$1 vip=$2
  for _ in $(seq 1 120); do
    if [ -f "$file" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if any(c.get("virtual_ip") == sys.argv[2] for c in d.get("clients", [])) else 1)' "$file" "$vip"; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}
wait_binding "$B_BINDINGS" "$VIP" || { echo "gateway B did not sync $VIP"; cat "$B_LOG"; exit 1; }
wait_binding "$C_BINDINGS" "$VIP" || { echo "gateway C did not sync $VIP"; cat "$C_LOG"; exit 1; }

bindings_empty() {
  local file=$1
  [ -f "$file" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if not d.get("clients") else 1)' "$file"
}
wait_sync_empty() {
  local log=$1 start=$2
  for _ in $(seq 1 150); do
    if tail -n +"$((start + 1))" "$log" 2>/dev/null |
      grep -q 'gateway sync: revision=.*clients=0'; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

DENY_B=$(python3 -c "import ipaddress;print(ipaddress.ip_network('$B_PREFIX',strict=False).network_address+81)")
DENY_C=$(python3 -c "import ipaddress;print(ipaddress.ip_network('$C_PREFIX',strict=False).network_address+81)")

ip netns exec "$CLIENT_NS" ping -c 1 -W 5 -I "$VIP" "$B_TARGET" > "$PING_B_FILE" 2>&1; PING_B=$?
ip netns exec "$CLIENT_NS" ping -c 1 -W 5 -I "$VIP" "$C_TARGET" > "$PING_C_FILE" 2>&1; PING_C=$?
ip netns exec "$CLIENT_NS" curl -k -sS --interface "$VIP" --max-time 15 -o "$BODY_B_FILE" -w '%{http_code}\n' "https://$B_TARGET/" > "$CURL_B_FILE" 2>&1; CURL_B=$?
ip netns exec "$CLIENT_NS" curl -k -sS --interface "$VIP" --max-time 15 -o "$BODY_C_FILE" -w '%{http_code}\n' "https://$C_TARGET/" > "$CURL_C_FILE" 2>&1; CURL_C=$?
ip netns exec "$CLIENT_NS" ping -c 1 -W 2 -I "$VIP" "$DENY_B" > "$DENY_B_FILE" 2>&1; DENY_RC_B=$?
ip netns exec "$CLIENT_NS" ping -c 1 -W 2 -I "$VIP" "$DENY_C" > "$DENY_C_FILE" 2>&1; DENY_RC_C=$?
ip netns exec "$CLIENT_NS" ip addr add 10.240.99.99/32 dev lo
ip netns exec "$CLIENT_NS" ping -c 1 -W 2 -I 10.240.99.99 "$B_TARGET" > "$SPOOF_FILE" 2>&1; SPOOF_RC=$?

nft -a list table ip tpovl > "$NFT_B_FILE" 2>&1
ip netns exec "$GWC_NS" nft -a list table ip tpovl > "$NFT_C_FILE" 2>&1
sleep 0.3

# Stop the client without revoking: heartbeats cease, the center sweeper expires
# the VIP after the lease TTL, and both gateways must drop the binding.
B_SYNC_LINES=$(wc -l < "$B_LOG")
C_SYNC_LINES=$(wc -l < "$C_LOG")
LEASE_EXPIRED=0
kill "$CLPID" 2>/dev/null
wait "$CLPID" 2>/dev/null
CLPID=
for _ in $(seq 1 150); do
  if bindings_empty "$B_BINDINGS" && bindings_empty "$C_BINDINGS" &&
     grep -q 'overlay client leases expired' "$CENTER_LOG"; then
    LEASE_EXPIRED=1
    break
  fi
  sleep 0.1
done
SYNC_EMPTY_B=0; wait_sync_empty "$B_LOG" "$B_SYNC_LINES" && SYNC_EMPTY_B=1
SYNC_EMPTY_C=0; wait_sync_empty "$C_LOG" "$C_SYNC_LINES" && SYNC_EMPTY_C=1

echo "== center =="; cat "$CENTER_LOG"
echo "== gateway B =="; cat "$B_LOG"
echo "== gateway C =="; cat "$C_LOG"
echo "== client =="; cat "$CLOG"
echo "== ping B rc=$PING_B =="; cat "$PING_B_FILE"
echo "== ping C rc=$PING_C =="; cat "$PING_C_FILE"
echo "== curl B rc=$CURL_B =="; cat "$CURL_B_FILE"; head -3 "$BODY_B_FILE" 2>/dev/null
echo "== curl C rc=$CURL_C =="; cat "$CURL_C_FILE"; cat "$BODY_C_FILE" 2>/dev/null
echo "== deny B rc=$DENY_RC_B =="; cat "$DENY_B_FILE"
echo "== deny C rc=$DENY_RC_C =="; cat "$DENY_C_FILE"
echo "== spoof rc=$SPOOF_RC =="; cat "$SPOOF_FILE"
echo "== nft B =="; cat "$NFT_B_FILE"
echo "== nft C =="; cat "$NFT_C_FILE"
echo "== lease expiry (expired=$LEASE_EXPIRED sync_empty_b=$SYNC_EMPTY_B sync_empty_c=$SYNC_EMPTY_C) =="

C_MARKER=0
grep -q 'teleporter-overlay-region-c' "$BODY_C_FILE" && C_MARKER=1
DENY_HIT_B=0; grep 'deny-virt-dst' "$NFT_B_FILE" | grep -Eq 'packets [1-9]' && DENY_HIT_B=1
DENY_HIT_C=0; grep 'deny-virt-dst' "$NFT_C_FILE" | grep -Eq 'packets [1-9]' && DENY_HIT_C=1
SPOOF_HIT=0; grep -q 'drop spoofed source' "$B_LOG" && SPOOF_HIT=1
echo "checks: marker=$C_MARKER deny_b=$DENY_HIT_B deny_c=$DENY_HIT_C spoof=$SPOOF_HIT"

cleanup
trap - EXIT
echo "== final state =="
ip netns list
ip link show "$CLIENT_HOST_IF" 2>&1
ip link show "$GWC_HOST_IF" 2>&1
ip link show tpovl0 2>&1
nft list table ip tpovl 2>&1
sysctl net.ipv4.ip_forward
rm -rf "$TMP"

FAIL=0
[ "$PING_B" -ne 0 ] && FAIL=1
[ "$PING_C" -ne 0 ] && FAIL=1
[ "$CURL_B" -ne 0 ] && FAIL=1
[ "$CURL_C" -ne 0 ] && FAIL=1
[ "$C_MARKER" -ne 1 ] && FAIL=1
[ "$DENY_RC_B" -eq 0 ] && FAIL=1
[ "$DENY_RC_C" -eq 0 ] && FAIL=1
[ "$DENY_HIT_B" -ne 1 ] && FAIL=1
[ "$DENY_HIT_C" -ne 1 ] && FAIL=1
[ "$SPOOF_RC" -eq 0 ] && FAIL=1
[ "$SPOOF_HIT" -ne 1 ] && FAIL=1
[ "$LEASE_EXPIRED" -ne 1 ] && FAIL=1
[ "$SYNC_EMPTY_B" -ne 1 ] && FAIL=1
[ "$SYNC_EMPTY_C" -ne 1 ] && FAIL=1
exit "$FAIL"
