#!/bin/bash
# Real tcenter-driven L3 overlay E2E:
#   tcenter (DeviceAuth enrollment + registry Node auth)
#     -> gateway enrolls with a network token (registry protocol)
#     -> client enrolls with username/password (ClientID) and signs overlay join/heartbeat
#     -> client TUN -> relay -> gateway TUN -> DNAT/SNAT -> LAN target
#
# Requires root, TCENTER_BIN, BIN, and TP_CENTER_PASS (admin password; never
# commit a password). The tcenter uses its in-memory store.
#
# Example:
#   BIN=/root/tp-e2e-real/tp-overlay-gateway-poc \
#   TCENTER_BIN=/root/tp-e2e-real/tcenter TP_CENTER_PASS=... \
#   TARGET_REAL=192.168.31.80 GATEWAY_IP=192.168.31.90 LAN_IF=ens160 \
#     test/overlay/real-center-e2e.sh
set +e

BIN=${BIN:-}
TCENTER_BIN=${TCENTER_BIN:-}
LAN_IF=${LAN_IF:-ens160}
GATEWAY_IP=${GATEWAY_IP:-192.168.31.90}
TARGET_REAL=${TARGET_REAL:-192.168.31.80}
REAL_PREFIX=${REAL_PREFIX:-192.168.31.0/24}
ADMIN_USER=${ADMIN_USER:-admin}
NETWORK_ID=${NETWORK_ID:-tp-overlay-e2e}
EXPECTED_VIP=${EXPECTED_VIP:-10.240.0.1}
MTU=${MTU:-1350}
NS=${NS:-tpclient-real}
HOST_VETH=${HOST_VETH:-tp-gw0}
CLIENT_VETH=${CLIENT_VETH:-tp-cl0}
VETH_PREFIX=${VETH_PREFIX:-192.168.99}
RELAY_PORT=${RELAY_PORT:-47011}
CENTER_PORT=${CENTER_PORT:-14501}
HTTP_PORT=${HTTP_PORT:-18090}
GW_P2P_PORT=${GW_P2P_PORT:-45001}
TIMEOUT=${TIMEOUT:-60}
SPOOF_IP=${SPOOF_IP:-10.240.99.99}

if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
  echo "BIN must point to the overlay-gateway-poc binary" >&2
  exit 2
fi
if [ -z "$TCENTER_BIN" ] || [ ! -x "$TCENTER_BIN" ]; then
  echo "TCENTER_BIN must point to the tcenter binary" >&2
  exit 2
fi
if [ -z "$TP_CENTER_PASS" ]; then
  echo "TP_CENTER_PASS must be set (admin password; test only)" >&2
  exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "must run as root" >&2
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 2
fi

TMP=$(mktemp -d /tmp/tp-overlay-real-e2e.XXXXXX)
CONFIG=$TMP/tcenter.yaml
CENTER_LOG=$TMP/tcenter.log
CENTER_STATE=$TMP/center.json
HEALTH=$TMP/health.json
COOKIE=$TMP/cookies.txt
LOGIN=$TMP/login.json
NETWORK_JSON=$TMP/network.json
TOKEN_JSON=$TMP/token.json
REVOKE_JSON=$TMP/revoke.json
GW_STATE=$TMP/gateway.json
GW_BINDINGS=$TMP/gateway-bindings.json
CLIENT_READY=$TMP/client.json
GLOG=$TMP/gateway.log
CLOG=$TMP/client.log
PING=$TMP/ping.txt
PING2=$TMP/ping2.txt
CURL=$TMP/curl.txt
BODY=$TMP/curl-body.txt
DENY=$TMP/deny.txt
SPOOF=$TMP/spoof.txt
PAUSED_PING=$TMP/paused-ping.txt
REJOIN_PING=$TMP/rejoin-ping.txt
REVOKED_PING=$TMP/revoked-ping.txt
NFT=$TMP/nft.txt
CENTER_PID=
GWPID=
CLPID=

cleanup() {
  set +e
  [ -n "$CLPID" ] && kill "$CLPID" 2>/dev/null
  [ -n "$GWPID" ] && kill "$GWPID" 2>/dev/null
  [ -n "$CENTER_PID" ] && kill "$CENTER_PID" 2>/dev/null
  sleep 0.8
  [ -n "$CLPID" ] && kill -9 "$CLPID" 2>/dev/null
  [ -n "$GWPID" ] && kill -9 "$GWPID" 2>/dev/null
  [ -n "$CENTER_PID" ] && kill -9 "$CENTER_PID" 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  ip link del "$HOST_VETH" 2>/dev/null
  nft delete table ip tpovl 2>/dev/null
  ip route del 10.240.0.0/16 dev tpovl0 2>/dev/null
  ip link del tpovl0 2>/dev/null
  sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1
}
trap cleanup EXIT

cleanup
rm -f "$CONFIG" "$CENTER_LOG" "$CENTER_STATE" "$HEALTH" "$COOKIE" "$LOGIN" \
  "$NETWORK_JSON" "$TOKEN_JSON" "$REVOKE_JSON" "$GW_STATE" "$GW_BINDINGS" \
  "$CLIENT_READY" "$GLOG" "$CLOG" "$PING" "$PING2" "$CURL" "$BODY" "$DENY" \
  "$SPOOF" "$PAUSED_PING" "$REJOIN_PING" "$REVOKED_PING" "$NFT"

cat > "$CONFIG" <<EOF
tcenter:
  listen: [/ip4/0.0.0.0/udp/$CENTER_PORT/quic-v1]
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
  admin_user: $ADMIN_USER
  admin_password: "$TP_CENTER_PASS"
  log:
    level: info
EOF

"$TCENTER_BIN" -c "$CONFIG" > "$CENTER_LOG" 2>&1 &
CENTER_PID=$!
ADMIN_BASE="http://127.0.0.1:$HTTP_PORT"
READY=0
for _ in $(seq 1 200); do
  if curl -fsS "$ADMIN_BASE/v1/healthz" > "$HEALTH" 2>/dev/null; then READY=1; break; fi
  sleep 0.1
done
if [ "$READY" -ne 1 ]; then
  echo "tcenter did not become ready"; cat "$CENTER_LOG"; exit 1
fi
PEER_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$HEALTH")
cat > "$CENTER_STATE" <<EOF
{"peer_id":"$PEER_ID","addrs":["/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1"]}
EOF

LOGIN_BODY=$(python3 -c 'import json,sys;print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' \
  "$ADMIN_USER" "$TP_CENTER_PASS")
LOGIN_CODE=$(curl -sS -o "$LOGIN" -w '%{http_code}' -c "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "$LOGIN_BODY" "$ADMIN_BASE/v1/auth/local/login")
if [ "$LOGIN_CODE" != "200" ]; then
  echo "admin login failed: $LOGIN_CODE"; cat "$LOGIN"; exit 1
fi

NETWORK_BODY=$(python3 -c 'import json,sys;print(json.dumps({"id":sys.argv[1],"name":"Overlay E2E"}))' "$NETWORK_ID")
NETWORK_CODE=$(curl -sS -o "$NETWORK_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "$NETWORK_BODY" "$ADMIN_BASE/v1/networks")
if [ "$NETWORK_CODE" != "200" ]; then
  echo "network create failed: $NETWORK_CODE"; cat "$NETWORK_JSON"; exit 1
fi
TOKEN_BODY=$(python3 -c 'import json,sys;print(json.dumps({"network":sys.argv[1],"ttl_sec":300,"uses":2}))' "$NETWORK_ID")
TOKEN_CODE=$(curl -sS -o "$TOKEN_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "$TOKEN_BODY" "$ADMIN_BASE/v1/tokens")
if [ "$TOKEN_CODE" != "200" ]; then
  echo "token create failed: $TOKEN_CODE"; cat "$TOKEN_JSON"; exit 1
fi
ENROLL_TOKEN=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["plaintext"])' "$TOKEN_JSON")
echo "tcenter ready peer=$PEER_ID network=$NETWORK_ID"

ip netns add "$NS" || { echo "ip netns add failed"; exit 1; }
ip link add "$HOST_VETH" type veth peer name "$CLIENT_VETH" || { echo "veth add failed"; exit 1; }
ip link set "$CLIENT_VETH" netns "$NS"
ip addr add "$VETH_PREFIX.1/24" dev "$HOST_VETH"
ip link set "$HOST_VETH" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip link set "$CLIENT_VETH" up
ip netns exec "$NS" ip addr add "$VETH_PREFIX.2/24" dev "$CLIENT_VETH"
ip netns exec "$NS" ip route add default via "$VETH_PREFIX.1" dev "$CLIENT_VETH"

"$BIN" -mode gateway \
  -center-state "$CENTER_STATE" \
  -real-prefix "$REAL_PREFIX" -target-real "$TARGET_REAL" \
  -gateway-ip "$GATEWAY_IP" \
  -lan-if "$LAN_IF" -tun tpovl0 -mtu "$MTU" \
  -relay-listen "/ip4/$VETH_PREFIX.1/udp/$RELAY_PORT/quic-v1" \
  -gateway-listen "/ip4/0.0.0.0/udp/$GW_P2P_PORT/quic-v1" \
  -enroll-token "$ENROLL_TOKEN" \
  -state-file "$GW_STATE" -bindings-file "$GW_BINDINGS" -sync-interval 500ms \
  -timeout "${TIMEOUT}s" > "$GLOG" 2>&1 &
GWPID=$!
for _ in $(seq 1 200); do [ -f "$GW_STATE" ] && break; sleep 0.1; done
if [ ! -f "$GW_STATE" ]; then
  echo "gateway did not become ready"; cat "$GLOG"; echo "== center =="; cat "$CENTER_LOG"; exit 1
fi

ip netns exec "$NS" "$BIN" -mode client \
  -center-state "$CENTER_STATE" \
  -enroll-user "$ADMIN_USER" -enroll-password "$TP_CENTER_PASS" \
  -enroll-device "overlay-e2e-client" \
  -state-file "$GW_STATE" -ready-file "$CLIENT_READY" \
  -tun tpovl0 -mtu "$MTU" -timeout "${TIMEOUT}s" > "$CLOG" 2>&1 &
CLPID=$!
for _ in $(seq 1 200); do [ -f "$CLIENT_READY" ] && break; sleep 0.1; done
if [ ! -f "$CLIENT_READY" ]; then
  echo "client did not become ready"; cat "$CLOG"; echo "== gateway =="; cat "$GLOG"; echo "== center =="; cat "$CENTER_LOG"; exit 1
fi

TARGET=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["target_virtual"])' "$GW_STATE")
VIP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT_READY")
PREFIX=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["routes"][0])' "$CLIENT_READY")
DENY_TARGET=$(python3 -c "import ipaddress;print(ipaddress.ip_network('$PREFIX',strict=False).network_address + 81)")
DEVICE_ID=$(sed -n 's/.*client enrolled: device_id=\([0-9][0-9]*\).*/\1/p' "$CLOG" | head -1)
NETWORK_UID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("network"))' "$GW_STATE")
echo "center network_uid=$NETWORK_UID target=$TARGET vip=$VIP prefix=$PREFIX deny=$DENY_TARGET device_id=$DEVICE_ID"
if [ "$VIP" != "$EXPECTED_VIP" ]; then
  echo "center assigned virtual IP $VIP, expected $EXPECTED_VIP" >&2
  exit 1
fi
if [ -z "$DEVICE_ID" ]; then
  echo "client enrollment device id missing"; cat "$CLOG"; exit 1
fi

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
wait_no_binding() {
  local file=$1
  for _ in $(seq 1 120); do
    if [ -f "$file" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if not d.get("clients") else 1)' "$file"; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}
wait_binding "$GW_BINDINGS" "$VIP" || {
  echo "gateway did not sync client binding $VIP" >&2; cat "$GLOG" >&2; exit 1
}

ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$PING" 2>&1
PING_RC=$?
ip netns exec "$NS" curl -k -sS --interface "$VIP" --max-time 15 \
  -o "$BODY" -w 'http_code=%{http_code} time=%{time_total}\n' \
  "https://$TARGET/" > "$CURL" 2>&1
CURL_RC=$?
ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$DENY_TARGET" > "$DENY" 2>&1
DENY_RC=$?
ip netns exec "$NS" ip addr add "$SPOOF_IP/32" dev lo
ip netns exec "$NS" ping -c 1 -W 2 -I "$SPOOF_IP" "$TARGET" > "$SPOOF" 2>&1
SPOOF_RC=$?

kill -USR1 "$CLPID"
RECONNECT=0
for _ in $(seq 1 100); do
  if grep -q 'client stream ready #2' "$CLOG"; then RECONNECT=1; break; fi
  sleep 0.1
done
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$PING2" 2>&1
PING2_RC=$?

# Real-center lease sweeper + signed re-join: pause heartbeats, wait for the
# TTL expiry and gateway unbind, verify traffic fails, then resume and verify
# the client re-joins with its DeviceAuth and keeps the same VIP.
kill -USR2 "$CLPID"
PAUSED=0
for _ in $(seq 1 100); do
  if grep -q 'client heartbeat paused=true' "$CLOG"; then PAUSED=1; break; fi
  sleep 0.1
done
EXPIRE_DROP=0
wait_no_binding "$GW_BINDINGS" && EXPIRE_DROP=1
LEASE_SWEPT=0
grep -q 'overlay client leases expired' "$CENTER_LOG" && LEASE_SWEPT=1
ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" > "$PAUSED_PING" 2>&1
PAUSED_PING_RC=$?
kill -USR2 "$CLPID"
REJOINED=0
for _ in $(seq 1 150); do
  if grep -q 'client re-joined' "$CLOG"; then REJOINED=1; break; fi
  sleep 0.1
done
REBOUND=0
wait_binding "$GW_BINDINGS" "$VIP" && REBOUND=1
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$REJOIN_PING" 2>&1
REJOIN_PING_RC=$?

# Admin revoke via the real tcenter HTTP API; the overlay binding must be
# released immediately and the client's signed heartbeat must be rejected.
REVOKE_CODE=$(curl -sS -o "$REVOKE_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -X DELETE "$ADMIN_BASE/v1/devices/$DEVICE_ID")
REVOKE_SEEN=0
if [ "$REVOKE_CODE" = "200" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if d.get("overlay_released") else 1)' "$REVOKE_JSON"; then
  REVOKE_SEEN=1
fi
BINDING_DROPPED=0
wait_no_binding "$GW_BINDINGS" && BINDING_DROPPED=1
ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" > "$REVOKED_PING" 2>&1
REVOKED_RC=$?
REVOKED_DROP=0
grep -q 'gateway drop: no client binding' "$GLOG" && REVOKED_DROP=1
DEVICE_REVOKED_LOG=0
for _ in $(seq 1 50); do
  if grep -q 'CODE_DEVICE_REVOKED' "$CLOG"; then DEVICE_REVOKED_LOG=1; break; fi
  sleep 0.1
done
HEARTBEAT_OK=0
grep -q 'client heartbeat ok' "$CLOG" && HEARTBEAT_OK=1
REJOIN_COUNT=$(grep -c 'client re-joined' "$CLOG")

nft -a list table ip tpovl > "$NFT" 2>&1
sleep 0.3

echo "== center =="; cat "$CENTER_LOG"
echo "== gateway =="; cat "$GLOG"
echo "== client =="; cat "$CLOG"
echo "== ping (rc=$PING_RC) =="; cat "$PING"
echo "== curl (rc=$CURL_RC) =="; cat "$CURL"; head -5 "$BODY" 2>/dev/null
echo "== denied $DENY_TARGET (rc=$DENY_RC) =="; cat "$DENY"
echo "== spoofed $SPOOF_IP (rc=$SPOOF_RC) =="; cat "$SPOOF"
echo "== reconnect (seen=$RECONNECT, ping_rc=$PING2_RC) =="; cat "$PING2"
echo "== lease rejoin (paused=$PAUSED expired=$EXPIRE_DROP swept=$LEASE_SWEPT paused_ping_rc=$PAUSED_PING_RC rejoin=$REJOINED rebound=$REBOUND ping_rc=$REJOIN_PING_RC) =="
cat "$PAUSED_PING"; cat "$REJOIN_PING"
echo "== revoke (code=$REVOKE_CODE released=$REVOKE_SEEN dropped=$BINDING_DROPPED drop_log=$REVOKED_DROP revoked_log=$DEVICE_REVOKED_LOG heartbeat_ok=$HEARTBEAT_OK rejoin=$REJOIN_COUNT ping_rc=$REVOKED_RC) =="
cat "$REVOKED_PING"
echo "== nft =="; cat "$NFT"

DENY_HIT=0
if grep 'deny-virt-dst' "$NFT" | grep -Eq 'packets [1-9]'; then DENY_HIT=1; fi
SPOOF_HIT=0
if grep -q 'drop spoofed source' "$GLOG"; then SPOOF_HIT=1; fi
echo "== negative checks: deny_hit=$DENY_HIT spoof_hit=$SPOOF_HIT =="

cleanup
trap - EXIT
echo "== final state =="
ip netns list
ip link show "$HOST_VETH" 2>&1
ip link show tpovl0 2>&1
nft list table ip tpovl 2>&1
sysctl net.ipv4.ip_forward
rm -rf "$TMP"

FAIL=0
[ "$PING_RC" -ne 0 ] && FAIL=1
[ "$CURL_RC" -ne 0 ] && FAIL=1
[ "$DENY_RC" -eq 0 ] && FAIL=1
[ "$SPOOF_RC" -eq 0 ] && FAIL=1
[ "$DENY_HIT" -ne 1 ] && FAIL=1
[ "$SPOOF_HIT" -ne 1 ] && FAIL=1
[ "$RECONNECT" -ne 1 ] && FAIL=1
[ "$PING2_RC" -ne 0 ] && FAIL=1
[ "$PAUSED" -ne 1 ] && FAIL=1
[ "$EXPIRE_DROP" -ne 1 ] && FAIL=1
[ "$LEASE_SWEPT" -ne 1 ] && FAIL=1
[ "$PAUSED_PING_RC" -eq 0 ] && FAIL=1
[ "$REJOINED" -ne 1 ] && FAIL=1
[ "$REBOUND" -ne 1 ] && FAIL=1
[ "$REJOIN_PING_RC" -ne 0 ] && FAIL=1
[ "$REVOKE_SEEN" -ne 1 ] && FAIL=1
[ "$BINDING_DROPPED" -ne 1 ] && FAIL=1
[ "$REVOKED_DROP" -ne 1 ] && FAIL=1
[ "$DEVICE_REVOKED_LOG" -ne 1 ] && FAIL=1
[ "$HEARTBEAT_OK" -ne 1 ] && FAIL=1
[ "$REJOIN_COUNT" -ne 1 ] && FAIL=1
[ "$REVOKED_RC" -eq 0 ] && FAIL=1
exit "$FAIL"
