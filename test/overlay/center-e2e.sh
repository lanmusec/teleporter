#!/bin/bash
# Center-driven L3 overlay single-region E2E:
#   overlay-center-poc -> gateway (gateway_register) -> client (join)
#   client TUN -> relay -> gateway TUN -> DNAT/SNAT -> LAN target
#
# Requires root and a Linux host with iproute2, nftables, ping, curl, python3.
# The center binary is the PoC with permissive authentication; do not expose it.
#
# Example:
#   BIN=/root/tp-overlay-gateway-poc \
#   CENTER_BIN=/root/overlay-center-poc \
#   TARGET_REAL=192.168.31.80 GATEWAY_IP=192.168.31.90 LAN_IF=ens160 \
#     test/overlay/center-e2e.sh
set +e

BIN=${BIN:-}
CENTER_BIN=${CENTER_BIN:-}
LAN_IF=${LAN_IF:-ens160}
GATEWAY_IP=${GATEWAY_IP:-192.168.31.90}
TARGET_REAL=${TARGET_REAL:-192.168.31.80}
REAL_PREFIX=${REAL_PREFIX:-192.168.31.0/24}
NETWORK=${NETWORK:-100}
EXPECTED_VIP=${EXPECTED_VIP:-10.240.0.1}
MTU=${MTU:-1350}
NS=${NS:-tpclient-center}
HOST_VETH=${HOST_VETH:-tp-gw0}
CLIENT_VETH=${CLIENT_VETH:-tp-cl0}
VETH_PREFIX=${VETH_PREFIX:-192.168.99}
RELAY_PORT=${RELAY_PORT:-47011}
CENTER_PORT=${CENTER_PORT:-14501}
TIMEOUT=${TIMEOUT:-60}
SPOOF_IP=${SPOOF_IP:-10.240.99.99}
ADMIN_ACL=${ADMIN_ACL:-1}
ADMIN_SRC=${ADMIN_SRC:-$EXPECTED_VIP/32}
ADMIN_DST=${ADMIN_DST:-10.241.0.80/32}

if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
  echo "BIN must point to the overlay-gateway-poc binary" >&2
  exit 2
fi
if [ -z "$CENTER_BIN" ] || [ ! -x "$CENTER_BIN" ]; then
  echo "CENTER_BIN must point to the overlay-center-poc binary" >&2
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

TMP=$(mktemp -d /tmp/tp-overlay-center-e2e.XXXXXX)
CENTER_STATE=$TMP/center.json
CENTER_KEY=$TMP/center.key
CENTER_LOG=$TMP/center.log
CENTER_ACL=$TMP/center-acl.json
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
PORT_DENY=$TMP/port-deny.txt
PORT_DEFAULT=$TMP/port-default.txt
NFT=$TMP/nft.txt
NFT_ACL=$TMP/nft-acl.txt
CENTER_PID=
GWPID=
CLPID=

cleanup() {
  set +e
  [ -n "$CLPID" ] && kill "$CLPID" 2>/dev/null
  [ -n "$GWPID" ] && kill "$GWPID" 2>/dev/null
  [ -n "$CENTER_PID" ] && kill "$CENTER_PID" 2>/dev/null
  sleep 0.7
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
rm -f "$CENTER_STATE" "$GW_STATE" "$GW_BINDINGS" "$CLIENT_READY" "$CENTER_LOG" "$GLOG" "$CLOG"
rm -f "$PING" "$PING2" "$CURL" "$BODY" "$DENY" "$SPOOF" "$PAUSED_PING" "$REJOIN_PING" "$REVOKED_PING" "$PORT_DENY" "$PORT_DEFAULT" "$NFT" "$NFT_ACL" "$CENTER_ACL"

# Administrator ACL: the target is reachable only for TCP/443 and ICMP from
# this client; TCP/22 is explicitly denied and other ports fall to the default
# drop. The center suppresses its any/any target allow for this destination.
CENTER_ACL_FLAG=()
if [ "$ADMIN_ACL" = "1" ]; then
  cat > "$CENTER_ACL" <<EOF
[
  {"network_uid": $NETWORK, "src_prefix": "$ADMIN_SRC", "dest_prefix": "$ADMIN_DST",
   "protocol": "tcp", "ports": "443", "action": "allow", "enabled": true},
  {"network_uid": $NETWORK, "src_prefix": "$ADMIN_SRC", "dest_prefix": "$ADMIN_DST",
   "protocol": "icmp", "action": "allow", "enabled": true},
  {"network_uid": $NETWORK, "src_prefix": "$ADMIN_SRC", "dest_prefix": "$ADMIN_DST",
   "protocol": "tcp", "ports": "22", "action": "deny", "enabled": true}
]
EOF
  CENTER_ACL_FLAG=(-acl-file "$CENTER_ACL")
fi
echo "admin_acl=$ADMIN_ACL src=$ADMIN_SRC dst=$ADMIN_DST"

# Short lease so the E2E proves that client heartbeats keep the binding alive
# and that revocation removes it on the next gateway sync.
"$CENTER_BIN" -listen "/ip4/0.0.0.0/udp/$CENTER_PORT/quic-v1" \
  -identity-key "$CENTER_KEY" -state-file "$CENTER_STATE" \
  -networks "$NETWORK" "${CENTER_ACL_FLAG[@]}" \
  -renew 2s -lease-ttl 6s -sweep-interval 1s > "$CENTER_LOG" 2>&1 &
CENTER_PID=$!
for _ in $(seq 1 100); do [ -f "$CENTER_STATE" ] && break; sleep 0.1; done
if [ ! -f "$CENTER_STATE" ]; then
  echo "center did not become ready"; cat "$CENTER_LOG"; exit 1
fi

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
  -center-state "$CENTER_STATE" -network "$NETWORK" \
  -real-prefix "$REAL_PREFIX" -target-real "$TARGET_REAL" \
  -gateway-ip "$GATEWAY_IP" \
  -lan-if "$LAN_IF" -tun tpovl0 -mtu "$MTU" \
  -relay-listen "/ip4/$VETH_PREFIX.1/udp/$RELAY_PORT/quic-v1" \
  -state-file "$GW_STATE" -bindings-file "$GW_BINDINGS" -sync-interval 500ms \
  -timeout "${TIMEOUT}s" > "$GLOG" 2>&1 &
GWPID=$!
for _ in $(seq 1 150); do [ -f "$GW_STATE" ] && break; sleep 0.1; done
if [ ! -f "$GW_STATE" ]; then
  echo "gateway did not become ready"; cat "$GLOG"; exit 1
fi

ip netns exec "$NS" "$BIN" -mode client \
  -center-state "$CENTER_STATE" -network "$NETWORK" \
  -state-file "$GW_STATE" -ready-file "$CLIENT_READY" \
  -tun tpovl0 -mtu "$MTU" -timeout "${TIMEOUT}s" > "$CLOG" 2>&1 &
CLPID=$!
for _ in $(seq 1 200); do [ -f "$CLIENT_READY" ] && break; sleep 0.1; done
if [ ! -f "$CLIENT_READY" ]; then
  echo "client did not become ready"; cat "$CLOG"; echo "== gateway =="; cat "$GLOG"; exit 1
fi

TARGET=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["target_virtual"])' "$GW_STATE")
VIP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT_READY")
PREFIX=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["routes"][0])' "$CLIENT_READY")
DENY_TARGET=$(python3 -c "import ipaddress;print(ipaddress.ip_network('$PREFIX',strict=False).network_address + 81)")

echo "center target=$TARGET vip=$VIP prefix=$PREFIX deny=$DENY_TARGET"
if [ "$VIP" != "$EXPECTED_VIP" ]; then
  echo "center assigned virtual IP $VIP, expected $EXPECTED_VIP" >&2
  exit 1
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
wait_binding "$GW_BINDINGS" "$VIP" || {
  echo "gateway did not sync client binding $VIP" >&2
  cat "$GLOG" >&2
  exit 1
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

# Lease expiry + automatic re-join: pause heartbeats (SIGUSR2), wait for the
# center sweeper/gateway sync to drop the binding, verify traffic fails, then
# resume. The client gets CODE_LEASE_EXPIRED, re-joins and keeps the same VIP.
kill -USR2 "$CLPID"
PAUSED=0
for _ in $(seq 1 100); do
  if grep -q 'client heartbeat paused=true' "$CLOG"; then PAUSED=1; break; fi
  sleep 0.1
done
EXPIRE_DROP=0
wait_no_binding "$GW_BINDINGS" && EXPIRE_DROP=1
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

# ACL L4 dimensions: TCP/22 has an explicit deny rule, TCP/4443 is outside the
# port allowlist and must hit the acl-default drop. Both SYNs are expected to
# time out; the nft counters below prove the ACL, not a closed target port.
ip netns exec "$NS" timeout 2 bash -c "exec 3<>/dev/tcp/$TARGET/22" > "$PORT_DENY" 2>&1
PORT_DENY_RC=$?
ip netns exec "$NS" timeout 2 bash -c "exec 3<>/dev/tcp/$TARGET/4443" > "$PORT_DEFAULT" 2>&1
PORT_DEFAULT_RC=$?
sleep 0.2
nft -a list table ip tpovl > "$NFT_ACL" 2>&1

# Revoke the test device while the client is still running. The client keeps
# heartbeating, but the center must reject it and the gateway must drop the
# binding on the next sync.
REVOKE_SEEN=0
BINDING_DROPPED=0
kill -USR1 "$CENTER_PID"
for _ in $(seq 1 100); do
  if grep -q 'overlay device revoked' "$CENTER_LOG"; then REVOKE_SEEN=1; break; fi
  sleep 0.1
done
wait_no_binding "$GW_BINDINGS" && BINDING_DROPPED=1
ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" > "$REVOKED_PING" 2>&1
REVOKED_RC=$?
REVOKED_DROP=0
grep -q 'gateway drop: no client binding' "$GLOG" && REVOKED_DROP=1

nft -a list table ip tpovl > "$NFT" 2>&1
sleep 0.3
REJOIN_COUNT=$(grep -c 'client re-joined' "$CLOG")

echo "== center =="; cat "$CENTER_LOG"
echo "== gateway =="; cat "$GLOG"
echo "== client =="; cat "$CLOG"
echo "== ping (rc=$PING_RC) =="; cat "$PING"
echo "== curl (rc=$CURL_RC) =="; cat "$CURL"; echo "== body head =="; head -5 "$BODY" 2>/dev/null
echo "== denied $DENY_TARGET (rc=$DENY_RC) =="; cat "$DENY"
echo "== spoofed $SPOOF_IP (rc=$SPOOF_RC) =="; cat "$SPOOF"
echo "== reconnect (seen=$RECONNECT, ping_rc=$PING2_RC) =="; cat "$PING2"
echo "== lease rejoin (paused=$PAUSED expired=$EXPIRE_DROP paused_ping_rc=$PAUSED_PING_RC rejoin=$REJOINED rebound=$REBOUND ping_rc=$REJOIN_PING_RC count=$REJOIN_COUNT) =="
cat "$PAUSED_PING"; cat "$REJOIN_PING"
echo "== ACL probes (deny_rc=$PORT_DENY_RC default_rc=$PORT_DEFAULT_RC) =="
grep -E 'acl-(allow|deny|default)' "$NFT_ACL"
echo "== revoke (seen=$REVOKE_SEEN dropped=$BINDING_DROPPED drop_log=$REVOKED_DROP ping_rc=$REVOKED_RC) =="; cat "$REVOKED_PING"
echo "== nft =="; cat "$NFT"

DENY_HIT=0
if grep 'deny-virt-dst' "$NFT" | grep -Eq 'packets [1-9]'; then DENY_HIT=1; fi
ACL_DENY_HIT=0
if grep 'acl-deny' "$NFT_ACL" | grep -Eq 'packets [1-9]'; then ACL_DENY_HIT=1; fi
ACL_DEFAULT_HIT=0
if grep 'acl-default' "$NFT_ACL" | grep -Eq 'packets [1-9]'; then ACL_DEFAULT_HIT=1; fi
SPOOF_HIT=0
if grep -q 'drop spoofed source' "$GLOG"; then SPOOF_HIT=1; fi
echo "== negative checks: deny_hit=$DENY_HIT acl_deny=$ACL_DENY_HIT acl_default=$ACL_DEFAULT_HIT spoof_hit=$SPOOF_HIT =="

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
[ "$PAUSED" -ne 1 ] && FAIL=1
[ "$EXPIRE_DROP" -ne 1 ] && FAIL=1
[ "$PAUSED_PING_RC" -eq 0 ] && FAIL=1
[ "$REJOINED" -ne 1 ] && FAIL=1
[ "$REBOUND" -ne 1 ] && FAIL=1
[ "$REJOIN_PING_RC" -ne 0 ] && FAIL=1
[ "$REJOIN_COUNT" -ne 1 ] && FAIL=1
[ "$DENY_HIT" -ne 1 ] && FAIL=1
[ "$ACL_DENY_HIT" -ne 1 ] && FAIL=1
[ "$ACL_DEFAULT_HIT" -ne 1 ] && FAIL=1
[ "$SPOOF_HIT" -ne 1 ] && FAIL=1
[ "$RECONNECT" -ne 1 ] && FAIL=1
[ "$PING2_RC" -ne 0 ] && FAIL=1
[ "$REVOKE_SEEN" -ne 1 ] && FAIL=1
[ "$BINDING_DROPPED" -ne 1 ] && FAIL=1
[ "$REVOKED_DROP" -ne 1 ] && FAIL=1
[ "$REVOKED_RC" -eq 0 ] && FAIL=1
exit "$FAIL"
