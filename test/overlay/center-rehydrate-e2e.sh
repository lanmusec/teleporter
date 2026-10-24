#!/bin/bash
# Center overlay-state rehydrate E2E:
#   center -> gateway_register -> client join -> persist snapshot
#   -> client/center stop -> center restart (same key + snapshot)
#   -> new client joins with the same VIP and gateway mapping.
#
# Requires root and the PoC Linux binaries. The center uses the permissive PoC
# authenticator; this script validates persistence, not production auth.
#
# Example:
#   BIN=/root/tp-e2e-rehydrate/tp-overlay-gateway-poc \
#   CENTER_BIN=/root/tp-e2e-rehydrate/overlay-center-poc \
#   TARGET_REAL=192.168.31.80 GATEWAY_IP=192.168.31.90 LAN_IF=ens160 \
#     test/overlay/center-rehydrate-e2e.sh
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
NS=${NS:-tpclient-rehydrate}
HOST_VETH=${HOST_VETH:-tp-rh0}
CLIENT_VETH=${CLIENT_VETH:-tp-rh1}
VETH_PREFIX=${VETH_PREFIX:-192.168.98}
RELAY_PORT=${RELAY_PORT:-47013}
CENTER_PORT=${CENTER_PORT:-14502}
TIMEOUT=${TIMEOUT:-60}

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

TMP=$(mktemp -d /tmp/tp-overlay-rehydrate.XXXXXX)
CENTER_KEY=$TMP/center.key
CENTER_STATE=$TMP/center.json
CENTER_LOG=$TMP/center.log
OVERLAY_STATE=$TMP/overlay-state.json
GW_STATE=$TMP/gateway.json
GW_BINDINGS=$TMP/gateway-bindings.json
READY1=$TMP/client1.json
READY2=$TMP/client2.json
GLOG=$TMP/gateway.log
CLOG1=$TMP/client1.log
CLOG2=$TMP/client2.log
PING1=$TMP/ping1.txt
PING2=$TMP/ping2.txt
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
rm -f "$CENTER_KEY" "$CENTER_STATE" "$CENTER_LOG" "$OVERLAY_STATE" "$GW_STATE" \
  "$GW_BINDINGS" "$READY1" "$READY2" "$GLOG" "$CLOG1" "$CLOG2" "$PING1" "$PING2"
: > "$CENTER_LOG"

start_center() {
  rm -f "$CENTER_STATE"
  "$CENTER_BIN" -listen "/ip4/0.0.0.0/udp/$CENTER_PORT/quic-v1" \
    -identity-key "$CENTER_KEY" -state-file "$CENTER_STATE" \
    -overlay-state "$OVERLAY_STATE" \
    -networks "$NETWORK" -renew 2s -lease-ttl 20s -sweep-interval 1s \
    >> "$CENTER_LOG" 2>&1 &
  CENTER_PID=$!
  for _ in $(seq 1 200); do [ -f "$CENTER_STATE" ] && return 0; sleep 0.1; done
  return 1
}

start_center || { echo "center did not become ready"; cat "$CENTER_LOG"; exit 1; }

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

start_client() {
  local ready=$1 log=$2
  ip netns exec "$NS" "$BIN" -mode client \
    -center-state "$CENTER_STATE" -network "$NETWORK" \
    -state-file "$GW_STATE" -ready-file "$ready" \
    -tun tpovl0 -mtu "$MTU" -timeout "${TIMEOUT}s" > "$log" 2>&1 &
  CLPID=$!
  for _ in $(seq 1 200); do [ -f "$ready" ] && return 0; sleep 0.1; done
  return 1
}
start_client "$READY1" "$CLOG1" || {
  echo "client1 did not become ready"; cat "$CLOG1"; echo "== gateway =="; cat "$GLOG"; exit 1
}

read_json() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }
TARGET=$(read_json "$GW_STATE" target_virtual)
VIP=$(read_json "$READY1" virtual_ip)
PEER1=$(read_json "$READY1" peer_id)
echo "first client: vip=$VIP peer=$PEER1 target=$TARGET"
[ "$VIP" = "$EXPECTED_VIP" ] || { echo "unexpected VIP $VIP"; exit 1; }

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
wait_peer() {
  local file=$1 vip=$2 peer=$3
  for _ in $(seq 1 150); do
    if [ -f "$file" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if any(c.get("virtual_ip") == sys.argv[2] and c.get("peer_id") == sys.argv[3] for c in d.get("clients", [])) else 1)' "$file" "$vip" "$peer"; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}
wait_binding "$GW_BINDINGS" "$VIP" || { echo "gateway did not sync client1"; cat "$GLOG"; exit 1; }
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$PING1" 2>&1
PING1_RC=$?

# Wait for the periodic saver, then require the snapshot to contain the gateway
# mapping and the live client VIP before restarting.
STATE_PERSISTED=0
for _ in $(seq 1 30); do
  if [ -s "$OVERLAY_STATE" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
vip=sys.argv[2]
has_client=any(c.get("virtual_ip")==vip for c in d.get("clients",[]))
has_gateway=any(g.get("prefixes") for g in d.get("gateways",[]))
sys.exit(0 if has_client and has_gateway else 1)' "$OVERLAY_STATE" "$VIP"; then
    STATE_PERSISTED=1
    break
  fi
  sleep 0.2
done
if [ "$STATE_PERSISTED" -ne 1 ]; then
  echo "overlay snapshot missing client/gateway state"; cat "$OVERLAY_STATE" 2>/dev/null; exit 1
fi

# Stop the client, then the center. The center's final save runs before exit.
kill "$CLPID" 2>/dev/null
wait "$CLPID" 2>/dev/null
CLPID=
for _ in $(seq 1 50); do
  ip netns exec "$NS" ip link show tpovl0 >/dev/null 2>&1 || break
  sleep 0.1
done
kill "$CENTER_PID" 2>/dev/null
wait "$CENTER_PID" 2>/dev/null
CENTER_PID=
sleep 0.5

start_center || { echo "center restart failed"; cat "$CENTER_LOG"; exit 1; }
RESTORED=0
for _ in $(seq 1 50); do
  if grep -q 'overlay state restored' "$CENTER_LOG"; then RESTORED=1; break; fi
  sleep 0.1
done
if [ "$RESTORED" -ne 1 ]; then
  echo "center did not log state restore"; cat "$CENTER_LOG"; exit 1
fi

start_client "$READY2" "$CLOG2" || {
  echo "client2 did not become ready"; cat "$CLOG2"; echo "== center =="; cat "$CENTER_LOG"; exit 1
}
VIP2=$(read_json "$READY2" virtual_ip)
PEER2=$(read_json "$READY2" peer_id)
TARGET2=$(read_json "$GW_STATE" target_virtual)
echo "second client: vip=$VIP2 peer=$PEER2 target=$TARGET2"
VIP_STABLE=0
[ "$VIP2" = "$VIP" ] && VIP_STABLE=1
PEER_CHANGED=0
[ "$PEER2" != "$PEER1" ] && PEER_CHANGED=1
REBOUND=0
wait_peer "$GW_BINDINGS" "$VIP2" "$PEER2" && REBOUND=1
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP2" "$TARGET2" > "$PING2" 2>&1
PING2_RC=$?

echo "== center =="; cat "$CENTER_LOG"
echo "== gateway =="; cat "$GLOG"
echo "== first client =="; cat "$CLOG1"
echo "== second client =="; cat "$CLOG2"
echo "== first ping (rc=$PING1_RC) =="; cat "$PING1"
echo "== second ping (rc=$PING2_RC) =="; cat "$PING2"
echo "== rehydrate (persisted=$STATE_PERSISTED restored=$RESTORED vip_stable=$VIP_STABLE peer_changed=$PEER_CHANGED rebound=$REBOUND vip=$VIP target=$TARGET2) =="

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
[ "$PING1_RC" -ne 0 ] && FAIL=1
[ "$PING2_RC" -ne 0 ] && FAIL=1
[ "$STATE_PERSISTED" -ne 1 ] && FAIL=1
[ "$RESTORED" -ne 1 ] && FAIL=1
[ "$VIP_STABLE" -ne 1 ] && FAIL=1
[ "$PEER_CHANGED" -ne 1 ] && FAIL=1
[ "$REBOUND" -ne 1 ] && FAIL=1
[ "$TARGET2" != "$TARGET" ] && FAIL=1
exit "$FAIL"
