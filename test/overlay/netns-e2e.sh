#!/bin/bash
# L3 overlay netns E2E: client TUN -> relay -> gateway TUN -> DNAT/SNAT -> LAN.
#
# Requires root and a Linux host with iproute2, nftables, ping and curl.
# The gateway host must be able to reach TARGET_REAL over LAN_IF.
#
# Example:
#   BIN=/root/tp-overlay-gateway-poc \
#   TARGET_REAL=192.168.31.80 TARGET_VIRTUAL=10.241.2.80 \
#   GATEWAY_IP=192.168.31.90 LAN_IF=ens160 \
#     test/overlay/netns-e2e.sh
#
# Optional UDP echo target (start an echo server on UDP_REAL:UDP_PORT first):
#   UDP_TEST=1 UDP_REAL=192.168.31.223 ... test/overlay/netns-e2e.sh
set +e

BIN=${BIN:-}
LAN_IF=${LAN_IF:-ens160}
GATEWAY_IP=${GATEWAY_IP:-192.168.31.90}
TARGET_REAL=${TARGET_REAL:-192.168.31.80}
TARGET_VIRTUAL=${TARGET_VIRTUAL:-10.241.2.80}
CLIENT_IP=${CLIENT_IP:-10.240.5.7}
TUN=${TUN:-tpovl0}
MTU=${MTU:-1350}
NS=${NS:-tpclient-e2e}
HOST_VETH=${HOST_VETH:-tp-gw0}
CLIENT_VETH=${CLIENT_VETH:-tp-cl0}
VETH_PREFIX=${VETH_PREFIX:-192.168.99}
RELAY_PORT=${RELAY_PORT:-47011}
TIMEOUT=${TIMEOUT:-45}
SKIP_CURL=${SKIP_CURL:-0}
DENY_TARGET=${DENY_TARGET:-10.241.2.81}
SPOOF_IP=${SPOOF_IP:-10.240.99.99}
UDP_TEST=${UDP_TEST:-0}
UDP_REAL=${UDP_REAL:-}
UDP_VIRTUAL=${UDP_VIRTUAL:-10.241.2.90}
UDP_PORT=${UDP_PORT:-47012}

if [ -z "$BIN" ]; then
  echo "BIN is required (path to the overlay-gateway-poc binary)" >&2
  exit 2
fi
if [ ! -x "$BIN" ]; then
  echo "BIN is not executable: $BIN" >&2
  exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "must run as root" >&2
  exit 2
fi
if [ "$UDP_TEST" = "1" ]; then
  if [ -z "$UDP_REAL" ]; then
    echo "UDP_REAL is required when UDP_TEST=1" >&2
    exit 2
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required for UDP_TEST=1" >&2
    exit 2
  fi
fi

TMP=$(mktemp -d /tmp/tp-overlay-e2e.XXXXXX)
STATE=$TMP/gateway.json
READY=$TMP/client.ready
GLOG=$TMP/gateway.log
CLOG=$TMP/client.log
PING=$TMP/ping.txt
PING2=$TMP/ping2.txt
CURL=$TMP/curl.txt
BODY=$TMP/curl-body.txt
DENY=$TMP/deny.txt
SPOOF=$TMP/spoof.txt
UDP=$TMP/udp.txt
NFT=$TMP/nft.txt
ORIG_FORWARD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)
GWPID=
CLPID=

cleanup() {
  set +e
  [ -n "$CLPID" ] && kill "$CLPID" 2>/dev/null
  [ -n "$GWPID" ] && kill "$GWPID" 2>/dev/null
  sleep 0.5
  [ -n "$CLPID" ] && kill -9 "$CLPID" 2>/dev/null
  [ -n "$GWPID" ] && kill -9 "$GWPID" 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  ip link del "$HOST_VETH" 2>/dev/null
  nft delete table ip tpovl 2>/dev/null
  ip route del 10.240.0.0/16 dev "$TUN" 2>/dev/null
  ip link del "$TUN" 2>/dev/null
  if [ -n "$ORIG_FORWARD" ]; then
    sysctl -w net.ipv4.ip_forward="$ORIG_FORWARD" >/dev/null 2>&1
  fi
}
trap cleanup EXIT

cleanup
rm -f "$STATE" "$READY" "$GLOG" "$CLOG" "$PING" "$PING2" "$CURL" "$BODY" "$DENY" "$SPOOF" "$UDP" "$NFT"

ip netns add "$NS" || { echo "ip netns add failed"; exit 1; }
ip link add "$HOST_VETH" type veth peer name "$CLIENT_VETH" || { echo "veth add failed"; exit 1; }
ip link set "$CLIENT_VETH" netns "$NS"
ip addr add "$VETH_PREFIX.1/24" dev "$HOST_VETH"
ip link set "$HOST_VETH" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip link set "$CLIENT_VETH" up
ip netns exec "$NS" ip addr add "$VETH_PREFIX.2/24" dev "$CLIENT_VETH"
ip netns exec "$NS" ip route add default via "$VETH_PREFIX.1" dev "$CLIENT_VETH"

GW_UDP_ARGS=()
if [ "$UDP_TEST" = "1" ]; then
  GW_UDP_ARGS=(-udp-real "$UDP_REAL")
fi
"$BIN" -mode gateway \
  -target-real "$TARGET_REAL" -target-virtual "$TARGET_VIRTUAL" \
  -client-ip "$CLIENT_IP" -gateway-ip "$GATEWAY_IP" \
  -lan-if "$LAN_IF" -tun "$TUN" -mtu "$MTU" \
  -relay-listen "/ip4/$VETH_PREFIX.1/udp/$RELAY_PORT/quic-v1" \
  -state-file "$STATE" -timeout "${TIMEOUT}s" "${GW_UDP_ARGS[@]}" > "$GLOG" 2>&1 &
GWPID=$!
for _ in $(seq 1 100); do [ -f "$STATE" ] && break; sleep 0.1; done
if [ ! -f "$STATE" ]; then
  echo "gateway did not become ready"
  cat "$GLOG"
  exit 1
fi

ip netns exec "$NS" "$BIN" -mode client \
  -target-real "$TARGET_REAL" -target-virtual "$TARGET_VIRTUAL" \
  -client-ip "$CLIENT_IP" -gateway-ip "$GATEWAY_IP" \
  -lan-if "$LAN_IF" -tun "$TUN" -mtu "$MTU" \
  -state-file "$STATE" -ready-file "$READY" -timeout "${TIMEOUT}s" > "$CLOG" 2>&1 &
CLPID=$!
for _ in $(seq 1 150); do [ -f "$READY" ] && break; sleep 0.1; done
if [ ! -f "$READY" ]; then
  echo "client did not become ready"
  cat "$CLOG"
  echo "== gateway =="
  cat "$GLOG"
  exit 1
fi

ip netns exec "$NS" ping -c 1 -W 5 -I "$CLIENT_IP" "$TARGET_VIRTUAL" > "$PING" 2>&1
PING_RC=$?

CURL_RC=0
if [ "$SKIP_CURL" != "1" ]; then
  ip netns exec "$NS" curl -k -sS --interface "$CLIENT_IP" --max-time 15 \
    -o "$BODY" -w 'http_code=%{http_code} time=%{time_total}\n' \
    "https://$TARGET_VIRTUAL/" > "$CURL" 2>&1
  CURL_RC=$?
fi

UDP_RC=0
if [ "$UDP_TEST" = "1" ]; then
  ip netns exec "$NS" python3 -c '
import socket, sys
client, server = sys.argv[1], sys.argv[2]
port = int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((client, 0))
s.settimeout(5)
payload = b"tporter-udp-e2e"
s.sendto(payload, (server, port))
data, addr = s.recvfrom(65535)
print("reply", addr, data)
sys.exit(0 if data == payload and addr[0] == server and addr[1] == port else 1)
' "$CLIENT_IP" "$UDP_VIRTUAL" "$UDP_PORT" > "$UDP" 2>&1
  UDP_RC=$?
fi

# Negative tests: an unlisted virtual destination must be dropped by the nft
# ACL, and a spoofed source must be dropped by the gateway stream check.
ip netns exec "$NS" ping -c 1 -W 2 -I "$CLIENT_IP" "$DENY_TARGET" > "$DENY" 2>&1
DENY_RC=$?
ip netns exec "$NS" ip addr add "$SPOOF_IP/32" dev lo
ip netns exec "$NS" ping -c 1 -W 2 -I "$SPOOF_IP" "$TARGET_VIRTUAL" > "$SPOOF" 2>&1
SPOOF_RC=$?

# Reconnect: SIGUSR1 asks the client to close its stream; it must open a new
# stream and carry traffic again.
kill -USR1 "$CLPID"
RECONNECT=0
for _ in $(seq 1 100); do
  if grep -q 'client stream ready #2' "$CLOG"; then RECONNECT=1; break; fi
  sleep 0.1
done
ip netns exec "$NS" ping -c 1 -W 5 -I "$CLIENT_IP" "$TARGET_VIRTUAL" > "$PING2" 2>&1
PING2_RC=$?

nft -a list table ip tpovl > "$NFT" 2>&1
sleep 0.3

echo "== gateway =="; cat "$GLOG"
echo "== client =="; cat "$CLOG"
echo "== ping (rc=$PING_RC) =="; cat "$PING"
if [ "$SKIP_CURL" = "1" ]; then
  echo "== curl skipped =="
else
  echo "== curl (rc=$CURL_RC) =="; cat "$CURL"
  echo "== body head =="; head -5 "$BODY" 2>/dev/null
fi
if [ "$UDP_TEST" = "1" ]; then
  echo "== udp $UDP_VIRTUAL:$UDP_PORT -> $UDP_REAL (rc=$UDP_RC) =="; cat "$UDP"
else
  echo "== udp skipped =="
fi
echo "== denied destination $DENY_TARGET (rc=$DENY_RC) =="; cat "$DENY"
echo "== spoofed source $SPOOF_IP (rc=$SPOOF_RC) =="; cat "$SPOOF"
echo "== reconnect (seen=$RECONNECT, ping_rc=$PING2_RC) =="; cat "$PING2"
echo "== nft =="; cat "$NFT"

DENY_HIT=0
if grep 'deny-virt-dst' "$NFT" | grep -Eq 'packets [1-9]'; then
  DENY_HIT=1
fi
SPOOF_HIT=0
if grep -q 'drop spoofed source' "$GLOG"; then
  SPOOF_HIT=1
fi
echo "== negative checks: deny_hit=$DENY_HIT spoof_hit=$SPOOF_HIT =="

cleanup
trap - EXIT
echo "== final state =="
ip netns list
ip link show "$HOST_VETH" 2>&1
ip link show "$TUN" 2>&1
nft list table ip tpovl 2>&1
ip route show 10.240.0.0/16 2>&1
sysctl net.ipv4.ip_forward
rm -rf "$TMP"

FAIL=0
[ "$PING_RC" -ne 0 ] && FAIL=1
[ "$SKIP_CURL" != "1" ] && [ "$CURL_RC" -ne 0 ] && FAIL=1
[ "$UDP_TEST" = "1" ] && [ "$UDP_RC" -ne 0 ] && FAIL=1
[ "$DENY_RC" -eq 0 ] && FAIL=1
[ "$SPOOF_RC" -eq 0 ] && FAIL=1
[ "$DENY_HIT" -ne 1 ] && FAIL=1
[ "$SPOOF_HIT" -ne 1 ] && FAIL=1
[ "$RECONNECT" -ne 1 ] && FAIL=1
[ "$PING2_RC" -ne 0 ] && FAIL=1
exit "$FAIL"
