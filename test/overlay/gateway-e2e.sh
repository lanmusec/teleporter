#!/bin/bash
# Production tgateway + real tcenter/trelay + production engine client E2E.
#
# Requires root, TCENTER_BIN, TGATEWAY_BIN, TRELAY_BIN, CLIENT_BIN (headless
# tporter engine driver from make client-driver), NETHELPER_BIN (privileged
# tporter-net-helper), TP_CENTER_PASS (test admin
# password; never commit it), and a reachable LAN target at TARGET_REAL.
# STORE_DSN is optional; empty selects the in-memory center store (use a fresh
# Postgres DB for restart tests).
#
# This script owns only its temporary TUN/netns/veth/nft table/ports and
# restores host state on exit. It never stops or modifies an existing
# production tgateway.
set +e

CLIENT_BIN=${CLIENT_BIN:-${BIN:-}}
NETHELPER_BIN=${NETHELPER_BIN:-}
TCENTER_BIN=${TCENTER_BIN:-}
TGATEWAY_BIN=${TGATEWAY_BIN:-}
TRELAY_BIN=${TRELAY_BIN:-}
TP_CENTER_PASS=${TP_CENTER_PASS:-}
STORE_DSN=${STORE_DSN:-}

ADMIN_USER=${ADMIN_USER:-admin}
NETWORK_ID=${NETWORK_ID:-tp-gw-e2e}
LAN_IF=${LAN_IF:-ens160}
GATEWAY_IP=${GATEWAY_IP:-192.168.31.90}
TARGET_REAL=${TARGET_REAL:-192.168.31.80}
REAL_PREFIX=${REAL_PREFIX:-192.168.31.0/24}
MTU=${MTU:-1350}
CENTER_PORT=${CENTER_PORT:-14531}
HTTP_PORT=${HTTP_PORT:-18293}
RELAY_PORT=${RELAY_PORT:-47031}
GW_P2P_PORT=${GW_P2P_PORT:-45031}
GW_METRICS_PORT=${GW_METRICS_PORT:-19112}
GW_HEALTH_PORT=${GW_HEALTH_PORT:-19113}
NS=${NS:-tp-gw-e2e-ns}
HOST_VETH=${HOST_VETH:-tp-gw-e2e}
CLIENT_VETH=${CLIENT_VETH:-tp-cl-e2e}
VETH_PREFIX=${VETH_PREFIX:-192.168.99}
TARGET_OFFSET=${TARGET_OFFSET:-80}
TIMEOUT=${TIMEOUT:-180}
DEBUG_HOLD=${DEBUG_HOLD:-0}

for pair in "CLIENT_BIN:$CLIENT_BIN" "NETHELPER_BIN:$NETHELPER_BIN" "TCENTER_BIN:$TCENTER_BIN" "TGATEWAY_BIN:$TGATEWAY_BIN" "TRELAY_BIN:$TRELAY_BIN"; do
  name=${pair%%:*}; value=${pair#*:}
  if [ -z "$value" ] || [ ! -x "$value" ]; then
    echo "$name must point to an executable" >&2
    exit 2
  fi
done
if [ -z "$TP_CENTER_PASS" ]; then
  echo "TP_CENTER_PASS must be set (test admin password)" >&2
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

TMP=$(mktemp -d /tmp/tp-gw-e2e.XXXXXX)
CONFIG=$TMP/tcenter.yaml
CENTER_LOG=$TMP/tcenter.log
CENTER_STATE=$TMP/center.json
RELAY_CONFIG=$TMP/trelay.yaml
RELAY_LOG=$TMP/trelay.log
GW_CONFIG=$TMP/tgateway.yaml
GW_LOG=$TMP/tgateway.log
GW_STATE=$TMP/tgateway-state.json
CLIENT_STATE=$TMP/client-state.json
CLIENT_READY=$TMP/client.json
CLIENT_LOG=$TMP/client.log
HELPER_LOG=$TMP/helper.log
HELPER_SOCK=$TMP/helper.sock
HELPER_CONDUIT=$TMP/conduit.sock
HELPER_STATE=$TMP/helper-state
HELPER_TOKEN=$TMP/helper.token
COOKIE=$TMP/cookies.txt
TOKEN_JSON=$TMP/token.json
ACL_JSON=$TMP/acl.json
HEALTH=$TMP/health.json
OLD_FORWARD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)
CENTER_PID=
RELAY_PID=
GW_PID=
CLIENT_PID=
HELPER_PID=

cleanup() {
  set +e
  if [ "$DEBUG_HOLD" = 1 ]; then
    echo "DEBUG_HOLD: leaving processes/resources for inspection; tmp=$TMP"
    return 0
  fi
  [ -n "$CLIENT_PID" ] && kill "$CLIENT_PID" 2>/dev/null
  [ -n "$HELPER_PID" ] && kill "$HELPER_PID" 2>/dev/null
  [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null
  [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null
  [ -n "$CENTER_PID" ] && kill "$CENTER_PID" 2>/dev/null
  sleep 1
  [ -n "$CLIENT_PID" ] && kill -9 "$CLIENT_PID" 2>/dev/null
  [ -n "$HELPER_PID" ] && kill -9 "$HELPER_PID" 2>/dev/null
  [ -n "$GW_PID" ] && kill -9 "$GW_PID" 2>/dev/null
  [ -n "$RELAY_PID" ] && kill -9 "$RELAY_PID" 2>/dev/null
  [ -n "$CENTER_PID" ] && kill -9 "$CENTER_PID" 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  ip link del "$HOST_VETH" 2>/dev/null
  nft delete table ip tpgw 2>/dev/null
  ip link del tpgw0 2>/dev/null
  sysctl -qw net.ipv4.ip_forward="$OLD_FORWARD" 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

start_helper() {
  ip netns exec "$NS" "$NETHELPER_BIN" run \
    --state-dir "$HELPER_STATE" --socket "$HELPER_SOCK" --conduit "$HELPER_CONDUIT" \
    --token-file "$HELPER_TOKEN" --allow-uid 0 --log-level debug >> "$HELPER_LOG" 2>&1 &
  HELPER_PID=$!
  for _ in $(seq 1 100); do
    if [ -S "$HELPER_SOCK" ]; then return 0; fi
    sleep 0.1
  done
  echo "net-helper did not start"; cat "$HELPER_LOG"; return 1
}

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
    renew_interval: 5s
    lease_ttl: 20s
  store:
    dsn: "$STORE_DSN"
  admin_user: $ADMIN_USER
  admin_password: "$TP_CENTER_PASS"
  log: {level: info}
EOF

ADMIN_BASE="http://127.0.0.1:$HTTP_PORT"
"$TCENTER_BIN" -c "$CONFIG" > "$CENTER_LOG" 2>&1 &
CENTER_PID=$!
READY=0
for _ in $(seq 1 200); do
  if curl -fsS "$ADMIN_BASE/v1/healthz" > "$HEALTH" 2>/dev/null; then READY=1; break; fi
  sleep 0.1
done
if [ "$READY" -ne 1 ]; then echo "tcenter did not start"; cat "$CENTER_LOG"; exit 1; fi
PEER_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$HEALTH")
cat > "$CENTER_STATE" <<EOF
{"peer_id":"$PEER_ID","addrs":["/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1"]}
EOF

LOGIN_BODY=$(python3 -c 'import json,sys;print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' "$ADMIN_USER" "$TP_CENTER_PASS")
LOGIN_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -c "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' -d "$LOGIN_BODY" \
  "$ADMIN_BASE/v1/auth/local/login")
if [ "$LOGIN_CODE" != "200" ]; then echo "admin login failed: $LOGIN_CODE"; exit 1; fi
NETWORK_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "{\"id\":\"$NETWORK_ID\",\"name\":\"Gateway E2E\"}" "$ADMIN_BASE/v1/networks")
if [ "$NETWORK_CODE" != "200" ]; then echo "network create failed: $NETWORK_CODE"; exit 1; fi
TOKEN_CODE=$(curl -sS -o "$TOKEN_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "{\"network\":\"$NETWORK_ID\",\"ttl_sec\":300,\"uses\":2}" "$ADMIN_BASE/v1/tokens")
if [ "$TOKEN_CODE" != "200" ]; then echo "token create failed: $TOKEN_CODE"; cat "$TOKEN_JSON"; exit 1; fi
ENROLL_TOKEN=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["plaintext"])' "$TOKEN_JSON")

cat > "$RELAY_CONFIG" <<EOF
trelay:
  listen: [/ip4/$GATEWAY_IP/udp/$RELAY_PORT/quic-v1]
  identity_key: $TMP/trelay.key
  tcenter_endpoints: [/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1/p2p/$PEER_ID]
  register_interval: 2s
  announce_addrs: [/ip4/$GATEWAY_IP/udp/$RELAY_PORT/quic-v1]
  limits:
    max_circuits: 1024
    reservation_ttl: 1h
    buffer_size: 2048
  log: {level: info}
EOF
"$TRELAY_BIN" -c "$RELAY_CONFIG" > "$RELAY_LOG" 2>&1 &
RELAY_PID=$!
RELAY_OK=0
for _ in $(seq 1 200); do
  if grep -q 'trelay relay service ready' "$RELAY_LOG"; then RELAY_OK=1; break; fi
  sleep 0.1
done
if [ "$RELAY_OK" -ne 1 ]; then echo "trelay did not start"; cat "$RELAY_LOG"; exit 1; fi

sysctl -qw net.ipv4.ip_forward=1
cat > "$GW_CONFIG" <<EOF
tgateway:
  enroll_token: "$ENROLL_TOKEN"
  identity_key: $TMP/tgateway.key
  listen: [/ip4/$GATEWAY_IP/udp/$GW_P2P_PORT/quic-v1]
  tcenter_endpoints: [/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1/p2p/$PEER_ID]
  region: e2e
  real_prefixes: [$REAL_PREFIX]
  lan_iface: $LAN_IF
  snat_address: $GATEWAY_IP
  tun: {name: tpgw0, mtu: $MTU}
  relay: {max_reservations: 2, discovery_interval: 5s, health_interval: 2s}
  sync: {wait: 1s, retry_interval: 500ms}
  state_cache: $GW_STATE
  metrics_listen: 127.0.0.1:$GW_METRICS_PORT
  health_listen: 127.0.0.1:$GW_HEALTH_PORT
  log: {level: debug}
EOF
"$TGATEWAY_BIN" -c "$GW_CONFIG" > "$GW_LOG" 2>&1 &
GW_PID=$!
GW_READY=0
for _ in $(seq 1 300); do
  if curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/readyz" >/dev/null 2>&1; then GW_READY=1; break; fi
  sleep 0.1
done
if [ "$GW_READY" -ne 1 ]; then
  echo "tgateway did not become ready"; tail -80 "$GW_LOG"; echo "== center =="; tail -30 "$CENTER_LOG"; exit 1
fi

ip netns add "$NS" || { echo "netns add failed"; exit 1; }
ip link add "$HOST_VETH" type veth peer name "$CLIENT_VETH" || { echo "veth add failed"; exit 1; }
ip link set "$CLIENT_VETH" netns "$NS"
ip addr add "$VETH_PREFIX.1/24" dev "$HOST_VETH"
ip link set "$HOST_VETH" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip link set "$CLIENT_VETH" up
ip netns exec "$NS" ip addr add "$VETH_PREFIX.2/24" dev "$CLIENT_VETH"
ip netns exec "$NS" ip route add default via "$VETH_PREFIX.1" dev "$CLIENT_VETH"

# The privileged helper owns the client TUN/routes inside the isolated netns.
mkdir -p "$HELPER_STATE"
python3 -c 'import secrets; print(secrets.token_hex(32))' > "$HELPER_TOKEN"
chmod 600 "$HELPER_TOKEN"
start_helper || exit 1

ip netns exec "$NS" env TP_CENTER_PASS="$TP_CENTER_PASS" "$CLIENT_BIN" \
  -center "/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1/p2p/$PEER_ID" \
  -user "$ADMIN_USER" -device-name "gateway-e2e-client" \
  -state "$CLIENT_STATE" -ready "$CLIENT_READY" \
  -helper-socket "$HELPER_SOCK" -helper-token-file "$HELPER_TOKEN" \
  -tun tpovl0 -mtu "$MTU" -timeout "${TIMEOUT}s" -log-level debug > "$CLIENT_LOG" 2>&1 &
CLIENT_PID=$!
CLIENT_OK=0
for _ in $(seq 1 300); do [ -f "$CLIENT_READY" ] && { CLIENT_OK=1; break; }; sleep 0.1; done
if [ "$CLIENT_OK" -ne 1 ]; then
  echo "client did not become ready"; cat "$CLIENT_LOG"; echo "== helper =="; cat "$HELPER_LOG"; echo "== gateway =="; tail -80 "$GW_LOG"; exit 1
fi
VIP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT_READY")
ROUTE=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["routes"][0])' "$CLIENT_READY")
TARGET=$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1],strict=False).network_address + int(sys.argv[2]))' "$ROUTE" "$TARGET_OFFSET")
DENY_TARGET=$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1],strict=False).network_address + 81)' "$ROUTE")
ACL_URL="$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay-acl"
ACL_BODY=$(python3 -c 'import json,sys
vip,target,deny=sys.argv[1],sys.argv[2],sys.argv[3]
print(json.dumps({"rules":[
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"icmp","action":"allow","priority":20},
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"tcp","ports":"443","action":"allow","priority":20},
 {"dest_prefix":deny+"/32","src_prefix":vip+"/32","protocol":"icmp","action":"deny","priority":10}
]}))' "$VIP" "$TARGET" "$DENY_TARGET")
ACL_CODE=$(curl -sS -o "$ACL_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -X PUT -d "$ACL_BODY" "$ACL_URL")
if [ "$ACL_CODE" != "200" ]; then echo "overlay ACL update failed: $ACL_CODE"; cat "$ACL_JSON"; exit 1; fi

ACL_APPLIED=0
for _ in $(seq 1 200); do
  if grep -q '"acl_allow":2' "$GW_LOG" && grep -q 'gateway policy applied' "$GW_LOG"; then ACL_APPLIED=1; break; fi
  sleep 0.1
done
if [ "$ACL_APPLIED" -ne 1 ]; then echo "gateway did not apply ACL"; tail -80 "$GW_LOG"; exit 1; fi

PING_OK=0
for _ in $(seq 1 40); do
  if ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" >/tmp/tp-gw-e2e-ping 2>&1; then PING_OK=1; break; fi
  sleep 0.25
done
if [ "$PING_OK" -ne 1 ]; then
  echo "overlay ping failed"; cat /tmp/tp-gw-e2e-ping; tail -80 "$GW_LOG"; cat "$CLIENT_LOG"; exit 1
fi

CURL_CODE=$(ip netns exec "$NS" curl -k -sS --interface "$VIP" --max-time 15 \
  -o /dev/null -w '%{http_code}' "https://$TARGET/" 2>/tmp/tp-gw-e2e-curl)
if [ "$CURL_CODE" != "200" ]; then
  echo "overlay HTTPS failed: $CURL_CODE"; cat /tmp/tp-gw-e2e-curl; exit 1
fi

DEFAULT_TARGET=$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1],strict=False).network_address + 82)' "$ROUTE")
ip netns exec "$NS" ping -c 1 -W 1 -I "$VIP" "$DENY_TARGET" >/dev/null 2>&1 && { echo "denied target was reachable"; exit 1; }
ip netns exec "$NS" ping -c 1 -W 1 -I "$VIP" "$DEFAULT_TARGET" >/dev/null 2>&1 && { echo "default-drop target was reachable"; exit 1; }
sleep 0.3
DENY_HIT=$(nft list table ip tpgw | awk '/comment "acl-deny-3"/{for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}')
DEFAULT_HIT=$(nft list table ip tpgw | awk '/comment "acl-default"/{for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}')
if [ "${DENY_HIT:-0}" -eq 0 ] || [ "${DEFAULT_HIT:-0}" -eq 0 ]; then
  echo "ACL deny/default counters did not increment: deny=$DENY_HIT default=$DEFAULT_HIT"; nft -a list table ip tpgw; exit 1
fi
if ip netns exec "$NS" ip route show | grep -q '^0.0.0.0/0 dev tpovl0'; then
  echo "client installed a default route through TUN"; exit 1
fi

# Graceful gateway restart: identity/mappings/ACL are retained and the test
# client reconnects through the relay.
PEER_BEFORE=$(curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/status" | python3 -c 'import json,sys;print(json.load(sys.stdin)["peer_id"])')
kill "$GW_PID"; wait "$GW_PID" 2>/dev/null; GW_PID=
sleep 1
if nft list table ip tpgw >/dev/null 2>&1; then echo "graceful stop left nft table"; exit 1; fi
if ip link show tpgw0 >/dev/null 2>&1; then echo "graceful stop left TUN"; exit 1; fi
"$TGATEWAY_BIN" -c "$GW_CONFIG" >> "$GW_LOG" 2>&1 &
GW_PID=$!
GW_READY=0
for _ in $(seq 1 300); do
  if curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/readyz" >/dev/null 2>&1; then GW_READY=1; break; fi
  sleep 0.1
done
if [ "$GW_READY" -ne 1 ]; then echo "gateway restart was not ready"; tail -80 "$GW_LOG"; exit 1; fi
PEER_AFTER=$(curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/status" | python3 -c 'import json,sys;print(json.load(sys.stdin)["peer_id"])')
if [ "$PEER_BEFORE" != "$PEER_AFTER" ]; then echo "gateway PeerID changed across restart"; exit 1; fi
STREAM_OK=0
for _ in $(seq 1 300); do
  if [ "$(grep -c 'overlay data stream ready' "$CLIENT_LOG")" -ge 2 ]; then STREAM_OK=1; break; fi
  sleep 0.1
done
if [ "$STREAM_OK" -ne 1 ]; then echo "client did not reconnect after graceful restart"; tail -40 "$CLIENT_LOG"; exit 1; fi
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" >/dev/null 2>&1 || { echo "ping failed after graceful restart"; exit 1; }

# SIGKILL restart: the datapath journal must clean up the stale TUN/nft table
# before installing the new instance.
kill -9 "$GW_PID"; wait "$GW_PID" 2>/dev/null; GW_PID=
sleep 1
if [ ! -f "$GW_STATE.datapath" ]; then echo "missing datapath journal after SIGKILL"; exit 1; fi
if ! nft list table ip tpgw >/dev/null 2>&1; then echo "expected stale nft table after SIGKILL"; exit 1; fi
"$TGATEWAY_BIN" -c "$GW_CONFIG" >> "$GW_LOG" 2>&1 &
GW_PID=$!
GW_READY=0
for _ in $(seq 1 300); do
  if curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/readyz" >/dev/null 2>&1; then GW_READY=1; break; fi
  sleep 0.1
done
if [ "$GW_READY" -ne 1 ]; then echo "gateway after SIGKILL was not ready"; tail -80 "$GW_LOG"; exit 1; fi
STREAM_OK=0
for _ in $(seq 1 300); do
  if [ "$(grep -c 'overlay data stream ready' "$CLIENT_LOG")" -ge 3 ]; then STREAM_OK=1; break; fi
  sleep 0.1
done
if [ "$STREAM_OK" -ne 1 ]; then echo "client did not reconnect after SIGKILL restart"; tail -40 "$CLIENT_LOG"; exit 1; fi
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" >/dev/null 2>&1 || { echo "ping failed after SIGKILL restart"; exit 1; }

# Net-helper crash: the engine keeps the overlay session alive, rebuilds its
# capture when the helper comes back, and traffic resumes. The restarted helper
# must first recover the stale TUN/journal left by SIGKILL.
kill -9 "$HELPER_PID"; wait "$HELPER_PID" 2>/dev/null; HELPER_PID=
start_helper || exit 1
RECOVER_OK=0
for _ in $(seq 1 300); do
  if grep -q 'local capture recovered' "$CLIENT_LOG" &&
     ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" >/dev/null 2>&1; then RECOVER_OK=1; break; fi
  sleep 0.1
done
if [ "$RECOVER_OK" -ne 1 ]; then
  echo "client did not recover after net-helper restart"
  tail -80 "$CLIENT_LOG"; echo "== helper =="; tail -80 "$HELPER_LOG"; exit 1
fi
if ! grep -q 'recovering stale net-helper capture' "$HELPER_LOG"; then
  echo "restarted net-helper did not recover its stale journal"; tail -80 "$HELPER_LOG"; exit 1
fi

# Graceful engine shutdown must stop the helper and remove the client TUN,
# routes and journal.
kill "$CLIENT_PID" 2>/dev/null
wait "$CLIENT_PID" 2>/dev/null; CLIENT_PID=
STOP_OK=0
for _ in $(seq 1 100); do
  if ! ip netns exec "$NS" ip link show tpovl0 >/dev/null 2>&1; then STOP_OK=1; break; fi
  sleep 0.1
done
if [ "$STOP_OK" -ne 1 ]; then
  echo "net-helper left the client TUN after engine shutdown"; tail -40 "$HELPER_LOG"; exit 1
fi
if ip netns exec "$NS" ip route show | grep -q ' dev tpovl0'; then
  echo "net-helper left client routes after engine shutdown"; exit 1
fi
if [ -f "$HELPER_STATE/capture.json" ]; then
  echo "net-helper left its capture journal after engine shutdown"; exit 1
fi

echo "== gateway status =="; curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/status"; echo
echo "== nft =="; nft list table ip tpgw
echo "== client routes =="; ip netns exec "$NS" ip route show
echo "== client log =="; tail -20 "$CLIENT_LOG"
echo "== helper log =="; tail -20 "$HELPER_LOG"
echo "== gateway tail =="; tail -20 "$GW_LOG"
echo "gateway_e2e_ok vip=$VIP target=$TARGET curl=$CURL_CODE acl_deny_hits=$DENY_HIT acl_default_hits=$DEFAULT_HIT"

cleanup
trap - EXIT
rm -f /tmp/tp-gw-e2e-ping /tmp/tp-gw-e2e-curl
