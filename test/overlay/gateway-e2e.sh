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
RELAY2_PORT=${RELAY2_PORT:-47032}
GW_P2P_PORT=${GW_P2P_PORT:-45031}
GW_METRICS_PORT=${GW_METRICS_PORT:-19112}
GW_HEALTH_PORT=${GW_HEALTH_PORT:-19113}
NS=${NS:-tp-gw-e2e-ns}
HOST_VETH=${HOST_VETH:-tp-gw-e2e}
CLIENT_VETH=${CLIENT_VETH:-tp-cl-e2e}
VETH_PREFIX=${VETH_PREFIX:-192.168.99}
NS2=${NS2:-tp-gw-e2e-ns2}
HOST_VETH2=${HOST_VETH2:-tp-gw-e2e2}
CLIENT_VETH2=${CLIENT_VETH2:-tp-cl-e2e2}
VETH_PREFIX2=${VETH_PREFIX2:-192.168.98}
ENROLL_NS=${ENROLL_NS:-tp-gw-enroll-ns}
ENROLL_HOST_VETH=${ENROLL_HOST_VETH:-tp-gw-enroll}
ENROLL_CLIENT_VETH=${ENROLL_CLIENT_VETH:-tp-cl-enroll}
ENROLL_VETH_PREFIX=${ENROLL_VETH_PREFIX:-192.168.96}
BAD_GW_PORT=${BAD_GW_PORT:-45032}
BAD_GW_METRICS_PORT=${BAD_GW_METRICS_PORT:-19122}
BAD_GW_HEALTH_PORT=${BAD_GW_HEALTH_PORT:-19123}
SRC_PREFIX=${SRC_PREFIX:-10.240.0.0/16}
DNS_REAL=${DNS_REAL:-192.168.31.1}
TARGET_OFFSET=${TARGET_OFFSET:-80}
# Client 3 spans the duplicate-login, center-restart and membership-removal
# phases, so the per-driver timeout must not expire mid-scenario.
TIMEOUT=${TIMEOUT:-600}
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
RELAY2_CONFIG=$TMP/trelay2.yaml
RELAY2_LOG=$TMP/trelay2.log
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
CLIENT2_STATE=$TMP/client2-state.json
CLIENT2_READY=$TMP/client2.json
CLIENT2_LOG=$TMP/client2.log
HELPER2_LOG=$TMP/helper2.log
HELPER2_SOCK=$TMP/helper2.sock
HELPER2_CONDUIT=$TMP/conduit2.sock
HELPER2_STATE=$TMP/helper2-state
HELPER2_TOKEN=$TMP/helper2.token
CLIENT3_STATE=$TMP/client3-state.json
CLIENT3_READY=$TMP/client3.json
CLIENT3_LOG=$TMP/client3.log
HELPER3_LOG=$TMP/helper3.log
HELPER3_SOCK=$TMP/helper3.sock
HELPER3_CONDUIT=$TMP/conduit3.sock
HELPER3_STATE=$TMP/helper3-state
HELPER3_TOKEN=$TMP/helper3.token
B_COOKIE=$TMP/b-cookies.txt
B_USER=${B_USER:-overlay-session-user}
B_INIT_PASS=$(python3 -c 'import secrets;print(secrets.token_hex(16))')
B_PASS=$(python3 -c 'import secrets;print(secrets.token_hex(16))')
B_USER_ID=
B_DEVICE_ID=
CLIENT3_PID=
HELPER3_PID=
COOKIE=$TMP/cookies.txt
INVITE_JSON=$TMP/gateway-invite.json
REVOKE_INVITE_JSON=$TMP/revoked-invite.json
EXPIRED_INVITE_JSON=$TMP/expired-invite.json
ACCESS_GRANTS_JSON=$TMP/access-grants.json
HEALTH=$TMP/health.json
OLD_FORWARD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)
CENTER_PID=
RELAY_PID=
RELAY2_PID=
GW_PID=
BAD_GW_PID=
CLIENT_PID=
CLIENT2_PID=
HELPER_PID=
HELPER2_PID=

cleanup() {
  set +e
  if [ "$DEBUG_HOLD" = 1 ]; then
    echo "DEBUG_HOLD: leaving processes/resources for inspection; tmp=$TMP"
    return 0
  fi
  for pid in "$CLIENT_PID" "$CLIENT2_PID" "$CLIENT3_PID" "$HELPER_PID" "$HELPER2_PID" "$HELPER3_PID" "$BAD_GW_PID" "$GW_PID" "$RELAY_PID" "$RELAY2_PID" "$CENTER_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  sleep 1
  for pid in "$CLIENT_PID" "$CLIENT2_PID" "$CLIENT3_PID" "$HELPER_PID" "$HELPER2_PID" "$HELPER3_PID" "$BAD_GW_PID" "$GW_PID" "$RELAY_PID" "$RELAY2_PID" "$CENTER_PID"; do
    [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
  done
  ip netns del "$NS" 2>/dev/null
  ip netns del "$NS2" 2>/dev/null
  ip netns del "$ENROLL_NS" 2>/dev/null
  ip link del "$HOST_VETH" 2>/dev/null
  ip link del "$HOST_VETH2" 2>/dev/null
  ip link del "$ENROLL_HOST_VETH" 2>/dev/null
  nft delete table ip tpgw 2>/dev/null
  nft delete table ip tpgwbad 2>/dev/null
  ip link del tpgw0 2>/dev/null
  ip link del tpgwbad 2>/dev/null
  sysctl -qw net.ipv4.ip_forward="$OLD_FORWARD" 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

start_helper() {
  local ns=$1 state=$2 sock=$3 conduit=$4 token=$5 log=$6
  ip netns exec "$ns" "$NETHELPER_BIN" run \
    --state-dir "$state" --socket "$sock" --conduit "$conduit" \
    --token-file "$token" --allow-uid 0 --log-level debug >> "$log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 100); do
    if [ -S "$sock" ]; then echo "$pid"; return 0; fi
    sleep 0.1
  done
  echo "net-helper did not start ($sock)" >&2
  cat "$log" >&2
  return 1
}

setup_client_net() {
  local ns=$1 host=$2 veth=$3 prefix=$4
  ip netns add "$ns" || { echo "netns add $ns failed" >&2; return 1; }
  ip link add "$host" type veth peer name "$veth" || { echo "veth add $host failed" >&2; return 1; }
  ip link set "$veth" netns "$ns"
  ip addr add "$prefix.1/24" dev "$host"
  ip link set "$host" up
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip link set "$veth" up
  ip netns exec "$ns" ip addr add "$prefix.2/24" dev "$veth"
  ip netns exec "$ns" ip route add default via "$prefix.1" dev "$veth"
}

# start_client prints the driver PID on stdout after the ready file appears.
start_client() {
  local ns=$1 state=$2 ready=$3 log=$4 sock=$5 token=$6 name=$7 hlog=$8
  local user=${9:-$ADMIN_USER} pass=${10:-$TP_CENTER_PASS}
  rm -f "$ready"
  ip netns exec "$ns" env TP_CENTER_PASS="$pass" "$CLIENT_BIN" \
    -center "/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1/p2p/$PEER_ID" \
    -user "$user" -device-name "$name" \
    -state "$state" -ready "$ready" \
    -helper-socket "$sock" -helper-token-file "$token" \
    -tun tpovl0 -mtu "$MTU" -timeout "${TIMEOUT}s" -log-level debug > "$log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 450); do
    if [ -f "$ready" ]; then echo "$pid"; return 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.1
  done
  echo "client $name did not become ready" >&2
  cat "$log" >&2
  echo "== helper ==" >&2; cat "$hlog" >&2
  return 1
}

wait_pid_gone() {
  local pid=$1
  for _ in $(seq 1 100); do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.1
  done
  return 1
}

wait_ping() {
  local ns=$1 vip=$2
  for _ in $(seq 1 120); do
    ping_client "$ns" "$vip" && return 0
    sleep 0.25
  done
  return 1
}

wait_stream_count() {
  local log=$1 want=$2
  for _ in $(seq 1 300); do
    if [ "$(grep -c 'overlay data stream ready' "$log")" -ge "$want" ]; then return 0; fi
    sleep 0.1
  done
  return 1
}

ping_client() {
  local ns=$1 vip=$2
  ip netns exec "$ns" ping -c 1 -W 2 -I "$vip" "$TARGET" >/dev/null 2>&1
}

udp_dns_client() {
  local ns=$1 vip=$2 dns=$3
  ip netns exec "$ns" python3 -c '
import socket, sys
vip, dns = sys.argv[1], sys.argv[2]
q = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((vip, 0))
s.settimeout(3)
s.sendto(q, (dns, 53))
data, _ = s.recvfrom(2048)
if len(data) < 12 or data[:2] != q[:2]:
    raise SystemExit(1)
' "$vip" "$dns"
}

https_client() {
  local ns=$1 vip=$2
  local code=000
  for _ in 1 2 3; do
    code=$(ip netns exec "$ns" curl -k -sS --interface "$vip" --max-time 10 \
      -o /dev/null -w '%{http_code}' "https://$TARGET/" 2>/dev/null)
    [ "$code" = "200" ] && { echo "$code"; return 0; }
    sleep 1
  done
  echo "$code"
  return 1
}

metric_value() {
  local metric=$1 body value
  body=$(curl -fsS "http://127.0.0.1:$GW_METRICS_PORT/metrics" 2>/dev/null) || return 1
  value=$(printf '%s\n' "$body" |
    awk -v key="$metric" '$1 == key {print $2; exit}')
  printf '%s\n' "${value:-0}"
}

device_online() {
  local user=$1 peer=$2 want=$3
  curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/users/$user/devices" 2>/dev/null |
    python3 -c 'import json,sys
d=json.load(sys.stdin)
for row in d.get("devices") or []:
    if row.get("peer_id") == sys.argv[1]:
        sys.exit(0 if bool(row.get("online")) == (sys.argv[2] == "1") else 1)
sys.exit(1)' "$peer" "$want"
}

wait_device_online() {
  local user=$1 peer=$2 want=$3
  for _ in $(seq 1 100); do
    device_online "$user" "$peer" "$want" && return 0
    sleep 0.1
  done
  return 1
}

create_gateway_invite() {
  local out=$1 code id
  code=$(curl -sS -o "$out" -w '%{http_code}' -b "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -d '{}' "$ADMIN_BASE/v1/networks/$NETWORK_ID/gateway-invites")
  if [ "$code" != "201" ]; then
    echo "gateway invite create failed: $code"; cat "$out"; return 1
  fi
  ENROLL_TOKEN=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["plaintext"])' "$out")
  INVITE_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["invite"]["id"])' "$out")
  if [ -z "$ENROLL_TOKEN" ] || [ -z "$INVITE_ID" ]; then
    echo "gateway invite response incomplete"; cat "$out"; return 1
  fi
  echo "gateway invite ready id=$INVITE_ID"
}

revoke_gateway_invite() {
  local id=$1 code
  code=$(curl -sS -o /dev/null -w '%{http_code}' -b "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -X DELETE \
    "$ADMIN_BASE/v1/networks/$NETWORK_ID/gateway-invites/$id")
  if [ "$code" != "200" ]; then echo "gateway invite revoke failed: $code"; return 1; fi
  echo "gateway invite revoked id=$id"
}

# reject_enrollment starts a gateway with a fresh identity in an isolated
# namespace and requires enrollment to fail fast with the expected registry
# error. The invite plaintext is only written to a temporary config which is
# removed before returning.
reject_enrollment() {
  local name=$1 token=$2 expected=$3 port=$4
  local dir=$TMP/reject-$name
  local cfg=$dir/tgateway.yaml identity=$dir/tgateway.key
  local state=$dir/state.json log=$dir/gateway.log
  local pid exited=0
  # The state directory also holds the gateway's single-instance lock. A
  # dedicated directory lets the rejected gateway start alongside the main
  # instance.
  mkdir -p "$dir"
  cat > "$cfg" <<EOF
tgateway:
  enroll_token: "$token"
  identity_key: $identity
  listen: [/ip4/$ENROLL_VETH_PREFIX.2/udp/$port/quic-v1]
  tcenter_endpoints: [/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1/p2p/$PEER_ID]
  region: rejected
  real_prefixes: [198.18.0.0/24]
  lan_iface: $ENROLL_CLIENT_VETH
  snat_address: $ENROLL_VETH_PREFIX.2
  tun: {name: tpgwbad, mtu: $MTU}
  relay: {max_reservations: 1, discovery_interval: 5s, health_interval: 2s}
  sync: {wait: 1s, retry_interval: 500ms}
  state_cache: $state
  metrics_listen: 127.0.0.1:$BAD_GW_METRICS_PORT
  health_listen: 127.0.0.1:$BAD_GW_HEALTH_PORT
  log: {level: debug}
EOF
  ip netns exec "$ENROLL_NS" "$TGATEWAY_BIN" -c "$cfg" > "$log" 2>&1 &
  BAD_GW_PID=$!
  pid=$BAD_GW_PID
  for _ in $(seq 1 300); do
    if ! kill -0 "$pid" 2>/dev/null; then exited=1; break; fi
    sleep 0.1
  done
  if [ "$exited" -ne 1 ]; then
    kill -9 "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; BAD_GW_PID=
    echo "enrollment $name was not rejected (gateway still running)"; tail -40 "$log"; return 1
  fi
  wait "$pid" 2>/dev/null; BAD_GW_PID=
  if ! grep -q "$expected" "$log"; then
    echo "enrollment $name did not fail with $expected"; tail -40 "$log"; return 1
  fi
  rm -rf "$dir"
  return 0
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
    renew_interval: 2s
    lease_ttl: 6s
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
create_gateway_invite "$INVITE_JSON" || exit 1
NETWORK_DETAIL=$(curl -sS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID")
ADMIN_USER_ID=$(printf '%s' "$NETWORK_DETAIL" | python3 -c 'import json,sys;print(json.load(sys.stdin)["network"]["owner_user_id"])')
if [ -z "$ADMIN_USER_ID" ]; then echo "admin user id missing"; exit 1; fi

B_USER_CODE=$(curl -sS -o "$TMP/b-user.json" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$B_USER\",\"password\":\"$B_INIT_PASS\",\"role\":\"user\"}" \
  "$ADMIN_BASE/v1/users")
if [ "$B_USER_CODE" != "200" ]; then echo "user B create failed: $B_USER_CODE"; cat "$TMP/b-user.json"; exit 1; fi
B_USER_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["user"]["id"])' "$TMP/b-user.json")
B_LOGIN_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -c "$B_COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$B_USER\",\"password\":\"$B_INIT_PASS\"}" \
  "$ADMIN_BASE/v1/auth/local/login")
if [ "$B_LOGIN_CODE" != "200" ]; then echo "user B login failed: $B_LOGIN_CODE"; exit 1; fi
B_PASSWORD_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -b "$B_COOKIE" -c "$B_COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' -X PUT \
  -d "{\"old_password\":\"$B_INIT_PASS\",\"new_password\":\"$B_PASS\"}" \
  "$ADMIN_BASE/v1/auth/password")
if [ "$B_PASSWORD_CODE" != "200" ]; then echo "user B password change failed: $B_PASSWORD_CODE"; exit 1; fi
B_ADD_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$B_USER\"}" "$ADMIN_BASE/v1/networks/$NETWORK_ID/members")
if [ "$B_ADD_CODE" != "200" ]; then echo "user B add member failed: $B_ADD_CODE"; exit 1; fi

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

cat > "$RELAY2_CONFIG" <<EOF
trelay:
  listen: [/ip4/$GATEWAY_IP/udp/$RELAY2_PORT/quic-v1]
  identity_key: $TMP/trelay2.key
  tcenter_endpoints: [/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1/p2p/$PEER_ID]
  register_interval: 2s
  announce_addrs: [/ip4/$GATEWAY_IP/udp/$RELAY2_PORT/quic-v1]
  limits:
    max_circuits: 1024
    reservation_ttl: 1h
    buffer_size: 2048
  log: {level: info}
EOF
"$TRELAY_BIN" -c "$RELAY2_CONFIG" > "$RELAY2_LOG" 2>&1 &
RELAY2_PID=$!
RELAY2_OK=0
for _ in $(seq 1 200); do
  if grep -q 'trelay relay service ready' "$RELAY2_LOG"; then RELAY2_OK=1; break; fi
  sleep 0.1
done
if [ "$RELAY2_OK" -ne 1 ]; then echo "second trelay did not start"; cat "$RELAY2_LOG"; exit 1; fi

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
RELAYS_OK=0
for _ in $(seq 1 300); do
  RELAY_COUNT=$(curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/status" 2>/dev/null |
    python3 -c 'import json,sys;print(len(json.load(sys.stdin).get("relays") or []))' 2>/dev/null)
  if [ "${RELAY_COUNT:-0}" -ge 2 ]; then RELAYS_OK=1; break; fi
  sleep 0.1
done
if [ "$RELAYS_OK" -ne 1 ]; then
  echo "gateway did not reserve both relays (count=${RELAY_COUNT:-0})"; tail -80 "$GW_LOG"; exit 1
fi

# The gateway consumed its one-time invite. A second gateway with a fresh
# identity/state/netns/port presenting the same invite must be rejected.
setup_client_net "$ENROLL_NS" "$ENROLL_HOST_VETH" "$ENROLL_CLIENT_VETH" "$ENROLL_VETH_PREFIX" || exit 1
reject_enrollment replay "$ENROLL_TOKEN" token_invalid "$BAD_GW_PORT" || exit 1
if ! curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/readyz" >/dev/null 2>&1; then
  echo "enrolled gateway lost readiness after a replayed invite"; tail -40 "$GW_LOG"; exit 1
fi
echo "replayed invite rejected; enrolled gateway remained ready"

# A revoked unused invite must not enroll a new gateway.
create_gateway_invite "$REVOKE_INVITE_JSON" || exit 1
REVOKED_ID=$INVITE_ID
REVOKED_TOKEN=$ENROLL_TOKEN
revoke_gateway_invite "$REVOKED_ID" || exit 1
reject_enrollment revoked "$REVOKED_TOKEN" token_invalid "$((BAD_GW_PORT + 1))" || exit 1
echo "revoked invite rejected id=$REVOKED_ID"

# Expiry is forced in Postgres so the test never waits for the 30-minute TTL.
if [ -n "$STORE_DSN" ]; then
  if command -v psql >/dev/null 2>&1; then
    create_gateway_invite "$EXPIRED_INVITE_JSON" || exit 1
    EXPIRED_ID=$INVITE_ID
    EXPIRED_TOKEN=$ENROLL_TOKEN
    if ! psql "$STORE_DSN" -q -v ON_ERROR_STOP=1 \
      -c "UPDATE teleporter_gateway_invites SET expires_at = now() - interval '1 minute' WHERE id = '$EXPIRED_ID'" \
      >/dev/null 2>&1; then
      echo "failed to force gateway invite expiry for id=$EXPIRED_ID"; exit 1
    fi
    reject_enrollment expired "$EXPIRED_TOKEN" token_expired "$((BAD_GW_PORT + 2))" || exit 1
    revoke_gateway_invite "$EXPIRED_ID" || exit 1
    echo "expired invite rejected and removed id=$EXPIRED_ID"
  else
    echo "NOTE: psql unavailable; skipping forced gateway invite expiry test"
  fi
else
  echo "NOTE: memory store; skipping forced gateway invite expiry test"
fi

setup_client_net "$NS" "$HOST_VETH" "$CLIENT_VETH" "$VETH_PREFIX" || exit 1
setup_client_net "$NS2" "$HOST_VETH2" "$CLIENT_VETH2" "$VETH_PREFIX2" || exit 1

# The privileged helpers own each client TUN/routes inside its isolated netns.
mkdir -p "$HELPER_STATE" "$HELPER2_STATE"
python3 -c 'import secrets; print(secrets.token_hex(32))' > "$HELPER_TOKEN"
python3 -c 'import secrets; print(secrets.token_hex(32))' > "$HELPER2_TOKEN"
chmod 600 "$HELPER_TOKEN" "$HELPER2_TOKEN"
HELPER_PID=$(start_helper "$NS" "$HELPER_STATE" "$HELPER_SOCK" "$HELPER_CONDUIT" "$HELPER_TOKEN" "$HELPER_LOG") || exit 1
HELPER2_PID=$(start_helper "$NS2" "$HELPER2_STATE" "$HELPER2_SOCK" "$HELPER2_CONDUIT" "$HELPER2_TOKEN" "$HELPER2_LOG") || exit 1

CLIENT_PID=$(start_client "$NS" "$CLIENT_STATE" "$CLIENT_READY" "$CLIENT_LOG" "$HELPER_SOCK" "$HELPER_TOKEN" "gateway-e2e-client" "$HELPER_LOG") || exit 1
CLIENT2_PID=$(start_client "$NS2" "$CLIENT2_STATE" "$CLIENT2_READY" "$CLIENT2_LOG" "$HELPER2_SOCK" "$HELPER2_TOKEN" "gateway-e2e-client-2" "$HELPER2_LOG") || exit 1
VIP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT_READY")
VIP2=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT2_READY")
ROUTE=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["routes"][0])' "$CLIENT_READY")
ROUTE2=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["routes"][0])' "$CLIENT2_READY")
if [ "$VIP" = "$VIP2" ] || [ "$ROUTE" != "$ROUTE2" ]; then
  echo "unexpected client addressing: vip1=$VIP vip2=$VIP2 route1=$ROUTE route2=$ROUTE2"; exit 1
fi
RELAY_CANDIDATES=$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1])).get("relay_addrs") or []))' "$CLIENT_READY")
if [ "$RELAY_CANDIDATES" -lt 2 ]; then
  echo "client joined with only $RELAY_CANDIDATES relay candidate(s)"; cat "$CLIENT_READY"; exit 1
fi
TARGET=$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1],strict=False).network_address + int(sys.argv[2]))' "$ROUTE" "$TARGET_OFFSET")
DNS_VIRTUAL=$(python3 -c 'import ipaddress,sys
real=ipaddress.ip_address(sys.argv[1]); rp=ipaddress.ip_network(sys.argv[2],strict=False); vp=ipaddress.ip_network(sys.argv[3],strict=False)
if real not in rp: raise SystemExit("DNS_REAL is outside REAL_PREFIX")
print(vp.network_address + int(real) - int(rp.network_address))' "$DNS_REAL" "$REAL_PREFIX" "$ROUTE") || exit 1
ACCESS_GRANTS_URL="$ADMIN_BASE/v1/networks/$NETWORK_ID/access-grants"
ACCESS_GRANTS_BODY=$(python3 -c 'import json,sys
target,dns,user,other=sys.argv[1],sys.argv[2],int(sys.argv[3]),int(sys.argv[4])
print(json.dumps({"access_grants":[
 {"name":"e2e-target","real_prefix":target+"/32","allowed_user_ids":[user],"permissions":[{"protocol":"icmp"},{"protocol":"tcp","ports":"443"}],"enabled":True},
 {"name":"e2e-dns","real_prefix":dns+"/32","allowed_user_ids":[user,other],"permissions":[{"protocol":"udp","ports":"53"}],"enabled":True}
]}))' "$TARGET_REAL" "$DNS_REAL" "$ADMIN_USER_ID" "$B_USER_ID")
ACCESS_GRANTS_CODE=$(curl -sS -o "$ACCESS_GRANTS_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -X PUT -d "$ACCESS_GRANTS_BODY" "$ACCESS_GRANTS_URL")
if [ "$ACCESS_GRANTS_CODE" != "200" ]; then echo "overlay access grants update failed: $ACCESS_GRANTS_CODE"; cat "$ACCESS_GRANTS_JSON"; exit 1; fi

ACCESS_GRANTS_APPLIED=0
for _ in $(seq 1 200); do
  if grep -q '"real_access_grants":2' "$GW_LOG" &&
    grep -q 'datapath policy applied' "$GW_LOG"; then ACCESS_GRANTS_APPLIED=1; break; fi
  sleep 0.1
done
if [ "$ACCESS_GRANTS_APPLIED" -ne 1 ]; then echo "gateway did not apply access grants"; tail -80 "$GW_LOG"; exit 1; fi
SESSION_AUTH_OK=0
for _ in $(seq 1 200); do
  AUTH_OK=$(metric_value 'tgateway_session_auth_total{result="ok"}')
  if [ "${AUTH_OK:-0}" -ge 2 ]; then SESSION_AUTH_OK=1; break; fi
  sleep 0.1
done
if [ "$SESSION_AUTH_OK" -ne 1 ]; then echo "gateway did not authorize both sessions"; tail -80 "$GW_LOG"; exit 1; fi
CLIENTS_OK=0
for _ in $(seq 1 200); do
  if grep -q '"clients":2' "$GW_LOG"; then CLIENTS_OK=1; break; fi
  sleep 0.1
done
if [ "$CLIENTS_OK" -ne 1 ]; then echo "gateway did not see both clients"; tail -80 "$GW_LOG"; exit 1; fi

PING_OK=0
PING2_OK=0
for _ in $(seq 1 60); do
  if [ "$PING_OK" -eq 0 ] && ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" >/tmp/tp-gw-e2e-ping 2>&1; then PING_OK=1; fi
  if [ "$PING2_OK" -eq 0 ] && ip netns exec "$NS2" ping -c 1 -W 2 -I "$VIP2" "$TARGET" >/tmp/tp-gw-e2e-ping2 2>&1; then PING2_OK=1; fi
  if [ "$PING_OK" -eq 1 ] && [ "$PING2_OK" -eq 1 ]; then break; fi
  sleep 0.25
done
if [ "$PING_OK" -ne 1 ]; then
  echo "overlay ping failed (client 1)"; cat /tmp/tp-gw-e2e-ping; tail -80 "$GW_LOG"; cat "$CLIENT_LOG"; exit 1
fi
if [ "$PING2_OK" -ne 1 ]; then
  echo "overlay ping failed (client 2)"; cat /tmp/tp-gw-e2e-ping2; tail -80 "$GW_LOG"; cat "$CLIENT2_LOG"; exit 1
fi

UDP_OK=0
for _ in $(seq 1 20); do
  if udp_dns_client "$NS" "$VIP" "$DNS_VIRTUAL"; then UDP_OK=1; break; fi
  sleep 0.5
done
if [ "$UDP_OK" -ne 1 ]; then
  echo "overlay UDP DNS query failed (client 1)"; tail -80 "$GW_LOG"; tail -40 "$CLIENT_LOG"; exit 1
fi
if ! udp_dns_client "$NS2" "$VIP2" "$DNS_VIRTUAL"; then
  echo "overlay UDP DNS query failed (client 2)"; tail -80 "$GW_LOG"; tail -40 "$CLIENT2_LOG"; exit 1
fi

CURL_CODE=$(https_client "$NS" "$VIP")
if [ "$CURL_CODE" != "200" ]; then
  echo "overlay HTTPS failed (client 1): $CURL_CODE"; tail -40 "$CLIENT_LOG"; exit 1
fi
CURL_CODE2=$(https_client "$NS2" "$VIP2")
if [ "$CURL_CODE2" != "200" ]; then
  echo "overlay HTTPS failed (client 2): $CURL_CODE2"; tail -40 "$CLIENT2_LOG"; exit 1
fi

DEFAULT_TARGET=$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1],strict=False).network_address + 82)' "$ROUTE")
DROP_BEFORE=$(metric_value 'tgateway_drops_total{reason="destination_denied"}') ||
  { echo "destination_denied metric unavailable"; exit 1; }
ip netns exec "$NS" ping -c 1 -W 1 -I "$VIP" "$DEFAULT_TARGET" >/dev/null 2>&1 && { echo "default-drop target was reachable"; exit 1; }
ip netns exec "$NS" timeout 2 bash -c "exec 3<>/dev/tcp/$TARGET/22" >/dev/null 2>&1
PORT_DENY_RC=$?
sleep 0.5
DROP_AFTER=$(metric_value 'tgateway_drops_total{reason="destination_denied"}') ||
  { echo "destination_denied metric unavailable after probe"; exit 1; }
[ "$DROP_AFTER" -gt "$DROP_BEFORE" ] ||
  { echo "destination_denied did not increase ($DROP_BEFORE -> $DROP_AFTER)"; exit 1; }
NFT_TABLE=$(nft list table ip tpgw)
for token in active_src allowed_dst deny-unmapped-dst deny-unbound-src; do
  printf '%s\n' "$NFT_TABLE" | grep -q "$token" || { echo "nft table missing $token"; exit 1; }
done
if printf '%s\n' "$NFT_TABLE" | grep -qE 'acl[-_]d(ynamic|efault)'; then
  echo "nft table still contains legacy ACL chains"; exit 1
fi
for ns in "$NS" "$NS2"; do
  if ip netns exec "$ns" ip route show | grep -q '^0.0.0.0/0 dev tpovl0'; then
    echo "client $ns installed a default route through TUN"; exit 1
  fi
done

# Graceful gateway restart: identity/mappings/access-grant ACL are retained and the
# test client reconnects through the relay. The config still contains the
# already-consumed invite; the center resolves the known PeerID from
# known_peers, so restart must succeed without generating another invite.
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
if ! wait_stream_count "$CLIENT_LOG" 2 || ! wait_stream_count "$CLIENT2_LOG" 2; then
  echo "clients did not reconnect after graceful restart"; tail -40 "$CLIENT_LOG"; tail -40 "$CLIENT2_LOG"; exit 1
fi
wait_ping "$NS" "$VIP" || { echo "client 1 ping failed after graceful restart"; exit 1; }
wait_ping "$NS2" "$VIP2" || { echo "client 2 ping failed after graceful restart"; exit 1; }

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
if ! wait_stream_count "$CLIENT_LOG" 3 || ! wait_stream_count "$CLIENT2_LOG" 3; then
  echo "clients did not reconnect after SIGKILL restart"; tail -40 "$CLIENT_LOG"; tail -40 "$CLIENT2_LOG"; exit 1
fi
wait_ping "$NS" "$VIP" || { echo "client 1 ping failed after SIGKILL restart"; exit 1; }
wait_ping "$NS2" "$VIP2" || { echo "client 2 ping failed after SIGKILL restart"; exit 1; }

# Relay failover: kill the relay currently carrying client 1 and verify both
# clients move to the surviving relay without a new join.
ACTIVE_RELAY=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("active_relay") or "")' "$CLIENT_READY")
if [ -z "$ACTIVE_RELAY" ]; then echo "client 1 has no active relay in ready state"; cat "$CLIENT_READY"; exit 1; fi
case "$ACTIVE_RELAY" in
  */udp/$RELAY_PORT/*) KILLED_RELAY_PORT=$RELAY_PORT; SURVIVING_RELAY_PORT=$RELAY2_PORT; RELAY_PID_OLD=$RELAY_PID; RELAY_PID= ;;
  */udp/$RELAY2_PORT/*) KILLED_RELAY_PORT=$RELAY2_PORT; SURVIVING_RELAY_PORT=$RELAY_PORT; RELAY_PID_OLD=$RELAY2_PID; RELAY2_PID= ;;
  *) echo "unexpected active relay $ACTIVE_RELAY"; exit 1 ;;
esac
STREAMS_BEFORE=$(grep -c 'overlay data stream ready' "$CLIENT_LOG")
kill -9 "$RELAY_PID_OLD" 2>/dev/null; wait "$RELAY_PID_OLD" 2>/dev/null
FAILOVER_OK=0
for _ in $(seq 1 1200); do
  CURRENT_RELAY=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("active_relay") or "")' "$CLIENT_READY" 2>/dev/null)
  case "$CURRENT_RELAY" in *"/udp/$SURVIVING_RELAY_PORT/"*)
    if [ "$(grep -c 'overlay data stream ready' "$CLIENT_LOG")" -gt "$STREAMS_BEFORE" ] &&
       ping_client "$NS" "$VIP" && ping_client "$NS2" "$VIP2"; then FAILOVER_OK=1; break; fi ;;
  esac
  sleep 0.1
done
if [ "$FAILOVER_OK" -ne 1 ]; then
  echo "relay failover failed (killed=$KILLED_RELAY_PORT active=$CURRENT_RELAY)"
  tail -60 "$CLIENT_LOG"; tail -40 "$CLIENT2_LOG"; tail -40 "$GW_LOG"; exit 1
fi

# Engine restart: stop the driver gracefully, then unlock again with the saved
# device key/credential against the same net-helper.
STREAMS_BEFORE=$(grep -c 'overlay data stream ready' "$CLIENT_LOG")
kill "$CLIENT_PID" 2>/dev/null
wait_pid_gone "$CLIENT_PID" || { echo "engine did not stop for restart"; exit 1; }
CLIENT_PID=
for _ in $(seq 1 100); do
  ip netns exec "$NS" ip link show tpovl0 >/dev/null 2>&1 || break
  sleep 0.1
done
CLIENT_PID=$(start_client "$NS" "$CLIENT_STATE" "$CLIENT_READY" "$CLIENT_LOG" "$HELPER_SOCK" "$HELPER_TOKEN" "gateway-e2e-client" "$HELPER_LOG") || exit 1
VIP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT_READY")
ENGINE_RESTART_OK=0
for _ in $(seq 1 150); do
  if grep -q 'overlay client unlocked' "$CLIENT_LOG" && ping_client "$NS" "$VIP" "$TARGET"; then ENGINE_RESTART_OK=1; break; fi
  sleep 0.1
done
if [ "$ENGINE_RESTART_OK" -ne 1 ]; then
  echo "engine restart recovery failed"; tail -80 "$CLIENT_LOG"; tail -40 "$HELPER_LOG"; exit 1
fi

# Lease expiry: freeze the engine past overlay.lease_ttl, then resume. The
# heartbeat must re-join and traffic must recover (possibly with a new VIP).
kill -STOP "$CLIENT_PID"
sleep 10
kill -CONT "$CLIENT_PID"
LEASE_OK=0
for _ in $(seq 1 400); do
  if grep -q 'overlay re-joined after lease expiry' "$CLIENT_LOG"; then
    VIP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT_READY" 2>/dev/null)
    if [ -n "$VIP" ] && ping_client "$NS" "$VIP" "$TARGET"; then LEASE_OK=1; break; fi
  fi
  sleep 0.1
done
if [ "$LEASE_OK" -ne 1 ]; then
  echo "lease expiry re-join failed"; tail -80 "$CLIENT_LOG"; tail -40 "$CENTER_LOG"; exit 1
fi
if ! grep -q 'overlay client leases expired' "$CENTER_LOG"; then
  echo "center did not expire the frozen client lease"; tail -40 "$CENTER_LOG"; exit 1
fi

# Net-helper crash: the engine keeps the overlay session alive, rebuilds its
# capture when the helper comes back, and traffic resumes. The restarted helper
# must first recover the stale TUN/journal left by SIGKILL.
kill -9 "$HELPER_PID" 2>/dev/null
wait_pid_gone "$HELPER_PID" || { echo "old net-helper did not exit"; exit 1; }
HELPER_PID=
rm -f "$HELPER_SOCK" "$HELPER_CONDUIT"
HELPER_PID=$(start_helper "$NS" "$HELPER_STATE" "$HELPER_SOCK" "$HELPER_CONDUIT" "$HELPER_TOKEN" "$HELPER_LOG") || exit 1
RECOVER_OK=0
for _ in $(seq 1 300); do
  if grep -q 'local capture recovered' "$CLIENT_LOG" && ping_client "$NS" "$VIP" "$TARGET"; then RECOVER_OK=1; break; fi
  sleep 0.1
done
if [ "$RECOVER_OK" -ne 1 ]; then
  echo "client did not recover after net-helper restart"
  tail -80 "$CLIENT_LOG"; echo "== helper =="; tail -80 "$HELPER_LOG"; exit 1
fi
if ! grep -q 'recovering stale net-helper capture' "$HELPER_LOG"; then
  echo "restarted net-helper did not recover its stale journal"; tail -80 "$HELPER_LOG"; exit 1
fi
if ! wait_ping "$NS2" "$VIP2"; then echo "client 2 lost traffic after helper restart"; exit 1; fi

# Account switch on the same installation: logout clears only the login state;
# B enrolls with the saved device key and must get the same PeerID and VIP.
PEER_BEFORE=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$CLIENT2_READY")
VIP_BEFORE=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT2_READY")
wait_ping "$NS2" "$VIP2" || { echo "admin client 2 lost target access before switch"; exit 1; }

kill "$CLIENT2_PID" 2>/dev/null
wait "$CLIENT2_PID" 2>/dev/null; CLIENT2_PID=
ip netns exec "$NS2" "$CLIENT_BIN" \
  -center "/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1/p2p/$PEER_ID" \
  -state "$CLIENT2_STATE" -logout
if [ $? -ne 0 ]; then echo "client 2 logout failed"; exit 1; fi
CLIENT2_PID=$(start_client "$NS2" "$CLIENT2_STATE" "$CLIENT2_READY" "$CLIENT2_LOG" \
  "$HELPER2_SOCK" "$HELPER2_TOKEN" "gateway-e2e-client-2" "$HELPER2_LOG" "$B_USER" "$B_PASS") || exit 1
PEER_AFTER=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$CLIENT2_READY")
VIP2=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT2_READY")
if [ "$PEER_BEFORE" != "$PEER_AFTER" ] || [ "$VIP_BEFORE" != "$VIP2" ]; then
  echo "account switch changed identity: peer $PEER_BEFORE -> $PEER_AFTER vip $VIP_BEFORE -> $VIP2"; exit 1
fi

B_DNS_OK=0
for _ in $(seq 1 100); do
  if udp_dns_client "$NS2" "$VIP2" "$DNS_VIRTUAL"; then B_DNS_OK=1; break; fi
  sleep 0.2
done
if [ "$B_DNS_OK" -ne 1 ]; then echo "user B DNS access failed"; tail -60 "$CLIENT2_LOG"; exit 1; fi
ip netns exec "$NS2" ping -c 1 -W 2 -I "$VIP2" "$TARGET" >/dev/null 2>&1 &&
  { echo "user B reached the admin-only target"; exit 1; }

B_DEVICE_ID=$(curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/users/$B_USER_ID/devices" |
  python3 -c 'import json,sys
d=json.load(sys.stdin)
for row in d.get("devices") or []:
    if row.get("peer_id") == sys.argv[1]:
        print(row["id"]); raise SystemExit(0)
raise SystemExit(1)' "$PEER_AFTER") || { echo "user B device row missing"; exit 1; }
wait_device_online "$B_USER_ID" "$PEER_AFTER" 1 ||
  { echo "user B device did not show online"; exit 1; }
wait_device_online "$ADMIN_USER_ID" "$PEER_AFTER" 0 ||
  { echo "admin device row still online after switch"; exit 1; }

# Same-account re-login in a second netns: the new stream must replace the old
# one and the old engine must exit with a superseded-session failure.
cp "$CLIENT2_STATE" "$CLIENT3_STATE"
mkdir -p "$HELPER3_STATE"
python3 -c 'import secrets; print(secrets.token_hex(32))' > "$HELPER3_TOKEN"
chmod 600 "$HELPER3_TOKEN"
HELPER3_PID=$(start_helper "$ENROLL_NS" "$HELPER3_STATE" "$HELPER3_SOCK" \
  "$HELPER3_CONDUIT" "$HELPER3_TOKEN" "$HELPER3_LOG") || exit 1
CLIENT3_PID=$(start_client "$ENROLL_NS" "$CLIENT3_STATE" "$CLIENT3_READY" "$CLIENT3_LOG" \
  "$HELPER3_SOCK" "$HELPER3_TOKEN" "gateway-e2e-client-2" "$HELPER3_LOG" "$B_USER" "$B_PASS") || exit 1
PEER_DUP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$CLIENT3_READY")
VIP_DUP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT3_READY")
if [ "$PEER_DUP" != "$PEER_AFTER" ] || [ "$VIP_DUP" != "$VIP2" ]; then
  echo "duplicate login changed identity: peer $PEER_DUP vip $VIP_DUP"; exit 1
fi
SUPERSEDED=0
for _ in $(seq 1 150); do
  if ! kill -0 "$CLIENT2_PID" 2>/dev/null; then SUPERSEDED=1; break; fi
  sleep 0.2
done
if [ "$SUPERSEDED" -ne 1 ]; then
  echo "old session was not superseded"; tail -60 "$CLIENT2_LOG"; exit 1
fi
wait "$CLIENT2_PID" 2>/dev/null; CLIENT2_PID=
if ! grep -q 'overlay session failed' "$CLIENT2_LOG"; then
  echo "superseded client did not report a fatal session error"; tail -60 "$CLIENT2_LOG"; exit 1
fi
DUP_DNS_OK=0
for _ in $(seq 1 100); do
  if udp_dns_client "$ENROLL_NS" "$VIP_DUP" "$DNS_VIRTUAL"; then DUP_DNS_OK=1; break; fi
  sleep 0.2
done
if [ "$DUP_DNS_OK" -ne 1 ]; then echo "replacement session has no DNS access"; tail -60 "$CLIENT3_LOG"; exit 1; fi

# Center restart with a persistent store: bindings survive, sessions are
# memory-only, so the client may need to rejoin; traffic must recover.
CENTER_RESTART=0
if [ -n "$STORE_DSN" ]; then
  CENTER_RESTART=1
  kill "$CENTER_PID" 2>/dev/null
  wait "$CENTER_PID" 2>/dev/null; CENTER_PID=
  sleep 1
  "$TCENTER_BIN" -c "$CONFIG" >> "$CENTER_LOG" 2>&1 &
  CENTER_PID=$!
  READY=0
  for _ in $(seq 1 300); do
    if curl -fsS "$ADMIN_BASE/v1/healthz" >/dev/null 2>&1; then READY=1; break; fi
    sleep 0.1
  done
  if [ "$READY" -ne 1 ]; then echo "center did not restart"; tail -80 "$CENTER_LOG"; exit 1; fi
  LOGIN_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -c "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -d "$LOGIN_BODY" "$ADMIN_BASE/v1/auth/local/login")
  if [ "$LOGIN_CODE" != "200" ]; then echo "admin login after center restart failed: $LOGIN_CODE"; exit 1; fi
  RESTART_DNS_OK=0
  for _ in $(seq 1 600); do
    if udp_dns_client "$ENROLL_NS" "$VIP_DUP" "$DNS_VIRTUAL"; then RESTART_DNS_OK=1; break; fi
    sleep 0.2
  done
  if [ "$RESTART_DNS_OK" -ne 1 ]; then
    echo "session did not survive center restart"; tail -80 "$CENTER_LOG"; tail -60 "$CLIENT3_LOG"; exit 1
  fi
else
  echo "NOTE: memory store; skipping center restart session adoption"
fi

# Membership removal shrinks the authorization; re-adding lets the same
# installation unlock and rejoin with the same device key.
REMOVE_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -X DELETE \
  "$ADMIN_BASE/v1/networks/$NETWORK_ID/members/$B_USER_ID")
if [ "$REMOVE_CODE" != "200" ]; then echo "member removal failed: $REMOVE_CODE"; exit 1; fi
REMOVED=0
for _ in $(seq 1 150); do
  if ! kill -0 "$CLIENT3_PID" 2>/dev/null; then REMOVED=1; break; fi
  sleep 0.2
done
if [ "$REMOVED" -ne 1 ]; then echo "client survived network membership removal"; exit 1; fi
wait "$CLIENT3_PID" 2>/dev/null; CLIENT3_PID=
if udp_dns_client "$ENROLL_NS" "$VIP_DUP" "$DNS_VIRTUAL"; then
  echo "removed member still reached the target"; exit 1
fi
ADD_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$B_USER\"}" "$ADMIN_BASE/v1/networks/$NETWORK_ID/members")
if [ "$ADD_CODE" != "200" ]; then echo "member re-add failed: $ADD_CODE"; exit 1; fi
CLIENT3_PID=$(start_client "$ENROLL_NS" "$CLIENT3_STATE" "$CLIENT3_READY" "$CLIENT3_LOG" \
  "$HELPER3_SOCK" "$HELPER3_TOKEN" "gateway-e2e-client-2" "$HELPER3_LOG" "$B_USER" "$B_PASS") || exit 1
VIP_DUP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT3_READY")
READD_DNS_OK=0
for _ in $(seq 1 150); do
  if udp_dns_client "$ENROLL_NS" "$VIP_DUP" "$DNS_VIRTUAL"; then READD_DNS_OK=1; break; fi
  sleep 0.2
done
if [ "$READD_DNS_OK" -ne 1 ]; then echo "member did not recover after re-add"; exit 1; fi

# Device revocation is permanent for this (user, peer) row: traffic stops and
# the user-detail API reports the row revoked and offline.
B_DEVICE_ID=$(curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/users/$B_USER_ID/devices" |
  python3 -c 'import json,sys
d=json.load(sys.stdin)
for row in d.get("devices") or []:
    if row.get("peer_id") == sys.argv[1] and row.get("status") == "active":
        print(row["id"]); raise SystemExit(0)
raise SystemExit(1)' "$PEER_DUP") || { echo "active device row missing"; exit 1; }
REVOKE_CODE=$(curl -sS -o "$TMP/revoke-session.json" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -X DELETE \
  "$ADMIN_BASE/v1/users/$B_USER_ID/devices/$B_DEVICE_ID")
if [ "$REVOKE_CODE" != "200" ]; then echo "device revoke failed: $REVOKE_CODE"; cat "$TMP/revoke-session.json"; exit 1; fi
REVOKED=0
for _ in $(seq 1 150); do
  if ! kill -0 "$CLIENT3_PID" 2>/dev/null; then REVOKED=1; break; fi
  sleep 0.2
done
if [ "$REVOKED" -ne 1 ]; then echo "client survived device revocation"; exit 1; fi
wait "$CLIENT3_PID" 2>/dev/null; CLIENT3_PID=
if udp_dns_client "$ENROLL_NS" "$VIP_DUP" "$DNS_VIRTUAL"; then
  echo "revoked device still reached the target"; exit 1
fi
wait_device_online "$B_USER_ID" "$PEER_DUP" 0 ||
  { echo "revoked device still reported online"; exit 1; }
echo "session lifecycle checks passed (switch/dup/center_restart=$CENTER_RESTART/member/revoke)"

# Every invite must be consumed or revoked by the end of the test.
PENDING_INVITES=$(curl -fsS -b "$COOKIE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/gateway-invites" |
  python3 -c 'import json,sys;print(len(json.load(sys.stdin).get("invites") or []))')
if [ "$PENDING_INVITES" != "0" ]; then
  echo "pending gateway invites remain: $PENDING_INVITES"; exit 1
fi
if [ -n "$STORE_DSN" ]; then
  if command -v psql >/dev/null 2>&1; then
    INVITE_ROWS=$(psql "$STORE_DSN" -qAt -v ON_ERROR_STOP=1 -c \
      "SELECT count(*) FROM teleporter_gateway_invites i JOIN teleporter_networks n ON n.uid = i.network_uid WHERE n.id = '$NETWORK_ID'") || {
      echo "failed to count gateway invite rows"; exit 1; }
    if [ "$INVITE_ROWS" != "0" ]; then
      echo "gateway invite rows remain: $INVITE_ROWS"; exit 1
    fi
    echo "gateway invite rows cleaned up"
  else
    echo "NOTE: psql unavailable; skipped database invite-row cleanup check"
  fi
fi
echo "invite lifecycle checks passed (pending invites=0)"

# Graceful engine shutdown must stop every helper and remove TUN, routes and
# journals for all clients.
for pid in "$CLIENT_PID" "$CLIENT2_PID" "$CLIENT3_PID"; do
  [ -n "$pid" ] && kill "$pid" 2>/dev/null
done
for pid in "$CLIENT_PID" "$CLIENT2_PID" "$CLIENT3_PID"; do
  [ -n "$pid" ] && wait "$pid" 2>/dev/null
done
CLIENT_PID=; CLIENT2_PID=; CLIENT3_PID=
for spec in "$NS:$HELPER_STATE:$HELPER_LOG" "$NS2:$HELPER2_STATE:$HELPER2_LOG" \
  "$ENROLL_NS:$HELPER3_STATE:$HELPER3_LOG"; do
  ns=${spec%%:*}; rest=${spec#*:}; state=${rest%%:*}; hlog=${rest#*:}
  STOP_OK=0
  for _ in $(seq 1 200); do
    tun_gone=0; journal_gone=0
    ip netns exec "$ns" ip link show tpovl0 >/dev/null 2>&1 || tun_gone=1
    [ -f "$state/capture.json" ] || journal_gone=1
    if [ "$tun_gone" -eq 1 ] && [ "$journal_gone" -eq 1 ]; then STOP_OK=1; break; fi
    sleep 0.1
  done
  if [ "$STOP_OK" -ne 1 ]; then
    echo "net-helper did not finish cleanup in $ns (tun_gone=$tun_gone journal_gone=$journal_gone)"
    tail -40 "$hlog"; exit 1
  fi
  if ip netns exec "$ns" ip route show | grep -q ' dev tpovl0'; then
    echo "net-helper left client routes in $ns"; exit 1
  fi
done

echo "== gateway status =="; curl -fsS "http://127.0.0.1:$GW_HEALTH_PORT/status"; echo
echo "== nft =="; nft list table ip tpgw
echo "== client routes =="; ip netns exec "$NS" ip route show
echo "== client log =="; tail -20 "$CLIENT_LOG"
echo "== client 2 log =="; tail -20 "$CLIENT2_LOG"
echo "== helper log =="; tail -20 "$HELPER_LOG"
echo "== helper 2 log =="; tail -20 "$HELPER2_LOG"
echo "== gateway tail =="; tail -20 "$GW_LOG"
echo "gateway_e2e_ok vip=$VIP vip2=$VIP2 target=$TARGET udp=$UDP_OK curl=$CURL_CODE curl2=$CURL_CODE2 session_switch=1 superseded=1 center_restart=$CENTER_RESTART"

cleanup
trap - EXIT
rm -f /tmp/tp-gw-e2e-ping /tmp/tp-gw-e2e-ping2
