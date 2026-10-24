#!/bin/bash
# Real tcenter-driven L3 overlay E2E:
#   tcenter (DeviceAuth enrollment + registry Node auth)
#     -> gateway enrolls with a network token (registry protocol)
#     -> client enrolls with username/password (ClientID) and signs overlay join/heartbeat
#     -> client TUN -> relay -> gateway TUN -> DNAT/SNAT -> LAN target
#
# Requires root, TCENTER_BIN, BIN, and TP_CENTER_PASS (admin password; never
# commit a password). Without STORE_DSN the tcenter uses its in-memory store.
# With STORE_DSN (Postgres) the script also restarts tcenter and verifies
# overlay-state rehydrate; use a fresh database.
#
# Set TRELAY_BIN to run the real trelay instead of the PoC's embedded relay.
# The real relay registers with tcenter and the gateway reserves on it.
# RELAY_COUNT=2 starts two real relays and verifies client failover when the
# active relay is killed.
#
# Example:
#   BIN=/root/tp-e2e-real/tp-overlay-gateway-poc \
#   TRELAY_BIN=/root/tp-e2e-real/trelay RELAY_COUNT=2 \
#   TCENTER_BIN=/root/tp-e2e-real/tcenter TP_CENTER_PASS=... \
#   STORE_DSN=postgres://... \
#   TARGET_REAL=192.168.31.80 GATEWAY_IP=192.168.31.90 LAN_IF=ens160 \
#     test/overlay/real-center-e2e.sh
set +e

BIN=${BIN:-}
TCENTER_BIN=${TCENTER_BIN:-}
TRELAY_BIN=${TRELAY_BIN:-}
RELAY_COUNT=${RELAY_COUNT:-1}
STORE_DSN=${STORE_DSN:-}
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
RELAY2_PORT=${RELAY2_PORT:-47013}
RELAY_HEALTH_INTERVAL=${RELAY_HEALTH_INTERVAL:-500ms}
REGISTRY_TTL=${REGISTRY_TTL:-60}
CENTER_PORT=${CENTER_PORT:-14501}
HTTP_PORT=${HTTP_PORT:-18090}
GW_P2P_PORT=${GW_P2P_PORT:-45001}
TIMEOUT=${TIMEOUT:-180}
SPOOF_IP=${SPOOF_IP:-10.240.99.99}
RELAY_PORTS=("$RELAY_PORT")
if [ "$RELAY_COUNT" = "2" ]; then
  RELAY_PORTS+=("$RELAY2_PORT")
fi

if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
  echo "BIN must point to the overlay-gateway-poc binary" >&2
  exit 2
fi
if [ -z "$TCENTER_BIN" ] || [ ! -x "$TCENTER_BIN" ]; then
  echo "TCENTER_BIN must point to the tcenter binary" >&2
  exit 2
fi
if [ -n "$TRELAY_BIN" ] && [ ! -x "$TRELAY_BIN" ]; then
  echo "TRELAY_BIN must point to an executable trelay binary" >&2
  exit 2
fi
if [ "$RELAY_COUNT" != "1" ] && [ "$RELAY_COUNT" != "2" ]; then
  echo "RELAY_COUNT must be 1 or 2" >&2
  exit 2
fi
if [ "$RELAY_COUNT" != "1" ] && [ -z "$TRELAY_BIN" ]; then
  echo "RELAY_COUNT > 1 requires TRELAY_BIN" >&2
  exit 2
fi
if [ -z "$TP_CENTER_PASS" ]; then
  echo "TP_CENTER_PASS must be set (admin password; test only)" >&2
  exit 2
fi
if ! [[ "$REGISTRY_TTL" =~ ^[0-9]+$ ]] || [ "$REGISTRY_TTL" -le 0 ]; then
  echo "REGISTRY_TTL must be a positive integer number of seconds" >&2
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
RELAYS_JSON=$TMP/relays.json
NODES_JSON=$TMP/nodes.json
HEALTH=$TMP/health.json
COOKIE=$TMP/cookies.txt
LOGIN=$TMP/login.json
NETWORK_JSON=$TMP/network.json
TOKEN_JSON=$TMP/token.json
ACL_JSON=$TMP/overlay-acl.json
WINDOW_JSON=$TMP/overlay-acl-window.json
WINDOW_RESTORE_JSON=$TMP/overlay-acl-window-restore.json
WINDOW_DENY=$TMP/window-deny.txt
WINDOW_ALLOW=$TMP/window-allow.txt
ACL_AFTER=$TMP/overlay-acl-after.json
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
PORT_DENY=$TMP/port-deny.txt
PORT_DEFAULT=$TMP/port-default.txt
FAILOVER_PING=$TMP/failover-ping.txt
RELAY_READD_PING=$TMP/relay-readd-ping.txt
PAUSED_PING=$TMP/paused-ping.txt
REJOIN_PING=$TMP/rejoin-ping.txt
RESTART_PING=$TMP/restart-ping.txt
REVOKED_PING=$TMP/revoked-ping.txt
NFT=$TMP/nft.txt
NFT_ACL=$TMP/nft-acl.txt
CENTER_PID=
GWPID=
CLPID=
RELAY_PIDS=()
RELAY_LOGS=()
RELAY_FULLS=()
RELAY_PEERS=()
RELAY_ADDRS=()
RELAY_FULL=
RELAY_PEER=
RELAY_READY=0
RELAY_REGISTERED=0
RELAY_IN_STATE=0
RELAY_COUNT_IN_STATE=0
CLIENT_RELAY_COUNT=0
FAILOVER=0
FAILOVER_PING_RC=1
KILLED_RELAY_PORT=
KILLED_RELAY_INDEX=-1
STREAMS_BEFORE=0
RELAY_HEALTH_UPDATED=0
CENTER_REREGISTERED=0
RELAY_RESTARTED=0
RELAY_REMOVED_STATE=0
RELAY_READDED=0
RELAY_READDED_STATE=0
RELAY_READD_PING_RC=1
GW_READY_EPOCH=0
GW_PEER=
NODE_KEEPALIVE=0
WINDOW_PUT_CODE=0
WINDOW_ACTIVATED=0
WINDOW_DENY_RC=0
WINDOW_EXPIRED=0
WINDOW_ALLOW_RC=1
WINDOW_RESTORE_CODE=0
WINDOW_RESTORED=0

cleanup() {
  set +e
  [ -n "$CLPID" ] && kill "$CLPID" 2>/dev/null
  [ -n "$GWPID" ] && kill "$GWPID" 2>/dev/null
  for pid in "${RELAY_PIDS[@]}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  [ -n "$CENTER_PID" ] && kill "$CENTER_PID" 2>/dev/null
  sleep 0.8
  [ -n "$CLPID" ] && kill -9 "$CLPID" 2>/dev/null
  [ -n "$GWPID" ] && kill -9 "$GWPID" 2>/dev/null
  for pid in "${RELAY_PIDS[@]}"; do
    [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
  done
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
  "$NETWORK_JSON" "$TOKEN_JSON" "$ACL_JSON" "$ACL_AFTER" "$REVOKE_JSON" \
  "$WINDOW_JSON" "$WINDOW_RESTORE_JSON" "$WINDOW_DENY" "$WINDOW_ALLOW" "$RELAYS_JSON" "$NODES_JSON" \
  "$GW_STATE" "$GW_BINDINGS" "$CLIENT_READY" "$GLOG" "$CLOG" "$PING" "$PING2" \
  "$CURL" "$BODY" "$DENY" "$SPOOF" "$PORT_DENY" "$PORT_DEFAULT" \
  "$FAILOVER_PING" "$RELAY_READD_PING" "$PAUSED_PING" "$REJOIN_PING" "$RESTART_PING" "$REVOKED_PING" "$NFT" "$NFT_ACL"

cat > "$CONFIG" <<EOF
tcenter:
  listen: [/ip4/0.0.0.0/udp/$CENTER_PORT/quic-v1]
  identity_key: $TMP/tcenter.key
  http_listen: 127.0.0.1:$HTTP_PORT
  lease_ttl: ${REGISTRY_TTL}s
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
  log:
    level: info
EOF

ADMIN_BASE="http://127.0.0.1:$HTTP_PORT"
start_center() {
  "$TCENTER_BIN" -c "$CONFIG" >> "$CENTER_LOG" 2>&1 &
  CENTER_PID=$!
  READY=0
  for _ in $(seq 1 200); do
    if curl -fsS "$ADMIN_BASE/v1/healthz" > "$HEALTH" 2>/dev/null; then READY=1; break; fi
    sleep 0.1
  done
  if [ "$READY" -ne 1 ]; then
    echo "tcenter did not become ready"; cat "$CENTER_LOG"; return 1
  fi
  PEER_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$HEALTH")
  cat > "$CENTER_STATE" <<EOF
{"peer_id":"$PEER_ID","addrs":["/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1"]}
EOF
  return 0
}

login_admin() {
  LOGIN_BODY=$(python3 -c 'import json,sys;print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' \
    "$ADMIN_USER" "$TP_CENTER_PASS")
  LOGIN_CODE=$(curl -sS -o "$LOGIN" -w '%{http_code}' -c "$COOKIE" \
    -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
    -d "$LOGIN_BODY" "$ADMIN_BASE/v1/auth/local/login")
  if [ "$LOGIN_CODE" != "200" ]; then
    echo "admin login failed: $LOGIN_CODE"; cat "$LOGIN"; return 1
  fi
  return 0
}

: > "$CENTER_LOG"
start_center || exit 1
login_admin || exit 1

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

RELAY_OPTS=(-relay-listen "/ip4/$VETH_PREFIX.1/udp/$RELAY_PORT/quic-v1")
if [ -n "$TRELAY_BIN" ]; then
  for i in "${!RELAY_PORTS[@]}"; do
    port=${RELAY_PORTS[$i]}
    relay_config=$TMP/trelay-$i.yaml
    relay_log=$TMP/trelay-$i.log
    cat > "$relay_config" <<EOF
trelay:
  listen: [/ip4/$VETH_PREFIX.1/udp/$port/quic-v1]
  identity_key: $TMP/trelay-$i.key
  tcenter_endpoints: [/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1/p2p/$PEER_ID]
  register_interval: 2s
  announce_addrs: [/ip4/$VETH_PREFIX.1/udp/$port/quic-v1]
  limits:
    max_circuits: 1024
    reservation_ttl: 1h
    buffer_size: 2048
  log:
    level: info
EOF
    "$TRELAY_BIN" -c "$relay_config" > "$relay_log" 2>&1 &
    RELAY_PIDS[$i]=$!
    RELAY_LOGS[$i]=$relay_log
  done
  RELAY_READY=1
  for i in "${!RELAY_PORTS[@]}"; do
    relay_log=${RELAY_LOGS[$i]}
    ready=0
    for _ in $(seq 1 200); do
      if grep -q 'trelay relay service ready' "$relay_log"; then ready=1; break; fi
      sleep 0.1
    done
    if [ "$ready" -ne 1 ]; then
      echo "real trelay[$i] did not become ready"; cat "$relay_log"; exit 1
    fi
  done
  RELAY_REGISTERED=1
  for i in "${!RELAY_PORTS[@]}"; do
    port=${RELAY_PORTS[$i]}
    relay_line=
    for _ in $(seq 1 200); do
      RELAYS_CODE=$(curl -sS -o "$RELAYS_JSON" -w '%{http_code}' -b "$COOKIE" \
        -H "Origin: $ADMIN_BASE" "$ADMIN_BASE/v1/relays")
      if [ "$RELAYS_CODE" = "200" ]; then
        relay_line=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
port=sys.argv[2]
for r in d.get("relays") or []:
    for a in r.get("addrs") or []:
        if "/udp/"+port+"/" in a:
            print(r["peer_id"], a)
            raise SystemExit
raise SystemExit(1)' "$RELAYS_JSON" "$port" 2>/dev/null)
        if [ -n "$relay_line" ]; then break; fi
      fi
      sleep 0.1
    done
    if [ -z "$relay_line" ]; then
      RELAY_REGISTERED=0
      echo "real trelay[$i] did not register with tcenter"
      for log in "${RELAY_LOGS[@]}"; do cat "$log"; done
      cat "$RELAYS_JSON"
      exit 1
    fi
    read -r peer addr <<< "$relay_line"
    RELAY_PEERS[$i]=$peer
    RELAY_ADDRS[$i]=$addr
    RELAY_FULLS[$i]="$addr/p2p/$peer"
    echo "real trelay[$i] ready peer=$peer addr=$addr"
  done
  RELAY_FULL="${RELAY_FULLS[0]}"
  RELAY_PEER="${RELAY_PEERS[0]}"
  RELAY_LIST=$(IFS=,; echo "${RELAY_FULLS[*]}")
  RELAY_OPTS=(-relay-addrs "$RELAY_LIST")
  echo "real relays ready count=${#RELAY_FULLS[@]} list=$RELAY_LIST"
fi

"$BIN" -mode gateway \
  -center-state "$CENTER_STATE" \
  -real-prefix "$REAL_PREFIX" -target-real "$TARGET_REAL" \
  -gateway-ip "$GATEWAY_IP" \
  -lan-if "$LAN_IF" -tun tpovl0 -mtu "$MTU" \
  "${RELAY_OPTS[@]}" \
  -gateway-listen "/ip4/0.0.0.0/udp/$GW_P2P_PORT/quic-v1" \
  -enroll-token "$ENROLL_TOKEN" \
  -relay-health-interval "$RELAY_HEALTH_INTERVAL" \
  -state-file "$GW_STATE" -bindings-file "$GW_BINDINGS" -sync-interval 500ms \
  -timeout "${TIMEOUT}s" > "$GLOG" 2>&1 &
GWPID=$!
for _ in $(seq 1 200); do [ -f "$GW_STATE" ] && break; sleep 0.1; done
if [ ! -f "$GW_STATE" ]; then
  echo "gateway did not become ready"; cat "$GLOG"; echo "== center =="; cat "$CENTER_LOG"; exit 1
fi
GW_READY_EPOCH=$(date +%s)
GW_PEER=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["gateway"])' "$GW_STATE")
if [ -z "$GW_PEER" ]; then
  echo "gateway state has no peer id"; cat "$GW_STATE"; exit 1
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
GW_RELAY_COUNT=$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1])).get("relays") or []))' "$GW_STATE")
CLIENT_RELAY_COUNT=$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1])).get("relay_addrs") or []))' "$CLIENT_READY")
VIP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT_READY")
PREFIX=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["routes"][0])' "$CLIENT_READY")
DENY_TARGET=$(python3 -c "import ipaddress;print(ipaddress.ip_network('$PREFIX',strict=False).network_address + 81)")
DEVICE_ID=$(sed -n 's/.*client enrolled: device_id=\([0-9][0-9]*\).*/\1/p' "$CLOG" | head -1)
NETWORK_UID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("network"))' "$GW_STATE")
echo "center network_uid=$NETWORK_UID target=$TARGET vip=$VIP prefix=$PREFIX deny=$DENY_TARGET device_id=$DEVICE_ID relays=$GW_RELAY_COUNT client_relays=$CLIENT_RELAY_COUNT"
if [ -n "$TRELAY_BIN" ] && grep -q 'using external relay' "$GLOG" && \
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
rels=set(d.get("relays") or [])
expected=sys.argv[2:]
raise SystemExit(0 if expected and all(x in rels for x in expected) else 1)' "$GW_STATE" "${RELAY_FULLS[@]}" 2>/dev/null; then
  RELAY_IN_STATE=1
fi
RELAY_COUNT_IN_STATE=$GW_RELAY_COUNT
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

# Management overlay ACL: allow TCP/443 + ICMP from this VIP, deny TCP/22.
# The gateway must replace its default any/any target allow on the next sync.
ACL_BODY=$(python3 -c 'import json,sys
vip,target=sys.argv[1],sys.argv[2]
print(json.dumps({"rules":[
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"tcp","ports":"443","action":"allow","priority":20},
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"icmp","action":"allow","priority":20},
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"tcp","ports":"22","action":"deny","priority":10}
]}))' "$VIP" "$TARGET")
ACL_URL="$ADMIN_BASE/v1/networks/$NETWORK_ID/overlay-acl"
ACL_CODE=$(curl -sS -o "$ACL_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -X PUT -d "$ACL_BODY" "$ACL_URL")
ACL_RULES=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(len(d.get("rules",[])))' "$ACL_JSON" 2>/dev/null)
ACL_REVISION=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(d.get("revision",0))' "$ACL_JSON" 2>/dev/null)
ACL_APPLIED=0
for _ in $(seq 1 100); do
  if grep -q 'gateway ACL: 2 allow rules, 1 deny rules' "$GLOG"; then ACL_APPLIED=1; break; fi
  sleep 0.1
done
if [ "$ACL_CODE" != "200" ] || [ "$ACL_RULES" != "3" ] || [ "$ACL_APPLIED" -ne 1 ]; then
  echo "overlay ACL setup failed: code=$ACL_CODE rules=$ACL_RULES applied=$ACL_APPLIED"
  cat "$ACL_JSON"; tail -30 "$GLOG"; exit 1
fi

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

# ACL L4 dimensions via the management API: TCP/22 deny counter and TCP/4443
# default drop counter (neither port is allowed by the rules above).
ip netns exec "$NS" timeout 2 bash -c "exec 3<>/dev/tcp/$TARGET/22" > "$PORT_DENY" 2>&1
PORT_DENY_RC=$?
ip netns exec "$NS" timeout 2 bash -c "exec 3<>/dev/tcp/$TARGET/4443" > "$PORT_DEFAULT" 2>&1
PORT_DEFAULT_RC=$?
sleep 0.2
nft -a list table ip tpovl > "$NFT_ACL" 2>&1

# Kill the relay currently carrying the client stream and verify the client
# reconnects through the other pre-reserved relay without operator action.
if [ "$RELAY_COUNT" -gt 1 ]; then
  STREAMS_BEFORE=$(grep -c 'client stream ready #' "$CLOG")
  ACTIVE_RELAY=$(grep 'client stream ready #' "$CLOG" | tail -1 | sed 's/.* via relay //')
  ACTIVE_PORT=$(printf '%s' "$ACTIVE_RELAY" | sed -nE 's#.*/udp/([0-9]+)/.*#\1#p')
  KILL_IDX=-1
  for i in "${!RELAY_PORTS[@]}"; do
    if [ "${RELAY_PORTS[$i]}" = "$ACTIVE_PORT" ]; then KILL_IDX=$i; fi
  done
  if [ "$KILL_IDX" -lt 0 ]; then
    echo "active relay $ACTIVE_RELAY not found in RELAY_PORTS" >&2
  else
    KILLED_RELAY_PORT=${RELAY_PORTS[$KILL_IDX]}
    KILLED_RELAY_INDEX=$KILL_IDX
    kill "${RELAY_PIDS[$KILL_IDX]}" 2>/dev/null
    wait "${RELAY_PIDS[$KILL_IDX]}" 2>/dev/null
    for _ in $(seq 1 300); do
      if [ "$(grep -c 'client stream ready #' "$CLOG")" -gt "$STREAMS_BEFORE" ]; then
        NEW_RELAY=$(grep 'client stream ready #' "$CLOG" | tail -1 | sed 's/.* via relay //')
        NEW_PORT=$(printf '%s' "$NEW_RELAY" | sed -nE 's#.*/udp/([0-9]+)/.*#\1#p')
        if [ -n "$NEW_PORT" ] && [ "$NEW_PORT" != "$KILLED_RELAY_PORT" ]; then
          FAILOVER=1
          break
        fi
      fi
      sleep 0.1
    done
    ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$FAILOVER_PING" 2>&1
    FAILOVER_PING_RC=$?

    # The gateway must notice the dead relay, drop it from its center
    # registration, then re-add it when the relay comes back.
    for _ in $(seq 1 300); do
      if grep -q 'overlay gateway re-registered: relays=1' "$GLOG"; then
        RELAY_HEALTH_UPDATED=1
        break
      fi
      sleep 0.1
    done
    for _ in $(seq 1 300); do
      if grep 'overlay gateway registered' "$CENTER_LOG" | grep -q '"relay_addrs":1'; then
        CENTER_REREGISTERED=1
        break
      fi
      sleep 0.1
    done
    if [ -f "$GW_STATE" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if len(d.get("relays") or []) == 1 else 1)' "$GW_STATE" 2>/dev/null; then
      RELAY_REMOVED_STATE=1
    fi

    restart_log=$TMP/trelay-$KILL_IDX-restart.log
    "$TRELAY_BIN" -c "$TMP/trelay-$KILL_IDX.yaml" > "$restart_log" 2>&1 &
    RELAY_PIDS[$KILL_IDX]=$!
    RELAY_LOGS[$KILL_IDX]=$restart_log
    for _ in $(seq 1 200); do
      if grep -q 'trelay relay service ready' "$restart_log"; then
        RELAY_RESTARTED=1
        break
      fi
      sleep 0.1
    done
    for _ in $(seq 1 300); do
      if grep -q 'overlay gateway re-registered: relays=2' "$GLOG"; then
        RELAY_READDED=1
        break
      fi
      sleep 0.1
    done
    if [ -f "$GW_STATE" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if len(d.get("relays") or []) == 2 else 1)' "$GW_STATE" 2>/dev/null; then
      RELAY_READDED_STATE=1
    fi
    ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$RELAY_READD_PING" 2>&1
    RELAY_READD_PING_RC=$?
  fi
fi

# Scheduled ACL: add a temporary high-priority deny for TCP/443 inside a
# future time window. The gateway must ignore it before not_before, block
# traffic while active, and restore access after not_after.
WINDOW_START=$(($(date +%s) + 4))
WINDOW_END=$((WINDOW_START + 6))
WINDOW_BODY=$(python3 -c 'import json,sys
vip,target,before,after=sys.argv[1],sys.argv[2],int(sys.argv[3]),int(sys.argv[4])
print(json.dumps({"rules":[
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"tcp","ports":"443","action":"allow","priority":20},
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"icmp","action":"allow","priority":20},
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"tcp","ports":"22","action":"deny","priority":10},
 {"dest_prefix":target+"/32","src_prefix":vip+"/32","protocol":"tcp","ports":"443","action":"deny","priority":30,"not_before":before,"not_after":after}
]}))' "$VIP" "$TARGET" "$WINDOW_START" "$WINDOW_END")
WINDOW_PUT_CODE=$(curl -sS -o "$WINDOW_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -X PUT -d "$WINDOW_BODY" "$ACL_URL")
WINDOW_RULES=$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1])).get("rules",[])))' "$WINDOW_JSON" 2>/dev/null)
DENY_LOGS_BEFORE=$(grep -c 'gateway ACL: 2 allow rules, 2 deny rules' "$GLOG")
THREE_LOGS_BEFORE=$(grep -c 'gateway ACL: 2 allow rules, 1 deny rules' "$GLOG")
for _ in $(seq 1 200); do
  if [ "$(grep -c 'gateway ACL: 2 allow rules, 2 deny rules' "$GLOG")" -gt "$DENY_LOGS_BEFORE" ]; then
    WINDOW_ACTIVATED=1
    break
  fi
  sleep 0.1
done
ip netns exec "$NS" curl -k -sS --interface "$VIP" --max-time 5 \
  -o /dev/null -w 'window_deny=%{http_code}\n' "https://$TARGET/" > "$WINDOW_DENY" 2>&1
WINDOW_DENY_RC=$?
for _ in $(seq 1 200); do
  if [ "$(grep -c 'gateway ACL: 2 allow rules, 1 deny rules' "$GLOG")" -gt "$THREE_LOGS_BEFORE" ]; then
    WINDOW_EXPIRED=1
    break
  fi
  sleep 0.1
done
ip netns exec "$NS" curl -k -sS --interface "$VIP" --max-time 15 \
  -o /dev/null -w 'window_allow=%{http_code}\n' "https://$TARGET/" > "$WINDOW_ALLOW" 2>&1
WINDOW_ALLOW_RC=$?
WINDOW_RESTORE_CODE=$(curl -sS -o "$WINDOW_RESTORE_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -X PUT -d "$ACL_BODY" "$ACL_URL")
if [ "$WINDOW_RESTORE_CODE" = "200" ] && python3 -c 'import json,sys;sys.exit(0 if len(json.load(open(sys.argv[1])).get("rules",[]))==3 else 1)' "$WINDOW_RESTORE_JSON" 2>/dev/null; then
  WINDOW_RESTORED=1
fi
echo "== ACL time window (put=$WINDOW_PUT_CODE/$WINDOW_RULES activated=$WINDOW_ACTIVATED deny_rc=$WINDOW_DENY_RC expired=$WINDOW_EXPIRED allow_rc=$WINDOW_ALLOW_RC restore=$WINDOW_RESTORE_CODE/$WINDOW_RESTORED) =="
cat "$WINDOW_DENY" "$WINDOW_ALLOW" 2>/dev/null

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

# Persistence/rehydrate (Postgres store only): stop the center, restart it with
# the same identity key, and verify the overlay snapshot is restored while the
# existing client and gateway resume without re-enrolling.
RESTART_CHECK=0
[ -n "$STORE_DSN" ] && RESTART_CHECK=1
RESTORED=0
SYNC_RESUMED=0
HEARTBEAT_RECOVERED=0
ACL_RESTORED=0
RESTART_PING_RC=0
if [ "$RESTART_CHECK" = "1" ]; then
  sleep 1.5 # let the saver persist the re-joined binding
  PEER_ID_BEFORE=$PEER_ID
  FAILS_BEFORE=$(grep -c 'client heartbeat failed' "$CLOG")
  GW_SYNC_BEFORE=$(grep -c 'gateway sync: revision=' "$GLOG")
  kill "$CENTER_PID" 2>/dev/null
  wait "$CENTER_PID" 2>/dev/null
  CENTER_PID=
  sleep 1.5
  start_center || exit 1
  PEER_STABLE=0
  [ "$PEER_ID" = "$PEER_ID_BEFORE" ] && PEER_STABLE=1
  login_admin || exit 1
  for _ in $(seq 1 100); do
    if grep -q 'overlay state restored' "$CENTER_LOG"; then RESTORED=1; break; fi
    sleep 0.1
  done
  for _ in $(seq 1 100); do
    ACL_GET_CODE=$(curl -sS -o "$ACL_AFTER" -w '%{http_code}' -b "$COOKIE" \
      -H "Origin: $ADMIN_BASE" "$ACL_URL")
    if [ "$ACL_GET_CODE" = "200" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
rules=d.get("rules",[])
ok=len(rules)==3 and any(r.get("priority")==20 and r.get("action")=="allow" for r in rules) and any(r.get("priority")==10 and r.get("action")=="deny" for r in rules)
sys.exit(0 if ok else 1)' "$ACL_AFTER" 2>/dev/null; then
      ACL_RESTORED=1
      break
    fi
    sleep 0.1
  done
  for _ in $(seq 1 150); do
    if [ "$(grep -c 'gateway sync: revision=' "$GLOG")" -gt "$GW_SYNC_BEFORE" ]; then
      SYNC_RESUMED=1
      break
    fi
    sleep 0.1
  done
  if [ "$(grep -c 'client heartbeat failed' "$CLOG")" -gt "$FAILS_BEFORE" ]; then
    for _ in $(seq 1 100); do
      if grep -q 'client heartbeat recovered' "$CLOG"; then HEARTBEAT_RECOVERED=1; break; fi
      sleep 0.1
    done
  else
    # The outage was shorter than one heartbeat interval; no failure to recover.
    HEARTBEAT_RECOVERED=1
  fi
  ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$RESTART_PING" 2>&1
  RESTART_PING_RC=$?
  [ "$PEER_STABLE" -ne 1 ] && RESTORED=0
fi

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

# Registry Node liveness: the gateway registers its Node once and then only
# calls gateway_sync. Those syncs must keep last_seen fresh, otherwise the
# registry sweeper removes the Node after lease_ttl even though the gateway is
# healthy. Wait for the TTL to elapse, then verify the Node is still listed and
# was never swept.
NODE_AGE=$(( $(date +%s) - GW_READY_EPOCH ))
NODE_WAIT=$(( REGISTRY_TTL + 5 - NODE_AGE ))
if [ "$NODE_WAIT" -gt 0 ]; then sleep "$NODE_WAIT"; fi
NODES_CODE=$(curl -sS -o "$NODES_JSON" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" "$ADMIN_BASE/v1/networks/$NETWORK_ID/nodes")
if [ "$NODES_CODE" = "200" ] && python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if any(n.get("peer_id") == sys.argv[2] for n in d.get("nodes") or []) else 1)' \
  "$NODES_JSON" "$GW_PEER" 2>/dev/null; then
  NODE_KEEPALIVE=1
fi
GW_NODE_EXPIRED=0
grep 'nodes expired' "$CENTER_LOG" | grep -q "$GW_PEER" && GW_NODE_EXPIRED=1
if [ "$NODE_KEEPALIVE" -ne 1 ] || [ "$GW_NODE_EXPIRED" -ne 0 ]; then
  echo "gateway registry Node did not survive lease_ttl=${REGISTRY_TTL}s: code=$NODES_CODE listed=$NODE_KEEPALIVE expired_log=$GW_NODE_EXPIRED peer=$GW_PEER"
  cat "$NODES_JSON"; grep 'nodes expired' "$CENTER_LOG"; exit 1
fi

nft -a list table ip tpovl > "$NFT" 2>&1
sleep 0.3

echo "== center =="; cat "$CENTER_LOG"
if [ -n "$TRELAY_BIN" ]; then
  echo "== relays (count=$RELAY_COUNT ready=$RELAY_READY registered=$RELAY_REGISTERED state=$RELAY_IN_STATE gateway_relays=$GW_RELAY_COUNT client_relays=$CLIENT_RELAY_COUNT peer=$RELAY_PEER) =="
  for log in "${RELAY_LOGS[@]}"; do
    echo "-- $log"
    cat "$log"
  done
fi
if [ "$RELAY_COUNT" -gt 1 ]; then
  echo "== relay failover (killed_port=$KILLED_RELAY_PORT streams_before=$STREAMS_BEFORE streams_after=$(grep -c 'client stream ready #' "$CLOG") ok=$FAILOVER ping_rc=$FAILOVER_PING_RC) =="
  cat "$FAILOVER_PING" 2>/dev/null
  echo "== relay health (dropped=$RELAY_HEALTH_UPDATED center=$CENTER_REREGISTERED removed_state=$RELAY_REMOVED_STATE restarted=$RELAY_RESTARTED readded=$RELAY_READDED readded_state=$RELAY_READDED_STATE ping_rc=$RELAY_READD_PING_RC) =="
  cat "$RELAY_READD_PING" 2>/dev/null
fi
echo "== gateway =="; cat "$GLOG"
echo "== client =="; cat "$CLOG"
echo "== ping (rc=$PING_RC) =="; cat "$PING"
echo "== curl (rc=$CURL_RC) =="; cat "$CURL"; head -5 "$BODY" 2>/dev/null
echo "== denied $DENY_TARGET (rc=$DENY_RC) =="; cat "$DENY"
echo "== spoofed $SPOOF_IP (rc=$SPOOF_RC) =="; cat "$SPOOF"
echo "== reconnect (seen=$RECONNECT, ping_rc=$PING2_RC) =="; cat "$PING2"
echo "== overlay ACL (code=$ACL_CODE rules=$ACL_RULES revision=$ACL_REVISION applied=$ACL_APPLIED) =="
echo "== ACL probes (deny_rc=$PORT_DENY_RC default_rc=$PORT_DEFAULT_RC) =="
grep -E 'acl-(allow|deny|default)' "$NFT_ACL"
echo "== lease rejoin (paused=$PAUSED expired=$EXPIRE_DROP swept=$LEASE_SWEPT paused_ping_rc=$PAUSED_PING_RC rejoin=$REJOINED rebound=$REBOUND ping_rc=$REJOIN_PING_RC) =="
cat "$PAUSED_PING"; cat "$REJOIN_PING"
echo "== restart (enabled=$RESTART_CHECK restored=$RESTORED acl_restored=$ACL_RESTORED sync_resumed=$SYNC_RESUMED heartbeat_recovered=$HEARTBEAT_RECOVERED ping_rc=$RESTART_PING_RC) =="
cat "$RESTART_PING" 2>/dev/null
echo "== revoke (code=$REVOKE_CODE released=$REVOKE_SEEN dropped=$BINDING_DROPPED drop_log=$REVOKED_DROP revoked_log=$DEVICE_REVOKED_LOG heartbeat_ok=$HEARTBEAT_OK rejoin=$REJOIN_COUNT ping_rc=$REVOKED_RC) =="
cat "$REVOKED_PING"
echo "== registry node keepalive (ttl=${REGISTRY_TTL}s listed=$NODE_KEEPALIVE peer=$GW_PEER) =="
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
[ "$DENY_HIT" -ne 1 ] && FAIL=1
[ "$SPOOF_HIT" -ne 1 ] && FAIL=1
[ "$ACL_CODE" != "200" ] && FAIL=1
[ "$ACL_RULES" != "3" ] && FAIL=1
[ "$ACL_APPLIED" -ne 1 ] && FAIL=1
[ "$ACL_DENY_HIT" -ne 1 ] && FAIL=1
[ "$ACL_DEFAULT_HIT" -ne 1 ] && FAIL=1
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
if [ -n "$TRELAY_BIN" ]; then
  [ "$RELAY_READY" -ne 1 ] && FAIL=1
  [ "$RELAY_REGISTERED" -ne 1 ] && FAIL=1
  [ "$RELAY_IN_STATE" -ne 1 ] && FAIL=1
  [ "$GW_RELAY_COUNT" -lt "$RELAY_COUNT" ] && FAIL=1
  [ "$CLIENT_RELAY_COUNT" -lt "$RELAY_COUNT" ] && FAIL=1
fi
if [ "$RELAY_COUNT" -gt 1 ]; then
  [ "$FAILOVER" -ne 1 ] && FAIL=1
  [ "$FAILOVER_PING_RC" -ne 0 ] && FAIL=1
  [ "$RELAY_HEALTH_UPDATED" -ne 1 ] && FAIL=1
  [ "$CENTER_REREGISTERED" -ne 1 ] && FAIL=1
  [ "$RELAY_REMOVED_STATE" -ne 1 ] && FAIL=1
  [ "$RELAY_RESTARTED" -ne 1 ] && FAIL=1
  [ "$RELAY_READDED" -ne 1 ] && FAIL=1
  [ "$RELAY_READDED_STATE" -ne 1 ] && FAIL=1
  [ "$RELAY_READD_PING_RC" -ne 0 ] && FAIL=1
fi
[ "$WINDOW_PUT_CODE" != "200" ] && FAIL=1
[ "$WINDOW_RULES" != "4" ] && FAIL=1
[ "$WINDOW_ACTIVATED" -ne 1 ] && FAIL=1
[ "$WINDOW_DENY_RC" -eq 0 ] && FAIL=1
[ "$WINDOW_EXPIRED" -ne 1 ] && FAIL=1
[ "$WINDOW_ALLOW_RC" -ne 0 ] && FAIL=1
[ "$WINDOW_RESTORE_CODE" != "200" ] && FAIL=1
[ "$WINDOW_RESTORED" -ne 1 ] && FAIL=1
if [ "$RESTART_CHECK" = "1" ]; then
  [ "$RESTORED" -ne 1 ] && FAIL=1
  [ "$ACL_RESTORED" -ne 1 ] && FAIL=1
  [ "$SYNC_RESUMED" -ne 1 ] && FAIL=1
  [ "$HEARTBEAT_RECOVERED" -ne 1 ] && FAIL=1
  [ "$RESTART_PING_RC" -ne 0 ] && FAIL=1
fi
exit "$FAIL"
