#!/bin/bash
# Network-member removal E2E on the real tcenter:
#   admin creates network/invite/member and adds the member
#   -> gateway enrolls with a one-time invite
#   -> client enrolls as the member, joins, data path works
#   -> admin removes the member: overlay binding released, gateway drops it
#   -> re-add member: signed heartbeat/re-join recovers
#   -> admin revokes the device: no re-join, gateway unbind
#
# Requires root, BIN, TCENTER_BIN and TP_CENTER_PASS. Member passwords are
# generated at runtime. Uses the tcenter in-memory store.
set +e

BIN=${BIN:-}
TCENTER_BIN=${TCENTER_BIN:-}
LAN_IF=${LAN_IF:-ens160}
GATEWAY_IP=${GATEWAY_IP:-192.168.31.90}
TARGET_REAL=${TARGET_REAL:-192.168.31.80}
REAL_PREFIX=${REAL_PREFIX:-192.168.31.0/24}
ADMIN_USER=${ADMIN_USER:-admin}
MEMBER_USER=${MEMBER_USER:-overlay-member}
NETWORK_ID=${NETWORK_ID:-tp-overlay-member}
EXPECTED_VIP=${EXPECTED_VIP:-10.240.0.1}
MTU=${MTU:-1350}
NS=${NS:-tpclient-member}
HOST_VETH=${HOST_VETH:-tp-mem0}
CLIENT_VETH=${CLIENT_VETH:-tp-mem1}
VETH_PREFIX=${VETH_PREFIX:-192.168.97}
RELAY_PORT=${RELAY_PORT:-47014}
CENTER_PORT=${CENTER_PORT:-14503}
HTTP_PORT=${HTTP_PORT:-18091}
GW_P2P_PORT=${GW_P2P_PORT:-45002}
TIMEOUT=${TIMEOUT:-60}

if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then echo "BIN must point to the overlay-gateway-poc binary" >&2; exit 2; fi
if [ -z "$TCENTER_BIN" ] || [ ! -x "$TCENTER_BIN" ]; then echo "TCENTER_BIN must point to the tcenter binary" >&2; exit 2; fi
if [ -z "$TP_CENTER_PASS" ]; then echo "TP_CENTER_PASS must be set (admin password; test only)" >&2; exit 2; fi
if [ "$(id -u)" -ne 0 ]; then echo "must run as root" >&2; exit 2; fi
if ! command -v python3 >/dev/null 2>&1; then echo "python3 is required" >&2; exit 2; fi

TMP=$(mktemp -d /tmp/tp-overlay-member-e2e.XXXXXX)
CONFIG=$TMP/tcenter.yaml
CENTER_LOG=$TMP/tcenter.log
CENTER_STATE=$TMP/center.json
HEALTH=$TMP/health.json
COOKIE=$TMP/admin-cookies.txt
MEMBER_COOKIE=$TMP/member-cookies.txt
RESP=$TMP/resp.json
GW_STATE=$TMP/gateway.json
GW_BINDINGS=$TMP/gateway-bindings.json
CLIENT_READY=$TMP/client.json
GLOG=$TMP/gateway.log
CLOG=$TMP/client.log
PING=$TMP/ping.txt
PING2=$TMP/ping2.txt
PING3=$TMP/ping3.txt
DISABLE_PING=$TMP/disable-ping.txt
REENABLE_PING=$TMP/reenable-ping.txt
REVOKED_PING=$TMP/revoked-ping.txt
CENTER_PID=
GWPID=
CLPID=
MEMBER_INIT_PASS=$(python3 -c 'import secrets;print(secrets.token_hex(16))')
MEMBER_PASS=$(python3 -c 'import secrets;print(secrets.token_hex(16))')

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
rm -f "$CONFIG" "$CENTER_LOG" "$CENTER_STATE" "$HEALTH" "$COOKIE" "$MEMBER_COOKIE" \
  "$RESP" "$GW_STATE" "$GW_BINDINGS" "$CLIENT_READY" "$GLOG" "$CLOG" \
  "$PING" "$PING2" "$PING3" "$DISABLE_PING" "$REENABLE_PING" "$REVOKED_PING"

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
    lease_ttl: 20s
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
if [ "$READY" -ne 1 ]; then echo "tcenter did not become ready"; cat "$CENTER_LOG"; exit 1; fi
PEER_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["peer_id"])' "$HEALTH")
cat > "$CENTER_STATE" <<EOF
{"peer_id":"$PEER_ID","addrs":["/ip4/$GATEWAY_IP/udp/$CENTER_PORT/quic-v1"]}
EOF

json_body() { python3 -c "$1" "${@:2}"; }
post_json() { # url cookie body
  curl -sS -o "$RESP" -w '%{http_code}' -b "$2" -H "Origin: $ADMIN_BASE" \
    -H 'Content-Type: application/json' -X "$3" -d "$4" "$1"
}
LOGIN_BODY=$(json_body 'import json,sys;print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' "$ADMIN_USER" "$TP_CENTER_PASS")
LOGIN_CODE=$(curl -sS -o "$RESP" -w '%{http_code}' -c "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "$LOGIN_BODY" "$ADMIN_BASE/v1/auth/local/login")
if [ "$LOGIN_CODE" != "200" ]; then echo "admin login failed: $LOGIN_CODE"; cat "$RESP"; exit 1; fi

NETWORK_CODE=$(post_json "$ADMIN_BASE/v1/networks" "$COOKIE" POST \
  "$(json_body 'import json,sys;print(json.dumps({"id":sys.argv[1],"name":"Member E2E"}))' "$NETWORK_ID")")
if [ "$NETWORK_CODE" != "200" ]; then echo "network create failed: $NETWORK_CODE"; cat "$RESP"; exit 1; fi
INVITE_CODE=$(post_json "$ADMIN_BASE/v1/networks/$NETWORK_ID/gateway-invites" "$COOKIE" POST '{}')
if [ "$INVITE_CODE" != "201" ]; then echo "gateway invite create failed: $INVITE_CODE"; cat "$RESP"; exit 1; fi
ENROLL_TOKEN=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["plaintext"])' "$RESP")
GATEWAY_INVITE_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["invite"]["id"])' "$RESP")
echo "tcenter ready peer=$PEER_ID network=$NETWORK_ID invite_id=$GATEWAY_INVITE_ID"

# Create a normal member; admin-created users must change their password.
USER_CODE=$(post_json "$ADMIN_BASE/v1/users" "$COOKIE" POST \
  "$(json_body 'import json,sys;print(json.dumps({"username":sys.argv[1],"password":sys.argv[2],"role":"user"}))' "$MEMBER_USER" "$MEMBER_INIT_PASS")")
if [ "$USER_CODE" != "200" ]; then echo "member create failed: $USER_CODE"; cat "$RESP"; exit 1; fi
MEMBER_ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["user"]["id"])' "$RESP")
MEMBER_ADD=$(post_json "$ADMIN_BASE/v1/networks/$NETWORK_ID/members" "$COOKIE" POST \
  "$(json_body 'import json,sys;print(json.dumps({"username":sys.argv[1]}))' "$MEMBER_USER")")
if [ "$MEMBER_ADD" != "200" ]; then echo "add member failed: $MEMBER_ADD"; cat "$RESP"; exit 1; fi

MEMBER_LOGIN=$(curl -sS -o "$RESP" -w '%{http_code}' -c "$MEMBER_COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' \
  -d "$(json_body 'import json,sys;print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' "$MEMBER_USER" "$MEMBER_INIT_PASS")" \
  "$ADMIN_BASE/v1/auth/local/login")
if [ "$MEMBER_LOGIN" != "200" ]; then echo "member login failed: $MEMBER_LOGIN"; cat "$RESP"; exit 1; fi
PASSWORD_CHANGE=$(curl -sS -o "$RESP" -w '%{http_code}' -b "$MEMBER_COOKIE" -c "$MEMBER_COOKIE" \
  -H "Origin: $ADMIN_BASE" -H 'Content-Type: application/json' -X PUT \
  -d "$(json_body 'import json,sys;print(json.dumps({"old_password":sys.argv[1],"new_password":sys.argv[2]}))' "$MEMBER_INIT_PASS" "$MEMBER_PASS")" \
  "$ADMIN_BASE/v1/auth/password")
if [ "$PASSWORD_CHANGE" != "200" ]; then echo "member password change failed: $PASSWORD_CHANGE"; cat "$RESP"; exit 1; fi
echo "member ready user_id=$MEMBER_ID"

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
if [ ! -f "$GW_STATE" ]; then echo "gateway not ready"; cat "$GLOG"; exit 1; fi

ip netns exec "$NS" "$BIN" -mode client \
  -center-state "$CENTER_STATE" \
  -enroll-user "$MEMBER_USER" -enroll-password "$MEMBER_PASS" \
  -enroll-device "overlay-member-client" \
  -state-file "$GW_STATE" -ready-file "$CLIENT_READY" \
  -tun tpovl0 -mtu "$MTU" -timeout "${TIMEOUT}s" > "$CLOG" 2>&1 &
CLPID=$!
for _ in $(seq 1 200); do [ -f "$CLIENT_READY" ] && break; sleep 0.1; done
if [ ! -f "$CLIENT_READY" ]; then
  echo "member client not ready"; cat "$CLOG"; echo "== gateway =="; cat "$GLOG"; exit 1
fi
TARGET=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["target_virtual"])' "$GW_STATE")
VIP=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["virtual_ip"])' "$CLIENT_READY")
DEVICE_ID=$(sed -n 's/.*client enrolled: device_id=\([0-9][0-9]*\).*/\1/p' "$CLOG" | head -1)
echo "client vip=$VIP target=$TARGET device_id=$DEVICE_ID"
[ "$VIP" = "$EXPECTED_VIP" ] || { echo "unexpected VIP $VIP"; exit 1; }
[ -n "$DEVICE_ID" ] || { echo "device id missing"; cat "$CLOG"; exit 1; }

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
wait_binding "$GW_BINDINGS" "$VIP" || { echo "gateway did not sync binding"; cat "$GLOG"; exit 1; }
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$PING" 2>&1
PING_RC=$?

member_remove() {
  curl -sS -o "$RESP" -w '%{http_code}' -b "$COOKIE" -H "Origin: $ADMIN_BASE" \
    -X DELETE "$ADMIN_BASE/v1/networks/$NETWORK_ID/members/$MEMBER_ID"
}
member_add() {
  post_json "$ADMIN_BASE/v1/networks/$NETWORK_ID/members" "$COOKIE" POST \
    "$(json_body 'import json,sys;print(json.dumps({"username":sys.argv[1]}))' "$MEMBER_USER")"
}

REMOVE_CODE=$(member_remove)
REMOVE_RELEASED=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(d.get("overlay_released",0))' "$RESP" 2>/dev/null)
BINDING_DROPPED=0
wait_no_binding "$GW_BINDINGS" && BINDING_DROPPED=1
ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" > "$PING2" 2>&1
PING2_RC=$?
REJECTED=0
for _ in $(seq 1 50); do
  if grep -q 'CODE_NETWORK_FORBIDDEN' "$CLOG"; then REJECTED=1; break; fi
  sleep 0.1
done

ADD_CODE=$(member_add)
REJOINED=0
for _ in $(seq 1 150); do
  if grep -q 'client re-joined' "$CLOG"; then REJOINED=1; break; fi
  sleep 0.1
done
REBOUND=0
wait_binding "$GW_BINDINGS" "$VIP" && REBOUND=1
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$PING3" 2>&1
PING3_RC=$?

# Disable the member's user: the overlay binding must be released and the
# disabled account rejected. Re-enabling lets the signed heartbeat re-join.
DISABLE_CODE=$(post_json "$ADMIN_BASE/v1/users/$MEMBER_ID/disabled" "$COOKIE" PUT '{"disabled":true}')
DISABLE_RELEASED=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(d.get("overlay_released",0))' "$RESP" 2>/dev/null)
DISABLE_DROPPED=0
wait_no_binding "$GW_BINDINGS" && DISABLE_DROPPED=1
ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" > "$DISABLE_PING" 2>&1
DISABLE_PING_RC=$?
DISABLE_REJECTED=0
for _ in $(seq 1 50); do
  if grep -q 'CODE_UNAUTHENTICATED' "$CLOG"; then DISABLE_REJECTED=1; break; fi
  sleep 0.1
done
ENABLE_CODE=$(post_json "$ADMIN_BASE/v1/users/$MEMBER_ID/disabled" "$COOKIE" PUT '{"disabled":false}')
REENABLE_REJOINED=0
for _ in $(seq 1 150); do
  if [ "$(grep -c 'client re-joined' "$CLOG")" -ge 2 ]; then REENABLE_REJOINED=1; break; fi
  sleep 0.1
done
REENABLE_REBOUND=0
wait_binding "$GW_BINDINGS" "$VIP" && REENABLE_REBOUND=1
ip netns exec "$NS" ping -c 1 -W 5 -I "$VIP" "$TARGET" > "$REENABLE_PING" 2>&1
REENABLE_PING_RC=$?

REVOKE_CODE=$(curl -sS -o "$RESP" -w '%{http_code}' -b "$COOKIE" \
  -H "Origin: $ADMIN_BASE" -X DELETE "$ADMIN_BASE/v1/users/$MEMBER_ID/devices/$DEVICE_ID")
DEVICE_RELEASED=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(1 if d.get("overlay_released") else 0)' "$RESP" 2>/dev/null)
BINDING_DROPPED2=0
wait_no_binding "$GW_BINDINGS" && BINDING_DROPPED2=1
ip netns exec "$NS" ping -c 1 -W 2 -I "$VIP" "$TARGET" > "$REVOKED_PING" 2>&1
REVOKED_RC=$?
REVOKED_LOG=0
for _ in $(seq 1 50); do
  if grep -q 'CODE_DEVICE_REVOKED' "$CLOG"; then REVOKED_LOG=1; break; fi
  sleep 0.1
done
REJOIN_COUNT=$(grep -c 'client re-joined' "$CLOG")

echo "== center =="; cat "$CENTER_LOG"
echo "== gateway =="; cat "$GLOG"
echo "== client =="; cat "$CLOG"
echo "== first ping (rc=$PING_RC) =="; cat "$PING"
echo "== removed member (code=$REMOVE_CODE released=$REMOVE_RELEASED dropped=$BINDING_DROPPED ping_rc=$PING2_RC rejected=$REJECTED) =="
cat "$PING2"
echo "== re-added (code=$ADD_CODE rejoin=$REJOINED rebound=$REBOUND ping_rc=$PING3_RC) =="
cat "$PING3"
echo "== user disabled (code=$DISABLE_CODE released=$DISABLE_RELEASED dropped=$DISABLE_DROPPED ping_rc=$DISABLE_PING_RC rejected=$DISABLE_REJECTED) =="
cat "$DISABLE_PING"
echo "== user re-enabled (code=$ENABLE_CODE rejoin=$REENABLE_REJOINED rebound=$REENABLE_REBOUND ping_rc=$REENABLE_PING_RC) =="
cat "$REENABLE_PING"
echo "== device revoke (code=$REVOKE_CODE released=$DEVICE_RELEASED dropped=$BINDING_DROPPED2 log=$REVOKED_LOG ping_rc=$REVOKED_RC rejoin_count=$REJOIN_COUNT) =="
cat "$REVOKED_PING"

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
[ "$REMOVE_CODE" != "200" ] && FAIL=1
[ "$REMOVE_RELEASED" != "1" ] && FAIL=1
[ "$BINDING_DROPPED" -ne 1 ] && FAIL=1
[ "$PING2_RC" -eq 0 ] && FAIL=1
[ "$REJECTED" -ne 1 ] && FAIL=1
[ "$ADD_CODE" != "200" ] && FAIL=1
[ "$REJOINED" -ne 1 ] && FAIL=1
[ "$REBOUND" -ne 1 ] && FAIL=1
[ "$PING3_RC" -ne 0 ] && FAIL=1
[ "$DISABLE_CODE" != "200" ] && FAIL=1
[ "$DISABLE_RELEASED" != "1" ] && FAIL=1
[ "$DISABLE_DROPPED" -ne 1 ] && FAIL=1
[ "$DISABLE_PING_RC" -eq 0 ] && FAIL=1
[ "$DISABLE_REJECTED" -ne 1 ] && FAIL=1
[ "$ENABLE_CODE" != "200" ] && FAIL=1
[ "$REENABLE_REJOINED" -ne 1 ] && FAIL=1
[ "$REENABLE_REBOUND" -ne 1 ] && FAIL=1
[ "$REENABLE_PING_RC" -ne 0 ] && FAIL=1
[ "$REVOKE_CODE" != "200" ] && FAIL=1
[ "$DEVICE_RELEASED" != "1" ] && FAIL=1
[ "$BINDING_DROPPED2" -ne 1 ] && FAIL=1
[ "$REVOKED_LOG" -ne 1 ] && FAIL=1
[ "$REVOKED_RC" -eq 0 ] && FAIL=1
[ "$REJOIN_COUNT" -ne 2 ] && FAIL=1
exit "$FAIL"
