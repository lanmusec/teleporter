#!/usr/bin/env bash
# M3 验收（双 NAT 环境）：两个 NAT 后网关经 p2p-circuit 互通。
# 需要 root：ip netns / veth / iptables MASQUERADE。
# 用法：sudo test/netns/circuit-acceptance.sh
# 拓扑：
#   ns-ol-a (10.11.0.2) --veth-- [host 10.11.0.1, MASQUERADE]
#   ns-ol-b (10.12.0.2) --veth-- [host 10.12.0.1, MASQUERADE]
#   tcenter / trelay 跑在 host 上；网关经 NAT 出站访问后在中继上完成预留/建联。
set -euo pipefail
cd "$(dirname "$0")/../.."

[ "$(id -u)" -eq 0 ] || { echo "需要 root 运行（sudo）"; exit 1; }
[ -x bin/tcenter ] || make build

WORK=/tmp/teleporter-netns
PIDS=()
mkdir -p "$WORK"
rm -f "$WORK"/*.log "$WORK"/*.yaml

cleanup() {
  set +e
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
  sleep 0.5
  ip netns del ns-ol-a 2>/dev/null
  ip netns del ns-ol-b 2>/dev/null
  ip link del veth-ol-a 2>/dev/null
  ip link del veth-ol-b 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.11.0.0/24 '!' -d 10.0.0.0/8 -j MASQUERADE 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.12.0.0/24 '!' -d 10.0.0.0/8 -j MASQUERADE 2>/dev/null
}
trap cleanup EXIT

echo "== 创建 netns 与 veth（双 NAT） =="
sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns add ns-ol-a
ip netns add ns-ol-b
ip link add veth-ol-a type veth peer name veth-a0
ip link add veth-ol-b type veth peer name veth-b0
ip link set veth-a0 netns ns-ol-a
ip link set veth-b0 netns ns-ol-b

ip addr add 10.11.0.1/24 dev veth-ol-a
ip addr add 10.12.0.1/24 dev veth-ol-b
ip link set veth-ol-a up
ip link set veth-ol-b up

ip netns exec ns-ol-a ip link set lo up
ip netns exec ns-ol-a ip addr add 10.11.0.2/24 dev veth-a0
ip netns exec ns-ol-a ip link set veth-a0 up
ip netns exec ns-ol-a ip route add default via 10.11.0.1
ip netns exec ns-ol-b ip link set lo up
ip netns exec ns-ol-b ip addr add 10.12.0.2/24 dev veth-b0
ip netns exec ns-ol-b ip link set veth-b0 up
ip netns exec ns-ol-b ip route add default via 10.12.0.1

iptables -t nat -A POSTROUTING -s 10.11.0.0/24 '!' -d 10.0.0.0/8 -j MASQUERADE
iptables -t nat -A POSTROUTING -s 10.12.0.0/24 '!' -d 10.0.0.0/8 -j MASQUERADE

echo "== 启动 tcenter / trelay（host 侧） =="
cat > "$WORK/tcenter.yaml" <<'EOF'
tcenter:
  listen: [/ip4/0.0.0.0/udp/14041/quic-v1]
  identity_key: /tmp/teleporter-netns/tcenter.key
  http_listen: 127.0.0.1:18094
  lease_ttl: 60s
  deployment_mode: private
  admin_user: admin
  admin_password: netns-admin-pass
EOF
./bin/tcenter -c "$WORK/tcenter.yaml" 2>"$WORK/tcenter.log" &
PIDS+=($!)
for _ in $(seq 1 30); do grep -q "registry protocol serving" "$WORK/tcenter.log" 2>/dev/null && break; sleep 0.3; done
PID_TCENTER=$(sed -n 's/.*"peer_id":"\([^"]*\)".*/\1/p' "$WORK/tcenter.log" | head -1)
[ -n "$PID_TCENTER" ] || { echo "tcenter 未启动"; cat "$WORK/tcenter.log"; exit 1; }

echo "== 登录（T1：业务 API 需会话） =="
COOKIES="$WORK/cookies.txt"
rm -f "$COOKIES"
curl -sS -f -c "$COOKIES" -H "Origin: http://127.0.0.1:18094" -X POST http://127.0.0.1:18094/v1/auth/local/login \
  -d '{"email_or_username":"admin","password":"netns-admin-pass"}' >/dev/null \
  || { echo "管理员登录失败"; cat "$WORK/tcenter.log"; exit 1; }

echo "== 建网 + 签发入网令牌（C1 准入） =="
curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18094" -X POST http://127.0.0.1:18094/v1/networks -d '{"id":"main","name":"验收网"}' >/dev/null
# 中继 region/配额中心下发（C2）：本用例用小配额验证预留上限
curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18094" -X PUT http://127.0.0.1:18094/v1/relays/config \
  -d '{"region":"netns-test","max_reservations":8,"circuit_duration_sec":120,"circuit_data_bytes":134217728}' >/dev/null
ENROLL_TOKEN=$(curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18094" -X POST http://127.0.0.1:18094/v1/tokens \
  -d '{"network":"main","ttl_sec":3600,"uses":10}' | sed -n 's/.*"plaintext":"\([^"]*\)".*/\1/p')
[ -n "$ENROLL_TOKEN" ] || { echo "未取到 enroll token"; exit 1; }

cat > "$WORK/trelay.yaml" <<EOF
trelay:
  listen: [/ip4/0.0.0.0/udp/14042/quic-v1]
  identity_key: /tmp/teleporter-netns/trelay.key
  tcenter_endpoints: [/ip4/127.0.0.1/udp/14041/quic-v1/p2p/$PID_TCENTER]
  register_interval: 10s
EOF
./bin/trelay -c "$WORK/trelay.yaml" 2>"$WORK/trelay.log" &
PIDS+=($!)
for _ in $(seq 1 30); do grep -q "relay registered with tcenter" "$WORK/trelay.log" 2>/dev/null && break; sleep 0.3; done

echo "== 启动网关 B（ns-ol-b，NAT 后），等待中继预留 =="
cat > "$WORK/tgateway-b.yaml" <<EOF
tgateway:
  enroll_token: "$ENROLL_TOKEN"
  listen: [/ip4/10.12.0.2/udp/14044/quic-v1]
  identity_key: /tmp/teleporter-netns/gw-b.key
  tcenter_endpoints: [/ip4/10.12.0.1/udp/14041/quic-v1/p2p/$PID_TCENTER]
  reachable_subnets: [192.168.2.0/24]
EOF
ip netns exec ns-ol-b ./bin/tgateway -c "$WORK/tgateway-b.yaml" 2>"$WORK/gw-b.log" &
PIDS+=($!)
for _ in $(seq 1 60); do grep -q "relay reservation established" "$WORK/gw-b.log" 2>/dev/null && break; sleep 0.5; done
grep -q "relay reservation established" "$WORK/gw-b.log" || { echo "B 预留失败"; tail -10 "$WORK/gw-b.log"; exit 1; }

B_CIRCUIT=""
for _ in $(seq 1 40); do
  B_CIRCUIT=$(curl -s -b "$COOKIES" http://127.0.0.1:18094/v1/networks/main/nodes \
    | grep -o '"/ip4/10.11.0.1/[^"]*p2p-circuit/p2p/[^"]*"' | head -1 | tr -d '"' || true)
  [ -n "$B_CIRCUIT" ] && break
  sleep 0.5
done
[ -n "$B_CIRCUIT" ] || { echo "B 未获得可达的 relay_addrs"; cat "$WORK/gw-b.log"; exit 1; }
echo "B 电路地址: $B_CIRCUIT"

echo "== 启动网关 A（ns-ol-a，NAT 后），经电路地址连接 B =="
cat > "$WORK/tgateway-a.yaml" <<EOF
tgateway:
  enroll_token: "$ENROLL_TOKEN"
  listen: [/ip4/10.11.0.2/udp/14043/quic-v1]
  identity_key: /tmp/teleporter-netns/gw-a.key
  tcenter_endpoints: [/ip4/10.11.0.1/udp/14041/quic-v1/p2p/$PID_TCENTER]
  reachable_subnets: [192.168.1.0/24]
EOF
ip netns exec ns-ol-a ./bin/tgateway -c "$WORK/tgateway-a.yaml" --connect "$B_CIRCUIT" 2>"$WORK/gw-a.log" &
PIDS+=($!)
for _ in $(seq 1 60); do grep -q '"msg":"ping ok"' "$WORK/gw-a.log" 2>/dev/null && break; sleep 0.5; done

echo "== 结果 =="
if grep -q '"msg":"ping ok"' "$WORK/gw-a.log"; then
  echo "PASS: 双 NAT 下 A 经 p2p-circuit 连通 B"
  grep '"msg":"ping ok"' "$WORK/gw-a.log"
else
  echo "FAIL: 未见 ping ok"; tail -20 "$WORK/gw-a.log" "$WORK/gw-b.log"; exit 1
fi
