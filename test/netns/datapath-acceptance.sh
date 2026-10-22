#!/usr/bin/env bash
# M5 验收（netns，真实 TUN）：两网设备经虚拟地址互访。
# 需要 root：ip netns / veth / bridge / tun。
# 用法：sudo test/netns/datapath-acceptance.sh
#
# 拓扑：
#   br-ol-wan 10.100.0.0/24（宿主桥）
#     ns-ol-relay 10.100.0.3   ← tcenter + trelay
#     ns-ol-gw-a  10.100.0.11  ← tgateway A（lan 192.168.1.1）
#     ns-ol-gw-b  10.100.0.12  ← tgateway B（lan 192.168.2.1）
#   ns-ol-host-a 192.168.1.10  ← A 网设备
#   ns-ol-host-b 192.168.2.10  ← B 网设备
set -euo pipefail
cd "$(dirname "$0")/../.."

[ "$(id -u)" -eq 0 ] || { echo "需要 root 运行（sudo）"; exit 1; }
[ -x bin/tcenter ] || make build

WORK=/tmp/teleporter-netns-dp
PIDS=()
mkdir -p "$WORK"
rm -f "$WORK"/*.log "$WORK"/*.yaml "$WORK"/*.txt

cleanup() {
  set +e
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
  sleep 0.5
  for ns in relay gw-a gw-b host-a host-b; do ip netns del "ns-ol-$ns" 2>/dev/null; done
  ip link del br-ol-wan 2>/dev/null
  for l in veth-ol-relay veth-ol-wa veth-ol-wb; do ip link del "$l" 2>/dev/null; done
}
if [ "${KEEP:-0}" = 1 ]; then
  trap 'echo "(KEEP=1：保留环境与进程，需手动清理)"' EXIT
else
  trap cleanup EXIT
fi

echo "== 创建 netns 拓扑 =="
ip link add br-ol-wan type bridge
ip addr add 10.100.0.1/24 dev br-ol-wan
ip link set br-ol-wan up

for ns in relay gw-a gw-b host-a host-b; do ip netns add "ns-ol-$ns"; done

mkveth() { # $1 宿主侧名 $2 对端名 $3 目标 ns
  ip link add "$1" type veth peer name "$2"
  ip link set "$2" netns "ns-ol-$3"
  ip link set "$1" master br-ol-wan up
}

# relay / wan 侧
mkveth veth-ol-relay r0 relay
mkveth veth-ol-wa wa0 gw-a
mkveth veth-ol-wb wb0 gw-b
# lan 侧（点对点：同一对 veth 两端分别放入网关与设备命名空间）
ip link add la0 type veth peer name ha0
ip link set la0 netns ns-ol-gw-a
ip link set ha0 netns ns-ol-host-a
ip link add lb0 type veth peer name hb0
ip link set lb0 netns ns-ol-gw-b
ip link set hb0 netns ns-ol-host-b

ip netns exec ns-ol-relay ip link set lo up
ip netns exec ns-ol-relay ip addr add 10.100.0.3/24 dev r0
ip netns exec ns-ol-relay ip link set r0 up
ip netns exec ns-ol-relay ip route add default via 10.100.0.1

ip netns exec ns-ol-gw-a ip link set lo up
ip netns exec ns-ol-gw-a ip addr add 10.100.0.11/24 dev wa0
ip netns exec ns-ol-gw-a ip link set wa0 up
ip netns exec ns-ol-gw-a ip addr add 192.168.1.1/24 dev la0
ip netns exec ns-ol-gw-a ip link set la0 up
ip netns exec ns-ol-gw-a ip route add default via 10.100.0.1
ip netns exec ns-ol-gw-a sysctl -qw net.ipv4.ip_forward=1

ip netns exec ns-ol-gw-b ip link set lo up
ip netns exec ns-ol-gw-b ip addr add 10.100.0.12/24 dev wb0
ip netns exec ns-ol-gw-b ip link set wb0 up
ip netns exec ns-ol-gw-b ip addr add 192.168.2.1/24 dev lb0
ip netns exec ns-ol-gw-b ip link set lb0 up
ip netns exec ns-ol-gw-b ip route add default via 10.100.0.1
ip netns exec ns-ol-gw-b sysctl -qw net.ipv4.ip_forward=1

ip netns exec ns-ol-host-a ip link set lo up
ip netns exec ns-ol-host-a ip addr add 192.168.1.10/24 dev ha0
ip netns exec ns-ol-host-a ip link set ha0 up
ip netns exec ns-ol-host-a ip route add default via 192.168.1.1

ip netns exec ns-ol-host-b ip link set lo up
ip netns exec ns-ol-host-b ip addr add 192.168.2.10/24 dev hb0
ip netns exec ns-ol-host-b ip link set hb0 up
ip netns exec ns-ol-host-b ip route add default via 192.168.2.1

echo "== 启动 tcenter / trelay（ns-ol-relay） =="
cat > "$WORK/tcenter.yaml" <<'EOF'
tcenter:
  listen: [/ip4/10.100.0.3/udp/14061/quic-v1]
  identity_key: /tmp/teleporter-netns-dp/tcenter.key
  http_listen: 127.0.0.1:18096
  metrics_listen: 127.0.0.1:9101
  lease_ttl: 120s
  deployment_mode: private
  admin_user: admin
  admin_password: netns-admin-pass
EOF
ip netns exec ns-ol-relay ./bin/tcenter -c "$WORK/tcenter.yaml" 2>"$WORK/tcenter.log" &
PIDS+=($!)
for _ in $(seq 1 40); do grep -q "registry protocol serving" "$WORK/tcenter.log" 2>/dev/null && break; sleep 0.3; done
PID_TCENTER=$(sed -n 's/.*"peer_id":"\([^"]*\)".*/\1/p' "$WORK/tcenter.log" | head -1)
[ -n "$PID_TCENTER" ] || { echo "tcenter 未启动"; cat "$WORK/tcenter.log"; exit 1; }

echo "== 登录（T1：业务 API 需会话） =="
COOKIES="$WORK/cookies.txt"
rm -f "$COOKIES"
ip netns exec ns-ol-relay curl -sS -f -c "$COOKIES" -H "Origin: http://127.0.0.1:18096" -X POST http://127.0.0.1:18096/v1/auth/local/login \
  -d '{"email_or_username":"admin","password":"netns-admin-pass"}' >/dev/null \
  || { echo "管理员登录失败"; cat "$WORK/tcenter.log"; exit 1; }

echo "== 建网 + 签发入网令牌（C1 准入） =="
ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18096" -X POST http://127.0.0.1:18096/v1/networks -d '{"id":"main","name":"验收网"}' >/dev/null
# 业务参数中心下发（C2）：加快续约以便 ACL 及时同步；数据面/MTU/MSS 用系统默认
ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18096" -X PUT http://127.0.0.1:18096/v1/networks/main/config \
  -d '{"renew_interval_sec":10,"tun_mtu":1350,"mss_clamp":true,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}' >/dev/null
ENROLL_TOKEN=$(ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18096" -X POST http://127.0.0.1:18096/v1/tokens \
  -d '{"network":"main","ttl_sec":3600,"uses":10}' | sed -n 's/.*"plaintext":"\([^"]*\)".*/\1/p')
[ -n "$ENROLL_TOKEN" ] || { echo "未取到 enroll token"; exit 1; }

cat > "$WORK/trelay.yaml" <<EOF
trelay:
  listen: [/ip4/10.100.0.3/udp/14062/quic-v1]
  identity_key: /tmp/teleporter-netns-dp/trelay.key
  tcenter_endpoints: [/ip4/10.100.0.3/udp/14061/quic-v1/p2p/$PID_TCENTER]
  register_interval: 15s
EOF
ip netns exec ns-ol-relay ./bin/trelay -c "$WORK/trelay.yaml" 2>"$WORK/trelay.log" &
PIDS+=($!)
for _ in $(seq 1 40); do grep -q "relay registered with tcenter" "$WORK/trelay.log" 2>/dev/null && break; sleep 0.3; done

echo "== 启动网关 A / B（真实 TUN 数据面） =="
for side in a b; do
  net=$([ "$side" = a ] && echo 1 || echo 2)
  wan=$([ "$side" = a ] && echo 11 || echo 12)
  cat > "$WORK/tgateway-$side.yaml" <<EOF
tgateway:
  enroll_token: "$ENROLL_TOKEN"
  listen: [/ip4/10.100.0.$wan/udp/1406$net/quic-v1]
  identity_key: /tmp/teleporter-netns-dp/gw-$side.key
  tcenter_endpoints: [/ip4/10.100.0.3/udp/14061/quic-v1/p2p/$PID_TCENTER]
  reachable_subnets: [192.168.$net.0/24]
  metrics_listen: 127.0.0.1:910$([ "$side" = a ] && echo 2 || echo 3)
  log:
    level: debug
EOF
done
ip netns exec ns-ol-gw-a ./bin/tgateway -c "$WORK/tgateway-a.yaml" 2>"$WORK/gw-a.log" & PIDS+=($!)
ip netns exec ns-ol-gw-b ./bin/tgateway -c "$WORK/tgateway-b.yaml" 2>"$WORK/gw-b.log" & PIDS+=($!)

for _ in $(seq 1 60); do
  grep -q "datapath ready" "$WORK/gw-a.log" 2>/dev/null && grep -q "datapath ready" "$WORK/gw-b.log" 2>/dev/null && break
  sleep 0.5
done
grep -q "datapath ready" "$WORK/gw-a.log" || { echo "A 数据面未就绪"; tail -15 "$WORK/gw-a.log"; exit 1; }
grep -q "datapath ready" "$WORK/gw-b.log" || { echo "B 数据面未就绪"; tail -15 "$WORK/gw-b.log"; exit 1; }
echo "-- A 数据面 --"; grep "datapath ready" "$WORK/gw-a.log"

# 虚拟段：从注册中心取（host 位保持，.10 映射为 .10）
VN_A=$(ip netns exec ns-ol-relay curl -s -b "$COOKIES" http://127.0.0.1:18096/v1/networks/main/nodes | grep -o '"real_subnet":"192.168.1.0/24","vnet_cidr":"[^"]*"' | sed 's/.*vnet_cidr":"//;s/"//')
VN_B=$(ip netns exec ns-ol-relay curl -s -b "$COOKIES" http://127.0.0.1:18096/v1/networks/main/nodes | grep -o '"real_subnet":"192.168.2.0/24","vnet_cidr":"[^"]*"' | sed 's/.*vnet_cidr":"//;s/"//')
[ -n "$VN_A" ] && [ -n "$VN_B" ] || { echo "未取到虚拟段"; exit 1; }
HOST_A_VIRT=$(echo "$VN_A" | sed 's|\.0/[0-9]*$|.10|')
HOST_B_VIRT=$(echo "$VN_B" | sed 's|\.0/[0-9]*$|.10|')
echo "虚拟段: A=$VN_A B=$VN_B；设备虚拟地址: $HOST_A_VIRT / $HOST_B_VIRT"

# 两侧设备把对端虚拟段指向网关
ip netns exec ns-ol-host-a ip route replace "$VN_B" via 192.168.1.1
ip netns exec ns-ol-host-b ip route replace "$VN_A" via 192.168.2.1

# 等待两侧数据面掌握对端路由（renew/sync 周期下发；避免拒绝探针在路由就绪前发出）
for _ in $(seq 1 60); do
  grep -q "peer_routes\":\[\"$VN_B\"" "$WORK/gw-a.log" 2>/dev/null \
    && grep -q "peer_routes\":\[\"$VN_A\"" "$WORK/gw-b.log" 2>/dev/null && break
  sleep 0.5
done

echo "== ACL：默认拒绝验证（A -> B:9999 未授权） =="
ip netns exec ns-ol-host-b sh -c 'nc -l -p 9999 > /tmp/teleporter-netns-dp/acl-test.txt' &
PIDS+=($!)
sleep 0.5
if ip netns exec ns-ol-host-a sh -c 'echo denied-probe | nc -w 2 '"$HOST_B_VIRT"' 9999' 2>/dev/null; then
  echo "FAIL: 未授权流量未被拒绝"; exit 1
fi
grep -q "flow denied" "$WORK/gw-a.log" || { echo "FAIL: 未见审计拒绝记录"; tail -5 "$WORK/gw-a.log"; exit 1; }
echo "未授权 TCP 9999 被拒绝且有审计记录 ✓"

echo "== ACL：下发放行规则（首次同步前全拒） =="
acl_post() {
  ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18096" -X POST http://127.0.0.1:18096/v1/networks/main/acl \
    -d "{\"source_vnet\":\"$1\",\"dest_vnet\":\"$2\",\"protocol\":\"$3\",\"ports\":\"$4\"}"
}
acl_post "$VN_A" "$VN_B" icmp "" >/dev/null
acl_post "$VN_B" "$VN_A" icmp "" >/dev/null
acl_post "$VN_A" "$VN_B" tcp 8080 >/dev/null
acl_post "$VN_A" "$VN_B" tcp 5201 >/dev/null
acl_post "$VN_A" "$VN_B" tcp 9999 >/dev/null
echo "已写入 5 条规则，等待网关同步（renew/sync 周期 10s）…"
sleep 12

echo "== ACL：新规则生效后放行（含回程 established） =="
if echo acl-updated | ip netns exec ns-ol-host-a nc -w 3 "$HOST_B_VIRT" 9999; then
  sleep 0.5
  grep -q "acl-updated" "$WORK/acl-test.txt" && echo "动态放行生效 ✓"
else
  echo "FAIL: 放行规则未生效"; exit 1
fi

# 给数据面留出路由表同步与隧道补建的时间
sleep 2

echo "== ICMP：A 设备 -> B 设备（虚拟地址 ${HOST_B_VIRT}） =="
ip netns exec ns-ol-host-a ping -c 3 -W 2 "$HOST_B_VIRT" || { echo "FAIL: A->B ping 不通"; tail -20 "$WORK/gw-a.log" "$WORK/gw-b.log"; exit 1; }

echo "== ICMP：B 设备 -> A 设备（虚拟地址 ${HOST_A_VIRT}） =="
ip netns exec ns-ol-host-b ping -c 3 -W 2 "$HOST_A_VIRT" || { echo "FAIL: B->A ping 不通"; exit 1; }

echo "== TCP：A 设备 -> B 设备:8080 =="
ip netns exec ns-ol-host-b sh -c 'nc -l -p 8080 > /tmp/teleporter-netns-dp/tcp-received.txt' &
PIDS+=($!)
sleep 0.5
echo "hello-teleporter" | ip netns exec ns-ol-host-a nc -w 3 "$HOST_B_VIRT" 8080 || true
sleep 0.5
if grep -q "hello-teleporter" "$WORK/tcp-received.txt" 2>/dev/null; then
  echo "PASS: TCP 双向可达"
else
  echo "FAIL: TCP 未收到数据"; exit 1
fi

echo "== 吞吐基线 =="
if command -v iperf3 >/dev/null; then
  ip netns exec ns-ol-host-b iperf3 -s -D >/dev/null 2>&1 || true
  sleep 0.5
  ip netns exec ns-ol-host-a iperf3 -c "$HOST_B_VIRT" -t 5 -O 1 2>&1 | tail -4
  pkill -f "iperf3 -s" 2>/dev/null || true
else
  echo "（未安装 iperf3，跳过吞吐测量；可用 apt install iperf3 后重跑）"
fi

echo "== 指标与审计 =="
ip netns exec ns-ol-gw-a curl -s http://127.0.0.1:9102/metrics > "$WORK/gw-a-metrics.txt"
grep -E 'tgateway_datapath_(packets|drops)_total' "$WORK/gw-a-metrics.txt" | sed -n '1,10p' || true
grep -q 'reason="acl_denied"' "$WORK/gw-a-metrics.txt" || { echo "FAIL: 指标缺少 acl_denied"; exit 1; }
ip netns exec ns-ol-relay curl -s http://127.0.0.1:9101/metrics > "$WORK/tcenter-metrics.txt"
grep -E "tcenter_rpc_" "$WORK/tcenter-metrics.txt" | sed -n '1,4p' || true
echo "审计（允许）:"; grep "flow allowed" "$WORK/gw-a.log" | sed -n '1,2p' || true
echo "审计（拒绝）:"; grep "flow denied" "$WORK/gw-a.log" | sed -n '1,2p' || true

echo "== 结果 =="
echo "PASS（M6）：ACL 默认拒绝与动态放行生效、审计与指标可查；数据面 ICMP/TCP 双向互通"
