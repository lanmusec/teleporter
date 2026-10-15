#!/usr/bin/env bash
# M5 验收（netns，真实 TUN）：两网设备经虚拟地址互访。
# 需要 root：ip netns / veth / bridge / tun。
# 用法：sudo test/netns/datapath-acceptance.sh
#
# 拓扑：
#   br-ol-wan 10.100.0.0/24（宿主桥）
#     ns-ol-relay 10.100.0.3   ← olreg + olrel
#     ns-ol-gw-a  10.100.0.11  ← olgw A（lan 192.168.1.1）
#     ns-ol-gw-b  10.100.0.12  ← olgw B（lan 192.168.2.1）
#   ns-ol-host-a 192.168.1.10  ← A 网设备
#   ns-ol-host-b 192.168.2.10  ← B 网设备
set -euo pipefail
cd "$(dirname "$0")/../.."

[ "$(id -u)" -eq 0 ] || { echo "需要 root 运行（sudo）"; exit 1; }
[ -x bin/olreg ] || make build

WORK=/tmp/overlink-netns-dp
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

echo "== 启动 olreg / olrel（ns-ol-relay） =="
cat > "$WORK/olreg.yaml" <<'EOF'
olreg:
  listen: [/ip4/10.100.0.3/udp/14061/quic-v1]
  identity_key: /tmp/overlink-netns-dp/olreg.key
  http_listen: 127.0.0.1:18096
  lease_ttl: 120s
EOF
ip netns exec ns-ol-relay ./bin/olreg -c "$WORK/olreg.yaml" 2>"$WORK/olreg.log" &
PIDS+=($!)
for _ in $(seq 1 40); do grep -q "registry protocol serving" "$WORK/olreg.log" 2>/dev/null && break; sleep 0.3; done
PID_OLREG=$(sed -n 's/.*"peer_id":"\([^"]*\)".*/\1/p' "$WORK/olreg.log" | head -1)
[ -n "$PID_OLREG" ] || { echo "olreg 未启动"; cat "$WORK/olreg.log"; exit 1; }

cat > "$WORK/olrel.yaml" <<EOF
olrel:
  listen: [/ip4/10.100.0.3/udp/14062/quic-v1]
  identity_key: /tmp/overlink-netns-dp/olrel.key
  olreg_endpoints: [/ip4/10.100.0.3/udp/14061/quic-v1/p2p/$PID_OLREG]
  region: netns-dp
  register_interval: 15s
EOF
ip netns exec ns-ol-relay ./bin/olrel -c "$WORK/olrel.yaml" 2>"$WORK/olrel.log" &
PIDS+=($!)
for _ in $(seq 1 40); do grep -q "relay registered with olreg" "$WORK/olrel.log" 2>/dev/null && break; sleep 0.3; done

echo "== 启动网关 A / B（真实 TUN 数据面） =="
for side in a b; do
  net=$([ "$side" = a ] && echo 1 || echo 2)
  wan=$([ "$side" = a ] && echo 11 || echo 12)
  cat > "$WORK/olgw-$side.yaml" <<EOF
olgw:
  listen: [/ip4/10.100.0.$wan/udp/1406$net/quic-v1]
  identity_key: /tmp/overlink-netns-dp/gw-$side.key
  olreg_endpoints: [/ip4/10.100.0.3/udp/14061/quic-v1/p2p/$PID_OLREG]
  reachable_subnets: [192.168.$net.0/24]
  renew_interval: 10s
  datapath:
    enabled: true
    mss_clamp: true
  log:
    level: debug
EOF
done
ip netns exec ns-ol-gw-a ./bin/olgw -c "$WORK/olgw-a.yaml" 2>"$WORK/gw-a.log" & PIDS+=($!)
ip netns exec ns-ol-gw-b ./bin/olgw -c "$WORK/olgw-b.yaml" 2>"$WORK/gw-b.log" & PIDS+=($!)

for _ in $(seq 1 60); do
  grep -q "datapath ready" "$WORK/gw-a.log" 2>/dev/null && grep -q "datapath ready" "$WORK/gw-b.log" 2>/dev/null && break
  sleep 0.5
done
grep -q "datapath ready" "$WORK/gw-a.log" || { echo "A 数据面未就绪"; tail -15 "$WORK/gw-a.log"; exit 1; }
grep -q "datapath ready" "$WORK/gw-b.log" || { echo "B 数据面未就绪"; tail -15 "$WORK/gw-b.log"; exit 1; }
echo "-- A 数据面 --"; grep "datapath ready" "$WORK/gw-a.log"

# 虚拟段：从注册中心取（host 位保持，.10 映射为 .10）
VN_A=$(ip netns exec ns-ol-relay curl -s http://127.0.0.1:18096/v1/nodes | grep -o '"real_subnet":"192.168.1.0/24","vnet_cidr":"[^"]*"' | sed 's/.*vnet_cidr":"//;s/"//')
VN_B=$(ip netns exec ns-ol-relay curl -s http://127.0.0.1:18096/v1/nodes | grep -o '"real_subnet":"192.168.2.0/24","vnet_cidr":"[^"]*"' | sed 's/.*vnet_cidr":"//;s/"//')
[ -n "$VN_A" ] && [ -n "$VN_B" ] || { echo "未取到虚拟段"; exit 1; }
HOST_A_VIRT=$(echo "$VN_A" | sed 's|\.0/[0-9]*$|.10|')
HOST_B_VIRT=$(echo "$VN_B" | sed 's|\.0/[0-9]*$|.10|')
echo "虚拟段: A=$VN_A B=$VN_B；设备虚拟地址: $HOST_A_VIRT / $HOST_B_VIRT"

# 两侧设备把对端虚拟段指向网关
ip netns exec ns-ol-host-a ip route replace "$VN_B" via 192.168.1.1
ip netns exec ns-ol-host-b ip route replace "$VN_A" via 192.168.2.1

# 给数据面留出路由表同步与隧道补建的时间
sleep 4

echo "== ICMP：A 设备 -> B 设备（虚拟地址 ${HOST_B_VIRT}） =="
ip netns exec ns-ol-host-a ping -c 3 -W 2 "$HOST_B_VIRT" || { echo "FAIL: A->B ping 不通"; tail -20 "$WORK/gw-a.log" "$WORK/gw-b.log"; exit 1; }

echo "== ICMP：B 设备 -> A 设备（虚拟地址 ${HOST_A_VIRT}） =="
ip netns exec ns-ol-host-b ping -c 3 -W 2 "$HOST_A_VIRT" || { echo "FAIL: B->A ping 不通"; exit 1; }

echo "== TCP：A 设备 -> B 设备:8080 =="
ip netns exec ns-ol-host-b sh -c 'nc -l -p 8080 > /tmp/overlink-netns-dp/tcp-received.txt' &
PIDS+=($!)
sleep 0.5
echo "hello-overlink" | ip netns exec ns-ol-host-a nc -w 3 "$HOST_B_VIRT" 8080 || true
sleep 0.5
if grep -q "hello-overlink" "$WORK/tcp-received.txt" 2>/dev/null; then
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

echo "== 结果 =="
echo "PASS（M5 数据面）：两网设备经虚拟地址 ICMP/TCP 双向互通"
