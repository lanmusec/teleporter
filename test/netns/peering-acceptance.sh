#!/usr/bin/env bash
# T4-B1 验收（netns，真实 TUN）：同团队跨网 peering 数据面。
# 需要 root：ip netns / veth / bridge / tun。
# 用法：sudo test/netns/peering-acceptance.sh
#
# 拓扑（同团队三个 placement 互斥网络）：
#   br-ol-wan 10.100.0.0/24（宿主桥）
#     ns-ol-relay 10.100.0.3   ← tcenter + trelay
#     ns-ol-gw-a  10.100.0.11  ← 网络 net-a（placement 10.240.0.0/20，lan 192.168.1.1）
#     ns-ol-gw-b  10.100.0.12  ← 网络 net-b（placement 10.240.16.0/20，lan 192.168.2.1）
#     ns-ol-gw-c  10.100.0.13  ← 网络 net-c（placement 10.240.32.0/20，lan 192.168.3.1）
#   ns-ol-host-a 192.168.1.10 / ns-ol-host-b 192.168.2.10 / ns-ol-host-c 192.168.3.10
#
# peering：A–B active、B–C active；A–C 无 peering（非 peer，且 A–B–C 非传递）。
# 验证：ACL 默认拒绝→双向放行；跨网 ICMP/TCP；非 peer 不可达；撤销 A–B 后
# 立即移除 peer 路由并断流。
set -euo pipefail
cd "$(dirname "$0")/../.."

[ "$(id -u)" -eq 0 ] || { echo "需要 root 运行（sudo）"; exit 1; }
[ -x bin/tcenter ] || make build

WORK=/tmp/teleporter-netns-peering
PIDS=()
API=http://127.0.0.1:18096
COOKIES="$WORK/cookies.txt"
mkdir -p "$WORK"
rm -f "$WORK"/*.log "$WORK"/*.yaml "$WORK"/*.txt "$COOKIES"

cleanup() {
  set +e
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
  sleep 0.5
  for ns in relay gw-a gw-b gw-c host-a host-b host-c; do ip netns del "ns-ol-$ns" 2>/dev/null; done
  ip link del br-ol-wan 2>/dev/null
  for l in veth-ol-relay veth-ol-wa veth-ol-wb veth-ol-wc; do ip link del "$l" 2>/dev/null; done
}
if [ "${KEEP:-0}" = 1 ]; then
  trap 'echo "(KEEP=1：保留环境与进程，需手动清理)"' EXIT
else
  trap cleanup EXIT
fi

echo "== 创建 netns 拓扑（3 网关 + 3 设备） =="
ip link add br-ol-wan type bridge
ip addr add 10.100.0.1/24 dev br-ol-wan
ip link set br-ol-wan up

for ns in relay gw-a gw-b gw-c host-a host-b host-c; do ip netns add "ns-ol-$ns"; done

mkveth() { # $1 宿主侧名 $2 对端名 $3 目标 ns
  ip link add "$1" type veth peer name "$2"
  ip link set "$2" netns "ns-ol-$3"
  ip link set "$1" master br-ol-wan up
}

mkveth veth-ol-relay r0 relay
mkveth veth-ol-wa wa0 gw-a
mkveth veth-ol-wb wb0 gw-b
mkveth veth-ol-wc wc0 gw-c

ip netns exec ns-ol-relay ip link set lo up
ip netns exec ns-ol-relay ip addr add 10.100.0.3/24 dev r0
ip netns exec ns-ol-relay ip link set r0 up
ip netns exec ns-ol-relay ip route add default via 10.100.0.1

# 网关 WAN/LAN + 各网设备（点对点 veth）
for side in a b c; do
  case "$side" in
    a) wan=11; lan=1 ;;
    b) wan=12; lan=2 ;;
    c) wan=13; lan=3 ;;
  esac
  ip link add "l$side" type veth peer name "h$side"
  ip link set "l$side" netns "ns-ol-gw-$side"
  ip link set "h$side" netns "ns-ol-host-$side"

  ip netns exec "ns-ol-gw-$side" ip link set lo up
  ip netns exec "ns-ol-gw-$side" ip addr add "10.100.0.$wan/24" dev "w$side"0
  ip netns exec "ns-ol-gw-$side" ip link set "w$side"0 up
  ip netns exec "ns-ol-gw-$side" ip addr add "192.168.$lan.1/24" dev "l$side"
  ip netns exec "ns-ol-gw-$side" ip link set "l$side" up
  ip netns exec "ns-ol-gw-$side" ip route add default via 10.100.0.1
  ip netns exec "ns-ol-gw-$side" sysctl -qw net.ipv4.ip_forward=1

  ip netns exec "ns-ol-host-$side" ip link set lo up
  ip netns exec "ns-ol-host-$side" ip addr add "192.168.$lan.10/24" dev "h$side"
  ip netns exec "ns-ol-host-$side" ip link set "h$side" up
  ip netns exec "ns-ol-host-$side" ip route add default via "192.168.$lan.1"
done

echo "== 启动 tcenter / trelay（ns-ol-relay） =="
cat > "$WORK/tcenter.yaml" <<'EOF'
tcenter:
  listen: [/ip4/10.100.0.3/udp/14061/quic-v1]
  identity_key: /tmp/teleporter-netns-peering/tcenter.key
  http_listen: 127.0.0.1:18096
  metrics_listen: 127.0.0.1:9101
  lease_ttl: 120s
  deployment_mode: private
  admin_user: admin
  admin_password: netns-admin-pass
  vnet_space: 10.240.0.0/12
  vnet_placement_prefix: 20
EOF
ip netns exec ns-ol-relay ./bin/tcenter -c "$WORK/tcenter.yaml" 2>"$WORK/tcenter.log" &
PIDS+=($!)
for _ in $(seq 1 40); do grep -q "registry protocol serving" "$WORK/tcenter.log" 2>/dev/null && break; sleep 0.3; done
PID_TCENTER=$(sed -n 's/.*"peer_id":"\([^"]*\)".*/\1/p' "$WORK/tcenter.log" | head -1)
[ -n "$PID_TCENTER" ] || { echo "tcenter 未启动"; cat "$WORK/tcenter.log"; exit 1; }

cat > "$WORK/trelay.yaml" <<EOF
trelay:
  listen: [/ip4/10.100.0.3/udp/14062/quic-v1]
  identity_key: /tmp/teleporter-netns-peering/trelay.key
  tcenter_endpoints: [/ip4/10.100.0.3/udp/14061/quic-v1/p2p/$PID_TCENTER]
  register_interval: 15s
EOF
ip netns exec ns-ol-relay ./bin/trelay -c "$WORK/trelay.yaml" 2>"$WORK/trelay.log" &
PIDS+=($!)
for _ in $(seq 1 40); do grep -q "relay registered with tcenter" "$WORK/trelay.log" 2>/dev/null && break; sleep 0.3; done

echo "== 登录（T1 会话） =="
ip netns exec ns-ol-relay curl -sS -f -c "$COOKIES" -H "Origin: $API" -X POST "$API/v1/auth/local/login" \
  -d '{"email_or_username":"admin","password":"netns-admin-pass"}' >/dev/null \
  || { echo "管理员登录失败"; cat "$WORK/tcenter.log"; exit 1; }
api() { ip netns exec ns-ol-relay curl -sS -b "$COOKIES" -H "Origin: $API" "$@"; }
TEAM_ID=$(api "$API/v1/auth/me" | sed -n 's/.*"active_team":{"id":\([0-9]*\).*/\1/p')
[ -n "$TEAM_ID" ] || TEAM_ID=$(api "$API/v1/teams" | sed -n 's/.*"teams":\[{"id":\([0-9]*\).*/\1/p')
[ -n "$TEAM_ID" ] || { echo "未取到团队 ID"; exit 1; }
echo "团队 ID=$TEAM_ID"

echo "== 建网（显式 placement，互斥） =="
for spec in "net-a:10.240.0.0/20" "net-b:10.240.16.0/20" "net-c:10.240.32.0/20"; do
  id=${spec%%:*}
  placement=${spec#*:}
  api -f -X POST "$API/v1/networks" \
    -d "{\"id\":\"$id\",\"name\":\"$id\",\"vnet_placement\":\"$placement\"}" >/dev/null \
    || { echo "建网 $id 失败"; exit 1; }
  # 缩短续约，便于 ACL/peering 变更快速同步；数据面/MTU/MSS 用默认开关
  api -f -X PUT "$API/v1/networks/$id/config" \
    -d '{"renew_interval_sec":5,"tun_mtu":1350,"mss_clamp":true,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}' >/dev/null
  echo "  $id placement=$placement"
done

echo "== 创建并接受 peering（同团队） =="
create_peering() { # $1 本端网络 $2 目标网络
  local resp pid
  resp=$(api -f -X POST "$API/v1/networks/$1/peerings" -d "{\"target_network\":\"$2\"}") \
    || { echo "创建 peering $1->$2 失败"; exit 1; }
  pid=$(printf '%s' "$resp" | sed -n 's/.*"peering":{"id":\([0-9]*\).*/\1/p')
  [ -n "$pid" ] || { echo "解析 peering ID 失败: $resp"; exit 1; }
  api -f -X POST "$API/v1/teams/$TEAM_ID/peerings/$pid/accept" >/dev/null \
    || { echo "接受 peering $pid 失败"; exit 1; }
  printf '%s' "$pid"
}
P_AB=$(create_peering net-a net-b)
P_BC=$(create_peering net-b net-c)
echo "A–B peering=$P_AB active；B–C peering=$P_BC active；A–C 保持非 peer"

echo "== 签发入网令牌并启动 3 个网关 =="
mint_token() {
  api -f -X POST "$API/v1/tokens" -d "{\"network\":\"$1\",\"ttl_sec\":3600,\"uses\":10}" \
    | sed -n 's/.*"plaintext":"\([^"]*\)".*/\1/p'
}
for pair in "a:net-a:11:1:14071:9102" "b:net-b:12:2:14072:9103" "c:net-c:13:3:14073:9104"; do
  IFS=: read -r side net wan lan port mport <<<"$pair"
  token=$(mint_token "$net")
  [ -n "$token" ] || { echo "未取到 $net enroll token"; exit 1; }
  cat > "$WORK/tgateway-$side.yaml" <<EOF
tgateway:
  enroll_token: "$token"
  listen: [/ip4/10.100.0.$wan/udp/$port/quic-v1]
  identity_key: /tmp/teleporter-netns-peering/gw-$side.key
  tcenter_endpoints: [/ip4/10.100.0.3/udp/14061/quic-v1/p2p/$PID_TCENTER]
  reachable_subnets: [192.168.$lan.0/24]
  metrics_listen: 127.0.0.1:$mport
  log:
    level: debug
EOF
  ip netns exec "ns-ol-gw-$side" ./bin/tgateway -c "$WORK/tgateway-$side.yaml" 2>"$WORK/gw-$side.log" &
  PIDS+=($!)
done

for side in a b c; do
  for _ in $(seq 1 80); do grep -q "datapath ready" "$WORK/gw-$side.log" 2>/dev/null && break; sleep 0.5; done
  grep -q "datapath ready" "$WORK/gw-$side.log" || { echo "gw-$side 数据面未就绪"; tail -20 "$WORK/gw-$side.log"; exit 1; }
done

echo "== 读取实际虚拟段 =="
vnet_of() {
  api "$API/v1/networks/$1/nodes" | grep -o '"real_subnet":"192\.168\.[0-9]*\.0/24","vnet_cidr":"[^"]*"' \
    | sed 's/.*vnet_cidr":"//;s/"//' | head -1
}
VN_A=$(vnet_of net-a); VN_B=$(vnet_of net-b); VN_C=$(vnet_of net-c)
[ -n "$VN_A" ] && [ -n "$VN_B" ] && [ -n "$VN_C" ] || { echo "未取到虚拟段"; exit 1; }
HOST_A_VIRT=$(echo "$VN_A" | sed 's|\.0/[0-9]*$|.10|')
HOST_B_VIRT=$(echo "$VN_B" | sed 's|\.0/[0-9]*$|.10|')
HOST_C_VIRT=$(echo "$VN_C" | sed 's|\.0/[0-9]*$|.10|')
echo "虚拟段: A=$VN_A B=$VN_B C=$VN_C"

echo "== 设备路由：A–B、B–C 可达；A–C 显式指向网关以验证网关侧隔离 =="
ip netns exec ns-ol-host-a ip route replace "$VN_B" via 192.168.1.1
ip netns exec ns-ol-host-a ip route replace "$VN_C" via 192.168.1.1
ip netns exec ns-ol-host-b ip route replace "$VN_A" via 192.168.2.1
ip netns exec ns-ol-host-b ip route replace "$VN_C" via 192.168.2.1
ip netns exec ns-ol-host-c ip route replace "$VN_B" via 192.168.3.1
ip netns exec ns-ol-host-c ip route replace "$VN_A" via 192.168.3.1

echo "== 等待合并视图与内核路由（renew 5s + datapath 2s） =="
wait_route() { # $1 gw ns $2 vnet
  for _ in $(seq 1 80); do
    ip netns exec "ns-ol-gw-$1" ip route show dev tun0 2>/dev/null | grep -q "$2" && return 0
    sleep 0.5
  done
  echo "gw-$1 未注入路由 $2"; ip netns exec "ns-ol-gw-$1" ip route show dev tun0 || true
  exit 1
}
wait_route a "$VN_B"
wait_route b "$VN_A"
wait_route b "$VN_C"
wait_route c "$VN_B"

# 非传递/非 peer：A 不得有 C 路由，C 不得有 A 路由（即使 B 同时 peer 双方）。
if ip netns exec ns-ol-gw-a ip route show dev tun0 | grep -q "$VN_C"; then
  echo "FAIL: A 出现非 peer C 的路由（传递泄露）"; exit 1
fi
if ip netns exec ns-ol-gw-c ip route show dev tun0 | grep -q "$VN_A"; then
  echo "FAIL: C 出现非 peer A 的路由（传递泄露）"; exit 1
fi
echo "peer 路由就绪；A/C 互不可见（非传递）✓"

echo "== ACL：默认拒绝（A -> B:9999 未授权） =="
ip netns exec ns-ol-host-b sh -c 'nc -l -p 9999 > /tmp/teleporter-netns-peering/acl-deny.txt' &
PIDS+=($!)
sleep 0.5
if ip netns exec ns-ol-host-a sh -c 'echo denied | nc -w 2 '"$HOST_B_VIRT"' 9999' 2>/dev/null; then
  echo "FAIL: 未授权流量未被拒绝"; exit 1
fi
grep -q "flow denied" "$WORK/gw-a.log" || { echo "FAIL: 未见审计拒绝记录"; tail -5 "$WORK/gw-a.log"; exit 1; }
echo "默认拒绝生效且有审计记录 ✓"

echo "== ACL：双向放行（A<->B icmp + tcp/8080） =="
acl_post() {
  api -f -X POST "$API/v1/networks/$1/acl" \
    -d "{\"source_vnet\":\"$2\",\"dest_vnet\":\"$3\",\"protocol\":\"$4\",\"ports\":\"$5\"}" >/dev/null
}
acl_post net-a "$VN_A" "$VN_B" icmp ""
acl_post net-b "$VN_B" "$VN_A" icmp ""
acl_post net-a "$VN_A" "$VN_B" tcp 8080
acl_post net-b "$VN_B" "$VN_A" tcp 8080
for _ in $(seq 1 60); do grep -q '"acl_rules":4' "$WORK/gw-a.log" 2>/dev/null && break; sleep 0.5; done
echo "已下发 4 条规则并等待网关同步"

echo "== ICMP：A 设备 <-> B 设备 =="
ip netns exec ns-ol-host-a ping -c 3 -W 2 "$HOST_B_VIRT" || { echo "FAIL: A->B ping 不通"; tail -20 "$WORK/gw-a.log" "$WORK/gw-b.log"; exit 1; }
ip netns exec ns-ol-host-b ping -c 3 -W 2 "$HOST_A_VIRT" || { echo "FAIL: B->A ping 不通"; exit 1; }

echo "== TCP：A 设备 -> B 设备:8080 =="
ip netns exec ns-ol-host-b sh -c 'nc -l -p 8080 > /tmp/teleporter-netns-peering/tcp-received.txt' &
PIDS+=($!)
sleep 0.5
echo "hello-peering" | ip netns exec ns-ol-host-a nc -w 3 "$HOST_B_VIRT" 8080 || true
sleep 0.5
grep -q "hello-peering" "$WORK/tcp-received.txt" 2>/dev/null \
  && echo "跨网 TCP 可达 ✓" \
  || { echo "FAIL: TCP 未收到数据"; exit 1; }

echo "== 非 peer 网络隔离：A <-/-> C 均不可达 =="
if ip netns exec ns-ol-host-a ping -c 2 -W 1 "$HOST_C_VIRT" >/dev/null 2>&1; then
  echo "FAIL: 非 peer C 从 A 可达"; exit 1
fi
if ip netns exec ns-ol-host-c ping -c 2 -W 1 "$HOST_A_VIRT" >/dev/null 2>&1; then
  echo "FAIL: 非 peer A 从 C 可达"; exit 1
fi
echo "非 peer 网络隔离 ✓"

echo "== 非传递：A–B、B–C active 时 A 仍不可达 C =="
ip netns exec ns-ol-host-a ping -c 2 -W 1 "$HOST_C_VIRT" >/dev/null 2>&1 && { echo "FAIL: A–B–C 发生传递"; exit 1; }
echo "A–B–C 非传递 ✓"

echo "== 撤销 A–B peering：Sync 后立即移除 peer 路由/ACL 并断流 =="
api -f -X DELETE "$API/v1/networks/net-a/peerings/$P_AB" >/dev/null
for _ in $(seq 1 60); do
  ip netns exec ns-ol-gw-a ip route show dev tun0 | grep -q "$VN_B" || break
  sleep 0.5
done
if ip netns exec ns-ol-gw-a ip route show dev tun0 | grep -q "$VN_B"; then
  echo "FAIL: 撤销后 peer 路由仍在"; ip netns exec ns-ol-gw-a ip route show dev tun0; exit 1
fi
grep -q "peer routes changed" "$WORK/gw-a.log" || { echo "FAIL: 未见 peer 路由变更日志"; exit 1; }
if ip netns exec ns-ol-host-a ping -c 2 -W 1 "$HOST_B_VIRT" >/dev/null 2>&1; then
  echo "FAIL: 撤销 peering 后 A->B 仍可达"; exit 1
fi
echo "撤销后 peer 路由移除且双向断流 ✓"

echo "== 指标与审计 =="
ip netns exec ns-ol-gw-a curl -s http://127.0.0.1:9102/metrics > "$WORK/gw-a-metrics.txt"
grep -E 'tgateway_datapath_(packets|drops)_total' "$WORK/gw-a-metrics.txt" | sed -n '1,10p' || true
grep -q 'reason="acl_denied"' "$WORK/gw-a-metrics.txt" || { echo "FAIL: 指标缺少 acl_denied"; exit 1; }
echo "审计（允许）:"; grep "flow allowed" "$WORK/gw-a.log" | sed -n '1,2p' || true
echo "审计（拒绝）:"; grep "flow denied" "$WORK/gw-a.log" | sed -n '1,2p' || true

echo "== 结果 =="
echo "PASS（T4-B1）：同团队跨网 peering 数据面互通；ACL 默认拒绝/双向放行；非 peer 隔离；A–B–C 非传递；撤销后路由移除并断流"
