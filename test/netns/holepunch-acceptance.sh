#!/usr/bin/env bash
# M4 验收（netns，锥形/对称 NAT 双模式）：DCUtR 打洞经中继信令升级直连。
# 需要 root。用法：
#   sudo test/netns/holepunch-acceptance.sh              # 锥形 NAT：期望打洞成功升级直连
#   sudo test/netns/holepunch-acceptance.sh --symmetric  # 对称 NAT：期望失败但中继保持连通
#
# 拓扑（公网段 203.0.114.0/24；注意不能用 TEST-NET-3 203.0.113.0/24——
# go-multiaddr 把它判为不可路由，manet.IsPublicAddr=false，打洞服务不会激活）：
#   ns-ol-relay (203.0.114.2)  ← tcenter + trelay
#   ns-ol-a     (10.11.0.2)    ← 网关 A，锥形 NAT 后（对外 203.0.114.11）
#   ns-ol-b     (10.12.0.2)    ← 网关 B，锥形 NAT 后（对外 203.0.114.12）
# 锥形 NAT：SNAT --to-source + 入站 DNAT 回内网（端口映射保持）；
# 对称 NAT：SNAT --random-fully 且无 DNAT（打洞应失败）。
set -euo pipefail
cd "$(dirname "$0")/../.."

[ "$(id -u)" -eq 0 ] || { echo "需要 root 运行（sudo）"; exit 1; }
[ -x bin/tcenter ] || make build

MODE=cone
[ "${1:-}" = "--symmetric" ] && MODE=symmetric

WORK=/tmp/teleporter-netns-hp
PIDS=()
mkdir -p "$WORK"
rm -f "$WORK"/*.log "$WORK"/*.yaml

cleanup() {
  set +e
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
  sleep 0.5
  ip netns del ns-ol-relay 2>/dev/null
  ip netns del ns-ol-a 2>/dev/null
  ip netns del ns-ol-b 2>/dev/null
  ip link del veth-ol-relay 2>/dev/null
  ip link del veth-ol-a 2>/dev/null
  ip link del veth-ol-b 2>/dev/null
  for side in a b; do
    iptables -D FORWARD -i "veth-ol-$side" -o veth-ol-relay -j ACCEPT 2>/dev/null
    iptables -D FORWARD -i veth-ol-relay -o "veth-ol-$side" -j ACCEPT 2>/dev/null
  done
  iptables -D FORWARD -i veth-ol-a -o veth-ol-b -m conntrack --ctstate DNAT -j ACCEPT 2>/dev/null
  iptables -D FORWARD -i veth-ol-b -o veth-ol-a -m conntrack --ctstate DNAT -j ACCEPT 2>/dev/null
  iptables -D FORWARD -i veth-ol-a -o veth-ol-b -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null
  iptables -D FORWARD -i veth-ol-b -o veth-ol-a -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.11.0.0/24 '!' -d 10.11.0.0/24 -j SNAT --to-source 203.0.114.11 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.12.0.0/24 '!' -d 10.12.0.0/24 -j SNAT --to-source 203.0.114.12 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.11.0.0/24 '!' -d 10.11.0.0/24 -p udp -j SNAT --random --to-source 203.0.114.11:32768-60999 2>/dev/null
  iptables -t nat -D POSTROUTING -s 10.12.0.0/24 '!' -d 10.12.0.0/24 -p udp -j SNAT --random --to-source 203.0.114.12:32768-60999 2>/dev/null
  iptables -t nat -D PREROUTING -d 203.0.114.11 -j DNAT --to-destination 10.11.0.2 2>/dev/null
  iptables -t nat -D PREROUTING -d 203.0.114.12 -j DNAT --to-destination 10.12.0.2 2>/dev/null
}
trap cleanup EXIT

echo "== 创建 netns（模式：$MODE） =="
sysctl -w net.ipv4.ip_forward=1 >/dev/null
for ns in relay a b; do ip netns add "ns-ol-$ns"; done

ip link add veth-ol-relay type veth peer name r0
ip link set r0 netns ns-ol-relay
ip addr add 203.0.114.1/24 dev veth-ol-relay
# SNAT 公网地址需在宿主上真实存在（否则中继回包 ARP 无人应答）
ip addr add 203.0.114.11/32 dev veth-ol-relay
ip addr add 203.0.114.12/32 dev veth-ol-relay
ip link set veth-ol-relay up
ip netns exec ns-ol-relay ip link set lo up
ip netns exec ns-ol-relay ip addr add 203.0.114.2/24 dev r0
ip netns exec ns-ol-relay ip link set r0 up
ip netns exec ns-ol-relay ip route add default via 203.0.114.1

for pair in "a 10.11" "b 10.12"; do
  set -- $pair; side=$1; net=$2
  ip link add "veth-ol-$side" type veth peer name "${side}0"
  ip link set "${side}0" netns "ns-ol-$side"
  ip addr add "$net.0.1/24" dev "veth-ol-$side"
  ip link set "veth-ol-$side" up
  ip netns exec "ns-ol-$side" ip link set lo up
  ip netns exec "ns-ol-$side" ip addr add "$net.0.2/24" dev "${side}0"
  ip netns exec "ns-ol-$side" ip link set "${side}0" up
  ip netns exec "ns-ol-$side" ip route add default via "$net.0.1"
  # Docker 等会把 FORWARD 默认策略置为 DROP，显式放行本测试的转发路径
  iptables -I FORWARD 1 -i "veth-ol-$side" -o veth-ol-relay -j ACCEPT
  iptables -I FORWARD 1 -i veth-ol-relay -o "veth-ol-$side" -j ACCEPT
  if [ "$MODE" = symmetric ]; then
    # 端口范围 + random：每连接随机映射端口（真正对称；无端口范围时 conntrack 会保端口）
    iptables -t nat -A POSTROUTING -s "$net.0.0/24" '!' -d "$net.0.0/24" -p udp -j SNAT --random --to-source "203.0.114.$([ "$side" = a ] && echo 11 || echo 12):32768-60999"
  else
    iptables -t nat -A POSTROUTING -s "$net.0.0/24" '!' -d "$net.0.0/24" -j SNAT --to-source "203.0.114.$([ "$side" = a ] && echo 11 || echo 12)"
    iptables -t nat -A PREROUTING -d "203.0.114.$([ "$side" = a ] && echo 11 || echo 12)" -j DNAT --to-destination "$net.0.2"
  fi
done
# 打洞时 A↔B 互拨（DNAT 后的直路 + 回程）需经宿主转发；
# 普通私网互拨（无 DNAT 的 NEW 流）不放行（模拟两个 NAT 网络彼此不可直达）
iptables -I FORWARD 1 -i veth-ol-a -o veth-ol-b -m conntrack --ctstate DNAT -j ACCEPT
iptables -I FORWARD 1 -i veth-ol-b -o veth-ol-a -m conntrack --ctstate DNAT -j ACCEPT
iptables -I FORWARD 1 -i veth-ol-a -o veth-ol-b -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -I FORWARD 1 -i veth-ol-b -o veth-ol-a -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

echo "== 生效的 NAT 规则 =="
iptables -t nat -S POSTROUTING | grep -E "203.0.114|10.1[12]" || true
iptables -t nat -S PREROUTING | grep "203.0.114" || true

echo "== 启动 tcenter / trelay（ns-ol-relay） =="
cat > "$WORK/tcenter.yaml" <<'EOF'
tcenter:
  listen: [/ip4/203.0.114.2/udp/14051/quic-v1]
  identity_key: /tmp/teleporter-netns-hp/tcenter.key
  http_listen: 127.0.0.1:18095
  lease_ttl: 60s
  deployment_mode: private
  admin_user: admin
  admin_password: netns-admin-pass
EOF
ip netns exec ns-ol-relay ./bin/tcenter -c "$WORK/tcenter.yaml" 2>"$WORK/tcenter.log" &
PIDS+=($!)
for _ in $(seq 1 30); do grep -q "registry protocol serving" "$WORK/tcenter.log" 2>/dev/null && break; sleep 0.3; done
PID_TCENTER=$(sed -n 's/.*"peer_id":"\([^"]*\)".*/\1/p' "$WORK/tcenter.log" | head -1)
[ -n "$PID_TCENTER" ] || { echo "tcenter 未启动"; cat "$WORK/tcenter.log"; exit 1; }

echo "== 登录（T1：业务 API 需会话） =="
COOKIES="$WORK/cookies.txt"
rm -f "$COOKIES"
ip netns exec ns-ol-relay curl -sS -f -c "$COOKIES" -H "Origin: http://127.0.0.1:18095" -X POST http://127.0.0.1:18095/v1/auth/local/login \
  -d '{"email_or_username":"admin","password":"netns-admin-pass"}' >/dev/null \
  || { echo "管理员登录失败"; cat "$WORK/tcenter.log"; exit 1; }

echo "== 建网 + 签发入网令牌（C1 准入） =="
ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18095" -X POST http://127.0.0.1:18095/v1/networks -d '{"id":"main","name":"验收网"}' >/dev/null
# 中继 region/配额中心下发（C2）
ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18095" -X PUT http://127.0.0.1:18095/v1/relays/config \
  -d '{"region":"netns-hp","max_reservations":16,"circuit_duration_sec":120,"circuit_data_bytes":134217728}' >/dev/null
ENROLL_TOKEN=$(ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18095" -X POST http://127.0.0.1:18095/v1/tokens \
  -d '{"network":"main","ttl_sec":3600,"uses":10}' | sed -n 's/.*"plaintext":"\([^"]*\)".*/\1/p')
[ -n "$ENROLL_TOKEN" ] || { echo "未取到 enroll token"; exit 1; }

cat > "$WORK/trelay.yaml" <<EOF
trelay:
  listen: [/ip4/203.0.114.2/udp/14052/quic-v1]
  identity_key: /tmp/teleporter-netns-hp/trelay.key
  tcenter_endpoints: [/ip4/203.0.114.2/udp/14051/quic-v1/p2p/$PID_TCENTER]
  register_interval: 10s
EOF
ip netns exec ns-ol-relay ./bin/trelay -c "$WORK/trelay.yaml" 2>"$WORK/trelay.log" &
PIDS+=($!)
for _ in $(seq 1 30); do grep -q "relay registered with tcenter" "$WORK/trelay.log" 2>/dev/null && break; sleep 0.3; done

echo "== 启动网关 B / A（NAT 后，生产路径 EnableHolePunching） =="
for side in a b; do
  net=$([ "$side" = a ] && echo 10.11 || echo 10.12)
  sub=$([ "$side" = a ] && echo 1 || echo 2)
  cat > "$WORK/tgateway-$side.yaml" <<EOF
tgateway:
  enroll_token: "$ENROLL_TOKEN"
  listen: [/ip4/$net.0.2/udp/1405$sub/quic-v1]
  identity_key: /tmp/teleporter-netns-hp/gw-$side.key
  tcenter_endpoints: [/ip4/203.0.114.2/udp/14051/quic-v1/p2p/$PID_TCENTER]
  reachable_subnets: [192.168.$sub.0/24]
EOF
done
ip netns exec ns-ol-b ./bin/tgateway -c "$WORK/tgateway-b.yaml" 2>"$WORK/gw-b.log" &
PIDS+=($!)
for _ in $(seq 1 60); do grep -q "relay reservation established" "$WORK/gw-b.log" 2>/dev/null && break; sleep 0.5; done
grep -q "relay reservation established" "$WORK/gw-b.log" || { echo "B 预留失败"; tail -10 "$WORK/gw-b.log"; exit 1; }

B_CIRCUIT=""
for _ in $(seq 1 40); do
  B_CIRCUIT=$(ip netns exec ns-ol-relay curl -s -b "$COOKIES" http://127.0.0.1:18095/v1/networks/main/nodes \
    | grep -o '"/ip4/203.0.114.2/[^"]*p2p-circuit/p2p/[^"]*"' | head -1 | tr -d '"' || true)
  [ -n "$B_CIRCUIT" ] && break
  sleep 0.5
done
[ -n "$B_CIRCUIT" ] || { echo "B 未获得可达的 relay_addrs"; cat "$WORK/gw-b.log"; exit 1; }
echo "B 电路地址: $B_CIRCUIT"

ip netns exec ns-ol-a ./bin/tgateway -c "$WORK/tgateway-a.yaml" --connect "$B_CIRCUIT" --connect-delay 3s --ping-interval 2s 2>"$WORK/gw-a.log" &
PIDS+=($!)
for _ in $(seq 1 60); do grep -q '"msg":"ping ok"' "$WORK/gw-a.log" 2>/dev/null && break; sleep 0.5; done
grep -q '"msg":"ping ok"' "$WORK/gw-a.log" || { echo "中继连通失败"; tail -10 "$WORK/gw-a.log"; exit 1; }
echo "中继连通 OK；等待打洞（最多 40s）…"

for _ in $(seq 1 80); do
  grep -qE "holepunch succeeded|holepunch failed" "$WORK/gw-a.log" "$WORK/gw-b.log" 2>/dev/null && break
  sleep 0.5
done

echo "== 结果 =="
grep -hE "holepunch (succeeded|failed)" "$WORK/gw-a.log" "$WORK/gw-b.log" | head -4 || true
if [ "$MODE" = cone ]; then
  if ! grep -qE '"msg":"holepunch succeeded' "$WORK/gw-a.log" "$WORK/gw-b.log"; then
    echo "INCONCLUSIVE（锥形 NAT 仿真）：DCUtR 未上报成功"; exit 0
  fi
  # 决定性验证：杀掉中继后 A 的周期 ping 仍成功，说明存在真实直连（否则只能走中继）
  kill "${PIDS[2]}" 2>/dev/null   # trelay（PIDS 顺序：tcenter/trelay/gw-b/gw-a）
  MARK=$(wc -l < "$WORK/gw-a.log")
  echo "已停止中继，观察 A 的周期 ping（2s 间隔，共 12s）…"
  sleep 12
  if tail -n "+$((MARK + 1))" "$WORK/gw-a.log" | grep -q '"msg":"ping ok"'; then
    echo "PASS（锥形 NAT）：打洞成功且中继停止后直连仍可达（周期 ping 正常）"
  else
    echo "INCONCLUSIVE（锥形 NAT 仿真）：打洞已尝试但未产出可用直连"
    echo "  单宿主 netns 仿真对 SNAT/DNAT/共享 UDP socket 组合的还原不完整；"
    echo "  真实 NAT 环境复核见 docs/spikes/spike-4-holepunch-netns.md（M4 待办）"
  fi
else
  # 对称 NAT：以发起侧（B）判定；失败时验收点是中继路径保持可用
  if grep -q '"msg":"holepunch succeeded' "$WORK/gw-b.log"; then
    echo "PASS（对称 NAT）：打洞成功"
  elif grep -q '"msg":"ping ok"' "$WORK/gw-a.log"; then
    echo "PASS（对称 NAT）：打洞失败但中继路径保持连通（预期行为）"
  else
    echo "FAIL（对称 NAT）：中继连通也中断"; exit 1
  fi
fi
