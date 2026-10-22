#!/usr/bin/env bash
# M7 验收矩阵（netns）：两网关分别在 锥形NAT / 对称NAT / 防火墙 之后，
# 验证两网设备经虚拟地址互通（连通性优先，最差走中继）与中继兜底数据路径。
# 需要 root：ip netns / veth / bridge / iptables / tun。
# 用法：sudo test/netns/matrix-acceptance.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
[ "$(id -u)" -eq 0 ] || { echo "需要 root 运行（sudo）"; exit 1; }
[ -x bin/tcenter ] || make build

WORK=/tmp/teleporter-matrix
PIDS=()
mkdir -p "$WORK"

clear_nat() {
  d() { "$@" 2>/dev/null || true; }
  for side in a b; do
    net=$([ "$side" = a ] && echo 10.11 || echo 10.12)
    ip=$([ "$side" = a ] && echo 11 || echo 12)
    d iptables -t nat -D POSTROUTING -s "$net.0.0/24" '!' -d "$net.0.0/24" -j SNAT --to-source "203.0.114.$ip"
    d iptables -t nat -D POSTROUTING -s "$net.0.0/24" '!' -d "$net.0.0/24" -p udp -j SNAT --random --to-source "203.0.114.$ip:32768-60999"
    d iptables -t nat -D PREROUTING -d "203.0.114.$ip" -j DNAT --to-destination "$net.0.2"
    d iptables -D FORWARD -i "veth-ol-w$side" -o veth-ol-relay -j ACCEPT
    d iptables -D FORWARD -i veth-ol-relay -o "veth-ol-w$side" -j ACCEPT
    other=$([ "$side" = a ] && echo b || echo a)
    d iptables -D FORWARD -i "veth-ol-w$side" -o "veth-ol-w$other" -m conntrack --ctstate DNAT -j ACCEPT
    d iptables -D FORWARD -i "veth-ol-w$side" -o "veth-ol-w$other" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    d iptables -D FORWARD -d "$net.0.2" -m conntrack '!' --ctstate ESTABLISHED,RELATED -j DROP
  done
}

cleanup() {
  set +e
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
  sleep 0.5
  for ns in relay gw-a gw-b host-a host-b; do ip netns del "ns-ol-$ns" 2>/dev/null; done
  ip link del veth-ol-relay 2>/dev/null
  for l in veth-ol-wa veth-ol-wb; do ip link del "$l" 2>/dev/null; done
  clear_nat
}
if [ "${KEEP:-0}" = 1 ]; then
  trap 'echo "(KEEP=1：保留环境与进程，需手动清理)"' EXIT
else
  trap cleanup EXIT
fi

echo "== 构建拓扑（一次；三种模式复用） =="
sysctl -qw net.ipv4.ip_forward=1
for ns in relay gw-a gw-b host-a host-b; do ip netns add "ns-ol-$ns"; done

# relay 在"公网"段（203.0.114.2，宿主 veth 侧 203.0.114.1）
ip link add veth-ol-relay type veth peer name r0
ip link set r0 netns ns-ol-relay
ip addr add 203.0.114.1/24 dev veth-ol-relay
# SNAT 公网地址需在宿主上真实存在（否则对端回包 ARP 无人应答）
ip addr add 203.0.114.11/32 dev veth-ol-relay
ip addr add 203.0.114.12/32 dev veth-ol-relay
ip link set veth-ol-relay up
ip netns exec ns-ol-relay ip link set lo up
ip netns exec ns-ol-relay ip addr add 203.0.114.2/24 dev r0
ip netns exec ns-ol-relay ip link set r0 up
ip netns exec ns-ol-relay ip route add default via 203.0.114.1

# 网关 WAN：私网 + 宿主 NAT 出口（cone/symmetric 模式模拟器），lan 侧接"网内设备"
for side in a b; do
  ns="ns-ol-gw-$side"; net=$([ "$side" = a ] && echo 10.11 || echo 10.12); lan=$([ "$side" = a ] && echo 1 || echo 2)
  ip link add "veth-ol-w$side" type veth peer name "w${side}0"
  ip link set "w${side}0" netns "$ns"
  ip addr add "$net.0.1/24" dev "veth-ol-w$side"
  ip link set "veth-ol-w$side" up
  ip link add "l${side}0" type veth peer name "h${side}0"
  ip link set "l${side}0" netns "$ns"
  ip link set "h${side}0" netns "ns-ol-host-$side"

  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip addr add "$net.0.2/24" dev "w${side}0"
  ip netns exec "$ns" ip link set "w${side}0" up
  ip netns exec "$ns" ip addr add "192.168.$lan.1/24" dev "l${side}0"
  ip netns exec "$ns" ip link set "l${side}0" up
  ip netns exec "$ns" ip route add default via "$net.0.1"
  ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1

  ip netns exec "ns-ol-host-$side" ip link set lo up
  ip netns exec "ns-ol-host-$side" ip addr add "192.168.$lan.10/24" dev "h${side}0"
  ip netns exec "ns-ol-host-$side" ip link set "h${side}0" up
  ip netns exec "ns-ol-host-$side" ip route add default via "192.168.$lan.1"
done

cat > "$WORK/tcenter.yaml" <<'EOF'
tcenter:
  listen: [/ip4/203.0.114.2/udp/14071/quic-v1]
  identity_key: /tmp/teleporter-matrix/tcenter.key
  http_listen: 127.0.0.1:18097
  metrics_listen: 127.0.0.1:9201
  lease_ttl: 60s
  deployment_mode: private
  admin_user: admin
  admin_password: netns-admin-pass
EOF
cat > "$WORK/trelay.yaml.tpl" <<'EOF'
trelay:
  listen: [/ip4/203.0.114.2/udp/14072/quic-v1]
  identity_key: /tmp/teleporter-matrix/trelay.key
  tcenter_endpoints: [__TCENTER__]
  register_interval: 10s
EOF

run_mode() {
  MODE=$1
  echo
  echo "########## 模式：$MODE ##########"
  rm -f "$WORK"/*.log; clear_nat

  # 网关 <-> 中继段的转发放行（每个模式重建；clear_nat 会先清空）
  for side in a b; do
    iptables -I FORWARD 1 -i "veth-ol-w$side" -o veth-ol-relay -j ACCEPT
    iptables -I FORWARD 1 -i veth-ol-relay -o "veth-ol-w$side" -j ACCEPT
  done

  case "$MODE" in
    cone)
      for side in a b; do
        net=$([ "$side" = a ] && echo 10.11 || echo 10.12); ip=$([ "$side" = a ] && echo 11 || echo 12)
        iptables -t nat -A POSTROUTING -s "$net.0.0/24" '!' -d "$net.0.0/24" -j SNAT --to-source "203.0.114.$ip"
        iptables -t nat -A PREROUTING -d "203.0.114.$ip" -j DNAT --to-destination "$net.0.2"
      done ;;
    symmetric)
      for side in a b; do
        net=$([ "$side" = a ] && echo 10.11 || echo 10.12); ip=$([ "$side" = a ] && echo 11 || echo 12)
        iptables -t nat -A POSTROUTING -s "$net.0.0/24" '!' -d "$net.0.0/24" -p udp -j SNAT --random --to-source "203.0.114.$ip:32768-60999"
      done ;;
    firewall)
      # 出站/回程放行，入站（NEW）以本网关为目的即丢
      for side in a b; do
        net=$([ "$side" = a ] && echo 10.11 || echo 10.12)
        iptables -A FORWARD -d "$net.0.2" -m conntrack '!' --ctstate ESTABLISHED,RELATED -j DROP
      done ;;
  esac

  ip netns exec ns-ol-relay ./bin/tcenter -c "$WORK/tcenter.yaml" 2>"$WORK/tcenter.log" & PIDS+=($!)
  for _ in $(seq 1 40); do grep -q "registry protocol serving" "$WORK/tcenter.log" 2>/dev/null && break; sleep 0.3; done
  PID_TCENTER=$(sed -n 's/.*"peer_id":"\([^"]*\)".*/\1/p' "$WORK/tcenter.log" | head -1)
  # 登录（T1：业务 API 需会话；每个模式 tcenter 内存态全新）
  COOKIES="$WORK/cookies.txt"
  rm -f "$COOKIES"
  ip netns exec ns-ol-relay curl -sS -f -c "$COOKIES" -H "Origin: http://127.0.0.1:18097" -X POST http://127.0.0.1:18097/v1/auth/local/login \
    -d '{"email_or_username":"admin","password":"netns-admin-pass"}' >/dev/null \
    || { echo "[$MODE] FAIL：管理员登录失败"; cat "$WORK/tcenter.log"; exit 1; }
  # 建网 + 签发入网令牌（C1：首次入网须 token；每个模式 tcenter 内存态全新）
  ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18097" -X POST http://127.0.0.1:18097/v1/networks -d '{"id":"main","name":"验收网"}' >/dev/null
  # 业务参数中心下发（C2）：加快续约；数据面/MTU/MSS 用系统默认
  ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18097" -X PUT http://127.0.0.1:18097/v1/networks/main/config \
    -d '{"renew_interval_sec":5,"tun_mtu":1350,"mss_clamp":true,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}' >/dev/null
  ENROLL_TOKEN=$(ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18097" -X POST http://127.0.0.1:18097/v1/tokens \
    -d '{"network":"main","ttl_sec":3600,"uses":10}' | sed -n 's/.*"plaintext":"\([^"]*\)".*/\1/p')
  [ -n "$ENROLL_TOKEN" ] || { echo "[$MODE] FAIL：未取到 enroll token"; exit 1; }
  sed "s|__TCENTER__|/ip4/203.0.114.2/udp/14071/quic-v1/p2p/$PID_TCENTER|" "$WORK/trelay.yaml.tpl" > "$WORK/trelay.yaml"
  ip netns exec ns-ol-relay ./bin/trelay -c "$WORK/trelay.yaml" 2>"$WORK/trelay.log" & PIDS+=($!)
  for _ in $(seq 1 40); do grep -q "relay registered with tcenter" "$WORK/trelay.log" 2>/dev/null && break; sleep 0.3; done

  for side in a b; do
    lan=$([ "$side" = a ] && echo 1 || echo 2); net=$([ "$side" = a ] && echo 10.11 || echo 10.12)
    cat > "$WORK/tgateway-$side.yaml" <<EOF
tgateway:
  enroll_token: "$ENROLL_TOKEN"
  listen: [/ip4/$net.0.2/udp/1407$([ "$side" = a ] && echo 3 || echo 4)/quic-v1]
  identity_key: /tmp/teleporter-matrix/gw-$side.key
  tcenter_endpoints: [/ip4/203.0.114.2/udp/14071/quic-v1/p2p/$PID_TCENTER]
  reachable_subnets: [192.168.$lan.0/24]
  metrics_listen: 127.0.0.1:920$([ "$side" = a ] && echo 2 || echo 3)
  log: {level: debug}
EOF
    ip netns exec "ns-ol-gw-$side" ./bin/tgateway -c "$WORK/tgateway-$side.yaml" 2>"$WORK/gw-$side.log" & PIDS+=($!)
  done
  for _ in $(seq 1 80); do
    grep -q "datapath ready" "$WORK/gw-a.log" 2>/dev/null && grep -q "datapath ready" "$WORK/gw-b.log" 2>/dev/null && break
    sleep 0.5
  done
  if ! grep -q "datapath ready" "$WORK/gw-a.log" || ! grep -q "datapath ready" "$WORK/gw-b.log"; then
    echo "[$MODE] FAIL：数据面未就绪"; tail -8 "$WORK/gw-a.log" "$WORK/gw-b.log"; exit 1
  fi

  VN_A=$(ip netns exec ns-ol-relay curl -s -b "$COOKIES" http://127.0.0.1:18097/v1/networks/main/nodes | grep -o '"real_subnet":"192.168.1.0/24","vnet_cidr":"[^"]*"' | sed 's/.*vnet_cidr":"//;s/"//')
  VN_B=$(ip netns exec ns-ol-relay curl -s -b "$COOKIES" http://127.0.0.1:18097/v1/networks/main/nodes | grep -o '"real_subnet":"192.168.2.0/24","vnet_cidr":"[^"]*"' | sed 's/.*vnet_cidr":"//;s/"//')
  [ -n "$VN_A" ] && [ -n "$VN_B" ] || { echo "[$MODE] FAIL：虚拟段获取失败"; exit 1; }
  HOST_B_VIRT=$(echo "$VN_B" | sed 's|\.0/[0-9]*$|.10|')
  HOST_A_VIRT=$(echo "$VN_A" | sed 's|\.0/[0-9]*$|.10|')
  ip netns exec ns-ol-host-a ip route replace "$VN_B" via 192.168.1.1
  ip netns exec ns-ol-host-b ip route replace "$VN_A" via 192.168.2.1

  # 等待两侧数据面掌握对端路由（renew/sync 周期下发）
  for _ in $(seq 1 60); do
    grep -q "peer_routes\":\[\"$VN_B\"" "$WORK/gw-a.log" 2>/dev/null \
      && grep -q "peer_routes\":\[\"$VN_A\"" "$WORK/gw-b.log" 2>/dev/null && break
    sleep 0.5
  done

  acl_post() {
    ip netns exec ns-ol-relay curl -s -b "$COOKIES" -H "Origin: http://127.0.0.1:18097" -X POST http://127.0.0.1:18097/v1/networks/main/acl \
      -d "{\"source_vnet\":\"$1\",\"dest_vnet\":\"$2\",\"protocol\":\"$3\",\"ports\":\"$4\"}" >/dev/null
  }
  acl_post "$VN_A" "$VN_B" icmp ""
  acl_post "$VN_B" "$VN_A" icmp ""
  acl_post "$VN_A" "$VN_B" tcp 8080
  acl_post "$VN_A" "$VN_B" tcp 5201
  sleep 7

  # —— 连通性（两网关私网互不可达时只能经中继） ——
  if ip netns exec ns-ol-host-a ping -c 3 -W 3 "$HOST_B_VIRT" >/dev/null 2>&1 \
     && ip netns exec ns-ol-host-b ping -c 3 -W 3 "$HOST_A_VIRT" >/dev/null 2>&1; then
    echo "[$MODE] 可达率：双向 ICMP OK（虚拟地址 $HOST_A_VIRT <-> $HOST_B_VIRT）"
  else
    echo "[$MODE] FAIL：双向 ICMP 不通"; tail -5 "$WORK/gw-a.log" "$WORK/gw-b.log"; exit 1
  fi

  ip netns exec ns-ol-host-b sh -c 'nc -l -p 8080 > /tmp/teleporter-matrix/tcp.txt' & PIDS+=($!)
  sleep 0.5
  echo matrix-tcp | ip netns exec ns-ol-host-a nc -w 5 "$HOST_B_VIRT" 8080 || true
  sleep 0.5
  grep -q matrix-tcp "$WORK/tcp.txt" && echo "[$MODE] TCP OK" || { echo "[$MODE] FAIL：TCP"; exit 1; }

  ip netns exec ns-ol-host-b iperf3 -s -D >/dev/null 2>&1 || true
  sleep 0.5
  BW=$(ip netns exec ns-ol-host-a iperf3 -c "$HOST_B_VIRT" -t 4 -O 1 2>/dev/null | grep -E "sender" | tail -1 | sed 's/^ *//' || true)
  echo "[$MODE] iperf3(sender 行)：${BW:-无输出}"
  pkill -f "^/usr/bin/iperf3" 2>/dev/null || true

  MODE_TUN=$(grep -o '"mode":"[a-z]*"' "$WORK/gw-a.log" 2>/dev/null | head -1 | sed 's/"mode"://' || true)
  PUNCH=$( { grep -h "holepunch succeeded" "$WORK/gw-a.log" "$WORK/gw-b.log" 2>/dev/null || true; } | wc -l )
  echo "[$MODE] 隧道：${MODE_TUN:-未知}；打洞成功事件：$PUNCH"

  ip netns exec ns-ol-relay curl -s http://127.0.0.1:9201/metrics > "$WORK/tcenter-metrics.txt" 2>/dev/null || true
  P99=$(python3 - "$MODE" "$WORK/tcenter-metrics.txt" <<'PY'
import re, sys
mode, path = sys.argv[1], sys.argv[2]
try:
    text = open(path).read()
except OSError:
    sys.exit(0)
total, buckets = None, []
for line in text.splitlines():
    if line.startswith('tcenter_rpc_duration_seconds_count{method="sync"}'):
        total = float(line.rsplit(' ', 1)[1])
    m = re.match(r'tcenter_rpc_duration_seconds_bucket\{method="sync",le="([^"]+)"\} (\d+)', line)
    if m:
        buckets.append((m.group(1), int(m.group(2))))
if total:
    best = next((le for le, c in buckets if c >= 0.99 * total), None)
    print(f"[{mode}] sync RPC 近似 P99：{best or 'n/a'} s（n={int(total)}）")
PY
)
  echo "$P99"

  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  PIDS=()
  sleep 1
}

for m in ${MODES:-cone symmetric firewall}; do run_mode "$m"; done

echo
echo "PASS（M7 矩阵）：锥形/对称/防火墙三环境下两网互访均可达（中继兜底）"
