#!/usr/bin/env bash
# TUN 模式 Linux netns 验收：仅捕获 egress、非 egress 直连、DNS/fake-IP、
# 会话断开 lease 恢复、SIGKILL 后 journal 恢复、显式 restore。
#
# 需要 root、iproute2、util-linux（unshare/mount）、Python 3 与 /dev/net/tun。
# 所有改动都在一次性 netns 和临时目录内完成，不修改宿主机的路由或 DNS。
# 用法：sudo test/netns/tun-mode-acceptance.sh
# 可用环境变量：
#   TPORTER_NETHELPER_BIN  跳过编译，使用指定 net-helper 二进制
#   TPORTER_KEEP_LOGS=1    成功时也保留日志目录
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD

NS=tp-tun-acc
HOST_VETH=tp-acc-h
NS_VETH=tp-acc-c
HOST_IP=10.66.0.1
CLIENT_IP=10.66.0.2
EGRESS_CIDR=203.0.113.0/24
EGRESS_IP=203.0.113.10
PORT=18080
FALLBACK_NAME=corp.internal
PY=$ROOT/test/netns/tun_acceptance.py

WORK=$(mktemp -d "${TMPDIR:-/tmp}/tporter-tun-acceptance.XXXXXX")
TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
TOKEN_DIR=$WORK/tokens
STATE=$WORK/state
SOCKET=$WORK/helper.sock
HOST_PID=
SOCKS_PID=
HOLDER_PID=
HELPER_LAUNCH_PID=
failed=0

log() { printf '\n== %s ==\n' "$*"; }

dump_logs() {
  local file
  for file in helper.log apply.log host.log socks.log.out; do
    if [ -f "$WORK/$file" ]; then
      echo "--- $file ---" >&2
      tail -n 40 "$WORK/$file" >&2 || true
    fi
  done
  echo "--- netns routes ---" >&2
  ip netns exec "$NS" ip -4 route show >&2 2>/dev/null || true
  echo "--- resolv.conf ---" >&2
  cat "$WORK/etc/resolv.conf" >&2 2>/dev/null || true
}

fail() {
  failed=1
  echo "FAIL: $*" >&2
  exit 1
}

wait_until() {
  local seconds=$1
  shift
  local deadline=$((SECONDS + seconds))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if "$@"; then return 0; fi
    sleep 0.2
  done
  return 1
}

helper_pid() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pid"])' \
    "$STATE/endpoint.json" 2>/dev/null
}

stop_helper() {
  local pid
  pid=$(helper_pid || true)
  if [ -n "$pid" ]; then kill -TERM "$pid" 2>/dev/null || true; fi
  if [ -n "${HELPER_LAUNCH_PID:-}" ]; then
    kill -TERM "$HELPER_LAUNCH_PID" 2>/dev/null || true
  fi
  HELPER_LAUNCH_PID=
}

cleanup() {
  set +e
  if [ -n "${HOLDER_PID:-}" ]; then kill -TERM "$HOLDER_PID" 2>/dev/null; fi
  stop_helper
  if [ -n "${SOCKS_PID:-}" ]; then kill -TERM "$SOCKS_PID" 2>/dev/null; fi
  if [ -n "${HOST_PID:-}" ]; then kill -TERM "$HOST_PID" 2>/dev/null; fi
  wait 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  ip link del "$HOST_VETH" 2>/dev/null
  if [ "$failed" -eq 1 ]; then
    dump_logs
    echo "日志目录：$WORK" >&2
  elif [ "${TPORTER_KEEP_LOGS:-0}" != 1 ]; then
    rm -rf "$WORK"
  else
    echo "日志目录：$WORK"
  fi
}
trap cleanup EXIT
trap 'code=$?; failed=1; echo "命令失败（line $LINENO）" >&2; exit "$code"' ERR

# ---------------------------------------------------------------- 前置检查

log "前置检查"
[ "$(id -u)" -eq 0 ] || fail "需要 root 运行（sudo）"
[ "$(uname -s)" = Linux ] || fail "仅支持 Linux"
[ -e /dev/net/tun ] || fail "缺少 /dev/net/tun；请加载 tun 模块或启用相应设备"
for command in ip unshare mount python3; do
  command -v "$command" >/dev/null || fail "缺少命令：$command"
done

if [ -n "${TPORTER_NETHELPER_BIN:-}" ]; then
  BIN=$(cd "$(dirname "$TPORTER_NETHELPER_BIN")" && pwd)/$(basename "$TPORTER_NETHELPER_BIN")
else
  command -v go >/dev/null || fail "缺少 go；或设置 TPORTER_NETHELPER_BIN"
  BIN=$ROOT/porter/bin/tporter-net-helper
  go build -o "$BIN" ./porter/nethelper
fi
[ -x "$BIN" ] || fail "net-helper 不可执行：$BIN"

mkdir -p "$TOKEN_DIR" "$WORK/etc"
chmod 700 "$TOKEN_DIR"
printf '%s' "$TOKEN" | sha256sum | awk '{print $1}' > "$TOKEN_DIR/0"
chmod 600 "$TOKEN_DIR/0"
printf 'nameserver %s\n' "$HOST_IP" > "$WORK/etc/resolv.conf"

# ------------------------------------------------------------ netns 与测试服务

log "创建 netns"
ip netns add "$NS"
ip link add "$HOST_VETH" type veth peer name "$NS_VETH"
ip link set "$NS_VETH" netns "$NS"
ip addr add "$HOST_IP/24" dev "$HOST_VETH"
ip link set "$HOST_VETH" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$CLIENT_IP/24" dev "$NS_VETH"
ip netns exec "$NS" ip link set "$NS_VETH" up
ip netns exec "$NS" ip route add default via "$HOST_IP"

log "启动测试 DNS 与直连 echo 服务"
python3 "$PY" host-servers --bind "$HOST_IP" --dns-port 53 --echo-port "$PORT" \
  --ready-file "$WORK/host.ready" >"$WORK/host.log" 2>&1 &
HOST_PID=$!
wait_until 10 test -s "$WORK/host.ready" || fail "测试 DNS/echo 服务未就绪"

log "启动 netns 内 SOCKS 服务"
ip netns exec "$NS" python3 "$PY" socks --bind 127.0.0.1 --port 1080 \
  --log "$WORK/socks.log" --ready-file "$WORK/socks.ready" \
  >"$WORK/socks.log.out" 2>&1 &
SOCKS_PID=$!
wait_until 10 test -s "$WORK/socks.ready" || fail "SOCKS 服务未就绪"

# ------------------------------------------------------------------ helper

helper_ready() {
  [ -S "$SOCKET" ] && [ -s "$STATE/endpoint.json" ] &&
    kill -0 "${HELPER_LAUNCH_PID:-0}" 2>/dev/null
}

start_helper() {
  rm -f "$SOCKET" "$STATE/endpoint.json"
  # 私有挂载命名空间里把 /etc 换成临时目录：helper 写入的 resolv.conf
  # 只影响测试目录，不会触碰宿主机；同时屏蔽 systemd-resolved 探测。
  ip netns exec "$NS" unshare -m /bin/sh -c '
    set -e
    mount --make-rprivate /
    mount --bind "$1" /etc
    if [ -d /run/systemd ]; then
      mount -t tmpfs -o mode=755 tmpfs /run/systemd
    fi
    exec env PATH=/usr/sbin:/sbin "$2" run \
      --state-dir "$3" --socket "$4" --token-dir "$5" --log-level debug
  ' helper-mount "$WORK/etc" "$BIN" "$STATE" "$SOCKET" "$TOKEN_DIR" \
    >"$WORK/helper.log" 2>&1 &
  HELPER_LAUNCH_PID=$!
  if ! wait_until 15 helper_ready; then
    dump_logs
    fail "net-helper 未就绪"
  fi
}

log "启动 net-helper"
start_helper

# --------------------------------------------------------------- 断言辅助

assert_active() {
  python3 - "$WORK/applied.json" "$EGRESS_CIDR" <<'PY'
import json
import sys

status = json.load(open(sys.argv[1], encoding="utf-8"))
assert status["state"] == "active", status
assert sys.argv[2] in (status.get("routes") or []), status
assert status.get("interface") == "tporter0", status
assert status.get("dns"), status
PY
}

dns_is_fake() { grep -qx 'nameserver 198.18.0.2' "$WORK/etc/resolv.conf"; }
dns_is_original() { grep -qx "nameserver $HOST_IP" "$WORK/etc/resolv.conf"; }
egress_route_ready() {
  ip netns exec "$NS" ip route get "$EGRESS_IP" 2>/dev/null | grep -q 'dev tporter0'
}
egress_route_gone() { ! egress_route_ready; }
no_default_route() {
  ! ip netns exec "$NS" ip route show dev tporter0 2>/dev/null | grep -q '^default'
}
default_not_captured() {
  ! ip netns exec "$NS" ip route get 1.1.1.1 2>/dev/null | grep -q 'dev tporter0'
}
journal_present() { [ -f "$STATE/state.json" ]; }
journal_gone() { [ ! -f "$STATE/state.json" ]; }
socket_gone() { [ ! -S "$SOCKET" ] && [ ! -f "$STATE/endpoint.json" ]; }
pid_gone() { ! kill -0 "$1" 2>/dev/null; }

start_holder() {
  rm -f "$WORK/applied.json"
  python3 "$PY" rpc-apply --socket "$SOCKET" --token "$TOKEN" \
    --egress "$EGRESS_CIDR" --hold-seconds 120 \
    --applied-file "$WORK/applied.json" >"$WORK/apply.log" 2>&1 &
  HOLDER_PID=$!
  local deadline=$((SECONDS + 15))
  while [ "$SECONDS" -lt "$deadline" ]; do
    [ -s "$WORK/applied.json" ] && return 0
    kill -0 "$HOLDER_PID" 2>/dev/null || { cat "$WORK/apply.log" >&2; return 1; }
    sleep 0.1
  done
  return 1
}

stop_holder() {
  if [ -n "${HOLDER_PID:-}" ]; then
    kill -TERM "$HOLDER_PID" 2>/dev/null || true
    wait "$HOLDER_PID" 2>/dev/null || true
    HOLDER_PID=
  fi
}

# ---------------------------------------------------------------- 首次 apply

log "首次 apply"
start_holder || fail "RPC apply 失败"
assert_active
wait_until 5 dns_is_fake || fail "apply 后 resolv.conf 未指向 198.18.0.2"
egress_route_ready || fail "egress 未指向 TUN"
no_default_route || fail "TUN 上出现默认路由"
default_not_captured || fail "默认路由被 TUN 接管"

log "netns 内数据面验证"
ip netns exec "$NS" python3 "$PY" client-tests \
  --dns-server 198.18.0.2 --direct-host "$HOST_IP" --direct-port "$PORT" \
  --socks-port "$PORT"
grep -q "CONNECT $EGRESS_IP:$PORT" "$WORK/socks.log" ||
  fail "egress 目标未进入 SOCKS"
grep -q "CONNECT $FALLBACK_NAME:$PORT" "$WORK/socks.log" ||
  fail "NXDOMAIN 兜底未以域名进入 SOCKS"
if grep -q "CONNECT $HOST_IP:" "$WORK/socks.log"; then
  fail "非 egress 目标被错误送入 SOCKS"
fi

# ------------------------------------------------------- 断开连接后的 lease 恢复

log "断开会话，等待 lease 恢复"
stop_holder
wait_until 10 egress_route_gone || fail "会话断开后路由未恢复"
wait_until 10 dns_is_original || fail "会话断开后 DNS 未恢复"

# ------------------------------------------------ SIGKILL 后的 journal 恢复

log "重新 apply 并强杀 helper"
start_holder || fail "重新 apply 失败"
assert_active
HELPER_PID=$(helper_pid)
[ -n "$HELPER_PID" ] || fail "无法读取 helper PID"
kill -9 "$HELPER_PID"
wait_until 5 pid_gone "$HELPER_PID" || fail "helper 未退出"
rm -f "$STATE/endpoint.json"
stop_holder
journal_present || fail "强杀后 journal 丢失"

log "重启 helper，验证自动恢复"
start_helper
wait_until 10 dns_is_original || fail "重启恢复后 DNS 未还原"
journal_gone || fail "重启恢复后 journal 未清理"
egress_route_gone || fail "重启恢复后 egress 路由残留"

log "恢复后重新 apply 并验证数据面"
start_holder || fail "恢复后 apply 失败"
assert_active
egress_route_ready || fail "恢复后 egress 未指向 TUN"
ip netns exec "$NS" python3 "$PY" client-tests \
  --dns-server 198.18.0.2 --direct-host "$HOST_IP" --direct-port "$PORT" \
  --socks-port "$PORT"

log "显式 restore"
stop_holder
python3 "$PY" rpc-restore --socket "$SOCKET" --token "$TOKEN"
wait_until 5 egress_route_gone || fail "显式 restore 后路由残留"
wait_until 5 dns_is_original || fail "显式 restore 后 DNS 未恢复"
journal_gone || fail "显式 restore 后 journal 未清理"

log "关闭 helper"
kill -TERM "$(helper_pid)" 2>/dev/null || true
wait_until 10 socket_gone || fail "helper 退出后 socket/endpoint 残留"

log "PASS: TUN 模式 netns 验收通过"
