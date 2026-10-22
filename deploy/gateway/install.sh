#!/usr/bin/env bash
# teleporter 网关（tgateway）一键安装脚本。
# 在离线包目录内以 root 执行，自动探测可达网段 / UDP 端口 / TUN 名，
# 写入最小 bootstrap 配置、安装 systemd 单元、启动并验证上线。
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$SCRIPT_DIR"
umask 077

CONFIG_DIR=/etc/teleporter
CONFIG_FILE=$CONFIG_DIR/tgateway.yaml
UNIT_FILE=/etc/systemd/system/tgateway.service
BIN=/usr/local/bin/tgateway
STATE_DIR=/var/lib/teleporter
STATE_CACHE=$STATE_DIR/state.json

REGISTRY=""
TOKEN=""
TOKEN_STDIN=0
SUBNETS_OPT=""
LISTEN_OPT=""
TUN_OPT=""
ASSUME_YES=0
KEEP_TOKEN=0
FORCE=0

EFFECTIVE_SUBNETS=""
EFFECTIVE_LISTEN=""
EFFECTIVE_TUN=""

die() {
  printf '错误：%s\n' "$*" >&2
  exit 1
}

info() {
  printf '%s\n' "$*"
}

is_tty() {
  [ -t 0 ]
}

# TTY 且未指定 --yes 时才交互。
is_interactive() {
  [ "$ASSUME_YES" -eq 0 ] && is_tty
}

confirm_yes() {
  local prompt=$1 answer
  if ! is_interactive; then
    return 0
  fi
  read -r -p "$prompt [Y/n] " answer || return 0
  case "$answer" in
    "" | y | Y | yes | YES) return 0 ;;
    *) return 1 ;;
  esac
}

usage() {
  cat <<'EOF'
用法：sudo ./install.sh --registry <multiaddr> [选项]

必填：
  --registry <multiaddr>   tcenter 接入点，如
                           /ip4/203.0.113.20/udp/4001/quic-v1/p2p/<PeerID>

入网令牌（首次安装二选一；升级路径无需）：
  --token <tp-enr-...>     直接在命令行给出 enroll token
  --token-stdin            从标准输入读取 token（避免进入 shell history/ps）

覆盖自动探测值：
  --subnets <a,b>          可达网段（CIDR，逗号分隔），如 10.113.6.0/23
  --listen <multiaddr>     监听地址，默认 /ip4/0.0.0.0/udp/4001/quic-v1
  --tun <name>             TUN 设备名，默认取 tun0..tun9 中首个空闲者

其它：
  --yes                    非交互：自动采用探测值，不做确认
  --keep-token             注册成功后保留配置中的 enroll token（默认注释移除）
  --force                  全量重装（重写配置与 unit，保留 /var/lib/teleporter）
  -h, --help               显示本帮助

示例：
  sudo ./install.sh --registry '/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo...' \
      --token 'tp-enr-...'
  sudo ./install.sh --registry '...' --token-stdin
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --registry)
      [ $# -ge 2 ] || die "--registry 需要一个参数"
      REGISTRY=$2
      shift 2
      ;;
    --token)
      [ $# -ge 2 ] || die "--token 需要一个参数"
      TOKEN=$2
      shift 2
      ;;
    --token-stdin)
      TOKEN_STDIN=1
      shift
      ;;
    --subnets)
      [ $# -ge 2 ] || die "--subnets 需要一个参数"
      SUBNETS_OPT=$2
      shift 2
      ;;
    --listen)
      [ $# -ge 2 ] || die "--listen 需要一个参数"
      LISTEN_OPT=$2
      shift 2
      ;;
    --tun)
      [ $# -ge 2 ] || die "--tun 需要一个参数"
      TUN_OPT=$2
      shift 2
      ;;
    --yes)
      ASSUME_YES=1
      shift
      ;;
    --keep-token)
      KEEP_TOKEN=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      die "未知参数：$1（使用 --help 查看用法）"
      ;;
  esac
done

[ -n "$REGISTRY" ] || die "缺少必填参数 --registry（tcenter 接入点 multiaddr）"
if [ "$TOKEN_STDIN" -eq 1 ] && [ -n "$TOKEN" ]; then
  die "--token 与 --token-stdin 只能二选一"
fi
case "$REGISTRY" in
  *"/p2p/"*) ;;
  *) info "警告：--registry 不含 /p2p/<PeerID>，请确认是完整的 tcenter 接入点 multiaddr。" ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  die "需要 root 权限运行（请使用 sudo ./install.sh ...）"
fi

# ---------------------------------------------------------------------------
# 预检
# ---------------------------------------------------------------------------
[ "$(uname -s)" = "Linux" ] || die "仅支持 Linux（当前：$(uname -s)）"
command -v ip >/dev/null 2>&1 || die "缺少 ip 命令（iproute2）"
command -v ss >/dev/null 2>&1 || die "缺少 ss 命令（iproute2）"
command -v systemctl >/dev/null 2>&1 || die "未找到 systemctl：本脚本要求 systemd"
command -v journalctl >/dev/null 2>&1 || die "未找到 journalctl：本脚本要求 systemd"
command -v sha256sum >/dev/null 2>&1 || die "缺少 sha256sum（coreutils）"

if [ ! -e /dev/net/tun ]; then
  die "缺少 /dev/net/tun。请先加载 TUN 模块（例如 modprobe tun；容器场景需透传该设备）后重试。"
fi

[ -x "$SCRIPT_DIR/tgateway" ] || die "包内缺少可执行文件 tgateway（请确认在解包目录内执行本脚本）"
[ -f "$SCRIPT_DIR/systemd/tgateway.service" ] || die "包内缺少 systemd/tgateway.service"

if [ -f "$SCRIPT_DIR/SHA256SUMS" ]; then
  info "== 校验安装包完整性 =="
  sha256sum -c SHA256SUMS || die "SHA256SUMS 校验失败：安装包可能损坏或被篡改，请重新获取。"
else
  info "提示：未找到 SHA256SUMS，跳过完整性校验（请确认安装包来源可信）。"
fi

# ---------------------------------------------------------------------------
# 就绪验证与结果输出
# ---------------------------------------------------------------------------
print_summary() {
  local logs=$1 peer vnets
  peer=$(awk '
    match($0, /"peer_id":"[^"]*"/) {
      s = substr($0, RSTART, RLENGTH)
      sub(/^"peer_id":"/, "", s)
      sub(/"$/, "", s)
      print s
      exit
    }' <<<"$logs")
  vnets=$(awk '
    match($0, /"vnets":\[[^]]*\]/) {
      s = substr($0, RSTART, RLENGTH)
      sub(/^"vnets":\[/, "", s)
      sub(/\]$/, "", s)
      gsub(/"/, "", s)
      print s
      exit
    }' <<<"$logs")
  cat <<EOF

== 网关已上线 ==
PeerID   : ${peer:-（未从日志解析到，请查看 journalctl -u tgateway）}
虚拟段   : ${vnets:-（未从日志解析到，请查看 journalctl -u tgateway）}
监听     : $EFFECTIVE_LISTEN
控制面   : $REGISTRY
配置文件 : $CONFIG_FILE
核对     : 请在控制台 → 组网 → 网关 中确认节点在线且虚拟段一致
EOF
}

on_failure() {
  local logs=$1 host port verdict=0
  printf '\n== 安装未完成：未在 30 秒内观察到注册与数据面就绪 ==\n' >&2
  printf '%s\n' '-- journalctl -u tgateway 最后 20 行 --' >&2
  journalctl -u tgateway -n 20 --no-pager >&2 || true
  printf '%s\n' '-- 诊断提示 --' >&2

  if grep -Eq 'token_invalid|token_expired|token_exhausted|not_enrolled' <<<"$logs"; then
    printf '%s\n' '提示：enroll token 无效/过期/已用完，或节点未准入（token_invalid/token_expired/token_exhausted/not_enrolled）。' >&2
    printf '%s\n' '      请回控制台“接入令牌”页重新签发 token，然后重跑本脚本。' >&2
    verdict=1
  fi

  if grep -q 'vnet_allocation_failed' <<<"$logs"; then
    printf '%s\n' '提示：真实网段无法放入网络虚拟段（vnet_allocation_failed）。' >&2
    printf '%s\n' '      请在控制台调整网络虚拟段大小或节点覆盖的网段后重试。' >&2
    verdict=1
  fi

  if grep -Eq 'failed to dial|i/o timeout|context deadline exceeded|no route to host|connection refused' <<<"$logs"; then
    host=$(printf '%s' "$REGISTRY" | sed -n 's|.*/ip4/\([^/]*\)/.*|\1|p')
    [ -n "$host" ] || host=$(printf '%s' "$REGISTRY" | sed -n 's|.*/ip6/\([^/]*\)/.*|\1|p')
    [ -n "$host" ] || host=$REGISTRY
    port=$(printf '%s' "$REGISTRY" | sed -n 's|.*/udp/\([0-9][0-9]*\)/.*|\1|p')
    [ -n "$port" ] || port=4001
    printf '%s\n' "提示：无法连接 tcenter（$host/udp/$port）。请检查云安全组/NAT 是否放行 UDP $port，以及 --registry 是否正确。" >&2
    verdict=1
  fi

  if grep -q 'registered with tcenter' <<<"$logs" && ! grep -q 'datapath ready' <<<"$logs"; then
    printf '%s\n' '提示：已注册但数据面未就绪。请检查 /dev/net/tun、CAP_NET_ADMIN 与单元状态（systemctl status tgateway）。' >&2
    systemctl --no-pager --lines=0 status tgateway >&2 || true
    verdict=1
  fi

  if [ "$verdict" -eq 0 ]; then
    printf '%s\n' '提示：请查看上方日志与 `systemctl status tgateway`；常见原因为网络不通、token 无效或 TUN 不可用。' >&2
  fi
  printf '%s\n' "配置已保留在 $CONFIG_FILE；修复后可直接重跑本脚本（幂等）。" >&2
}

verify_ready() {
  local start_epoch=$1 logs="" deadline now
  deadline=$((start_epoch + 30))
  while :; do
    logs=$(journalctl -u tgateway --no-pager --since "@$start_epoch" 2>/dev/null || true)
    if grep -q 'registered with tcenter' <<<"$logs" && grep -q 'datapath ready' <<<"$logs"; then
      print_summary "$logs"
      return 0
    fi
    now=$(date +%s)
    [ "$now" -ge "$deadline" ] && break
    if ! systemctl is-active --quiet tgateway; then
      info "tgateway.service 未保持运行，停止等待。"
      break
    fi
    sleep 1
  done
  on_failure "$logs"
  return 1
}

# ---------------------------------------------------------------------------
# 升级路径：已安装（配置存在且 unit 已启用）且未指定 --force 时，仅替换二进制。
# ---------------------------------------------------------------------------
if [ -f "$CONFIG_FILE" ] && systemctl is-enabled --quiet tgateway 2>/dev/null && [ "$FORCE" -eq 0 ]; then
  info "检测到已安装的网关（$CONFIG_FILE 存在且 tgateway.service 已启用）。"
  if ! confirm_yes "执行升级（仅替换二进制并重启，保留配置与状态）？"; then
    info "已取消。如需全量重装请使用 --force。"
    exit 0
  fi
  install -m 0755 "$SCRIPT_DIR/tgateway" "$BIN"
  systemctl daemon-reload
  EFFECTIVE_LISTEN="（沿用现有配置）"
  START_EPOCH=$(date +%s)
  if ! systemctl restart tgateway; then
    journalctl -u tgateway -n 20 --no-pager >&2 || true
    die "重启 tgateway.service 失败，请查看 journalctl -u tgateway。"
  fi
  if verify_ready "$START_EPOCH"; then
    info "升级完成：配置、身份与状态均已保留。"
    exit 0
  fi
  exit 1
fi

# ---------------------------------------------------------------------------
# 读取 token（升级路径已在上面返回）
# ---------------------------------------------------------------------------
if [ "$TOKEN_STDIN" -eq 1 ]; then
  if is_tty; then
    printf 'Enroll token: ' >&2
    read -rs TOKEN || die "未能从终端读取 token"
    printf '\n' >&2
  else
    IFS= read -r TOKEN || true
  fi
  TOKEN=${TOKEN%$'\r'}
  TOKEN=$(printf '%s' "$TOKEN" | tr -d '[:space:]')
  [ -n "$TOKEN" ] || die "未从标准输入读取到 token"
fi

if [ -z "$TOKEN" ]; then
  if [ -s "$STATE_CACHE" ]; then
    info "提示：未提供 enroll token；检测到已有状态缓存（$STATE_CACHE），将凭缓存/中心 known_peers 入网。"
  elif [ -f "$CONFIG_FILE" ]; then
    existing_line=$(grep -E '^[[:space:]]*enroll_token:' "$CONFIG_FILE" | head -n 1 || true)
    if [ -n "$existing_line" ]; then
      existing_token=${existing_line#*enroll_token:}
      existing_token=${existing_token%%#*}
      existing_token=$(printf '%s' "$existing_token" \
        | sed -E 's/^[[:space:]]*//; s/[[:space:]]*$//; s/^"(.*)"$/\1/')
      if [ -n "$existing_token" ]; then
        TOKEN=$existing_token
        info "提示：沿用现有配置中的 enroll token。"
      fi
    fi
  fi
fi
if [ -z "$TOKEN" ] && [ ! -s "$STATE_CACHE" ]; then
  die "首次安装需要 --token 或 --token-stdin（请在控制台令牌页签发 enroll token）"
fi

# ---------------------------------------------------------------------------
# 自动探测
# ---------------------------------------------------------------------------
normalize_cidr() {
  local cidr=$1 ip prefix a b c d ipnum mask net
  ip=${cidr%/*}
  prefix=${cidr#*/}
  if [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    a=${BASH_REMATCH[1]}
    b=${BASH_REMATCH[2]}
    c=${BASH_REMATCH[3]}
    d=${BASH_REMATCH[4]}
  else
    return 1
  fi
  if ! [[ $prefix =~ ^[0-9]{1,2}$ ]] || [ "$prefix" -gt 32 ]; then
    return 1
  fi
  if [ "$a" -gt 255 ] || [ "$b" -gt 255 ] || [ "$c" -gt 255 ] || [ "$d" -gt 255 ]; then
    return 1
  fi
  ipnum=$(((a << 24) | (b << 16) | (c << 8) | d))
  if [ "$prefix" -eq 0 ]; then
    mask=0
  else
    mask=$(((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF))
  fi
  net=$((ipnum & mask))
  printf '%d.%d.%d.%d/%d\n' \
    $(((net >> 24) & 255)) $(((net >> 16) & 255)) $(((net >> 8) & 255)) $((net & 255)) "$prefix"
}

normalize_subnet_list() {
  local raw=$1 out="" item norm
  local IFS=,
  for item in $raw; do
    item=${item//[[:space:]]/}
    [ -n "$item" ] || continue
    norm=$(normalize_cidr "$item") || die "无效的网段：$item（应为 CIDR，如 10.113.6.0/23）"
    if [ -z "$out" ]; then
      out=$norm
    else
      out="$out,$norm"
    fi
  done
  [ -n "$out" ] || die "网段列表不能为空"
  printf '%s\n' "$out"
}

select_subnets() {
  local -a devs=() candidates=()
  local dev cidr norm choice idx dup c
  if [ -n "$SUBNETS_OPT" ]; then
    EFFECTIVE_SUBNETS=$(normalize_subnet_list "$SUBNETS_OPT")
    info "使用 --subnets 指定的可达网段：$EFFECTIVE_SUBNETS"
    return 0
  fi

  while IFS= read -r dev; do
    [ -n "$dev" ] && devs+=("$dev")
  done < <(ip -4 route show default 2>/dev/null \
    | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); break }}' \
    | awk '!seen[$0]++')

  if [ "${#devs[@]}" -eq 0 ]; then
    die "未能从默认路由探测到网卡，请用 --subnets 指定可达网段（如 --subnets 10.113.6.0/23）"
  fi

  for dev in "${devs[@]}"; do
    cidr=$(ip -4 -o addr show dev "$dev" scope global 2>/dev/null \
      | awk '{for (i = 1; i <= NF; i++) if ($i == "inet") { print $(i + 1); exit }}')
    [ -n "$cidr" ] || continue
    norm=$(normalize_cidr "$cidr") || continue
    dup=0
    if [ "${#candidates[@]}" -gt 0 ]; then
      for c in "${candidates[@]}"; do
        [ "$c" = "$norm" ] && dup=1
      done
    fi
    [ "$dup" -eq 0 ] && candidates+=("$norm")
  done

  if [ "${#candidates[@]}" -eq 0 ]; then
    die "默认路由网卡上未找到全局 IPv4 地址，请用 --subnets 指定可达网段"
  fi

  if [ "${#candidates[@]}" -gt 1 ] && is_interactive; then
    info "检测到多个默认路由/网卡候选："
    for idx in "${!candidates[@]}"; do
      printf '  %d) %s\n' "$((idx + 1))" "${candidates[$idx]}"
    done
    while :; do
      read -r -p "请选择可达网段序号 [1]: " choice || die "未选择网段"
      choice=${choice:-1}
      if [[ $choice =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "${#candidates[@]}" ]; then
        norm=${candidates[$((choice - 1))]}
        break
      fi
      info "无效的序号，请重新输入。"
    done
  else
    norm=${candidates[0]}
  fi

  info "探测到可达网段：$norm"
  if is_interactive && ! confirm_yes "使用该网段？"; then
    read -r -p "请输入逗号分隔的可达网段（CIDR）: " SUBNETS_OPT || die "未输入网段"
    norm=$(normalize_subnet_list "$SUBNETS_OPT")
  fi
  EFFECTIVE_SUBNETS=$norm
}

udp_port_in_use() {
  local port=$1
  [ -n "$(ss -lnup "sport = :$port" 2>/dev/null | tail -n +2)" ]
}

select_listen() {
  local port choice override_port
  if [ -n "$LISTEN_OPT" ]; then
    EFFECTIVE_LISTEN=$LISTEN_OPT
    override_port=$(printf '%s' "$EFFECTIVE_LISTEN" | sed -n 's|.*/udp/\([0-9][0-9]*\)/.*|\1|p')
    if [ -n "$override_port" ] && udp_port_in_use "$override_port"; then
      die "UDP 端口 $override_port 已被占用，请换一个 --listen 端口。当前占用：
$(ss -lnup 2>/dev/null | grep -E ":$override_port([[:space:]]|$)" || true)"
    fi
    info "使用 --listen 指定的监听地址：$EFFECTIVE_LISTEN"
    return 0
  fi

  for ((port = 4001; port <= 4010; port++)); do
    if ! udp_port_in_use "$port"; then
      break
    fi
  done
  if [ "$port" -gt 4010 ]; then
    die "UDP 端口 4001-4010 均被占用，请用 --listen 指定其它端口。当前占用：
$(ss -lnup 2>/dev/null | grep -E ':40(0[1-9]|10)([[:space:]]|$)' || true)"
  fi

  info "探测到空闲 UDP 端口：$port"
  if is_interactive && ! confirm_yes "使用该端口？"; then
    while :; do
      read -r -p "请输入 UDP 端口（1-65535）: " choice || die "未输入端口"
      if [[ $choice =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le 65535 ] \
        && ! udp_port_in_use "$choice"; then
        port=$choice
        break
      fi
      info "端口无效或已被占用，请重新输入。"
    done
  fi
  EFFECTIVE_LISTEN="/ip4/0.0.0.0/udp/$port/quic-v1"
}

select_tun() {
  local name="" i
  if [ -n "$TUN_OPT" ]; then
    if [ -e "/sys/class/net/$TUN_OPT" ]; then
      info "警告：--tun 指定的 $TUN_OPT 已存在，网关启动时可能失败。"
    fi
    EFFECTIVE_TUN=$TUN_OPT
    info "使用 --tun 指定的 TUN 设备：$EFFECTIVE_TUN"
    return 0
  fi

  for ((i = 0; i <= 9; i++)); do
    if [ ! -e "/sys/class/net/tun$i" ]; then
      name="tun$i"
      break
    fi
  done
  [ -n "$name" ] || die "tun0..tun9 均已存在，请用 --tun 指定一个空闲设备名"

  info "探测到空闲 TUN 名：$name"
  if is_interactive && ! confirm_yes "使用该 TUN 名？"; then
    while :; do
      read -r -p "请输入 TUN 设备名（如 tun5）: " name || die "未输入 TUN 名"
      if [[ $name =~ ^[A-Za-z0-9_.-]{1,15}$ ]] && [ ! -e "/sys/class/net/$name" ]; then
        break
      fi
      info "名称无效或已存在，请重新输入。"
    done
  fi
  EFFECTIVE_TUN=$name
}

info "== 自动探测运行参数 =="
select_subnets
select_listen
select_tun

LISTEN_PORT=$(printf '%s' "$EFFECTIVE_LISTEN" | sed -n 's|.*/udp/\([0-9][0-9]*\)/.*|\1|p')
if [ -n "$LISTEN_PORT" ]; then
  info "提示：云安全组/NAT 需放行 UDP $LISTEN_PORT（入站），否则 tcenter 无法回连。"
fi

# ---------------------------------------------------------------------------
# 落盘：用户、目录、二进制、配置、systemd 单元
# ---------------------------------------------------------------------------
if ! id -u teleporter >/dev/null 2>&1; then
  useradd --system teleporter
fi
if ! getent group teleporter >/dev/null 2>&1; then
  groupadd --system teleporter
fi

install -d -m 0750 -o root -g teleporter "$CONFIG_DIR"
install -d -m 0750 -o teleporter -g teleporter "$STATE_DIR"
install -m 0755 "$SCRIPT_DIR/tgateway" "$BIN"

TOKEN_YAML=$(printf '%s' "$TOKEN" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
SUBNETS_YAML=$(printf '%s' "$EFFECTIVE_SUBNETS" | sed 's/,/, /g')
cat > "$CONFIG_FILE" <<EOF
tgateway:
  enroll_token: "$TOKEN_YAML"
  listen: [$EFFECTIVE_LISTEN]
  identity_key: $STATE_DIR/tgateway.key
  tcenter_endpoints: [$REGISTRY]
  reachable_subnets: [$SUBNETS_YAML]
  tun: {name: $EFFECTIVE_TUN}
  state_cache: $STATE_CACHE
  metrics_listen: 127.0.0.1:9102
  log: {level: info}
EOF
# tgateway 以 teleporter 用户运行，配置置 root:teleporter 0640（服务只读，仅 root 可写）。
chown root:teleporter "$CONFIG_FILE"
chmod 0640 "$CONFIG_FILE"

install -m 0644 "$SCRIPT_DIR/systemd/tgateway.service" "$UNIT_FILE"
systemctl daemon-reload

WAS_ACTIVE=0
if systemctl is-active --quiet tgateway 2>/dev/null; then
  WAS_ACTIVE=1
fi

START_EPOCH=$(date +%s)
if ! systemctl enable --now tgateway; then
  journalctl -u tgateway -n 20 --no-pager >&2 2>/dev/null || true
  die "启用/启动 tgateway.service 失败，请查看 journalctl -u tgateway。"
fi
if [ "$WAS_ACTIVE" -eq 1 ]; then
  START_EPOCH=$(date +%s)
  systemctl restart tgateway
fi

info "== 等待网关上线（最长 30 秒） =="
verify_ready "$START_EPOCH"

# ---------------------------------------------------------------------------
# 成功后清洗 token
# ---------------------------------------------------------------------------
if [ "$KEEP_TOKEN" -eq 1 ]; then
  info "已保留配置中的 enroll token（--keep-token）。"
elif grep -qE '^[[:space:]]*enroll_token:' "$CONFIG_FILE"; then
  sed -i -E 's|^([[:space:]]*)enroll_token:(.*)$|\1# enroll_token:\2|' "$CONFIG_FILE"
  info "token 已本地移除（配置中 enroll_token 已注释）；重启凭 known_peers 免 token。"
else
  info "配置中未写入 enroll token，无需清洗。"
fi
