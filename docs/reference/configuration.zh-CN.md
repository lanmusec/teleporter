# 配置参考

[English](configuration.md) | [简体中文](configuration.zh-CN.md)

## 通用规则

- 服务端配置使用严格 YAML 解码（`KnownFields(true)`）：任何未知键都会导致启动
  失败，旧配置不会被静默忽略。
- 配置必须包在对应顶层键下：`tcenter:`、`trelay:`、`tgateway:`。
- 时长字段必须写成字符串，例如 `30s`、`1h`、`500ms`。
- 没有默认配置文件路径；通过 `-c/--config` 指定。
- 示例文件：
  - `deploy/center/configs/tcenter.example.yaml`
  - `deploy/relay/configs/trelay.example.yaml`
  - `deploy/gateway/configs/tgateway.example.yaml`

## tcenter

```yaml
tcenter:
  listen:
    - /ip4/0.0.0.0/udp/4001/quic-v1
  identity_key: /var/lib/teleporter/tcenter.key
  http_listen: 127.0.0.1:8090
  metrics_listen: 127.0.0.1:9101
  lease_ttl: 60s
  enroll_endpoints: []
  store:
    dsn: postgres://...
  overlay:
    pool: 10.240.0.0/12
    client_pool: 10.240.0.0/16
    network_pool: 10.241.0.0/16
    reserved: [10.240.255.0/24]
    renew_interval: 30s
    lease_ttl: 90s
    gateway_lease_ttl: 90s
    access_grant_real_access: true
  admin_user: admin
  admin_password_hash: "$2a$..."
  admin_cookie_secure: true
  session_backend: memory
  log:
    level: info
```

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `[/ip4/0.0.0.0/udp/4001/quic-v1]` | libp2p 监听地址；网关和客户端必须可达 |
| `identity_key` | 无 | 必需；不存在时自动生成 0600 文件 |
| `private_network_key` | 无 | 可选 PSK 文件，hex 且至少 32 字节；启用时不能使用 QUIC 监听 |
| `http_listen` | `127.0.0.1:8090` | 管理 HTTP API；只应经 nginx 暴露 |
| `metrics_listen` | 空（禁用） | Prometheus 指标；示例配置使用 `127.0.0.1:9101` |
| `lease_ttl` | `60s` | 注册中心节点租约，必须 > 0 |
| `enroll_endpoints` | 空 | 通过 `/v1/healthz` 暴露的中心对外 transport multiaddr（不带 `/p2p`）；控制台生成网关/客户端接入信息时会追加中心 PeerID |
| `store.dsn` | 空 | 空表示内存存储（仅开发）；PostgreSQL 会自动执行 Goose 迁移 |
| `overlay.pool` | `10.240.0.0/12` | overlay 总地址池 |
| `overlay.client_pool` | `10.240.0.0/16` | 客户端虚拟 IP 池 |
| `overlay.network_pool` | `10.241.0.0/16` | 网络虚拟段池 |
| `overlay.reserved` | `[10.240.255.0/24]` | 保留段 |
| `overlay.renew_interval` | `30s` | 客户端/网关续期间隔 |
| `overlay.lease_ttl` | `90s` | 客户端 overlay 绑定租约；必须 ≥ renew_interval |
| `overlay.gateway_lease_ttl` | `90s` | 网关站点租约；必须 ≥ renew_interval |
| `overlay.access_grant_real_access` | `true` | 允许推荐真实地址并签发真实 `/32` 授权；关闭后全部使用虚拟地址 |
| `admin_user` | `admin` | 首次启动创建的管理员用户名 |
| `admin_password` | 空 | 明文密码（≤72 字节），仅开发使用；与 hash 二选一 |
| `admin_password_hash` | 空 | bcrypt 哈希，优先于明文 |
| `admin_cookie_secure` | `false` | 置于 TLS 之后时应设为 `true` |
| `session_backend` | `memory` | `memory` 或 `redis` |
| `redis.addr` | 无 | `host:port`；`session_backend: redis` 时必填 |
| `redis.password` / `redis.db` / `redis.tls` | 空 / `0` / `false` | Redis 连接选项 |
| `log.level` | `info` | 日志级别 |

### 启动引导

- 用户表为空时，中心必须从 `admin_password_hash` 或 `admin_password` 创建第一个
  管理员；两者都没有会启动失败。
- 启动时至少需要一个启用的管理员；没有时 fail-closed。
- 多实例部署必须使用 Redis，并让所有实例共享同一个 PostgreSQL；Redis 不可用时
  认证返回 503，不会回退到内存。

### overlay 校验

- 所有地址池和保留段必须是合法前缀。
- `renew_interval`、`lease_ttl`、`gateway_lease_ttl` 必须为正。
- 两个租约都必须 ≥ `renew_interval`，避免刚续期就过期。
- 如果 `overlay.pool` 为空，overlay 校验会跳过，运行时使用默认值；生产配置应显式
  写出地址池。

会话授权 TTL 由 `overlay.renew_interval` 推导为
`clamp(3 × renew_interval, 60s, 300s)`，没有独立配置键。客户端每半个续期间隔刷新，
授权过期后网关 fail-closed。

## trelay

```yaml
trelay:
  listen:
    - /ip4/0.0.0.0/udp/4002/quic-v1
  identity_key: /var/lib/teleporter/trelay.key
  tcenter_endpoints:
    - /ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo...
  register_interval: 30s
  announce_addrs:
    - /ip4/203.0.113.10/udp/4002/quic-v1
  limits:
    max_circuits: 16
    reservation_ttl: 1h
    buffer_size: 2048
  log:
    level: info
```

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `[/ip4/0.0.0.0/udp/4001/quic-v1]` | 中继监听地址；compose 部署使用 `4002/udp` |
| `identity_key` | 无 | 必需；不存在时自动生成 |
| `private_network_key` | 无 | 可选 PSK；启用时不能使用 QUIC |
| `tcenter_endpoints` | 无 | 必需；完整的中心 transport 地址，必须包含 `/p2p/<center-peer-id>`；中继可以与中心不同机 |
| `register_interval` | `30s` | 向中心注册的间隔，必须为正且明显小于中心 registry 租约（默认 60s） |
| `announce_addrs` | 空 | 对外通告地址；空时使用非 loopback 监听地址，全部为 loopback 时启动失败。生产/NAT 部署必须填写公网地址。 |
| `limits.max_circuits` | `16` | 单中继最大电路数 |
| `limits.reservation_ttl` | `1h` | 预留有效期 |
| `limits.buffer_size` | `2048` | 转发缓冲区大小 |
| `log.level` | `info` | 日志级别 |

region、预留上限和电路配额不由本地配置：中心通过 `PUT /v1/relays/config` 下发，
重启后生效。中心下发的 `max_reservations=0` 会被中继视为错误；电路时长与字节
限额必须同时为 0 或同时为正。

## tgateway

```yaml
tgateway:
  enroll_token: "tp-enr-..."
  identity_key: /var/lib/teleporter/tgateway.key
  listen:
    - /ip4/0.0.0.0/udp/4001/quic-v1
  tcenter_endpoints:
    - /ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo...
  region: site-a
  real_prefixes:
    - 192.168.1.0/24
  lan_iface: eth0
  snat_address: ""
  tun:
    name: tpgw0
    mtu: 1350
  relay:
    addrs: []
    region: ""
    max_reservations: 8
    discovery_interval: 60s
    health_interval: 20s
  sync:
    wait: 5s
    retry_interval: 1s
  policy:
    max_stale: 0s
  site_mesh:
    enabled: false
    connect_timeout: 10s
    min_backoff: 1s
    max_backoff: 30s
    queue_size: 256
  direct:
    enabled: true
    psk_allowed: false
    migration_cooldown: 30s
  state_cache: /var/lib/teleporter/tgateway-state.json
  metrics_listen: 127.0.0.1:9102
  health_listen: 127.0.0.1:9103
  log:
    level: info
```

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `enroll_token` | 空 | 一次性网关邀请；首次入网后由 `known_peers` 接管 |
| `identity_key` | 无 | 必需；网关身份 |
| `listen` | `[/ip4/0.0.0.0/udp/4001/quic-v1]` | 注册/保活监听；数据先走 relay，可升级为 DCUtR 直连（直连 QUIC 需放行该 UDP 入站） |
| `private_network_key` | 无 | 可选 PSK |
| `tcenter_endpoints` | 无 | 必需；必须包含 `/p2p/<center-peer-id>` |
| `region` | 空 | 站点显示名；不是唯一标识 |
| `real_prefixes` | 无 | 必需；IPv4 `/8`–`/30`，必须已掩码且互不重叠 |
| `lan_iface` | 无 | 必需；LAN 出口接口 |
| `snat_address` | 空 | SNAT 地址；空时自动取接口首个 IPv4 |
| `tun.name` | `tpgw0` | TUN 名，最长 15 字符 |
| `tun.mtu` | `1350` | 范围 576–9000 |
| `relay.addrs` | 空 | 空时从中心发现中继；每项必须包含 `/p2p` |
| `relay.region` | 空 | 只使用指定 region 的中继 |
| `relay.max_reservations` | `8` | 最多预留的中继数；0 表示不限制 |
| `relay.discovery_interval` | `60s` | 中继发现间隔 |
| `relay.health_interval` | `20s` | 中继健康检查间隔 |
| `sync.wait` | `5s` | 长轮询等待，配置范围 0–15 秒；中心服务端超时 15 秒，实际可用约 13 秒 |
| `sync.retry_interval` | `1s` | 同步失败重试间隔 |
| `policy.max_stale` | `0s` | v1 保留字段；当前无效果 |
| `site_mesh.enabled` | `false` | 启用同网络网关间的 LAN 互访 |
| `site_mesh.connect_timeout` | `10s` | 站点流连接超时 |
| `site_mesh.min_backoff` / `max_backoff` | `1s` / `30s` | 重连退避 |
| `site_mesh.queue_size` | `256` | 每站点队列长度，范围 1–4096 |
| `direct.enabled` | `true` | 启用客户端/site mesh 的机会式 DCUtR 直连；`false` 恢复 relay-only |
| `direct.psk_allowed` | `false` | 配置 `private_network_key` 时，直连默认关闭；仅当此项为 true 才允许（仅 TCP 打洞） |
| `direct.migration_cooldown` | `30s` | 直连迁移的最小间隔，范围 1s–10m |
| `state_cache` | `/var/lib/teleporter/tgateway-state.json` | 状态缓存路径；锁文件与 datapath journal 基于该路径 |
| `metrics_listen` | `127.0.0.1:9102` | 指标；空表示禁用 |
| `health_listen` | `127.0.0.1:9103` | `/healthz`、`/readyz`、`/status`；空表示禁用 |
| `log.level` | `info` | 日志级别 |

补充：

- 直连会向对端暴露公网 IP；需要严格 relay-only 隐私的部署应设置 `direct.enabled: false` 或使用客户端 relay-only 开关。
- `real_prefixes` 不能与 overlay 地址池重叠；中心也会拒绝与地址池冲突的前缀。
- 使用 nftables prefix NAT 的场景（虚拟前缀、`site_mesh`）需要内核 ≥ 5.8；当前
  显式预检只在 `site_mesh` 启用时执行，其他虚拟地址部署也应先验证 nft 支持。
- `state_cache` 当前用于写入诊断状态；启动流程不依赖它恢复。datapath journal 位于
  `<state_cache>.datapath`，用于崩溃后清理自身资源。
- 网关运行时会创建 `ip tpgw` nft 表、`tpgw0` TUN 和按 VIP 的返回路由；不要在
  同一主机上运行两个使用相同 TUN 名或 state cache 的网关。

## 客户端与 helper

客户端没有 YAML 配置文件：

- `tporter-engine` 的配置来自 Electron 控制的 JSON-RPC、命令行参数和 helper token。
- `tporter-net-helper` 的配置来自 `run` 子命令参数和 root-only token 文件。当前
  控制握手尚未校验 token，实际边界是 socket 权限 + UID（见
  [protocols.zh-CN.md](protocols.zh-CN.md)）。
- 桌面设置、身份和日志位于 Electron `userData` 目录；helper 运行时 socket 在
  `/tmp/tporter-nethelper-<uid>/`（Linux/macOS），journal 在
  `/var/lib/tporter-nethelper-<uid>/` 或 `/var/db/...`。
- 客户端不会安装默认路由或修改系统 DNS。

## 已移除/改名的配置

严格解码意味着旧键会直接阻止启动：

- `overlay.target_real_access` → `overlay.access_grant_real_access`。
- tgateway 的 `proxy*`、`egress_cidrs` 等代理栈键已移除；`enroll_token` 保留，
  但语义变为网络级一次性邀请。
- trelay 本地的 `region`、`limits.max_reservations`、`limits.circuit_*` 已移除；
  改由中心 `PUT /v1/relays/config` 管理。
- 旧顶层角色键（如 `olreg`、`olrel`、`olgw`）不再接受。

升级前请对照示例配置重写相关段落，不要沿用旧文件。
