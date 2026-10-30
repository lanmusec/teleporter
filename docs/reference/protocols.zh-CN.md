# 协议与版本

[English](protocols.md) | [简体中文](protocols.zh-CN.md)

## libp2p 协议

| 协议 ID | 使用方 | 用途 |
| --- | --- | --- |
| `/teleporter/registry/1.0.0` | 网关、中继 → tcenter | `register`、`register_relay`、`list_relays` |
| `/teleporter/client/1.0.0` | PC 客户端 → tcenter | `Enroll`、`Refresh`、`Discover` |
| `/teleporter/overlay/1.0.0` | 客户端/网关 → tcenter | `join`、`sync`、`heartbeat`、`report_audit`、`gateway_register`、`gateway_sync` |
| `/teleporter/overlay-data/1.0.0` | 客户端 ↔ 网关 | 会话授权帧 + 带标签的 IPv4 包流 |
| `/teleporter/site-data/1.0.0` | 网关 ↔ 网关 | 站点 IPv4 包流，仅 `site_mesh` 启用时注册 |

- 注册、客户端和 overlay 控制协议使用 go-msgio varint 分帧，单条消息上限 1 MiB，
  每个流一次请求/响应。
- 只注册精确的 `1.0.0` 处理器，没有带内版本协商；旧协议 ID 不会连接成功。
- 数据流先走 relay；双方都启用直连时可通过 libp2p DCUtR 升级为直连。relay-only
  模式会拒绝直连流，只保留 `/p2p-circuit`。

## capability

| capability | 发布方 | 含义 |
| --- | --- | --- |
| `access-grant-real-v1` | tgateway | 支持真实地址访问；只有全局开关启用时中心才推荐 real |
| `site-mesh-v1` | tgateway（`site_mesh.enabled`） | 支持网关间站点互访；未发布的站点被排除 |
| `site-mesh-virtual-v1` | tgateway（prefix NAT 预检通过） | 支持虚拟前缀站点互访；未发布的虚拟前缀被丢弃 |
| `access-grant-routes-v1` | tporter-net-helper | 支持动态访问授权路由计划；engine 缺少该能力时拒绝 capture |

网关的 capability 会排序、去重；最多 64 个，每个最多 64 字节。能力缺失时功能降级
（virtual-only / 不参与站点互访），不会静默启用。

## 控制通道

### helper 控制（tporter-net-helper）

- 版本：`1.2`，精确匹配；不匹配返回 `protocol_mismatch`。
- 方法：`hello`、`start`、`update_access_grant_routes`、`stop`、`status`、
  `shutdown`。
- 帧格式：4 字节大端长度 + JSON，最大 1 MiB。
- `start` 返回实际接口名、数据端点（Unix socket 路径或 Windows 命名管道）和一次性
  conduit token。
- 认证边界（当前实现）：
  - Unix：控制/数据 socket 目录 `0700`、socket `0600`，并可选校验对端 UID。
  - Windows：控制与 conduit 为命名管道，DACL 授予 `SYSTEM`、`Administrators` 以及
    `%ProgramData%\tporter\net-helper\service.json` 中配置的用户 SID；LocalSystem
    服务在安装时登记/更新这些 SID。
  - 只有持有控制连接的调用者可以更新路由或停止 capture。
  - **注意**：helper 会读取 token 文件并把 SHA-256 存入配置，但控制握手当前没有
    携带或校验 token；有效防线是 Unix socket 所有权/权限或 Windows 管道 DACL。
    不要把 token 当作独立的远程认证机制。

### engine 控制（tporter-engine）

- 版本：`1.1`，`hello` 必须为首个请求。
- 方法：`hello`、`unlock`、`enroll`、`refresh`、`lock`、`status`、`shutdown`。
- 配置 `--helper-socket` 时，engine 会在 overlay join 之前预检 helper：拨号、`hello`、
  精确匹配协议 `1.2`、并检查 `access-grant-routes-v1` 能力。失败返回控制错误码
  `helper_unavailable`，不会消耗 join/VIP 授权。未配置 helper socket 的 engine
  （无头或内置 capture）跳过预检；Join 之后的 capture 建立仍会再次校验 helper，
  以覆盖 helper 重启。
- 传输：本地 UDS/named pipe，或开发用 stdio；无额外应用层 token，依赖 socket
  目录/权限。
- 事件：`status.changed`；每秒一次 `traffic`，包含本秒 `up`/`down` 和累计
  `total_up`/`total_down`；`error`，payload 为 `{"code": "...", "message": "..."}`，
  code 包含 `session_superseded`；事件队列 256，满时丢弃。
- `status.changed` 可包含 `gateway_states`，每个网关数据通道一项
  `{peer_id, state: "connected"|"retrying", updated_at}`。其中 `last_error` 是诊断
  细节，客户端不直接显示，只在日志保留原文，界面展示本地化原因。

### packet conduit

- 握手：`TPORTER-CONDUIT/1 <token>\n`；服务端返回 `OK\n` 或 `DENY\n`。传输为
  Unix socket 或 Windows 命名管道。
- token 为 `start` 时生成的 32 字节随机值（hex），只存在于本次响应和内存中。
- 握手超时 5 秒；token 比较使用常量时间 SHA-256。
- 数据帧：4 字节大端长度（IPv4 包长 + 2）| `version=1` | `type=1`（IPv4）|
  原始 IPv4 包。
- 最大 IPv4 包 65535 字节；拒绝分片；包长必须与缓冲区一致。

## 状态与持久化

| 状态 | 版本 | 位置 | 说明 |
| --- | --- | --- | --- |
| 中心 overlay 状态 | 4 | PostgreSQL `teleporter_overlay_state` | revision、网关/站点、客户端绑定、网络级访问授权；会话和标签只在内存中，不持久化 |
| 网关 cache | 2 | `state_cache`（默认 `/var/lib/teleporter/tgateway-state.json`） | 注册/同步后的诊断快照；当前生产启动不读取，真正的恢复来自重新注册 + gateway sync |
| 网关 datapath journal | — | `<state_cache>.datapath` | 记录 TUN/nft 表，用于清理非正常退出留下的自身资源 |
| helper journal | 3 | `<state-dir>/capture.json` | 接口、VIP、基础路由、访问授权 `/32` 路由、conduit 路径；用于崩溃恢复 |
| relay | 无 | 无 | 配置每次从中心获取；没有本地持久状态 |

### 中心 state v4

- Goose `0020` 创建 JSONB 单行表；`0022` 执行 v2→v3 数据迁移：
  `targets`→`access_grants`、`next_target_id`→`next_access_grant_id`、gateway
  `allowed_targets`→`allowed_real_addresses`。
- `0024` 执行 v3→v4 数据迁移：删除每条访问授权的 `allowed_user_ids`，改为网络级
  授权。该迁移不可逆；回滚需要升级前备份。
- 运行时只接受 version 4；旧版本需要先执行迁移，否则中心 fail-closed 退出。
- 恢复时重新分配虚拟段/VIP、重算冲突组和访问授权视图，并给恢复的站点一个完整租约。
- 快照在启动、每秒和关闭时写入；启动时先恢复再提供服务。

### 网关 cache

- 写入 version 2，内容包含 PeerID、网络、真实/虚拟前缀、访问授权、relay、站点、
  revision 等；原子写入 0600。
- 该文件当前是**写多读少**的诊断快照，生产路径不使用它恢复；不要把它当作数据库
  或回滚依据。网关恢复依赖中心重新注册和 `gateway_sync`。

### helper journal

- version 3 写入 `access_grant_routes`；读取 v1/v2 仅用于清理旧 `target_routes`，
  下一次写入升级为 v3。
- v3 中出现旧键或未知版本会拒绝恢复。
- 恢复只在接口地址仍等于 journal 中的 VIP 时删除自身 TUN/路由，避免误删其他进程。

## 地址映射

- 支持的真实/虚拟前缀宽度为 `/8`–`/30`。
- 默认池：overlay `10.240.0.0/12`、client `10.240.0.0/16`、network
  `10.241.0.0/16`、reserved `10.240.255.0/24`。
- 同掩码映射保留主机位：`192.168.31.9` 在 `192.168.31.0/24 → 10.241.2.0/24`
  下映射为 `10.241.2.9`，可逆且无状态。
- 客户端 VIP 取 client pool 中第一个可用地址，排除网络/广播地址和保留段；同一设备
  在租约内保持稳定。
- 网络虚拟段按同掩码对齐分配；跨网络重复真实前缀不会冲突。
- `10.240.255.0/24` 当前只用于排除分配；网关 TUN 是无编号接口，不从中取地址。

## 访问授权与会话授权

客户端 wire 协议中的访问授权包含：ID、网络 UID、名称、虚拟地址、真实地址、推荐
访问地址、`access_mode`、网关 PeerID、region、冲突标记、协议端口和不可用原因。

中心按以下规则生成签名会话授权：

- 对每个活跃 `(user, peer)` 绑定及其所在网络的每个网关，生成一条
  `OverlaySessionAuthorization`，包含 `version=1`、16 字节 `session_tag`、
  用户/设备 ID、VIP、网关 PeerID 和 `issued_at`/`expires_at`。
- 网关 `allowed_real_addresses` 中可映射的虚拟 `/32` 默认放行（`access_grant_id=0`、
  `mode=virtual`、`any/any`），但被任一访问授权覆盖的地址除外。
- 对会话所属网络中 `enabled` 的访问授权（授权是网络级的，不再按用户过滤），加入
  虚拟 `/32`；网关发布 `access-grant-real-v1` 且全局开关启用时再加入真实 `/32`。
  每个 permission 生成一条授权，携带授权 ID 和 mode。
- 按 `(dest_prefix, protocol, ports, access_grant_id, mode)` 去重排序，保证同样输入
  产生相同字节。
- 用中心身份私钥对确定性 protobuf 字节签名，域分隔为
  `teleporter.session-auth.v1\n`；网关用注册响应中的中心公钥验签。
- 没有 deny 规则；授权之外的目的地址一律丢弃。被禁用授权覆盖的地址即使满足默认
  放行也不可达。

校验：

- 真实地址必须是单个 `/32`。
- 所属网关必须存在并覆盖该地址，或恰好一个已注册站点覆盖它。
- 至少一组 permission；协议为 `any`/`tcp`/`udp`/`icmp`，端口只对 TCP/UDP 有效。
- 不允许重复的 `(gateway, real /32)`。

## Overlay 数据帧与会话标签

- `overlaydata` v1 原地重定义。会话帧在长度前缀后携带 16 字节标签：
  `version=1 | type=2 (TypeSessionAuth) | tag[16] | 授权 protobuf`；IPv4 帧为
  `version=1 | type=1 | tag[16] | 原始 IPv4 包`。
- 客户端数据流第一帧必须是该网关的签名授权；后续帧使用同一标签，网关收到刷新
  授权时原地更新。
- `MaxPacket` 不变；会话路径 `MaxBody = 16 + 2 + MaxPacket`，helper 站点路径保持
  原布局。
- 中心错误 `CODE_SESSION_SUPERSEDED = 10` 对 engine 是致命错误。同一 PeerID 的新
  Join 生成新标签，旧客户端必须关闭数据流。

## 关键上限

| 项 | 上限 |
| --- | --- |
| 每网络访问授权 | 1024 |
| helper 访问授权路由 | 1024 |
| helper 基础 overlay 路由 | 256 |
| 网关远端站点 | 128 |
| 网关 capability | 64 个 × 64 字节 |
| 中心内存审计事件 | 4096 |
| IPv4 MTU | 576–9000，默认 1350 |
| 引擎/网关队列 | 256 |
| 站点队列 | 1–4096，默认 256 |
| relay buffer | 2048 |
| 控制消息 | 1 MiB |
| 邀请 | 30 分钟，单次；每网络 20 个待兑换 |

## 租约与超时

| 项 | 默认 |
| --- | --- |
| 注册中心节点/relay 租约 | 60 秒 |
| 客户端设备凭据 | 1 小时，20 分钟续期 |
| overlay 客户端续期 | 30 秒 |
| overlay 客户端租约 | 90 秒 |
| gateway 站点租约 | 90 秒 |
| 网关同步长轮询 | 5 秒（中心服务端超时 15 秒，实际可用上限约 13 秒） |
| relay 注册间隔 | 30 秒 |
| relay 预留 TTL | 1 小时 |

租约清扫周期为 `min(TTL/3, 10s)`，最小 1 秒。客户端租约过期会释放 VIP；网关租约
过期会释放虚拟前缀并把访问授权标记为不可用（配置保留）。

## 硬切边界

- 所有 libp2p 协议 ID 固定为 `1.0.0`，无版本协商。
- helper 只接受 `1.2`；engine 控制只接受 `1.1`。
- engine 使用 helper 时必须具备 `access-grant-routes-v1`。
- `overlay/site data` 仅接受 version 1；overlay data 的 type 为 1（IPv4）和
  2（会话授权），并拒绝分片。
- 中心只接受 state v4；v1/v2 需要 Goose `0022` 迁移，v3 需要 `0024`。
- 网关 cache 只写 version 2；当前不参与启动恢复。
- helper journal v3 拒绝旧键；旧版本只在清理时读取。
- `forward_mode` 只支持 `nat`。
- 中心、控制台、网关、engine、helper 必须同版本升级，不支持混合版本。
