# 架构

[English](architecture.md) | [简体中文](architecture.zh-CN.md)

teleporter 是一套私有单租户的 **L3 overlay 安全接入系统**。它把多个区域的真实
LAN 映射到一张虚拟网，让授权用户从自己的设备访问具体主机（TCP/UDP/ICMP），
同时保持客户端不安装默认路由、不修改系统 DNS，LAN 侧也不需要安装客户端。

## 设计原则

1. **按目的地接入，而不是按应用**：客户端只为授权目标安装路由，其他流量保持直连，
   不要求应用支持代理。
2. **真实地址优先，冲突时回退虚拟地址**：能安全使用真实 `/32` 时就不改写目的地址；
   同址或本机路由冲突时改用中心分配的虚拟地址，绝不覆盖已有路由。
3. **默认拒绝**：网络成员关系决定谁可以使用 overlay，访问授权决定能访问哪个目标
   和哪些协议/端口；网关是最终执行点。
4. **relay 优先、可升级直连的数据面**：overlay 业务流量先走 trelay 的 Circuit
   Relay v2；双方都启用时通过 libp2p DCUtR 机会式升级为直连，relay 始终是兜底。
5. **fail-closed**：租约过期、站点失效、中继不可用或策略无法应用时，相关流量立即
   不可达，而不是回退到不受控路径。
6. **硬切契约**：中心、控制台、网关、客户端和 helper 同版本发布，不支持混合版本或
   旧协议降级。

## 组件

| 组件 | 代码 | 职责 |
| --- | --- | --- |
| `tcenter` | `center/` | 身份与稳定 PeerID 会话、网络与成员、网关邀请、虚拟地址与站点表、访问授权与签名会话授权、租约、审计、管理 HTTP API |
| `trelay` | `relay/` | Circuit Relay v2；转发加密流，不解析或路由 IP |
| `tgateway` | `gateway/` | Linux 上的 TUN、逐包会话授权、nftables DNAT/SNAT 与粗粒度源/目的门禁、站点互访、真实/虚拟地址转换 |
| `tporter-engine` | `porter/engine/` | 客户端 overlay 会话、稳定安装身份、relay 选择、VIP/路由计划、签名授权刷新、数据面 |
| `tporter-net-helper` | `porter/nethelper/` | 特权 TUN/utun/Wintun 创建、VIP/前缀/`/32` 路由、Unix socket 或命名管道 packet conduit、journal 恢复、Windows LocalSystem 服务 |
| 控制台 | `center/console/` | 网络/成员/访问授权/网关邀请/用户设备/审计管理，中/繁/英三语 |
| PostgreSQL | 部署依赖 | 用户、网络、设备、邀请、审计、overlay state |
| Redis | 可选 HA 依赖 | 多 tcenter 实例共享会话与登录限流 |
| nginx | 部署依赖 | 同源托管控制台，将 `/v1` 反代到 tcenter |

## 拓扑

```text
                              ┌───────────────────────────────────┐
                              │ tcenter                           │
                              │ 用户/设备 · 网络 · 访问授权 · 审计 │
                              │ PostgreSQL · 管理 API · 控制台     │
                              └───────────────┬───────────────────┘
                                              │ 控制协议（libp2p/QUIC）
              ┌───────────────────────────────┼───────────────────────────────┐
              │                               │                               │
      ┌───────▼────────┐              ┌───────▼────────┐              ┌───────▼────────┐
      │ trelay          │              │ tgateway A     │              │ tgateway B     │
      │ Circuit Relay 2 │◄────────────►│ TUN + nft NAT  │              │ TUN + nft NAT  │
      └───────┬────────┘   relayed    └───────┬────────┘              └───────┬────────┘
              │      站点互访也经 relay           │                               │
      ┌───────▼────────┐                LAN A（真实网段）              LAN B（真实网段）
      │ tporter         │
      │ engine + helper │
      │ Electron UI     │
      └─────────────────┘
```

- **控制面**：tcenter 负责注册、地址分配、站点表、访问授权、租约和 revision 下发。
- **数据面**：客户端到目标站点网关、网关到网关的站点流都必须经 trelay。
- **部署**：tcenter 和 trelay 可分别部署。生产环境把中心（tcenter + PostgreSQL
  + 控制台）和中继放在不同主机；中继向中心注册，gateway 通过中心发现 relay。
- **管理面**：控制台通过 nginx 同源访问 tcenter；tcenter 的管理端口默认只绑定
  loopback。

## 数据路径

| 流量 | 路径 |
| --- | --- |
| 客户端 → 授权真实目标 | 客户端 TUN → trelay circuit → 目标站点 tgateway → LAN；网关校验按用户签名的会话授权并对源地址 SNAT |
| 客户端 → 授权虚拟目标 | 客户端 TUN → trelay circuit → 目标站点 tgateway → DNAT 到真实地址并 SNAT |
| LAN A → LAN B（real，无冲突） | LAN A 主机 → tgateway A TUN → trelay circuit → tgateway B → LAN B；保留真实源/目的地址 |
| LAN A → LAN B（virtual，冲突） | LAN A 主机使用虚拟目的 → tgateway A → trelay → tgateway B → 虚拟↔真实转换；源地址在源站做 1:1 转换 |

客户端和网关会在现有 relayed 连接上尝试 DCUtR 直连升级；打洞失败（例如对称
NAT）时继续走 relay，relay 故障仍会断开站点流量直到恢复。

## 地址模型

默认值均可配置：

| 池 | 默认值 | 用途 |
| --- | --- | --- |
| overlay 总池 | `10.240.0.0/12` | 所有 overlay 地址的上界 |
| 客户端 VIP | `10.240.0.0/16` | 每个设备一个稳定虚拟 IP |
| 网络虚拟段 | `10.241.0.0/16` | 为每个真实前缀分配同掩码虚拟前缀 |
| 网关保留 | `10.240.255.0/24` | 保留段，不参与分配；当前网关 TUN 是无编号接口 |

- 真实前缀按 **同掩码** 映射到网络虚拟段。例如 `192.168.31.0/24` →
  `10.241.2.0/24`，因此地址可逆且稳定。
- 每个真实段只属于一个网络/站点；跨网络重复是正常场景，通过不同虚拟段隔离。
- 同一网络内重叠的真实前缀会形成冲突组，组内所有目标使用虚拟地址。
- 同一设备可访问的目标中，相同真实 `/32` 也会被判为冲突；即使所在 LAN 前缀不同，
  也不能同时用真实地址访问两台同址主机。

### 真实与虚拟访问

| 模式 | 客户端路由 | 网关行为 | 适用 |
| --- | --- | --- | --- |
| `real` | 精确真实 `/32` 走 TUN | 校验签名会话授权，SNAT 源地址 | 地址唯一、本机无冲突 |
| `virtual` | 虚拟前缀走 TUN | DNAT 到真实地址并 SNAT | 地址冲突、本机路由冲突或中心关闭真实访问 |

helper 会在应用计划时重新评估；以下情况回退虚拟地址或标记不可用：

- `duplicate_real`：该设备可访问的目标中存在重复真实 `/32`。
- `local_route_conflict`：本机已有非默认路由或接口地址覆盖该目标。
- `real_address_unavailable`：中心未提供真实地址。
- `virtual_route_conflict`：虚拟前缀与本机资源冲突，此时状态为 `unavailable`。
- `capture_unsupported` / `capture_disabled`：无头或无 capture 路径不支持真实路由。

默认路由和 helper 自己的 TUN/utun 路由不算冲突；其他匹配路由都视为本地冲突，
避免劫持已有 VPN 或容器/虚拟机网络。helper 不会持续监控路由表；回退状态会保持
到下一次计划下发或 capture 重建。

## 访问授权与会话授权

`AccessGrant` 仍是唯一的授权管理对象：

- 名称、所属网络、真实 LAN `/32`、中心推导的虚拟 `/32`。
- 访问授权是网络级的：该网络的所有已加入用户都可访问启用的授权；成员关系在
  客户端加入时校验，不再保存按授权的用户列表。
- 至少一组协议/端口；`enabled` 控制是否生效。
- 可显式指定所属网关；省略时由中心在覆盖该地址的网关中推导，歧义时拒绝。
- 对每个活跃 `(user, peer)` 会话，中心按网关签发
  `OverlaySessionAuthorization`，绑定 peer、用户、设备、网关、16 字节会话标签、
  虚拟/真实目的地址、协议/端口、授权 ID 和签发/过期时间，由中心身份私钥签名。
- 网关使用注册响应中的中心公钥验签，再在用户态逐包匹配目的地址、协议和端口；
  不匹配的包被丢弃并计数。
- nftables 只负责粗粒度源/目的门禁、DNAT/SNAT 和站点互访，不再编译设备维度 ACL。
- 同一 PeerID 只有一个活跃会话；新的 Join 覆盖旧会话（后登录者胜出），生成新
  tag，旧客户端收到 `CODE_SESSION_SUPERSEDED`。
- 客户端只收到本人会话的签名授权，不会收到未授权目标。
- 真实地址能力可由 `overlay.access_grant_real_access` 全局关闭；关闭后所有授权
  使用虚拟地址。

不再有 ACL 优先级、deny 规则或时间窗。禁用授权、非网络成员以及签名授权之外的
目的地址一律拒绝。授权 TTL 为 `clamp(3 × renew_interval, 60s, 300s)`，客户端每
`renew_interval / 2` 刷新。

## 多站点

- 一个网络可以注册多个 tgateway；网关 PeerID 是站点唯一标识，`region` 只是显示名。
- `site_mesh.enabled: false`（默认）时，网关只服务客户端访问，不安装远端 LAN 路由。
- 启用后，每个网关为同网络的其他站点建立一条经 relay 的站点流：
  - 真实前缀不冲突：透明转发，保留真实源地址，不做站点间 NAT。
  - 冲突前缀：中心分配不同虚拟前缀，使用 nftables prefix NAT 做逐主机转换；
    真实前缀不安装为站点互访路由。
- 使用 `site_mesh` 时，LAN 主机的默认网关需指向本端 tgateway，或在 LAN 路由器上
  为其他站点的 real/virtual 线路前缀添加静态路由。
- 使用 nftables prefix NAT 的场景（虚拟前缀、`site_mesh`）要求 Linux 内核 ≥ 5.8；
  当前显式预检只在 `site_mesh` 启用时执行。
- v1 不做网关 HA；站点故障由客户端重连、中心租约回收和管理员处理。

## relay 与故障切换

- 网关启动后向 trelay 建立预留，并把 relay 地址报告给中心。
- 客户端从中心获得候选 relay，按 RTT 排序并发探测，优先选择最近的可用 relay。
- 单个网关可预留多个 relay；relay 失效时网关重新注册，客户端切换到下一个候选。
- 单 relay 部署仍是可用性单点；多 relay 只解决故障切换，不聚合单流带宽。
- trelay 只看到加密的 libp2p 流，不能解密业务流量。

## 租约与恢复

- 安装拥有一个 libp2p 私钥和 PeerID，并在整个生命周期内保持不变。登出和切换账号
  保留私钥；使用同一私钥重新 enroll 得到同一 PeerID 和 VIP。设备凭据短时有效，
  刷新凭据不会改变 PeerID。会话凭据仅保留在内存中，不会落盘，因此桌面应用每次
  启动都要求重新登录。
- 配置 helper 时，engine 会在 Join 之前预检 helper（控制通道 `hello`、协议 1.2、
  `access-grant-routes-v1`）；失败会以 `helper_unavailable` 终止启动，且不消耗 join。
  无头与内置 capture 模式跳过该检查；Join 之后的 capture 建立仍会再次校验 helper，
  以覆盖 helper 重启。
- 客户端加入后获得 VIP 和路由；overlay 绑定和签名授权按
  `overlay.renew_interval`（默认 30 秒）心跳续期。
- 超过 `overlay.lease_ttl`（默认 90 秒）没有心跳，中心回收绑定并递增 revision；
  客户端重新认证并入网。
- 网关站点超过 `overlay.gateway_lease_ttl`（默认 90 秒）没有注册/同步，中心移除
  站点、释放虚拟前缀并把相关访问授权标记不可用；网关恢复后重新注册。
- 中心 overlay 状态持久化在 PostgreSQL，重启后恢复；迁移失败时 fail-closed。
- helper 在创建 TUN/路由前写 journal；异常退出后只有在接口地址仍等于 journal
  中的 VIP 时才清理，避免误删其他进程的资源。

## 信任边界与安全

- 身份：本地用户名/密码，bcrypt；会话 Cookie（HttpOnly/SameSite=Lax），没有 Bearer
  或 API Token。
- 网关入网：网络级一次性邀请，30 分钟有效、单次兑换；服务端只存 SHA-256，明文
  只在创建响应中出现一次。
- 设备：每个安装把身份私钥保存在操作系统加密的 `<userData>/identity.bin`，私钥
  永不离开本机。中心按 `(user, peer)` 保留设备行，并按 PeerID 只保留一个活跃会话；
  管理员在用户详情中吊销。
- 源地址防伪：网关把数据流绑定到签名授权的会话标签和 PeerID，再校验源 VIP，
  伪造源地址的包被丢弃。
- 默认拒绝：签名授权之外的流量由网关用户态校验丢弃；nftables 提供粗粒度
  fail-closed 兜底。
- 管理面：控制台默认只监听 loopback；远程访问优先 SSH 隧道；对公网暴露必须在
  nginx 终结 TLS 并设置 `admin_cookie_secure: true`。
- 观测面：Prometheus/健康端点默认绑定 loopback，不应直接暴露。
- E2E 脚本会修改 TUN/netns/nft/路由，只能在一次性测试主机运行。

## 版本与兼容边界

- 中心 overlay 状态、网关 cache、helper journal、helper 协议和 engine 控制通道都有
  独立版本；详细值见 [protocols.md](reference/protocols.zh-CN.md)。
- 升级是硬切：中心、控制台、网关、engine、helper 必须一起升级。
- 配置使用严格 YAML；旧键会导致启动失败。
- 数据库迁移在中心启动时自动执行；升级前必须备份 PostgreSQL。

## 非目标与限制

- 不支持 IPv6 overlay、L2 广播/组播、完整 mDNS 跨网。
- 不支持客户端之间互访。
- 不支持 IPv4 分片；MTU 默认 1350，大包依赖 DF/PMTUD。
- 不做网关 HA；DCUtR 直连在对称 NAT/CGNAT 下回退 relay，单 relay 仍是可用性单点。
- 私有单租户，仅本地账号，不提供 OIDC、MFA、自助注册或计费。
- Windows capture 使用 Wintun 适配器和 LocalSystem helper 服务；MSI 仅安装应用，
  首次使用时通过 UAC 安装/修复服务。macOS 的 launchd、签名/公证、睡眠/网络切换
  恢复仍待完成。
