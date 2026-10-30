# teleporter

[English](README.md) | [简体中文](README.zh-CN.md)

teleporter 是一套自托管的 **L3 overlay 安全接入系统**。它把分布在不同区域的真实
LAN 映射成一张虚拟网，让授权用户从自己的设备访问具体主机（TCP/UDP/ICMP）；客户端
不安装默认路由、不修改系统 DNS，LAN 侧也不需要安装任何客户端。

主分支为 **overlay-only**：代理栈已移除，不再提供 SOCKS/HTTP/系统代理、fake-IP 或
兼容降级路径。

> 文档更新：2026-10-27。文档以当前代码、示例配置和部署脚本为准；索引见
> [docs/README.zh-CN.md](docs/README.zh-CN.md)。

## 核心特性

- **按目的地接入，而不是按应用**：客户端只安装访问授权对应的 `/32` 或虚拟前缀路由，
  其他流量保持直连，不需要应用支持代理。
- **真实地址优先，冲突时回退虚拟地址**：同一真实 `/32` 在多个站点重复，或与本机现有
  路由冲突时，helper 不覆盖本地路由，改用中心分配的虚拟地址访问。
- **默认拒绝**：访问授权（AccessGrant）同时约束用户、目标与协议/端口；网关是最终执行点。
- **relay 优先的数据面**：overlay 业务流量先经 `trelay` 的 libp2p Circuit Relay v2；
  双方启用时机会式升级为 libp2p DCUtR 直连，relay 始终兜底。支持多 relay 预留、
  RTT 排序、健康探测与故障切换。
- **多站点**：一个网络可注册多个 `tgateway`；可选的 `site_mesh` 支持 LAN 间真实地址
  互访，重叠前缀通过 nftables prefix NAT 使用虚拟地址互访。
- **可恢复**：客户端/网关租约与自动重新入网、helper journal 崩溃恢复、中心重启后的
  overlay 状态恢复、网关失效 fail-closed。
- **可运维**：控制台（简体中文/繁体中文/英文）、全局审计哈希链、Prometheus 指标、
  systemd/compose 部署与离线安装包。

## 架构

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

- **控制面**：`tcenter` 负责入网、虚拟地址与站点表、访问授权/ACL、租约、revision 下发
  和审计汇总。
- **数据面**：`tgateway` 与 `tporter` 只通过 `trelay` 建立 `/p2p-circuit` 数据流；
  `trelay` 只转发加密流，不解析或路由 IP。
- **管理面**：控制台由 nginx 同源托管，并把 `/v1` 反代到 `tcenter`；默认只监听本机。

一次典型访问：

1. 管理员在控制台为网络生成一次性邀请，`tgateway` 兑换后注册真实前缀。
2. 管理员创建访问授权：名称 + 真实 LAN `/32` + 协议/端口；网络内所有成员都可访问。
3. `tporter` 登录并入网，获得客户端虚拟 IP、虚拟前缀与本人可访问的授权列表。
4. 特权 helper 只添加 VIP/虚拟前缀路由；真实访问模式下为授权目标安装精确 `/32`。
5. 数据包经 `trelay` 到达目标站点网关；网关执行 ACL 并按模式做 DNAT/SNAT。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `center/` | `tcenter` 控制面、管理 HTTP API、overlay 状态与 PostgreSQL store |
| `center/console/` | React + Vite + TypeScript + Ant Design 管理控制台 |
| `relay/` | `trelay`：Circuit Relay v2，overlay v1 的必选数据面 |
| `gateway/` | `tgateway`：Linux overlay 网关（TUN + nftables NAT/ACL） |
| `porter/engine/` | `tporter-engine`：客户端 overlay engine（enroll/join/sync/relay 数据面） |
| `porter/nethelper/` | `tporter-net-helper`：特权 TUN/utun helper 与认证 packet conduit |
| `porter/ui/` | Electron 桌面外壳（Bind/Home/Networks/Device/Settings/Logs） |
| `shared/` | 地址映射、overlay 帧、ACL、helper 协议、relay 选择等共享包 |
| `proto/` | overlay 控制协议与 wire capability 定义 |
| `deploy/` | 中心/中继 compose、nginx、systemd、网关安装包与离线包 |
| `test/overlay/` | 隔离 Linux E2E 脚本、无头客户端与验收证据 |
| `test/platform/` | 平台冒烟脚本（如 macOS 特权 helper） |
| `docs/` | 架构、部署、运维、参考与开发文档；索引见 [docs/README.zh-CN.md](docs/README.zh-CN.md) |
| `spikes/` | Linux overlay PoC 二进制 |

## 组件

| 组件 | 构建命令 | 产物 | 说明 |
| --- | --- | --- | --- |
| `tcenter` | `make build` | `bin/tcenter` | 控制面；管理 API 默认 `127.0.0.1:8090` |
| `trelay` | `make build` | `bin/trelay` | 中继；数据中心或区域内部署 |
| `tgateway` | `make gateway` / `make gw-pkg` | `bin/tgateway-linux-amd64` / 离线包 | Linux、root、systemd |
| `tporter-engine` | `make engine` | `bin/tporter-engine` | 宿主平台，随 Electron 打包 |
| `tporter-net-helper` | `make nethelper-host` | `bin/tporter-net-helper` | 宿主平台特权组件 |
| headless client | `make client-driver` | `bin/tporter-client-driver` | 仅供隔离 E2E，不发布 |
| 控制台 | `make web` | `center/console/dist` | 由 nginx 托管 |
| 中心离线包 | `make center-pkg` | `dist/teleporter-center-<version>.tar.gz` | tcenter + PostgreSQL/nginx/控制台镜像 |
| 中继离线包 | `make relay-pkg` | `dist/teleporter-relay-<version>.tar.gz` | 独立中继主机使用的 trelay 镜像 |
| 网关离线包 | `make gw-pkg` | `dist/tgateway-<version>-linux-{amd64,arm64}.tar.gz` | 含 systemd/install/uninstall |

## 关键模型

### 地址

| 概念 | 默认值 | 说明 |
| --- | --- | --- |
| overlay 总池 | `10.240.0.0/12` | 不得与真实网段冲突 |
| 客户端虚拟 IP | `10.240.0.0/16` | 每设备一个稳定 VIP |
| 网络虚拟段 | `10.241.0.0/16` | 每个真实前缀分配一个同掩码虚拟前缀 |
| 网关保留 | `10.240.255.0/24` | 保留段，不参与分配；当前网关 TUN 为无编号接口 |

真实前缀按**同掩码**映射到网络虚拟段，因此虚拟地址稳定且可逆。跨网络重复的真实网段
是正常场景；同一网络内的重复前缀会形成冲突组，组内目标全部使用虚拟地址。

访问模式由中心推荐、helper 最终决定：

- `real`：安装精确的真实 `/32` 路由，数据包不改写目的地址。
- `virtual`：安装虚拟前缀路由，由目标网关 DNAT 到真实地址。
- 回退原因包括 `real_address_unavailable`、`duplicate_real`、`local_route_conflict`，
  以及无 capture/无头路径的 `capture_unsupported`/`capture_disabled`。默认路由与
  helper 自身 TUN/utun 的路由不算冲突；其他任何匹配路由或本机接口地址都视为本地
  冲突，避免劫持已有 VPN/网络配置。

### AccessGrant

访问授权是当前唯一的授权管理对象。每条授权包含：名称、所属网络与站点、真实 `/32`、
中心推导的虚拟 `/32`、协议/端口、启用状态；该网络的所有已加入用户都可访问启用的
授权。中心在 gateway sync 时按用户签名会话授权，并把可访问资源名称与地址下发给
客户端；未授权流量默认拒绝。

管理 API 为 `GET/PUT /v1/networks/{network}/access-grants`，字段统一为
`access_grants`。旧 `/targets` 不提供别名。

### 版本与协议

- 中心 overlay 状态：v4（Goose 迁移 `0024`）。
- 网关 cache：v2（诊断快照，当前不用于启动恢复）；helper journal：v3。
- helper 协议：`1.2`（capability `access-grant-routes-v1`）。
- engine 控制通道：`1.1`。

升级是**硬切**：中心、控制台、网关、engine 与 helper 必须一起升级，不支持混合版本。
升级前必须备份 PostgreSQL、中心身份、网关 cache/journal、中心/中继配置和中继身份，
以及配置文件。

## 快速开始

### 环境要求

- Go 1.26+
- Node.js 24+（控制台与 Electron 构建）
- Docker + Compose v2（中心/中继）
- Linux root、`/dev/net/tun`、`iproute2`、nftables（网关与 E2E）
- 使用 nftables prefix NAT 的场景（虚拟前缀、`site_mesh`）需要 Linux 内核 ≥ 5.8

### 构建

```bash
make build        # bin/tcenter、bin/trelay（当前平台）
make build-all    # Linux amd64/arm64 tcenter/trelay/tgateway
make web          # center/console/dist
```

### 启动控制面

先构建中心包和中继包，再分别部署到不同主机：

```bash
make center-pkg   # dist/teleporter-center-<version>.tar.gz
make relay-pkg    # dist/teleporter-relay-<version>.tar.gz
```

解包中心包后，在 `configs/tcenter.compose.yaml` 中配置 `admin_password_hash`，
生成方式：

```bash
htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'
```

然后在中心包目录执行 `./up.sh`。中继主机解包中继包后，带 `TCENTER_MULTIADDR`
和 `TRELAY_ANNOUNCE_ADDR` 执行 `./up.sh`（见包内 README）。中心主机负责
`4001/udp` 和控制台；中继主机负责 `4002/udp`。详见
[docs/deployment/control-plane.zh-CN.md](docs/deployment/control-plane.zh-CN.md)
和 [docs/deployment/relay.zh-CN.md](docs/deployment/relay.zh-CN.md)。

- 控制台：`https://127.0.0.1:8443`（自签证书；`8080` 跳转 HTTPS）
- 公网部署见 [deploy/README.zh-CN.md](deploy/README.zh-CN.md)，不要把控制台直接暴露到公网

### 部署网关

```bash
make gw-pkg
tar xzf dist/tgateway-<version>-linux-amd64.tar.gz
cd tgateway-<version>-linux-amd64
sudo ./install.sh --config /path/to/tgateway.yaml
```

首次启动前：

1. 在控制台网络详情页点击“添加网关”，生成 30 分钟有效、单次兑换的邀请。
2. 在 `tgateway.yaml` 中填写 `enroll_token`、`real_prefixes`、`lan_iface` 和
   `tcenter_endpoints`（必须包含 `/p2p/<center-peer-id>`）。

已入网网关重启凭 `known_peers` 重新注册，建议从配置中移除旧邀请。每个网关必须使用
自己的邀请，不能共用。详见 [deploy/gateway/README.zh-CN.md](deploy/gateway/README.zh-CN.md)。

启用 `site_mesh` 后，每个 LAN 主机的默认网关需指向本端 `tgateway`，或在 LAN 路由器
上为其他站点的 real/virtual 线路前缀添加静态路由。

### 运行客户端

Linux / macOS：

```bash
./porter/build-linux-macos.sh
```

Windows 构建入口（NSIS 安装包会注册 LocalSystem capture 服务；MSI 仅安装应用，
首次使用时通过 UAC 安装/修复服务）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
```

本地开发：

```bash
make engine nethelper-host
cd porter/ui
npm ci
npm run dev:renderer    # 终端 1：Vite
npm run dev:electron    # 终端 2：Electron
```

Linux 通过 `pkexec`、macOS 通过 `osascript` 启动特权 helper；Windows 的 helper
以 LocalSystem 服务运行，日志在 `%ProgramData%\tporter\net-helper\nethelper.log`。
macOS helper 日志在 `<userData>/nethelper.log`，Linux helper 输出进入主进程的
`<userData>/app.log`。
macOS 卸载请使用 `./porter/uninstall-macos.sh`，不要直接拖入废纸篓。

### 控制台开发

```bash
cd center/console
npm ci
npm run dev
```

生产构建：`npm run build` 或根目录 `make web`。控制台支持简体中文、繁体中文与英文，
并校验自身构建版本与 `tcenter` 版本是否一致。

## 端口与连通性

| 端口 | 组件 | 用途 | 暴露范围 |
| --- | --- | --- | --- |
| `4001/udp` | `tcenter`（中心主机） | relay/网关/客户端注册与 overlay 控制（libp2p/QUIC） | relay、网关与客户端可达 |
| `4002/udp` | `trelay`（中继主机） | Circuit Relay v2 数据面 | 网关与客户端可达 |
| `8090/tcp` | `tcenter` | 管理 HTTP API | 仅容器/本机，由 nginx 反代 |
| `9101/tcp` | `tcenter` | Prometheus 指标 | loopback |
| `8443/tcp` | 控制台 | HTTPS（`8080` 跳转） | 默认 loopback |
| `9102/tcp` | `tgateway` | Prometheus 指标 | loopback |
| `9103/tcp` | `tgateway` | 健康/状态 | loopback |

生产部署将中心和中继分开：中心主机放行 UDP `4001`，中继主机放行 UDP `4002`；
中继还需要出站访问中心 UDP 4001。仅放行 TCP 443 时控制台可打开，但网关和客户端
无法注册，也无法传输数据。`tgateway` 的 libp2p 监听端口只用于注册与 Node 保活，
数据面无条件走 relay，可在防火墙上关闭该 UDP 端口的入站。

## 测试与验收

```bash
# Go
make vet
make check-layout
make test          # go test ./...

# 控制台
cd center/console && npm ci && npm test && npm run build

# Electron
cd porter/ui && npm ci && npm test && npm run typecheck && npm run build
```

涉及 PostgreSQL 的测试使用一次性数据库，通过 `TELEPORTER_TEST_PG_DSN` 指定；测试
结束后必须删除测试库/角色。

隔离 E2E（需要 Linux root 与一次性网络资源）：

```bash
make build-all
make gateway
make client-driver
make nethelper
# 之后按 test/overlay/README.md 运行具体脚本
```

覆盖场景包括：真实中心 + PostgreSQL、ICMP/TCP/UDP、访问授权与默认拒绝、relay 故障
切换、网关/engine/helper 重启、租约与 re-join、多站点 real/virtual 互访、同址冲突、
撤销回收、DNS 与宿主机残留清理。

> **安全约束**：E2E 脚本会创建 TUN/netns/nft 规则并修改 `ip_forward`。只能在一次性
> 测试主机或隔离环境运行，禁止对线上中心或生产网关执行。测试凭据只通过环境变量
> 传入，不要写入仓库、脚本或日志。

## 平台支持

| 能力 | Linux | macOS | Windows |
| --- | --- | --- | --- |
| `tcenter` / `trelay` | ✅ 部署目标（amd64/arm64） | ✅ 本地开发构建 | — |
| `tgateway` | ✅ 生产实现 | ❌ | ❌ |
| `tporter-engine` | ✅ 完整 E2E | ✅ 构建并随 app 使用 | ✅ 构建并随 app 使用 |
| 特权 net-helper | ✅ 完整 E2E | ⚠️ 特权 smoke 通过；launchd/签名待完成 | ✅ Wintun + 命名管道 + LocalSystem 服务 |
| Electron 客户端 | ✅ 构建/打包 | ✅ 构建/打包（未签名） | ✅ 构建/打包；NSIS 注册 capture 服务 |

使用 nftables prefix NAT 的场景（虚拟前缀、`site_mesh`）要求内核 ≥ 5.8；当前
显式预检只在 `site_mesh` 启用时执行。已在隔离的 Ubuntu 24.04 / 6.8 与
CentOS Stream 9 aarch64 / 5.14 环境完成 E2E；目标 x86_64 宿主仍需单独执行部署验收。

## 当前限制

- **直连是机会式的**：客户端或网关直连/打洞在对称 NAT/CGNAT 下会回退 relay；单 relay
  部署仍是可用性单点，多 relay 可故障切换但不会聚合单流带宽。
- **不做网关 HA**：网关故障由客户端重连、中心租约回收和管理员处理。
- 不支持 IPv6 overlay、L2 广播/组播、完整 mDNS 跨网；客户端之间不支持互访。
- 不支持 IPv4 分片；MTU 默认 1350（helper 允许 576–9000），大包依赖 DF/PMTUD。
- 同一真实 `/32` 无法同时用真实地址访问两台机器，冲突组必须全部使用虚拟地址。
- 产品为私有单租户，仅本地用户名/密码，不提供 OIDC、MFA、自助注册或计费。
- Windows 使用 LocalSystem helper 服务和 Wintun 适配器。MSI 仅安装应用，首次使用时
  通过 UAC 安装/修复服务；卸载 MSI 会保留服务与 `%ProgramData%\tporter\net-helper`，
  需要手动清理。macOS 的 launchd、签名/公证、睡眠/网络切换恢复仍待完成。
- 控制面与客户端协议为硬切，不能混用旧版本二进制或旧配置键。

## 文档

完整索引见 [docs/README.zh-CN.md](docs/README.zh-CN.md)。常用入口：

- 架构与模型：[docs/architecture.zh-CN.md](docs/architecture.zh-CN.md)
- 部署总览：[docs/deployment/README.zh-CN.md](docs/deployment/README.zh-CN.md)
- 中心部署：[docs/deployment/control-plane.zh-CN.md](docs/deployment/control-plane.zh-CN.md)
- 中继部署：[docs/deployment/relay.zh-CN.md](docs/deployment/relay.zh-CN.md)
- 网关部署：[docs/deployment/gateway.zh-CN.md](docs/deployment/gateway.zh-CN.md)
- 客户端：[docs/deployment/client.zh-CN.md](docs/deployment/client.zh-CN.md)
- 运维与故障：[docs/operations/README.zh-CN.md](docs/operations/README.zh-CN.md)
- 升级与回滚：[docs/operations/upgrade.zh-CN.md](docs/operations/upgrade.zh-CN.md)
- API/配置/协议/指标：[docs/reference/README.zh-CN.md](docs/reference/README.zh-CN.md)
- 开发与测试：[docs/development/README.zh-CN.md](docs/development/README.zh-CN.md)
- 组件 README：[deploy/README.zh-CN.md](deploy/README.zh-CN.md)、
  [porter/README.zh-CN.md](porter/README.zh-CN.md)、[test/overlay/README.zh-CN.md](test/overlay/README.zh-CN.md)

## 安全与运维

- 控制台默认只监听 loopback；远程访问优先使用 SSH 隧道。确需对公网暴露时，必须在
  nginx 终结 TLS 并设置 `admin_cookie_secure: true`。
- 指标与健康端点保持 loopback 或由防火墙限制；不要把 `tcenter` 管理 API 直接暴露。
- 首次启动必须显式提供管理员密码来源；不要在仓库、文档或提交中保存真实密码、密码
  哈希、邀请令牌或设备密钥。
- 升级前备份 PostgreSQL（含 `teleporter_overlay_state`）、中心身份、网关
  cache/journal、中心和中继配置、中继身份与旧配置文件。状态迁移失败时中心
  fail-closed 退出。
- 网关邀请只存 SHA-256、一次性兑换，明文只在创建响应中出现一次；不要记录或复用。
- helper 控制面的有效边界是 socket 权限（0700/0600）+ UID；当前控制握手尚未校验
  token，不要把 token 当作独立远程认证。
- 删除测试资源后确认没有残留 TUN、路由、nft 表、进程或数据库；E2E 结束时脚本会比对
  DNS 与宿主机监听快照。
