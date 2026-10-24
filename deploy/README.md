# teleporter 部署说明

产品形态：私有单租户。「tcenter 控制面 + tgateway LAN 出口 + PC 客户端（Electron +
Go sidecar）」；默认使用 **SOCKS5 与本地 HTTP 代理**。客户端可选本地 TUN 捕获
（仅网关 egress 段，数据仍走本地代理 → engine → 网关）；网关侧不创建 TUN、
不分配虚拟地址、不配置路由。

```
PC 客户端 ──libp2p──> tcenter（设备注册/续签/发现 + ACL/撤销）
     │
     └──libp2p（直连或经 trelay）──> tgateway ──> LAN 目标
```

## 端口

| 端口 | 用途 | 暴露范围 |
| --- | --- | --- |
| `4001/udp` | tcenter libp2p：网关注册 + PC 客户端 Enroll/Refresh/Discover | 网关与 PC 客户端可达 |
| `4002/udp` | trelay Circuit Relay v2：网关/客户端的直连兜底 | 网关与 PC 客户端可达 |
| 网关监听端口（默认 `4001/udp`，可改） | tgateway libp2p 代理流 | tcenter/PC 客户端直连或经中继 |
| `127.0.0.1:8443` | 控制台 HTTPS（`:8080` 跳转） | 默认仅本机；跨机用 SSH 隧道 |
| `127.0.0.1:9101/9102` | 指标 | loopback |
| `127.0.0.1:1080` | PC 本地 SOCKS5（含 UDP） | 仅本机应用 |
| `127.0.0.1:1081` | PC 本地 HTTP 代理（HTTP + CONNECT） | 仅本机应用 |

v1 不需要也不应暴露 tcenter 的 8090 管理 HTTP API（nginx 同源反代 `/v1`）。

> 云主机还需在安全组/防火墙放行 UDP 4001（tcenter）与 UDP 4002（trelay）。仅放行
> TCP 443 时控制台可以打开，但网关/PC 客户端无法注册，也无法使用中继。

## 控制面（tcenter + PostgreSQL + trelay + 控制台，docker compose）

```bash
sudo deploy/up.sh
```

- 首次启动自动构建镜像、拉起 postgres 与 tcenter，从日志提取 tcenter PeerID 后渲染
  `data/trelay.yaml` 并启动 trelay；数据持久化在 `deploy/data/`（身份密钥、PG 数据卷）。
- 控制台：`https://127.0.0.1:8443`（自签证书；`:8080` 跳转 HTTPS）。
- **管理入口只有控制台**：tcenter HTTP API 仅在 compose 网络内监听，由 nginx
  同源反代 `/v1`；8090 不对主机/公网暴露。没有对外 API、API Token 或 Bearer 鉴权。
- PC 客户端通过 tcenter libp2p（4001）注册/续签，不调用管理 HTTP API。

### 中继公网地址

云主机/EIP 或 NAT 后的 trelay 无法从网卡取得公网 IP，需要在
`configs/trelay.compose.yaml.tpl`（重新运行 `up.sh` 会据此渲染）或已生成的
`data/trelay.yaml` 中显式配置：

```yaml
trelay:
  announce_addrs:
    - /ip4/203.0.113.10/udp/4002/quic-v1
```

支持 `/ip4`、`/ip6` 和 `/dns4`；配置后原样上报。留空时只上报监听地址中的非
loopback 地址，全部为 loopback 则启动失败。中心在登记时也会过滤 loopback，
不会再把 127 地址写入中继列表。

## 账号、网络与设备

首启必须在 `deploy/center/configs/tcenter.compose.yaml` 提供管理员密码来源
（推荐 bcrypt）：

```yaml
admin_user: admin
admin_password_hash: "$2y$10$..."
admin_cookie_secure: true
```

生成 hash：`htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'`。bootstrap 后管理员在
控制台“用户”页创建其他账号（用户名 + 密码 + 全局角色）：

- `admin`：系统管理员，可管理全部用户/设备/网络、中继配置和全局审计。
- `user`：普通用户；可创建网络并成为该网络 owner，也可被其他网络 owner 拉入
  为**只读成员**。

权限：

- owner（创建者）可管理该网络的成员、入网令牌、代理 ACL、节点、配置和删除网络。
- 只读成员可查看网络资源，不能做任何写操作；非成员访问网络返回 404。
- 任意已登录用户都可创建网络并成为 owner。
- 只读成员只能由系统管理员预先创建账号，owner 添加时只能选择已存在且启用的用户。
- 至少保留一个启用状态的管理员；禁止禁用/降级最后一个管理员。
- **网络成员自动获得该网络的代理访问权**，可访问目标由目标型 ACL 逐条授权。

没有团队、团队切换、邀请、自助注册、邮件流程、OIDC 或 MFA。忘记密码由管理员在
控制台重置，或使用离线 CLI。

### 网关与代理 ACL

- 先建网 → 控制台签发入网令牌 → 网关凭 `enroll_token` 入网。
- 网关声明 `egress_cidrs`（可出口网段）；中心以节点配置为权威。
- 代理 ACL 为「目标 CIDR + tcp/udp + 端口」，默认拒绝；域名由网关解析后按 IP 校验。
- 网关/中继业务参数由中心下发；代理参数可在网络配置或节点覆盖中调整。
- 网络之间完全隔离，不支持跨网络互联。

### 设备

- PC 客户端首次用账号密码绑定设备，随后以设备密钥续签；密码不保存。
- 控制台“设备”页（仅系统管理员）显示用户、设备名、平台、最近在线和状态，可吊销。
- 吊销后网关拒绝该设备的新代理连接；客户端需要重新绑定（生成新设备密钥）。
- 全局审计在控制台“审计”页查看/导出，仅系统管理员可见。

## PC 客户端

PC 客户端是独立安装包（Electron + Go engine），不放在控制面离线包内。

1. 安装并启动 Teleporter。
2. 输入 tcenter multiaddr、账号密码、设备名，点击“绑定并连接”。
3. 引擎启动两个本地代理（端口可在设置中修改）：
   - SOCKS5：`127.0.0.1:1080`，支持 TCP 与 UDP ASSOCIATE；
   - HTTP：`127.0.0.1:1081`，支持普通 HTTP 与 HTTPS CONNECT。
   - 设置页可一键开启系统代理（macOS 全部启用服务、Windows WinINet、Linux GNOME），
     HTTP/HTTPS 指向 HTTP 端口，SOCKS 指向 SOCKS 端口；也可以手动填写上述地址。
   - 设置页“接入模式”可选 TUN（默认代理）。TUN 仅捕获网关声明的出口网段，
     需要首次显式授权安装特权组件；系统代理与 TUN 互斥。详见
     [`docs/tun-mode.md`](../docs/tun-mode.md)。
4. 网络与出口、实时流量、凭据到期时间、日志均在客户端内可见。
5. 关闭窗口默认收起到托盘；退出应用会停止 engine 并关闭本地代理并恢复原系统代理设置。

**代理模式限制**：仅支持能使用 SOCKS5/HTTP/系统代理的应用。系统代理只覆盖
macOS 网络服务、Windows WinINet 和 GNOME；不读取这些设置的应用（curl/git、
WinHTTP、KDE、未启用系统代理的 Firefox 等）需要手动配置。RDP、SMB、VNC、SSH 等
非代理感知应用可使用 TUN 模式；本地端口转发与透明代理仍属于后续范围。详见
[`docs/system-proxy.md`](../docs/system-proxy.md)。

## 控制台

前端工程在 `center/console/`（React + Vite + TS + Ant Design）。`up.sh` 在
`center/console/dist` 缺失时自动构建（`make web` 亦可），nginx 静态托管 dist 并把
`/v1` 同源反代到 tcenter。

- 入口：`https://127.0.0.1:8443`。证书：`up.sh` 在 `deploy/certs/` 无证书时自动生成
  自签证书（SAN 含本机 IP，可用 `CERT_EXTRA_IPS=<公网IP>` 追加）；生产建议放置自备
  证书后 `docker compose up -d --force-recreate console`。
- 对公网/内网暴露：在 compose 目录建 `.env`：`CONSOLE_BIND_HTTP=80` 与
  `CONSOLE_BIND_HTTPS=443`，然后 `docker compose up -d console`。
- 前端开发：`cd center/console && npm install && npm run dev`（Vite 已把 `/v1`
  代理到 127.0.0.1:8090；需本地运行 tcenter）。

## 控制面 HA（多 tcenter + Redis）

默认 `session_backend: memory`（单实例）。多 tcenter 实例前置负载均衡时必须启用
共享 Redis（所有实例共享同一 PostgreSQL 和 Redis，无需会话粘滞）：

```bash
docker compose --profile ha up -d redis
```

```yaml
session_backend: redis
redis:
  addr: redis:6379
  password: ""
  db: 0
  tls: false       # 生产建议内网 + 认证/TLS
```

Redis 不可用时认证端点 503 `storage_unavailable`（fail-closed，不回退内存）。
Redis 只保存 `sha256(token)` 等运行态键，不保存原始 Cookie。多实例请自行编排，
为每个实例分配独立端口与身份密钥，并让 nginx 上游指向全部 tcenter。客户端
libp2p 注册端点也需通过前端负载均衡/多地址指向可用实例。

## 网关（tgateway，systemd，无需 TUN）

- **一键部署（推荐）**：`make gw-pkg` 生成网关离线包；解包后执行
  `sudo ./install.sh --registry <tcenter multiaddr> --token <tp-enr-…>`。命令可在
  控制台“令牌”页生成；脚本自动探测出口 CIDR/端口、安装 systemd、验证上线并清洗 token。
- 手工部署：

```bash
install -m0755 bin/tgateway /usr/local/bin/tgateway
install -d /etc/teleporter
cp deploy/gateway/configs/tgateway.example.yaml /etc/teleporter/tgateway.yaml
cp deploy/gateway/tgateway.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now tgateway
```

- 单元文件不需要 `CAP_NET_ADMIN`；不需要 `/dev/net/tun`。
- `tcenter_endpoints` 填 `<地址>/udp/<端口>/quic-v1/p2p/<PeerID>`；首次入网需
  `enroll_token`，之后凭状态缓存 + 中心 `known_peers` 免 token。
- 详细安装/排错见 `deploy/gateway/README.md`。

## 离线包（无外网目标机）

```bash
make control-pkg    # 控制面：dist/teleporter-control-<version>.tar.gz
make gw-pkg         # 网关：dist/teleporter-gateway-<version>-linux-{amd64,arm64}.tar.gz
```

控制面包内含 teleporter 镜像（tcenter+trelay）、postgres/nginx/redis 镜像、控制台
dist、离线 compose 与一键 `up.sh`。目标机只需 docker + compose：

```bash
tar xzf teleporter-control-*.tar.gz && cd teleporter-control-* && ./up.sh
```

升级时保留包内 `data/`、`configs/` 中的人工配置和 `certs/`，用 `FORCE_LOAD=1`
重载同版本镜像。详见包内 README。

PC 客户端使用独立安装包（AppImage/deb/rpm/NSIS/dmg 由 CI 分平台构建并签名），v1 不放入
控制面离线包。

## tcenter / trelay systemd（非容器部署）

复制 `deploy/center/systemd/tcenter.service` 与
`deploy/relay/systemd/trelay.service`，配置 `/etc/teleporter/{tcenter,trelay}.yaml`
（参考 `deploy/{center,relay}/configs/*.example.yaml`），`useradd --system teleporter`
后启用。

## 升级与迁移

- **0018 迁移是破坏性的**：删除 `teleporter_routes`、旧 `teleporter_acl`、节点
  `vnets`，把 `reachable_subnets` 迁移为 `egress_cidrs`，新增设备与目标型 ACL 表。
  升级前必须 `pg_dump`；旧 TUN 网关与旧 ACL 不可恢复式兼容，代理 ACL 需按目标重建。
- 旧 TUN 网关必须升级到新版本并按 `deploy/gateway/README.md` 修改配置
  （`egress_cidrs` + `proxy`）；strict YAML 会拒绝已删除的 `vnet_space`/`tun` 键。
- 旧 PC 客户端不存在兼容层；首次安装后重新绑定设备。

## 离线恢复 CLI

```bash
# 重置密码（设置 must_change_password，redis 后端同时撤销会话）
docker compose exec tcenter tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin

# 恢复管理员角色/启用账号（break-glass）
docker compose exec tcenter tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin

# 校验全局审计哈希链
docker compose exec tcenter tcenter audit verify -c /etc/teleporter/tcenter.yaml
```
