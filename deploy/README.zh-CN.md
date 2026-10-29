# teleporter 部署说明（overlay-only）

[English](README.md) | [简体中文](README.zh-CN.md)

当前主分支已移除代理栈，只保留：

- `tcenter`：注册/设备认证、网络/节点/网关邀请/审计、L3 overlay 控制面（join/sync/heartbeat、签名会话授权）
- `trelay`：Circuit Relay v2，overlay v1 的必选数据面
- `tgateway`：Linux overlay 网关（TUN + nft 前缀 NAT、用户态会话授权，独立安装包）
- 控制台：tcenter 管理入口

旧代理客户端/tgateway 已归档（`archive/proxy-stack` / `proxy-stack-05dfd46`）；
overlay 客户端已在 Linux 完成完整 E2E，macOS 通过特权 helper smoke，Linux/macOS/
Windows 均可打包。Windows 使用 Wintun capture 服务，NSIS 安装器负责注册；MSI 在
首次使用时通过 UAC 安装/修复。切换、升级与回滚见
[`../docs/operations/upgrade.zh-CN.md`](../docs/operations/upgrade.zh-CN.md)。

生产环境将 `tcenter` 和 `trelay` 部署在不同主机上，使用下面独立构建的中心包
和中继包；不再提供 all-in-one Compose 入口。

```text
中心主机： tcenter + PostgreSQL + nginx/控制台
                     ▲
中继主机： trelay ───┘  （向 tcenter 注册）
                     ▲
gateway/client：       relay-only 数据路径
```

## 端口

| 端口 | 用途 | 暴露范围 |
| --- | --- | --- |
| `4001/udp` | tcenter libp2p：relay/网关/客户端注册与 overlay 控制 | 中心主机；relay、网关与客户端可达 |
| `4002/udp` | trelay Circuit Relay v2：overlay 必选数据面 | 中继主机；网关与客户端可达 |
| `127.0.0.1:8443` | 控制台 HTTPS（`:8080` 跳转） | 中心主机默认仅本机；跨机用 SSH 隧道 |
| `127.0.0.1:9101` | 指标 | 中心主机 loopback |

v1 不需要暴露 tcenter 的 8090 管理 HTTP API（由 nginx 同源反代 `/v1`）。
生产环境在中心主机放行 UDP 4001，在中继主机放行 UDP 4002；中继还需要出站访问
中心 UDP 4001。控制台默认只监听本机 8443；如果通过 `CONSOLE_BIND_HTTPS=443`
显式暴露到 TCP 443，则还需放行 TCP 443。仅放行 TCP 443 时，网关/客户端无法注册，
也无法使用中继。

## 账号、网络与设备

- 全局角色：`admin`（系统管理员）、`user`（可创建网络并成为 owner）。
- 网络 owner 管理成员、网关邀请、节点/访问授权（AccessGrant）和网络删除；只读成员仅可查看。
- 至少保留一个启用管理员；禁止禁用/降级最后一个管理员。
- 全局审计在控制台“审计”页查看/导出，仅系统管理员可见。
- 设备由控制台用户详情页管理（仅管理员）；吊销会释放 overlay 绑定。

### Overlay 访问授权

控制台网络详情的“访问授权”页使用 `GET/PUT /v1/networks/{network}/access-grants`，
请求与响应字段均为 `access_grants`。每条访问授权（API/领域对象为 `AccessGrant`）
带一个必填名称，对应一个真实 LAN `/32` 主机；中心按网关映射自动推导唯一虚拟
`/32`，并配置 allowed users 以及多组 protocol/ports。只有允许用户且为网络成员的
活跃会话能访问该主机，未授权流量默认拒绝。中心在 sync/heartbeat 时按网关签发
按用户的短时 `OverlaySessionAuthorization`，不会把用户展开为虚拟目的 ACL；同时
把允许用户可访问资源的名称与虚拟地址下发到客户端首页。旧
`/v1/networks/{network}/targets` 路由返回 404，旧 `{"targets":...}` 请求体返回
400，不做别名兼容。客户端只会收到本人访问授权范围内的资源；未授权地址不会下发。
原按网络手工编辑 Overlay ACL 的 API/UI 已移除；授权在用户态逐包执行，nftables
只提供粗粒度 fail-closed 门禁。

### 网关与客户端

网关安装包由 `deploy/gateway/` 构建（`make gw-pkg`），见
[`gateway/README.zh-CN.md`](gateway/README.zh-CN.md)。客户端安装包由
[`../porter/README.zh-CN.md`](../porter/README.zh-CN.md) 中的脚本构建：Linux/macOS 可用；
Windows 可用，NSIS 安装器会注册 LocalSystem capture 服务，MSI 在首次使用时通过
UAC 安装/修复服务。现有旧 tgateway/PC 客户端不兼容新
tcenter；迁移前不要直接把新控制面部署到仍服务旧客户端的线上中心。

## 控制台

前端工程在 `center/console/`（React + Vite + TS + Ant Design）。`make web` 构建
`center/console/dist`，中心包会包含该产物；nginx 托管 dist 并把 `/v1` 反代到
tcenter。

- 入口：`https://127.0.0.1:8443`；证书可用 `CERT_EXTRA_IPS=<公网IP>` 追加 SAN，
  或放置自备证书后 `docker compose up -d --force-recreate console`。
- 对公网暴露：compose 目录 `.env` 设置 `CONSOLE_BIND_HTTP=80`、
  `CONSOLE_BIND_HTTPS=443` 后 `docker compose up -d console`。
- 前端开发：`cd center/console && npm install && npm run dev`。

## 控制面 HA（多 tcenter + Redis）

默认 `session_backend: memory`。多实例前置负载均衡时必须共享 Redis（及同一
PostgreSQL），无需会话粘滞。中心离线 compose 不依赖 Redis，使用 `ha` profile
单独启动。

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

Redis 不可用时认证端点 503 `storage_unavailable`（fail-closed）。Redis 只保存
运行态键，不保存原始 Cookie。

## 生产中心包和中继包

```bash
make center-pkg    # dist/teleporter-center-<version>.tar.gz
make relay-pkg     # dist/teleporter-relay-<version>.tar.gz
make packages      # 同时构建两个包
```

**中心包**包含 tcenter 镜像、PostgreSQL/nginx/redis 镜像、控制台 dist、仅中心
的 compose 和 `up.sh`；不包含 trelay 和 relay 配置。脚本会输出中心 PeerID，并
写入包含 `TCENTER_MULTIADDR` 的 `relay-bootstrap.env`。首次启动前在
`configs/tcenter.compose.yaml` 配置 `admin_password_hash` 和
`admin_cookie_secure: true`；详见
[`../docs/deployment/control-plane.zh-CN.md`](../docs/deployment/control-plane.zh-CN.md)。

**中继包**只包含 trelay 镜像、仅中继的 compose、配置模板和 `up.sh`。在中继主机
执行：

```bash
TCENTER_MULTIADDR=/ip4/<center-public-ip>/udp/4001/quic-v1/p2p/<center-peer-id> \
TRELAY_ANNOUNCE_ADDR=/ip4/<relay-public-ip>/udp/4002/quic-v1 \
./up.sh
```

`TCENTER_MULTIADDR` 必填且必须包含中心 PeerID；生产必须提供 announce 地址，否则
可能通告 Docker bridge 地址。先启动中心，再启动中继；两个包必须同版本。

目标机只需 Docker + Compose v2。完整流程见各包内 README 和
`docs/deployment/` 下的双语文档。

## tcenter / trelay systemd（非容器部署）

生产环境分别安装：tcenter 在中心主机，trelay 在中继主机。复制
`deploy/center/systemd/tcenter.service` 与
`deploy/relay/systemd/trelay.service`，配置 `/etc/teleporter/{tcenter,trelay}.yaml`
（参考 `deploy/{center,relay}/configs/*.example.yaml`），`useradd --system teleporter`
后启用。中继配置的 `tcenter_endpoints` 必须包含中心 PeerID。

## 升级与迁移

- 现有旧代理栈和新主分支不兼容；升级、迁移与回滚见
  [`../docs/operations/upgrade.zh-CN.md`](../docs/operations/upgrade.zh-CN.md)。
- 不要删除历史迁移及审计链；代理表/字段保持 dormant，未来删除需单独备份、
  导出和回滚演练。
- 旧代理 ACL/egress 不是 overlay 会话授权/real_prefixes，必须人工按语义重建。
- AccessGrant 切换是硬切：中心、控制台、gateway、app 与 net-helper 必须一起升级，
  不能混合版本。旧 `/targets`、旧 JSON 键、旧配置键、旧 capability 和旧 helper
  协议都会明确失败。
- 中心和中继分开打包，但必须一起升级：先升级中心并确认健康，再把中继升级到
  同一版本。只有保留 `data/trelay/` 才能保持中继 PeerID。
- 升级前备份 PostgreSQL（含 `teleporter_overlay_state`）、中心身份、gateway
  cache/journal、relay 身份/配置和旧配置文件。启动新中心时 Goose 自动执行 0022，
  将 overlay state 从 v2 迁移为 v3，再加载/恢复；旧 v2 快照或迁移失败时中心
  fail-closed 退出，不会静默丢失访问授权。
- 配置键改为 `overlay.access_grant_real_access`；严格 YAML 下旧
  `target_real_access` 会阻止启动。gateway cache 升为 version 2
  （`access_grants`），helper journal 升为 version 3
  （`access_grant_routes`），helper 协议只接受 1.2，engine 控制通道只接受 1.1。
- 回滚：停止所有新组件 → 恢复部署前备份，或在备份后手工执行 Goose Down 22
  （state 回到 v2）→ 恢复旧配置、gateway cache/journal → 启动旧二进制。旧 helper
  不能读取 v3 journal，必须清理新 helper 的资源或恢复升级前备份。完整流程见
  [`../docs/operations/upgrade.zh-CN.md`](../docs/operations/upgrade.zh-CN.md)；真实部署回滚需单独授权。

## 离线恢复 CLI

```bash
# 重置密码（设置 must_change_password，redis 后端同时撤销会话）
docker compose exec tcenter tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin

# 恢复管理员角色/启用账号（break-glass）
docker compose exec tcenter tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin

# 校验全局审计哈希链
docker compose exec tcenter tcenter audit verify -c /etc/teleporter/tcenter.yaml
```
