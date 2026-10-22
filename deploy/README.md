# teleporter 部署说明

## 控制面（tcenter + PostgreSQL + trelay，docker compose）

```bash
sudo deploy/up.sh
```

- 首次启动自动构建镜像、拉起 postgres 与 tcenter，从日志提取 tcenter PeerID 后渲染
  `data/trelay.yaml` 并启动 trelay；数据持久化在 `deploy/data/`（tcenter/trelay
  身份密钥、PG 数据卷）。
- 控制台：`https://127.0.0.1:8443`（自签证书；`:8080` 跳转 HTTPS）。
- 指标：`http://127.0.0.1:9101/metrics`。
- **管理入口只有控制台**：tcenter 的 HTTP API 仅在 compose 网络内监听，由 nginx
  同源反代 `/v1`；8090 不对主机/公网暴露。没有对外 API、API Token 或 Bearer 鉴权。

## 账号与权限（私有单租户）

首启必须在 `deploy/center/configs/tcenter.compose.yaml` 提供管理员密码来源
（推荐 bcrypt）：

```yaml
admin_user: admin
admin_password_hash: "$2y$10$..."
admin_cookie_secure: true
```

生成 hash：`htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'`。bootstrap 后管理员在
控制台“用户”页创建其他账号（用户名 + 密码 + 全局角色）：

- `admin`：系统管理员，可管理全部用户、全部网络、中继配置和全局审计。
- `user`：普通用户；可创建网络并成为该网络 owner，也可被其他网络 owner 拉入
  为**只读成员**。

网络权限：

- owner（创建者）可管理该网络的成员、入网令牌、ACL、节点、配置和删除网络。
- 只读成员可查看网络资源，不能做任何写操作；非成员访问网络返回 404。
- 任意已登录用户都可创建网络并成为 owner。
- 只读成员只能由系统管理员预先创建账号，owner 添加时只能选择已存在且启用的用户。
- 至少保留一个启用状态的管理员；禁止禁用/降级最后一个管理员。

没有团队、团队切换、邀请、自助注册、邮件流程、OIDC 或 MFA。忘记密码由管理员在
控制台重置，或使用离线 CLI。

## 网络配置与运维

- 先建网 → 控制台签发入网令牌 → 网关凭 `enroll_token` 入网。
- 虚拟地址由中心按网络独立从 `vnet_space`（默认 `10.240.0.0/12`）自动分配。
- 网关/中继业务参数由中心下发；配置 `/v1/networks/{network}/config` 或中继配置页。
- 网络之间完全隔离，不支持跨网络互联或虚拟段 placement。
- 全局审计在控制台“审计”页查看/导出，仅系统管理员可见。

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
为每个实例分配独立端口与身份密钥，并让 nginx 上游指向全部 tcenter。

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

## 离线包（无外网目标机）

```bash
make control-pkg    # dist/teleporter-control-<version>.tar.gz
```

包内含 teleporter 镜像（tcenter+trelay 二进制）、postgres/nginx 镜像、控制台 dist、
离线 compose 与一键 `up.sh`。目标机只需 docker + compose：

```bash
tar xzf teleporter-control-*.tar.gz && cd teleporter-control-* && ./up.sh
```

升级时保留包内 `data/`、`configs/` 中的人工配置和 `certs/`，用 `FORCE_LOAD=1`
重载同版本镜像。详见包内 README。

## 网关（tgateway，systemd，需 Linux）

- **一键部署（推荐）**：`make gw-pkg` 生成网关离线包；解包后执行
  `sudo ./install.sh --registry <tcenter multiaddr> --token <tp-enr-…>`。命令可在
  控制台“令牌”页生成；脚本自动探测 LAN 网段/端口/TUN、安装 systemd、验证上线并
  清洗 token。
- 手工部署：

```bash
install -m0755 bin/tgateway /usr/local/bin/tgateway
install -d /etc/teleporter
cp deploy/gateway/configs/tgateway.example.yaml /etc/teleporter/tgateway.yaml
cp deploy/gateway/tgateway.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now tgateway
```

- 单元文件通过 `AmbientCapabilities=CAP_NET_ADMIN` 授予 TUN/路由配置所需能力；
  需确保 `/dev/net/tun` 存在。
- `tcenter_endpoints` 填 `<地址>/udp/<端口>/quic-v1/p2p/<PeerID>`；首次入网需
  `enroll_token`，之后凭状态缓存 + 中心 `known_peers` 免 token。

## tcenter / trelay systemd（非容器部署）

复制 `deploy/center/systemd/tcenter.service` 与
`deploy/relay/systemd/trelay.service`，配置 `/etc/teleporter/{tcenter,trelay}.yaml`
（参考 `deploy/{center,relay}/configs/*.example.yaml`），`useradd --system teleporter`
后启用。

## 离线恢复 CLI

```bash
# 重置密码（设置 must_change_password，redis 后端同时撤销会话）
docker compose exec tcenter tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin

# 恢复管理员角色/启用账号（break-glass）
docker compose exec tcenter tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin

# 校验全局审计哈希链
docker compose exec tcenter tcenter audit verify -c /etc/teleporter/tcenter.yaml
```
