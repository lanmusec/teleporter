# 中心部署

[English](control-plane.md) | [简体中文](control-plane.zh-CN.md)

中心由 `tcenter`、PostgreSQL、nginx/控制台组成；多实例 HA 还需要 Redis。
中继（`trelay`）部署在独立主机上，见 [relay.zh-CN.md](relay.zh-CN.md)。

生产使用 `make center-pkg` 构建中心包，`make relay-pkg` 构建中继包，并部署到
不同主机。

## 前提

- Docker Engine + Compose v2
- 可用的 TLS 证书，或接受包内 `up.sh` 生成的自签证书（需要 `openssl`）
- UDP 4001 对 relay、gateway 和 client 可达
- PostgreSQL（中心包会自动启动；外部数据库需修改 DSN）
- 可选 Redis（仅多实例会话/限流）

UDP 4002 属于中继主机，不属于中心。

## 生产中心包

```bash
make center-pkg
# dist/teleporter-center-<version>.tar.gz
```

包内包含 `teleporter-tcenter` 镜像、PostgreSQL/nginx/redis 镜像、控制台 dist、
仅中心的 compose 项目和仅中心的 `up.sh`；不包含 trelay 和 relay 配置。

在中心主机：

1. 解包并配置 `configs/tcenter.compose.yaml`：
   - `admin_password_hash` 或 `admin_password`；生成方式：
     `htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'`；
   - TLS 后设置 `admin_cookie_secure: true`；
   - `enroll_endpoints`，例如 `/ip4/203.0.113.20/udp/4001/quic-v1`
     （不带 `/p2p`；控制台会追加中心 PeerID）。
2. 启动：

   ```bash
   CENTER_PUBLIC_IP=203.0.113.20 ./up.sh
   # 或：CENTER_PUBLIC_ADDR=/dns4/center.example.com/udp/4001/quic-v1 ./up.sh
   ```

3. 打开控制台：`https://127.0.0.1:8443`（预期自签告警；`8080` 跳转 HTTPS）。
   远程访问优先用 SSH 隧道：

   ```bash
   ssh -L 8443:127.0.0.1:8443 <center-host>
   ```

4. 创建用户、网络，并为每个网关生成一次性邀请。

`up.sh` 会写入包含中心版本号、`CENTER_PEER_ID` 和 `TCENTER_MULTIADDR` 的
`relay-bootstrap.env`，在中继主机使用。中心包使用 Compose 项目名 `teleporter`，
升级时会复用旧 combined 包的 `teleporter_pgdata`/`teleporter_redisdata` 卷。
如果 PostgreSQL 卷存在但缺少 `data/tcenter/tcenter.key`，`up.sh` 会拒绝启动；
应先复制旧身份目录（仅在明确要新建中心身份时设置 `ALLOW_NEW_IDENTITY=1`）。
启动 tcenter 前会移除旧的本地 trelay 容器。

## 数据与配置

| 路径 | 内容 |
| --- | --- |
| `data/tcenter/` | tcenter 身份密钥和持久状态 |
| `certs/` | 控制台 TLS 证书/私钥 |
| `pgdata` 卷 | PostgreSQL 数据 |
| `redisdata` 卷 | 可选 Redis 数据 |
| `configs/tcenter.compose.yaml` | 中心配置（管理员、DSN、overlay 池等） |

`docker compose down` 不会删除卷，`down -v` 会。升级或迁移前备份 PostgreSQL、
`data/` 和 `certs/`。

## 端口与暴露

| 端口 | 用途 | 默认绑定 |
| --- | --- | --- |
| `4001/udp` | tcenter libp2p：relay/gateway/client 注册与 overlay 控制 | 所有接口 |
| `127.0.0.1:9101` | tcenter 指标 | loopback |
| `127.0.0.1:8080` | 控制台 HTTP（跳转 HTTPS） | loopback |
| `127.0.0.1:8443` | 控制台 HTTPS | loopback |
| `8090/tcp` | tcenter 管理 API | 仅容器网络 |

不要把 8090 暴露到主机或公网；控制台和 `/v1` 必须同源，nginx 必须保留浏览器
Host。不要暴露 PostgreSQL。UDP 4002 属于中继主机。

## 向中继交接 PeerID

中心 PeerID 由 `GET /v1/healthz` 返回，`up.sh` 也会打印并显示在控制台。中继端点：

```text
/ip4/<center-public-ip>/udp/4001/quic-v1/p2p/<center-peer-id>
```

把它作为 `TCENTER_MULTIADDR` 传给中继包。中继自行向中心注册；tcenter 不需要
配置 relay 地址。详见 [relay.zh-CN.md](relay.zh-CN.md)。

## 对公网暴露控制台

在包目录 `.env` 中设置：

```bash
CONSOLE_BIND_HTTP=80
CONSOLE_BIND_HTTPS=443
```

然后重建 console 容器。还必须：

- 使用可信 TLS 证书（或明确接受自签风险）；
- 设置 `admin_cookie_secure: true`；
- 通过防火墙/安全组限制来源；
- 不暴露 tcenter 8090 或指标端口。

证书可放在 `certs/server.crt` / `server.key`；
`CERT_EXTRA_IPS=<公网IP>` 可给自签证书追加 SAN。

## 多实例 HA（Redis）

默认 `session_backend: memory` 只适合单实例。多 tcenter 实例：

```bash
docker compose --profile ha up -d redis
```

并在所有实例配置：

```yaml
tcenter:
  session_backend: redis
  redis:
    addr: redis:6379
    password: ""
    db: 0
    tls: false
```

所有实例共享同一 PostgreSQL 和 Redis；不需要会话粘滞。Redis 只保存哈希后的
会话/限流键，不保存原始 Cookie。Redis 不可用时认证返回 503
`storage_unavailable`，不会回退内存。

## systemd 部署

非容器中心主机：

1. 创建系统用户 `teleporter`。
2. 安装 `tcenter` 二进制。
3. 复制 `deploy/center/systemd/tcenter.service`。
4. 按 `deploy/center/configs/tcenter.example.yaml` 写
   `/etc/teleporter/tcenter.yaml`。
5. 单独部署 nginx，同源托管控制台并反代 `/v1`。

中继 systemd 单元属于中继主机，见 [relay.zh-CN.md](relay.zh-CN.md)。

## 控制台构建

```bash
make web
```

产物为 `center/console/dist`，由 nginx 托管。控制台构建版本必须与 tcenter
版本一致；不一致时 UI 会显示版本横幅。

## 升级与回滚

先升级中心并确认健康，再把中继升级到同一版本。升级前备份 PostgreSQL（含
`teleporter_overlay_state`）、`data/`、`certs/` 和配置文件。中心启动时自动执行
Goose 迁移；迁移失败会 fail-closed 退出。

详细顺序、兼容边界和回滚步骤见 [../operations/upgrade.zh-CN.md](../operations/upgrade.zh-CN.md)。
compose/systemd/包内操作见 [`../../deploy/README.zh-CN.md`](../../deploy/README.zh-CN.md)
和中心包 README。
