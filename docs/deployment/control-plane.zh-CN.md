# 控制面部署

[English](control-plane.md) | [简体中文](control-plane.zh-CN.md)

控制面由 tcenter、PostgreSQL、trelay 和 nginx/控制台组成。默认 compose 部署在同一
主机；多实例 HA 需要共享 PostgreSQL 和 Redis。

## 前置条件

- Docker Engine + Compose v2（需要支持 `depends_on.required` 的较新版本）
- 可用的 TLS 证书，或接受 `up.sh` 自动生成的自签证书（需要 `openssl`）
- UDP 4001（tcenter）和 UDP 4002（trelay，compose）对网关/客户端可达
- 一个 PostgreSQL 数据库（compose 会自动启动；外部数据库需改 DSN）
- 可选的 Redis（仅多实例会话/限流需要）

## 首次启动

1. 配置管理员密码。推荐 bcrypt 哈希：

```bash
htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'
```

把输出填入 `deploy/center/configs/tcenter.compose.yaml` 的 `admin_password_hash`。
开发环境也可以使用明文 `admin_password`（≤72 字节），但生产应使用哈希。
不要把真实密码或哈希提交到仓库。置于 TLS 之后时同时设置
`admin_cookie_secure: true`。

2. 启动：

```bash
sudo deploy/up.sh
```

`up.sh` 会：

- 构建 tcenter/trelay 镜像；
- 启动 PostgreSQL 和 tcenter；
- 从日志提取 tcenter PeerID；
- 用 PeerID 渲染 `deploy/data/trelay.yaml` 并启动 trelay；
- 在 `center/console/dist` 缺失时构建控制台；
- 启动 nginx 控制台。

3. 打开控制台：`https://127.0.0.1:8443`（自签证书会告警；`8080` 跳转 HTTPS）。
   远程访问优先使用 SSH 隧道：

```bash
ssh -L 8443:127.0.0.1:8443 <host>
```

4. 在控制台创建用户、网络，并为每个网关生成一次性邀请。

## 数据与配置

| 路径 | 内容 |
| --- | --- |
| `deploy/data/tcenter/` | tcenter 身份密钥等持久数据 |
| `deploy/data/trelay/` | trelay 身份密钥 |
| `deploy/data/trelay.yaml` | `up.sh` 依据 PeerID 生成的 relay 配置 |
| `deploy/certs/` | 控制台 TLS 证书/私钥 |
| `deploy/center/configs/tcenter.compose.yaml` | 控制面配置（管理员、DSN、overlay 池等） |

PostgreSQL 数据卷为 `pgdata`；`docker compose down` 不会删除卷，`down -v` 会。
升级/迁移前必须备份 PostgreSQL 和 `deploy/data/`、`certs/`。

## 端口与暴露

| 端口 | 用途 | 默认绑定 |
| --- | --- | --- |
| `4001/udp` | tcenter libp2p | 所有接口 |
| `4002/udp` | trelay | 所有接口 |
| `127.0.0.1:9101` | tcenter 指标 | loopback |
| `127.0.0.1:8080` | 控制台 HTTP（跳转 HTTPS） | loopback |
| `127.0.0.1:8443` | 控制台 HTTPS | loopback |
| `8090/tcp` | tcenter 管理 API | 仅容器网络 |

不要把 8090 暴露到主机或公网；控制台与 `/v1` 必须同源，nginx 必须保留浏览器 Host。

## 对公网暴露控制台

在 `deploy/` 的 `.env` 中设置：

```bash
CONSOLE_BIND_HTTP=80
CONSOLE_BIND_HTTPS=443
```

然后重建 console 容器。必须同时：

- 使用可信 TLS 证书（或接受自签并明确风险）；
- 设置 `admin_cookie_secure: true`；
- 通过防火墙/安全组限制来源；
- 不要把 tcenter 的 8090 或指标端口暴露。

证书可放入 `deploy/certs/server.crt` / `server.key`；`CERT_EXTRA_IPS=<公网IP>`
可给自签证书追加 SAN。

## 多实例 HA（Redis）

默认 `session_backend: memory`，只适合单实例。多 tcenter 实例必须：

```bash
docker compose --profile ha up -d redis
```

并在所有实例的配置中设置：

```yaml
tcenter:
  session_backend: redis
  redis:
    addr: redis:6379
    password: ""
    db: 0
    tls: false
```

所有实例共享同一 PostgreSQL 和同一 Redis；不需要会话粘滞。Redis 只保存哈希后的
会话/限流键，不保存原始 Cookie。Redis 不可用时认证返回 503 `storage_unavailable`，
不会回退内存。

## systemd 部署

不使用 Docker 时：

1. 创建系统用户 `teleporter`。
2. 安装 `tcenter`/`trelay` 二进制。
3. 复制 `deploy/center/systemd/tcenter.service` 和
   `deploy/relay/systemd/trelay.service`。
4. 按 `deploy/{center,relay}/configs/*.example.yaml` 写
   `/etc/teleporter/{tcenter,trelay}.yaml`。
5. 确保 relay 的 `tcenter_endpoints` 包含 `/p2p/<center-peer-id>`。
6. 单独部署 nginx，同源托管控制台并反代 `/v1`。

## 控制台构建

```bash
make web
```

产物为 `center/console/dist`，由 nginx 托管。控制台构建版本必须与 tcenter 版本
一致；不一致时 UI 会显示版本横幅。

## 离线包

```bash
make control-pkg
```

输出 `dist/teleporter-control-<version>.tar.gz`，包含：

- tcenter/trelay 镜像；
- PostgreSQL、nginx、Redis 镜像；
- 控制台 dist；
- 离线 compose、nginx 配置、`up.sh` 和 README。

目标机只需 Docker + Compose（无自建证书时还需要 `openssl`）。解包后先配置管理员
密码，再执行 `./up.sh`。升级时保留 `data/`、`certs/` 和人工配置；同版本 tag 重新
加载镜像使用 `FORCE_LOAD=1`。`make control-pkg` 使用 GNU `sed`，建议在 Linux 上
构建。

## 升级与回滚

升级前备份 PostgreSQL（含 `teleporter_overlay_state`）、`deploy/data/`、`certs/`
和配置文件。中心启动时自动执行 Goose 迁移；state 迁移失败会 fail-closed 退出。

详细顺序、兼容边界和回滚步骤见 [../operations/upgrade.zh-CN.md](../operations/upgrade.zh-CN.md)。
更细的 compose/systemd/离线操作见 [`../../deploy/README.zh-CN.md`](../../deploy/README.zh-CN.md)。
