# teleporter 中心离线包

[English](README.md) | [简体中文](README.zh-CN.md)

本包**只包含中心**：`tcenter`、PostgreSQL、nginx/控制台，以及可选的 Redis
镜像。中继（`trelay`）使用独立的 `teleporter-relay-<version>` 包部署在另一台
主机上。

目标机无需外网，只需 Docker 和 Compose v2（使用 profile 启动可选 Redis）；只有
在 `up.sh` 需要生成控制台自签证书时才需要 `openssl`。

## 包内容

```text
images/            tcenter、postgres、nginx、redis（docker save 后 gzip）
configs/           Compose 使用的 tcenter 配置
nginx/             控制台站点配置（静态 dist + /v1 反代）
web/dist/          控制台构建产物
docker-compose.yml 中心专用 Compose 项目（不含 trelay）
.env               Compose 项目名和可选控制台绑定
up.sh              加载镜像 -> postgres/tcenter -> 控制台
README.md          英文说明
README.zh-CN.md    本文件
```

## 部署中心

```bash
tar xzf teleporter-center-*.tar.gz
cd teleporter-center-*
```

首次启动前：

1. 在 `configs/tcenter.compose.yaml` 中设置 `admin_password_hash`（推荐）或
   `admin_password`。包内没有默认管理员密码。生成哈希：

   ```bash
   htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'
   ```

2. 控制台经 TLS 提供服务时设置 `admin_cookie_secure: true`。
3. 设置 `enroll_endpoints` 为对外的中心 multiaddr，例如
   `/ip4/203.0.113.20/udp/4001/quic-v1`（不带 `/p2p`；控制台会追加中心
   PeerID）。

然后启动：

```bash
CENTER_PUBLIC_IP=203.0.113.20 ./up.sh
# 或使用 DNS 名称：
CENTER_PUBLIC_ADDR=/dns4/center.example.com/udp/4001/quic-v1 ./up.sh
```

`up.sh` 会加载镜像、按需生成证书、启动 PostgreSQL 与 tcenter、等待 healthz、
启动控制台，并写入包含版本号、`CENTER_PEER_ID` 和 `TCENTER_MULTIADDR` 的
`relay-bootstrap.env`。如果两个公网地址变量都未设置，脚本会探测源 IPv4 地址；
loopback/unspecified 结果会直接失败，不会写入无效占位符。已有部署中如果存在
`teleporter_pgdata` 卷但缺少 `data/tcenter/tcenter.key`，脚本会拒绝启动；应先
复制旧身份目录（仅在明确要新建中心身份时设置 `ALLOW_NEW_IDENTITY=1`）。

脚本使用 Compose 项目名 `teleporter` 和显式卷名
`teleporter_pgdata`/`teleporter_redisdata`。从旧 combined 包升级时会复用已有
数据。启动 tcenter 前会移除旧的本地 `trelay` 容器；中继数据面要等中继主机启动
relay 包后才恢复。

## 端口与暴露

| 端口 | 用途 | 暴露范围 |
| --- | --- | --- |
| `4001/udp` | tcenter libp2p：relay/gateway/client 注册与 overlay 控制 | relay、gateway、client |
| `127.0.0.1:8443` | 控制台 HTTPS（`:8080` 跳转） | 默认仅本机；远程用 SSH 隧道 |
| `127.0.0.1:9101` | tcenter 指标 | 本机 |
| `8090/tcp` | tcenter 管理 HTTP | 仅容器网络；nginx `/v1` |

中继端口 `4002/udp` **不属于本包**，只在中继主机上开放。

## 数据

| 路径 | 内容 |
| --- | --- |
| `data/tcenter/` | tcenter 身份密钥与持久状态 |
| `certs/` | 控制台 TLS 证书/私钥 |
| `pgdata` 卷 | PostgreSQL 数据 |
| `redisdata` 卷 | 可选 Redis 数据 |

升级时保留 `data/`、`certs/`、`.env` 和人工配置。只复制 `data/` 不能迁移
PostgreSQL；跨主机迁移需使用数据库导出/恢复。

## 单独启动中继

在中继主机上使用 `relay-bootstrap.env` 中的值：

```bash
TCENTER_MULTIADDR=/ip4/203.0.113.20/udp/4001/quic-v1/p2p/<center-peer-id> \
TRELAY_ANNOUNCE_ADDR=/ip4/198.51.100.10/udp/4002/quic-v1 \
./up.sh
```

中继包为 `teleporter-relay-<version>`。中继自行向中心注册；gateway 和 client
通过中心发现 relay。应先启动中心。中心不可达时中继会重试注册，但在采用中心
下发的 relay 策略前不会提供 relay 数据面。把 `relay-bootstrap.env` 复制到中继包；
中继会用它里面的 `TELEPORTER_VERSION` 与自身版本比较，不一致会拒绝启动。

注册成功后，在控制台“中继”页验证。中心和中继必须使用同一版本。

## 控制台暴露

控制台默认绑定 `127.0.0.1:8443`。远程访问优先使用：

```bash
ssh -L 8443:127.0.0.1:8443 <center-host>
```

如需直接暴露，创建 `.env` 设置 `CONSOLE_BIND_HTTP=80`、
`CONSOLE_BIND_HTTPS=443`，把可信证书放入 `certs/`，设置
`admin_cookie_secure: true`，并限制来源网络。不要暴露 `8090` 或 PostgreSQL。

## 多实例 HA（Redis）

包内包含 `redis:7-alpine` 镜像。单实例使用 memory 会话后端，不需要 Redis。
多 tcenter 实例：

```bash
docker compose --profile ha up -d redis
```

所有实例配置相同的 PostgreSQL 与 Redis：

```yaml
tcenter:
  session_backend: redis
  redis:
    addr: redis:6379
    password: ""
    db: 0
    tls: false
```

Redis 只保存哈希后的会话/限流状态；不可用时认证 fail-closed（503
`storage_unavailable`）。多实例仍需自行配置负载均衡和 nginx upstream。

## 升级

1. 在维护窗口内停止旧的中心/combined 栈。
2. 解包新的中心包；把旧的 `data/tcenter/`（尤其是 `tcenter.key`）、`certs/`、
   `.env` 和人工配置复制进去。解包会覆盖包内的 `.env`，解包后需要恢复旧文件。
3. 同版本 tag 使用 `FORCE_LOAD=1 ./up.sh`，新 tag 使用 `./up.sh`。tcenter
   启动时自动执行 Goose 迁移。
4. 将中继包升级到同一版本并重启中继。
5. 检查 `/v1/healthz`、访问授权、relay 注册和客户端重新入网。

新的中心 Compose 通过显式卷名和项目名 `teleporter` 复用旧 combined 包的
PostgreSQL/Redis 数据。除非确定要删除全部数据，不要执行
`docker compose down -v`。切换后不要从旧 combined 包目录执行命令：它使用同一
项目名，可能停止或重建新的中心。跨主机迁移需要 PostgreSQL 导出/恢复以及
tcenter 身份密钥。

## 卸载

```bash
docker compose down       # 停止容器；data/ 和卷保留
docker compose down -v    # 同时删除 PostgreSQL/Redis 卷
docker rmi teleporter-tcenter:<version>
```

中继的数据和镜像在中继主机上通过中继包清理。
