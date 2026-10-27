# teleporter 控制面离线包

[English](README.md) | [简体中文](README.zh-CN.md)

自包含的控制面部署包（tcenter 注册中心 + trelay 中继 + PostgreSQL + 控制台），
目标机**无需外网**，仅需已安装 docker 与 compose 插件；使用自签证书时还需要
`openssl`。

## 内容

```
images/            四个镜像（docker save 产物，gzip）：teleporter（tcenter+trelay 二进制）、postgres、nginx、redis（HA profile 用，up.sh 检测到即加载）
configs/           tcenter/trelay 配置（compose 用）
nginx/             控制台站点配置（静态托管 web/dist + /v1 同源反代 tcenter）
web/dist/          控制台前端构建产物
docker-compose.yml 离线编排（镜像引用固定为本包版本，无 build 段）
up.sh              一键：加载镜像 → 起 postgres/tcenter → 渲染 trelay 配置 → trelay + console
```

## 部署

```bash
# 目标机（解包后可删除 tar.gz）
tar xzf teleporter-control-*.tar.gz
cd teleporter-control-*
# 先按下方“管理入口”配置管理员密码来源，再首次启动
./up.sh
```

- 数据持久化：tcenter/trelay 身份密钥和生成的 relay 配置在本目录 `data/`；
  PostgreSQL 数据在 `pgdata` 卷，Redis 在 `redisdata` 卷。升级/迁移请保留
  `data/`、`certs/`、`.env` 和人工修改的配置；跨主机迁移 PostgreSQL 需额外
  导出/恢复数据库，不能只复制 `data/`。
- 端口（默认仅本机绑定，见 docker-compose.yml）：
  - `4001/udp` tcenter libp2p：网关/客户端注册与 overlay 控制（对网关与客户端开放）
  - `4002/udp` trelay：overlay 必选中继数据面（对网关与客户端开放）
  - `127.0.0.1:8443` 控制台 HTTPS（`:8080` 301 跳转）、`127.0.0.1:9101` 指标
- **HTTPS 证书**：`up.sh` 在 `certs/` 无证书时自动生成**自签证书**
  （`certs/server.crt` + `server.key`，SAN 含本机 IP；可加 `CERT_EXTRA_IPS=<公网IP>`
  使 SAN 包含公网地址）。生产可放置自备证书（同名文件覆盖）后
  `docker compose up -d --force-recreate console`。自签证书浏览器首次访问需手动信任例外。
- 远端访问控制台：`ssh -L 8443:127.0.0.1:8443 root@<主机>`
  后浏览器打开 `https://127.0.0.1:8443`。
  如需直接对公网/内网暴露控制台：在本目录建 `.env` 写 `CONSOLE_BIND_HTTP=80` 与
  `CONSOLE_BIND_HTTPS=443`，`docker compose up -d console`，即监听
  `https://<主机公网IP>/`（HTTP 自动跳转）；**暴露前必须完成管理员配置**。
- 管理入口只有控制台（内部 `/v1` 由 nginx 同源反代，8090 不对主机暴露）。
  首启前必须在 `configs/tcenter.compose.yaml` 配置 `admin_password_hash`（或仅
  开发用的 `admin_password`）与 `admin_cookie_secure: true`（生成方式见仓库
  deploy/README.md），否则 tcenter 会 fail-closed 退出，`up.sh` 无法完成。
  管理员在控制台创建其他用户；网络 owner 可把已有用户加为只读成员。
- overlay 网关由独立的 `deploy/gateway/` 包安装；客户端安装包由
  `../../../porter/README.zh-CN.md` 中的脚本构建（Linux/macOS/Windows 均可打包；
  Windows 由 NSIS 注册 capture 服务，MSI 首次使用时通过 UAC 安装/修复）。
  旧 tgateway/PC 客户端与 overlay-only tcenter 不兼容，升级与回滚见
  `../../../docs/operations/upgrade.zh-CN.md`。
- 控制台使用访问授权（AccessGrant）配置允许用户、目标与协议/端口；底层 ACL
  默认拒绝，代理 ACL 不会自动转换。设备在控制台“设备”页管理/吊销。

## 多实例 HA（Redis）

离线包包含 `redis:7-alpine` 镜像（`images/redis-7-alpine.tar.gz`），`up.sh`
检测到该文件会一并 `docker load`（旧包无此文件则跳过，单实例不受影响）。
多 tcenter 实例共享会话/限流时（所有实例须共享同一 PostgreSQL）：

```bash
docker compose --profile ha up -d redis      # 离线可用（镜像已由 up.sh 加载）
# 在每个 tcenter 的 configs/tcenter.compose.yaml 中启用（所有实例一致）：
#   session_backend: redis
#   redis: {addr: redis:6379}
```

离线包默认只跑一个 tcenter；多实例需自行编排（每实例独立端口/数据目录）并将
nginx 上游指向全部实例，见仓库 `../../README.zh-CN.md` 的 HA 一节。Redis 不可用时
认证返回 503 `storage_unavailable`（fail-closed，不回退内存）。

## 升级

用新版本离线包解包后，将旧包 `data/` 目录拷贝覆盖到新包目录（把旧包 `data/`
覆盖新包的 `data/`，或直接在新包目录解包并保留 `data/`），再
`FORCE_LOAD=1 ./up.sh`——同版本 tag 的镜像需要强制刷新（`FORCE_LOAD=1`），
不同版本 tag 可直接 `./up.sh`；compose 会以新镜像重建容器，PG 迁移自动执行。
注意保留本目录的 `.env`（如 `CONSOLE_BIND_HTTP/HTTPS`）、`configs/tcenter.compose.yaml`
中的人工配置（如 `admin_password_hash`、`admin_cookie_secure`）与 `certs/`（自签或自备
证书；不在包内，勿删除）；重新解包会覆盖包内自带的 `configs/tcenter.compose.yaml`
等文件（升级前先备份、解包后还原人工配置）。`.env` 和 `certs/` 不在包内，
不会被覆盖。

> **兼容性变更**：新 tcenter 不再支持旧代理网关/客户端的注册与代理 ACL。
> 线上切换前必须按 `../../../docs/operations/upgrade.zh-CN.md` 备份、迁移 real prefixes
> 与 overlay ACL，并确认旧客户端已下线。

## 卸载

`cd teleporter-control-* && docker compose down`
（tcenter/trelay 身份和生成的配置保留在 `data/`；PostgreSQL 和 Redis 数据保留在
`pgdata`、`redisdata` 卷中。`docker compose down` 不会删除卷，彻底删除数据用
`docker compose down -v`；删除镜像用 `docker rmi teleporter:<版本>`。）
