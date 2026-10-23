# teleporter 控制面离线包

自包含的控制面部署包（tcenter 注册中心 + trelay 中继 + PostgreSQL + 控制台），
目标机**无需外网**，仅需已安装 docker 与 compose 插件。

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
./up.sh
```

- 数据持久化在本目录 `data/`（tcenter/trelay 身份密钥、PG 数据卷）——**升级/迁移请保留该目录**。
- 端口（默认仅本机绑定，见 docker-compose.yml）：
  - `4001/udp` tcenter libp2p：网关注册 + PC 客户端 Enroll/Refresh/Discover（对网关与客户端开放）
  - `4002/udp` trelay：直连失败的代理流兜底（对网关与客户端开放）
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
  首启必须在 `configs/tcenter.compose.yaml` 配置 `admin_password_hash` 与
  `admin_cookie_secure: true`（生成方式见仓库 deploy/README.md），然后
  `docker compose up -d --force-recreate tcenter`。管理员在控制台创建其他用户；
  网络 owner 可把已有用户加为只读成员。
- 网关接入：tgateway 的 `tcenter_endpoints` 填 `/ip4/<主机公网IP>/udp/4001/quic-v1/p2p/<PeerID>`
  （`./up.sh` 输出中带完整示例），首次入网需在控制台签发 `enroll_token`。
- PC 客户端同样通过 `4001/udp` 的 tcenter multiaddr 注册/续签，不调用管理 HTTP API。
- 网络成员自动获得代理访问；目标必须命中网络“代理 ACL”（目标 CIDR + tcp/udp + 端口，
  默认拒绝）。设备在控制台“设备”页管理/吊销；PC 客户端使用独立安装包，v1 仅支持能配置
  SOCKS5/系统代理的应用（不支持 RDP/SMB/VNC/SSH）。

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
nginx 上游指向全部实例，见仓库 `deploy/README.md` 的 HA 一节。Redis 不可用时
认证返回 503 `storage_unavailable`（fail-closed，不回退内存）。

## 升级

用新版本离线包解包后，将旧包 `data/` 目录拷贝覆盖到新包目录（把旧包 `data/`
覆盖新包的 `data/`，或直接在新包目录解包并保留 `data/`），再
`FORCE_LOAD=1 ./up.sh`——同版本 tag 的镜像需要强制刷新（`FORCE_LOAD=1`），
不同版本 tag 可直接 `./up.sh`；compose 会以新镜像重建容器，PG 迁移自动执行。
注意保留本目录的 `.env`（如 `CONSOLE_BIND_HTTP/HTTPS`）、`configs/tcenter.compose.yaml`
中的人工配置（如 `admin_password_hash`、`admin_cookie_secure`）与 `certs/`（自签或自备
证书；不在包内，勿删除）；重新解包会覆盖前两个文件（升级前先备份、解包后还原）。

> **0018 迁移为破坏性变更**：升级前必须备份 PostgreSQL。迁移会删除
> `teleporter_routes`、旧 `teleporter_acl`、节点 `vnets`，把
> `reachable_subnets` 迁移为 `egress_cidrs`，并新增设备/目标型 ACL。旧 TUN
> 网关与旧 ACL 不兼容，需升级网关并重建代理 ACL；旧客户端不再可用。

## 卸载

`cd teleporter-control-* && docker compose down`
（数据保留在 `data/`；彻底删除含 `data/`、镜像用 `docker rmi teleporter:<版本>`）。
