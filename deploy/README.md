# overlink 部署说明

## 控制面（olreg + PostgreSQL + olrel，docker compose）

```bash
sudo deploy/up.sh
```

- 首次启动自动构建镜像、拉起 postgres 与 olreg，从日志提取 olreg PeerID 后渲染
  `data/olrel.yaml` 并启动 olrel；数据持久化在 `deploy/data/`（olreg 身份密钥、
  中继密钥、PG 数据卷）。
- 管理 API：`http://127.0.0.1:8090`；指标：`http://127.0.0.1:9101/metrics`。
  多组网（多租户）+ 准入（C1）：**先建网（必填虚拟段）→ 签发入网令牌 → 网关凭令牌入网**——
  ```bash
  curl localhost:8090/v1/vnet-pool    # 池/已用段/空闲段/建议值（建网前查看）
  curl -X POST localhost:8090/v1/networks -d '{"id":"net-a","name":"厂区A","vnet_segment":"10.240.0.0/20"}'
  # 签发令牌（明文仅返回一次，支持多台共用；返回 {"token":{...},"plaintext":"ol-enr-..."}）
  curl -X POST localhost:8090/v1/tokens -d '{"network":"net-a","ttl_sec":86400,"uses":10}'
  curl localhost:8090/v1/networks/net-a/nodes      # 按网查看
  curl -X POST localhost:8090/v1/networks/net-a/acl/trust -d '{"vnet_a":"*","vnet_b":"*"}'
  ```
  虚拟段**建网时显式规划**（段内为节点分配虚拟地址；冲突/越界返回 400 并附最近可用建议）；
  无预置 `default` 网络；网关配置 `enroll_token: "ol-enr-..."` 首次入网（归属由令牌决定，
  不再自报 network），首次注册后可移除该字段（重启凭 known_peers 免 token）；无 token 且
  从未入网的网关拒绝启动。不同组网之间不可发现、不可路由、不可放行（详见设计文档 §3.5）。
- 配置下发（C2）：网关/中继业务参数（续约间隔、TUN MTU/MSS、数据面开关、中继
  region/配额）全部由中心下发；可热更项随 Sync 即时生效，需重启项日志提示——
  ```bash
  curl -X PUT localhost:8090/v1/networks/net-a/config \
    -d '{"renew_interval_sec":10,"tun_mtu":1350,"mss_clamp":true,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'
  curl localhost:8090/v1/networks/net-a/nodes/<peerID>/config          # 生效配置 + 节点覆盖
  curl -X PUT localhost:8090/v1/networks/net-a/nodes/<peerID>/config \
    -d '{"mss_clamp":false}'                                           # 节点覆盖（只写要改的项）
  curl -X PUT localhost:8090/v1/relays/config \
    -d '{"region":"sh-1","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'
  ```
- 生产环境请将 olreg/olrel 的 4001/4002 UDP 端口暴露到公网，并在 olrel 配置中
  确认 `region`；管理 API 与指标默认仅绑定本机（控制台经 nginx 8080/8443 暴露，见下节）。

## 控制台（olreg 管理面 Web UI）

前端为独立工程 `web/`（React + Vite + TS + Ant Design），nginx 前后端分离部署：
`up.sh` 在 `web/dist` 缺失时自动构建（`make web` 亦可），nginx 容器静态托管 dist
并把 `/v1` 同源反代到 olreg（会话 Cookie 直接可用，无需 CORS 调整）。

- 入口：`https://127.0.0.1:8443`（HTTP `:8080` 301 跳 HTTPS）。证书：`up.sh` 在
  `deploy/certs/` 无证书时**自动生成自签证书**（SAN 含本机 IP，可用
  `CERT_EXTRA_IPS=<公网IP>` 追加）；生产建议放置自备证书到
  `deploy/certs/server.crt` + `server.key` 后 `docker compose up -d --force-recreate console`。
- 对公网/内网暴露：在 compose 目录建 `.env`：`CONSOLE_BIND_HTTP=80` 与
  `CONSOLE_BIND_HTTPS=443`，然后 `docker compose up -d console`；
  **暴露时必须同时开启管理员认证**（见下）。
- 管理员认证：未配置密码 = 认证关闭（启动日志告警）。启用方式——生成 bcrypt hash 填入
  `deploy/configs/olreg.compose.yaml`：

  ```bash
  htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'
  # 本机无 apache2-utils 时：
  docker run --rm httpd:2-alpine htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'
  ```

  ```yaml
    admin_user: admin
    admin_password_hash: "$2y$10$..."
    admin_cookie_secure: true   # 控制台默认 HTTPS，建议开启
  ```

  改动后 `docker compose up -d --force-recreate olreg` 生效；会话存内存（TTL 12h），
  重启需重新登录。
- **修改密码**：登录后控制台右上角"修改密码"（`PUT /v1/admin/password`，需旧密码）；
  新 hash 持久化在中心存储（优先于配置文件初始值），修改成功后其它会话全部失效。
  配置文件中的 `admin_password_hash` 仅作为初始种子（DB 为空时生效）。
  忘记密码时恢复：`docker compose exec postgres psql -U overlink -c "UPDATE overlink_meta SET admin_password_hash=''"`，
  之后以配置文件种子为准（或直接写入新的 bcrypt hash）。
- 版本一致性：`VERSION` 同时注入前端构建与 olreg 镜像；两版本不一致时控制台顶部显示
  告警横幅。
- 手工复核清单（浏览器过一遍主流程）：① 令牌页生成 → 复制明文（仅显示一次）→ 列表显示
  用量/used_by → 吊销；② 组网详情·网关 tab：配置抽屉改 TUN MTU → 保存 → 行上出现
  "待重启"标记；吊销 → 该节点进入"待上线"面板 → 面板内再吊销；③ 配置 tab 改续约间隔 →
  网关行"待应用"→（≤间隔后）回到"最新"；④ 概览"待上线/待重启"卡片计数跟随变化。
- 前端开发：`cd web && npm install && npm run dev`（Vite 已把 `/v1` 代理到 127.0.0.1:8090）。

## 控制面离线包（无外网目标机）

```bash
make control-pkg    # 产出 dist/overlink-control-<version>.tar.gz
```

包内含：overlink 镜像（olreg+olrel 二进制）、postgres/nginx 镜像（docker save）、
控制台 dist、离线 compose 与一键 `up.sh`；目标机只需已装 docker + compose
（镜像用 `docker load` 导入，不访问外网）：

```bash
tar xzf overlink-control-*.tar.gz && cd overlink-control-* && ./up.sh
```

细节（端口/ssh 隧道访问/鉴权开启/升级保留 data/、卸载）见包内 README.md。

## 网关（olgw，systemd，需 Linux）

- **一键部署（推荐）**：网关离线包（`make gw-pkg` 产出）内解包后执行
  `sudo ./install.sh --registry <olreg multiaddr> --token <ol-enr-…>`；命令可直接在控制台
  "令牌"页生成令牌时复制（含 `--token-stdin` 安全变体）。脚本自动探测 LAN 网段/端口/TUN、
  安装 systemd、验证上线并在成功后清洗 token。详见
  [网关一键部署设计](gateway-deploy-simplification.md) 与包内 README。以下为手工部署方式。

```bash
install -m0755 bin/olgw /usr/local/bin/olgw
install -d /etc/overlink
cp configs/olgw.example.yaml /etc/overlink/olgw.yaml   # 按实际修改
cp deploy/systemd/olgw.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now olgw
```

- 单元文件通过 `AmbientCapabilities=CAP_NET_ADMIN` 授予 TUN/路由配置所需能力；
  需确保 `/dev/net/tun` 存在（`modprobe tun`）。
- olgw 需要能访问 olreg：`olreg_endpoints` 填 `<地址>/udp/<端口>/quic-v1/p2p/<PeerID>`；
  首次入网需 `enroll_token`（控制台/管理 API 签发，见控制面一节）。
- 业务参数中心下发（C2）：本地仅引导与资源类项（enroll_token/listen/identity_key/
  olreg_endpoints/reachable_subnets 声明值/tun.name/state_cache）；`state_cache`
  持久化控制面快照（含配置），中心不可达时按缓存降级运行。
- 网内设备访问对端虚拟段的两种方式：网关做主路由时设备默认网关指向它；
  旁路由时为设备/DHCP 下发 `对端虚拟段 → 网关` 静态路由（见设计文档 §3.3）。
- ACL 默认拒绝：用管理 API 逐条放行（源/目标虚拟段、协议、端口），网关数秒内
  自动同步生效；审计日志与指标见 olgw 日志与 `metrics_listen`。
  - 两网互信（一次生成双向）：`POST /v1/networks/{n}/acl/trust {"vnet_a":"10.240.0.0/24","vnet_b":"10.240.1.0/24"}`
  - 全网互信（N 网免逐对配置）：`POST /v1/networks/{n}/acl/trust {"vnet_a":"*","vnet_b":"*"}`
  - 通配符也可直接用于单条规则：`POST /v1/networks/{n}/acl {"source_vnet":"*","dest_vnet":"*","protocol":"icmp"}`
  - 说明：`trust` 只是把"双向分别授权"合成一次调用；反伪源校验（源地址必须来自
    其所属网关）与默认拒绝策略不受通配影响。
- 吊销节点（网关再入网须新 token）：`POST /v1/networks/{n}/nodes/{peerID}/revoke`；
  待上线节点（已入网未注册）查看：`GET /v1/networks/{n}/pending`。

## olreg / olrel systemd（非容器部署）

复制 `deploy/systemd/{olreg,olrel}.service`，配置 `/etc/overlink/{olreg,olrel}.yaml`
（参考 `configs/*.example.yaml`），`useradd --system overlink` 后即可启用。
