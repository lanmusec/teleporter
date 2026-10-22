# teleporter 部署说明

## 控制面（tcenter + PostgreSQL + trelay，docker compose）

```bash
sudo deploy/up.sh
```

- 首次启动自动构建镜像、拉起 postgres 与 tcenter，从日志提取 tcenter PeerID 后渲染
  `data/trelay.yaml` 并启动 trelay；数据持久化在 `deploy/data/`（tcenter 身份密钥、
  中继密钥、PG 数据卷）。
- 管理 API：`http://127.0.0.1:8090`；指标：`http://127.0.0.1:9101/metrics`。
- **认证（T1 起始终开启）**：默认 `deployment_mode: private`（单团队、关闭自助注册），
  首启必须提供管理员密码来源（推荐 `admin_password_hash`，见下节），
  bootstrap 后创建主管理员 + 默认团队。所有业务 API 都需会话，curl 用 cookie jar：
  ```bash
  curl -c /tmp/tcenter.cookies -H "Origin: http://localhost:8090" -X POST localhost:8090/v1/auth/local/login \
    -d '{"email_or_username":"admin","password":"<初始密码>"}'
  curl -b /tmp/tcenter.cookies localhost:8090/v1/auth/me     # 用户 / 团队 / active_team
  ```
  `saas` 模式设 `deployment_mode: saas` 并配置 `public_base_url` + `smtp{host,port,user,pass,from}`
  （未配置 SMTP 时注册关闭）；私有模式无团队切换/自助注册，多账号由主管理员
  `POST /v1/users` 建号（T1；详细流程见 `docs/user-auth-integration-design.md`）。
- 多组网（多租户）+ 准入（C1）：**先建网（不再填写虚拟段）→ 签发入网令牌 → 网关凭令牌入网**——
  ```bash
  curl -b /tmp/tcenter.cookies -H "Origin: http://localhost:8090" -X POST localhost:8090/v1/networks -d '{"id":"net-a","name":"厂区A"}'
  # 签发令牌（明文仅返回一次，支持多台共用；返回 {"token":{...},"plaintext":"tp-enr-..."}）
  curl -b /tmp/tcenter.cookies -H "Origin: http://localhost:8090" -X POST localhost:8090/v1/tokens -d '{"network":"net-a","ttl_sec":86400,"uses":10}'
  curl -b /tmp/tcenter.cookies localhost:8090/v1/networks/net-a/nodes      # 按网查看
  curl -b /tmp/tcenter.cookies -H "Origin: http://localhost:8090" -X POST localhost:8090/v1/networks/net-a/acl/trust -d '{"vnet_a":"*","vnet_b":"*"}'
  ```
  虚拟地址由中心按网络独立从 `vnet_space`（默认 `10.240.0.0/12`）自动分配（网络内唯一、
  同掩码保留 host 位），不同网络可复用相同虚拟段；`/v1/vnet-pool` 与网络虚拟段规划已移除
  （升级：旧配置键 `vnet_pool` 改名为 `vnet_space`，值不变；配置加载拒绝未知键，旧键会导致启动失败）。
  无预置 `default` 网络；网关配置 `enroll_token: "tp-enr-..."` 首次入网（归属由令牌决定，
  不再自报 network），首次注册后可移除该字段（重启凭 known_peers 免 token）；无 token 且
  从未入网的网关拒绝启动。不同组网之间不可发现、不可路由、不可放行（详见设计文档 §3.5）。
- 配置下发（C2）：网关/中继业务参数（续约间隔、TUN MTU/MSS、数据面开关、中继
  region/配额）全部由中心下发；可热更项随 Sync 即时生效，需重启项日志提示——
  ```bash
  curl -b /tmp/tcenter.cookies -H "Origin: http://localhost:8090" -X PUT localhost:8090/v1/networks/net-a/config \
    -d '{"renew_interval_sec":10,"tun_mtu":1350,"mss_clamp":true,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'
  curl -b /tmp/tcenter.cookies localhost:8090/v1/networks/net-a/nodes/<peerID>/config          # 生效配置 + 节点覆盖
  curl -b /tmp/tcenter.cookies -H "Origin: http://localhost:8090" -X PUT localhost:8090/v1/networks/net-a/nodes/<peerID>/config \
    -d '{"mss_clamp":false}'                                           # 节点覆盖（只写要改的项）
  curl -b /tmp/tcenter.cookies -H "Origin: http://localhost:8090" -X PUT localhost:8090/v1/relays/config \
    -d '{"region":"sh-1","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}'
  ```
  （saas 模式下 `GET/PUT /v1/relays/config` 返回 404，中继配置以部署配置 `relay_config` 为权威。）
- 生产环境请将 tcenter/trelay 的 4001/4002 UDP 端口暴露到公网，并在 trelay 配置中
  确认 `region`；管理 API 与指标默认仅绑定本机（控制台经 nginx 8080/8443 暴露，见下节）。

## 控制面 HA（多 tcenter + Redis，T4-C1）

HTTP 会话、登录限流/锁定、OIDC flow 默认存进程内（`session_backend: memory`，单实例，
重启需重新登录）。多 tcenter 实例前置负载均衡时必须启用共享 Redis：

1. 启动 Redis（compose `ha` profile，默认不启动）：
   ```bash
   docker compose --profile ha up -d redis
   ```
2. 在每个 tcenter 的配置中启用（所有实例必须一致；离线包包含 redis:7-alpine 镜像，
   `up.sh` 检测到 `images/redis-7-alpine.tar.gz` 会自动加载，可直接离线
   `docker compose --profile ha up -d redis`）：
   ```yaml
   session_backend: redis
   redis:
     addr: redis:6379       # 非 compose 部署填实际内网地址
     password: ""
     db: 0
     tls: false             # 生产建议 Redis 内网 + 认证/TLS
   platform_stepup_secret: "<所有实例相同的 hex/base64 ≥16B 密钥>"
   ```
   所有实例还必须共享同一 PostgreSQL（同一 `store.dsn`）。启动时 PING Redis，失败拒绝启动；
   运行期 Redis 不可用 → 认证端点 503 `storage_unavailable`（fail-closed，不回退内存）。
3. 以外部编排/多机部署运行多个 tcenter（compose 默认单 tcenter 固定了 4001/8090 端口；
   多实例请为每实例分配独立端口与身份密钥），nginx `proxy_pass` 使用多个 tcenter 上游；
   **无需会话粘滞**（会话/限流/OIDC flow 均共享）。控制台与 API 同源反代即可。
4. 撤销跨实例立即生效：改密/重置/禁用/团队移除/团队删除或停用会删除共享会话；
   Redis 键只保存 `sha256(token)`，不落原始 Cookie。Redis AOF 仅保留登录态，数据丢失
   只要求重新登录。
5. 后台未验证账号清理自动互斥：Redis 后端用 `SET NX PX`，无 Redis 的 Postgres 部署
   回退 advisory lock；每轮只有一个实例执行。
6. 边界：这是 **HTTP 会话 HA**，不是注册协议 HA（T4-C2）。每个 tcenter 仍有独立 libp2p
   PeerID；网关/中继协议层的多 endpoint/稳定 PeerID 故障切换不属于本节。

## 控制台（tcenter 管理面 Web UI）

前端为独立工程 `center/console/`（React + Vite + TS + Ant Design），nginx 前后端分离部署：
`up.sh` 在 `center/console/dist` 缺失时自动构建（`make web` 亦可），nginx 容器静态托管 dist
并把 `/v1` 同源反代到 tcenter（会话 Cookie 直接可用，无需 CORS 调整）。

- 入口：`https://127.0.0.1:8443`（HTTP `:8080` 301 跳 HTTPS）。证书：`up.sh` 在
  `deploy/certs/` 无证书时**自动生成自签证书**（SAN 含本机 IP，可用
  `CERT_EXTRA_IPS=<公网IP>` 追加）；生产建议放置自备证书到
  `deploy/certs/server.crt` + `server.key` 后 `docker compose up -d --force-recreate console`。
- 对公网/内网暴露：在 compose 目录建 `.env`：`CONSOLE_BIND_HTTP=80` 与
  `CONSOLE_BIND_HTTPS=443`，然后 `docker compose up -d console`；
  **暴露前必须完成首启管理员配置**（见下）。
- 认证始终开启（T1 起不再支持"未配置密码 = 认证关闭"）。默认 `deployment_mode:
  private`（单团队，关闭自助注册）；首启必须提供管理员密码来源（推荐 bcrypt hash）：
  - 生成 hash：`htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'`
    （本机无 apache2-utils 时：`docker run --rm httpd:2-alpine htpasswd -bnBC 10 "" '你的密码' | tr -d ':\n'`）

  ```yaml
    deployment_mode: private
    admin_user: admin
    admin_password_hash: "$2y$10$..."
    # admin_email: ops@example.com   # 可选：置 email_verified=true，供邮件流程使用
    admin_cookie_secure: true        # 控制台默认 HTTPS，建议开启
  ```

  saas 模式还需 `public_base_url`（https）与 `smtp{host,port,user,pass,from}`；未配置 SMTP
  时自助注册/邮件找回关闭（fail-closed）。首启 bootstrap 完成后会清空
  `teleporter_meta.admin_password_hash`。
  改动后 `docker compose up -d --force-recreate tcenter` 生效；会话默认存内存（空闲 30m /
  绝对 12h），重启需重新登录。多实例 HA 见上文 Redis 配置（重启不会丢共享会话）。
- **修改密码**：登录后控制台用户菜单（`PUT /v1/auth/password`，需旧密码）；成功后
  其它会话与 API Token 失效，当前会话换发。
- **用户/团队认证（T1 起）主管理员恢复**（T1 上线后取代上面的单管理员说明，详细设计见
  `docs/user-auth-integration-design.md` §8.1；命令以当前版本 `tcenter admin --help` 为准）：
  - 恢复前备份 PG；CLI 仅限本机/离线执行（需与 tcenter 相同的 `--config`/DSN），恢复操作写审计；
    memory 会话后端恢复后重启 tcenter 使会话失效；redis 后端 CLI 会直接撤销该用户的共享会话。
    compose 部署示例：
    `docker compose exec tcenter tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin`
  - private owner 忘记密码：`tcenter admin reset-password -c <config> --user <username>`
    （或 SQL 更新 `teleporter_users.password_hash` 后重启）；同时撤销该用户会话与 API Token。
  - owner 丢失 TOTP/恢复码耗尽：`tcenter admin reset-totp -c <config> --user <username>`
    （或清空 `teleporter_users.totp_secret`/恢复码后重启）。
  - owner 被误禁用或团队无 owner：`tcenter admin ensure-owner -c <config> --team <id> --user <id>`
    （事务内先降旧 owner、再升目标，保持每团队恰 1 个 owner）。
  - saas bootstrap 管理员无 email：首次启动配置 `admin_email` 后走邮件找回；已错过时用
    CLI/ SQL 补 email 并置 `email_verified=true`，再走邮件找回。
- 版本一致性：`VERSION` 同时注入前端构建与 tcenter 镜像；两版本不一致时控制台顶部显示
  告警横幅。
- 手工复核清单（浏览器过一遍主流程）：① 令牌页生成 → 复制明文（仅显示一次）→ 列表显示
  用量/used_by → 吊销；② 组网详情·网关 tab：配置抽屉改 TUN MTU → 保存 → 行上出现
  "待重启"标记；吊销 → 该节点进入"待上线"面板 → 面板内再吊销；③ 配置 tab 改续约间隔 →
  网关行"待应用"→（≤间隔后）回到"最新"；④ 概览"待上线/待重启"卡片计数跟随变化。
- 前端开发：`cd center/console && npm install && npm run dev`（Vite 已把 `/v1` 代理到 127.0.0.1:8090）。

## 控制面离线包（无外网目标机）

```bash
make control-pkg    # 产出 dist/teleporter-control-<version>.tar.gz
```

包内含：teleporter 镜像（tcenter+trelay 二进制）、postgres/nginx 镜像（docker save）、
控制台 dist、离线 compose 与一键 `up.sh`；目标机只需已装 docker + compose
（镜像用 `docker load` 导入，不访问外网）：

```bash
tar xzf teleporter-control-*.tar.gz && cd teleporter-control-* && ./up.sh
```

细节（端口/ssh 隧道访问/鉴权开启/升级保留 data/、卸载）见包内 README.md。

## 网关（tgateway，systemd，需 Linux）

- **一键部署（推荐）**：网关离线包（`make gw-pkg` 产出）内解包后执行
  `sudo ./install.sh --registry <tcenter multiaddr> --token <tp-enr-…>`；命令可直接在控制台
  "令牌"页生成令牌时复制（含 `--token-stdin` 安全变体）。脚本自动探测 LAN 网段/端口/TUN、
  安装 systemd、验证上线并在成功后清洗 token。详见
  [网关一键部署设计](gateway-deploy-simplification.md) 与包内 README。以下为手工部署方式。

```bash
install -m0755 bin/tgateway /usr/local/bin/tgateway
install -d /etc/teleporter
cp deploy/gateway/configs/tgateway.example.yaml /etc/teleporter/tgateway.yaml   # 按实际修改
cp deploy/gateway/tgateway.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now tgateway
```

- 单元文件通过 `AmbientCapabilities=CAP_NET_ADMIN` 授予 TUN/路由配置所需能力；
  需确保 `/dev/net/tun` 存在（`modprobe tun`）。
- tgateway 需要能访问 tcenter：`tcenter_endpoints` 填 `<地址>/udp/<端口>/quic-v1/p2p/<PeerID>`；
  首次入网需 `enroll_token`（控制台/管理 API 签发，见控制面一节）。
- 业务参数中心下发（C2）：本地仅引导与资源类项（enroll_token/listen/identity_key/
  tcenter_endpoints/reachable_subnets 声明值/tun.name/state_cache）；`state_cache`
  持久化控制面快照（含配置），中心不可达时按缓存降级运行。
- 网内设备访问对端虚拟段的两种方式：网关做主路由时设备默认网关指向它；
  旁路由时为设备/DHCP 下发 `对端虚拟段 → 网关` 静态路由（见设计文档 §3.3）。
- ACL 默认拒绝：用管理 API 逐条放行（源/目标虚拟段、协议、端口），网关数秒内
  自动同步生效；审计日志与指标见 tgateway 日志与 `metrics_listen`。
  - 两网互信（一次生成双向）：`POST /v1/networks/{n}/acl/trust {"vnet_a":"10.240.0.0/24","vnet_b":"10.240.1.0/24"}`
  - 全网互信（N 网免逐对配置）：`POST /v1/networks/{n}/acl/trust {"vnet_a":"*","vnet_b":"*"}`
  - 通配符也可直接用于单条规则：`POST /v1/networks/{n}/acl {"source_vnet":"*","dest_vnet":"*","protocol":"icmp"}`
  - 说明：`trust` 只是把"双向分别授权"合成一次调用；反伪源校验（源地址必须来自
    其所属网关）与默认拒绝策略不受通配影响。
- 吊销节点（网关再入网须新 token）：`POST /v1/networks/{n}/nodes/{peerID}/revoke`；
  待上线节点（已入网未注册）查看：`GET /v1/networks/{n}/pending`。

## tcenter / trelay systemd（非容器部署）

复制 `deploy/center/systemd/tcenter.service` 与 `deploy/relay/systemd/trelay.service`，
配置 `/etc/teleporter/{tcenter,trelay}.yaml`
（参考 `deploy/{center,relay}/configs/*.example.yaml`），`useradd --system teleporter` 后即可启用。
