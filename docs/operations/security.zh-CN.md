# 安全与备份

[English](security.md) | [简体中文](security.zh-CN.md)

## 信任边界

| 边界 | 控制 |
| --- | --- |
| 用户 ↔ 控制台 | 本地账号 + 会话 Cookie；写操作校验 Origin；登录限速/锁定 |
| 网关 ↔ 中心 | 一次性网络邀请首次入网，之后凭已知 PeerID；节点租约 |
| 客户端 ↔ 中心 | 设备凭据 + 用户认证；租约与撤销 |
| 客户端 ↔ 网关 | 源 VIP ↔ PeerID 绑定校验，防源地址伪造 |
| 用户/设备 ↔ 目标 | AccessGrant + 默认拒绝 ACL；网关为最终执行点 |
| 网关 ↔ 网关 | 仅同网络站点；默认关闭 `site_mesh`；所有流经 relay |
| relay | 只转发加密的 libp2p 流，不能解密业务流量 |

## 账号与会话

- 只支持本地用户名/密码；没有 OIDC、MFA、自助注册或 API Token。
- 密码使用 bcrypt；创建用户和重置密码时要求 8–72 字节。
- 会话 Cookie 为 `HttpOnly`、`SameSite=Lax`；置于 TLS 之后时必须设置
  `tcenter.admin_cookie_secure: true`。
- 会话空闲 30 分钟、绝对有效期 12 小时；每个用户最多 5 个会话。
- 登录失败按 IP 递增延迟，单用户 15 分钟内失败 10 次会锁定。
- `must_change_password` 用户只能改密、查看自己和退出。
- 必须保留至少一个启用的全局管理员；禁止禁用/降级最后一个管理员。
- 多实例部署必须使用 Redis 共享会话和限流；Redis 不可用时认证 fail-closed。

### 控制台暴露

- 默认只绑定 `127.0.0.1:8443`（HTTPS）和 `127.0.0.1:8080`（跳转）。
- 远程访问优先使用 SSH 隧道：`ssh -L 8443:127.0.0.1:8443 <host>`。
- 确需对公网暴露时：在 nginx 终结 TLS、设置 `admin_cookie_secure: true`、限制来源，
  并保持控制台与 `/v1` 同源且保留原始 Host。
- 不要把 tcenter 的 `http_listen`（默认 `127.0.0.1:8090`）直接暴露到公网。

## 网关邀请

- 邀请按网络生成，30 分钟有效、单次兑换，服务端只存 SHA-256。
- 明文只在创建响应中出现一次；不要写入日志、工单或文档。
- 每个网络最多 20 个待兑换邀请；每个用户每分钟最多创建 10 个。
- 兑换成功后邀请立即删除，并与 `known_peers` 绑定；重复兑换、已撤销或过期邀请都会
  失败。
- 已入网网关重启凭 `known_peers` 重新注册；配置中残留的旧邀请会被忽略。
- 吊销节点后，该 PeerID 需要新的邀请才能重新入网。

## 访问授权与 ACL

- 默认拒绝；只有显式授权且 `enabled` 的目标可访问。
- 授权按真实 `/32` 定义，中心推导虚拟 `/32`；允许用户展开为其当前设备。
- 网关同时做 session 级目的准入和 nftables ACL；客户端不会收到未授权目标。
- 真实地址访问可通过 `overlay.access_grant_real_access: false` 全局关闭。
- 同一真实 `/32` 的冲突组全部使用虚拟地址；helper 遇到本机路由冲突时回退虚拟地址，
  不覆盖本地 VPN/容器/主机路由。
- 审计记录访问授权替换（`overlay_access_grants.put`）和管理操作；网关指标记录 ACL
  命中，但不记录业务载荷。

## 设备与凭据

- 客户端设备凭据保存在 Electron `userData`；设备页可由管理员吊销。
- 吊销设备会撤销凭据并尽力释放 overlay 绑定；用户禁用会立即撤销会话并释放绑定。
- tcenter/trelay/tgateway 的 `identity_key` 自动以 0600 创建；不要复制或共享。
- helper token 文件内容至少 16 字节。Unix 上权限必须 0600，socket 目录归授权 UID；
  Windows 上由服务安装器设置显式 DACL，控制边界是命名管道 DACL。journal 目录保持
  root-only/仅管理员可访问。
- Windows 上 helper 以 LocalSystem 服务运行，二进制位于
  `%ProgramData%\tporter\net-helper\bin`；目录树仅允许 `SYSTEM`/`Administrators`，
  token 和日志额外授予配置用户 SID 读权限。控制/conduit 管道 DACL 授予 `SYSTEM`、
  `Administrators` 和这些 SID。只应从 Program Files 下的正式打包（最好已 Authenticode
  签名）helper 安装服务；未打包的开发构建需要
  `TPORTER_ALLOW_UNSAFE_HELPER_INSTALL=1` 才允许提权。
- **已知差距**：当前 helper 控制握手尚未校验 token，实际控制边界是 Unix socket
  权限 + 可选 UID 校验，或 Windows 命名管道 DACL；token 仍应保护，但不要把它当作
  独立的远程认证机制。后续版本应在 `hello` 中携带并校验 token。
- 不要把身份密钥、helper token、设备凭据、邀请明文或数据库 DSN 提交到仓库。

## 网络暴露面

| 端口 | 组件 | 建议 |
| --- | --- | --- |
| `4001/udp` | tcenter（中心主机） | 只对 relay、网关和客户端开放 |
| `4002/udp` | trelay（中继主机） | 只对网关和客户端开放；中继还需出站访问中心 UDP 4001 |
| `8090/tcp` | tcenter 管理 API | 仅本机/容器网络，由 nginx 反代 |
| `9101/tcp` | tcenter 指标 | loopback 或防火墙限制 |
| `8443/tcp` | 控制台 | 默认 loopback；公网需 TLS + 访问控制 |
| `9102/9103/tcp` | tgateway 指标/健康 | loopback 或防火墙限制 |

tgateway 的 libp2p 监听端口只用于注册与保活，数据面强制走 relay；可以在防火墙上
关闭该 UDP 端口的入站。trelay 是数据面可用性单点，单 relay 部署需要额外的进程/
主机监控。

## 审计

- 全局审计事件写入 PostgreSQL，并用 SHA-256 哈希链串联。
- 关键操作通过 outbox 重试写入；历史 `proxy.*` 行保持不变。
- `tcenter audit verify -c <config>` 重新计算链，发现断裂时以非零状态退出。
- 控制台支持按 actor/action 查询和 JSONL/CSV 导出；导出有 100,000 行上限和截断标记。
- 审计包含 actor、角色、方法、动作、目标、IP 和哈希字段，不包含密码或令牌。

## 备份与恢复

升级、迁移或切换前至少备份：

1. PostgreSQL（`pg_dump -Fc`），包含 `teleporter_overlay_state`、用户/网络/设备、
   邀请和审计。
2. 中心包 `data/tcenter/`、`certs/`、compose/config 文件。
3. 各网关的 `identity_key`、`state_cache`（诊断快照，当前不用于自动恢复）、
   datapath journal 和 systemd 配置。
4. 各中继包的 `data/trelay/`、生成的 `trelay.yaml`、compose/config；客户端设备
   身份与设置（如需要）。

恢复顺序：先恢复 PostgreSQL 和中心身份 → 启动 tcenter（自动执行迁移）→ 启动
中继包 → 恢复网关配置与身份 → 启动网关 → 客户端重新入网。状态迁移失败时中心会
fail-closed 退出，不要跳过备份直接重试。

## E2E 安全约束

E2E 脚本会创建 TUN/netns/nft 规则、修改 `ip_forward` 并监听测试端口。只能在一次性
测试主机或隔离环境运行：

- 禁止对线上中心或生产网关执行。
- 测试凭据只通过环境变量传入，不要写入仓库或日志。
- 结束后删除测试数据库/角色、TUN、路由、nft 表和临时目录。
- 运行前后比对 DNS 与宿主机监听快照。
