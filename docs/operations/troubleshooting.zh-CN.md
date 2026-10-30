# 故障排查

[English](troubleshooting.md) | [简体中文](troubleshooting.zh-CN.md)

排查时先确认版本一致，再按“中心 → 中继 → 网关 → 客户端/helper”的顺序检查。
中心、中继、网关、客户端和 helper 是硬切契约，混合版本会表现为注册失败、
协议不匹配或数据面不可用。

## 快速检查

```bash
# 中心版本、PeerID、overlay 计数（8090 不对主机暴露）
docker compose exec -T tcenter wget -qO- http://127.0.0.1:8090/v1/healthz | jq

# 网关健康与状态
curl -s http://127.0.0.1:9103/healthz
curl -s http://127.0.0.1:9103/readyz
curl -s http://127.0.0.1:9103/status | jq

# 网关指标
curl -s http://127.0.0.1:9102/metrics | grep tgateway_

# 中心包日志（中心主机）
docker compose logs -f tcenter console

# 中继包日志（中继主机）
docker compose logs -f trelay

# systemd 部署
journalctl -u tcenter -u trelay -u tgateway -f

# 客户端日志（macOS/Linux）
tail -f "<userData>/app.log"
# macOS helper 日志；Linux 的 helper 输出在 app.log
tail -f "<userData>/nethelper.log"
```

## 客户端无法入网

| 现象 | 检查 |
| --- | --- |
| 登录失败 | 用户名/密码；账号是否禁用；`invalid_credentials` 不区分账号是否存在 |
| 登录后立即掉线 | 会话存储是否可用；`session_backend: redis` 时 Redis 是否可达 |
| 加入网络失败 | 客户端是否能访问 tcenter 的 UDP 4001；`tcenter_endpoints` 是否包含 `/p2p/<peer-id>` |
| 没有 VIP/路由 | 用户是否是网络成员；设备是否被吊销；租约是否过期 |
| 反复 re-join | 客户端与中心时间是否偏差过大；网络策略/成员是否被移除 |
| 提示协议不匹配 | engine/helper/中心版本是否一致；helper 只接受协议 1.2，engine 控制只接受 1.1 |

客户端只会在授权范围内安装路由；没有可用授权时“没有路由”是正常结果。

## 中继未注册

1. 确认中心已运行，`GET /v1/healthz` 返回 `peer_id`。
2. 检查 `TCENTER_MULTIADDR` 是否包含正确的 `/p2p/<center-peer-id>` 和可达的中心
   地址（不能是 `0.0.0.0` 或 Docker 服务名）。
3. 确认中继主机能访问中心 UDP 4001，且 `TRELAY_ANNOUNCE_ADDR` 是公网地址，
   不是 Docker bridge 或 loopback 地址。
4. 查看 `docker compose logs -f trelay` 是否出现
   `relay config adopted from tcenter` 和 `trelay relay service ready`。
5. 确认中心控制台“中继”页列出该中继。
6. 中心和中继包版本不一致时升级两者；registry 协议是硬切。

中心不可达时中继会持续重试注册，但在采用中心策略前不提供 relay 数据面。

## 网关不在线

1. 确认网关能访问 tcenter UDP 4001 和 trelay UDP 4002。
2. 检查 `tcenter_endpoints` 是否带 `/p2p/<center-peer-id>`。
3. 首次入网必须有未兑换且未过期的网络邀请；已兑换邀请不能复用。
4. 已入网网关重启应凭 `known_peers` 注册；如果中心删除了节点，需要新邀请。
5. 查看网关日志中的注册/同步错误和 `last_seen`。
6. 中心 `/v1/networks/{network}/nodes` 显示的是已注册节点；`/pending` 是已兑换但
   没有活动节点记录的 PeerID。

网关租约默认 90 秒；超过租约未注册/同步会被中心移除，访问授权标记不可用，恢复后
重新注册。虚拟前缀可能变化，以中心下发为准。

## 有注册但没有数据

- 检查中继：trelay 是否注册成功、网关是否有 relay 预留、客户端是否拿到候选 relay。
- 检查数据路径：启用直连且打洞成功时应看到 DCUtR 直连流；直连不可用或开启
  relay-only 时，客户端/网关数据流应带 `/p2p-circuit`。
- 检查访问授权：目标是否 `enabled`、设备对应用户是否为该网络的已加入成员、
  协议/端口是否匹配。
- 网关校验的是按用户签名的授权；检查
  `tgateway_session_auth_total{result="invalid"}` 和
  `tgateway_drops_total{reason=...}`。nftables 表只是粗粒度门禁。
- 检查 MTU：默认 1350，IPv4 分片不支持；大包依赖 DF/PMTUD。
- 多站点互访还要求 `site_mesh.enabled: true`、对端站点在线，并且 LAN 主机有回程
  路由（默认网关指向本端网关，或路由器有静态路由）。

## 会话被顶号、授权过期或时钟偏差

- **应用提示会话已被替换**：同一 PeerID 再次登录（例如另一个应用实例，或在第二
  个实例登录同一账号）。后登录者胜出；旧客户端停止且不自动 rejoin。关闭另一个
  实例后重新登录。
- **约 1–5 分钟后流量停止**：中心不可达导致授权过期，或续期失败。检查中心健康、
  `overlay.renew_interval` 和网关
  `tgateway_session_auth_total{result="expired"}`。
- **授权签名或时间窗错误**：客户端、网关和中心时钟必须相差不超过 60 秒；启用
  NTP。`issued_at` 超前超过 60 秒或 `expires_at` 已过去都会被拒绝。
- **`session_superseded`**：不可重试；用户需重新登录以获得新的会话标签。

## 真实地址回退为虚拟地址

客户端界面会显示“已回退虚拟”及 helper 给出的原因。常见原因：

| 原因 | 含义 | 处理 |
| --- | --- | --- |
| `duplicate_real` | 该设备可访问的目标中有重复真实 `/32` | 正常行为；同址目标必须用虚拟地址 |
| `local_route_conflict` | 本机已有非默认路由或接口地址覆盖该目标 | 检查 VPN/容器/虚拟机/残留路由；确认是否应让 overlay 使用虚拟地址 |
| `real_address_unavailable` | 中心没有提供真实地址 | 检查 `overlay.access_grant_real_access` 和网关推荐模式 |
| `virtual_route_conflict` | 虚拟前缀与本机资源冲突，状态为不可用 | 检查虚拟前缀是否与本地网段重叠 |
| `capture_unsupported` / `capture_disabled` | 无头/无 capture 路径不支持真实路由 | 使用虚拟地址或启用 helper capture |

排查本机路由：

```bash
# macOS
route -n get 192.168.31.9
netstat -rn -f inet | grep 192.168.31

# Linux
ip route show match 192.168.31.9/32
ip -4 addr show
```

默认路由和 helper 自己的 TUN/utun 路由不算冲突；其他匹配路由都视为冲突。helper
不会持续监控路由表；处理后重新连接/重建 capture 才会重新评估。

## helper 无法启动或 capture 不可用

- 配置 helper 时，engine 会在 join 中心之前预检 helper（拨号、`hello` 协议 1.2、
  `access-grant-routes-v1`）。失败返回 `helper_unavailable`，不会消耗 join；helper
  不可用期间客户端不会自动重试。请在设置页启动/修复 helper，就绪后 engine 会重启并
  自动重连。未配置 helper socket 的 engine（无头或内置 capture）跳过该预检。
- Linux 通过 `pkexec`、macOS 通过 `osascript`、Windows 通过 UAC 提权；取消授权会导致
  helper 未启动/未安装。Windows 上 NSIS 安装包在安装时注册服务，MSI 在首次使用时
  安装/修复服务。
- token 文件内容至少 16 字节；Unix 上权限必须 0600，且不要放在 root-only journal
  目录内。Windows 的边界是管道 DACL，不是 token。
- 当前控制握手不校验 token，实际认证依赖 Unix socket 权限/UID 或 Windows 管道 DACL；
  确认 engine 以授权 UID/SID 运行，且权限/DACL 正确。
- 控制/数据 socket 目录必须归授权 UID 所有；journal 目录保持 root-only。
- Unix socket 路径过长时 engine 会使用临时回退路径；检查日志中的实际路径。
- `TPORTER_DISABLE_HELPER=1` 会让 UI/平台测试跳过提权，但 capture 保持关闭。
- 如果已有外部 helper，设置 `TPORTER_NETHELPER_ENDPOINT` 和
  `TPORTER_NETHELPER_TOKEN_FILE` 复用，避免启动第二个 helper。
- helper 被 SIGKILL 后，engine 会保留 overlay 会话并重建 capture；journal 只清理
  仍带 journal VIP 的自身 TUN。异常清理可先停客户端，再检查 `/var/lib/tporter-nethelper-*`
  和系统 TUN/路由。
- Windows：检查 `Get-Service tporter-net-helper`、镜像路径
  （`sc.exe qc tporter-net-helper`）和
  `%ProgramData%\tporter\net-helper\nethelper.log`。UI 显示 helper 未就绪时，在
  设置页点击“启动 / 修复 helper”，会请求 UAC 并把当前用户 SID 加入管道 DACL。
  服务重启时会从 journal 恢复残留 Wintun 适配器/路由。服务不会修改 Windows 防火墙；
  Wintun 适配器流量仍受防火墙规则影响。卸载 MSI 会保留服务与 ProgramData 目录：
  以管理员运行 `tporter-net-helper.exe uninstall-service` 并删除该目录。

## 控制台问题

- **登录后写操作 403 `origin_mismatch`**：控制台与 `/v1` 不同源，或 nginx 改写了
  Host；保证同源并保留浏览器 Host。
- **登录成功但立刻 401**：`admin_cookie_secure: true` 但通过 HTTP 访问，浏览器不会
  发送 Secure Cookie；改用 HTTPS 或临时关闭该选项（仅限本地测试）。
- **多实例随机掉线**：使用 Redis 会话后端并让所有实例共享同一 Redis/PostgreSQL；
  Redis 不可用时认证 fail-closed。
- **版本横幅**：控制台构建版本与 tcenter 版本不一致；重新构建/部署匹配版本。

## 升级失败

- 中心启动时严格解码 overlay 状态；state 迁移失败会 fail-closed 退出。不要跳过备份
  或强行启动。
- 旧配置键（如 `overlay.target_real_access`、tgateway `proxy*`、trelay 本地
  `region`/`limits.circuit_*`）会导致严格 YAML 解码失败；按示例配置重写。
- helper 只接受协议 1.2；旧 helper/engine 会被明确拒绝，不会静默降级。
- 升级后若中心、网关、客户端版本不一致，先统一版本再排查数据面。

## 清理与恢复

```bash
# 网关清理非正常退出留下的 TUN/nft/路由
sudo tgateway cleanup -c /etc/teleporter/tgateway.yaml

# 审计链校验
tcenter audit verify -c /etc/teleporter/tcenter.yaml

# 管理员恢复（break-glass）
tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin
tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin
```

清理前先确认资源确实属于本组件；不要删除其他 VPN 的 utun/TUN、默认路由或非
teleporter 管理范围的 nft 表。E2E 环境中的测试资源也应在脚本退出后确认清理干净。
