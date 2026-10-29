# 升级与回滚

[English](upgrade.md) | [简体中文](upgrade.zh-CN.md)

## 兼容原则

teleporter 是**硬切**升级：中心、控制台、网关、engine 和 helper 必须使用同一版本，
不支持滚动升级或混合版本。旧协议、旧状态和旧配置会被明确拒绝，不会静默降级。

主要原因：

- libp2p 协议 ID 固定为 `1.0.0`，没有版本协商；
- helper 控制协议只接受 `1.2`，engine 控制只接受 `1.1`；
- 中心 overlay state 只接受 v4；
- 配置使用严格 YAML，旧键会导致启动失败；
- helper journal v3 与旧 `target_routes` 不兼容。
- 客户端到网关的 Overlay 数据帧 v1 原地重定义（会话标签和认证帧）；没有 v2，
  也不做双解析；
- 删除 `CODE_DEVICE_CONFLICT`，新增 `CODE_SESSION_SUPERSEDED`；
- 不提供旧 `identity.bin` 格式或 ACL 状态的迁移。

## 升级前

1. **停止所有旧组件**：中心、控制台、所有网关、所有客户端/helper。不能只停一部分。
2. 备份：
   - PostgreSQL：`pg_dump -Fc`，至少包含 `teleporter_overlay_state`、用户/网络/设备、
     邀请和审计；
   - 中心包 `data/tcenter/`、`certs/`、compose/config；
   - 每个网关的 `identity_key`、`state_cache`、`<state_cache>.datapath`、配置和
     systemd/sysctl 单元；
   - 每个中继包的 `data/trelay/`、生成的 `trelay.yaml`、compose/config 和身份；
   - 客户端 `identity.bin` 和设置（保留同一 PeerID 必须保留该私钥；它不会上传中心）。
3. 记录当前版本、PeerID、网络/网关/访问授权数量和审计链状态。
4. 准备回滚所需的旧二进制和旧配置。

## 升级顺序

1. **tcenter + PostgreSQL**
   - 部署新二进制/镜像；
   - 启动时 Goose 自动执行迁移（包括 `0022_overlay_access_grants` 和 `0024_overlay_network_access_grants`）；
   - 确认 `/v1/healthz`、`/v1/networks`、访问授权数量和审计链正常；
   - 迁移失败或 state 非 v4 时中心 fail-closed 退出，不要跳过备份重试。
2. **控制台**
   - 部署与 tcenter 同版本的 `center/console/dist`；
   - 版本不一致时 UI 会显示横幅。
3. **trelay（中继主机）**
   - 把中继包升级到同一版本，并保留 `data/trelay/` 以维持 PeerID；
   - 把 `TCENTER_MULTIADDR` 指向升级后的中心并重启中继；
   - 确认向中心注册并出现在 relay 列表。
4. **tgateway**
   - 逐台停止、备份、替换二进制和配置、启动；
   - 确认 `readyz`、relay 预留、真实/虚拟前缀和访问授权同步；
   - 启用 `site_mesh` 的网关先复核内核/nft 预检。
5. **客户端与 helper**
   - 一起升级 engine 和 net-helper；旧 helper 不能读取 v3 journal；
   - Windows 上 NSIS 更新会自动停止/替换/重启 LocalSystem 服务；MSI 不替换服务，
     由应用通过 hello 版本探测 + UAC 重新安装。手动替换时先
     `sc.exe stop tporter-net-helper`，再以管理员运行
     `tporter-net-helper.exe install-service`；
   - 确认客户端重新入网、VIP/路由正确、真实/虚拟访问符合预期。

## 迁移与配置变化

- overlay 状态为 v4（Goose `0024`）。访问授权改为网络级，不再保存
  `allowed_user_ids`，`0024` 会删除该字段。该迁移不可逆，回滚请恢复升级前备份，
  不要依赖 Goose Down。基础设备迁移 `0018_proxy_mode.sql` 现在定义
  `(user_id, peer_id)`；已有开发/测试数据库必须重建。包含 ACL 字段的旧 overlay
  快照会被严格解码拒绝，不提供转换器。
- 会话和 16 字节会话标签只存在内存中，中心重启不会持久化；客户端用旧标签心跳
  认领，绑定丢失时重新 Join。
- 不迁移旧设备凭据和旧 `identity.bin` 格式。没有保存设备私钥的客户端按新身份
  enroll；刷新凭据保留私钥，因此 PeerID 不变。
- 网关 cache：version 2；当前启动不读取它，升级时保留用于诊断即可。
- helper journal：version 3；旧 v1/v2 仅用于清理，不能作为新 helper 的恢复来源。
- 配置键：`overlay.target_real_access` → `overlay.access_grant_real_access`；
  tgateway 的 `proxy*`/`egress_cidrs` 等已移除；trelay 本地 region/配额已移到中心。
- `/v1/networks/{network}/targets` 和旧 `{"targets":...}` 请求体不再兼容。
- 旧 `teleporter_tokens` 已由迁移 `0021` 删除；每个网关需要单独的一次性邀请。

## 回滚

回滚同样要求停止所有新组件：

1. 停止新中心、控制台、网关、relay 和客户端。
2. 恢复升级前的 PostgreSQL 备份。不要依赖从 `0024` 执行 Goose Down：v4 已删除
   按授权的用户列表，down 迁移会主动失败。
3. 恢复升级前的中心/中继配置、中心/中继/网关身份、gateway cache/journal。
4. 启动旧二进制、旧控制台和旧中继包。
5. 旧 helper 不能读取 v3 journal；必须清理新 helper 的资源或恢复升级前备份。
6. 验证注册、VIP、relay、会话授权、审计和客户端访问。

不要只回滚部分组件；旧中心/旧网关/旧客户端与新协议不兼容。

## 离线包升级

中心和中继现在使用独立包。在构建主机生成两个包，分别传输到目标主机，
先升级中心：

```bash
# 构建主机
make center-pkg relay-pkg

# 中心主机：保留 data/tcenter/、certs/、.env 和人工配置
tar xzf teleporter-center-<version>.tar.gz
cd teleporter-center-<version>
FORCE_LOAD=1 ./up.sh     # 同版本 tag；新 tag 可省略 FORCE_LOAD

# 中继主机：保留 data/trelay/，并复制 relay-bootstrap.env
tar xzf teleporter-relay-<version>.tar.gz
cd teleporter-relay-<version>
TRELAY_ANNOUNCE_ADDR=/ip4/<relay-public-ip>/udp/4002/quic-v1 \
  FORCE_LOAD=1 ./up.sh
```

中心包复用 `teleporter_pgdata`/`teleporter_redisdata`，并在启动 tcenter 前移除
旧的本地 trelay 容器。切换后不要从旧 combined 包目录执行命令：它使用同一
Compose 项目名，可能停止或重建新的中心。除非确定要删除全部数据，不要执行
`docker compose down -v`。

网关使用新 `tgateway-<version>-linux-<arch>.tar.gz` 重新执行 `install.sh`，保留
`identity_key` 和配置。

## 升级后检查

- [ ] `/v1/healthz` 正常，`overlay` 计数符合预期。
- [ ] 控制台可登录，版本横幅不显示不一致。
- [ ] 每个网关 `readyz` 为 200，relay 预留存在。
- [ ] 中继已在中心控制台注册，announce 地址符合预期。
- [ ] 访问授权数量不归零，真实/虚拟推荐地址合理。
- [ ] 客户端重新入网，VIP/路由正确，真实目标无异常回退。
- [ ] `tcenter audit verify` 通过。
- [ ] 旧配置键/旧协议没有出现在日志中。
