# Overlay E2E

[English](README.md) | [简体中文](README.zh-CN.md)

这些脚本验证 tcenter + trelay + overlay PoC 的数据/控制面，包含 root、netns、
TUN、nftables、路由和 Postgres 操作。**只能在一次性测试主机/隔离环境运行，
禁止对线上注册中心（例如 152.32.234.225）或生产网关执行。**

> 例外记录：2026-10-26 的 Phase B/C 验证在明确授权下于线上中心主机完成了本轮验收
> （主多站点场景 113 项 PASS，含隔离 Postgres tcenter 重启；B-2 同址冲突 32 项
> PASS）。相关运行均使用独立 bridge/netns 与唯一端口；需要持久化的运行使用隔离
> DB/role 并在运行后删除。所有运行前后均比对生产监听与 DNS 快照；详见
> `evidence/README.md`。该次授权不放宽上述规则，后续仍需一次性主机或新的明确例外。

## 当前契约

- 管理 API：`GET/PUT /v1/networks/{network}/access-grants`，请求/响应字段
  `access_grants`；旧 `/targets` 返回 404。
- capability：`access-grant-real-v1`；中心配置键
  `overlay.access_grant_real_access`。
- helper 协议 1.2、journal v3（`access_grant_routes`）；engine 控制通道 1.1；
  client-driver ready JSON 使用 `access_grants`。
- 中心 state v3 由 Goose 0022 从 v2 迁移；测试不得使用线上中心或生产 DB。

## 前提

- Linux root，`iproute2`、nftables、python3；真实中心 E2E 还需要 Postgres 与
  `PSQL`/`coreutils`。
- 脚本会创建专用 TUN/veth/netns/nft 表并在退出时清理；不得有同名资源。
- 任何已有 tgateway/生产服务都不应被停止/修改。
- 真实中心脚本使用环境变量传参，测试凭据不要写入仓库或脚本文件。

## 脚本

| 脚本 | 内容 |
| --- | --- |
| `center-e2e.sh` | PoC 中心：join/租约/撤销 |
| `center-rehydrate-e2e.sh` | PoC 中心文件快照重启/rehydrate |
| `netns-e2e.sh` | 静态 netns 回归 |
| `two-region-e2e.sh` | 双区域重叠 LAN |
| `member-removal-e2e.sh` | 真实中心成员/用户/设备回收 |
| `real-center-e2e.sh` | 真实 tcenter + Postgres + 可选真实 trelay：访问授权同步与粗粒度目的门禁、租约/rejoin、重启、撤销、relay 故障切换、网关 Node 存活 |
| `gateway-e2e.sh` | 生产 `tgateway` + 真实 tcenter + 2×trelay + 2 个主要生产 engine 客户端 + 1 个重复会话客户端 + 3 个特权 net-helper：TCP/UDP/ICMP、按用户签名的会话授权、登出/切换账号后 PeerID 稳定、顶号处理、默认拒绝、relay 故障切换、租约 rejoin、网关/engine/helper 重启、helper 退出清理 |
| `multi-site-e2e.sh` | 隔离多站点 Phase B/C/E：tcenter（内存，或 `STORE_DSN` 时隔离 Postgres + tcenter 重启恢复）+ 1×trelay + 3×tgateway + 3×LAN + engine/net-helper 客户端；每个网关首次生成配置时单独创建一次性邀请；真实/虚拟访问授权、按用户会话授权默认拒绝、LAN 双向真实源地址、MTU/MSS、fail-closed、gateway/relay/tcenter 重启、gateway 租约到期与重新注册、net-helper 崩溃后的 journal/capture 恢复、伪造源拒绝、relay 吞吐/延迟基线、客户端断开清理、DNS 不变与宿主机清理 |
| `same-address-e2e.sh` | B-2 同址冲突：两个站点共享真实前缀和同一个 `/32`；中心分配不同虚拟前缀，客户端两个访问授权均使用 virtual，不安装 real `/32`，验证 ICMP/TCP/UDP、按用户会话授权默认拒绝、DNS 不变与清理 |
| `multi-site-conflict-e2e.sh` | E2E-D：三站点隔离拓扑，site1/site3 共享 `192.168.121.0/24`、site2 为 `192.168.122.0/24`；验证中心冲突组/虚拟前缀主机位、virtual/virtual 与 real/virtual 混合互访、源/目的 nft prefix NAT、目标端可见性、安全边界、tporter 冲突访问授权、撤销后回到 real、DNS 与宿主机清理 |
| `phase-d-nat-spike.sh` | D0 阻塞门禁：隔离 netns/TUN 中验证内核 nft prefix SNAT/DNAT（TCP/UDP/ICMP、checksum、conntrack、主机偏移、MSS、并发、2 MiB、DF/分片、ICMP error），并断言宿主机路由/nft 不变 |

`phase-d-nat-spike.sh` 只应在一次性 Linux root 环境运行；除专用 bridge/netns/
TUN 和专用 nft 表外不修改宿主机。`TUN_MTU` 可覆盖（默认 1400），`KEEP_LOGS=1`
保留 `/tmp/tp-phase-d0.*` 现场。2026-10-26 在 Ubuntu 24.04 / Linux
`6.8.0-147-generic` / nftables `1.0.9` 上 29 项 PASS，结论为采用内核
nft prefix NAT；同日又在一次性 CentOS Stream 9 aarch64 VM（Linux
`5.14.0-754.el9.aarch64`、nftables `1.0.9`）复验 D0 29/29、多站点 E2E
123/123、Postgres E2E 139/139 和冲突 E2E 97/97。生产目标 x86_64
`5.14.0-742.el9.x86_64` 的部署验收仍需在该宿主执行，见
`evidence/README.md`。


`multi-site-e2e.sh` 设置 `STORE_DSN` 时使用隔离 Postgres，并默认执行 tcenter
重启恢复（稳定 PeerID、overlay state restore、gateway/client 重新同步）；
`RUN_CENTER_RESTART=0/1` 可显式覆盖。每个网关在首次生成配置时通过
`POST /v1/networks/{network}/gateway-invites` 单独创建 30 分钟、单次兑换的
入网邀请；兑换后邀请立即失效，已入网网关重启时凭 known_peers 重新注册，
配置中保留的旧邀请会被忽略。中心限制每网络 20 个待兑换邀请、每用户每分钟
10 次创建，因此脚本按网关懒创建，不共享邀请。`RUN_FAILURE=1`（默认）执行 gateway 租约 6 秒到期、
站点移除/虚拟前缀释放/访问授权保留不可用/revision bump、gateway 与 relay 重启以及
net-helper SIGKILL 后的恢复检查；`RUN_RELAY_RESTART` 可单独关闭 relay 重启。
冻结的 gateway 进程会保留 relayed 站点流，因此该场景以中心租约为存活兜底：先断言
数据立即 fail-closed，再验证租约到期后的站点/路由清理和恢复；对端立即撤销站点流
在正常停止场景验证。结束时客户端通过 `SIGTERM` 正常退出，并断言 TUN、访问授权
路由、conduit 和 helper journal 均被清理、helper 保持 inactive。测试结束后必须
删除测试 DB/role 与 staging。两个脚本都会断言客户端/宿主机 resolver 文件逐字节
不变，且无 overlay nameserver/search 或默认路由。
脚本头注释列出全部环境变量；测试凭据只通过环境变量传入，不要写入仓库或日志。
2026-10-26 在一次性 Multipass Ubuntu 24.04 / Linux `6.8.0-147-generic` VM 上
121 项 PASS、0 FAIL；追加 relay 吞吐/延迟基线（2 MiB TCP 323 ms、约
51.94 Mbit/s，ICMP RTT 2.190 ms）和客户端正常断开清理断言后重跑为
123 项 PASS、0 FAIL；日志见 `evidence/multi-site-e2e-phase-e-2026-10-26.log`
与 `evidence/multi-site-e2e-phase-e-2026-10-26-rerun.log`。

`multi-site-conflict-e2e.sh` 需要 root、Linux 内核 ≥ 5.8（prefix NAT）、
`iproute2`、nftables 和 python3；必需环境变量 `TP_CENTER_PASS` 以及
`TCENTER_BIN`、`TRELAY_BIN`、`TGATEWAY_BIN`、`CLIENT_BIN`、`NETHELPER_BIN`
（arm64 主机需用 `GOOS=linux GOARCH=arm64` 重新构建）。脚本使用专用
bridge/netns/TUN/nft 和唯一端口，内存中心不接触生产 DB；退出时删除全部测试
资源并比对生产监听、DNS 快照。`KEEP_LOGS=1` 保留 `/tmp/tp-conflict-e2e.*`
现场，排障后必须手工清理。成功标志为 `MULTI_SITE_CONFLICT_E2E_OK`。
2026-10-26 在一次性 Multipass Ubuntu 24.04 / Linux `6.8.0-147-generic` /
nftables `1.0.9` VM 上 97 项 PASS、0 FAIL；Phase E 变更后在同类 VM 上重跑
仍为 97 项 PASS、0 FAIL，结果见 `evidence/README.md`。
新建/重配站点时 gateway 可能收到尚未应用站点快照的对端流，脚本允许
`inbound_unknown_site` 出现，但要求所有已知站点入站流已建立且该计数在收敛后
不再增长。

`real-center-e2e.sh` 的 `BIN`/`TCENTER_BIN` 指向从当前仓库构建的 Linux 二进制；
可选 `TRELAY_BIN`、`STORE_DSN`、`RELAY_COUNT` 等见脚本头注释。凭据通过环境变量
传入（如 `TP_CENTER_PASS`），不要提交。脚本会等到注册中心 TTL 之后（默认
`REGISTRY_TTL=60` 秒，可覆盖）确认 overlay 网关仍通过 `gateway_sync` 保活，
不会被 `/v1/networks/{id}/nodes` 摘除。

`gateway-e2e.sh` 需要 `TGATEWAY_BIN`（生产网关）、`TCENTER_BIN`、`TRELAY_BIN`、
`CLIENT_BIN`（`make client-driver` 构建的生产 engine 无头客户端）和
`NETHELPER_BIN`（`make nethelper`）。客户端 TUN 由 helper 在隔离 netns 内创建，
engine 只通过 token/UDS 认证的 packet conduit 收发 IPv4 包。默认使用内存 center；
设置 `STORE_DSN` 可使用隔离 Postgres。脚本会临时修改 `ip_forward`、创建
TUN/netns/nft，退出时恢复；`DEBUG_HOLD=1` 可保留现场用于排障（之后必须手工清理）。
它要求 Linux root 与一次性 netns，不会接触线上中心。

脚本覆盖：两个客户端各自获得独立 VIP、ICMP/UDP DNS/TCP HTTPS、访问授权
按用户签名的会话授权与协议/端口、登出/切换账号后 PeerID 稳定、
同账号重复登录会顶掉旧会话、默认拒绝、两个 relay 的预留与故障切换、网关优雅重启/
SIGKILL（journal 恢复）、engine 优雅重启后使用已保存凭据 unlock、冻结客户端越过
overlay lease TTL 后自动 re-join、net-helper SIGKILL 后 engine 重建 capture、
客户端正常退出后两个 helper 都删除 TUN/路由/journal。设置 `STORE_DSN` 时还会
强制把待兑换邀请的 `expires_at` 改为过去并断言兑换返回 `token_expired`；
内存模式跳过该用例。脚本同时断言已兑换邀请重放、已撤销邀请均无法入网，
结束后 API 与 Postgres 中都没有残留邀请；日志只输出邀请 ID，不输出明文。

UDP 用例访问 `DNS_REAL`（默认 `192.168.31.1:53`），该地址必须落在
`REAL_PREFIX` 内且能从测试主机收到 DNS 响应；两个 relay 默认端口
`47031`/`47032`。

执行前构建：

```bash
make build-all
make gateway
make client-driver
make nethelper
make overlay-poc
go build -o bin/overlay-center-poc ./center/cmd/overlay-center-poc
```

PoC 脚本需要 `BIN`（`bin/overlay-gateway-poc`）和 `CENTER_BIN`
（`bin/overlay-center-poc`）。`make overlay-poc` 只构建网关 PoC，中心 PoC 需单独
`go build`。

生产 overlay 网关在 `gateway/`（`make gateway`）；`make client-driver` 构建
`test/overlay/client-driver`，直接驱动生产 `porter/engine`（enroll/unlock、
join/sync/heartbeat、relay-only 数据流、内置 Linux TUN），仅用于隔离 E2E。
Electron 客户端后续通过 privileged net-helper 接管 TUN，不走内置 capture。
