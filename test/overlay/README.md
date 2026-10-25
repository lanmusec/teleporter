# Overlay E2E

这些脚本验证 tcenter + trelay + overlay PoC 的数据/控制面，包含 root、netns、
TUN、nftables、路由和 Postgres 操作。**只能在一次性测试主机/隔离环境运行，
禁止对线上注册中心（例如 152.32.234.225）或生产网关执行。**

## 前提

- Linux root，`iproute2`、nftables、python3；真实中心 E2E 还需要 Postgres 与
  `PSQL`/`coreutils`。
- 脚本会创建专用 TUN/veth/netns/nft 表并在退出时清理；不得有同名资源。
- 任何已有 tgateway/生产服务都不应被停止/修改。
- 真实中心脚本使用环境变量传参，测试凭据不要写入仓库或脚本文件。

## 脚本

| 脚本 | 内容 |
| --- | --- |
| `center-e2e.sh` | PoC 中心：join/ACL/租约/撤销 |
| `center-rehydrate-e2e.sh` | PoC 中心文件快照重启/rehydrate |
| `netns-e2e.sh` | 静态 netns 回归 |
| `two-region-e2e.sh` | 双区域重叠 LAN |
| `member-removal-e2e.sh` | 真实中心成员/用户/设备回收 |
| `real-center-e2e.sh` | 真实 tcenter + Postgres + 可选真实 trelay：target 用户授权/协议端口、租约/rejoin、重启、撤销、relay 故障切换、网关 Node 存活 |
| `gateway-e2e.sh` | 生产 `tgateway` + 真实 tcenter + 2×trelay + 2 个生产 engine 客户端 + 特权 net-helper：TCP/UDP/ICMP、target 用户授权、默认拒绝、relay 故障切换、租约 rejoin、网关/engine/helper 重启、helper 退出清理 |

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

脚本覆盖：两个客户端各自获得独立 VIP、ICMP/UDP DNS/TCP HTTPS、target
用户授权与协议/端口、默认拒绝、两个 relay 的预留与故障切换、网关优雅重启/
SIGKILL（journal 恢复）、engine 优雅重启后使用已保存凭据 unlock、冻结客户端越过
overlay lease TTL 后自动 re-join、net-helper SIGKILL 后 engine 重建 capture、
客户端正常退出后两个 helper 都删除 TUN/路由/journal。

UDP 用例访问 `DNS_REAL`（默认 `192.168.31.1:53`），该地址必须落在
`REAL_PREFIX` 内且能从测试主机收到 DNS 响应；两个 relay 默认端口
`47031`/`47032`。

执行前构建：

```bash
make build-all
make gateway
make client-driver
make nethelper
```

生产 overlay 网关在 `gateway/`（`make gateway`）；`make client-driver` 构建
`test/overlay/client-driver`，直接驱动生产 `porter/engine`（enroll/unlock、
join/sync/heartbeat、relay-only 数据流、内置 Linux TUN），仅用于隔离 E2E。
Electron 客户端后续通过 privileged net-helper 接管 TUN，不走内置 capture。
