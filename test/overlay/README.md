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
| `real-center-e2e.sh` | 真实 tcenter + Postgres + 可选真实 trelay：ACL 时间窗、租约/rejoin、重启、撤销、relay 故障切换、网关 Node 存活 |

`real-center-e2e.sh` 的 `BIN`/`TCENTER_BIN` 指向从当前仓库构建的 Linux 二进制；
可选 `TRELAY_BIN`、`STORE_DSN`、`RELAY_COUNT` 等见脚本头注释。凭据通过环境变量
传入（如 `TP_CENTER_PASS`），不要提交。脚本会等到注册中心 TTL 之后（默认
`REGISTRY_TTL=60` 秒，可覆盖）确认 overlay 网关仍通过 `gateway_sync` 保活，
不会被 `/v1/networks/{id}/nodes` 摘除。

执行前构建：

```bash
make build-all
make overlay-poc
```

注意：主分支已移除生产 overlay 网关/客户端；脚本只验证 PoC 数据面。
