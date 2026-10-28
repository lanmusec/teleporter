# 测试

[English](testing.md) | [简体中文](testing.zh-CN.md)

## 分层

| 层 | 命令 | 说明 |
| --- | --- | --- |
| Go 单元/集成 | `make test` | `go test ./...`；部分包使用内存 store |
| PostgreSQL | `TELEPORTER_TEST_PG_DSN=... go test ./...` | 迁移、并发、恢复；必须使用一次性数据库 |
| 静态检查 | `make vet`、`make check-layout` | vet 与导入边界 |
| 控制台 | `cd center/console && npm ci && npm test && npm run build` | Vitest + 类型检查 + 构建 |
| Electron | `cd porter/ui && npm ci && npm test && npm run typecheck && npm run build` | UI/主进程测试 |
| 隔离 E2E | `test/overlay/*.sh` | Linux root、TUN/netns/nft/路由；仅在一次性环境 |
| macOS 冒烟 | `test/platform/macos-smoke.sh` | 特权 utun helper |

## PostgreSQL 测试

```bash
TELEPORTER_TEST_PG_DSN='postgres://user:pass@127.0.0.1:5432/teleporter_test?sslmode=disable' \
  go test ./... -count=1
```

- 使用临时数据库/角色，不要把生产 DSN 写入仓库或 shell 历史。
- PostgreSQL 测试会对固定表执行 `TRUNCATE`；绝不能指向生产数据库。
- 测试结束后删除测试数据库/角色。
- 迁移测试会执行 Goose Up/Down；不要把测试库指向已有生产数据。

## 控制台与 UI

```bash
cd center/console
npm ci
npm test
npm run typecheck
npm run build

cd porter/ui
npm ci
npm test
npm run typecheck
npm run build
```

UI 平台测试如不需要弹出提权，可设置 `TPORTER_DISABLE_HELPER=1`；引擎仍会入网并展示
路由，但 capture 关闭。已有外部 helper 时可用
`TPORTER_NETHELPER_ENDPOINT`/`TPORTER_NETHELPER_TOKEN_FILE` 复用。

## 隔离 E2E

### 前提

- Linux root；`iproute2`、nftables、python3。
- `/dev/net/tun`；允许创建 netns/veth/TUN/nft 和修改 `ip_forward`。
- 真实中心脚本需要 PostgreSQL。
- 通过环境变量提供测试凭据和二进制路径；不要把凭据写入仓库。
- 脚本使用专用 TUN/netns/nft 表和唯一端口，退出时清理。
- 运行前后对比 DNS 与宿主机监听快照。

### 构建

```bash
make build-all
make gateway
make client-driver
make nethelper
make overlay-poc
go build -o bin/overlay-center-poc ./center/cmd/overlay-center-poc
```

PoC 脚本还需要 `BIN`（overlay-gateway-poc）和 `CENTER_BIN`
（overlay-center-poc）；`make overlay-poc` 只构建网关 PoC，中心 PoC 需要单独
`go build`。

### 脚本

| 脚本 | 内容 |
| --- | --- |
| `center-e2e.sh` | PoC 中心：join/租约/撤销 |
| `center-rehydrate-e2e.sh` | PoC 文件快照重启/rehydrate |
| `netns-e2e.sh` | 静态 netns 回归 |
| `two-region-e2e.sh` | 双区域重叠 LAN |
| `member-removal-e2e.sh` | 成员/用户/设备回收 |
| `real-center-e2e.sh` | 真实 tcenter + PostgreSQL + 可选 trelay：访问授权、租约/rejoin、重启、撤销、relay 切换 |
| `gateway-e2e.sh` | 生产 `tgateway` + 真实 tcenter + 2×trelay + 2 个主要生产 engine 客户端 + 1 个重复会话客户端 + 3 个特权 net-helper：TCP/UDP/ICMP、按用户签名的会话授权、登出/切换账号后 PeerID 稳定、顶号处理、默认拒绝、relay 故障切换、租约 rejoin、网关/engine/helper 重启、helper 退出清理 |
| `multi-site-e2e.sh` | 多站点：3×tgateway + 3×LAN、真实/虚拟访问、站点互访、重启、租约、helper 崩溃恢复、清理 |
| `same-address-e2e.sh` | 两个站点共享真实前缀和同一 `/32`，全部使用虚拟地址 |
| `multi-site-conflict-e2e.sh` | 三站点冲突拓扑、virtual/virtual 与 real/virtual 互访、prefix NAT、撤销与清理 |
| `phase-d-nat-spike.sh` | nft prefix NAT 门禁：TCP/UDP/ICMP、checksum、conntrack、MSS、分片/DF、并发 |

`multi-site-conflict-e2e.sh` 和 `phase-d-nat-spike.sh` 在仓库中不是可执行位，
用 `bash <script>` 运行。PoC 脚本需要 `BIN`/`CENTER_BIN`；真实中心脚本需要
`BIN`、`TCENTER_BIN` 和 `TP_CENTER_PASS`。

### 常用环境变量

具体变量以各脚本头部注释为准。常见变量：

- `TCENTER_BIN`、`TRELAY_BIN`、`TGATEWAY_BIN`、`CLIENT_BIN`、`NETHELPER_BIN`
- `BIN`（PoC 网关 `overlay-gateway-poc` 的路径；`gateway-e2e.sh` 在未设置 `CLIENT_BIN` 时也用它回退）
- `STORE_DSN`（隔离 PostgreSQL）
- `TP_CENTER_PASS`（测试中心管理员密码）
- `RELAY_COUNT`、`RUN_CENTER_RESTART`、`RUN_FAILURE`、`RUN_RELAY_RESTART`
- `KEEP_LOGS=1`（保留 `/tmp` 现场，排障后必须手工清理）
- `DEBUG_HOLD=1`（保留现场，之后必须手工清理）

### 安全约束

E2E 会创建 TUN、netns、veth、nft 表和路由，并修改 `ip_forward`。

- **只能在一次性测试主机或隔离环境运行**；禁止对线上中心、生产网关或共享主机执行。
- 不要停止/修改已有 tgateway、VPN、容器或无关服务。
- 测试凭据只通过环境变量传入；日志中不要输出明文邀请/密码。
- 结束后删除测试数据库/角色、TUN、路由、nft 表、进程和临时目录。
- 真实主机验收必须单独授权，不能把测试脚本当作日常运维工具。

更多脚本说明、现场清理和验收记录见
[`../../test/overlay/README.zh-CN.md`](../../test/overlay/README.zh-CN.md)。

## 平台冒烟

macOS：

```bash
test/platform/macos-smoke.sh
```

需要真实测试中心和特权授权；验证 utun 创建、VIP/路由、默认路由不变、ICMP/HTTPS/
UDP DNS 和退出清理。主要环境变量为 `CENTER`、`TP_CENTER_PASS`、`DRIVER_BIN`、
`HELPER_BIN`；脚本还依赖 `openssl`、`curl`、`ping`、`route`、`ifconfig` 和 sudo。

Windows：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File test/platform/windows-smoke.ps1
```

需要在一次性 Windows 10/11 主机上以管理员终端运行，并先执行
`porter\build-windows.ps1`，使 `bin\tporter-net-helper.exe` 旁有经过校验的
`wintun.dll`/`wintun.json`。脚本会安装隔离的 LocalSystem 服务
（`tporter-smoke-*`）、启动真实 Wintun capture、强杀服务验证 journal 恢复、验证
重启后的服务，并卸载服务与 ProgramData 目录。该冒烟不需要中心；不要在存在生产
tporter 服务或 `tporter0`/`tpsmoke` 适配器的主机上运行。
