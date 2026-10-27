# 命令行参考

[English](cli.md) | [简体中文](cli.zh-CN.md)

仓库构建出以下可执行文件。除特别说明外，所有服务端二进制都通过
`-c/--config` 读取 YAML，没有默认配置文件路径。

| 二进制 | 构建目标 | 用途 |
| --- | --- | --- |
| `tcenter` | `make build` | 控制面：注册、overlay、管理 API、控制台后端 |
| `trelay` | `make build` | Circuit Relay v2 数据面 |
| `tgateway` | `make gateway` | Linux overlay 网关 |
| `tporter-engine` | `make engine` | 客户端 overlay engine（由 Electron 启动） |
| `tporter-net-helper` | `make nethelper-host` | 特权 TUN/utun helper |
| `tporter-client-driver` | `make client-driver` | 仅用于隔离 E2E 的无头客户端 |
| `overlay-gateway-poc` | `make overlay-poc` | Linux overlay PoC，不是生产组件 |
| `overlay-center-poc` | `go build -o bin/overlay-center-poc ./center/cmd/overlay-center-poc` | 宽松认证的 PoC 控制面，仅用于隔离测试，不是生产组件 |

`--version` 输出 `VERSION (commit COMMIT, built DATE)`；`tcenter`、`trelay`、
`tgateway` 使用 Cobra 的 `--version`，没有 `version` 子命令。

## tcenter

```bash
tcenter -c /etc/teleporter/tcenter.yaml
```

| 参数 | 说明 |
| --- | --- |
| `-c, --config` | 必填，YAML 配置文件 |
| `--connect` | 调试：启动后拨号并 ping 指定 multiaddr |

子命令：

```bash
tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin
tcenter admin ensure-admin   -c /etc/teleporter/tcenter.yaml --user admin
tcenter audit verify         -c /etc/teleporter/tcenter.yaml
```

- `admin reset-password`：重置密码（8–72 字节），设置 `must_change_password`。
  未提供 `--password` 时从 stdin 读取一行。Redis 会话后端会撤销所有共享会话；
  memory 后端需重启 tcenter 才能让旧会话失效。
- `admin ensure-admin`：重新启用用户并设为全局管理员，用于 break-glass 恢复。
- `audit verify`：重新计算全局审计哈希链，发现断裂时打印 `BREAK row=... seq=...`
  并以非零状态退出。
- 这些命令都要求 `store.dsn` 指向真实 PostgreSQL；内存存储会被拒绝。

## trelay

```bash
trelay -c /etc/teleporter/trelay.yaml
```

| 参数 | 说明 |
| --- | --- |
| `-c, --config` | 必填 |
| `--connect` | 调试：启动后拨号并 ping |

中继没有本地 region/配额配置；region、预留上限和电路限额由中心
`PUT /v1/relays/config` 下发，重启后生效。

## tgateway

```bash
tgateway -c /etc/teleporter/tgateway.yaml
tgateway -c /etc/teleporter/tgateway.yaml --check
tgateway cleanup -c /etc/teleporter/tgateway.yaml
```

| 参数 | 说明 |
| --- | --- |
| `-c, --config` | 必填 |
| `--check` | 校验配置后输出 `tgateway config ok` 并退出 |
| `--connect` | 调试：启动后拨号并 ping |
| `cleanup` | 清理非正常退出留下的 TUN/nft/路由资源 |

`cleanup` 需要与运行实例相同的配置（尤其是 TUN 名、journal 路径和 nft 表）。
网关只支持 Linux。

## tporter-engine

```bash
tporter-engine --control /path/to/engine/control.sock
tporter-engine --control-stdio
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--control` | — | Electron 控制的 UDS/named pipe |
| `--control-stdio` | — | 通过 stdio 控制，用于测试 |
| `--capture` | 关闭 | 使用内置 TUN，需要 root，仅用于无头测试；与 `--helper-socket` 互斥 |
| `--helper-socket` | — | 使用特权 net-helper；必须同时提供 token 文件 |
| `--helper-token-file` | — | helper 控制 token 文件 |
| `--tun` | `tporter0` | 内置 capture 的 TUN 名 |
| `--mtu` | `1350` | 内置 capture 的 MTU |
| `--log-level` | `info` | 日志级别 |
| `--version` | — | 只输出版本号 |

`--control` 与 `--control-stdio` 必须二选一。生产桌面客户端通过 helper 捕获，
不使用 `--capture` 或内置 TUN。

## tporter-net-helper

```bash
tporter-net-helper run \
  --state-dir /var/lib/teleporter/nethelper \
  --socket /run/teleporter-nethelper/control.sock \
  --conduit /run/teleporter-nethelper/conduit.sock \
  --token-file /etc/teleporter/helper.token \
  --allow-uid 1000
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--state-dir` | `/var/lib/teleporter/nethelper` | journal 目录，root-only |
| `--socket` | `/run/teleporter-nethelper/control.sock` | 控制 socket |
| `--conduit` | 控制 socket 同目录的 `conduit.sock` | 数据 socket |
| `--token-file` | 必填 | 控制 token；权限必须为 0600，内容至少 16 字节。当前控制握手不校验 token，实际认证依赖 socket 权限与 UID |
| `--allow-uid` | `-1` | 允许连接的用户；默认取 token 文件 owner |
| `--log-level` | `info` | 日志级别 |

另有 `version` 子命令和 `--version`。socket 目录归授权 UID 所有，journal 目录
保持 root-only；两者不能相同。

## overlay-center-poc

仅用于隔离环境，不是生产控制面：

```bash
overlay-center-poc \
  --listen /ip4/0.0.0.0/udp/14501/quic-v1 \
  --identity-key /tmp/tp-overlay-center.key \
  --state-file /tmp/tp-overlay-center.json \
  --networks 100,101
```

常用参数：`--listen`、`--identity-key`、`--state-file`、`--networks`、
`--device-id`、`--renew`、`--lease-ttl`、`--sweep-interval`、`--acl-file`、
`--overlay-state`。它使用宽松的测试认证，不得暴露到生产网络。
