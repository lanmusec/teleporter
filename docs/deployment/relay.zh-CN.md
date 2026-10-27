# 中继部署

[English](relay.md) | [简体中文](relay.zh-CN.md)

`trelay` 是必选的 Circuit Relay v2 数据面。生产环境把它部署在独立的中继主机上；
中心（`tcenter`、PostgreSQL、控制台）使用
[control-plane.zh-CN.md](control-plane.zh-CN.md) 部署。中心不启动或配置 relay
进程。

## 前提

- 中心已运行，已知中心 PeerID，且 UDP 4001 可达。
- 中继主机的 UDP 4002 对 gateway/client 可达。
- 中继主机能出站访问中心 UDP 4001。
- NAT/云环境需要配置公网 announce 地址（`/ip4/...`、`/ip6/...`、`/dns4/...`
  或 `/dns6/...`）。
- Docker 和 Compose v2。
- 与中心同版本；registry 协议是硬切契约。

中继不需要 PostgreSQL、Redis、控制台、nginx 或中心身份。

## 构建中继包

```bash
make relay-pkg
# dist/teleporter-relay-<version>.tar.gz
```

包内包含 `teleporter-trelay` 镜像、仅中继的 compose 项目、配置模板、`up.sh`
和中英文 README；不包含 PostgreSQL/nginx/控制台镜像。

## 在中继主机部署

1. 先启动中心，确认 `GET /v1/healthz` 正常。
2. 把中心包的 `relay-bootstrap.env` 复制到中继包目录。它包含
   `TELEPORTER_VERSION`、`CENTER_PEER_ID` 和 `TCENTER_MULTIADDR`。
3. 执行：

   ```bash
   cp /path/to/relay-bootstrap.env .
   TRELAY_ANNOUNCE_ADDR=/ip4/198.51.100.10/udp/4002/quic-v1 ./up.sh
   ```

   没有 bootstrap 文件时显式设置 `TCENTER_MULTIADDR`。`TCENTER_MULTIADDR` 必须
   包含 `/p2p/<center-peer-id>`。`TRELAY_ANNOUNCE_ADDR` 支持一个或多个地址，
   用空格或逗号分隔。不要使用 `0.0.0.0`、loopback 或 Docker bridge 地址。
   NAT 映射时 announce 端口可以与 4002 不同。`up.sh` 会检查 bootstrap 中的版本
   与中继包是否一致。

4. 在控制台“中继”页确认 relay PeerID 和 announce 地址。

`up.sh` 会渲染 `data/trelay.yaml`、加载中继镜像、使用 `--force-recreate` 启动
trelay，并等待 `trelay relay service ready`。中心不可达时 trelay 会持续重试
注册，但不提供数据面；修复连通性后重新执行。中继身份在 `data/trelay/`，升级时
保留它以维持稳定的 PeerID。

## 端口与防火墙

| 方向 | 端口 | 用途 |
| --- | --- | --- |
| 入站 | `4002/udp` | gateway/client relay 电路 |
| 出站 | `4001/udp` | 向中心注册并获取 relay 策略 |

中继主机不需要入站访问中心管理 API、PostgreSQL 或控制台。中继没有本地 HTTP
指标或健康端点；使用容器日志和中心 relay 列表。

## 注册与启动顺序

trelay 自行向中心注册；gateway 通过中心的 `list_relays` 发现 relay。中心不会
主动拨号中继。中继可以先于中心启动并退避重试，但在中心返回 relay 策略前不会
提供数据面。

中心之后不可用时，已运行的中继会用最后一次采用的内存策略继续服务并重试注册；
若中继在中心不可用时重启，则在中心恢复前无法提供数据面。

region、预留配额和电路限额由中心管理，并在注册时下发；本地不配置这些业务字段。
`register_interval` 应明显小于中心 registry 租约（默认 30s 对 60s）。

## systemd 替代

非容器中继主机：安装 `trelay` 二进制，复制
`deploy/relay/systemd/trelay.service`，并按
`deploy/relay/configs/trelay.example.yaml` 写
`/etc/teleporter/trelay.yaml`。确保 `tcenter_endpoints` 包含
`/p2p/<center-peer-id>`，`announce_addrs` 包含公网地址。不要同时运行容器和
systemd 中继。

## 升级

1. 先升级中心包并确认健康。
2. 停止旧中继；解包新的中继包并保留 `data/trelay/`。
3. 同 tag 使用 `FORCE_LOAD=1 ./up.sh`，新 tag 使用 `./up.sh`。中继会重新注册
   并采用新策略。
4. 确认 `trelay relay service ready` 和中心“中继”页。

中心和中继必须同版本。回滚时需要恢复到匹配版本的包；中心还需恢复升级前的
数据库备份。

## 故障排查

- **中继一直不 ready**：检查中心 PeerID、UDP 4001 连通性，以及
  `TCENTER_MULTIADDR` 的 transport/`/p2p` 值。
- **中继已注册但 gateway 不可用**：检查 announce 地址和入站 UDP 4002。Docker
  bridge 或仅私网地址无法被 gateway 访问。
- **版本不匹配**：升级两个包；仅在明确测试时使用
  `ALLOW_VERSION_MISMATCH=1`。
- **需要查看渲染后的配置**：启动容器前执行
  `TRELAY_RENDER_ONLY=1 TCENTER_MULTIADDR=... TRELAY_ANNOUNCE_ADDR=... ./up.sh`。

包内细节见中继包 README。
