# teleporter 中继离线包

[English](README.md) | [简体中文](README.zh-CN.md)

本包**只包含中继**（`trelay`），用于独立的中继主机；不包含 PostgreSQL、控制台、
nginx 或中心身份。中心使用 `teleporter-center-<version>` 包单独部署。

目标机无需外网，只需 Docker 和 Compose v2；不包含 PostgreSQL、控制台、
nginx 或中心身份。中心使用 `teleporter-center-<version>` 包单独部署。

## 包内容

```text
images/relay-image.tar.gz   trelay 镜像
configs/trelay.yaml.tpl     中继配置模板
docker-compose.yml          中继专用 Compose 项目
.env                        Compose 项目名
up.sh                       渲染配置 -> 加载镜像 -> 启动 trelay
README.md                   英文说明
README.zh-CN.md             本文件
```

## 前提

- 中心已启动，且中继能访问中心的 UDP 4001。
- 已知中心 PeerID 和公网地址；可从中心包的 `relay-bootstrap.env` 或控制台取得。
- 中继主机的 UDP 4002 对 gateway/client 开放。
- `TRELAY_ANNOUNCE_ADDR` 是公网可达的中继地址。NAT/云主机上必须填写；否则中继
  会通告 Docker bridge 的私有地址。
- 中心和中继版本必须一致。

中继只持久化身份密钥。region、预留配额和电路限额由中心管理，并在中继注册时
下发。

## 部署中继

```bash
tar xzf teleporter-relay-*.tar.gz
cd teleporter-relay-*
cp /path/to/relay-bootstrap.env .
TRELAY_ANNOUNCE_ADDR=/ip4/198.51.100.10/udp/4002/quic-v1 ./up.sh
```

如果没有 `relay-bootstrap.env`，显式设置中心端点：

```bash
TCENTER_MULTIADDR=/ip4/203.0.113.20/udp/4001/quic-v1/p2p/<center-peer-id> \
TRELAY_ANNOUNCE_ADDR=/ip4/198.51.100.10/udp/4002/quic-v1 \
./up.sh
```

`TCENTER_MULTIADDR` 必须包含 `/p2p/<center-peer-id>`，不能使用 `0.0.0.0`。
`TRELAY_ANNOUNCE_ADDR` 可以是一个或多个可达的 `/ip4/`、`/ip6/`、`/dns4/` 或
`/dns6/` multiaddr，用空格或逗号分隔；loopback 和 unspecified 地址会被拒绝。
NAT 把外部端口映射到内部 4002 时，announce 端口可以不同。有稳定域名时可用
`/dns4/`。

脚本会加载中继镜像、创建 `data/trelay`、渲染 `data/trelay.yaml`，使用
`--force-recreate` 启动 trelay（重复执行会应用新配置），并等待注册/策略采用。
升级同版本 tag 时用 `FORCE_LOAD=1` 强制重新加载镜像。`TRELAY_RENDER_ONLY=1`
只校验环境并渲染配置，不操作 Docker。如果中继包中存在中心包
生成的 `relay-bootstrap.env`，脚本会使用其中的 `TCENTER_MULTIADDR`，并把
`TELEPORTER_VERSION` 与中继包版本比较；不一致会拒绝启动，除非设置
`ALLOW_VERSION_MISMATCH=1`。

中心不可达时，trelay 会持续重试注册，但不会提供 relay 数据面。请先启动中心；
修复连通性后重新执行脚本。

## 端口与防火墙

| 方向 | 端口 | 用途 |
| --- | --- | --- |
| 入站 | `4002/udp` | gateway/client relay 电路 |
| 出站 | `4001/udp` | 向中心注册并获取 relay 策略 |

中继主机不需要入站访问中心 HTTP API、PostgreSQL 或控制台。不要把中继配置或
管理文件暴露到公网。

## 数据与身份

`data/trelay/` 保存中继身份密钥。升级时保留它可保持中继 PeerID 不变。从旧
combined 包迁移时，在启动前把旧包的 `data/trelay/` 复制到本包；否则中继会生成
新身份，gateway 会按新 PeerID 发现它。

`data/trelay.yaml` 由 `configs/trelay.yaml.tpl` 渲染，包含中心端点与 announce
地址。该文件不含密钥，可以检查。

## 验证注册

```bash
docker compose logs -f trelay
```

应看到 `relay config adopted from tcenter` 和 `trelay relay service ready`。
在中心控制台“中继”页确认中继已出现。若没有，检查中心 PeerID、UDP 4001
连通性、announce 地址，以及中心是否先启动。

中心之后不可用时，已运行的中继会用最后一次采用的内存策略继续服务并重试注册；
若中继在中心不可用时重启，则在中心恢复前无法提供 relay 数据面。

## 升级

1. 先升级中心包并确认健康。
2. 停止旧中继栈；解包新的中继包并保留 `data/trelay/`。
3. 同版本 tag 使用 `FORCE_LOAD=1 ./up.sh`，新 tag 使用 `./up.sh`。中继重新注册
   并采用中心策略。
4. 确认 `trelay relay service ready` 和中心“中继”页。

中心和中继必须升级到同一版本；registry 协议是硬切契约。

## 卸载

```bash
docker compose down
docker rmi teleporter-trelay:<version>
```

`data/trelay/` 和 `data/trelay.yaml` 会保留，需手动删除。删除身份目录后，下次
启动会生成新的中继 PeerID。
