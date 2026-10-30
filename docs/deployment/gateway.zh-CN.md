# 网关部署（tgateway）

[English](gateway.md) | [简体中文](gateway.zh-CN.md)

`tgateway` 部署在真实 LAN 一侧，从 tcenter 领取真实前缀的虚拟映射，经 trelay 为
客户端和同网络站点转发流量。只支持 Linux。

## 前置条件

- Linux amd64/arm64，root 安装（systemd）
- `/dev/net/tun`、`nft`、`ip`（iproute2）
- 能出站访问 tcenter 的 UDP 4001 和 trelay 的 UDP 4002
- 一个可路由的真实 LAN 网段和 LAN 接口
- 使用 nftables prefix NAT 的场景（虚拟前缀、`site_mesh`）要求内核 ≥ 5.8；当前
  显式预检只在 `site_mesh` 启用时执行，其他虚拟地址部署也应先验证 nft 支持。
- tcenter 已注册 relay，且控制台可以为目标网络生成一次性邀请。relay 部署在
  独立主机上，其 announce 地址必须能被 gateway 访问。
- 每个网关使用自己的邀请（30 分钟有效、单次兑换），不能共用

## 安装

```bash
make gw-pkg
tar xzf dist/tgateway-<version>-linux-amd64.tar.gz
cd tgateway-<version>-linux-amd64
sudo ./install.sh --config /path/to/tgateway.yaml
```

`install.sh` 会：

- 校验配置、`/dev/net/tun`、nft 和 iproute2；
- 安装 `/usr/local/bin/tgateway`；
- 安装 `/etc/teleporter/tgateway.yaml`（`0640 root:teleporter`，组可读）；
- 安装 systemd 单元和 `99-tgateway.conf`（开启 `ip_forward`）；
- 启动服务并等待 readiness。

安装包包含 `SHA256SUMS`，但 `install.sh` 不会自动校验；需要时先运行
`sha256sum -c SHA256SUMS`。

安装前在控制台网络详情页点击“添加网关”，把一次性邀请填入 `enroll_token`，并填写
`tcenter_endpoints`（必须包含 `/p2p/<center-peer-id>`）。首次兑换后邀请立即失效；
已入网网关重启凭 `known_peers` 重新注册，配置中残留的旧邀请会被忽略。

## 关键配置

完整字段见 [../reference/configuration.zh-CN.md](../reference/configuration.zh-CN.md)。

```yaml
tgateway:
  enroll_token: "tp-enr-..."
  identity_key: /var/lib/teleporter/tgateway.key
  listen:
    - /ip4/0.0.0.0/udp/4001/quic-v1
  tcenter_endpoints:
    - /ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo...
  region: site-a
  real_prefixes:
    - 192.168.1.0/24
  lan_iface: eth0
  snat_address: ""
  tun:
    name: tpgw0
    mtu: 1350
  relay:
    addrs: []
    max_reservations: 8
  state_cache: /var/lib/teleporter/tgateway-state.json
  metrics_listen: 127.0.0.1:9102
  health_listen: 127.0.0.1:9103
```

- `real_prefixes` 必须是已掩码、互不重叠的 IPv4 `/8`–`/30`，且不能与中心 overlay
  地址池重叠。
- `snat_address` 为空时自动取 `lan_iface` 的首个 IPv4。
- `relay.addrs` 为空时从中心发现；数据面无条件走 relay。静态地址必须使用中继
  主机可达的 `/p2p/<relay-peer-id>`，不能使用中心 compose 的服务名。
- 网关只属于一个网络（由邀请/known peer 决定）；不同网络需要不同网关。

## 验证

```bash
sudo tgateway -c /etc/teleporter/tgateway.yaml --check

curl -s http://127.0.0.1:9103/readyz
curl -s http://127.0.0.1:9103/status | jq
curl -s http://127.0.0.1:9102/metrics | grep tgateway_
```

`readyz` 在完成注册、同步和数据面应用后返回 200；否则 503 `not_ready`。控制台
网络详情的“网关”页应显示节点、最近心跳和 relay 地址。

## 多站点 LAN 互访（site_mesh）

`site_mesh.enabled: false`（默认）时，网关只服务客户端访问。启用后：

- 网关发布 `site-mesh-v1`，为同网络其他站点建立经 relay 的站点流；
- 真实前缀不冲突：透明转发，保留真实源地址；
- 冲突前缀：中心分配虚拟前缀，网关用 nftables prefix NAT 做逐主机转换；
- 每个 LAN 主机的默认网关需指向本端 tgateway，或在 LAN 路由器上为其他站点的
  real/virtual 线路前缀添加静态路由；
- prefix NAT 预检失败时网关拒绝启动，不发布 `site-mesh-virtual-v1`。

站点流量先走 relay；双方网关都启用直连时可升级为 DCUtR 直连，relay 始终兜底。
站点租约默认 90 秒，过期后中心移除站点、释放虚拟前缀并把相关访问授权标记不可用；
网关恢复后重新注册。

## 会话授权与数据路径

- 注册响应携带 `center_public_key`；网关用它验证每个
  `OverlaySessionAuthorization`。
- 客户端数据流的第一帧是 `TypeSessionAuth`，包含签名授权和 16 字节会话标签。
  网关把流绑定到 peer、用户、设备、标签和授权，并替换同一 PeerID 的已有流。
- 每个客户端包都在用户态按当前授权的目的 `/32`、协议和端口校验。缺失、无效、
  过期或不匹配的授权会被丢弃并计数；没有设备维度 nftables ACL 兜底。
- 客户端在 heartbeat/sync 时刷新授权；同一标签的授权原地更新，新标签属于新会话。
- nftables 只用 `active_src` 和 `allowed_dst` 做粗粒度 fail-closed 门禁，并执行
  DNAT/SNAT 与站点 mesh 前缀 NAT；不再创建 `acl_dynamic`。
- 授权 TTL 为 `clamp(3 × renew_interval, 60s, 300s)`；中心不可达超过 TTL 时数据面
  停止（fail-closed）。

## 资源与清理

网关会创建：

- TUN `tpgw0`（可配置）；
- nft 表 `ip tpgw`；
- 按 VIP 的返回路由；
- `<state_cache>.datapath` journal。

非正常退出后：

```bash
sudo tgateway cleanup -c /etc/teleporter/tgateway.yaml
```

`state_cache` 是诊断快照，当前启动不依赖它恢复。不要手工删除正在运行网关的 TUN/
nft/路由；清理前确认资源属于本网关。

## 卸载

```bash
sudo ./uninstall.sh
```

卸载会停止服务、清理自身 TUN/nft/路由，并删除二进制、systemd 单元和 sysctl 文件；
默认保留 `/etc/teleporter/tgateway.yaml` 和 `/var/lib/teleporter`，`--purge` 会
删除它们（仍保留 `teleporter` 系统用户）。`ip_forward` 的当前内核值不会被回退。

## 升级

- 新包使用 `install.sh` 覆盖安装；先备份 `identity_key`、`state_cache` 和配置。
- 网关、中心、客户端和 helper 必须同版本；旧协议/旧配置键会失败。
- 升级后检查 `readyz`、relay 预留、访问授权和
  `tgateway_session_auth_total`；确认客户端流携带会话授权帧，拒绝的目的地址会使
  `tgateway_drops_total{reason="destination_denied"}` 增加。

更细的安装、指标和排查见 [`../../deploy/gateway/README.zh-CN.md`](../../deploy/gateway/README.zh-CN.md)。
