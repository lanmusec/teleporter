# tgateway 部署包（Overlay 网关）

[English](README.md) | [简体中文](README.zh-CN.md)

`tgateway` 是 Linux 上的 L3 overlay 网关：从 `tcenter` 领取真实前缀的虚拟映射，
从 `trelay` 预留中继，客户端经 relay 优先的数据流访问网关后方的 LAN；双方启用时
可升级为 DCUtR 直连。

## 前提

- Linux amd64/arm64，root 安装（systemd）
- `/dev/net/tun`、`nft`、`ip`（iproute2）
- 使用 nftables prefix NAT（虚拟前缀/站点互访）时：Linux ≥ 5.8，nftables 支持
  prefix NAT；显式预检只在 `site_mesh` 启用时执行
- 能出站访问 `tcenter`（UDP 4001）和 `trelay`（UDP 4002）
- 一个可路由的真实 LAN 网段和 LAN 接口
- `tcenter` 已注册 relay，且管理员可在目标网络生成一次性网关邀请
- 每个网关使用自己在目标网络生成的邀请（30 分钟有效、兑换一次即失效）；
  多站点部署需逐个生成，不能复用同一个邀请
- 邀请上限为每网络 20 个待兑换、每用户每分钟 10 次创建

v1 网关使用 **前缀级 DNAT/SNAT + 中心签名的按用户会话授权**：不要求逐个枚举真实
目标；授权默认拒绝，需在控制台为对应网络添加访问授权（AccessGrant）。

## 安装

```bash
tar xzf tgateway-<version>-linux-amd64.tar.gz
cd tgateway-<version>-linux-amd64
sudo ./install.sh --config /path/to/tgateway.yaml
```

首次启动需要在 `enroll_token` 中填入网络详情页“添加网关”生成的一次性邀请；
兑换成功后中心按持久化 PeerID 记录 known_peers，邀请立即失效。之后可从配置中
移除邀请或保留旧值重启，中心对已入网 PeerID 直接使用 known_peers。不要复用一个
已兑换或已撤销的邀请。`install.sh` 会：

- 校验配置和 `/dev/net/tun`/nft/iproute2
- 安装 `/usr/local/bin/tgateway`
- 安装 `/etc/teleporter/tgateway.yaml`（`0640 root:teleporter`，组可读）
- 安装 systemd 单元和 `99-tgateway.conf`（`net.ipv4.ip_forward=1`）
- 启动并等待 readiness

## 配置

见 `tgateway.example.yaml`。关键字段：

- `tcenter_endpoints`：必须包含 `/p2p/<center-peer-id>`
- `real_prefixes`：网关后方的真实 LAN 段，可多个
- `lan_iface` / `snat_address`：SNAT 出口；留空自动取接口首个 IPv4
- `relay.addrs`：留空则通过 `list_relays` 自动发现
- `tun.name`：默认 `tpgw0`，不能与主机现有 TUN 冲突
- `metrics_listen` / `health_listen`：默认仅 loopback
- `site_mesh.enabled`：启用同网络站点间的真实地址 LAN 互访（默认关闭）

网关保留一个 libp2p 监听地址用于注册和 Node 保活。需要 DCUtR 直连数据时，应在
防火墙放行该 UDP 端口入站；需要严格 relay-only 隐私时，设置 `direct.enabled: false`
并在防火墙/安全组中对公网关闭该端口。

## 多站点 LAN 互访（Phase C/D）

同一 overlay network 可注册多个网关，每个网关的 PeerID 就是站点 ID。启用
`site_mesh.enabled: true` 后，网关上报 `site-mesh-v1`，并按中心站点表为每个
远端站点建立一条经 `trelay` 的数据流；双方启用直连时可通过 DCUtR 升级为直连，
否则继续走 relay。

前提与边界：

- real 模式：真实前缀不冲突时透明转发，保留真实源地址，不做站点间 NAT。
- virtual 模式：同一 network 内不同站点的真实前缀重叠时，中心把冲突组内所有
  前缀标记为 `virtual` 并分配不同、同掩码的虚拟前缀；真实前缀不安装为站点
  互访路由。LAN 应用使用虚拟地址访问冲突站点。
- 采用按前缀的 endpoint-mode：virtual 源前缀在源站做逐主机 1:1
  real→virtual SNAT，virtual 目的前缀在目标站做 virtual→real DNAT；real
  源/目的前缀保持真实地址。四种 real/virtual 组合均支持，不新增源地址池。
- all-virtual 时目标 LAN 只看到源站虚拟地址；virtual 端点的真实源地址不保证
  可见。虚拟地址由中心 API/控制台展示，需通过 DNS、配置或运维清单分发；网关
  不会自动修改 DNS 或安装默认路由。
- 每个 LAN 主机的默认网关指向本端 tgateway；不能修改默认网关时，需在 LAN
  路由器为其他站点的 real/virtual 线路前缀添加静态路由。严格 `rp_filter=1`
  的多路径环境需验证回程路径。
- 模式切换（real ↔ virtual）时网关原子替换 nft/路由，不保留双路径；旧连接
  可能失败，新连接使用新模式。
- 客户端 `tporter` 路径不受影响；站点流断开时对应路由立即丢包，自动退避重连。
- 站点注册/同步租约默认 90 秒；超过租约未续期时中心移除站点、释放虚拟前缀并把
  所属访问授权标记不可用（配置保留），revision 递增。gateway 恢复后重新注册，
  中心给一次重连宽限；重新分配的虚拟前缀可能变化，控制台和客户端以下发结果为准。
- 站点流量同样只走 relay；`site_mesh` 关闭时网关不安装远端路由、不建立站点流。

### 虚拟前缀与内核前提

虚拟互访使用内核 nftables prefix NAT（`snat/dnat ip prefix to ip ... map`），
最低要求 Linux 5.8。D0 已在 Ubuntu 24.04 / Linux `6.8.0-147-generic` /
nftables `1.0.9` 的隔离环境通过 29 项验证（TCP/UDP/ICMP、checksum、conntrack、
主机偏移、MSS、并发、2 MiB、DF/ICMP error）。2026-10-26 又在一次性
CentOS Stream 9 aarch64 VM（Linux `5.14.0-754.el9.aarch64`、nftables
`1.0.9`、SELinux enforcing）复验：D0 29/29、多站点 E2E 123/123、
Postgres E2E 139/139、冲突站点 E2E 97/97 全部通过。启用 `site_mesh` 时网关
启动会执行同一语法的 `nft -c` 与临时表安装/删除预检；失败则拒绝启动且不广告
`site-mesh-virtual-v1`。生产目标 x86_64 `5.14.0-742.el9.x86_64` 的部署验收
仍需在该目标机单独执行（当前 aarch64 5.14 验证不能替代 x86_64 宿主验收）。

IPv4 分片不在支持范围内（`overlaydata` 拒绝分片），大包依赖 DF/PMTUD；nft 会将
DF 过大的 ICMP frag-needed 正确翻译回源主机。

诊断：

```bash
curl -s http://127.0.0.1:9103/status | jq '.site_translation, .local_prefixes, .sites, .site_routes'
curl -s http://127.0.0.1:9102/metrics | grep tgateway_site_
```

`tgateway_site_drops_total{reason}` 区分源地址伪造、mode 不匹配、目的非本端、
队列满、非 relayed 流等丢弃原因；`tgateway_site_prefixes{side,mode}` 显示本端/
远端 real/virtual 前缀数，`tgateway_site_virtual_packets_{in,out}_total` 显示
经过虚拟端点转换的站点包，`tgateway_sites`/`tgateway_site_routes` 显示站点数与
已安装线路路由数。

其他观测项：

- `tgateway_session_auth_total{result}`：会话授权校验结果
  （`ok`/`invalid`/`expired`）。
- `tgateway_access_grant_hits_total{mode}`：被签名访问授权放行的包
  （`virtual`/`real`）。
- `tgateway_datapath_apply_errors_total{stage}`：按 `validation`、`nft`、`route`
  分类的应用失败；路由失败时网关保持 not ready 并重试。
- `tgateway_sync_apply_seconds`：从收到中心快照到数据面应用完成的耗时。
- `tgateway_site_sessions`/`tgateway_site_inbound_streams`/`tgateway_site_queue_depth`
  与 `tgateway_site_reconnects_total` 观察站点流状态和重连。

## 运维

```bash
systemctl status tgateway
journalctl -u tgateway -f
curl http://127.0.0.1:9103/readyz
curl http://127.0.0.1:9102/metrics
```

网关停止时会删除自己创建的 TUN/nft 表和客户端路由；异常退出留下的资源由
`state_cache.datapath` journal 在下次启动时清理。网关不会修改 `ip_forward`，
由安装器的 sysctl 文件负责；卸载器只删除自己的 sysctl 文件，不改变当前内核值。

## 升级/卸载

升级：解包新版本，复用原配置执行 `install.sh`；identity/state 保留，PeerID 不变。
卸载：`sudo ./uninstall.sh`（保留配置/身份），或 `--purge` 删除配置和状态。
