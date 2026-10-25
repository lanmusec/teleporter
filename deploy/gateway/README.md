# tgateway 部署包（Overlay 网关）

`tgateway` 是 Linux 上的 L3 overlay 网关：从 `tcenter` 领取真实前缀的虚拟映射，
从 `trelay` 预留中继，客户端经 relay-only 数据流访问网关后方的 LAN。

## 前提

- Linux amd64/arm64，root 安装（systemd）
- `/dev/net/tun`、`nft`、`ip`（iproute2）
- 能出站访问 `tcenter`（UDP 4001）和 `trelay`（UDP 4002）
- 一个可路由的真实 LAN 网段和 LAN 接口
- `tcenter` 已注册 relay，并有一个可用的网络的 enroll token

v1 网关使用 **前缀级 DNAT/SNAT + 中心 overlay ACL**：不要求逐个枚举真实目标；
ACL 默认拒绝，需在控制台为对应网络添加 allow 规则。

## 安装

```bash
tar xzf tgateway-<version>-linux-amd64.tar.gz
cd tgateway-<version>-linux-amd64
sudo ./install.sh --config /path/to/tgateway.yaml
```

首次启动需要 `enroll_token`；入网成功后中心按持久化 PeerID 记录 known_peers，
可从配置中移除 token 并重启。`install.sh` 会：

- 校验配置和 `/dev/net/tun`/nft/iproute2
- 安装 `/usr/local/bin/tgateway`
- 安装 `/etc/teleporter/tgateway.yaml`（0600 组可读）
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

网关保留一个 libp2p 监听地址用于注册和 Node 保活，但数据面无条件要求
`/p2p-circuit`（relay-only）；可将该 UDP 端口在防火墙/安全组中对公网关闭。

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
