# teleporter 网关（tgateway）安装包

> 当前安装包仅提供代理模式。L3 overlay 虚拟网（客户端 Agent 入网、TUN/路由/NAT、
> 网关间组网）为设计方案，尚未实现，见
> [docs/l3-overlay-client-access-design.md](../../docs/l3-overlay-client-access-design.md)。

本包包含 `tgateway` 二进制、安装/卸载脚本、systemd 单元、最小配置示例与 SHA256
校验和。支持 linux-amd64 与 linux-arm64（按下载的包为准）。

网关是 **LAN 出口 SOCKS5 代理**：不创建 TUN、不分配虚拟地址、不配置内核路由，
也不需要 `CAP_NET_ADMIN`。PC 客户端通过中心下发的代理 ACL 访问网关背后的网段。

## 系统要求

- Linux + systemd（`systemctl` / `journalctl`）
- root 权限（安装、卸载均需 `sudo`）
- `iproute2`（`ip`、`ss`）
- 到 tcenter 的 libp2p 连通性；云主机需在安全组/NAT 放行网关监听端口
  （默认 4001/UDP，供直连或中继回连）
- 无需 `/dev/net/tun`

## 安装

```bash
tar xzf teleporter-gateway-<version>-linux-amd64.tar.gz
cd teleporter-gateway-<version>-linux-amd64
sudo ./install.sh \
  --registry '/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo...' \
  --token 'tp-enr-...'
```

令牌也可从标准输入读取，避免进入 shell history 或进程列表：

```bash
sudo ./install.sh --registry '/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo...' --token-stdin
# 执行后按提示粘贴 enroll token
```

脚本会：校验包完整性 → 探测出口 CIDR / UDP 端口 → 创建 `teleporter` 系统用户 →
安装二进制与 systemd 单元 → 写入 `/etc/teleporter/tgateway.yaml`（0600）→ 启动服务 →
等待日志出现 `registered with tcenter` 与 `proxy protocol serving`（最长 30 秒）→
打印 PeerID、出口 CIDR 与监听地址，并在成功后把配置中的 enroll token 注释移除
（`--keep-token` 可保留；重启凭 known_peers 免 token）。

### 自动探测与覆盖

| 项目 | 默认行为 | 覆盖参数 |
| --- | --- | --- |
| 出口 CIDR | 默认路由网卡上的首个全局 IPv4，规范化为网络地址；多候选时交互选择 | `--subnets 10.113.6.0/23[,192.168.1.0/24]` |
| UDP 端口 | 4001–4010 中首个空闲端口 | `--listen /ip4/0.0.0.0/udp/4001/quic-v1` |

TTY 下会逐项显示探测值并确认；`--yes` 直接采用探测值（适合控制台一键命令）。
非交互环境（stdin 不是终端）同样直接采用探测值。出口 CIDR 声明值只用于首次注册，
之后以中心配置为权威，可在控制台调整。

### 出口与代理参数

- `egress_cidrs`：网关允许访问的目标网段。目标必须同时命中出口 CIDR 和网络的
  目标型代理 ACL；默认拒绝。
- `proxy.max_streams` / `proxy.idle_timeout_sec` / `proxy.udp_enabled`：本机引导值；
  中心 NodeConfig 到达后以中心值为准（本地 `udp_enabled` 仍可作为硬开关关闭 UDP）。
- 网关不会访问回环、链路本地、组播、广播等危险地址；域名由网关解析后逐 IP 校验。

### 进入控制面后

1. 控制台 → 组网 → 网关，确认节点在线并显示正确出口 CIDR。
2. 在同一网络的“代理 ACL”中为目标 CIDR / tcp-udp / 端口添加规则。
3. 将用户加入该网络后，用户在 PC 客户端绑定设备即可使用本地 SOCKS5 代理。

## 端口与安全组

- 网关监听 UDP `<端口>`（默认 4001/quic-v1）；安装结束会打印实际监听地址。
- 云安全组/NAT 必须放行**同一 UDP 端口**的入站与出站，否则 tcenter 无法回连，
  日志会出现 dial 超时。直连失败的 PC 客户端会尝试经 trelay（默认 4002/UDP）
  的 Circuit Relay 地址。
- 同一台机器可安装多个网关，但监听端口需彼此错开（用 `--listen` 覆盖）。

## 验证

安装成功时输出类似：

```
== 网关已上线 ==
PeerID   : 12D3Koo...
出口 CIDR: 10.113.6.0/23
监听     : /ip4/0.0.0.0/udp/4001/quic-v1
```

请到控制台 → 组网 → 网关 核对节点在线、PeerID 与出口 CIDR 一致，并配置代理 ACL。
手动检查：

```bash
systemctl status tgateway
journalctl -u tgateway -n 50 --no-pager
ss -lnup | grep <端口>
```

## 排错

| 日志/现象 | 处理 |
| --- | --- |
| `token_invalid` / `token_expired` / `token_exhausted` / `not_enrolled` | 令牌无效、过期、已用完或节点未准入——回控制台“接入令牌”页重新签发后重跑 |
| 持续 dial 超时 | 检查到 tcenter 主机的 UDP 端口连通性、云安全组/NAT 放行情况与 `--registry` 地址 |
| 已注册但无 `proxy protocol serving` | 检查单元状态与二进制版本；`systemctl status tgateway` |
| 客户端 `acl_denied` | 目标未命中代理 ACL；在控制台添加目标 CIDR/协议/端口规则 |
| 客户端 `egress_denied` | 目标不在网关出口 CIDR 内；修正网关声明或节点覆盖 |
| 4001–4010 均被占用 | 用 `--listen` 指定空闲端口，并放行对应安全组 |
| 无默认路由/多网卡 | 用 `--subnets` 明确指定出口 CIDR |

失败时脚本会打印 journal 最后 20 行与可行动提示；已写配置会保留，修复后可直接重跑（幂等）。

## 升级

重新解包新版本，在包目录执行 `sudo ./install.sh`（带同样的 `--registry`；
无需 token）。检测到 `/etc/teleporter/tgateway.yaml` 且 `tgateway.service` 已启用时，
脚本仅替换二进制、`daemon-reload` 并重启，保留配置、身份与状态，然后做同样的上线验证。
`--force` 表示全量重装（重写配置与 unit，保留 `/var/lib/teleporter`）。

> **代理模式配置不兼容旧 TUN 网关**：旧配置中的 `reachable_subnets`、`tun`、
> `tun_mtu` 等键会被 strict YAML 拒绝；升级前按示例改为 `egress_cidrs` 与
> `proxy`。TUN 数据面、虚拟段和路由已从中心和网关移除。

## 卸载

```bash
sudo ./uninstall.sh           # 停止/禁用服务，删除单元与二进制；保留配置与身份/状态
sudo ./uninstall.sh --purge   # 额外删除配置、state.json 与 tgateway.key
```

默认保留配置和身份，重装可无缝上线；`--purge` 后身份被删除，重新入网需要新 token。
需要吊销节点时请同时在控制台操作。

## 安全提示

- enroll token 为一次性凭据（默认仅可使用一次、有有效期），命令含令牌时请勿记录、
  截图或转发；优先使用 `--token-stdin`。
- 注册成功后脚本会默认从本地配置移除 token；`--keep-token` 仅在确有需要时使用。
- 配置文件 `/etc/teleporter/tgateway.yaml` 权限为 0600；身份密钥由 tgateway 首次启动时
  在 `/var/lib/teleporter/tgateway.key` 自建（0600）。
- 网关默认拒绝危险地址；代理 ACL 默认拒绝，按目标 CIDR/协议/端口逐条放行。
- 请通过可信渠道获取安装包，并保留 `SHA256SUMS` 校验（脚本安装前会自动校验）。
