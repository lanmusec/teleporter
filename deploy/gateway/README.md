# teleporter 网关（tgateway）安装包

本包包含 `tgateway` 二进制、安装/卸载脚本、systemd 单元、最小配置示例与 SHA256 校验和。
支持 linux-amd64 与 linux-arm64（按下载的包为准）。

## 系统要求

- Linux + systemd（`systemctl`/`journalctl`）
- root 权限（安装、卸载均需 `sudo`）
- `iproute2`（`ip`、`ss`）
- 内核 TUN 支持且存在 `/dev/net/tun`（缺失时先 `modprobe tun`；容器需透传设备）
- 云主机需在安全组/NAT 放行网关的 UDP 监听端口（默认 4001）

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

脚本会：校验包完整性 → 探测可达网段 / UDP 端口 / TUN 名 → 创建 `teleporter` 系统用户 →
安装二进制与 systemd 单元 → 写入 `/etc/teleporter/tgateway.yaml`（0600）→ 启动服务 →
等待日志出现 `registered with tcenter` 与 `datapath ready`（最长 30 秒）→
打印 PeerID、虚拟段与监听地址，并在成功后把配置中的 enroll token 注释移除
（`--keep-token` 可保留；重启凭 known_peers 免 token）。

### 自动探测与覆盖

| 项目 | 默认行为 | 覆盖参数 |
| --- | --- | --- |
| 可达网段 | 默认路由网卡上的首个全局 IPv4，规范化网络地址；多候选时交互选择 | `--subnets 10.113.6.0/23[,192.168.1.0/24]` |
| UDP 端口 | 4001–4010 中首个空闲端口 | `--listen /ip4/0.0.0.0/udp/4001/quic-v1` |
| TUN 名 | `tun0..tun9` 中首个不存在者 | `--tun tun5` |

TTY 下会逐项显示探测值并确认；`--yes` 直接采用探测值（适合控制台一键命令）。
非交互环境（stdin 不是终端）同样直接采用探测值。探测值不确定时可用参数覆盖；
网段选择错误也可稍后在控制台调整（中心配置权威）。

### 端口与安全组

- 网关监听 UDP `<端口>`（默认 4001/quic-v1）；安装结束会打印实际监听地址。
- 云安全组/NAT 必须放行**同一 UDP 端口**的入站与出站，否则 tcenter 无法回连，
  日志会出现 dial 超时。
- 同一台机器可安装多个网关，但网卡/TUN/端口需彼此错开（用参数覆盖）。

## 验证

安装成功时输出类似：

```
== 网关已上线 ==
PeerID   : 12D3Koo...
虚拟段   : 10.113.6.0/23 -> 10.240.1.0/24
监听     : /ip4/0.0.0.0/udp/4001/quic-v1
```

请到控制台 → 组网 → 网关 核对节点在线、PeerID 与虚拟段一致。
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
| `vnet_allocation_failed` | 真实网段过大或网络虚拟段过小——控制台调整网络虚拟段/节点覆盖 |
| 已注册但无 `datapath ready` | 检查 `/dev/net/tun`、CAP_NET_ADMIN；`systemctl status tgateway` |
| 4001–4010 均被占用 | 用 `--listen` 指定空闲端口，并放行对应安全组 |
| 无默认路由/多网卡 | 用 `--subnets` 明确指定可达网段 |

失败时脚本会打印 journal 最后 20 行与可行动提示；已写配置会保留，修复后可直接重跑（幂等）。

## 升级

重新解包新版本，在包目录执行 `sudo ./install.sh`（带同样的 `--registry`；
无需 token）。检测到 `/etc/teleporter/tgateway.yaml` 且 `tgateway.service` 已启用时，
脚本仅替换二进制、`daemon-reload` 并重启，保留配置、身份与状态，然后做同样的上线验证。
`--force` 表示全量重装（重写配置与 unit，保留 `/var/lib/teleporter`）。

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
- 请通过可信渠道获取安装包，并保留 `SHA256SUMS` 校验（脚本安装前会自动校验）。
