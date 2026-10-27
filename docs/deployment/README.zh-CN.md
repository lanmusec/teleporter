# 部署

[English](README.md) | [简体中文](README.zh-CN.md)

## 最小拓扑

```text
中心主机： tcenter + PostgreSQL + nginx/控制台
                     │
中继主机：       trelay
                     │
              tgateway（一个或多个站点）
                     │
              tporter 客户端
```

至少需要：

1. 一台能运行 Docker/Compose（或 systemd）的中心主机：tcenter、PostgreSQL、
   控制台。
2. 一台独立的中继主机运行 trelay，中心、gateway 和 client 都能访问它。
3. 每个真实 LAN 一台 Linux tgateway。
4. 用户设备安装 tporter 客户端。

中继是必选的数据面跳点。测试时可以同机，生产应使用独立主机和独立包。

## 选择部署方式

| 组件 | 方式 | 说明 |
| --- | --- | --- |
| 中心 | `make center-pkg` | 生产离线包：tcenter + PostgreSQL/nginx/控制台 |
| 中心 | systemd + 二进制 | 适合已有 PostgreSQL/nginx 的环境 |
| 中继 | `make relay-pkg` | 生产离线包：仅 trelay，独立主机 |
| 中继 | systemd + 二进制 | 非容器中继主机 |
| 网关 | 离线安装包 | `make gw-pkg`，systemd 安装 |
| 客户端 | 安装包 | Linux/macOS/Windows 可打包；Windows NSIS 安装器注册 capture 服务 |

## 页面

| 页面 | 内容 |
| --- | --- |
| [control-plane.zh-CN.md](control-plane.zh-CN.md) | 中心：tcenter/PostgreSQL/Redis/控制台、端口、HA、中心包 |
| [relay.zh-CN.md](relay.zh-CN.md) | 中继主机：trelay、中心 PeerID、announce 地址、中继包 |
| [gateway.zh-CN.md](gateway.zh-CN.md) | tgateway 安装、邀请、配置、site mesh、内核前提 |
| [client.zh-CN.md](client.zh-CN.md) | 客户端构建、helper 提权、平台状态、卸载 |

## 端口

| 端口 | 组件 | 暴露范围 |
| --- | --- | --- |
| `4001/udp` | tcenter（中心主机） | relay、网关与客户端可达 |
| `4002/udp` | trelay（中继主机） | 网关与客户端可达 |
| `8090/tcp` | tcenter 管理 HTTP | 仅本机/容器网络，由 nginx 反代 |
| `9101/tcp` | tcenter 指标 | loopback |
| `8443/tcp` | 控制台 HTTPS | 默认 loopback |
| `9102/tcp` | tgateway 指标 | loopback |
| `9103/tcp` | tgateway 健康/状态 | loopback |

生产环境在中心主机开放 UDP 4001，在中继主机开放 UDP 4002；中继还需要出站访问
中心 UDP 4001。只放行 TCP 443 时控制台可打开，但网关/客户端无法注册，数据面也
不可用。

## 部署前检查

- [ ] 中心主机有固定域名/地址和可用 TLS 证书（或使用自签 + SSH 隧道）。
- [ ] 已记录中心 PeerID，并规划了有公网 announce 地址的中继主机。
- [ ] 中继主机能访问中心 UDP 4001，网关/客户端能访问中继 UDP 4002。
- [ ] 已规划 overlay 地址池，不与任何真实 LAN 冲突。
- [ ] 每个网关的真实前缀、LAN 接口和 SNAT 地址已确认。
- [ ] 网关主机有 `/dev/net/tun`、`nft`、`iproute2`，并能出站访问 4001/4002。
- [ ] 使用 prefix NAT（虚拟前缀/site mesh）时，内核 ≥ 5.8 且 nftables 支持。
- [ ] 已准备 PostgreSQL 备份方案和中心/中继/网关身份备份位置。
- [ ] 已确认每个网关使用独立的一次性邀请，不共用。
