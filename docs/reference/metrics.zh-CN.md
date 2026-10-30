# 指标与健康检查

[English](metrics.md) | [简体中文](metrics.zh-CN.md)

## 概览

| 组件 | Prometheus | 健康/状态 |
| --- | --- | --- |
| tcenter | `metrics_listen` 启用时提供 `/metrics` | `GET /v1/healthz`（管理 HTTP） |
| tgateway | `metrics_listen`（默认 `127.0.0.1:9102`） | `/healthz`、`/readyz`、`/status`（默认 `127.0.0.1:9103`） |
| trelay | 无 | 无 HTTP 端点；通过日志和中心 relay 记录观察 |
| tporter | 无 | engine 控制 RPC 的 `status` 与事件 |

tcenter 的 metrics 默认关闭（`metrics_listen` 为空）；示例配置使用 `9101`。所有观测
端点应保持 loopback 或由防火墙限制。

## tcenter

注册/客户端协议：

| 指标 | 类型 | 标签 | 含义 |
| --- | --- | --- | --- |
| `tcenter_rpc_requests_total` | counter | `method`, `result` | registry RPC 数量；method 为 `register`/`register_relay`/`list_relays`/`unknown` |
| `tcenter_rpc_duration_seconds` | histogram | `method` | registry RPC 延迟 |
| `tcenter_overlay_rpc_requests_total` | counter | `method`, `result` | overlay RPC 数量；method 为 `join`/`sync`/`heartbeat`/`report_audit`/`gateway_register`/`gateway_sync`/`unknown` |
| `tcenter_overlay_rpc_duration_seconds` | histogram | `method` | overlay RPC 延迟；`gateway_sync` 包含长轮询等待 |
| `tcenter_overlay_gateway_sync_duration_seconds` | histogram | `result` | 同步鉴权与快照构建耗时，不含长轮询等待 |
| `tcenter_overlay_lease_expired_total` | counter | `kind` | 过期租约数；`client`/`gateway` |

Scrape 时计算的 gauge：

| 指标 | 含义 |
| --- | --- |
| `tcenter_overlay_networks` | 至少有一个站点/客户端/授权的网络数 |
| `tcenter_overlay_clients` | 客户端绑定数 |
| `tcenter_overlay_sites` | 已注册网关站点数 |
| `tcenter_overlay_sites_online` | 在 gateway lease 内活跃的站点数 |
| `tcenter_overlay_conflict_groups` | 真实前缀冲突组数 |
| `tcenter_overlay_conflict_prefixes` | 因冲突被强制 virtual 的前缀数 |
| `tcenter_overlay_access_grants` | 已配置访问授权数 |
| `tcenter_overlay_access_grants_unmappable` | 因站点/前缀问题无法映射的授权数 |
| `tcenter_overlay_revision` | 当前 overlay revision |

tcenter 使用包含 Go collector 的 registry，因此还会出现 `go_*` 指标。

### `/v1/healthz`

无需认证，返回 `status`、`version`、`revision`、`peer_id`、`enroll_endpoints` 和
可选的 `overlay` 聚合字段（networks/clients/sites/online_sites/conflict_groups/
conflict_prefixes/access_grants/unmappable_access_grants/revision）。

注意：`overlay.online_clients` 若在接口中出现，表示快照客户端数，不是独立存活探测；
网络 overlay 视图里的 `online_clients` 也是如此。

## tgateway

### 基础指标

| 指标 | 标签 | 含义 |
| --- | --- | --- |
| `tgateway_ready` | — | 完成注册、同步和数据面应用后为 1 |
| `tgateway_sync_total` / `tgateway_sync_errors_total` | — | 同步次数/失败次数 |
| `tgateway_sessions` | — | 活跃客户端 overlay 流 |
| `tgateway_policy_revision` | — | 已应用的策略 revision |
| `tgateway_relays` | — | 已发布的 relay 预留数 |
| `tgateway_session_auth_total` | `result`（`ok`/`invalid`/`expired`） | 会话授权校验结果 |
| `tgateway_access_grant_hits_total` | `mode`（`virtual`/`real`） | 被签名访问授权放行的包 |
| `tgateway_real_access_grants` | — | 启用真实访问的授权 `/32` 数 |
| `tgateway_packets_in_total` / `tgateway_packets_out_total` | — | 客户端路径包数 |
| `tgateway_bytes_in_total` / `tgateway_bytes_out_total` | — | 客户端路径字节数 |
| `tgateway_datapath_streams_total` | `plane`（`client`/`site`）、`path`（`direct`/`relay`） | 按路径统计的已接受数据流 |
| `tgateway_holepunch_events_total` | `result`（`start`/`success`/`failure`/`direct_dial_failure`） | DCUtR 打洞事件 |
| `tgateway_datapath_migrations_total` | `plane`、`result`（`success`/`failed`/`skipped`） | 直连迁移尝试 |

### 丢弃与错误

| 指标 | 标签 | 含义 |
| --- | --- | --- |
| `tgateway_drops_total` | `reason` | 客户端路径丢包；原因包括 `stream_direct_disabled`、`unbound_peer`、`malformed_packet`、`source_spoof`、`session_auth_missing`、`session_auth_invalid`、`session_tag_mismatch`、`session_auth_expired`、`session_vip_mismatch`、`destination_denied`、`malformed_return`、`no_session_for_vip`、`session_queue_full` |
| `tgateway_site_drops_total` | `reason` | 站点路径丢弃；包括 `inbound_direct_disabled`、`inbound_stream_limit`、未知站点、超大/分片、模式不匹配、源伪造、目的不在本端、队列满等 |
| `tgateway_datapath_apply_errors_total` | `stage` | 数据面应用失败；`validation`/`nft`/`route`/`other` |

### 站点互访

| 指标 | 标签 | 含义 |
| --- | --- | --- |
| `tgateway_sites` | — | 远端站点数 |
| `tgateway_site_routes` | — | 已安装线路路由数 |
| `tgateway_site_sessions` | — | 活跃出站站点流 |
| `tgateway_site_inbound_streams` | — | 活跃入站站点流 |
| `tgateway_site_queue_depth` | — | 站点队列深度 |
| `tgateway_site_connects_total` / `tgateway_site_reconnects_total` | — | 建连/重连次数 |
| `tgateway_site_connect_errors_total` | — | 建连失败 |
| `tgateway_site_packets_{in,out}_total` / `tgateway_site_bytes_{in,out}_total` | — | 站点流量 |
| `tgateway_site_virtual_packets_{in,out}_total` | — | 经过虚拟端点转换的包 |
| `tgateway_site_prefixes` | `side`, `mode` | 本端/远端 real/virtual 前缀数 |

### 会话授权与 sync

| 指标 | 标签 | 含义 |
| --- | --- | --- |
| `tgateway_session_auth_total` | `result` | `ok`/`invalid`/`expired` 授权校验 |
| `tgateway_sync_apply_seconds` | — | 从收到快照到完成数据面应用的时间 |

不再有 nftables ACL 计数器指标；授权在用户态执行，nftables 计数仅用于诊断。

### 健康端点

- `GET /healthz`：始终返回 `{"status":"ok"}`，只表示进程存活。
- `GET /readyz`：未完成注册/同步/数据面应用时返回 503 `not_ready`。
- `GET /status`：返回 PeerID、网络、revision、ready、relay、会话、映射、访问授权、
  site mesh、本端前缀、远端站点、最近同步、错误、TUN/LAN/真实前缀等诊断字段。

常用命令：

```bash
curl -s http://127.0.0.1:9103/status | jq
curl -s http://127.0.0.1:9102/metrics | grep tgateway_
```

## trelay

trelay 没有 Prometheus 或 HTTP 健康端点。可观测性来自：

- 启动/注册/预留日志。
- 中心控制台的 relay 列表与区域/配额。
- 客户端 RTT 选择与故障切换日志。

## tporter（客户端）

客户端没有 HTTP 或 Prometheus 端点。engine 控制通道提供：

- `status`：状态、设备/用户/PeerID、凭据过期时间、VIP、网络、路由、访问授权、
  网关、策略 revision、当前 relay、capture 状态、最近错误、流量计数和访问授权
  路由计数。
- `status.changed` 事件：状态变化时推送。
- `traffic` 事件：每秒推送 `up`/`down` 和累计值。

helper 的 `status` 另外提供上下行字节/包数和访问授权路由结果。桌面日志位于
Electron `userData` 的 `app.log`；macOS helper 另写 `nethelper.log`，Linux helper
输出进入 `app.log`。

## 排障顺序

1. `/readyz` 不为 ready：检查注册、同步、relay 预留和数据面应用错误。
2. `tgateway_sync_errors_total` 增长：检查中心可达性、鉴权、revision 和日志。
3. `tgateway_drops_total{reason="source_spoof"}`：客户端源 VIP 与 PeerID 绑定不一致。
4. `tgateway_drops_total{reason="destination_denied"}`：目的地址/协议/端口不在
   签名授权内，或用户失去网络成员资格。
5. `tgateway_session_auth_total{result="invalid"}`：签名、标签、peer、网关或时间窗
   不匹配；检查中心和网关时钟（60 秒偏差）。
6. `tgateway_datapath_apply_errors_total{stage="nft"}`：nftables 规则/内核能力问题。
7. `tcenter_overlay_access_grants_unmappable` 增长：所属站点离线、地址不在站点前缀内或映射冲突。
8. relay 相关故障：检查 center relay 列表、预留数和客户端当前 relay。
