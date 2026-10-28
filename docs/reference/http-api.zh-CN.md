# HTTP API 参考（tcenter 管理面）

[English](http-api.md) | [简体中文](http-api.zh-CN.md)

tcenter 的管理面是一个同源 JSON API，默认监听 `127.0.0.1:8090`，由 nginx 将 `/v1`
反代到它。所有路径以 `/v1` 为前缀，请求和响应均为 JSON（审计导出除外）。

## 认证与会话

- 登录：`POST /v1/auth/local/login`，body `{"username":"...","password":"..."}`。
  成功返回 `{"user":{id,username,role,must_change_password}}` 并设置
  `tcenter_session` Cookie。
- Cookie 属性：`HttpOnly`、`SameSite=Lax`、`Path=/`；`Secure` 由
  `tcenter.admin_cookie_secure` 控制，放在 TLS 之后时应设为 `true`。
- 会话空闲超时 30 分钟（每次请求续期），绝对有效期 12 小时；每个用户最多 5 个
  并发会话，超出时淘汰最旧的。
- 认证只接受 Cookie，不支持 Bearer Token 或 API Token。
- 每个请求都会重新加载用户；禁用或删除用户会立即返回 401 并撤销会话。
- `must_change_password` 为真时，只允许访问 `GET /v1/auth/me`、
  `PUT /v1/auth/password` 和 `POST /v1/logout`。

### Origin 校验

对 `POST`/`PUT`/`DELETE`，中间件要求请求带 `Origin`，没有时回退到 `Referer`；
两者都没有会返回 403 `origin_mismatch`。比较只使用主机名，忽略 scheme 和端口。
因此 nginx 必须保留浏览器可见的 Host，且控制台与 `/v1` 必须同源部署。

### 登录保护

- 同一 IP 的失败登录按次数递增延迟，最长 3 秒。
- 同一用户 15 分钟内失败 10 次后返回 429 `locked`；成功登录会重置计数。
- 未知用户名执行一次假 bcrypt，并与错误密码返回相同的 `invalid_credentials`。
- 禁用账号返回 401 `account_disabled`。
- 会话/限流存储不可用时返回 503 `storage_unavailable`，不会回退到内存后端。

`session_backend: memory`（默认）只适合单实例，重启后会话丢失；多实例必须使用
Redis，并共享同一个 PostgreSQL。

## 权限模型

全局角色只有 `admin` 和 `user`。网络级访问按以下顺序解析：

| 访问级别 | 说明 |
| --- | --- |
| `admin` | 全局管理员，可访问所有网络 |
| `owner` | 网络创建者，可写网络配置、成员、访问授权、网关邀请 |
| `member` | 只读成员，可读网络、节点、成员、访问授权、邀请列表 |
| 非成员 | 返回 404，避免泄露网络是否存在 |

写操作允许 `admin`/`owner`；`member` 得到 403。

## 公开端点

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/v1/healthz` | 无需认证的存活探针，见下节 |
| `POST` | `/v1/auth/local/login` | 登录并设置会话 Cookie |
| `POST` | `/v1/logout` | 幂等注销；有 Cookie 时撤销会话并清除 Cookie |
| `GET` | `/v1/auth/me` | 当前用户 |
| `PUT` | `/v1/auth/password` | 修改自己的密码 |

`PUT /v1/auth/password` 的 body 为 `{"old_password","new_password"}`；新密码长度
8–72 字节。成功后清除 `must_change_password`，撤销其他会话，轮换当前会话并重发
Cookie。

### 健康检查

`GET /v1/healthz` 返回：

```json
{
  "status": "ok",
  "version": "dev",
  "revision": 0,
  "peer_id": "12D3Koo...",
  "enroll_endpoints": [],
  "overlay": {
    "networks": 1,
    "clients": 2,
    "sites": 3,
    "online_sites": 2,
    "conflict_groups": 0,
    "conflict_prefixes": 0,
    "access_grants": 4,
    "unmappable_access_grants": 0,
    "revision": 12
  }
}
```

- `revision` 是存储 revision；`overlay.revision` 是 overlay 控制面 revision。
- `overlay.online_sites` 以 `overlay.gateway_lease_ttl`（默认 90 秒）为在线判定。
- 没有 `/v1/version` 端点；构建 commit/date 不通过 HTTP 暴露。

## 用户与设备（全局管理员）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/v1/users` | 用户列表 |
| `POST` | `/v1/users` | 创建本地用户；首次登录必须改密 |
| `PUT` | `/v1/users/{id}/password` | 重置密码；重置他人会撤销其会话并强制改密 |
| `PUT` | `/v1/users/{id}/disabled` | 启用/禁用用户；禁用会撤销会话并释放 overlay 绑定 |
| `PUT` | `/v1/users/{id}/role` | 修改全局角色；保护最后一个启用管理员 |
| `GET` | `/v1/users/{id}/devices` | 该用户的设备行列表，含 `peer_id`、`status`、`online` 和时间戳 |
| `DELETE` | `/v1/users/{id}/devices/{device_id}` | 校验设备行属于该用户后吊销；释放 overlay 绑定并删除会话 |

`GET` 返回 `{"devices":[{"id","user_id","peer_id","name","platform","status","online","created_at","last_seen_at","revoked_at"}]}`，按 `last_seen_at DESC, id DESC` 排序。
`online` 仅在设备行 `active` 且存在未过期 overlay 会话时为 true。顶层
`GET /v1/devices`、`DELETE /v1/devices/{id}`、控制台页面和导航项已删除并返回
404；用户详情是唯一的设备管理入口。

用户创建/重置的密码长度为 8–72 字节。角色变更、禁用和撤销会立即影响后续请求。

## 中继

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/v1/relays` | 已注册中继列表（任意已登录用户） |
| `GET` | `/v1/relays/config` | 中继业务配置（管理员） |
| `PUT` | `/v1/relays/config` | 更新 region、预留配额与电路限额（管理员） |
| `PUT` | `/v1/relays/{peer}/name` | 设置/清除中继显示名（管理员） |

中继的监听地址、身份和资源由 trelay 本地配置；业务配置由中心下发。

## 网络

| 方法 | 路径 | 访问 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/v1/networks` | 已登录 | 管理员看全部；普通用户看自己拥有或加入的网络 |
| `POST` | `/v1/networks` | 已登录 | 创建网络，创建者成为 owner |
| `GET` | `/v1/networks/{network}` | admin/owner/member | 网络详情与调用者访问级别 |
| `DELETE` | `/v1/networks/{network}` | admin/owner | 仅当没有已注册节点时允许删除 |

`GET /v1/networks` 的每个条目包含 `id`、`name`、`owner_user_id`、`owner_username?`、
`nodes`（网关节点数）、`created_at` 和调用者 `access`。

### 网关与待接入节点

| 方法 | 路径 | 访问 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/v1/networks/{network}/nodes` | admin/owner/member | 已注册网关节点 |
| `POST` | `/v1/networks/{network}/nodes/{peer}/revoke` | admin/owner | 删除节点和/或 known peer；重新入网需新邀请 |
| `GET` | `/v1/networks/{network}/pending` | admin/owner/member | 已兑换邀请但当前没有节点记录的 PeerID |
| `PUT` | `/v1/networks/{network}/gateways/{peer}/name` | admin/owner | 设置/清除网关显示名 |

节点字段：`peer_id`、`network_uid`、`addrs`、`relay_addrs`、`version`、`last_seen`、
可选 `display_name`。没有单独的网关列表接口，网关就是节点。

### 成员

| 方法 | 路径 | 访问 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/v1/networks/{network}/members` | admin/owner/member | 只读成员列表 |
| `POST` | `/v1/networks/{network}/members` | admin/owner | body `{"username"}`；目标用户必须存在且启用 |
| `DELETE` | `/v1/networks/{network}/members/{user_id}` | admin/owner | 移除成员；owner 不可移除；释放其 overlay 绑定 |

添加成员是幂等的错误语义：重复成员返回 `already_member`，用户不存在或禁用分别
返回 `user_not_found` / `user_disabled`。

### 网关邀请

| 方法 | 路径 | 访问 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/v1/networks/{network}/gateway-invites` | admin/owner/member | 未过期的待兑换邀请 |
| `POST` | `/v1/networks/{network}/gateway-invites` | admin/owner | 创建 30 分钟、单次兑换的邀请 |
| `DELETE` | `/v1/networks/{network}/gateway-invites/{id}` | admin/owner | 撤销待兑换邀请 |

- 创建请求可选 `{"display_name":"..."}`；名称为空表示匿名，最长 64 个字符且不能
  含控制字符。
- 响应 `201` 包含 `invite` 和 `plaintext`（`tp-enr-<48 hex>`）；明文只返回一次，
  服务端只存 SHA-256。
- 每个网络最多 20 个待兑换邀请，每个用户每分钟最多创建 10 个。
- 邀请兑换发生在 libp2p 注册协议中，不通过 HTTP；兑换后立即绑定 `known_peers`
  并删除邀请。

### 访问授权（AccessGrant）

| 方法 | 路径 | 访问 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/v1/networks/{network}/access-grants` | admin/owner/member | 访问授权列表与 overlay revision |
| `PUT` | `/v1/networks/{network}/access-grants` | admin/owner | 原子替换该网络的全部授权 |

`PUT` 请求：

```json
{
  "access_grants": [
    {
      "name": "db-01",
      "real_prefix": "192.168.31.9/32",
      "gateway_peer_id": "12D3Koo...",
      "allowed_user_ids": [2, 3],
      "permissions": [{"protocol": "tcp", "ports": "5432"}],
      "enabled": true
    }
  ]
}
```

约束：

- 请求体最大 64 KiB，未知字段会被拒绝（旧 `targets` 字段返回 400）。
- 每个网络最多 1024 条授权。
- 名称必填，最长 64 个字符，不能含控制字符。
- `real_prefix` 必须是 IPv4 `/32`。
- `gateway_peer_id` 可省略；省略时由中心在覆盖该地址的网关中推导，歧义时返回 409。
- 至少一个允许用户，且用户必须是 owner 或成员。
- 中心签发按用户的 `OverlaySessionAuthorization` 时同时判断
  `allowed_user_ids` 和网络成员关系；任一变化在下一次 sync/heartbeat 生效。
- 至少一组协议/端口；协议为 `any`/`tcp`/`udp`/`icmp`，端口只对 TCP/UDP 有效；
  `enabled` 默认 `true`。
- `GET` 返回的每条授权还包含 `virtual_prefix`、`recommended_mode`、
  `recommended_address`、`site_online`、`conflict`、`conflict_group`、
  `unavailable_reason` 等推导字段。

旧 `PUT /v1/networks/{network}/targets` 已移除；旧 `{"targets":...}` 请求体不会
被兼容。

### 网络 overlay 视图

`GET /v1/networks/{network}/overlay` 仅允许 `admin`/`owner`（member 返回 403）。
响应包含：

- `network_uid`、`revision`
- `gateways[]`：`peer_id`、`display_name?`、`region?`、`relay_addrs?`、
  `capabilities?`、`forward_mode?`、`mappings[{real_prefix,virtual_prefix,mode,conflict_group?}]`、
  `last_seen?`
- `clients[]`：`device_id`、`user_id?`、`username?`、`device_name?`、`peer_id`、
  `virtual_ip`、`platform?`、`app_version?`、`last_seen?`
- `online_clients`：快照中的客户端数量，不是独立存活探测

没有 `/v1/networks/{network}/status` 子路由；聚合状态只在 `/v1/healthz` 的
`overlay` 字段中。

## 审计

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/v1/audit` | 分页查询（管理员） |
| `GET` | `/v1/audit/export` | 流式导出 JSONL/CSV（管理员） |

查询参数：

- `actor`、`action`：精确匹配，去除首尾空白。
- `limit`：默认 100，最大 500。
- `before_id`：游标，返回 `id < before_id` 的事件。

响应为 `{"events":[...]}`；当页满时附带 `next_before_id`。事件包含
`id`、`at`、`actor`、`roles`、`method`、`action`、`target`、`detail?`、`ip?`、
`chain_seq?`、`hash_version`、`prev_hash?`、`hash?`。

导出：

- `format=jsonl|csv`，默认 JSONL。
- `from`/`to` 支持 RFC3339Nano 或 `YYYY-MM-DD`；只写日期时 `to` 包含当天。
- 最多 100,000 行；截断时设置 `X-Audit-Truncated: true` 和 trailer。
- CSV 对以 `= + - @` 开头的单元格做公式注入转义。

主要审计动作包括：`login.success`、`login.failure`、`password.change`、
`user.create`、`admin.reset_password`、`user.enable`、`user.disable`、`user.role`、
`network.create`、`network.delete`、`member.add`、`member.remove`、`node.revoke`、
`gateway_invite.create`、`gateway_invite.revoke`、`gateway_invite.redeem`、
`device.revoke`、`relay.rename`、`gateway.rename`、`relay.config`、
`overlay_access_grants.put`、`audit.export`、`admin.ensure_admin`。

## 错误格式

错误响应通常为：

```json
{"error": "invalid_access_grant"}
```

常见状态码：

| 状态码 | 含义 |
| --- | --- |
| 400 | 参数/JSON 无效、旧字段、非法访问授权 |
| 401 | 未登录、会话失效、账号禁用 |
| 403 | 权限不足、网络只读成员写操作、Origin 不匹配 |
| 404 | 路径/网络/成员不存在，或调用者不是网络成员 |
| 409 | 网关归属歧义、重名、owner 移除、网络非空删除 |
| 429 | 登录锁定、邀请创建限额 |
| 503 | 会话/存储不可用、overlay 未启用 |

写请求必须先通过认证，再经过 Origin 校验；因此未登录访问已移除路径通常返回
401，而不是 404。
