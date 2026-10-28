# HTTP API Reference (tcenter Management Plane)

[English](http-api.md) | [简体中文](http-api.zh-CN.md)

The tcenter management plane is a same-origin JSON API that listens on `127.0.0.1:8090` by default, with nginx reverse-proxying `/v1` to it. All paths are prefixed with `/v1`, and both requests and responses are JSON (except for audit exports).

## Authentication and sessions

- Login: `POST /v1/auth/local/login`, body `{"username":"...","password":"..."}`. On success, returns `{"user":{id,username,role,must_change_password}}` and sets the `tcenter_session` cookie.
- Cookie attributes: `HttpOnly`, `SameSite=Lax`, `Path=/`; `Secure` is controlled by `tcenter.admin_cookie_secure` and should be set to `true` when behind TLS.
- Sessions have an idle timeout of 30 minutes (renewed on every request) and an absolute lifetime of 12 hours; each user can have at most 5 concurrent sessions, and the oldest is evicted when the limit is exceeded.
- Authentication accepts cookies only; Bearer tokens and API tokens are not supported.
- The user is reloaded on every request; disabling or deleting a user immediately returns 401 and revokes their sessions.
- When `must_change_password` is true, only `GET /v1/auth/me`, `PUT /v1/auth/password`, and `POST /v1/logout` are allowed.

### Origin validation

For `POST`/`PUT`/`DELETE`, the middleware requires the request to carry `Origin`, falling back to `Referer` when it is absent; if neither is present, it returns 403 `origin_mismatch`. Comparison uses only the hostname and ignores the scheme and port. Therefore nginx must preserve the browser-visible Host, and the console and `/v1` must be deployed under the same origin.

### Login protection

- Failed logins from the same IP have progressively increasing delays, up to a maximum of 3 seconds.
- After 10 failures within 15 minutes for the same user, returns 429 `locked`; a successful login resets the counter.
- An unknown username performs a dummy bcrypt operation and returns the same `invalid_credentials` as a wrong password.
- A disabled account returns 401 `account_disabled`.
- When session/rate-limit storage is unavailable, returns 503 `storage_unavailable` and does not fall back to the in-memory backend.

`session_backend: memory` (the default) is suitable only for a single instance, and sessions are lost after a restart; multiple instances must use Redis and share the same PostgreSQL.

## Authorization model

The only global roles are `admin` and `user`. Network-level access is resolved in the following order:

| Access level | Description |
| --- | --- |
| `admin` | Global administrator, can access all networks |
| `owner` | Network creator, can modify network configuration, members, access grants, and gateway invitations |
| `member` | Read-only member, can read the network, nodes, members, access grants, and invitation list |
| non-member | Returns 404 to avoid leaking whether the network exists |

Write operations allow `admin`/`owner`; `member` receives 403.

## Public endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/healthz` | Liveness probe without authentication, see the next section |
| `POST` | `/v1/auth/local/login` | Log in and set the session cookie |
| `POST` | `/v1/logout` | Idempotent logout; with a cookie, revokes the session and clears the cookie |
| `GET` | `/v1/auth/me` | Current user |
| `PUT` | `/v1/auth/password` | Change your own password |

The body of `PUT /v1/auth/password` is `{"old_password","new_password"}`; the new password must be 8–72 bytes long. On success, it clears `must_change_password`, revokes other sessions, rotates the current session, and reissues the cookie.

### Health check

`GET /v1/healthz` returns:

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

- `revision` is the storage revision; `overlay.revision` is the overlay control-plane revision.
- `overlay.online_sites` uses `overlay.gateway_lease_ttl` (default 90 seconds) as the online criterion.
- There is no `/v1/version` endpoint; the build commit/date is not exposed over HTTP.

## Users and devices (global administrator)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/users` | User list |
| `POST` | `/v1/users` | Create a local user; password change is required on first login |
| `PUT` | `/v1/users/{id}/password` | Reset password; resetting another user's password revokes their sessions and forces a password change |
| `PUT` | `/v1/users/{id}/disabled` | Enable/disable a user; disabling revokes sessions and releases overlay bindings |
| `PUT` | `/v1/users/{id}/role` | Change the global role; protects the last enabled administrator |
| `GET` | `/v1/users/{id}/devices` | List the user's device rows, with `peer_id`, `status`, `online`, and timestamps |
| `DELETE` | `/v1/users/{id}/devices/{device_id}` | Revoke the row after checking it belongs to the user; releases the overlay binding and deletes the session |

`GET` returns `{"devices":[{"id","user_id","peer_id","name","platform","status","online","created_at","last_seen_at","revoked_at"}]}`, sorted by `last_seen_at DESC, id DESC`.
`online` is true only for an active row with an unexpired overlay session. The
top-level `GET /v1/devices`, `DELETE /v1/devices/{id}`, console page, and
navigation item are removed and return 404; user detail is the only device
management entry point.

Passwords for user creation/reset are 8–72 bytes. Role changes, disabling, and revocation affect subsequent requests immediately.

## Relays

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/relays` | List of registered relays (any logged-in user) |
| `GET` | `/v1/relays/config` | Relay business configuration (administrator) |
| `PUT` | `/v1/relays/config` | Update region, reservation quota, and circuit limits (administrator) |
| `PUT` | `/v1/relays/{peer}/name` | Set/clear the relay display name (administrator) |

A relay's listen addresses, identity, and resources come from local trelay configuration; the business configuration is delivered by the center.

## Networks

| Method | Path | Access | Description |
| --- | --- | --- | --- |
| `GET` | `/v1/networks` | Logged in | Administrators see all; regular users see networks they own or have joined |
| `POST` | `/v1/networks` | Logged in | Create a network; the creator becomes the owner |
| `GET` | `/v1/networks/{network}` | admin/owner/member | Network details and the caller's access level |
| `DELETE` | `/v1/networks/{network}` | admin/owner | Deletion is allowed only when there are no registered nodes |

Each entry in `GET /v1/networks` includes `id`, `name`, `owner_user_id`, `owner_username?`, `nodes` (gateway node count), `created_at`, and the caller's `access`.

### Gateways and pending nodes

| Method | Path | Access | Description |
| --- | --- | --- | --- |
| `GET` | `/v1/networks/{network}/nodes` | admin/owner/member | Registered gateway nodes |
| `POST` | `/v1/networks/{network}/nodes/{peer}/revoke` | admin/owner | Delete the node and/or known peer; rejoining requires a new invitation |
| `GET` | `/v1/networks/{network}/pending` | admin/owner/member | PeerIDs that have redeemed an invitation but currently have no node record |
| `PUT` | `/v1/networks/{network}/gateways/{peer}/name` | admin/owner | Set/clear the gateway display name |

Node fields: `peer_id`, `network_uid`, `addrs`, `relay_addrs`, `version`, `last_seen`, and optional `display_name`. There is no separate gateway list endpoint; gateways are nodes.

### Members

| Method | Path | Access | Description |
| --- | --- | --- | --- |
| `GET` | `/v1/networks/{network}/members` | admin/owner/member | Read-only member list |
| `POST` | `/v1/networks/{network}/members` | admin/owner | Body `{"username"}`; the target user must exist and be enabled |
| `DELETE` | `/v1/networks/{network}/members/{user_id}` | admin/owner | Remove a member; the owner cannot be removed; releases their overlay bindings |

Adding a member has idempotent error semantics: a duplicate member returns `already_member`, while a nonexistent or disabled user returns `user_not_found` / `user_disabled`, respectively.

### Gateway invitations

| Method | Path | Access | Description |
| --- | --- | --- | --- |
| `GET` | `/v1/networks/{network}/gateway-invites` | admin/owner/member | Unexpired invitations pending redemption |
| `POST` | `/v1/networks/{network}/gateway-invites` | admin/owner | Create a 30-minute, single-use invitation |
| `DELETE` | `/v1/networks/{network}/gateway-invites/{id}` | admin/owner | Revoke a pending invitation |

- The creation request may include `{"display_name":"..."}`; an empty name means anonymous, and the maximum length is 64 characters with no control characters allowed.
- The `201` response includes `invite` and `plaintext` (`tp-enr-<48 hex>`); the plaintext is returned only once, and the server stores only its SHA-256.
- Each network can have at most 20 pending invitations, and each user can create at most 10 per minute.
- Redemption occurs in the libp2p registration protocol, not over HTTP; after redemption, `known_peers` is bound immediately and the invitation is deleted.

### Access grants (AccessGrant)

| Method | Path | Access | Description |
| --- | --- | --- | --- |
| `GET` | `/v1/networks/{network}/access-grants` | admin/owner/member | Access grant list and overlay revision |
| `PUT` | `/v1/networks/{network}/access-grants` | admin/owner | Atomically replace all grants for the network |

`PUT` request:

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

Constraints:

- The request body is limited to 64 KiB, and unknown fields are rejected (the old `targets` field returns 400).
- Each network can have at most 1024 grants.
- `name` is required, at most 64 characters, and must not contain control characters.
- `real_prefix` must be an IPv4 `/32`.
- `gateway_peer_id` may be omitted; when omitted, the center infers it among gateways covering that address, and returns 409 if ambiguous.
- At least one allowed user is required, and users must be the owner or a member.
- `allowed_user_ids` is evaluated together with network membership when the center
  signs a per-user `OverlaySessionAuthorization`; changing either takes effect on
  the next sync/heartbeat.
- At least one protocol/port set is required; protocols are `any`/`tcp`/`udp`/`icmp`, and ports are valid only for TCP/UDP; `enabled` defaults to `true`.
- Each grant returned by `GET` also contains derived fields such as `virtual_prefix`, `recommended_mode`, `recommended_address`, `site_online`, `conflict`, `conflict_group`, and `unavailable_reason`.

The old `PUT /v1/networks/{network}/targets` has been removed; old `{"targets":...}` request bodies are not supported.

### Network overlay view

`GET /v1/networks/{network}/overlay` is allowed only for `admin`/`owner` (`member` receives 403). The response includes:

- `network_uid`, `revision`
- `gateways[]`: `peer_id`, `display_name?`, `region?`, `relay_addrs?`, `capabilities?`, `forward_mode?`, `mappings[{real_prefix,virtual_prefix,mode,conflict_group?}]`, `last_seen?`
- `clients[]`: `device_id`, `user_id?`, `username?`, `device_name?`, `peer_id`, `virtual_ip`, `platform?`, `app_version?`, `last_seen?`
- `online_clients`: number of clients in the snapshot, not an independent liveness probe

There is no `/v1/networks/{network}/status` subroute; aggregated status is available only in the `overlay` field of `/v1/healthz`.

## Audit

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/v1/audit` | Paginated query (administrator) |
| `GET` | `/v1/audit/export` | Streaming export as JSONL/CSV (administrator) |

Query parameters:

- `actor`, `action`: exact match with leading and trailing whitespace removed.
- `limit`: default 100, maximum 500.
- `before_id`: cursor, returns events with `id < before_id`.

The response is `{"events":[...]}`; when the page is full, `next_before_id` is included. Events include `id`, `at`, `actor`, `roles`, `method`, `action`, `target`, `detail?`, `ip?`, `chain_seq?`, `hash_version`, `prev_hash?`, and `hash?`.

Export:

- `format=jsonl|csv`, default JSONL.
- `from`/`to` support RFC3339Nano or `YYYY-MM-DD`; when a date-only value is supplied, `to` includes that entire day.
- At most 100,000 rows; on truncation, sets `X-Audit-Truncated: true` and a trailer.
- CSV escapes cells starting with `= + - @` for formula injection.

The main audit actions include: `login.success`, `login.failure`, `password.change`, `user.create`, `admin.reset_password`, `user.enable`, `user.disable`, `user.role`, `network.create`, `network.delete`, `member.add`, `member.remove`, `node.revoke`, `gateway_invite.create`, `gateway_invite.revoke`, `gateway_invite.redeem`, `device.revoke`, `relay.rename`, `gateway.rename`, `relay.config`, `overlay_access_grants.put`, `audit.export`, `admin.ensure_admin`.

## Error format

Error responses are usually:

```json
{"error": "invalid_access_grant"}
```

Common status codes:

| Status code | Meaning |
| --- | --- |
| 400 | Invalid parameters/JSON, old fields, invalid access grant |
| 401 | Not logged in, session invalid, account disabled |
| 403 | Insufficient permissions, write operation by read-only network member, Origin mismatch |
| 404 | Path/network/member not found, or caller is not a network member |
| 409 | Gateway ownership ambiguity, duplicate name, owner removal, deletion of a non-empty network |
| 429 | Login lockout, invitation creation limit |
| 503 | Session/storage unavailable, overlay not enabled |

Write requests must first pass authentication and then Origin validation; therefore, unauthenticated access to a removed path usually returns 401 rather than 404.
