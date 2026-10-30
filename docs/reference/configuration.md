# Configuration Reference

[English](configuration.md) | [简体中文](configuration.zh-CN.md)

## General rules

- Server configuration uses strict YAML decoding (`KnownFields(true)`): any unknown key causes startup failure, and old configuration is not silently ignored.
- Configuration must be nested under the corresponding top-level key: `tcenter:`, `trelay:`, or `tgateway:`.
- Duration fields must be written as strings, for example `30s`, `1h`, or `500ms`.
- There is no default configuration file path; specify it with `-c/--config`.
- Example files:
  - `deploy/center/configs/tcenter.example.yaml`
  - `deploy/relay/configs/trelay.example.yaml`
  - `deploy/gateway/configs/tgateway.example.yaml`

## tcenter

```yaml
tcenter:
  listen:
    - /ip4/0.0.0.0/udp/4001/quic-v1
  identity_key: /var/lib/teleporter/tcenter.key
  http_listen: 127.0.0.1:8090
  metrics_listen: 127.0.0.1:9101
  lease_ttl: 60s
  enroll_endpoints: []
  store:
    dsn: postgres://...
  overlay:
    pool: 10.240.0.0/12
    client_pool: 10.240.0.0/16
    network_pool: 10.241.0.0/16
    reserved: [10.240.255.0/24]
    renew_interval: 30s
    lease_ttl: 90s
    gateway_lease_ttl: 90s
    access_grant_real_access: true
  admin_user: admin
  admin_password_hash: "$2a$..."
  admin_cookie_secure: true
  session_backend: memory
  log:
    level: info
```

| Key | Default | Description |
| --- | --- | --- |
| `listen` | `[/ip4/0.0.0.0/udp/4001/quic-v1]` | libp2p listen addresses; gateways and clients must be able to reach them |
| `identity_key` | none | Required; if absent, a 0600 file is generated automatically |
| `private_network_key` | none | Optional PSK file, hex and at least 32 bytes; QUIC listeners cannot be used when enabled |
| `http_listen` | `127.0.0.1:8090` | Management HTTP API; should only be exposed through nginx |
| `metrics_listen` | empty (disabled) | Prometheus metrics; the example configuration uses `127.0.0.1:9101` |
| `lease_ttl` | `60s` | Registry node lease, must be > 0 |
| `enroll_endpoints` | empty | Public center transport multiaddrs (without `/p2p`) exposed via `/v1/healthz`; the console appends the center PeerID when generating gateway/client setup |
| `store.dsn` | empty | Empty means in-memory storage (development only); PostgreSQL automatically runs Goose migrations |
| `overlay.pool` | `10.240.0.0/12` | Overall overlay address pool |
| `overlay.client_pool` | `10.240.0.0/16` | Client virtual IP pool |
| `overlay.network_pool` | `10.241.0.0/16` | Network virtual segment pool |
| `overlay.reserved` | `[10.240.255.0/24]` | Reserved range |
| `overlay.renew_interval` | `30s` | Client/gateway renewal interval |
| `overlay.lease_ttl` | `90s` | Client overlay binding lease; must be ≥ renew_interval |
| `overlay.gateway_lease_ttl` | `90s` | Gateway site lease; must be ≥ renew_interval |
| `overlay.access_grant_real_access` | `true` | Allow recommending real addresses and signing real `/32` grants; when disabled, all traffic uses virtual addresses |
| `admin_user` | `admin` | Administrator username created on first startup |
| `admin_password` | empty | Plaintext password (≤72 bytes), development only; choose one of this and the hash |
| `admin_password_hash` | empty | bcrypt hash, takes precedence over plaintext |
| `admin_cookie_secure` | `false` | Should be set to `true` when placed behind TLS |
| `session_backend` | `memory` | `memory` or `redis` |
| `redis.addr` | none | `host:port`; required when `session_backend: redis` |
| `redis.password` / `redis.db` / `redis.tls` | empty / `0` / `false` | Redis connection options |
| `log.level` | `info` | Log level |

### Startup bootstrap

- When the user table is empty, the center must create the first administrator from `admin_password_hash` or `admin_password`; if neither is provided, startup fails.
- At least one enabled administrator is required at startup; if there is none, the service fails closed.
- Multi-instance deployments must use Redis and have all instances share the same PostgreSQL; when Redis is unavailable, authentication returns 503 and does not fall back to memory.

### overlay validation

- All address pools and reserved ranges must be valid prefixes.
- `renew_interval`, `lease_ttl`, and `gateway_lease_ttl` must be positive.
- Both leases must be ≥ `renew_interval` to avoid expiring immediately after renewal.
- If `overlay.pool` is empty, overlay validation is skipped and runtime defaults are used; production configurations should explicitly specify the address pools.

Session authorization TTL is derived from `overlay.renew_interval` as
`clamp(3 × renew_interval, 60s, 300s)`; there is no separate configuration key.
Clients refresh at half the renew interval, and gateways fail closed when the
authorization expires.

## trelay

```yaml
trelay:
  listen:
    - /ip4/0.0.0.0/udp/4002/quic-v1
  identity_key: /var/lib/teleporter/trelay.key
  tcenter_endpoints:
    - /ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo...
  register_interval: 30s
  announce_addrs:
    - /ip4/203.0.113.10/udp/4002/quic-v1
  limits:
    max_circuits: 16
    reservation_ttl: 1h
    buffer_size: 2048
  log:
    level: info
```

| Key | Default | Description |
| --- | --- | --- |
| `listen` | `[/ip4/0.0.0.0/udp/4001/quic-v1]` | Relay listen addresses; compose deployments use `4002/udp` |
| `identity_key` | none | Required; generated automatically if absent |
| `private_network_key` | none | Optional PSK; QUIC cannot be used when enabled |
| `tcenter_endpoints` | none | Required; full center transport address including `/p2p/<center-peer-id>`; the relay may be on a different host |
| `register_interval` | `30s` | Interval for registering with the center, must be positive and materially below the center registry lease (default 60s) |
| `announce_addrs` | empty | Externally announced addresses; when empty, non-loopback listen addresses are used, and startup fails if all are loopback. Production/NAT deployments must set the public address. |
| `limits.max_circuits` | `16` | Maximum number of circuits per relay |
| `limits.reservation_ttl` | `1h` | Reservation validity period |
| `limits.buffer_size` | `2048` | Forwarding buffer size |
| `log.level` | `info` | Log level |

The region, reservation limit, and circuit quotas are not configured locally: the center delivers them via `PUT /v1/relays/config`, and they take effect after restart. A `max_reservations=0` delivered by the center is treated as an error by the relay; the circuit duration and byte limits must both be 0 or both be positive.

## tgateway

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
    region: ""
    max_reservations: 8
    discovery_interval: 60s
    health_interval: 20s
  sync:
    wait: 5s
    retry_interval: 1s
  policy:
    max_stale: 0s
  site_mesh:
    enabled: false
    connect_timeout: 10s
    min_backoff: 1s
    max_backoff: 30s
    queue_size: 256
  direct:
    enabled: true
    psk_allowed: false
    migration_cooldown: 30s
  state_cache: /var/lib/teleporter/tgateway-state.json
  metrics_listen: 127.0.0.1:9102
  health_listen: 127.0.0.1:9103
  log:
    level: info
```

| Key | Default | Description |
| --- | --- | --- |
| `enroll_token` | empty | One-time gateway invitation; after the first enrollment, it is taken over by `known_peers` |
| `identity_key` | none | Required; gateway identity |
| `listen` | `[/ip4/0.0.0.0/udp/4001/quic-v1]` | Registration/keepalive listener; data is relay-first and may upgrade to a DCUtR direct path (allow inbound UDP for direct QUIC) |
| `private_network_key` | none | Optional PSK |
| `tcenter_endpoints` | none | Required; must contain `/p2p/<center-peer-id>` |
| `region` | empty | Site display name; not a unique identifier |
| `real_prefixes` | none | Required; IPv4 `/8`–`/30`, must already be masked and must not overlap |
| `lan_iface` | none | Required; LAN egress interface |
| `snat_address` | empty | SNAT address; when empty, the interface's first IPv4 address is used automatically |
| `tun.name` | `tpgw0` | TUN name, at most 15 characters |
| `tun.mtu` | `1350` | Range 576–9000 |
| `relay.addrs` | empty | When empty, relays are discovered from the center; each entry must contain `/p2p` |
| `relay.region` | empty | Only use relays in the specified region |
| `relay.max_reservations` | `8` | Maximum number of relays to reserve; 0 means unlimited |
| `relay.discovery_interval` | `60s` | Relay discovery interval |
| `relay.health_interval` | `20s` | Relay health check interval |
| `sync.wait` | `5s` | Long-poll wait, configuration range 0–15 seconds; the center server timeout is 15 seconds, and the practical usable value is about 13 seconds |
| `sync.retry_interval` | `1s` | Retry interval after a sync failure |
| `policy.max_stale` | `0s` | v1 reserved field; no effect |
| `site_mesh.enabled` | `false` | Enable LAN mutual access between gateways in the same network |
| `site_mesh.connect_timeout` | `10s` | Site stream connection timeout |
| `site_mesh.min_backoff` / `max_backoff` | `1s` / `30s` | Reconnect backoff |
| `site_mesh.queue_size` | `256` | Queue length per site, range 1–4096 |
| `direct.enabled` | `true` | Enable opportunistic DCUtR direct paths for client and site data; `false` restores relay-only |
| `direct.psk_allowed` | `false` | With `private_network_key`, direct stays disabled unless this is true (TCP hole punching only) |
| `direct.migration_cooldown` | `30s` | Minimum interval between direct-path migration attempts, range 1s–10m |
| `state_cache` | `/var/lib/teleporter/tgateway-state.json` | State cache path; the lock file and datapath journal are based on this path |
| `metrics_listen` | `127.0.0.1:9102` | Metrics; empty means disabled |
| `health_listen` | `127.0.0.1:9103` | `/healthz`, `/readyz`, `/status`; empty means disabled |
| `log.level` | `info` | Log level |

Additional notes:

- Direct paths reveal peer public IPs to each other; deployments that require relay-only privacy should set `direct.enabled: false` or use the client relay-only setting.
- `real_prefixes` must not overlap the overlay address pools; the center also rejects prefixes that conflict with the pools.
- Scenarios using nftables prefix NAT (virtual prefixes, `site_mesh`) require kernel ≥ 5.8; the current explicit preflight only runs when `site_mesh` is enabled, and other virtual address deployments should also verify nft support first.
- `state_cache` is currently used to write diagnostic state; the startup flow does not rely on it for recovery. The datapath journal is located at `<state_cache>.datapath` and is used to clean up its own resources after a crash.
- At runtime, the gateway creates the `ip tpgw` nft table, the `tpgw0` TUN, and per-VIP return routes; do not run two gateways that use the same TUN name or state cache on the same host.

## Client and helper

The client has no YAML configuration file:

- `tporter-engine` configuration comes from Electron-controlled JSON-RPC, command-line arguments, and the helper token.
- `tporter-net-helper` configuration comes from `run` subcommand arguments and a root-only token file. The current control handshake does not yet verify the token; the actual boundary is socket permissions + UID (see [protocols.md](protocols.md)).
- Desktop settings, identity, and logs are located in the Electron `userData` directory; the helper runtime socket is in `/tmp/tporter-nethelper-<uid>/` (Linux/macOS), and the journal is in `/var/lib/tporter-nethelper-<uid>/` or `/var/db/...`.
- The client does not install a default route or modify system DNS.

## Removed/renamed configuration

Strict decoding means old keys directly block startup:

- `overlay.target_real_access` → `overlay.access_grant_real_access`.
- tgateway's `proxy*`, `egress_cidrs`, and other proxy-stack keys have been removed; `enroll_token` is retained, but its semantics have changed to a network-level one-time invitation.
- trelay's local `region`, `limits.max_reservations`, and `limits.circuit_*` have been removed; they are now managed by the center via `PUT /v1/relays/config`.
- Old top-level role keys (such as `olreg`, `olrel`, `olgw`) are no longer accepted.

Before upgrading, rewrite the relevant sections against the example configurations; do not reuse old files.
