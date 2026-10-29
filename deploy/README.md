# teleporter deployment (overlay-only)

[English](README.md) | [简体中文](README.zh-CN.md)

The main branch has removed the proxy stack and retains only:

- `tcenter`: registration/device authentication, networks/nodes/gateway
  invitations/audit, and the L3 overlay control plane (join/sync/heartbeat and
  signed session authorization)
- `trelay`: Circuit Relay v2, the mandatory data plane for overlay v1
- `tgateway`: Linux overlay gateway (TUN + nft prefix NAT, user-space session
  authorization, standalone installer package)
- Console: the tcenter management entry point

The legacy proxy client and tgateway have been archived (`archive/proxy-stack` /
`proxy-stack-05dfd46`); the overlay client has completed full E2E on Linux,
has passed a privileged helper smoke test on macOS, and can be packaged on
Linux/macOS/Windows. Windows uses a Wintun capture service registered by the
NSIS installer; the MSI installs/repairs it through UAC on first use. See
[`../docs/operations/upgrade.md`](../docs/operations/upgrade.md) for switching,
upgrading, and rollback.

Production runs `tcenter` and `trelay` on separate hosts using the separate
center and relay offline packages described below. There is no all-in-one
Compose entry.

```text
center host:  tcenter + PostgreSQL + nginx/console
                     ▲
relay host:  trelay ─┘  (registers with tcenter)
                     ▲
gateway/client: relay-only data path
```

## Ports

| Port | Purpose | Exposure |
| --- | --- | --- |
| `4001/udp` | tcenter libp2p: relay/gateway/client registration and overlay control | Center host; reachable by relays, gateways, and clients |
| `4002/udp` | trelay Circuit Relay v2: mandatory data plane for overlay | Relay host; reachable by gateways and clients |
| `127.0.0.1:8443` | Console HTTPS (`:8080` redirect) | Center host only by default; use an SSH tunnel for remote access |
| `127.0.0.1:9101` | Metrics | Center host loopback |

v1 does not need to expose tcenter's 8090 management HTTP API (nginx
reverse-proxies `/v1` on the same origin). In production, allow UDP 4001 on the
center host and UDP 4002 on the relay host; the relay also needs outbound UDP
4001 to the center. The console listens on loopback 8443 by default; if you
explicitly expose it on TCP 443 via `CONSOLE_BIND_HTTPS=443`, allow TCP 443 as
well. With TCP 443 alone, gateways and clients cannot register and the relay
cannot be used.

## Accounts, networks, and devices

- Global roles: `admin` (system administrator), `user` (can create networks and
  become an owner).
- Network owners manage members, gateway invitations, nodes/access grants
  (AccessGrant), and network deletion; read-only members can only view.
- Keep at least one enabled administrator; disabling/demoting the last
  administrator is forbidden.
- Global audit is viewed/exported on the console's "Audit" page and is visible
  only to system administrators.
- Devices are managed from the user detail page in the console (administrators
  only); revocation releases the overlay binding.

### Overlay access grants

The "Access Grants" page in the console's network details uses
`GET/PUT /v1/networks/{network}/access-grants`; both the request and response
field are `access_grants`. Each access grant (the API/domain object is
`AccessGrant`) has a required name and corresponds to one real LAN `/32` host;
the center automatically derives a unique virtual `/32` from the gateway
mapping and configures allowed users plus multiple protocol/port sets. Only
active sessions of allowed users who are network members can access that host;
unauthorized traffic is denied by default. On sync/heartbeat, the center signs
one short-lived per-user `OverlaySessionAuthorization` per gateway; it does not
expand users into virtual destination ACLs. The center also delivers the names
and virtual addresses of resources accessible to allowed users to the client
home page. The old
`/v1/networks/{network}/targets` route returns 404, and the old
`{"targets":...}` request body returns 400; no alias compatibility is provided.
Clients receive only the resources within their own access grants;
unauthorized addresses are not delivered. The API/UI for manually editing
overlay ACLs per network has been removed; authorization is enforced per packet
in user space, and nftables provides only coarse fail-closed gates.

### Gateways and clients

The gateway installer package is built from `deploy/gateway/` (`make gw-pkg`);
see [`gateway/README.md`](gateway/README.md). The client installer package is
built by the scripts in [`../porter/README.md`](../porter/README.md): Linux/macOS
are usable, and Windows is usable with the NSIS installer (which registers the
LocalSystem capture service); the MSI installs/repairs the service through UAC
on first use. Existing legacy tgateway/PC clients are incompatible with the new
tcenter; before migration, do not deploy the new control plane directly to an
online center that still serves legacy clients.

## Console

The frontend project is in `center/console/` (React + Vite + TS + Ant Design).
`make web` builds `center/console/dist`, which the center package includes;
nginx serves it and reverse-proxies `/v1` to tcenter.

- Entry point: `https://127.0.0.1:8443`; use `CERT_EXTRA_IPS=<public IP>` to
  append SANs to the certificate, or place your own certificate and run
  `docker compose up -d --force-recreate console`.
- Exposing to the public network: set `CONSOLE_BIND_HTTP=80` and
  `CONSOLE_BIND_HTTPS=443` in `.env` in the compose directory, then run
  `docker compose up -d console`.
- Frontend development: `cd center/console && npm install && npm run dev`.

## Control-plane HA (multiple tcenters + Redis)

The default is `session_backend: memory`. With multiple instances behind a load
balancer, they must share Redis (and the same PostgreSQL); session stickiness is
not required. The center offline compose has no Redis dependency; start Redis
separately with the `ha` profile.

```bash
docker compose --profile ha up -d redis
```

```yaml
session_backend: redis
redis:
  addr: redis:6379
  password: ""
  db: 0
  tls: false       # production: private network + auth/TLS recommended
```

When Redis is unavailable, authentication endpoints return 503
`storage_unavailable` (fail-closed). Redis stores only runtime keys, never raw
cookies.

## Production center and relay packages

```bash
make center-pkg    # dist/teleporter-center-<version>.tar.gz
make relay-pkg     # dist/teleporter-relay-<version>.tar.gz
make packages      # both
```

The **center package** contains the tcenter image, PostgreSQL/nginx/redis
images, the console dist, a center-only compose file, and a center-only
`up.sh`. It has no trelay and no relay config. It prints the center PeerID and
writes `relay-bootstrap.env` with `TCENTER_MULTIADDR`. Configure
`configs/tcenter.compose.yaml` (`admin_password_hash` and
`admin_cookie_secure: true`) before the first start; see
[`../docs/deployment/control-plane.md`](../docs/deployment/control-plane.md).

The **relay package** contains only the trelay image, a relay-only compose file,
a config template, and an `up.sh`. On the relay host run:

```bash
TCENTER_MULTIADDR=/ip4/<center-public-ip>/udp/4001/quic-v1/p2p/<center-peer-id> \
TRELAY_ANNOUNCE_ADDR=/ip4/<relay-public-ip>/udp/4002/quic-v1 \
./up.sh
```

`TCENTER_MULTIADDR` is required and must contain the center PeerID. The announce
address is required for production; otherwise a Docker bridge address may be
advertised. Start the center first, then the relay. Both packages must be the
same version.

The target hosts need only Docker + Compose v2. See the README inside
each package and the bilingual docs under `docs/deployment/` for the full flow.

## tcenter / trelay systemd (non-container deployment)

In production, install the units on their respective hosts: tcenter on the center
host and trelay on the relay host. Copy
`deploy/center/systemd/tcenter.service` and
`deploy/relay/systemd/trelay.service`, configure
`/etc/teleporter/{tcenter,trelay}.yaml` (see
`deploy/{center,relay}/configs/*.example.yaml`), and enable the services after
running `useradd --system teleporter`. The relay config must contain the center
PeerID in `tcenter_endpoints`.

## Upgrade and migration

- The existing legacy proxy stack and the new main branch are incompatible; see
  [`../docs/operations/upgrade.md`](../docs/operations/upgrade.md) for upgrade,
  migration, and rollback.
- Do not delete historical migrations or the audit chain; proxy tables/fields
  remain dormant; future removal requires separate backup, export, and rollback
  drills.
- Legacy proxy ACLs/egress are not overlay session authorizations or
  `real_prefixes` and must be manually rebuilt according to their semantics.
- The AccessGrant switch is a hard cutover: center, console, gateway, app, and
  net-helper must all be upgraded together; versions cannot be mixed. Old
  `/targets`, old JSON keys, old configuration keys, old capabilities, and the
  old helper protocol all fail explicitly.
- Center and relay are separately packaged but must be upgraded together:
  upgrade the center first, confirm it is healthy, then upgrade the relay to the
  same version. The relay keeps its PeerID only if `data/trelay/` is preserved.
- Before upgrading, back up PostgreSQL (including
  `teleporter_overlay_state`), the center identity, gateway cache/journal, relay
  identity/configuration, and old configuration files. When the new center
  starts, Goose automatically runs 0022 to migrate overlay state from v2 to v3,
  then loads/restores it; with an old v2 snapshot or a failed migration, the
  center exits fail-closed and does not silently lose access grants.
- The configuration key is now `overlay.access_grant_real_access`; under strict
  YAML, the old `target_real_access` prevents startup. Gateway cache is raised
  to version 2 (`access_grants`) and helper journal to version 3
  (`access_grant_routes`); the helper protocol accepts only 1.2, and the engine
  control channel accepts only 1.1.
- Rollback: stop all new components → restore the pre-deployment backup, or
  after backup manually run Goose Down 22 (state returns to v2) → restore old
  configuration, gateway cache/journal → start old binaries. Old helpers cannot
  read v3 journals; you must clean up the new helper's resources or restore the
  pre-upgrade backup. See
  [`../docs/operations/upgrade.md`](../docs/operations/upgrade.md) for the
  complete procedure; real deployment rollback requires separate authorization.

## Offline recovery CLI

```bash
# Reset password (sets must_change_password; the redis backend also revokes sessions)
docker compose exec tcenter tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin

# Restore administrator role/enable account (break-glass)
docker compose exec tcenter tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin

# Verify the global audit hash chain
docker compose exec tcenter tcenter audit verify -c /etc/teleporter/tcenter.yaml
```
