# teleporter deployment (overlay-only)

[English](README.md) | [简体中文](README.zh-CN.md)

The main branch has removed the proxy stack and retains only:

- `tcenter`: registration/device authentication, networks/nodes/gateway
  invitations/audit, and the L3 overlay control plane (join/sync/heartbeat/ACL)
- `trelay`: Circuit Relay v2, the mandatory data plane for overlay v1
- `tgateway`: Linux overlay gateway (TUN + nft prefix NAT/ACL, standalone
  installer package)
- Console: the tcenter management entry point

The legacy proxy client and tgateway have been archived (`archive/proxy-stack` /
`proxy-stack-05dfd46`); the overlay client has completed full E2E on Linux,
has passed a privileged helper smoke test on macOS, and can be packaged on
Linux/macOS/Windows. Windows uses a Wintun capture service registered by the
NSIS installer; the MSI installs/repairs it through UAC on first use. See
[`../docs/operations/upgrade.md`](../docs/operations/upgrade.md) for switching,
upgrading, and rollback.

```
tgateway (standalone Linux host) ──libp2p──> tcenter
        │
        └── via trelay ──> overlay client
```

## Ports

| Port | Purpose | Exposure |
| --- | --- | --- |
| `4001/udp` | tcenter libp2p: gateway/client registration and overlay control | Reachable by gateways and clients |
| `4002/udp` | trelay Circuit Relay v2: mandatory data plane for overlay | Reachable by gateways and clients |
| `127.0.0.1:8443` | Console HTTPS (`:8080` redirect) | Local host only by default; use an SSH tunnel for remote access |
| `127.0.0.1:9101` | Metrics | loopback |

v1 does not need to expose tcenter's 8090 management HTTP API (nginx
reverse-proxies `/v1` on the same origin). Cloud hosts must allow UDP 4001/4002
in the security group/firewall. The console listens on loopback 8443 by default;
if you explicitly expose it on TCP 443 via `CONSOLE_BIND_HTTPS=443`, allow TCP
443 as well. With TCP 443 alone, gateways and clients cannot register and the
relay cannot be used.

## Control plane (tcenter + PostgreSQL + trelay + console)

```bash
sudo deploy/up.sh
```

- `up.sh` builds the images, starts postgres/tcenter, extracts the tcenter
  PeerID from the logs, then renders `data/trelay.yaml` and starts trelay. The
  tcenter/trelay identities and generated relay configuration are in
  `deploy/data/`; PostgreSQL data is in the `pgdata` volume and Redis in the
  `redisdata` volume. `docker compose down` does not delete the volumes.
- Console: `https://127.0.0.1:8443` (self-signed certificate); the console is
  the only management entry point.
- Before the first start, configure `admin_password_hash` (or the
  development-only `admin_password`) and `admin_cookie_secure: true` in
  `deploy/center/configs/tcenter.compose.yaml`, then run `up.sh`. To generate
  the hash: `htpasswd -bnBC 10 "" 'your-password' | tr -d ':\n'`. With no users
  and no password source, tcenter exits fail-closed.
- A trelay behind a cloud host/EIP/NAT must configure public `announce_addrs`
  in `configs/trelay.compose.yaml.tpl` or the generated `data/trelay.yaml`, for
  example `/ip4/203.0.113.10/udp/4002/quic-v1`.

## Accounts, networks, and devices

- Global roles: `admin` (system administrator), `user` (can create networks and
  become an owner).
- Network owners manage members, gateway invitations, nodes/access grants
  (AccessGrant), and network deletion; read-only members can only view.
- Keep at least one enabled administrator; disabling/demoting the last
  administrator is forbidden.
- Global audit is viewed/exported on the console's "Audit" page and is visible
  only to system administrators.
- The Devices page (administrators only) manages PC device binding/revocation;
  revocation releases the overlay binding.

### Overlay access grants

The "Access Grants" page in the console's network details uses
`GET/PUT /v1/networks/{network}/access-grants`; both the request and response
field are `access_grants`. Each access grant (the API/domain object is
`AccessGrant`) has a required name and corresponds to one real LAN `/32` host;
the center automatically derives a unique virtual `/32` from the gateway
mapping and configures allowed users plus multiple protocol/port sets. Only
joined devices belonging to allowed users can access that host; unauthorized
traffic is denied by default. During gateway sync, the center expands users
into their current devices and generates virtual destination ACLs; it also
delivers the names and virtual addresses of resources accessible to allowed
users to the client home page. The old
`/v1/networks/{network}/targets` route returns 404, and the old
`{"targets":...}` request body returns 400; no alias compatibility is provided.
Clients receive only the real addresses within their own access grants;
unauthorized addresses are not delivered. The API/UI for manually editing
overlay ACLs per network has been removed; the underlying ACL compiler and
default deny are unchanged.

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
`up.sh` automatically builds when `center/console/dist` is missing; nginx
serves dist and reverse-proxies `/v1` to tcenter. `make web` can build it
separately.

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
not required. The compose configuration uses `depends_on.required`, which
requires a relatively recent Compose v2; for older versions, use a systemd
deployment or orchestrate manually.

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

## Offline package

```bash
make control-pkg    # dist/teleporter-control-<version>.tar.gz
```

It contains the tcenter/trelay images, the postgres/nginx/redis images, the
console dist, offline compose, and a one-command `up.sh`; the target host needs
only docker + compose. After extraction, run `./up.sh`; upgrades preserve
`data/`, manual configuration, and `certs/`; use `FORCE_LOAD=1` for the same
version tag. See the README inside the package for details.

## tcenter / trelay systemd (non-container deployment)

Copy `deploy/center/systemd/tcenter.service` and
`deploy/relay/systemd/trelay.service`, configure
`/etc/teleporter/{tcenter,trelay}.yaml` (see
`deploy/{center,relay}/configs/*.example.yaml`), and enable the services after
running `useradd --system teleporter`.

## Upgrade and migration

- The existing legacy proxy stack and the new main branch are incompatible; see
  [`../docs/operations/upgrade.md`](../docs/operations/upgrade.md) for upgrade,
  migration, and rollback.
- Do not delete historical migrations or the audit chain; proxy tables/fields
  remain dormant; future removal requires separate backup, export, and rollback
  drills.
- Legacy proxy ACLs/egress are not overlay ACLs/real_prefixes and must be
  manually rebuilt according to their semantics.
- The AccessGrant switch is a hard cutover: center, console, gateway, app, and
  net-helper must all be upgraded together; versions cannot be mixed. Old
  `/targets`, old JSON keys, old configuration keys, old capabilities, and the
  old helper protocol all fail explicitly.
- Before upgrading, back up PostgreSQL (including
  `teleporter_overlay_state`), the center identity, gateway cache/journal, relay
  configuration, and old configuration files. When the new center starts, Goose
  automatically runs 0022 to migrate overlay state from v2 to v3, then
  loads/restores it; with an old v2 snapshot or a failed migration, the center
  exits fail-closed and does not silently lose access grants.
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
