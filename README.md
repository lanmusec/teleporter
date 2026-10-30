# teleporter

[English](README.md) | [简体中文](README.zh-CN.md)

teleporter is a self-hosted **L3 overlay secure access system**. It maps real
LANs in different regions into a single virtual network, allowing authorized
users to access specific hosts (TCP/UDP/ICMP) from their own devices. Clients do
not install a default route or modify system DNS, and no client needs to be
installed on the LAN side.

The main branch is **overlay-only**: the proxy stack has been removed, and
SOCKS/HTTP/system proxy, fake-IP, and compatibility fallback paths are no longer
provided.

> Documentation updated: 2026-10-27. The documentation follows the current code,
> sample configurations, and deployment scripts; see
> [docs/README.md](docs/README.md) for the index.

## Core Features

- **Access by destination, not by application**: clients install only the `/32`
  or virtual prefix routes corresponding to their access grants. Other traffic
  remains direct, and applications do not need proxy support.
- **Real addresses preferred, virtual addresses on conflict**: when the same
  real `/32` is repeated across sites or conflicts with an existing local route,
  the helper does not override the local route and uses the center-assigned
  virtual address instead.
- **Default deny**: an access grant (AccessGrant) constrains the user, target,
  and protocol/port together; the gateway is the final enforcement point.
- **relay-first data plane**: overlay traffic starts on `trelay`'s libp2p
  Circuit Relay v2 and opportunistically upgrades to a libp2p DCUtR direct path
  when both peers enable it; relay remains the fallback. Multiple relay
  reservations, RTT ordering, health probing, and failover are supported.
- **Multi-site**: a network can register multiple `tgateway` instances; the
  optional `site_mesh` enables real-address access between LANs, and overlapping
  prefixes communicate through virtual addresses using nftables prefix NAT.
- **Recoverable**: client/gateway leases and automatic rejoin, helper journal
  crash recovery, overlay state recovery after a center restart, and fail-closed
  behavior on gateway failure.
- **Operable**: console (Simplified Chinese/Traditional Chinese/English), global
  audit hash chain, Prometheus metrics, systemd/compose deployment, and offline
  installation packages.

## Architecture

```text
                              ┌───────────────────────────────────┐
                              │ tcenter                           │
                              │ 用户/设备 · 网络 · 访问授权 · 审计 │
                              │ PostgreSQL · 管理 API · 控制台     │
                              └───────────────┬───────────────────┘
                                              │ 控制协议（libp2p/QUIC）
              ┌───────────────────────────────┼───────────────────────────────┐
              │                               │                               │
      ┌───────▼────────┐              ┌───────▼────────┐              ┌───────▼────────┐
      │ trelay          │              │ tgateway A     │              │ tgateway B     │
      │ Circuit Relay 2 │◄────────────►│ TUN + nft NAT  │              │ TUN + nft NAT  │
      └───────┬────────┘   relayed    └───────┬────────┘              └───────┬────────┘
              │      站点互访也经 relay           │                               │
      ┌───────▼────────┐                LAN A（真实网段）              LAN B（真实网段）
      │ tporter         │
      │ engine + helper │
      │ Electron UI     │
      └─────────────────┘
```

- **Control plane**: `tcenter` handles enrollment, virtual addresses and the
  site table, access grants/ACLs, leases, revision delivery, and audit
  aggregation.
- **Data plane**: `tgateway` and `tporter` establish `/p2p-circuit` data streams
  only through `trelay`; `trelay` forwards encrypted streams and does not parse
  or route IP.
- **Management plane**: the console is served same-origin by nginx, which
  reverse-proxies `/v1` to `tcenter`; by default it listens only on the local
  host.

A typical access flow:

1. An administrator generates a one-time invitation for the network in the
   console; `tgateway` redeems it and registers its real prefix.
2. The administrator creates an access grant: name + real LAN `/32` +
   protocol/port. Every network member can reach it.
3. `tporter` logs in and joins the network, receiving a client virtual IP,
   virtual prefixes, and the list of grants accessible to that user.
4. The privileged helper adds only VIP/virtual prefix routes; in real access
   mode, it installs an exact `/32` route for the granted target.
5. Packets reach the target site's gateway through `trelay`; the gateway
   enforces the ACL and performs DNAT/SNAT according to the mode.

## Repository Layout

| Path | Contents |
| --- | --- |
| `center/` | `tcenter` control plane, management HTTP API, overlay state, and PostgreSQL store |
| `center/console/` | React + Vite + TypeScript + Ant Design management console |
| `relay/` | `trelay`: Circuit Relay v2, the mandatory data plane for overlay v1 |
| `gateway/` | `tgateway`: Linux overlay gateway (TUN + nftables NAT/ACL) |
| `porter/engine/` | `tporter-engine`: client overlay engine (enroll/join/sync/relay data plane) |
| `porter/nethelper/` | `tporter-net-helper`: privileged TUN/utun helper and authenticated packet conduit |
| `porter/ui/` | Electron desktop shell (Bind/Home/Networks/Device/Settings/Logs) |
| `shared/` | Shared packages for address mapping, overlay frames, ACL, helper protocol, relay selection, and more |
| `proto/` | Overlay control protocol and wire capability definitions |
| `deploy/` | Center/relay compose, nginx, systemd, gateway installer packages, and offline bundles |
| `test/overlay/` | Isolated Linux E2E scripts, headless client, and acceptance evidence |
| `test/platform/` | Platform smoke scripts (such as the macOS privileged helper) |
| `docs/` | Architecture, deployment, operations, reference, and development documentation; see [docs/README.md](docs/README.md) for the index |
| `spikes/` | Linux overlay PoC binaries |

## Components

| Component | Build command | Artifact | Notes |
| --- | --- | --- | --- |
| `tcenter` | `make build` | `bin/tcenter` | Control plane; management API defaults to `127.0.0.1:8090` |
| `trelay` | `make build` | `bin/trelay` | Relay; deployed in a data center or region |
| `tgateway` | `make gateway` / `make gw-pkg` | `bin/tgateway-linux-amd64` / offline package | Linux, root, systemd |
| `tporter-engine` | `make engine` | `bin/tporter-engine` | Host platform, packaged with Electron |
| `tporter-net-helper` | `make nethelper-host` | `bin/tporter-net-helper` | Host platform privileged component |
| headless client | `make client-driver` | `bin/tporter-client-driver` | For isolated E2E only, not released |
| Console | `make web` | `center/console/dist` | Served by nginx |
| Center offline package | `make center-pkg` | `dist/teleporter-center-<version>.tar.gz` | tcenter + PostgreSQL/nginx/console images |
| Relay offline package | `make relay-pkg` | `dist/teleporter-relay-<version>.tar.gz` | trelay image for a separate relay host |
| Gateway offline package | `make gw-pkg` | `dist/tgateway-<version>-linux-{amd64,arm64}.tar.gz` | Includes systemd/install/uninstall |

## Key Models

### Addresses

| Concept | Default | Description |
| --- | --- | --- |
| overlay overall pool | `10.240.0.0/12` | Must not conflict with real subnets |
| Client virtual IP | `10.240.0.0/16` | One stable VIP per device |
| Network virtual segment | `10.241.0.0/16` | Each real prefix is assigned a virtual prefix with the same mask |
| Gateway reserved range | `10.240.255.0/24` | Reserved range, excluded from allocation; the current gateway TUN is an unnumbered interface |

Real prefixes are mapped to the network virtual segment with the **same mask**,
so virtual addresses are stable and reversible. Duplicate real subnets across
networks are a normal scenario; duplicate prefixes within the same network form
a conflict group, and all targets in that group use virtual addresses.

The access mode is recommended by the center and finally determined by the
helper:

- `real`: install an exact real `/32` route; packets do not have their
  destination address rewritten.
- `virtual`: install a virtual prefix route; the target gateway DNATs to the
  real address.
- Fallback reasons include `real_address_unavailable`, `duplicate_real`,
  `local_route_conflict`, and `capture_unsupported`/`capture_disabled` for
  headless or no-capture paths. The default route and the helper's own TUN/utun
  routes do not count as conflicts; any other matching route or local interface
  address is treated as a local conflict, avoiding hijacking existing
  VPN/network configurations.

### AccessGrant

An access grant is currently the only authorization management object. Each
grant contains: name, owning network and site, real `/32`, center-derived
virtual `/32`, protocol/port, and enabled state. Every user joined to the
network can access an enabled grant. During gateway sync, the center signs
per-user session authorizations and delivers accessible resource names and
addresses to clients; unauthorized traffic is denied by default.

The management API is `GET/PUT /v1/networks/{network}/access-grants`, with the
field consistently named `access_grants`. The legacy `/targets` endpoint
provides no alias.

### Versions and Protocols

- Center overlay state: v4 (Goose migration `0024`).
- Gateway cache: v2 (diagnostic snapshot, currently not used for startup
  recovery); helper journal: v3.
- helper protocol: `1.2` (capability `access-grant-routes-v1`).
- engine control channel: `1.1`.

Upgrades are a **hard cutover**: the center, console, gateway, engine, and helper
must be upgraded together; mixed versions are not supported. Before upgrading,
you must back up PostgreSQL, the center identity, the gateway cache/journal,
center/relay configuration and relay identity, and configuration files.

## Quick Start

### Requirements

- Go 1.26+
- Node.js 24+ (console and Electron builds)
- Docker + Compose v2 (center/relay)
- Linux root, `/dev/net/tun`, `iproute2`, nftables (gateway and E2E)
- Scenarios using nftables prefix NAT (virtual prefixes, `site_mesh`) require
  Linux kernel ≥ 5.8

### Build

```bash
make build        # bin/tcenter、bin/trelay（当前平台）
make build-all    # Linux amd64/arm64 tcenter/trelay/tgateway
make web          # center/console/dist
```

### Start the Control Plane

Build the center and relay packages and deploy them on separate hosts:

```bash
make center-pkg   # dist/teleporter-center-<version>.tar.gz
make relay-pkg    # dist/teleporter-relay-<version>.tar.gz
```

Unpack the center package and configure `configs/tcenter.compose.yaml`; generate
`admin_password_hash` with:

```bash
htpasswd -bnBC 10 "" 'your-password' | tr -d ':\n'
```

Then run `./up.sh` in the center package directory. On the relay host, unpack
the relay package and run `./up.sh` with `TCENTER_MULTIADDR` and
`TRELAY_ANNOUNCE_ADDR` (see the package README). The center host owns `4001/udp`
and the console; the relay host owns `4002/udp`. See
[docs/deployment/control-plane.md](docs/deployment/control-plane.md) and
[docs/deployment/relay.md](docs/deployment/relay.md).

- Console: `https://127.0.0.1:8443` (self-signed certificate; `8080` redirects
  to HTTPS)
- For public deployments see [deploy/README.md](deploy/README.md); do not expose
  the console directly to the public internet

### Deploy a Gateway

```bash
make gw-pkg
tar xzf dist/tgateway-<version>-linux-amd64.tar.gz
cd tgateway-<version>-linux-amd64
sudo ./install.sh --config /path/to/tgateway.yaml
```

Before the first startup:

1. On the network details page in the console, click "Add Gateway" to generate a
   single-use invitation valid for 30 minutes.
2. Fill in `enroll_token`, `real_prefixes`, `lan_iface`, and
   `tcenter_endpoints` in `tgateway.yaml` (`tcenter_endpoints` must include
   `/p2p/<center-peer-id>`).

An enrolled gateway re-registers on restart using `known_peers`; it is
recommended to remove the old invitation from the configuration. Each gateway
must use its own invitation and cannot share one. See
[deploy/gateway/README.md](deploy/gateway/README.md) for details.

After enabling `site_mesh`, the default gateway of each LAN host must point to
the local `tgateway`, or static routes for the real/virtual line prefixes of
other sites must be added on the LAN router.

### Run the Client

Linux / macOS:

```bash
./porter/build-linux-macos.sh
```

Windows build entry point (the NSIS installer registers the LocalSystem capture
service; the MSI installs the app and installs/repairs the service through UAC
on first use):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
```

Local development:

```bash
make engine nethelper-host
cd porter/ui
npm ci
npm run dev:renderer    # 终端 1：Vite
npm run dev:electron    # 终端 2：Electron
```

On Linux, the privileged helper is started via `pkexec`; on macOS, via
`osascript`. On Windows the helper runs as a LocalSystem service, with logs at
`%ProgramData%\tporter\net-helper\nethelper.log`. macOS helper logs are at
`<userData>/nethelper.log`, and Linux helper output goes to `<userData>/app.log`
of the main process. To uninstall on macOS, use `./porter/uninstall-macos.sh`;
do not drag the app directly to the Trash.

### Console Development

```bash
cd center/console
npm ci
npm run dev
```

Production build: `npm run build` or `make web` at the repository root. The
console supports Simplified Chinese, Traditional Chinese, and English, and
verifies that its own build version matches the `tcenter` version.

## Ports and Connectivity

| Port | Component | Purpose | Exposure |
| --- | --- | --- | --- |
| `4001/udp` | `tcenter` (center host) | Relay/gateway/client registration and overlay control (libp2p/QUIC) | Reachable by relays, gateways, and clients |
| `4002/udp` | `trelay` (relay host) | Circuit Relay v2 data plane | Reachable by gateways and clients |
| `8090/tcp` | `tcenter` | Management HTTP API | Container/local only, reverse-proxied by nginx |
| `9101/tcp` | `tcenter` | Prometheus metrics | loopback |
| `8443/tcp` | Console | HTTPS (`8080` redirects) | loopback by default |
| `9102/tcp` | `tgateway` | Prometheus metrics | loopback |
| `9103/tcp` | `tgateway` | Health/status | loopback |

Production deployments separate the center and relay: allow UDP `4001` on the
center host and UDP `4002` on the relay host; the relay also needs outbound UDP
4001 to the center. If only TCP 443 is allowed, the console can be opened, but
gateways and clients cannot register and data cannot be transferred. The libp2p
listener port of `tgateway` is used only for registration and Node keepalive; the
data plane always goes through the relay, and inbound traffic on that UDP port
can be closed on the
firewall.

## Testing and Acceptance

```bash
# Go
make vet
make check-layout
make test          # go test ./...

# 控制台
cd center/console && npm ci && npm test && npm run build

# Electron
cd porter/ui && npm ci && npm test && npm run typecheck && npm run build
```

Tests involving PostgreSQL use a disposable database specified via
`TELEPORTER_TEST_PG_DSN`; the test database/role must be deleted after testing.

Isolated E2E (requires Linux root and disposable network resources):

```bash
make build-all
make gateway
make client-driver
make nethelper
# 之后按 test/overlay/README.md 运行具体脚本
```

Covered scenarios include: real center + PostgreSQL, ICMP/TCP/UDP, access
grants and default deny, relay failover, gateway/engine/helper restarts, leases
and re-join, multi-site real/virtual access, same-address conflicts, revocation
cleanup, and cleanup of DNS and host remnants.

> **Security constraint**: the E2E scripts create TUN/netns/nft rules and modify
> `ip_forward`. Run them only on disposable test hosts or isolated environments,
> never against a production center or production gateway. Test credentials are
> passed only through environment variables; do not write them to the
> repository, scripts, or logs.

## Platform Support

| Capability | Linux | macOS | Windows |
| --- | --- | --- | --- |
| `tcenter` / `trelay` | ✅ Deployment target (amd64/arm64) | ✅ Local development build | — |
| `tgateway` | ✅ Production implementation | ❌ | ❌ |
| `tporter-engine` | ✅ Full E2E | ✅ Builds and is used with the app | ✅ Builds and is used with the app |
| Privileged net-helper | ✅ Full E2E | ⚠️ Privileged smoke passed; launchd/signing pending | ✅ Wintun + named pipes + LocalSystem service |
| Electron client | ✅ Build/package | ✅ Build/package (unsigned) | ✅ Build/package; NSIS registers the capture service |

Scenarios using nftables prefix NAT (virtual prefixes, `site_mesh`) require
kernel ≥ 5.8; the current explicit preflight runs only when `site_mesh` is
enabled. E2E has been completed on isolated Ubuntu 24.04 / 6.8 and CentOS
Stream 9 aarch64 / 5.14 environments; target x86_64 hosts still require separate
deployment acceptance.

## Current Limitations

- **relay is a mandatory path**: client or gateway direct connections/hole
  punching are not supported; a single-relay deployment remains an availability
  single point of failure, and multiple relays provide failover but do not
  aggregate single-flow bandwidth.
- **No gateway HA**: gateway failures are handled by client reconnection, center
  lease reclamation, and administrators.
- IPv6 overlay, L2 broadcast/multicast, and full cross-network mDNS are not
  supported; clients cannot access each other.
- IPv4 fragmentation is not supported; MTU defaults to 1350 (helper allows
  576–9000), and large packets rely on DF/PMTUD.
- The same real `/32` cannot be used to access two machines via real addresses at
  the same time; all targets in a conflict group must use virtual addresses.
- The product is private single-tenant with local username/password only; OIDC,
  MFA, self-service registration, and billing are not provided.
- Windows uses a LocalSystem helper service and a Wintun adapter. The MSI
  installs the app only and installs/repairs the service through UAC on first
  use; uninstalling the MSI leaves the service and
  `%ProgramData%\tporter\net-helper` for manual removal. macOS launchd,
  signing/notarization, and sleep/network-switch recovery remain to be completed.
- The control plane and client protocols use a hard cutover; old-version binaries
  or old configuration keys cannot be mixed in.

## Documentation

See [docs/README.md](docs/README.md) for the complete index. Common entry points:

- Architecture and models: [docs/architecture.md](docs/architecture.md)
- Deployment overview: [docs/deployment/README.md](docs/deployment/README.md)
- Center deployment: [docs/deployment/control-plane.md](docs/deployment/control-plane.md)
- Relay deployment: [docs/deployment/relay.md](docs/deployment/relay.md)
- Gateway deployment: [docs/deployment/gateway.md](docs/deployment/gateway.md)
- Client: [docs/deployment/client.md](docs/deployment/client.md)
- Operations and troubleshooting: [docs/operations/README.md](docs/operations/README.md)
- Upgrade and rollback: [docs/operations/upgrade.md](docs/operations/upgrade.md)
- API/configuration/protocols/metrics: [docs/reference/README.md](docs/reference/README.md)
- Development and testing: [docs/development/README.md](docs/development/README.md)
- Component READMEs: [deploy/README.md](deploy/README.md),
  [porter/README.md](porter/README.md), [test/overlay/README.md](test/overlay/README.md)

## Security and Operations

- The console listens only on loopback by default; prefer SSH tunnels for remote
  access. If public exposure is truly required, terminate TLS in nginx and set
  `admin_cookie_secure: true`.
- Keep metrics and health endpoints on loopback or restricted by a firewall; do
  not expose the `tcenter` management API directly.
- The first startup must explicitly provide a source for the administrator
  password; do not save real passwords, password hashes, invitation tokens, or
  device keys in the repository, documentation, or commits.
- Before upgrading, back up PostgreSQL (including `teleporter_overlay_state`),
  the center identity, gateway cache/journal, center and relay configuration,
  relay identity, and old configuration files. If state migration fails, the
  center exits fail-closed.
- Gateway invitations are stored only as SHA-256 and are redeemed once; plaintext
  appears only once in the creation response. Do not log or reuse them.
- The effective boundary of the helper control plane is socket permissions
  (0700/0600) + UID; the current control handshake does not validate the token,
  so do not treat the token as independent remote authentication.
- After deleting test resources, confirm that no TUN interfaces, routes, nft
  tables, processes, or databases remain; at E2E completion, the scripts compare
  DNS and host listening snapshots.
