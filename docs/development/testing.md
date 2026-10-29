# Testing

[English](testing.md) | [简体中文](testing.zh-CN.md)

## Layers

| Layer | Command | Description |
| --- | --- | --- |
| Go unit/integration | `make test` | `go test ./...`; some packages use an in-memory store |
| PostgreSQL | `TELEPORTER_TEST_PG_DSN=... go test ./...` | Migrations, concurrency, recovery; must use a disposable database |
| Static checks | `make vet`, `make check-layout` | vet and import boundaries |
| Console | `cd center/console && npm ci && npm test && npm run build` | Vitest + type checking + build |
| Electron | `cd porter/ui && npm ci && npm test && npm run typecheck && npm run build` | UI/main process tests |
| Isolated E2E | `test/overlay/*.sh` | Linux root, TUN/netns/nft/routes; disposable environments only |
| macOS smoke | `test/platform/macos-smoke.sh` | Privileged utun helper |

## PostgreSQL tests

```bash
TELEPORTER_TEST_PG_DSN='postgres://user:pass@127.0.0.1:5432/teleporter_test?sslmode=disable' \
  go test ./... -count=1
```

- Use a temporary database/role; do not write the production DSN into the repository or shell history.
- PostgreSQL tests run `TRUNCATE` on fixed tables; they must never be pointed at a production database.
- Delete the test database/role after testing.
- Migration tests run Goose Up/Down; do not point the test database at existing production data.

## Console and UI

```bash
cd center/console
npm ci
npm test
npm run typecheck
npm run build

cd porter/ui
npm ci
npm test
npm run typecheck
npm run build
```

If UI platform tests do not need to display a privilege escalation prompt, you can set `TPORTER_DISABLE_HELPER=1`; the
engine still joins the network and shows routes, but capture is disabled. If an external helper already exists, it can be
reused via `TPORTER_NETHELPER_ENDPOINT`/`TPORTER_NETHELPER_TOKEN_FILE`.

## Isolated E2E

### Prerequisites

- Linux root; `iproute2`, nftables, and python3.
- `/dev/net/tun`; permission to create netns/veth/TUN/nft and modify `ip_forward`.
- The real-center scripts require PostgreSQL.
- Provide test credentials and binary paths via environment variables; do not write credentials into the repository.
- Scripts use dedicated TUN, netns, and nft tables, and unique ports, and clean up on exit.
- Compare DNS and host listener snapshots before and after the run.

### Build

```bash
make build-all
make gateway
make client-driver
make nethelper
make overlay-poc
go build -o bin/overlay-center-poc ./center/cmd/overlay-center-poc
```

PoC scripts also require `BIN` (overlay-gateway-poc) and `CENTER_BIN` (overlay-center-poc); `make overlay-poc` builds
only the gateway PoC, and the center PoC must be built separately with `go build`.

### Scripts

| Script | Contents |
| --- | --- |
| `center-e2e.sh` | PoC center: join/lease/revocation |
| `center-rehydrate-e2e.sh` | PoC file snapshot restart/rehydrate |
| `netns-e2e.sh` | Static netns regression |
| `two-region-e2e.sh` | Two-region overlapping LAN |
| `member-removal-e2e.sh` | Member/user/device reclamation |
| `real-center-e2e.sh` | Real tcenter + PostgreSQL + optional trelay: access grants, lease/rejoin, restart, revocation, relay switchover |
| `gateway-e2e.sh` | Production `tgateway` + real tcenter + 2×trelay + 2 primary production engine clients + a duplicate-session client + 3 privileged net-helpers: TCP/UDP/ICMP, signed per-user session authorization, stable PeerID across logout/account switch, superseded-session handling, default deny, relay failover, lease rejoin, gateway/engine/helper restart, helper exit cleanup |
| `multi-site-e2e.sh` | Multi-site: 3×tgateway + 3×LAN, real/virtual access, site-to-site communication, restart, lease, helper crash recovery, and cleanup |
| `same-address-e2e.sh` | Two sites share a real prefix and the same `/32`; all use virtual addresses |
| `multi-site-conflict-e2e.sh` | Three-site conflict topology, virtual/virtual and real/virtual communication, prefix NAT, revocation, and cleanup |
| `phase-d-nat-spike.sh` | nft prefix NAT gate: TCP/UDP/ICMP, checksum, conntrack, MSS, fragmentation/DF, and concurrency |

`multi-site-conflict-e2e.sh` and `phase-d-nat-spike.sh` do not have the executable bit set in the repository; run them
with `bash <script>`. PoC scripts require `BIN`/`CENTER_BIN`; real-center scripts require
`BIN`, `TCENTER_BIN`, and `TP_CENTER_PASS`.

### Common environment variables

Specific variables are defined in the header comments of each script. Common variables:

- `TCENTER_BIN`, `TRELAY_BIN`, `TGATEWAY_BIN`, `CLIENT_BIN`, `NETHELPER_BIN`
- `BIN` (path to the PoC gateway `overlay-gateway-poc`; `gateway-e2e.sh` also falls back to it when `CLIENT_BIN` is unset)
- `STORE_DSN` (isolated PostgreSQL)
- `TP_CENTER_PASS` (test center administrator password)
- `RELAY_COUNT`, `RUN_CENTER_RESTART`, `RUN_FAILURE`, `RUN_RELAY_RESTART`
- `KEEP_LOGS=1` (preserve the `/tmp` artifacts; must clean up manually after troubleshooting)
- `DEBUG_HOLD=1` (preserve artifacts; must clean up manually afterward)

### Security constraints

E2E creates TUN, netns, veth, nft tables, and routes, and modifies `ip_forward`.

- **Run only on disposable test hosts or in isolated environments**; do not run against online centers, production gateways, or shared hosts.
- Do not stop or modify existing tgateway instances, VPNs, containers, or unrelated services.
- Pass test credentials only via environment variables; do not output plaintext invitations/passwords in logs.
- After finishing, delete the test database/roles, TUN interfaces, routes, nft tables, processes, and temporary directories.
- Acceptance on real hosts requires separate authorization; do not treat test scripts as routine operations tools.

For more script details, artifact cleanup, and acceptance records, see
[`../../test/overlay/README.md`](../../test/overlay/README.md).

## Platform smoke tests

macOS:

```bash
test/platform/macos-smoke.sh
```

Requires a real test center and privileged authorization; it verifies utun creation, VIP/routes, an unchanged default
route, ICMP/HTTPS/UDP DNS, and cleanup on exit. The main environment variables are `CENTER`, `TP_CENTER_PASS`, `DRIVER_BIN`,
and `HELPER_BIN`; the script also depends on `openssl`, `curl`, `ping`, `route`, `ifconfig`, and sudo.

Windows:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File test/platform/windows-smoke.ps1
```

Requires an elevated shell on a disposable Windows 10/11 host and a prior `porter\build-windows.ps1` run so
`bin\tporter-net-helper.exe` has the pinned `wintun.dll`/`wintun.json` beside it. The script installs an isolated
LocalSystem service (`tporter-smoke-*`), starts a real Wintun capture, kills the service to verify journal recovery,
checks the restarted service, and uninstalls the service and ProgramData root. It does not need a center. Do not run it
on a host with a production tporter service or a live `tporter0`/`tpsmoke` adapter.
