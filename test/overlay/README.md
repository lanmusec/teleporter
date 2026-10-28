# Overlay E2E

[English](README.md) | [简体中文](README.zh-CN.md)

These scripts validate the data/control planes of the tcenter + trelay + overlay
PoC and involve root, netns, TUN, nftables, routing, and Postgres operations.
**They may only be run on a disposable test host/isolated environment; running
them against an online registry (e.g. 152.32.234.225) or production gateways is
forbidden.**

> Exception record: the Phase B/C validation on 2026-10-26 completed this round
> of acceptance on the online-center host under explicit authorization (the main
> multi-site scenario had 113 PASS, including an isolated Postgres tcenter
> restart; B-2 same-address conflict had 32 PASS). The runs used dedicated
> bridges/netns and unique ports; runs requiring persistence used an isolated
> DB/role that was deleted afterwards. Production listener and DNS snapshots were
> compared before and after every run; see `evidence/README.md`. That
> authorization does not relax the above rules; future runs still require a
> disposable host or a new explicit exception.

## Current contract

- Management API: `GET/PUT /v1/networks/{network}/access-grants`,
  request/response field `access_grants`; the old `/targets` returns 404.
- capability: `access-grant-real-v1`; center configuration key
  `overlay.access_grant_real_access`.
- helper protocol 1.2, journal v3 (`access_grant_routes`); engine control channel
  1.1; client-driver ready JSON uses `access_grants`.
- Center state v3 is migrated from v2 by Goose 0022; tests must not use the
  online center or production DB.

## Prerequisites

- Linux root, `iproute2`, nftables, python3; real-center E2E also requires
  Postgres and `PSQL`/`coreutils`.
- The scripts create dedicated TUN/veth/netns resources and nft tables and clean
  them up on exit; there must be no resources with the same names.
- No existing tgateway/production service should be stopped/modified.
- Real-center scripts take parameters via environment variables; test
  credentials must not be written into the repository or script files.

## Scripts

| Script | Description |
| --- | --- |
| `center-e2e.sh` | PoC center: join/lease/revocation |
| `center-rehydrate-e2e.sh` | PoC center file snapshot restart/rehydrate |
| `netns-e2e.sh` | Static netns regression |
| `two-region-e2e.sh` | Two-region overlapping LAN |
| `member-removal-e2e.sh` | Real center member/user/device reclamation |
| `real-center-e2e.sh` | Real tcenter + Postgres + optional real trelay: access-grant sync and coarse destination gate, lease/rejoin, restart, revocation, relay failover, gateway Node liveness |
| `gateway-e2e.sh` | Production `tgateway` + real tcenter + 2×trelay + 2 primary production engine clients + a duplicate-session client + 3 privileged net-helpers: TCP/UDP/ICMP, signed per-user session authorization, stable PeerID across logout/account switch, superseded-session handling, default deny, relay failover, lease rejoin, gateway/engine/helper restart, helper exit cleanup |
| `multi-site-e2e.sh` | Isolated multi-site Phase B/C/E: tcenter (in-memory, or isolated Postgres + tcenter restart recovery when `STORE_DSN` is set) + 1×trelay + 3×tgateway + 3×LAN + engine/net-helper client; a separate one-time invitation is created for each gateway when its configuration is first generated; real/virtual access grants, per-user session authorization default deny, bidirectional LAN traffic with real source addresses, MTU/MSS, fail-closed, gateway/relay/tcenter restart, gateway lease expiry and re-registration, journal/capture recovery after a net-helper crash, spoofed source rejection, relay throughput/latency baseline, client disconnect cleanup, DNS unchanged, and host cleanup |
| `same-address-e2e.sh` | B-2 same-address conflict: two sites share a real prefix and the same `/32`; the center allocates distinct virtual prefixes, both client access grants use virtual, no real `/32` is installed, verifying ICMP/TCP/UDP, per-user session authorization default deny, DNS unchanged, and cleanup |
| `multi-site-conflict-e2e.sh` | E2E-D: three-site isolated topology; site1/site3 share `192.168.121.0/24` and site2 uses `192.168.122.0/24`; verifies center conflict groups/virtual prefix host bits, virtual/virtual and real/virtual mixed access, source/destination nft prefix NAT, destination-side visibility, security boundaries, tporter conflicting access grants, return to real after revocation, DNS, and host cleanup |
| `phase-d-nat-spike.sh` | D0 blocking gate: verifies kernel nft prefix SNAT/DNAT in isolated netns/TUN (TCP/UDP/ICMP, checksums, conntrack, host-bit offsets, MSS, concurrency, 2 MiB, DF/fragmentation, ICMP errors), and asserts that host routes/nft are unchanged |

`phase-d-nat-spike.sh` should only be run in a disposable Linux root environment;
it does not modify the host beyond dedicated bridges/netns/TUN and dedicated nft
tables. `TUN_MTU` can be overridden (default 1400), and `KEEP_LOGS=1` preserves
the `/tmp/tp-phase-d0.*` artifacts. On 2026-10-26, 29 checks passed on Ubuntu
24.04 / Linux `6.8.0-147-generic` / nftables `1.0.9`, and the conclusion was to
use kernel nft prefix NAT; on the same day, a disposable CentOS Stream 9 aarch64
VM (Linux `5.14.0-754.el9.aarch64`, nftables `1.0.9`) re-verified D0 29/29,
multi-site E2E 123/123, Postgres E2E 139/139, and conflict E2E 97/97. Deployment
acceptance on the production target x86_64 `5.14.0-742.el9.x86_64` still needs to
be performed on that host; see `evidence/README.md`.

`multi-site-e2e.sh` uses isolated Postgres when `STORE_DSN` is set, and by default
performs tcenter restart recovery (stable PeerID, overlay state restore,
gateway/client re-sync); `RUN_CENTER_RESTART=0/1` can explicitly override this.
Each gateway creates its own 30-minute, single-redemption enrollment invitation
via `POST /v1/networks/{network}/gateway-invites` when its configuration is first
generated; the invitation becomes invalid immediately after redemption, an
enrolled gateway re-registers using known_peers when it restarts, and any old
invitation kept in the configuration is ignored. The center limits each network
to 20 pending invitations and each user to 10 creations per minute, so the script
creates invitations lazily per gateway and does not share them. `RUN_FAILURE=1`
(the default) exercises gateway lease expiry after 6 seconds, site
removal/virtual prefix release/access grants retained but unavailable/revision
bump, gateway and relay restarts, and recovery checks after net-helper SIGKILL;
`RUN_RELAY_RESTART` can separately disable the relay restart. A frozen gateway
process keeps relayed site streams open, so this scenario uses the center lease
as the liveness backstop: it first asserts that data immediately fails closed,
then verifies site/route cleanup and recovery after lease expiry; immediate
peer-side withdrawal of the site stream is verified in the normal stop scenario.
At the end, the client exits gracefully via `SIGTERM`, and the test asserts that
the TUN, access-grant routes, conduit, and helper journal are all cleaned up and
the helper remains inactive. Test DB/role and staging must be deleted after the
test. Both scripts assert that client/host resolver files are byte-for-byte
unchanged and that there are no overlay nameserver/search entries or default
routes. The script header comments list all environment variables; test
credentials are passed only via environment variables and must not be written to
the repository or logs. On 2026-10-26, on a disposable Multipass Ubuntu 24.04 /
Linux `6.8.0-147-generic` VM, 121 PASS and 0 FAIL were recorded; after adding a
relay throughput/latency baseline (2 MiB TCP 323 ms, about 51.94 Mbit/s, ICMP RTT
2.190 ms) and a normal client disconnect cleanup assertion, the rerun produced
123 PASS, 0 FAIL; logs are in
`evidence/multi-site-e2e-phase-e-2026-10-26.log` and
`evidence/multi-site-e2e-phase-e-2026-10-26-rerun.log`.

`multi-site-conflict-e2e.sh` requires root, Linux kernel ≥ 5.8 (prefix NAT),
`iproute2`, nftables, and python3; the required environment variables are
`TP_CENTER_PASS` plus `TCENTER_BIN`, `TRELAY_BIN`, `TGATEWAY_BIN`, `CLIENT_BIN`,
and `NETHELPER_BIN` (arm64 hosts must rebuild with `GOOS=linux GOARCH=arm64`).
The script uses a dedicated bridge/netns/TUN/nft and unique ports, and the
in-memory center never touches the production DB; on exit it deletes all test
resources and compares production listener and DNS snapshots. `KEEP_LOGS=1`
preserves the `/tmp/tp-conflict-e2e.*` artifacts; they must be cleaned up manually
after troubleshooting. The success marker is `MULTI_SITE_CONFLICT_E2E_OK`. On
2026-10-26, 97 PASS and 0 FAIL were recorded on a disposable Multipass Ubuntu
24.04 / Linux `6.8.0-147-generic` / nftables `1.0.9` VM; after the Phase E
changes, a rerun on a VM of the same type still produced 97 PASS, 0 FAIL, with
results in `evidence/README.md`. When a site is newly created/reconfigured, a
gateway may receive peer streams for a site whose snapshot it has not yet
applied; the script allows `inbound_unknown_site` to appear, but requires all
known-site inbound streams to be established and the counter to stop growing
after convergence.

`real-center-e2e.sh`'s `BIN`/`TCENTER_BIN` point to Linux binaries built from the
current repository; optional `TRELAY_BIN`, `STORE_DSN`, `RELAY_COUNT`, etc. are
listed in the script header comments. Credentials are passed via environment
variables (e.g. `TP_CENTER_PASS`) and must not be committed. The script waits
past the registry TTL (default `REGISTRY_TTL=60` seconds, overridable) to confirm
that overlay gateways are still kept alive through `gateway_sync` and are not
removed by `/v1/networks/{id}/nodes`.

`gateway-e2e.sh` requires `TGATEWAY_BIN` (production gateway), `TCENTER_BIN`,
`TRELAY_BIN`, `CLIENT_BIN` (the production engine headless client built by
`make client-driver`), and `NETHELPER_BIN` (`make nethelper`). The client TUN is
created by the helper inside an isolated netns, and the engine only sends/receives
IPv4 packets through the token/UDS-authenticated packet conduit. It uses an
in-memory center by default; setting `STORE_DSN` uses isolated Postgres. The
script temporarily modifies `ip_forward` and creates TUN/netns/nft, restoring
them on exit; `DEBUG_HOLD=1` can preserve the environment for troubleshooting
(which must then be cleaned up manually). It requires Linux root and a disposable
netns and does not contact the online center.

Script coverage: two clients each receive an independent VIP; ICMP/UDP DNS/TCP
HTTPS; signed per-user session authorization and protocol/ports; stable PeerID
across logout and account switch; a duplicate same-account session supersedes
the old one; default deny; two-relay reservation and failover; graceful gateway
restart/SIGKILL (journal recovery); engine unlock with saved credentials after a
graceful restart; automatic re-join after a frozen client exceeds the overlay
lease TTL; engine rebuilding capture after net-helper SIGKILL; and both helpers
deleting TUN/routes/journal after a normal client exit. When `STORE_DSN` is set, it also
forces a pending invitation's `expires_at` into the past and asserts that
redemption returns `token_expired`; in-memory mode skips this case. The script
also asserts that replaying a redeemed invitation and using a revoked invitation
both fail to join, and that no invitations remain in the API or Postgres
afterwards; logs output only invitation IDs, not plaintext.

The UDP case accesses `DNS_REAL` (default `192.168.31.1:53`), which must fall
within `REAL_PREFIX` and return a DNS response to the test host; the two relays
default to ports `47031`/`47032`.

Build before running:

```bash
make build-all
make gateway
make client-driver
make nethelper
make overlay-poc
go build -o bin/overlay-center-poc ./center/cmd/overlay-center-poc
```

PoC scripts require `BIN` (`bin/overlay-gateway-poc`) and `CENTER_BIN`
(`bin/overlay-center-poc`). `make overlay-poc` builds only the gateway PoC; the
center PoC must be built separately with `go build`.

The production overlay gateway is in `gateway/` (`make gateway`);
`make client-driver` builds `test/overlay/client-driver`, which directly drives
the production `porter/engine` (enroll/unlock, join/sync/heartbeat, relay-only
data stream, built-in Linux TUN) and is only for isolated E2E. The Electron
client later takes over the TUN through the privileged net-helper and does not
use the built-in capture.
