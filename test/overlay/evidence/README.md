# Multi-site E2E evidence

Hosts: Phase B/C logs were collected on the online-center host (CentOS Stream 9,
Linux `5.14.0-742.el9.x86_64`, nftables `1.0.9`, iproute2 `6.2.0`). Phase D0,
Phase E, and the earlier release-gate rerun logs were collected on a disposable
Multipass Ubuntu 24.04 aarch64 VM (Linux `6.8.0-147-generic`, nftables `1.0.9`,
iproute2 `6.1.0`, Python `3.12.3`, host `ip_forward=0`). The CentOS
target-kernel reruns (`5.14.0-754.el9.aarch64`), deployment smoke, relay
capacity, and uninstall sandbox runs are recorded in their own sections below.
All evidence logs were scanned for credential values before being stored; no
DSN, password, token value, or key is present.

## 2026-10-26 — Phase B/C initial run

- Log: [multi-site-e2e-2026-10-26.log](multi-site-e2e-2026-10-26.log)
- SHA-256: `811b5408159aca43c39a87fcdc04100d2b0c58ba11aa670e947f1e9e0e6db40a`
- Result: `MULTI_SITE_E2E_OK`, exit 0, 95 `PASS`, 0 `FAIL`,
  run `2026-10-26T03:02:52Z`–`03:03:35Z`.
- Isolation: one dedicated bridge, three gateway netns, three LAN netns, one
  client netns, in-memory tcenter, one trelay, unique ports. No production
  services were restarted.
- Covered: three-site registration and target ownership; 6 real/fallback targets;
  tporter real access (ICMP/TCP/UDP) to all three sites; local-route-conflict
  virtual fallback; gateway-enforced ACL and default deny; real LAN-to-LAN
  routing for all ordered site pairs with original source addresses; relay-only
  site streams; 2 MiB TCP and 1200-byte DF ICMP; spoofed-site-source rejection
  at nft; gateway stop/restart fail-closed and recovery; trelay restart with
  reservation renewal and stream recovery; final host isolation and unchanged
  production listeners.
- Not covered by this run: same-real-address (B-2) conflict, legacy
  helper/gateway/client compatibility, tcenter restart recovery, and deployment
  validation.
- This run validated two fixes: gateways reject direct connections/dials to
  other gateways (site data must use `/p2p-circuit`), and cached relay
  reservations are renewed when the relay connections on which they were
  granted disappear after a relay restart.

## 2026-10-26 — Phase B/C continuation run (Postgres tcenter restart)

- Log: [multi-site-e2e-2026-10-26-restart.log](multi-site-e2e-2026-10-26-restart.log)
- SHA-256: `d1e0071a8c8a4cc3208ea3a100e7f38f3fdc4ff31c9f97bf64d9567ed5008740`
- Result: `MULTI_SITE_E2E_OK`, exit 0, 113 `PASS`, 0 `FAIL`.
- Isolation: same dedicated bridge/netns layout as the initial run, with an
  isolated Postgres database/role for tcenter and unique ports. The test DB/role
  and staging directory were removed after the run.
- Covered: the full initial scenario set plus an isolated Postgres-backed
  tcenter restart. After restart, the center PeerID was unchanged,
  `overlay state restored` was logged, 3 gateways and 6 target views were
  restored, gateways re-synced, the client re-synced, client real/virtual
  access recovered, and LAN1→LAN3 plus LAN3→LAN1 TCP recovered.
- DNS was explicitly asserted: client and host resolver files were
  byte-identical before/after, with no overlay nameserver/search entry and no
  default route through `tporter0`.
- Final checks: no test netns/links/ports/processes remained; production
  listeners on 4001/4002/80/443/9101 (7 sockets) and the four production
  containers were unchanged.
- Not covered: conflict-mode LAN-to-LAN virtual interop (Phase D) and real
  deployment acceptance. Legacy helper/gateway/client compatibility is out of
  scope by explicit user decision and was not tested.

## 2026-10-26 — B-2 same-real-address conflict

- Log: [same-address-e2e-2026-10-26.log](same-address-e2e-2026-10-26.log)
- SHA-256: `7f5af74a12248fa02695c998364973233762eb09ccdb9443db40b26909b82a2c`
- Result: `SAME_ADDRESS_E2E_OK`, exit 0, 32 `PASS`, 0 `FAIL`.
- Isolation: dedicated bridge, two gateway netns, two LAN netns, one client
  netns, in-memory tcenter, one trelay, unique ports.
- Topology: both sites own `192.168.121.0/24` and the same target
  `192.168.121.2/32`; gateway LAN/SNAT addresses are `.1` and `.3`.
- Center: allocated distinct virtual prefixes `10.241.0.0/24` and
  `10.241.1.0/24`; both targets are marked conflicting with recommended mode
  `virtual` and distinct virtual addresses.
- Client: both targets use `access_mode=virtual`, with
  `access_address == virtual_address` and `route_state=active`; it installed
  `10.241.0.2/32` and `10.241.1.2/32` through `tporter0` and no real
  `192.168.121.2/32`, no `192.168.121.0/24`, and no default route through
  `tporter0`.
- Data path: ICMP/TCP/UDP succeeded to both virtual addresses. Targets observed
  gateway SNAT sources `.1`/`.3` and destination `.2`. TCP/22 was default-denied
  at nft (`acl-default` incremented on both gateways) and no connection reached
  either target.
- Final checks: DNS unchanged, isolated bridge/netns/links/ports removed, and
  production listeners unchanged.
- Scope note: this validates tporter access to two conflicting targets via
  distinct virtual addresses. It does not validate LAN-to-LAN virtual
  source/destination translation for conflicting sites (Phase D).

## 2026-10-26 — Phase D0 nft prefix-NAT spike

- Log: [phase-d-nat-spike-2026-10-26.log](phase-d-nat-spike-2026-10-26.log)
- SHA-256: `328b87899b8a3a99a637b919db43278e19eeaea99b939c9d0ec08c609bba0e3f`
- Result: `PHASE_D_NAT_SPIKE_OK`, exit 0, 29 `PASS`, 0 `FAIL`.
- Environment: disposable Multipass Ubuntu 24.04 aarch64 VM, Linux
  `6.8.0-147-generic`, nftables `1.0.9`, iproute2 `6.1.0`, Python `3.12.3`.
- Topology: two gateway netns owning the same real `192.168.121.0/24`, with
  distinct virtual prefixes `10.241.0.0/24` / `10.241.1.0/24`; two LAN netns;
  two userspace TUN bridges joined by a checksum-validating relay. TUN MTU
  1400. No host route, nft, or `ip_forward` change was made.
- Covered: `nft -c` acceptance and installation of prefix SNAT/DNAT maps;
  bidirectional ICMP/TCP/UDP across both virtual prefixes; host-bit offsets
  `.2/.4/.10/.20` preserved; target LANs observed only virtual peer sources;
  IPv4/TCP/UDP/ICMP checksums valid on the wire; conntrack symmetric tuples and
  nft counters; TCP MSS 1348 at MTU 1400; 16 concurrent streams each way;
  2 MiB TCP transfers; near-MTU DF UDP; ICMP port-unreachable and local
  DF frag-needed translated back to the source LAN; no double NAT.
- Prefix-NAT conclusion: kernel nftables prefix NAT is usable and selected as
  the gateway backend (no user-space fallback). Requires Linux >= 5.8.
- Fragment boundary: the non-DF 3000-byte UDP probe produced 3 fragments in
  each direction and nft mapped the fragment addresses correctly. Production
  `shared/overlaydata` still rejects IPv4 fragments, so fragmented delivery is
  a documented unsupported boundary; the DF/PMTUD path (including translated
  ICMP frag-needed) is verified. This spike does not change the product framing.
- Target-kernel scope: the production target is known to be CentOS Stream 9,
  Linux `5.14.0-742.el9.x86_64`, nftables `1.0.9`. This D0 run was on the
  disposable 6.8 VM; the x86_64 742 host was used for the Phase B/C E2E above
  but was not available for this prefix-NAT spike. A later 5.14.0-754 aarch64
  run below closes the 5.14 kernel-family gap; the D0/prefix-NAT rerun on the
  exact x86_64 production host remains pending.

## 2026-10-26 — Phase D conflict-site LAN-to-LAN virtual interop (E2E-D)

- Log: [multi-site-conflict-e2e-2026-10-26.log](multi-site-conflict-e2e-2026-10-26.log)
- SHA-256: `c23d7b9d88d299e59bdd5d0aa30e80c50436f2f76d0557ae72598ac6ca36ab79`
- Result: `MULTI_SITE_CONFLICT_E2E_OK`, exit 0, 97 `PASS`, 0 `FAIL`.
- Environment: disposable Multipass Ubuntu 24.04 aarch64 VM, Linux
  `6.8.0-147-generic`, nftables `1.0.9`. In-memory tcenter, one trelay, three
  tgateways and three LANs in dedicated netns, plus one tporter client netns.
  Unique ports and an isolated bridge; no production center or gateway was
  contacted.
- Topology: site1/LAN1 and site3/LAN3 both own `192.168.121.0/24`; site2/LAN2
  owns `192.168.122.0/24`. Site1 and site3 join the same `conflict-1` group and
  receive distinct virtual prefixes `10.241.0.0/24` and `10.241.2.0/24`; site2
  stays real with `10.241.1.0/24`. Each site's virtual host offsets (`.2`, `.4`)
  match its real hosts 1:1.
- Covered: initial two-site real LAN1↔LAN2 ICMP/TCP/UDP with original source
  addresses; site3 joining triggers conflict mode and revision bump; LAN1↔LAN3
  virtual ICMP/TCP/UDP in both directions; targets observe virtual peer sources
  (`10.241.2.x` / `10.241.0.x`), never the conflicting real source; host-bit
  offsets `.4`; four concurrent bidirectional flows; 2 MiB TCP and 1200-byte DF
  ICMP through the virtual NAT/relay path; mixed virtual-local → real and
  real → virtual-local flows (virtual sources SNATed, real sources preserved);
  tporter access to both conflicting targets via virtual addresses and a TCP
  deny on port 22; LAN1 same-address traffic staying inside LAN1; rejection of
  unknown virtual destinations, spoofed local/remote virtual sources, and
  cross-site real sources at the nft boundary; site3 revoke returning site1 to
  real mode, withdrawing virtual routes/SNAT and recovering new real flows;
  status/metrics consistency; DNS files unchanged; bridge/netns/links/ports/
  processes/nft tables removed and host `ip_forward` still `0`.
- Unknown-site stream note: during site join/reconfiguration a gateway can
  briefly receive a stream from a peer already in the center's site table but
  not yet in its own applied snapshot. Those streams were rejected and counted
  as `inbound_unknown_site`, then the dialer retried successfully. The run
  asserted that both known-site inbound streams were accepted on every gateway
  and that the unknown-site rejection counters did not grow after convergence.
- Not covered by this Ubuntu run: real deployment, the CentOS Stream 9 / Linux
  5.14 target kernel (covered by the later CentOS run below), Postgres-backed
  tcenter restart for this specific scenario, relay capacity/throughput, and
  legacy helper/gateway/client compatibility.

## 2026-10-26 — Phase E failure/fail-closed continuation

- Log: [multi-site-e2e-phase-e-2026-10-26.log](multi-site-e2e-phase-e-2026-10-26.log)
- SHA-256: `c1bcc750e1609bb73c834eab9e6968cc4dc10baf2d9943f1a9acbd479294e632`
- Result: `MULTI_SITE_E2E_OK`, exit 0, 121 `PASS`, 0 `FAIL`.
- Environment: disposable Multipass Ubuntu 24.04 aarch64 VM, Linux
  `6.8.0-147-generic`, nftables `1.0.9`. In-memory tcenter (no Postgres in this
  run), one trelay, three tgateways and three LANs in dedicated netns, plus one
  tporter client netns and a privileged net-helper. Unique ports and an
  isolated bridge; no production center or gateway was contacted.
- Covered (in addition to the Phase B/C and D scenario sets): gateway
  `gateway_lease_ttl=6s` expiry after `SIGSTOP` removes site2, releases its
  virtual prefix, keeps both targets unavailable, and bumps revision 6 → 7;
  gateway1/gateway3 withdraw the expired route and nft entries; the client
  drops the expired gateway, targets and route and stays fail-closed;
  `SIGCONT` triggers automatic re-registration and recovers LAN/client
  traffic; a graceful gateway2 stop makes gateway1/3 withdraw the site stream
  and stays fail-closed before restart recovery. Also covered: net-helper
  `SIGKILL` journal recovery (preserving an unrelated route) and reapplication
  of the real/virtual target plan, trelay restart with reservation renewal and
  stream recovery, site_mesh disabled restart with all remote routes/NAT
  withdrawn while target access stays up, and in-memory tcenter outage keeping
  the installed policy and data paths active.
- Frozen-gateway semantics: `SIGSTOP` keeps relayed site streams open, so peer
  gateways do not mark the site disconnected immediately; the center lease is
  the liveness backstop. The test therefore checks immediate data fail-closed,
  lease expiry/removal, and stream loss on a graceful stop, rather than
  expecting an instant peer-side `connected=false` while the process is
  merely paused.
- Not covered by this run: Postgres-backed tcenter restart (covered by the
  earlier 113-PASS continuation run), relay throughput/latency baseline,
  real deployment, CentOS Stream 9 / Linux 5.14 target-host acceptance, and
  legacy helper/gateway/client compatibility (out of scope by user decision).

## 2026-10-26 — Phase E release-gate rerun

- Log: [multi-site-e2e-phase-e-2026-10-26-rerun.log](multi-site-e2e-phase-e-2026-10-26-rerun.log)
- SHA-256: `de2c445fa2403bf97d534d5692b223d742dada5edc67723f8d4918c3325daf97`
- Result: `MULTI_SITE_E2E_OK`, exit 0, 123 `PASS`, 0 `FAIL`.
- Environment: same disposable Multipass Ubuntu 24.04 aarch64 VM as the Phase E
  run above, in-memory tcenter (no Postgres), one trelay, three gateways/LANs,
  one tporter client netns and privileged net-helper. No production center,
  gateway, or relay was contacted.
- Added to the E4/E5 pass: a relay throughput/latency baseline on the isolated
  topology — LAN1→LAN2 2 MiB TCP in 323 ms (~51.94 Mbit/s), five-packet ICMP
  average RTT 2.190 ms. This is a single isolated VM measurement for regression
  comparison only; it is not a relay capacity acceptance and does not replace
  the dedicated relay capacity test.
- Added to the E4 pass: after `SIGTERM` on tporter, the client netns had no
  `tporter0`, no route via it, no conduit socket, and no helper journal; the
  helper stayed running inactive and the host resolver files remained
  byte-identical. This covers normal disconnect. Desktop package uninstall was
  not exercised.
- Coverage otherwise matches the 121-PASS Phase E run above (lease expiry and
  re-registration, helper crash recovery, graceful site-stream loss, gateway
  stop/restart, relay restart, site_mesh disable cleanup, in-memory center
  outage, host cleanup).
- Not covered by this run: Postgres-backed tcenter restart, real deployment,
  CentOS Stream 9 / Linux 5.14 target-host acceptance, desktop uninstall, and
  legacy helper/gateway/client compatibility.

## 2026-10-26 — release-gate conflict and same-address reruns

- Conflict log:
  [multi-site-conflict-e2e-2026-10-26-rerun.log](multi-site-conflict-e2e-2026-10-26-rerun.log),
  SHA-256 `0a82f24f1c3de61d0522d2805d4737077a2d15948ff5ad290d5c7e4aebd26692`;
  result `MULTI_SITE_CONFLICT_E2E_OK`, exit 0, 97 `PASS`, 0 `FAIL`.
- Same-address log:
  [same-address-e2e-2026-10-26-rerun.log](same-address-e2e-2026-10-26-rerun.log),
  SHA-256 `bf09e785684dc4a0982558d8747afcc72c919157b258f2b4ae5255bcb20e28b0`;
  result `SAME_ADDRESS_E2E_OK`, exit 0, 31 `PASS`, 0 `FAIL`.
- Both were rerun after the Phase E changes on the same disposable VM with
  in-memory tcenter; all functional assertions matched the earlier runs. The
  same-address log has 31 PASS rather than the online-host run's 32 because the
  disposable VM has no production listener snapshot to assert; the production
  listener check reported "no production listeners matched" as expected.
- Not covered: relay capacity, real deployment, and CentOS Stream 9 /
  Linux 5.14 target-host acceptance.

## 2026-10-26 — CentOS Stream 9 / Linux 5.14 target-kernel acceptance

Environment: disposable QEMU CentOS Stream 9 aarch64 VM (4 vCPU, 4 GiB),
kernel `5.14.0-754.el9.aarch64`, nftables `1.0.9`, iproute2 `6.17.0`,
Python `3.9.25`, SELinux enforcing, host `ip_forward=0`. The VM used an
isolated user-mode network and unique ports; no production center, gateway,
relay, DB, DNS, or firewall was contacted or changed. Kernel `5.14.0-754` is
a later build of the same CentOS Stream 9 5.14 stream as the production
`5.14.0-742`; the x86_64 production host was used for Phase B/C above but was
not available for this D0/prefix-NAT and virtual-site rerun.

- D0 prefix-NAT spike: [log](phase-d-nat-spike-centos9-5.14-2026-10-26.log),
  SHA-256 `f438960a571145a69ce464eb45ab5585c3ac2dbc22b6dc44f1200a84b067bcea`;
  `PHASE_D_NAT_SPIKE_OK`, 29 PASS, 0 FAIL. TCP/UDP/ICMP, checksums, conntrack,
  host-bit offsets, 16 concurrent streams, 2 MiB TCP, near-MTU DF, fragment
  characterization, and translated ICMP errors all passed. Kernel nft prefix
  NAT remains the selected backend on the target kernel.
- Multi-site E2E: [log](multi-site-e2e-centos9-5.14-2026-10-26.log),
  SHA-256 `00b8db3c5d93419c1f3a39de887bbc5f139af859f30a37ec63baf0355585de43`;
  `MULTI_SITE_E2E_OK`, 123 PASS, 0 FAIL, in-memory center. Relay baseline
  LAN1→LAN2 2 MiB TCP 117 ms (~143.40 Mbit/s), ICMP average RTT 1.061 ms.
- Postgres-backed E2E: [log](multi-site-e2e-centos9-5.14-postgres-2026-10-26.log),
  SHA-256 `cc5719e19ab0b946ba4818e9b57ecc9d31a99beb487240cb5ede9d73f13a5076`;
  `MULTI_SITE_E2E_OK`, 139 PASS, 0 FAIL. Postgres 13.23 with an isolated
  role/database; tcenter restarted with a stable PeerID, restored overlay state,
  3 gateways / 6 target views, and recovered client and LAN traffic. Test DB and
  role were dropped after the run.
- Conflict-site E2E: [log](multi-site-conflict-e2e-centos9-5.14-2026-10-26.log),
  SHA-256 `957593ba1b5576de2793a1dbff646e974995259b64be7d6afe87ebad6e78dad9`;
  `MULTI_SITE_CONFLICT_E2E_OK`, 97 PASS, 0 FAIL. Real/virtual/virtual
  translation, mixed modes, host-bit preservation, 2 MiB TCP, ACL default-deny,
  security boundaries, and revert-to-real all passed.
- Conclusion: the Linux 5.14 / nftables 1.0.9 data plane passes the full
  isolated target-kernel matrix. Formal deployment acceptance on the exact
  x86_64 production host (kernel `5.14.0-742`) still requires that host; this
  run does not authorize or perform a production deployment.

## 2026-10-26 — v1/v2 snapshots and old-binary rollback drill

The v1 deployment was produced with the old `a033ebe` binaries and a real
isolated Postgres DB (state version 1, revision 7, 1 gateway, 2 clients,
2 targets, no capabilities). The v2 snapshot came from the Postgres Phase E
E2E (version 2, revision 9, 3 gateways, 1 client, 6 targets).

- Old v1 gateway E2E (netns, HTTPS/DNS targets):
  [log](old-v1-gateway-e2e-2026-10-26.log), SHA-256
  `94e858b3c4fbb84e1a5f8758828b1e4522190d87b0baee874ebab42a5db5c44f`;
  passed client access, target ACL, TCP/UDP/HTTPS, relay failover, and
  restart/rejoin. The shipped old test expected `"acl_allow":3`; two clients
  produced `"acl_allow":6`. A temporary VM-only copy changed the assertion to
  `grep -Eq '"acl_allow":(3|6)'`; the repo test was not modified. This is a
  test-assertion limitation, not a product failure.
- Old v1 center on the real v2 database:
  [log](old-v1-center-v2-db-direct-2026-10-26.log), SHA-256
  `6af544c31a0381701b50b3f3e0262e0918a00d3bb9db5858f8c4cad4f7886753`;
  exit 1 with `unsupported version 2`. An isolated v2 snapshot inserted into a
  v1-created schema produced the same rejection:
  [log](old-v1-center-v2-snapshot-reject-2026-10-26.log), SHA-256
  `f4428adeb71bff0239fdeca90e363616b9757f7dad366ffa089f5893b9faa3c0`.
- Upgrade/rollback drill: [log](v1-to-v2-upgrade-rollback-drill-2026-10-26.log),
  SHA-256 `0cc82f752c7c6338c30b3c4e0c962f19b0fbe0f29e3126c7c86ae2ce3390bfb8`.
  The new center restored the real v1 snapshot and immediately wrote version 2
  (revision 7) while preserving 1 gateway, 2 clients, and targets `e2e-dns` /
  `e2e-target`. The old binary refused the upgraded DB with
  `unsupported version 2`. Restoring the pre-upgrade backup let the old v1
  center start at version 1, revision 7 — the verified rollback path.
- Pre-upgrade backup and snapshots remained outside the repository; no
  credential or DSN is present in the logs.

## 2026-10-26 — Relay capacity and desktop uninstall

- Relay capacity: [log](relay-capacity-loopback-2026-10-26.log), SHA-256
  `9988cb3357a80bceb59aacac0408a106231906c3dc3dd146ef8de0ddd317a5b4`.
  Disposable Multipass Ubuntu 24.04 aarch64, loopback libp2p Circuit Relay v2
  reservations with unlimited circuits. One relay measured 1.15–1.16 Gbit/s
  for 1, 8, 32, and 64 concurrent streams (16–256 MiB total), with p50 latency
  40–54 µs and p95 64–215 µs. Two relays: 8×16 MiB at ~1.00 Gbit/s; closing
  relay 0, relay 1 was ready in 5 ms with a 620 µs probe. Raising the UDP
  socket buffers from the default to 16 MiB did not materially change loopback
  throughput. The default-run QUIC warning about receive buffer size is
  recorded in the log. This is a functional/overhead baseline, not a WAN
  throughput prediction or a relay deployment capacity guarantee.
- Desktop uninstall (sandbox): [log](uninstall-sandbox-2026-10-26.log),
  SHA-256 `841c8d5930c526889b8d623ca2453a1a6c7b2ffaebab77c3cac2259a5eff1323`.
  The packaged arm64 bundle (`porter/dist/mac-arm64/tporter.app`) was copied
  into a sandbox; a test-only copy of `porter/uninstall-macos.sh` pointed its
  user/system/legacy paths, Keychain service, process names, and TMP path at
  sandbox-only resources. Fake `tpsb-app`/`tpsb-engine`/`tpsb-helper` processes
  were stopped by the uninstaller; App, user data, tokens, caches, legacy
  helper files, sandbox TUN runtime directory, and the sandbox Keychain item
  were removed. Exit 0, no residue, and the live app bundle, live
  `identity.bin`, live Keychain item, and live PIDs were byte/PID-identical
  before and after. Destructive uninstall of the user's live binding was not
  performed because preserving it would require exporting the real
  `tporter Safe Storage` secret; the user has not specifically authorized that
  credential export. The sandbox validates the uninstaller’s removal logic and
  artifact set, but a live uninstall/rebind acceptance remains outstanding.

## 2026-10-26 — Manual deployment packaging smoke (isolated)

Environment: the same disposable CentOS Stream 9 aarch64 VM (Linux
`5.14.0-754.el9.aarch64`, nftables `1.0.9`, systemd 252, SELinux enforcing).
The shipped `deploy/gateway/install.sh`, `uninstall.sh`, `tgateway.service`,
`99-tgateway.conf` and an arm64 `tgateway` binary were installed as a real
systemd service, against a temporary tcenter/trelay on the VM and an isolated
LAN netns. No production host or service was contacted.

- Log: [manual-deploy-smoke-centos9-5.14-2026-10-26.log](manual-deploy-smoke-centos9-5.14-2026-10-26.log),
  SHA-256 `bbbde8e8b660201b23c48578f77bff146b9dd37ab55d8bca54b95d88f720f273`;
  `DEPLOY_SMOKE_OK`.
- `install.sh` validated config, created the `teleporter` user, installed the
  binary/config/unit/sysctl file, enabled and started the service, and observed
  `tgateway ready`. The service ran as `User=teleporter` with only
  `CAP_NET_ADMIN` and `ProtectSystem=strict`.
- readiness/status showed `ready=true`, TUN `tpsmoke0`, mapping
  `10.241.0.0/24 -> 192.168.131.0/24`, and one relay. The center overlay API
  showed the same site/mapping with `mode=real`. Config mode was `0640
  root:teleporter`; state cache was present; TUN, `nft` table `ip tpgw`, and
  `ip_forward=1` were installed.
- `uninstall.sh` stopped/disabled the service and removed the binary, unit,
  TUN, and nft table while preserving config/state; `ip_forward` remained 1 as
  documented. `uninstall.sh --purge` removed config/state and kept the service
  user. Cleanup removed the test user, netns/veth, TMP, sysctl file, and reset
  `ip_forward=0`; no test process or port remained, and no SELinux AVC was
  recorded.
- Scope caveat: this is a single-site deployment/packaging smoke. The
  three-site real/virtual/conflict behavior, target list vs ACL, gateway/relay
  shutdown residue, and v2 backup/restore are covered by the isolated E2E and
  Postgres restart runs above, not by three separately installed systemd
  hosts. A production-style multi-host deployment acceptance remains
  outstanding.

## 2026-10-26 — Gateway invite enrollment (Scheme A) validation

- Build: working tree `634bfcb` plus the uncommitted invite changes; the
  binaries report `version=dev`. Local checks used Go `1.26.0` (macOS arm64)
  and Node `26.7.0`. E2E ran on the disposable Multipass Ubuntu 24.04.5
  aarch64 VM (Linux `6.8.0-147-generic`, nftables `1.0.9`, PostgreSQL
  `16.15`). No production center, gateway, relay, DB, DNS, or firewall was
  contacted.
- Local gates: `gofmt -l` clean; `go test ./...` passed; the isolated
  Postgres store/migration tests passed (atomic redemption and single winner,
  pending-invite cap, migration `0021` Up/Down, `known_peers` retention);
  console `vitest run` passed 62/62 and `tsc --noEmit && vite build` succeeded.
- Invite lifecycle (Postgres):
  [log](gateway-e2e-invite-postgres-2026-10-26.log), SHA-256
  `f63c0f1fa908e14d61ffd0f29b3e3dfcc7e2eeaf2b4581af8b254b6fa7a10075`;
  exit 0. A replayed invite was rejected while the enrolled gateway stayed
  ready; a revoked invite was rejected; a SQL-forced expired invite was
  rejected as `token_expired` and removed. Final state: pending invites 0,
  `teleporter_gateway_invites` 0 rows, `teleporter_tokens` absent, one known
  peer. Client ICMP/UDP/TCP/HTTPS, target ACL/default-deny, restart/rejoin,
  and target-default routing passed (`gateway_e2e_ok`, two HTTPS targets
  returned 200).
- Multi-site, Postgres tcenter restart:
  [log](multi-site-e2e-invite-postgres-2026-10-26.log), SHA-256
  `ed6fe925187906f2227d94778a8ef1f97424e849387ee1ca4baed577c1273a96`;
  `MULTI_SITE_E2E_OK`, exit 0, 142 `PASS`, 0 `FAIL`. Each of the three
  gateways received its own invite. The Postgres-backed tcenter restarted with
  a stable PeerID, restored overlay state, and recovered client and LAN
  traffic.
- Multi-site, in-memory:
  [log](multi-site-e2e-invite-2026-10-26.log), SHA-256
  `2b10111e290ff4399888e299b954f7e900d4dfabd8c08a01bb8594133afb0024`;
  `MULTI_SITE_E2E_OK`, exit 0, 126 `PASS`, 0 `FAIL`, three per-gateway invites.
- Same-address conflict:
  [log](same-address-e2e-invite-2026-10-26.log), SHA-256
  `2f225fb197a4c9de6c94215e47b3ae5a12ab86f70247fb14f34b1e79f162b995`;
  `SAME_ADDRESS_E2E_OK`, exit 0, 33 `PASS`, 0 `FAIL`, two per-gateway invites.
- Conflict-site LAN-to-LAN virtual:
  [log](multi-site-conflict-e2e-invite-2026-10-26.log), SHA-256
  `9922897764199341f2e40a818d7468b067e50e175edc7902d94ddc0f28301d3d`;
  `MULTI_SITE_CONFLICT_E2E_OK`, exit 0, 100 `PASS`, 0 `FAIL`, three
  per-gateway invites (including site3 joining later).
- Secret scan: all five logs were checked for `tp-enr-` plaintext, DSNs, and
  the test center/Postgres passwords; no match is present and only invite
  IDs are recorded. The logs were copied here before the disposable VM was
  deleted. Test databases/role were dropped and no commit, push, or deploy
  was performed.

## Isolation-policy note

`test/overlay/README.md` restricts these scripts to a disposable/isolated host
and forbids running against the online center. These runs were executed on the
online-center host only under explicit user authorization, using the isolated
resources above, isolated DB/role where applicable, and production listener/DNS
snapshots before and after. That one-off authorization does not relax the README
rule; future runs must still use a disposable host or obtain a new explicit
exception.
