# CLAUDE.md

Repository-specific guidance for Claude Code. Keep it current when build steps,
protocol contracts, documentation conventions, or safety rules change.

## Project

teleporter is a self-hosted, private single-tenant **L3 overlay secure access
system**. It maps real LANs into an overlay network so authorized users can reach
specific hosts over TCP/UDP/ICMP without installing a default route or changing
system DNS.

- The main branch is **overlay-only**. The historical proxy stack is not part of
  the product; do not add proxy, SOCKS/HTTP, fake-IP, or system-proxy paths.
- Go 1.26 monorepo. Node.js 24 is used for the console and Electron UI.
- `AccessGrant` is the only authorization object for targets. Do not reintroduce
  the old `target` API/domain names. Grants are network-wide: every user joined
  to the network can access an enabled grant; do not add per-grant user lists.
- Data transport prefers opportunistic DCUtR direct paths (client↔gateway and
  site mesh) and always falls back to `trelay`. Direct is disabled by default
  under a private-network PSK; relay-only remains available as a per-client and
  per-gateway setting.
- Production deploys the center (`tcenter` + PostgreSQL + console) and relay
  (`trelay`) on separate hosts with separate offline packages; keep their
  versions identical.
- Client identity is installation-level and stable: the OS-encrypted
  `<userData>/identity.bin` key is reused across logout, account switch,
  credential refresh, and upgrade. Session credentials are memory-only and never
  persisted; the desktop app requires sign-in on every launch. There is one
  active overlay session per PeerID; a newer join supersedes the old session.
- Gateways verify center-signed per-user `OverlaySessionAuthorization` per packet
  in user space. nftables is a coarse source/destination gate plus DNAT/SNAT and
  site mesh, not a per-device ACL.
- Device management is user-scoped: use `GET/DELETE /v1/users/{user_id}/devices`;
  do not reintroduce top-level `/v1/devices` routes or a top-level Devices page.

Component responsibilities:

| Path | Component |
| --- | --- |
| `center/` | `tcenter`: registry, overlay control, signed session authorization, management HTTP API, audit, PostgreSQL store |
| `center/console/` | React/Vite/TypeScript/Ant Design console |
| `relay/` | `trelay`: Circuit Relay v2 data plane |
| `gateway/` | `tgateway`: Linux TUN + nftables gateway with user-space session authorization |
| `porter/engine/` | `tporter-engine`: client overlay engine with stable installation identity |
| `porter/nethelper/` | `tporter-net-helper`: privileged TUN/utun/Wintun helper and conduit |
| `porter/ui/` | Electron main/preload/renderer |
| `proto/` | libp2p control protocol and capabilities |
| `shared/` | Shared addressing, framing, session authorization, helper protocol, relay selection |
| `deploy/` | compose, systemd, nginx, installers, offline packages |
| `test/overlay/` | Isolated Linux E2E scripts and evidence |
| `test/platform/` | macOS smoke tests |
| `docs/` | Current architecture, deployment, operations, reference, development docs |

## Build and test

```bash
make build          # tcenter + trelay for the current platform
make build-all      # Linux amd64/arm64 control plane and tgateway
make gateway        # bin/tgateway-linux-amd64
make engine         # host-platform tporter-engine
make nethelper-host # host-platform tporter-net-helper
make nethelper      # Linux amd64 helper for E2E/packaging
make client-driver  # headless E2E client
make overlay-poc    # Linux overlay gateway PoC
make web            # center/console/dist
make center-pkg     # center offline package
make relay-pkg      # relay offline package
make packages       # both center and relay packages
make vet
make test
make check-layout
```

Targeted checks:

```bash
# Go tests, including migrations/concurrency against a disposable database
TELEPORTER_TEST_PG_DSN='postgres://.../teleporter_test' go test ./... -count=1

# Console
cd center/console && npm ci && npm test && npm run build

# Electron UI
cd porter/ui && npm ci && npm test && npm run typecheck && npm run build
```

PostgreSQL tests use `TRUNCATE` on fixed tables. Never point them at production.
Delete test databases/roles after runs.

E2E scripts require Linux root and create TUN/veth/netns/nft rules and routes:

- Run only on a disposable test host or isolated environment.
- Never run them against a production center, gateway, or shared host.
- Do not stop or modify existing tgateway/VPN/container services.
- Use dedicated resources/ports; verify cleanup afterwards.
- Test credentials come from environment variables, never from committed files.

## Architecture boundaries

`make check-layout` enforces:

- `proto/` and `shared/` do not import `center`, `relay`, or `gateway`.
- `gateway/` does not import `center` or `relay`.
- `center/` does not import `relay`.
- `relay/` does not import `center`.

Put cross-component logic in `shared/`; do not reverse-import role packages.

## Contracts and conventions

- **Strict configuration**: server YAML uses strict decoding; unknown keys fail
  startup. Update example configs and `docs/reference/configuration.md` (and its
  `.zh-CN.md` counterpart) when adding or renaming fields.
- **Hard-cut contracts**: protocol IDs, helper/engine protocol versions, center
  overlay state, and journal formats do not carry backward-compatibility aliases.
  Update tests, docs, and all consumers together. Do not add silent downgrade
  paths.
- **Versions**: release versions come from the repository `VERSION` file and use
  semver (for example `0.2.0`); `COMMIT` and `DATE` are diagnostic metadata only.
  Never derive a release version from a commit ID. `make check-version` enforces
  that `VERSION` is semver and matches `porter/ui/package.json` and
  `center/console/package.json`.
- **State**: center overlay state is v4 (Goose `0024`). The gateway state cache is
  a write-only diagnostic snapshot; do not use it as a recovery mechanism.
- **HTTP API**: update `docs/reference/http-api.md` and `.zh-CN.md` when routes,
  permissions, request/response fields, or error codes change.
- **Protocols/metrics/CLI**: update the matching `docs/reference/` page in both
  languages when changing protocol IDs, capabilities, state versions, metric
  names/labels, or commands.
- **Documentation is bilingual**: English uses the unsuffixed filename
  (`README.md`, `docs/architecture.md`); Simplified Chinese uses
  `<name>.zh-CN.md`. Each page starts with:
  `[English](<name>.md) | [简体中文](<name>.zh-CN.md)`.
  English pages link to English pages; Chinese pages link to `.zh-CN.md` pages.
  Update both versions and the indexes in the same change.
- **Code comments are English**: write all comments in hand-written source
  (Go, TypeScript/TSX, proto, SQL, shell, Makefile, and example configs) in
  English. Keep Simplified Chinese only in user-facing strings, i18n resources,
  and the bilingual docs; never translate identifiers, literals, log/error
  messages, config keys, or literal command output.
- Keep code identifiers, paths, API routes, metric names, config keys, CLI flags,
  and literal command output unchanged when translating.
- Do not edit generated/dependency trees: `node_modules/`, `dist/`, `bin/`,
  `porter/dist/`, `center/console/dist/`.

## Security and operations

- Never commit real passwords, password hashes, invite plaintexts, identity keys,
  helper tokens, device credentials, or production DSNs.
- `TESTENV.md` is gitignored and may contain credentials. Do not read, copy, or
  translate its values into documentation, logs, commits, or tests.
- Do not deploy, restart production services, run destructive DB operations, or
  force-push/rewrite history without explicit authorization.
- Do not touch unrelated host services, existing VPNs, default routes, or shared
  infrastructure outside the requested scope.
- The helper control plane's effective boundary is Unix socket permissions
  (`0700/0600`) plus UID checks. The control handshake does not currently verify
  the token; do not weaken this boundary or describe the token as remote auth.
- Treat the console as loopback-only unless explicitly exposed behind TLS; keep
  metrics/health endpoints on loopback or firewalled.

## Known limitations

- DCUtR direct paths are opportunistic: symmetric NAT/CGNAT deployments fall
  back to relay, and a single relay remains an availability SPOF; direct paths
  reveal peer public IPs.
- No gateway HA, IPv6 overlay, L2 broadcast/multicast, or client-to-client access.
- No IPv4 fragmentation; default MTU is 1350 and large packets rely on PMTUD.
- `site_mesh`/virtual-prefix NAT requires Linux kernel >= 5.8 for the relevant
  prefix-NAT paths; verify the target kernel before deployment.
- `tgateway` is Linux-only. macOS helper has a privileged smoke path but launchd,
  signing, and sleep/network-switch recovery remain incomplete. Windows uses a
  Wintun capture backend and a LocalSystem `tporter-net-helper` service: the NSIS
  installer registers the service, while the MSI installs/repairs it through UAC
  on first use and leaves the service plus `%ProgramData%\tporter\net-helper` on
  uninstall for manual removal. The helper control token is still not verified
  in `hello`; Windows relies on the named-pipe DACL and Unix on socket
  permissions/UID. The service does not modify Windows Firewall rules.
- One active overlay session per PeerID; logging in elsewhere supersedes the
  previous session. There is no multi-session-per-device mode.
- Clearing `identity.bin`, the application's credential store, or `userData`
  permanently changes the PeerID; there is no reset or recovery control.

## Workflow

- Read `docs/README.md` and the relevant component README before changing code.
- For non-trivial changes, plan first and keep the scope tight.
- Run `make vet`, `make check-layout`, and the relevant tests. For docs changes,
  verify both language versions and all relative links.
- Commit only when asked. Use English commit messages and a branch off `main`
  when committing. Do not push or merge unless explicitly requested.
- Update `CLAUDE.md` only for durable workflow/contract changes, not one-off task
  details.
