# Development

[English](README.md) | [简体中文](README.zh-CN.md)

## Repository structure

| Path | Responsibility |
| --- | --- |
| `center/` | tcenter: control plane, management API, overlay state, audit |
| `center/console/` | React + Vite + TypeScript + Ant Design console |
| `relay/` | trelay: Circuit Relay v2 |
| `gateway/` | tgateway: Linux TUN/nftables gateway |
| `porter/engine/` | Client overlay engine |
| `porter/nethelper/` | Privileged TUN/utun helper and packet conduit |
| `porter/ui/` | Electron main process/preload/renderer |
| `shared/` | Shared packages for addresses, frames, session authorization, helper protocol, relay selection, etc. |
| `proto/` | libp2p control protocol and capability |
| `deploy/` | compose, nginx, systemd, gateway/center/relay installation packages |
| `test/overlay/` | Isolated E2E scripts, headless client, and evidence |
| `test/platform/` | Platform smoke scripts (macOS) |
| `docs/` | Current architecture, deployment, operations, reference, and development documentation |
| `spikes/` | Linux overlay PoC binaries |

## Import boundaries

`make check-layout` enforces the following boundaries:

- `proto/` and `shared/` cannot import `center`/`relay`/`gateway`;
- `gateway/` cannot import `center`/`relay`;
- `center/` cannot import `relay`;
- `relay/` cannot import `center`.

Place new cross-component shared logic in `shared/`; do not reverse-import role implementations into public packages.

## Build

```bash
make build          # tcenter、trelay（当前平台）
make build-all      # Linux amd64/arm64 tcenter/trelay/tgateway
make gateway        # bin/tgateway-linux-amd64
make engine         # 宿主平台 tporter-engine
make nethelper-host # 宿主平台 tporter-net-helper
make nethelper      # Linux amd64 helper（E2E/打包）
make client-driver  # 无头 E2E 客户端
make overlay-poc    # Linux overlay PoC
make web            # 控制台 dist
make center-pkg    # center offline package
make relay-pkg     # relay offline package
make packages      # both center and relay packages
make check-version # verify VERSION matches package versions
make gw-pkg         # 网关离线包
make clean
```

Release versions come from the repository `VERSION` file (a semantic version such as `0.2.0`) and are injected into `shared/version` via ldflags. `COMMIT` and `DATE` are diagnostic metadata, never the version itself. `make check-version` verifies that `VERSION` is a semantic version and matches `porter/ui/package.json` and `center/console/package.json`.

## Local development

```bash
# 控制面
make build
bin/tcenter -c deploy/center/configs/tcenter.example.yaml

# 网关（需要 Linux root 和配置）
make gateway
sudo bin/tgateway-linux-amd64 -c /path/to/tgateway.yaml --check

# 客户端
make engine nethelper-host
cd porter/ui && npm ci && npm run dev:renderer
cd porter/ui && npm run dev:electron

# 控制台
cd center/console && npm ci && npm run dev
```

The development environment can use an in-memory store, but restarting loses state; scenarios involving migrations,
concurrency, or recovery must use a disposable PostgreSQL instance.

## Configuration and protocol conventions

- Server configuration uses strict YAML (unknown keys fail); when adding fields, update the example configuration and
  `../reference/configuration.md` in sync.
- Protocol IDs, capabilities, and helper/engine versions are hard-cutover contracts; when changing them, update
  `../reference/protocols.md` and tests in sync.
- When metric names/labels change, update `../reference/metrics.md` in sync.
- When HTTP routes or request/response fields change, update `../reference/http-api.md` in sync.
- Do not write real passwords, tokens, device keys, or production DSNs into logs, tests, or documentation.

## CI

`.github/workflows/ci.yml` runs on Linux:

1. Start the PostgreSQL 16 service;
2. Console `npm ci && npm test && npm run build`;
3. `make vet`, `make check-layout`, `make test`;
4. Build tcenter/trelay, tgateway, and the overlay PoC;
5. Electron UI `npm ci && npm test && npm run typecheck && npm run build`;
6. Build the headless client and Linux helper;
7. Cross-compile the client tree (darwin amd64/arm64, windows amd64, linux amd64/arm64).

PostgreSQL tests use `TELEPORTER_TEST_PG_DSN` to specify an isolated database. CI does not run E2E, macOS smoke tests,
packaging, or signing; these require separate environments. For test methodology and E2E, see
[testing.md](testing.md).
