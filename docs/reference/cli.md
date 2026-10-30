# Command-Line Reference

[English](cli.md) | [简体中文](cli.zh-CN.md)

The repository builds the following executables. Unless otherwise noted, all server binaries read YAML through `-c/--config`; there is no default configuration file path.

| Binary | Build target | Purpose |
| --- | --- | --- |
| `tcenter` | `make build` | Control plane: registry, overlay, management API, console backend |
| `trelay` | `make build` | Circuit Relay v2 data plane |
| `tgateway` | `make gateway` | Linux overlay gateway |
| `tporter-engine` | `make engine` | Client overlay engine (launched by Electron) |
| `tporter-net-helper` | `make nethelper-host` | Privileged TUN/utun helper |
| `tporter-client-driver` | `make client-driver` | Headless client used only for isolated E2E |
| `overlay-gateway-poc` | `make overlay-poc` | Linux overlay PoC, not a production component |
| `overlay-center-poc` | `go build -o bin/overlay-center-poc ./center/cmd/overlay-center-poc` | Permissive PoC control plane for isolated tests; not production |

`--version` outputs `VERSION (commit COMMIT, built DATE)`; `tcenter`, `trelay`, and `tgateway` use Cobra's `--version` and have no `version` subcommand. `VERSION` is the semantic release version from the repository `VERSION` file, never a commit ID; `COMMIT` and `DATE` are diagnostic metadata.

## tcenter

```bash
tcenter -c /etc/teleporter/tcenter.yaml
```

| Argument | Description |
| --- | --- |
| `-c, --config` | Required, YAML configuration file |
| `--connect` | Debug: dial and ping the specified multiaddr after startup |

Subcommands:

```bash
tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin
tcenter admin ensure-admin   -c /etc/teleporter/tcenter.yaml --user admin
tcenter audit verify         -c /etc/teleporter/tcenter.yaml
```

- `admin reset-password`: Reset the password (8–72 bytes) and set `must_change_password`. If `--password` is not provided, read one line from stdin. The Redis session backend revokes all shared sessions; the memory backend requires restarting tcenter before old sessions become invalid.
- `admin ensure-admin`: Re-enable the user and make them a global administrator, for break-glass recovery.
- `audit verify`: Recompute the global audit hash chain; if a break is found, print `BREAK row=... seq=...` and exit with a nonzero status.
- These commands all require `store.dsn` to point to a real PostgreSQL instance; in-memory storage is rejected.

## trelay

```bash
trelay -c /etc/teleporter/trelay.yaml
```

| Argument | Description |
| --- | --- |
| `-c, --config` | Required |
| `--connect` | Debug: dial and ping after startup |

The relay has no local region/quota configuration; the region, reservation limit, and circuit limits are delivered by the center via `PUT /v1/relays/config` and take effect after restart.

## tgateway

```bash
tgateway -c /etc/teleporter/tgateway.yaml
tgateway -c /etc/teleporter/tgateway.yaml --check
tgateway cleanup -c /etc/teleporter/tgateway.yaml
```

| Argument | Description |
| --- | --- |
| `-c, --config` | Required |
| `--check` | Validate the configuration, output `tgateway config ok`, and exit |
| `--connect` | Debug: dial and ping after startup |
| `cleanup` | Clean up TUN/nft/route resources left behind by an abnormal exit |

`cleanup` requires the same configuration as the running instance (especially the TUN name, journal path, and nft table). The gateway is Linux-only.

## tporter-engine

```bash
tporter-engine --control /path/to/engine/control.sock
tporter-engine --control-stdio
```

| Argument | Default | Description |
| --- | --- | --- |
| `--control` | — | UDS/named pipe controlled by Electron |
| `--control-stdio` | — | Control over stdio, for testing |
| `--capture` | off | Use the built-in TUN, requires root, only for headless testing; mutually exclusive with `--helper-socket` |
| `--helper-socket` | — | Use the privileged net-helper; a token file must also be provided |
| `--helper-token-file` | — | helper control token file |
| `--tun` | `tporter0` | TUN name for built-in capture |
| `--mtu` | `1350` | MTU for built-in capture |
| `--relay-only` | off | Disable DCUtR direct paths and use only the relay |
| `--log-level` | `info` | Log level |
| `--version` | — | Print only the version number |

Exactly one of `--control` and `--control-stdio` must be provided. Production desktop clients capture through the helper and do not use `--capture` or the built-in TUN.

## tporter-net-helper

```bash
tporter-net-helper run \
  --state-dir /var/lib/teleporter/nethelper \
  --socket /run/teleporter-nethelper/control.sock \
  --conduit /run/teleporter-nethelper/conduit.sock \
  --token-file /etc/teleporter/helper.token \
  --allow-uid 1000
```

| Argument | Default | Description |
| --- | --- | --- |
| `--state-dir` | `/var/lib/teleporter/nethelper` | Journal directory, root-only |
| `--socket` | `/run/teleporter-nethelper/control.sock` | Control Unix socket or Windows named pipe |
| `--conduit` | `conduit.sock` in the control socket's directory; a named-pipe base on Windows | Data socket or named-pipe base |
| `--token-file` | Required | Control token; on Unix permissions must be 0600 and the content must be at least 16 bytes. The current control handshake does not verify the token; Unix relies on socket permissions and UID, Windows on the pipe DACL |
| `--allow-uid` | `-1` | Unix users allowed to connect; defaults to the token file owner |
| `--allow-sid` | — | Windows: allow this user SID on the control pipe (repeatable) |
| `--log-file` | — | Also append logs to this file |
| `--log-level` | `info` | Log level |

There is also a `version` subcommand and `--version`. On Unix the socket directory is owned by the authorized UID, while the journal directory remains root-only; the two must not be the same.

### Windows service

The Windows build also provides service management commands:

```powershell
tporter-net-helper install-service [--root DIR] [--service-name NAME] [--source-dir DIR] `
  [--allow-sid SID] [--remove-sid SID] [--control-pipe PIPE] [--conduit-base PIPE] [--force]
tporter-net-helper service [--root DIR] [--service-name NAME] [--log-level LEVEL]
tporter-net-helper uninstall-service [--root DIR] [--service-name NAME] [--force]
```

`install-service` must run elevated. It copies `tporter-net-helper.exe`, `wintun.dll`, `wintun.json`, and the Wintun license into a protected `%ProgramData%\tporter\net-helper\bin`, creates the token/state/log under the same root, registers the auto-start LocalSystem service (`tporter-net-helper`) with restart recovery actions, starts it, and verifies the hello version. `--allow-sid` grants an interactive user access to the control/conduit pipes; without any SID the installing account is granted. `--source-dir` defaults to the running helper's directory. `uninstall-service` stops and deletes the service, recovers a stale capture, and removes the root unless it is running from it (the NSIS uninstaller removes the remaining directory). The service uses `\\.\pipe\tporter-nethelper-control`, the `\\.\pipe\tporter-nethelper-conduit-*` base, and logs to `%ProgramData%\tporter\net-helper\nethelper.log`.

## overlay-center-poc

For isolated environments only, not a production control plane:

```bash
overlay-center-poc \
  --listen /ip4/0.0.0.0/udp/14501/quic-v1 \
  --identity-key /tmp/tp-overlay-center.key \
  --state-file /tmp/tp-overlay-center.json \
  --networks 100,101
```

Common arguments: `--listen`, `--identity-key`, `--state-file`, `--networks`, `--device-id`, `--renew`, `--lease-ttl`, `--sweep-interval`, `--overlay-state`. It uses permissive test authentication and must not be exposed to production networks.
