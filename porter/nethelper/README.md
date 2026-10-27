# tporter-net-helper

[English](README.md) | [简体中文](README.zh-CN.md)

Privileged TUN component: installed/elevated by the Electron main process and
driven by the engine through a local control API. It is responsible only for
creating the TUN, configuring the client virtual IP, center-authorized virtual
prefixes, and access-grant `/32` routes, and for moving complete IPv4 packets
between the TUN and the engine; it does not perform proxying, DNS, fake-IP,
default routing, or system proxy.

## Components and protocol

```text
tporter-engine ── JSON-RPC over UDS ──> tporter-net-helper
        │                                   │
        └── /authenticated IPv4 conduit ────┘
                    (UDS + per-session token)
```

- Control channel: `porter/engine/rpc` framing (4-byte length + JSON), with
  methods `hello` / `start` / `update_access_grant_routes` / `stop` / `status` /
  `shutdown`.
- Data channel: a separate Unix socket or Windows named pipe using `shared/netconduit`:
  - first performs a `TPORTER-CONDUIT/1 <per-session-token>` handshake;
  - each subsequent frame is `uint32 body_len | version=1 | type=1 | IPv4 packet`,
    the same as `/teleporter/overlay-data/1.0.0`.
- The control token file is read and its SHA-256 is saved, but the current
  control handshake does not yet carry or verify the token; the actual control
  boundary is Unix socket permissions/UID or the Windows named-pipe DACL. The
  data token is randomly generated on every `start`, returned only in the
  control response, and never written to disk.
- On Linux, the `SO_PEERCRED` UID is also verified (defaults to the token file
  owner; can be overridden with `--allow-uid`). Both control and data sockets are
  `0600`; the runtime directory is `0700` and owned by the authorized UID,
  allowing that user's engine to connect, while the `--state-dir` containing the
  journal remains root-only. The two must be separate; by default the data
  socket and control socket are in the same runtime directory.
- On Windows the helper runs as a LocalSystem service. Control and conduit are
  named pipes whose DACL grants `SYSTEM`, `Administrators`, and the SIDs in
  `%ProgramData%\tporter\net-helper\service.json`. The service binary and state
  live under `%ProgramData%\tporter\net-helper`, restricted to
  `SYSTEM`/`Administrators`; the token and log grant read access to the allowed
  user SIDs.

## Running

```bash
tporter-net-helper run \
  --state-dir /var/lib/teleporter/nethelper \
  --socket /run/teleporter-nethelper/control.sock \
  --conduit /run/teleporter-nethelper/conduit.sock \
  --token-file /etc/teleporter/nethelper.token \
  --allow-uid 1000 --log-level info
```

The engine (or Electron when it launches the engine) is given the same token
file:

```bash
tporter-engine --helper-socket /run/teleporter-nethelper/control.sock \
  --helper-token-file /etc/teleporter/nethelper.token
```

The engine's built-in `--capture` requires root and is for headless testing only;
this path is mutually exclusive with net-helper.

### Windows service

```powershell
tporter-net-helper install-service --allow-sid <user-SID>
tporter-net-helper uninstall-service
```

`install-service` must run elevated. It copies the helper and pinned Wintun files
to `%ProgramData%\tporter\net-helper\bin`, creates the token/state/log, registers
the auto-start LocalSystem `tporter-net-helper` service with restart recovery,
and verifies the hello version. Without `--allow-sid` the installing account is
granted; the app can repair an access-denied service through UAC. The NSIS
installer performs this at setup; the MSI relies on the app's first-use UAC
repair. The uninstall command does not remove the Wintun driver; leave it
installed for other WireGuard applications. See
`test/platform/windows-smoke.ps1` for the privileged smoke.

## Routes and recovery

- `start` accepts only IPv4 virtual IPs, non-default IPv4 prefixes (up to 256), a
  valid TUN name, and MTU 576–9000; requested prefixes must not overlap.
- It only adds `prefix dev <tun> src <vip>` routes; it does not modify the
  default route, DNS, or other interfaces.
- It writes the journal before creating the TUN/routes; after a crash, the next
  start cleans up only when the interface is still a TUN and its address equals
  the virtual IP in the journal, avoiding accidental deletion of other processes'
  resources. A normal `stop`/SIGTERM deletes the TUN and routes and clears the
  journal.
- When the engine detects the conduit disconnecting (e.g. helper restart), it
  keeps the overlay session, rebuilds the capture/data plane, and retries; only
  after a timeout does it mark the session as errored.

## Current scope

- Linux: raw TUN (`capture_linux.go`), which has passed the full E2E on an
  isolated host.
- macOS: utun backend (`capture_darwin.go`, based on wireguard-go tun), using
  `ifconfig`/`route` to configure the VIP and authorized prefixes. A privileged
  smoke test against a real test tcenter/relay/tgateway has been completed on an
  arm64 macOS test machine: utun created, authorized prefix routes installed,
  default route unchanged, ICMP/HTTPS/UDP DNS reachable, and utun/routes/journal
  cleaned up after the client exits (`test/platform/macos-smoke.sh` is
  reproducible). launchd service integration, signing/notarization, sleep and
  network-switch recovery remain unverified.
- Windows: Wintun capture (`capture_windows.go`), Windows IP Helper address/route
  configuration, named pipes, and a LocalSystem service. Real captures, conflict
  fallback, service install/upgrade/uninstall, and journal recovery are covered
  by the privileged Windows tests and `test/platform/windows-smoke.ps1`.
- Installation/service integration/signing: on Linux, Electron currently starts
  it via `pkexec`; on macOS, via `osascript` elevation; on Windows the NSIS
  installer registers the service (MSI installs/repairs it through UAC), and
  signing/Authenticode remains required for formal releases.
- It does not implement DNS virtual naming, IPv6, proxy, or default routes.
