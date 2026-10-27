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
- Data channel: a separate Unix socket using `shared/netconduit`:
  - first performs a `TPORTER-CONDUIT/1 <per-session-token>` handshake;
  - each subsequent frame is `uint32 body_len | version=1 | type=1 | IPv4 packet`,
    the same as `/teleporter/overlay-data/1.0.0`.
- The control token file is read and its SHA-256 is saved, but the current
  control handshake does not yet carry or verify the token; the actual control
  boundary is socket permissions and UID. The data token is randomly generated
  on every `start`, returned only in the control response, and never written to
  disk.
- On Linux, the `SO_PEERCRED` UID is also verified (defaults to the token file
  owner; can be overridden with `--allow-uid`). Both control and data sockets are
  `0600`; the runtime directory is `0700` and owned by the authorized UID,
  allowing that user's engine to connect, while the `--state-dir` containing the
  journal remains root-only. The two must be separate; by default the data
  socket and control socket are in the same runtime directory.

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
- Windows: Wintun, named pipes, and the LocalSystem service are not yet
  implemented; it explicitly returns unsupported instead of silently degrading.
- Installation/service integration/signing: on Linux, Electron currently starts
  it via `pkexec`; on macOS, via `osascript` elevation; formal
  launchd/systemd/Windows service and signing will be completed in the platform
  phase.
- It does not implement DNS virtual naming, IPv6, proxy, or default routes.
