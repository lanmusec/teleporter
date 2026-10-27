# Platform client smoke tests

[English](README.md) | [简体中文](README.zh-CN.md)

## macOS privileged overlay smoke

`macos-smoke.sh` validates the real macOS client path:

- privileged `tporter-net-helper` creates a utun;
- the production engine joins a test center through a relay;
- the authorized virtual prefix is routed to utun, with no default route;
- ICMP, HTTPS and UDP DNS pass through the gateway to the test LAN;
- SIGTERM removes the utun, routes and helper journal.

Prerequisites:

- macOS arm64 test machine with an admin terminal and `python3`;
- host `tporter-client-driver` and `tporter-net-helper` built from the same
  commit:
  `go build -o bin/tporter-client-driver ./test/overlay/client-driver` and
  `make nethelper-host`;
- an **isolated** test center, one relay, and one Linux `tgateway` with an ACL
  allowing the test target; never use production;
- the test gateway mapped prefix configured so that target/DNS offsets are
  reachable (defaults: target offset 80, DNS offset 1);
- the target must answer ICMP and HTTPS (port 443, `/` returns 200; `curl -k`
  is used); the DNS target must answer UDP DNS on port 53 with a response that
  matches the query ID.

Run as root (the script only creates temporary utun/routes/state and cleans up):

```bash
sudo env \
  CENTER='/ip4/203.0.113.20/tcp/14541/p2p/<center-peer-id>' \
  TP_CENTER_PASS='<test-password>' \
  DRIVER_BIN="$PWD/bin/tporter-client-driver" \
  HELPER_BIN="$PWD/bin/tporter-net-helper" \
  ./test/platform/macos-smoke.sh
```

Use only a dedicated test account; never paste a production password into this
command or commit it. The test exits 0 only after printing `SMOKE_PASS`. When
running over SSH, set `TARGET_USER` explicitly if the console user is not the
account that should own the engine state.

`SMOKE_KEEP=1` (place it inside `sudo env` so sudo does not drop it) preserves
logs and the ready output under `/tmp/tporter-mac-smoke.*` for debugging while
still deleting the device credential and helper token. Remove that directory
afterwards.

If the helper cannot clean up after an unexpected failure, the script preserves
the journal under `/var/db/tporter-nethelper-smoke-*` and prints
`SMOKE_RESIDUAL_JOURNAL`/`SMOKE_RESIDUAL_IFACE`; recover or remove those
resources before rerunning.

Privileged smoke result from the arm64 test MacBookPro (2026-10-25):

```text
utun=utun4 vip=10.240.0.1 route=10.241.0.0/24
default_route=en0
ICMP 3/3 received, HTTPS 200, UDP DNS 61 bytes
client_exited=ok
cleanup_ok=utun_and_route_and_journal_removed
SMOKE_PASS
```

## Windows privileged service smoke

`windows-smoke.ps1` validates the Windows service/capture path without a center:

- installs an isolated `tporter-smoke-*` LocalSystem service under
  `%ProgramData%\tporter-smoke-*` with unique control/conduit pipes;
- starts a real Wintun capture and verifies the adapter, VIP, MTU, and routes;
- stops the capture, then starts a long-held capture and force-kills the service
  process; the restarted service must recover the journal and remove stale
  resources;
- runs the capture test again, uninstalls the service, and verifies the service,
  ProgramData root, pipes, adapter, address, and routes are gone while the
  default route is unchanged.

Requires an elevated PowerShell on a disposable Windows 10/11 host, a prior
`porter\build-windows.ps1` run (so `bin\tporter-net-helper.exe` has the pinned
Wintun files beside it), and no existing `tpsmoke` adapter or
`tporter-smoke-*` service. Do not run it on a host with a production tporter
service.
