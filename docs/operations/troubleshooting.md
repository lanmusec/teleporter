# Troubleshooting

[English](troubleshooting.md) | [简体中文](troubleshooting.zh-CN.md)

First confirm that versions match, then check in the order "center → relay → gateway → client/helper".
The center, relay, gateway, client, and helper form a hard-cutover contract; mixed versions manifest as registration
failures, protocol mismatches, or an unavailable data plane.

## Quick checks

```bash
# Center version, PeerID, overlay counts (8090 is not host-exposed)
docker compose exec -T tcenter wget -qO- http://127.0.0.1:8090/v1/healthz | jq

# Gateway health and status
curl -s http://127.0.0.1:9103/healthz
curl -s http://127.0.0.1:9103/readyz
curl -s http://127.0.0.1:9103/status | jq

# Gateway metrics
curl -s http://127.0.0.1:9102/metrics | grep tgateway_

# Center package logs (center host)
docker compose logs -f tcenter console

# Relay package logs (relay host)
docker compose logs -f trelay

# systemd deployments
journalctl -u tcenter -u trelay -u tgateway -f

# Client logs (macOS/Linux)
tail -f "<userData>/app.log"
# macOS helper log; Linux helper output goes to app.log
tail -f "<userData>/nethelper.log"
```

## Client cannot join the network

| Symptom | Checks |
| --- | --- |
| Login failure | Username/password; whether the account is disabled; `invalid_credentials` does not distinguish whether the account exists |
| Disconnected immediately after login | Whether session storage is available; whether Redis is reachable when `session_backend: redis` |
| Failed to join the network | Whether the client can reach tcenter UDP 4001; whether `tcenter_endpoints` includes `/p2p/<peer-id>` |
| No VIP/routes | Whether the user is a member of the network; whether the device is revoked; whether the lease has expired |
| Repeated re-join | Whether the client and center time skew is too large; whether network policies/members were removed |
| Protocol mismatch reported | Whether the engine/helper/center versions match; the helper accepts only protocol 1.2, and engine control accepts only 1.1 |

The client installs routes only within the authorized scope; when no grants are available, "no routes" is the expected result.

## Relay not registered

1. Confirm the center is running and `GET /v1/healthz` reports `peer_id`.
2. Check `TCENTER_MULTIADDR` includes the correct `/p2p/<center-peer-id>` and a reachable
   center address (not `0.0.0.0` or a Docker service name).
3. Confirm the relay host can reach center UDP 4001 and that `TRELAY_ANNOUNCE_ADDR`
   is a public address, not a Docker bridge or loopback address.
4. Check `docker compose logs -f trelay` for `relay config adopted from tcenter`
   and `trelay relay service ready`.
5. Confirm the relay appears on the console **Relays** page.
6. If the center and relay package versions differ, upgrade both; the registry
   protocol is a hard cut.

The relay retries registration while the center is unavailable but does not
serve relay traffic until it adopts the center policy.

## Gateway offline

1. Confirm that the gateway can reach tcenter UDP 4001 and trelay UDP 4002.
2. Check whether `tcenter_endpoints` includes `/p2p/<center-peer-id>`.
3. The first join requires an unredeemed, unexpired network invitation; a redeemed invitation cannot be reused.
4. An onboarded gateway should re-register using `known_peers` after a restart; if the center deleted the node, a new invitation is required.
5. Check the gateway logs for registration/sync errors and `last_seen`.
6. Center `/v1/networks/{network}/nodes` shows registered nodes; `/pending` shows PeerIDs that have been redeemed but
   have no active node record.

The gateway lease defaults to 90 seconds; if a gateway does not register/sync within the lease, the center removes it
and its access grants are marked unavailable, after which it re-registers once recovered. The virtual prefix may change;
use the value assigned by the center.

## Registered but no data

- Check the relay: whether trelay registered successfully, whether the gateway has a relay reservation, and whether the client obtained candidate relays.
- Check the data path: with direct paths enabled, a direct DCUtR stream is expected when hole punching succeeds; if direct is unavailable or relay-only is set, client/gateway streams must show `/p2p-circuit`.
- Check the access grant: whether the destination is `enabled`, whether the
  device's user is a joined member of the network, and whether the protocol/port
  matches.
- The gateway verifies a signed per-user authorization; check
  `tgateway_session_auth_total{result="invalid"}` and
  `tgateway_drops_total{reason=...}`. The nftables tables are only coarse gates.
- Check the MTU: the default is 1350, and IPv4 fragmentation is not supported; large packets rely on DF/PMTUD.
- Multi-site communication also requires `site_mesh.enabled: true`, the peer site to be online, and LAN hosts to have a
  return route (either the default gateway points to the local gateway, or the router has a static route).

## Session superseded, expired authorization, or clock skew

- **The app shows that the session was replaced**: the same PeerID joined again
  (for example another app instance, or the same account on a second instance).
  Last join wins; the old client stops and does not auto-rejoin. Close the other
  instance and log in again.
- **Traffic stops after roughly one to five minutes**: the authorization expired
  after the center became unreachable, or renewals are failing. Check center
  health, `overlay.renew_interval`, and gateway
  `tgateway_session_auth_total{result="expired"}`.
- **Authorization signature or time-window errors**: the client, gateway, and
  center clocks must be within 60 seconds; enable NTP. `issued_at` more than 60
  seconds in the future or an `expires_at` in the past is rejected.
- **`session_superseded`**: not retryable; the user must log in again to obtain a
  new session tag.

## Real addresses fall back to virtual addresses

The client UI displays a fallback-to-virtual status and the reason reported by the helper. Common reasons:

| Reason | Meaning | Action |
| --- | --- | --- |
| `duplicate_real` | There are duplicate real `/32`s among the targets reachable by this device | Normal behavior; destinations at the same address must use virtual addresses |
| `local_route_conflict` | A non-default route or interface address on the host already covers the destination | Check VPN/container/VM/stale routes; determine whether the overlay should use a virtual address |
| `real_address_unavailable` | The center did not provide a real address | Check `overlay.access_grant_real_access` and the gateway recommendation mode |
| `virtual_route_conflict` | The virtual prefix conflicts with local resources; status is unavailable | Check whether the virtual prefix overlaps a local subnet |
| `capture_unsupported` / `capture_disabled` | The headless/no-capture path does not support real routes | Use virtual addresses or enable helper capture |

To inspect local routes:

```bash
# macOS
route -n get 192.168.31.9
netstat -rn -f inet | grep 192.168.31

# Linux
ip route show match 192.168.31.9/32
ip -4 addr show
```

Default routes and the helper's own TUN/utun routes do not count as conflicts; any other matching route is treated as a
conflict. The helper does not continuously monitor the routing table; reconnect or rebuild the capture after remediation
to trigger re-evaluation.

## Helper fails to start or capture is unavailable

- When a helper is configured, the engine preflights it (dial, `hello` protocol 1.2, `access-grant-routes-v1`) before
  joining the center. A failure surfaces `helper_unavailable` without consuming a join, and the client does not auto-retry
  while the helper is down. Start/repair the helper from Settings; once it is ready the engine restarts and reconnects
  automatically. Engines without a helper socket (headless/built-in capture) skip this preflight.
- Privilege escalation uses `pkexec` on Linux, `osascript` on macOS, and UAC on Windows; canceling authorization prevents
  the helper from starting/installing. On Windows the NSIS installer registers the service during setup, while the MSI
  installs/repairs it on first use.
- The token file must contain at least 16 bytes; on Unix the mode must be 0600 and it must not be placed inside the
  root-only journal directory. On Windows the boundary is the pipe DACL, not the token.
- The current control handshake does not verify the token; actual authentication relies on Unix socket permissions/UID or
  the Windows pipe DACL. Confirm that the engine runs under an authorized UID/SID and that permissions/DACLs are correct.
- The control/data socket directory must be owned by the authorized UID; the journal directory remains root-only.
- If the Unix socket path is too long, the engine uses a temporary fallback path; check the logs for the actual path.
- `TPORTER_DISABLE_HELPER=1` makes UI/platform tests skip privilege escalation, but capture remains disabled.
- If an external helper is already running, set `TPORTER_NETHELPER_ENDPOINT` and
  `TPORTER_NETHELPER_TOKEN_FILE` to reuse it and avoid starting a second helper.
- After the helper is killed with SIGKILL, the engine retains the overlay session and rebuilds capture; the journal cleans up
  only its own TUN interfaces that still carry the journal VIP. For abnormal cleanup, stop the client first, then inspect
  `/var/lib/tporter-nethelper-*` and the system TUN interfaces/routes.
- Windows: check `Get-Service tporter-net-helper`, the image path (`sc.exe qc tporter-net-helper`), and
  `%ProgramData%\tporter\net-helper\nethelper.log`. If the app reports that the helper is not ready, use Settings →
  Start / repair helper; it requests UAC and adds the current user SID to the pipe DACL. A stale Wintun adapter or route is
  recovered from the journal when the service restarts. The service does not modify Windows Firewall; traffic through the
  Wintun adapter remains subject to firewall rules. Uninstalling the MSI leaves the service and ProgramData directory:
  run an elevated `tporter-net-helper.exe uninstall-service` and remove the directory.

## Console issues

- **403 `origin_mismatch` on write operations after login**: The console and `/v1` are not same-origin, or nginx rewrote the
  Host header; ensure same-origin and preserve the browser's Host header.
- **Successful login followed immediately by 401**: `admin_cookie_secure: true` is set but the console is accessed over HTTP,
  so the browser does not send the Secure cookie; switch to HTTPS or temporarily disable this option (local testing only).
- **Random disconnects in multi-instance deployments**: Use the Redis session backend and make all instances share the same
  Redis/PostgreSQL; authentication fails closed when Redis is unavailable.
- **Version banner**: The console build version does not match the tcenter version; rebuild/deploy matching versions.

## Upgrade failures

- The center strictly decodes overlay state at startup; a failed state migration exits fail-closed. Do not skip the backup
  or force startup.
- Old configuration keys (such as `overlay.target_real_access`, tgateway `proxy*`, and trelay local
  `region`/`limits.circuit_*`) cause strict YAML decoding to fail; rewrite the configuration following the example.
- The helper accepts only protocol 1.2; old helpers/engines are explicitly rejected and are not silently downgraded.
- After an upgrade, if the center, gateway, and client versions do not match, align the versions before troubleshooting
  the data plane.

## Cleanup and recovery

```bash
# 网关清理非正常退出留下的 TUN/nft/路由
sudo tgateway cleanup -c /etc/teleporter/tgateway.yaml

# 审计链校验
tcenter audit verify -c /etc/teleporter/tcenter.yaml

# 管理员恢复（break-glass）
tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin
tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin
```

Before cleanup, confirm that the resources actually belong to this component; do not delete utun/TUN interfaces, default
routes, or nft tables belonging to other VPNs or outside teleporter's management scope. Also confirm that test resources
in E2E environments are cleaned up after the scripts exit.
