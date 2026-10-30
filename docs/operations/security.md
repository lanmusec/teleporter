# Security and backups

[English](security.md) | [简体中文](security.zh-CN.md)

## Trust boundaries

| Boundary | Control |
| --- | --- |
| User ↔ Console | Local accounts + session cookie; write operations validate Origin; login rate limiting/lockout |
| Gateway ↔ Center | Single-use network invitation for initial onboarding, then authentication by known PeerID; node lease |
| Client ↔ Center | Stable installation PeerID + short-lived device credential; one active session per PeerID; leases and revocation |
| Client ↔ Gateway | Signed per-user session authorization + 16-byte session tag + source VIP ↔ PeerID binding |
| User/device ↔ Destination | AccessGrant and network membership compiled into the signed session authorization; gateway user-space enforcement is final |
| Gateway ↔ Gateway | Same-network sites only; `site_mesh` disabled by default; all traffic traverses the relay |
| relay | Forwards only encrypted libp2p streams; cannot decrypt business traffic |

## Accounts and sessions

- Only local username/password authentication is supported; there is no OIDC, MFA, self-registration, or API token.
- Passwords use bcrypt; 8–72 bytes are required when creating users and resetting passwords.
- Session cookies are `HttpOnly` and `SameSite=Lax`; when placed behind TLS you must set
  `tcenter.admin_cookie_secure: true`.
- Sessions have a 30-minute idle timeout and a 12-hour absolute lifetime; each user can have at most 5 sessions.
- Failed logins incur an increasing delay by IP; 10 failures within 15 minutes for a single user trigger a lockout.
- Users with `must_change_password` can only change their password, view their own account, and log out.
- At least one enabled global administrator must remain; disabling or demoting the last administrator is prohibited.
- Multi-instance deployments must use Redis for shared sessions and rate limiting; authentication fails closed when Redis is unavailable.

### Console exposure

- By default, bind only `127.0.0.1:8443` (HTTPS) and `127.0.0.1:8080` (redirect).
- Prefer an SSH tunnel for remote access: `ssh -L 8443:127.0.0.1:8443 <host>`.
- If public exposure is truly required: terminate TLS in nginx, set `admin_cookie_secure: true`, restrict sources,
  and keep the console and `/v1` same-origin with the original Host preserved.
- Do not expose tcenter's `http_listen` (default `127.0.0.1:8090`) directly to the public internet.

## Gateway invitations

- Invitations are generated per network, are valid for 30 minutes, can be redeemed once, and the server stores only a SHA-256 hash.
- The plaintext appears only once, in the creation response; do not write it to logs, tickets, or documentation.
- Each network can have at most 20 pending invitations; each user can create at most 10 per minute.
- After successful redemption, the invitation is immediately deleted and bound to `known_peers`; repeat redemptions,
  revoked invitations, and expired invitations all fail.
- An onboarded gateway re-registers using `known_peers` after a restart; stale invitations left in the configuration are ignored.
- After a node is revoked, its PeerID requires a new invitation to rejoin the network.

## Access grants and session authorization

- Default deny; every user joined to the network can reach its enabled grants.
  Membership is checked when the client joins; there is no per-grant user list.
- Grants are defined by the real `/32`, and the center derives the virtual `/32`.
  The same grant applies to every network member.
- For every active `(user, peer)` session, the center signs one short-lived
  authorization per gateway. The gateway verifies the signature and checks each
  packet's destination, protocol, and port in user space.
- Only one session per PeerID is active; a newer Join supersedes the old session.
  The old client exits with `session_superseded` and does not auto-rejoin.
- Authorization TTL is `clamp(3 × renew_interval, 60s, 300s)`. After a center
  outage longer than the TTL, the gateway stops forwarding.
- Revoking a device deletes the session and signed authorizations; the gateway
  closes the stream on the next sync. Removing a network member only drops that
  network's grants: if the device is still bound to another network, the center
  session and binding survive, and the removed network's gateway closes the
  stream on the next sync. Other gateways stop within one TTL.
- Real-address access can be disabled globally with
  `overlay.access_grant_real_access: false`.
- For conflicting groups that share the same real `/32`, all members use virtual
  addresses; when the helper encounters a local route conflict, it falls back to
  virtual addresses and does not overwrite local VPN/container/host routes.
- Audit logs record access grant replacements (`overlay_access_grants.put`) and
  administrative operations; gateway metrics record session authorization results
  and drop reasons but do not record business payloads.

### Residual risk

- The installation identity key can be copied; another machine can impersonate
  the PeerID, but only one session per PeerID can be active at a time.
- Without status synchronization, a stale authorization can survive for up to one
  TTL (default 90 seconds, maximum 300 seconds).
- Clearing `identity.bin`, the credential store, or `userData` permanently loses
  the PeerID; there is no recovery control.
- Revoking a `(user, peer)` row is permanent. Restoring access requires deleting
  the row or using a new installation identity; do not treat revoke as a
  temporary disable.
- If sign-out cannot rewrite `identity.bin` (for example a disk or permission
  error), the app keeps the old file so the PeerID is not lost and reports the
  error; a later restart may still restore the old credential. Retry sign-out
  after fixing the storage error.

## Devices and credentials

- Each installation stores its libp2p identity key in OS-encrypted
  `<userData>/identity.bin`; the private key never leaves the machine. The center
  keeps one device row per `(user, peer)` and one active session per PeerID.
- Administrators list and revoke devices from the user's detail page. Revoking a
  device deletes its session and releases overlay bindings; disabling a user or
  removing network membership immediately revokes authorization and releases
  bindings.
- The `identity_key` files for tcenter/trelay/tgateway are created automatically with mode 0600; do not copy or share them.
- The helper token file must contain at least 16 bytes. On Unix its mode must be 0600 and the socket directory must be
  owned by the authorized UID; on Windows the service installer applies an explicit DACL, and the control boundary is
  the named-pipe DACL. The journal directory must remain root-only/administrator-only.
- On Windows the helper runs as a LocalSystem service from `%ProgramData%\tporter\net-helper\bin`; the directory tree is
  restricted to `SYSTEM`/`Administrators`, while the token and log grant read access to the configured user SIDs. The
  control/conduit pipe DACL grants `SYSTEM`, `Administrators`, and those SIDs. Only install the service from a packaged,
  preferably Authenticode-signed helper under Program Files; the app refuses to elevate a development build unless
  `TPORTER_ALLOW_UNSAFE_HELPER_INSTALL=1`.
- **Known gap**: the current helper control handshake does not verify the token yet; the effective control boundary is
  Unix socket permissions plus optional UID verification, or the Windows named-pipe DACL. The token should still be
  protected, but do not treat it as an independent remote authentication mechanism. Future versions should carry and
  verify the token in `hello`.
- Do not commit identity keys, helper tokens, device credentials, plaintext invitations, or database DSNs to the repository.

## Network exposure

| Port | Component | Recommendation |
| --- | --- | --- |
| `4001/udp` | tcenter (center host) | Open only to relays, gateways, and clients |
| `4002/udp` | trelay (relay host) | Open only to gateways and clients; relay host also needs outbound UDP 4001 to the center |
| `8090/tcp` | tcenter management API | Localhost/container network only, reverse-proxied by nginx |
| `9101/tcp` | tcenter metrics | Loopback or firewall-restricted |
| `8443/tcp` | Console | Loopback by default; public exposure requires TLS + access control |
| `9102/9103/tcp` | tgateway metrics/health | Loopback or firewall-restricted |

The tgateway libp2p listen port is used for registration/keepalive and, when DCUtR succeeds, for direct data.
Allow inbound UDP on this port for direct QUIC, or set `direct.enabled: false` to force relay-only and block it.
Direct paths reveal peer public IPs to each other. trelay is a single point of failure for data plane
availability, so single-relay deployments require additional process and host monitoring.

## Audit

- Global audit events are written to PostgreSQL and linked into a SHA-256 hash chain.
- Critical operations are written through a retrying outbox; historical `proxy.*` rows remain unchanged.
- `tcenter audit verify -c <config>` recomputes the chain and exits with a nonzero status if it detects a break.
- The console supports queries by actor/action and JSONL/CSV export; exports are capped at 100,000 rows and include a truncation marker.
- Audit records include actor, role, method, action, target, IP, and hash fields, but do not include passwords or tokens.

## Backup and recovery

Back up at least the following before an upgrade, migration, or cutover:

1. PostgreSQL (`pg_dump -Fc`), including `teleporter_overlay_state`, users/networks/devices,
   invitations, and audit data.
2. The center package's `data/tcenter/`, `certs/`, and compose/config files.
3. Each gateway's `identity_key`, `state_cache` (diagnostic snapshot, currently not used for automatic recovery),
   datapath journal, and systemd configuration.
4. Each relay package's `data/trelay/`, generated `trelay.yaml`, and compose/config; client device identities and
   settings (if needed).

Recovery order: restore PostgreSQL and the center identity first → start tcenter (migrations run automatically) →
start the relay package → restore gateway configuration and identity → start the gateways → clients rejoin. If state
migration fails, the center exits fail-closed; do not skip the backup and retry directly.

## E2E security constraints

The E2E scripts create TUN interfaces, netns, and nft rules, modify `ip_forward`, and listen on test ports. Run them only
on disposable test hosts or isolated environments:

- Do not run them against online centers or production gateways.
- Pass test credentials only through environment variables; do not write them to the repository or logs.
- After finishing, delete the test database/roles, TUN interfaces, routes, nft tables, and temporary directories.
- Compare DNS and host listener snapshots before and after the run.
