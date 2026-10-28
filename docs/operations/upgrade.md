# Upgrade and rollback

[English](upgrade.md) | [简体中文](upgrade.zh-CN.md)

## Compatibility principles

teleporter uses **hard-cutover** upgrades: the center, console, gateway, engine, and helper must all use the same version.
Rolling upgrades and mixed versions are not supported. Old protocols, old state, and old configuration are explicitly
rejected; there is no silent downgrade.

Main reasons:

- The libp2p protocol ID is fixed at `1.0.0`, with no version negotiation;
- The helper control protocol accepts only `1.2`, and engine control accepts only `1.1`;
- The center overlay state accepts only v4;
- Configuration uses strict YAML, and old keys cause startup failure;
- helper journal v3 is incompatible with the old `target_routes`.
- The client→gateway Overlay data frame v1 is redefined in place (session tag and
  auth frame); there is no v2 or dual parser;
- `CODE_DEVICE_CONFLICT` is removed and `CODE_SESSION_SUPERSEDED` is new;
- there is no migration for the old `identity.bin` format or for ACL state.

## Before upgrading

1. **Stop all old components**: the center, console, all gateways, and all clients/helpers. Stopping only some components is not sufficient.
2. Back up:
   - PostgreSQL: `pg_dump -Fc`, including at least `teleporter_overlay_state`, users/networks/devices,
     invitations, and audit data;
   - center package `data/tcenter/`, `certs/`, and compose/config;
   - each gateway's `identity_key`, `state_cache`, `<state_cache>.datapath`, configuration, and
     systemd/sysctl units;
   - each relay package's `data/trelay/`, generated `trelay.yaml`, compose/config, and identity;
   - client `identity.bin` and settings (the key is required to preserve the same
     PeerID; it is never sent to the center).
3. Record the current versions, PeerIDs, counts of networks/gateways/access grants, and audit chain status.
4. Prepare the old binaries and old configuration needed for rollback.

## Upgrade order

1. **tcenter + PostgreSQL**
   - Deploy the new binary/image;
   - Goose runs migrations automatically on startup (including `0022_overlay_access_grants` and `0024_overlay_network_access_grants`);
   - Confirm that `/v1/healthz`, `/v1/networks`, the access grant count, and the audit chain are normal;
   - If migration fails or state is not v4, the center exits fail-closed; do not skip the backup and retry.
2. **Console**
   - Deploy `center/console/dist` at the same version as tcenter;
   - The UI displays a banner when versions do not match.
3. **trelay (relay host)**
   - Upgrade the relay package to the same version and preserve `data/trelay/` for a stable PeerID;
   - Set `TCENTER_MULTIADDR` to the upgraded center and restart the relay;
   - Confirm that it registers with the center and appears in the relay list.
4. **tgateway**
   - For each gateway, stop it, back it up, replace the binary and configuration, and start it;
   - Confirm `readyz`, relay reservations, real/virtual prefixes, and access grant synchronization;
   - For gateways with `site_mesh` enabled, re-check the kernel/nft preflight first.
5. **Clients and helper**
   - Upgrade the engine and net-helper together; old helpers cannot read the v3 journal;
   - On Windows, the NSIS update stops/replaces/restarts the LocalSystem service; the MSI leaves the service in place
     and the app replaces it through the hello version probe + UAC. For a manual replacement, stop the service first
     (`sc.exe stop tporter-net-helper`) and run `tporter-net-helper.exe install-service` elevated;
   - Confirm that clients rejoin the network, VIP/routes are correct, and real/virtual access behaves as expected.

## Migrations and configuration changes

- overlay state: v4 (Goose `0024`). Access grants are network-wide and no longer
  store `allowed_user_ids`; `0024` drops the field. The migration is irreversible,
  so roll back by restoring the pre-upgrade backup, not by running Goose Down.
  The base device migration `0018_proxy_mode.sql` now defines `(user_id, peer_id)`;
  existing development/test databases must be rebuilt. Old overlay snapshots
  containing ACL fields fail strict decoding; there is no converter.
- Sessions and 16-byte session tags are memory-only and are not persisted across
  a center restart; clients reclaim them with the old tag on heartbeat, and
  re-join if the binding was lost.
- Old device credentials and old `identity.bin` formats are not migrated. A
  client without a saved device key enrolls as a new identity. Credential
  refresh keeps the saved key and therefore the same PeerID.
- Gateway cache: version 2; current startup does not read it, so simply retain it for diagnostics during upgrades.
- helper journal: version 3; old v1/v2 are only for cleanup and cannot be used as a recovery source for the new helper.
- Configuration keys: `overlay.target_real_access` → `overlay.access_grant_real_access`;
  tgateway `proxy*`/`egress_cidrs` and similar keys have been removed; trelay local region/quota settings have moved to the center.
- `/v1/networks/{network}/targets` and the old `{"targets":...}` request body are no longer compatible.
- The old `teleporter_tokens` were removed by migration `0021`; each gateway needs a separate single-use invitation.

## Rollback

Rollback likewise requires stopping all new components:

1. Stop the new center, console, gateways, relays, and clients.
2. Restore the pre-upgrade PostgreSQL backup. Do not rely on Goose Down from
   `0024`: v4 discards per-grant user lists and the down migration fails
   intentionally.
3. Restore the pre-upgrade center/relay configuration, center/relay/gateway
   identities, and gateway cache/journal.
4. Start the old binaries, old console, and old relay package.
5. Old helpers cannot read the v3 journal; you must clean up the new helper's resources or restore the pre-upgrade backup.
6. Verify registration, VIP, relay, session authorization, audit, and client
   access.

Do not roll back only some components; an old center, gateway, or client is incompatible with the new protocol.

## Offline package upgrade

Center and relay are separate packages. Build both on a build host, transfer each
tarball to its target host, and upgrade the center first:

```bash
# Build host
make center-pkg relay-pkg

# Center host: preserve data/tcenter/, certs/, .env, and manual configuration
tar xzf teleporter-center-<version>.tar.gz
cd teleporter-center-<version>
FORCE_LOAD=1 ./up.sh     # same tag; omit FORCE_LOAD for a new tag

# Relay host: preserve data/trelay/ and copy relay-bootstrap.env
tar xzf teleporter-relay-<version>.tar.gz
cd teleporter-relay-<version>
TRELAY_ANNOUNCE_ADDR=/ip4/<relay-public-ip>/udp/4002/quic-v1 \
  FORCE_LOAD=1 ./up.sh
```

The center package reuses `teleporter_pgdata`/`teleporter_redisdata` and removes
an old local trelay container before starting tcenter. Do not run commands from
the old combined package directory after cutover; it uses the same Compose
project name and can stop or recreate the new center. Do not use
`docker compose down -v` unless you intend to delete all data.

For gateways, use the new `tgateway-<version>-linux-<arch>.tar.gz` to rerun `install.sh`, preserving
`identity_key` and configuration.

## Post-upgrade checks

- [ ] `/v1/healthz` is healthy, and the `overlay` counts match expectations.
- [ ] The console can log in, and the version banner does not show a mismatch.
- [ ] `readyz` returns 200 on every gateway, and relay reservations exist.
- [ ] The relay is registered in the center console and uses the expected announce address.
- [ ] The access grant count is not zero, and the recommended real/virtual addresses are reasonable.
- [ ] Clients rejoin the network, VIP/routes are correct, and there is no unexpected fallback for real targets.
- [ ] `tcenter audit verify` passes.
- [ ] Old configuration keys/old protocols do not appear in the logs.
