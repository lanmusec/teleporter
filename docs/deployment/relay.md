# Relay Deployment

[English](relay.md) | [简体中文](relay.zh-CN.md)

`trelay` is the mandatory Circuit Relay v2 data plane. Production deploys it on a
separate relay host; the center (`tcenter`, PostgreSQL, console) is deployed with
[control-plane.md](control-plane.md). The center does not start or configure a
relay process.

## Prerequisites

- A running center with a known PeerID and reachable UDP 4001.
- Inbound UDP 4002 reachable by gateways and clients.
- Outbound UDP 4001 from the relay host to the center.
- A public announce address (`/ip4/...`, `/ip6/...`, `/dns4/...`, or `/dns6/`)
  for NAT/cloud deployments.
- Docker and Compose v2.
- The same version as the center; the registry protocol is a hard-cut contract.

The relay needs no PostgreSQL, Redis, console, nginx, or tcenter identity.

## Build the Relay Package

```bash
make relay-pkg
# dist/teleporter-relay-<version>.tar.gz
```

The package contains the `teleporter-trelay` image, a relay-only compose project,
a config template, `up.sh`, and bilingual READMEs. It has no PostgreSQL/nginx/
console images.

## Deploy on the Relay Host

1. Start the center first and confirm `GET /v1/healthz` is healthy.
2. Copy `relay-bootstrap.env` from the center package to the relay package
   directory. It contains `TELEPORTER_VERSION`, `CENTER_PEER_ID`, and
   `TCENTER_MULTIADDR`.
3. Run:

   ```bash
   cp /path/to/relay-bootstrap.env .
   TRELAY_ANNOUNCE_ADDR=/ip4/198.51.100.10/udp/4002/quic-v1 ./up.sh
   ```

   Without a bootstrap file, set `TCENTER_MULTIADDR` explicitly. `TCENTER_MULTIADDR`
   must include `/p2p/<center-peer-id>`. `TRELAY_ANNOUNCE_ADDR` accepts one or more
   addresses separated by spaces or commas. Do not use `0.0.0.0`, loopback, or a
   Docker bridge address. The announce port may differ from 4002 when NAT maps
   it. `up.sh` checks the bootstrap version against the relay package.

4. Confirm the console **Relays** page lists the relay PeerID and announce
   addresses.

`up.sh` renders `data/trelay.yaml`, loads the relay image, starts trelay with
`--force-recreate`, and waits for `trelay relay service ready`. If the center is
unreachable, trelay keeps retrying registration but does not serve traffic;
rerun after fixing connectivity. The relay identity is stored in `data/trelay/`;
preserve it across upgrades for a stable PeerID.

## Ports and Firewall

| Direction | Port | Purpose |
| --- | --- | --- |
| inbound | `4002/udp` | Gateway/client relay circuits |
| outbound | `4001/udp` | Register and fetch relay policy from the center |

No inbound center management API, PostgreSQL, or console access is needed on the
relay host. The relay has no local HTTP metrics or health endpoint; use container
logs and the center relay list.

## Registration and Ordering

trelay registers itself with the center; gateways discover relays through the
center's `list_relays`. The center does not dial the relay. Relays can start
before the center and retry with backoff, but they do not serve traffic until the
center returns the relay policy.

If the center later becomes unavailable, an already running relay keeps its last
adopted in-memory policy while retrying registration. If the relay restarts while
the center is down, it cannot serve traffic until the center returns.

Region, reservation quotas, and circuit limits are managed by the center and
adopted at registration. A local `region`/quota configuration is not used.
`register_interval` should remain materially below the center registry lease
(default 30s vs 60s).

## systemd Alternative

For a non-container relay host, install the `trelay` binary, copy
`deploy/relay/systemd/trelay.service`, and write
`/etc/teleporter/trelay.yaml` from
`deploy/relay/configs/trelay.example.yaml`. Ensure `tcenter_endpoints` contains
`/p2p/<center-peer-id>` and `announce_addrs` contains the public address. Do not
run the container and systemd relay simultaneously.

## Upgrade

1. Upgrade the center package and confirm health.
2. Stop the old relay; unpack the new relay package and preserve `data/trelay/`.
3. Start with `FORCE_LOAD=1 ./up.sh` for the same tag, or `./up.sh` for a new
   tag. The relay re-registers and adopts the new policy.
4. Confirm `trelay relay service ready` and the console Relays page.

Center and relay must use the same version. Rollback requires restoring the
matching package versions and, for the center, the pre-upgrade database backup.

## Troubleshooting

- **Relay never ready**: check center PeerID, UDP 4001 reachability, and the
  `TCENTER_MULTIADDR` transport/`/p2p` value.
- **Relay registers but gateways cannot use it**: check the announce address and
  inbound UDP 4002. A Docker bridge or private-only announce address is not
  reachable from gateways.
- **Version mismatch**: update both packages; use `ALLOW_VERSION_MISMATCH=1` only
  for a deliberate test.
- **Need to inspect the rendered config**: run
  `TRELAY_RENDER_ONLY=1 TCENTER_MULTIADDR=... TRELAY_ANNOUNCE_ADDR=... ./up.sh`
  before starting the container.

See the relay package README for package-specific details.
