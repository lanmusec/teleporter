# teleporter relay offline package

[English](README.md) | [简体中文](README.zh-CN.md)

This package contains **only the relay** (`trelay`) for a standalone relay host.
It has no PostgreSQL, console, nginx, or center identity. The center is deployed
separately with the `teleporter-center-<version>` package.

The target host does not need Internet access; it needs Docker and a current
Compose v2. It has no PostgreSQL, console, nginx, or center identity. The center
is deployed separately with the `teleporter-center-<version>` package.

## Contents

```text
images/relay-image.tar.gz   trelay image
configs/trelay.yaml.tpl     relay configuration template
docker-compose.yml          relay-only Compose project
.env                        Compose project name
up.sh                       render config -> load image -> start trelay
README.md                   this file
README.zh-CN.md             Simplified Chinese version
```

## Prerequisites

- The center is running and reachable on UDP 4001.
- The center PeerID and public address are known. Use the center package's
  `relay-bootstrap.env` or the console.
- Inbound UDP 4002 is open to gateways and clients.
- `TRELAY_ANNOUNCE_ADDR` is the public relay address. Do not omit it on a NAT or
  cloud host; otherwise the relay advertises a private Docker bridge address.
- Center and relay versions must match.

The relay persists only its identity key. Region, reservation quota, and circuit
limits are managed by the center and adopted at relay registration.

## Deploy the relay

```bash
tar xzf teleporter-relay-*.tar.gz
cd teleporter-relay-*
cp /path/to/relay-bootstrap.env .
TRELAY_ANNOUNCE_ADDR=/ip4/198.51.100.10/udp/4002/quic-v1 ./up.sh
```

If you do not have a `relay-bootstrap.env`, set the center endpoint explicitly:

```bash
TCENTER_MULTIADDR=/ip4/203.0.113.20/udp/4001/quic-v1/p2p/<center-peer-id> \
TRELAY_ANNOUNCE_ADDR=/ip4/198.51.100.10/udp/4002/quic-v1 \
./up.sh
```

`TCENTER_MULTIADDR` must include `/p2p/<center-peer-id>` and must not use
`0.0.0.0`. `TRELAY_ANNOUNCE_ADDR` must be one or more reachable `/ip4/`, `/ip6/`,
`/dns4/`, or `/dns6/` multiaddrs separated by spaces or commas; loopback and
unspecified addresses are rejected. An external announce port may differ from the
internal 4002 when NAT maps it. Use `/dns4/` if the relay has a stable DNS name.

The script loads the relay image, creates `data/trelay`, renders
`data/trelay.yaml`, starts trelay with `--force-recreate` so reruns apply config
changes, and waits for registration/adoption. Use `FORCE_LOAD=1` to reload the
same image tag. `TRELAY_RENDER_ONLY=1` validates the environment and renders the
config without touching Docker. If a `relay-bootstrap.env` from the center package is present, the
script uses its `TCENTER_MULTIADDR` and checks `TELEPORTER_VERSION` against the
relay package version; a mismatch aborts unless `ALLOW_VERSION_MISMATCH=1` is set.

If the center is not reachable, trelay keeps retrying registration but does not
serve relay traffic. Start the center first; rerun the script after fixing
connectivity.

## Ports and firewall

| Direction | Port | Purpose |
| --- | --- | --- |
| inbound | `4002/udp` | gateway/client relay circuits |
| outbound | `4001/udp` | relay registration and policy fetch from the center |

No inbound center HTTP API, PostgreSQL, or console access is needed on the relay
host. Do not expose the relay management/config files publicly.

## Data and identity

`data/trelay/` contains the relay identity key. Preserve it across upgrades to
keep the same relay PeerID. To migrate the relay from an old combined package,
copy its `data/trelay/` directory to this package before starting; otherwise the
relay gets a new identity and gateways discover it by the new PeerID.

`data/trelay.yaml` is generated from `configs/trelay.yaml.tpl` and contains the
center endpoint and announce address. It is safe to inspect; do not place secrets
in it.

## Verify registration

```bash
docker compose logs -f trelay
```

Expected logs include `relay config adopted from tcenter` and
`trelay relay service ready`. On the center, confirm the relay appears in the
console **Relays** page. If it does not, check the center PeerID, UDP 4001
reachability, the announce address, and that the center was started first.

If the center later becomes unavailable, an already running relay keeps its last
adopted in-memory policy while retrying registration. If the relay restarts while
the center is down, it cannot serve relay traffic until the center returns.

## Upgrade

1. Upgrade the center package first and confirm it is healthy.
2. Stop the old relay stack; unpack the new relay package and preserve
   `data/trelay/`.
3. Start with `FORCE_LOAD=1 ./up.sh` for the same image tag, or `./up.sh` for a
   new tag. The relay re-registers and adopts the center policy.
4. Confirm `trelay relay service ready` and the center Relays page.

The center and relay must be upgraded to the same version; the registry protocol
is a hard-cut contract.

## Uninstall

```bash
docker compose down
docker rmi teleporter-trelay:<version>
```

`data/trelay/` and `data/trelay.yaml` remain until you delete them manually.
Deleting the identity directory changes the relay PeerID on the next start.
