# Gateway Deployment (tgateway)

[English](gateway.md) | [简体中文](gateway.zh-CN.md)

`tgateway` is deployed on the real LAN side. It obtains the virtual mappings of
real prefixes from tcenter and forwards traffic for clients and same-network
sites through trelay. Linux only.

## Prerequisites

- Linux amd64/arm64, root installation (systemd)
- `/dev/net/tun`, `nft`, `ip` (iproute2)
- Outbound access to UDP 4001 on tcenter and UDP 4002 on trelay
- A routable real LAN subnet and LAN interface
- Scenarios using nftables prefix NAT (virtual prefixes, `site_mesh`) require
  kernel ≥ 5.8; the current explicit preflight runs only when `site_mesh` is
  enabled, and other virtual-address deployments should also verify nft support
  first.
- tcenter has a registered relay, and the console can generate a one-time
  invitation for the target network. The relay runs on a separate host; its
  announce address must be reachable from gateways.
- Each gateway uses its own invitation (valid for 30 minutes, single-use) and
  cannot share one

## Installation

```bash
make gw-pkg
tar xzf dist/tgateway-<version>-linux-amd64.tar.gz
cd tgateway-<version>-linux-amd64
sudo ./install.sh --config /path/to/tgateway.yaml
```

`install.sh` will:

- validate the configuration, `/dev/net/tun`, nft, and iproute2;
- install `/usr/local/bin/tgateway`;
- install `/etc/teleporter/tgateway.yaml` (`0640 root:teleporter`,
  group-readable);
- install the systemd unit and `99-tgateway.conf` (enables `ip_forward`);
- start the service and wait for readiness.

The installation package includes `SHA256SUMS`, but `install.sh` does not verify
it automatically; run `sha256sum -c SHA256SUMS` first when needed.

Before installation, click "Add Gateway" on the network details page in the
console, fill the one-time invitation into `enroll_token`, and fill in
`tcenter_endpoints` (it must include `/p2p/<center-peer-id>`). The invitation is
invalidated immediately after the first redemption; an enrolled gateway
re-registers on restart using `known_peers`, and any old invitation left in the
configuration is ignored.

## Key Configuration

See [../reference/configuration.md](../reference/configuration.md) for all fields.

```yaml
tgateway:
  enroll_token: "tp-enr-..."
  identity_key: /var/lib/teleporter/tgateway.key
  listen:
    - /ip4/0.0.0.0/udp/4001/quic-v1
  tcenter_endpoints:
    - /ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo...
  region: site-a
  real_prefixes:
    - 192.168.1.0/24
  lan_iface: eth0
  snat_address: ""
  tun:
    name: tpgw0
    mtu: 1350
  relay:
    addrs: []
    max_reservations: 8
  state_cache: /var/lib/teleporter/tgateway-state.json
  metrics_listen: 127.0.0.1:9102
  health_listen: 127.0.0.1:9103
```

- `real_prefixes` must be masked, non-overlapping IPv4 `/8`–`/30` prefixes and
  must not overlap the center overlay address pool.
- When `snat_address` is empty, the first IPv4 address of `lan_iface` is used
  automatically.
- When `relay.addrs` is empty, relays are discovered from the center; the data
  plane always goes through the relay. Static entries must use the relay host's
  reachable `/p2p/<relay-peer-id>` address, not a center Docker service name.
- A gateway belongs to only one network (determined by the invitation/known
  peer); different networks require different gateways.

## Verification

```bash
sudo tgateway -c /etc/teleporter/tgateway.yaml --check

curl -s http://127.0.0.1:9103/readyz
curl -s http://127.0.0.1:9103/status | jq
curl -s http://127.0.0.1:9102/metrics | grep tgateway_
```

`readyz` returns 200 after registration, synchronization, and data plane
application are complete; otherwise it returns 503 `not_ready`. The "Gateways"
page under network details in the console should show the node, latest heartbeat,
and relay addresses.

## Multi-Site LAN Access (site_mesh)

With `site_mesh.enabled: false` (the default), gateways serve only client
access. When enabled:

- gateways publish `site-mesh-v1` and establish site flows through the relay for
  other sites in the same network;
- no real prefix conflict: transparent forwarding, preserving real source
  addresses;
- conflicting prefixes: the center assigns virtual prefixes, and the gateway
  uses nftables prefix NAT for per-host translation;
- the default gateway of each LAN host must point to the local tgateway, or
  static routes for other sites' real/virtual prefixes must be added on the LAN
  router;
- if the prefix NAT preflight fails, the gateway refuses to start and does not
  publish `site-mesh-virtual-v1`.

Site traffic starts on the relay and may upgrade to a DCUtR direct connection
when both gateways enable direct paths; relay remains the fallback. The site
lease defaults to 90 seconds; after expiry, the center removes the site,
releases the virtual prefixes, and marks the related access grants unavailable;
the gateway re-registers after recovery.

## Session Authorization and Data Path

- The registration response carries `center_public_key`; the gateway uses it to
  verify every `OverlaySessionAuthorization`.
- A client data stream starts with a `TypeSessionAuth` frame containing the
  signed authorization and its 16-byte session tag. The gateway binds the stream
  to the peer, user, device, tag, and grants, then replaces any existing stream
  for the same PeerID.
- Every client packet is checked in user space against the current
  authorization's destination `/32`, protocol, and port. A missing, invalid,
  expired, or mismatched authorization is dropped and counted; there is no
  per-device nftables ACL fallback.
- The client refreshes authorizations on heartbeat/sync. The gateway accepts a
  new authorization for the same tag in place; a new tag belongs to a new
  session.
- nftables keeps `active_src` and `allowed_dst` as coarse fail-closed gates and
  performs DNAT/SNAT and site-mesh prefix NAT. It does not create `acl_dynamic`.
- Authorization TTL is `clamp(3 × renew_interval, 60s, 300s)`. If the center is
  unreachable longer than the TTL, the data plane stops (fail-closed).

## Resources and Cleanup

The gateway creates:

- TUN `tpgw0` (configurable);
- nft table `ip tpgw`;
- per-VIP return routes;
- a `<state_cache>.datapath` journal.

After an abnormal exit:

```bash
sudo tgateway cleanup -c /etc/teleporter/tgateway.yaml
```

`state_cache` is a diagnostic snapshot, and current startup does not depend on
it for recovery. Do not manually delete the TUN/nft/routes of a running gateway;
confirm that the resources belong to this gateway before cleanup.

## Uninstall

```bash
sudo ./uninstall.sh
```

Uninstallation stops the service, cleans up its own TUN/nft/routes, and removes
the binary, systemd unit, and sysctl file; `/etc/teleporter/tgateway.yaml` and
`/var/lib/teleporter` are kept by default, and `--purge` deletes them (the
`teleporter` system user is still retained). The current kernel value of
`ip_forward` is not reverted.

## Upgrade

- Use `install.sh` from the new package to overwrite the existing installation;
  first back up `identity_key`, `state_cache`, and the configuration.
- The gateway, center, client, and helper must be the same version; old
  protocols/old configuration keys will fail.
- After upgrading, check `readyz`, relay reservations, access grants, and
  `tgateway_session_auth_total`; verify that client streams carry a session auth
  frame and that denied destinations increment
  `tgateway_drops_total{reason="destination_denied"}`.

For more detailed installation, metrics, and troubleshooting, see
[`../../deploy/gateway/README.md`](../../deploy/gateway/README.md).
