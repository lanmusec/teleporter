# Deployment

[English](README.md) | [简体中文](README.zh-CN.md)

## Minimal Topology

```text
center host: tcenter + PostgreSQL + nginx/console
                     │
relay host:       trelay
                     │
              tgateway (one or more sites)
                     │
              tporter clients
```

At a minimum, you need:

1. A center host capable of running Docker/Compose (or systemd): tcenter,
   PostgreSQL, and the console.
2. A separate relay host running trelay, reachable by the center, gateways, and
   clients.
3. One Linux tgateway per real LAN.
4. The tporter client installed on user devices.

The relay is a mandatory data-plane hop. It can be co-located for testing, but
production should use separate hosts and separate packages.

## Choosing a Deployment Method

| Component | Method | Notes |
| --- | --- | --- |
| Center | `make center-pkg` | Production offline package: tcenter + PostgreSQL/nginx/console |
| Center | systemd + binaries | Suitable for environments with existing PostgreSQL/nginx |
| Relay | `make relay-pkg` | Production offline package: trelay only, separate host |
| Relay | systemd + binary | Non-container relay host |
| Gateway | Offline installer | `make gw-pkg`, systemd installation |
| Client | Installation package | Linux/macOS/Windows can be packaged; the NSIS installer registers the capture service |

## Pages

| Page | Contents |
| --- | --- |
| [control-plane.md](control-plane.md) | Center: tcenter/PostgreSQL/Redis/console, ports, HA, center package |
| [relay.md](relay.md) | Relay host: trelay, center PeerID, announce address, relay package |
| [gateway.md](gateway.md) | tgateway installation, invitations, configuration, site mesh, kernel prerequisites |
| [client.md](client.md) | Client build, helper elevation, platform status, uninstall |

## Ports

| Port | Component | Exposure |
| --- | --- | --- |
| `4001/udp` | tcenter (center host) | Reachable by relays, gateways, and clients |
| `4002/udp` | trelay (relay host) | Reachable by gateways and clients |
| `8090/tcp` | tcenter management HTTP | Local/container network only, reverse-proxied by nginx |
| `9101/tcp` | tcenter metrics | loopback |
| `8443/tcp` | Console HTTPS | loopback by default |
| `9102/tcp` | tgateway metrics | loopback |
| `9103/tcp` | tgateway health/status | loopback |

Production opens UDP 4001 on the center host and UDP 4002 on the relay host; the
relay also needs outbound UDP 4001 to the center. If only TCP 443 is allowed, the
console can be opened, but gateways/clients cannot register and the data plane is
unavailable.

## Pre-Deployment Checklist

- [ ] The center host has a fixed domain/address and a usable TLS certificate
  (or use self-signed certificates + an SSH tunnel).
- [ ] The center PeerID is recorded, and a relay host with a public announce
  address is planned.
- [ ] The relay host can reach center UDP 4001, and gateways/clients can reach
  relay UDP 4002.
- [ ] The overlay address pools have been planned and do not conflict with any
  real LAN.
- [ ] Each gateway's real prefixes, LAN interface, and SNAT address have been
  confirmed.
- [ ] The gateway host has `/dev/net/tun`, `nft`, `iproute2`, and outbound access
  to 4001/4002.
- [ ] When using prefix NAT (virtual prefixes/site mesh), the kernel is ≥ 5.8 and
  nftables is supported.
- [ ] A PostgreSQL backup plan and backup locations for center/relay/gateway
  identities have been prepared.
- [ ] Each gateway has been confirmed to use its own separate one-time
  invitation, not a shared one.
