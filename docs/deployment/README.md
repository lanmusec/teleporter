# Deployment

[English](README.md) | [简体中文](README.zh-CN.md)

## Minimal Topology

```text
tcenter + PostgreSQL + nginx/console
              │
           trelay
              │
        tgateway（一个或多个站点）
              │
        tporter 客户端
```

At a minimum, you need:

1. A control plane host capable of running Docker/Compose (or systemd).
2. A reachable trelay (it can be on the same host as the control plane).
3. One Linux tgateway per real LAN.
4. The tporter client installed on user devices.

## Choosing a Deployment Method

| Component | Method | Notes |
| --- | --- | --- |
| Control plane | `deploy/up.sh` + Docker Compose | Recommended; includes PostgreSQL, tcenter, trelay, and the nginx console |
| Control plane | systemd + binaries | Suitable for environments with existing PostgreSQL/nginx |
| Control plane | Offline package | `make control-pkg`; the target host only needs Docker/Compose |
| Gateway | Offline installer | `make gw-pkg`, systemd installation |
| Client | Installation package | Linux/macOS/Windows can be packaged; the Windows NSIS installer registers the capture service |

## Pages

| Page | Contents |
| --- | --- |
| [control-plane.md](control-plane.md) | tcenter/trelay/PostgreSQL/Redis/console, ports, HA, offline packages |
| [gateway.md](gateway.md) | tgateway installation, invitations, configuration, site mesh, kernel prerequisites |
| [client.md](client.md) | Client build, helper elevation, platform status, uninstall |

## Ports

| Port | Component | Exposure |
| --- | --- | --- |
| `4001/udp` | tcenter | Reachable by gateways and clients |
| `4002/udp` | trelay (compose deployment) | Reachable by gateways and clients |
| `8090/tcp` | tcenter management HTTP | Local/container network only, reverse-proxied by nginx |
| `9101/tcp` | tcenter metrics | loopback |
| `8443/tcp` | Console HTTPS | loopback by default |
| `9102/tcp` | tgateway metrics | loopback |
| `9103/tcp` | tgateway health/status | loopback |

Cloud hosts must allow UDP 4001/4002; if only TCP 443 is allowed, the console
can be opened, but gateways/clients cannot register and the data plane is
unavailable.

## Pre-Deployment Checklist

- [ ] The control plane has a fixed domain/address and a usable TLS certificate
  (or use self-signed certificates + an SSH tunnel).
- [ ] The overlay address pools have been planned and do not conflict with any
  real LAN.
- [ ] Each gateway's real prefixes, LAN interface, and SNAT address have been
  confirmed.
- [ ] The gateway host has `/dev/net/tun`, `nft`, `iproute2`, and outbound access
  to 4001/4002.
- [ ] When using prefix NAT (virtual prefixes/site mesh), the kernel is ≥ 5.8 and
  nftables is supported.
- [ ] A PostgreSQL backup plan and backup locations for center/gateway identities
  have been prepared.
- [ ] Each gateway has been confirmed to use its own separate one-time
  invitation, not a shared one.
