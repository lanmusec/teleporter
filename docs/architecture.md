# Architecture

[English](architecture.md) | [简体中文](architecture.zh-CN.md)

teleporter is a private, single-tenant **L3 overlay secure access system**. It
maps real LANs in multiple regions into a single virtual network, allowing
authorized users to access specific hosts (TCP/UDP/ICMP) from their own devices,
while keeping clients free of default routes and system DNS changes and
requiring no client on the LAN side.

## Design Principles

1. **Access by destination, not by application**: clients install routes only
   for granted targets. Other traffic remains direct and applications do not need
   proxy support.
2. **Real addresses preferred, virtual addresses on conflict**: when a real
   `/32` can be used safely, the destination address is not rewritten; when
   addresses are duplicated or conflict with local routes, the center-assigned
   virtual address is used instead, and existing routes are never overridden.
3. **Default deny**: network membership decides who may use the overlay; access
   grants decide which target and protocols/ports. The gateway is the final
   enforcement point.
4. **relay-first data plane with direct upgrade**: overlay traffic starts on
   trelay's Circuit Relay v2 and opportunistically upgrades to a libp2p DCUtR
   direct path when both peers enable it; relay remains the mandatory fallback.
5. **fail-closed**: when a lease expires, a site fails, a relay is unavailable,
   or a policy cannot be applied, the affected traffic immediately becomes
   unreachable instead of falling back to an uncontrolled path.
6. **Hard-cutover contract**: the center, console, gateway, client, and helper
   are released as the same version; mixed versions and old protocol downgrades
   are not supported.

## Components

| Component | Code | Responsibility |
| --- | --- | --- |
| `tcenter` | `center/` | Identity and stable-PeerID sessions, networks and members, gateway invitations, virtual addresses and site table, access grants and signed session authorizations, leases, audit, management HTTP API |
| `trelay` | `relay/` | Circuit Relay v2; forwards encrypted streams and does not parse or route IP |
| `tgateway` | `gateway/` | TUN, per-packet session authorization, nftables DNAT/SNAT and coarse source/destination gates on Linux, site-to-site access, real/virtual address translation |
| `tporter-engine` | `porter/engine/` | Client overlay session, stable installation identity, relay selection, VIP/route plan, signed authorization refresh, data plane |
| `tporter-net-helper` | `porter/nethelper/` | Privileged TUN/utun/Wintun creation, VIP/prefix/`/32` routes, Unix-socket or named-pipe packet conduit, journal recovery, Windows LocalSystem service |
| Console | `center/console/` | Network/member/access grant/gateway invitation/user-device/audit management, in Simplified Chinese/Traditional Chinese/English |
| PostgreSQL | Deployment dependency | Users, networks, devices, invitations, audit, overlay state |
| Redis | Optional HA dependency | Shared sessions and login rate limiting across multiple tcenter instances |
| nginx | Deployment dependency | Serves the console same-origin and reverse-proxies `/v1` to tcenter |

## Topology

```text
                              ┌───────────────────────────────────┐
                              │ tcenter                           │
                              │ 用户/设备 · 网络 · 访问授权 · 审计 │
                              │ PostgreSQL · 管理 API · 控制台     │
                              └───────────────┬───────────────────┘
                                              │ 控制协议（libp2p/QUIC）
              ┌───────────────────────────────┼───────────────────────────────┐
              │                               │                               │
      ┌───────▼────────┐              ┌───────▼────────┐              ┌───────▼────────┐
      │ trelay          │              │ tgateway A     │              │ tgateway B     │
      │ Circuit Relay 2 │◄────────────►│ TUN + nft NAT  │              │ TUN + nft NAT  │
      └───────┬────────┘   relayed    └───────┬────────┘              └───────┬────────┘
              │      站点互访也经 relay           │                               │
      ┌───────▼────────┐                LAN A（真实网段）              LAN B（真实网段）
      │ tporter         │
      │ engine + helper │
      │ Electron UI     │
      └─────────────────┘
```

- **Control plane**: tcenter handles registration, address allocation, the site
  table, access grants, leases, and revision delivery.
- **Data plane**: client-to-target-site-gateway and gateway-to-gateway site
  traffic must both go through trelay.
- **Deployment**: tcenter and trelay are separately deployable. Production runs
  the center (tcenter + PostgreSQL + console) and the relay on different hosts;
  the relay registers with the center and gateways discover it through the
  center.
- **Management plane**: the console accesses tcenter same-origin through nginx;
  tcenter's management port binds to loopback only by default.

## Data Paths

| Traffic | Path |
| --- | --- |
| Client → authorized real target | Client TUN → trelay circuit → target-site tgateway → LAN; the gateway verifies the signed per-user session authorization and SNATs the source address |
| Client → authorized virtual target | Client TUN → trelay circuit → target-site tgateway → DNAT to the real address and SNAT |
| LAN A → LAN B (real, no conflict) | LAN A host → tgateway A TUN → trelay circuit → tgateway B → LAN B; real source/destination addresses are preserved |
| LAN A → LAN B (virtual, conflict) | LAN A host uses the virtual destination → tgateway A → trelay → tgateway B → virtual↔real translation; the source address is translated 1:1 at the source site |

Clients and gateways attempt a DCUtR direct upgrade over the existing relayed
connection. If hole punching fails (for example behind symmetric NAT), traffic
stays on the relay; a relay failure still disconnects site traffic until
recovery.

## Address Model

All defaults are configurable:

| Pool | Default | Purpose |
| --- | --- | --- |
| overlay overall pool | `10.240.0.0/12` | Upper bound for all overlay addresses |
| Client VIP | `10.240.0.0/16` | One stable virtual IP per device |
| Network virtual segment | `10.241.0.0/16` | Assigns a same-mask virtual prefix to each real prefix |
| Gateway reserved range | `10.240.255.0/24` | Reserved range, excluded from allocation; the current gateway TUN is an unnumbered interface |

- Real prefixes are mapped to the network virtual segment with the **same mask**.
  For example, `192.168.31.0/24` → `10.241.2.0/24`, so addresses are reversible
  and stable.
- Each real segment belongs to only one network/site; duplicates across networks
  are normal and are isolated by different virtual segments.
- Overlapping real prefixes within the same network form a conflict group, and
  all targets in the group use virtual addresses.
- Among targets accessible to the same device, identical real `/32` addresses
  are also treated as conflicts; even if they belong to different LAN prefixes,
  two machines with the same address cannot both be accessed via real addresses
  at the same time.

### Real and Virtual Access

| Mode | Client route | Gateway behavior | Applicable |
| --- | --- | --- | --- |
| `real` | Exact real `/32` via TUN | Validate the signed session authorization, SNAT the source address | Unique address, no local conflict |
| `virtual` | Virtual prefix via TUN | DNAT to the real address and SNAT | Address conflict, local route conflict, or real access disabled by the center |

The helper re-evaluates when applying the plan; the following cases fall back to
virtual addresses or are marked unavailable:

- `duplicate_real`: duplicate real `/32` targets exist among those accessible to
  the device.
- `local_route_conflict`: an existing non-default route or interface address on
  the local host covers the target.
- `real_address_unavailable`: the center did not provide a real address.
- `virtual_route_conflict`: the virtual prefix conflicts with a local resource;
  the state is `unavailable`.
- `capture_unsupported` / `capture_disabled`: the headless or no-capture path
  does not support real routes.

The default route and the helper's own TUN/utun routes do not count as
conflicts; other matching routes are treated as local conflicts, avoiding
hijacking existing VPN or container/virtual machine networks. The helper does not
continuously monitor the route table; the fallback state persists until the next
plan is delivered or capture is rebuilt.

## Access Grants and Session Authorization

`AccessGrant` is the only authorization management object:

- Name, owning network, real LAN `/32`, and center-derived virtual `/32`.
- Grants are network-wide. Every user joined to the network can reach an enabled
  grant; membership is checked when the client joins, and there is no per-grant
  user list.
- At least one protocol/port set; `enabled` controls whether it takes effect.
- The owning gateway can be specified explicitly; when omitted, the center
  derives it from gateways covering the address and rejects ambiguity.
- For every active `(user, peer)` session, the center signs one
  `OverlaySessionAuthorization` per gateway. It binds the peer, user, device,
  gateway, 16-byte session tag, virtual/real destinations, protocols/ports,
  access-grant ID, and issue/expiry times with the center identity key.
- The gateway verifies the signature with the center public key received during
  registration, then matches each packet's destination, protocol, and port in
  user space. Unmatched packets are dropped and counted.
- nftables provides only coarse source/destination gates, DNAT/SNAT, and site
  mesh. It does not compile per-device ACL rules.
- One session per PeerID is active. A new Join replaces the old session (last
  join wins), issues a new tag, and the old client receives
  `CODE_SESSION_SUPERSEDED`.
- Clients receive only the signed grants for their own session and do not receive
  unauthorized destinations.
- Real-address capability can be disabled globally via
  `overlay.access_grant_real_access`; after disabling it, all grants use virtual
  addresses only.

There are no ACL priority levels, deny rules, or time windows. Disabled grants,
network non-membership, and destinations outside the signed grants are denied.
Authorization TTL is `clamp(3 × renew_interval, 60s, 300s)`; clients renew at
`renew_interval / 2`.

## Multi-Site

- A network can register multiple tgateways; the gateway PeerID is the unique
  site identifier, and `region` is only a display name.
- With `site_mesh.enabled: false` (the default), gateways serve only client
  access and do not install remote LAN routes.
- When enabled, each gateway establishes a site flow through the relay for other
  sites in the same network:
  - No real prefix conflict: transparent forwarding, preserving real source
    addresses and performing no inter-site NAT.
  - Conflicting prefixes: the center assigns different virtual prefixes, and
    nftables prefix NAT performs per-host translation; real prefixes are not
    installed as site-access routes.
- When using `site_mesh`, the default gateway of LAN hosts must point to the
  local tgateway, or static routes for other sites' real/virtual prefixes must be
  added on the LAN router.
- Scenarios using nftables prefix NAT (virtual prefixes, `site_mesh`) require
  Linux kernel ≥ 5.8; the current explicit preflight runs only when `site_mesh`
  is enabled.
- v1 does not provide gateway HA; site failures are handled by client
  reconnection, center lease reclamation, and administrators.

## relay and Failover

- After starting, a gateway establishes a reservation with trelay and reports
  the relay addresses to the center.
- Clients receive candidate relays from the center, sort them by RTT and probe
  them concurrently, preferring the nearest available relay.
- A single gateway can reserve multiple relays; when a relay fails, the gateway
  re-registers and clients switch to the next candidate.
- A single-relay deployment remains an availability single point of failure;
  multiple relays only provide failover and do not aggregate single-flow
  bandwidth.
- trelay sees only encrypted libp2p streams and cannot decrypt overlay traffic.

## Leases and Recovery

- An installation owns one libp2p private key and PeerID for its lifetime.
  Logout and account switch keep the key; enrolling with the same key yields the
  same PeerID and VIP. Device credentials are short-lived and can be refreshed
  without changing the PeerID. Session credentials are memory-only and never
  persisted, so the desktop app requires sign-in on every launch.
- With a helper configured, the engine preflights it (control `hello`, protocol 1.2,
  `access-grant-routes-v1`) before Join; a failure aborts startup with
  `helper_unavailable` without consuming a join. Headless and built-in capture
  modes skip this check, and capture setup re-validates the helper after Join to
  cover a helper restart.
- After a client joins, it receives a VIP and routes; overlay bindings and signed
  authorizations use heartbeats according to `overlay.renew_interval` (default
  30 seconds).
- If no heartbeat is received for longer than `overlay.lease_ttl` (default 90
  seconds), the center reclaims the binding and increments the revision; the
  client re-authenticates and rejoins.
- If a gateway site has no registration/sync for longer than
  `overlay.gateway_lease_ttl` (default 90 seconds), the center removes the site,
  releases the virtual prefixes, and marks the related access grants unavailable;
  the gateway re-registers after recovery.
- Center overlay state is persisted in PostgreSQL and restored after a restart;
  if migration fails, the center fails closed.
- The helper writes a journal before creating TUN interfaces/routes; after an
  abnormal exit, it cleans up only if the interface address still equals the VIP
  in the journal, avoiding accidental deletion of resources owned by other
  processes.

## Trust Boundaries and Security

- Identity: local username/password, bcrypt; session cookie (HttpOnly/
  SameSite=Lax), with no Bearer or API Token.
- Gateway enrollment: network-level one-time invitation, valid for 30 minutes,
  redeemed once; the server stores only SHA-256, and the plaintext appears only
  once in the creation response.
- Devices: each installation stores one identity key in OS-encrypted
  `<userData>/identity.bin`; the private key never leaves the machine. The center
  keeps one device row per `(user, peer)` and one active session per PeerID;
  administrators revoke rows from user detail.
- Source address anti-spoofing: the gateway binds each data stream to the signed
  authorization's session tag and PeerID, then validates the source VIP and drops
  forged sources.
- Default deny: traffic outside the signed session grants is dropped by the
  gateway's user-space authorization check; nftables adds coarse fail-closed
  gates.
- Management plane: the console listens only on loopback by default; prefer SSH
  tunnels for remote access; public exposure requires terminating TLS in nginx
  and setting `admin_cookie_secure: true`.
- Observability plane: Prometheus/health endpoints bind to loopback by default
  and should not be exposed directly.
- E2E scripts modify TUN/netns/nft/routes and can only be run on disposable test
  hosts.

## Versions and Compatibility Boundaries

- Center overlay state, gateway cache, helper journal, helper protocol, and
  engine control channel all have independent versions; see
  [protocols.md](reference/protocols.md) for the detailed values.
- Upgrades use a hard cutover: center, console, gateway, engine, and helper must
  be upgraded together.
- Configuration uses strict YAML; old keys cause startup to fail.
- Database migrations run automatically when the center starts; PostgreSQL must
  be backed up before upgrading.

## Non-Goals and Limitations

- IPv6 overlay, L2 broadcast/multicast, and full cross-network mDNS are not
  supported.
- Clients cannot access each other.
- IPv4 fragmentation is not supported; MTU defaults to 1350, and large packets
  rely on DF/PMTUD.
- No gateway HA; DCUtR direct paths fall back to relay on symmetric NAT/CGNAT,
  and a single relay remains an availability SPOF.
- Private single-tenant with local accounts only; OIDC, MFA, self-service
  registration, and billing are not provided.
- Windows capture uses a Wintun adapter and a LocalSystem helper service; the
  MSI installs the app only and installs/repairs the service through UAC on
  first use. macOS launchd, signing/notarization, and sleep/network-switch
  recovery remain to be completed.
