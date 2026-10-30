# Metrics and Health Checks

[English](metrics.md) | [简体中文](metrics.zh-CN.md)

## Overview

| Component | Prometheus | Health/status |
| --- | --- | --- |
| tcenter | Serves `/metrics` when `metrics_listen` is enabled | `GET /v1/healthz` (management HTTP) |
| tgateway | `metrics_listen` (default `127.0.0.1:9102`) | `/healthz`, `/readyz`, `/status` (default `127.0.0.1:9103`) |
| trelay | None | No HTTP endpoints; observe through logs and center relay records |
| tporter | None | Engine control RPC `status` and events |

tcenter metrics are disabled by default (`metrics_listen` is empty); the example configuration uses `9101`. All observability endpoints should remain on loopback or be restricted by a firewall.

## tcenter

Registration/client protocols:

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `tcenter_rpc_requests_total` | counter | `method`, `result` | Number of registry RPCs; method is `register`/`register_relay`/`list_relays`/`unknown` |
| `tcenter_rpc_duration_seconds` | histogram | `method` | Registry RPC latency |
| `tcenter_overlay_rpc_requests_total` | counter | `method`, `result` | Number of overlay RPCs; method is `join`/`sync`/`heartbeat`/`report_audit`/`gateway_register`/`gateway_sync`/`unknown` |
| `tcenter_overlay_rpc_duration_seconds` | histogram | `method` | Overlay RPC latency; `gateway_sync` includes the long-poll wait |
| `tcenter_overlay_gateway_sync_duration_seconds` | histogram | `result` | Time spent on sync authentication and snapshot construction, excluding the long-poll wait |
| `tcenter_overlay_lease_expired_total` | counter | `kind` | Number of expired leases; `client`/`gateway` |

Gauges computed at scrape time:

| Metric | Meaning |
| --- | --- |
| `tcenter_overlay_networks` | Number of networks with at least one site/client/grant |
| `tcenter_overlay_clients` | Number of client bindings |
| `tcenter_overlay_sites` | Number of registered gateway sites |
| `tcenter_overlay_sites_online` | Number of sites active within the gateway lease |
| `tcenter_overlay_conflict_groups` | Number of real-prefix conflict groups |
| `tcenter_overlay_conflict_prefixes` | Number of prefixes forced to virtual due to conflicts |
| `tcenter_overlay_access_grants` | Number of configured access grants |
| `tcenter_overlay_access_grants_unmappable` | Number of grants that cannot be mapped due to site/prefix issues |
| `tcenter_overlay_revision` | Current overlay revision |

tcenter uses a registry that includes the Go collector, so `go_*` metrics also appear.

### `/v1/healthz`

No authentication is required. Returns `status`, `version`, `revision`, `peer_id`, `enroll_endpoints`, and optional aggregate `overlay` fields (networks/clients/sites/online_sites/conflict_groups/conflict_prefixes/access_grants/unmappable_access_grants/revision).

Note: if `overlay.online_clients` appears in the endpoint, it represents the snapshot client count, not an independent liveness probe; the same applies to `online_clients` in the network overlay view.

## tgateway

### Basic metrics

| Metric | Labels | Meaning |
| --- | --- | --- |
| `tgateway_ready` | — | 1 after registration, sync, and data-plane application are complete |
| `tgateway_sync_total` / `tgateway_sync_errors_total` | — | Number of syncs/number of failures |
| `tgateway_sessions` | — | Active client overlay streams |
| `tgateway_policy_revision` | — | Applied policy revision |
| `tgateway_relays` | — | Number of published relay reservations |
| `tgateway_session_auth_total` | `result` (`ok`/`invalid`/`expired`) | Session authorization validation results |
| `tgateway_access_grant_hits_total` | `mode` (`virtual`/`real`) | Packets admitted by a signed access grant |
| `tgateway_real_access_grants` | — | Number of grant `/32`s with real access enabled |
| `tgateway_packets_in_total` / `tgateway_packets_out_total` | — | Packet counts on the client path |
| `tgateway_bytes_in_total` / `tgateway_bytes_out_total` | — | Byte counts on the client path |
| `tgateway_datapath_streams_total` | `plane` (`client`/`site`), `path` (`direct`/`relay`) | Accepted overlay data streams by path |
| `tgateway_holepunch_events_total` | `result` (`start`/`success`/`failure`/`direct_dial_failure`) | DCUtR hole-punch events |
| `tgateway_datapath_migrations_total` | `plane`, `result` (`success`/`failed`/`skipped`) | Direct-path migration attempts |

### Drops and errors

| Metric | Labels | Meaning |
| --- | --- | --- |
| `tgateway_drops_total` | `reason` | Client-path drops; reasons include `stream_direct_disabled`, `unbound_peer`, `malformed_packet`, `source_spoof`, `session_auth_missing`, `session_auth_invalid`, `session_tag_mismatch`, `session_auth_expired`, `session_vip_mismatch`, `destination_denied`, `malformed_return`, `no_session_for_vip`, `session_queue_full` |
| `tgateway_site_drops_total` | `reason` | Site-path drops; includes `inbound_direct_disabled`, `inbound_stream_limit`, unknown site, oversized/fragmented, mode mismatch, source spoofing, destination not local, queue full, and others |
| `tgateway_datapath_apply_errors_total` | `stage` | Data-plane application failures; `validation`/`nft`/`route`/`other` |

### Site mesh

| Metric | Labels | Meaning |
| --- | --- | --- |
| `tgateway_sites` | — | Number of remote sites |
| `tgateway_site_routes` | — | Number of installed site routes |
| `tgateway_site_sessions` | — | Active outbound site streams |
| `tgateway_site_inbound_streams` | — | Active inbound site streams |
| `tgateway_site_queue_depth` | — | Site queue depth |
| `tgateway_site_connects_total` / `tgateway_site_reconnects_total` | — | Number of connects/reconnects |
| `tgateway_site_connect_errors_total` | — | Connection failures |
| `tgateway_site_packets_{in,out}_total` / `tgateway_site_bytes_{in,out}_total` | — | Site traffic |
| `tgateway_site_virtual_packets_{in,out}_total` | — | Packets transformed through virtual endpoints |
| `tgateway_site_prefixes` | `side`, `mode` | Number of local/remote real/virtual prefixes |

### Session authorization and sync

| Metric | Labels | Meaning |
| --- | --- | --- |
| `tgateway_session_auth_total` | `result` | `ok`/`invalid`/`expired` authorization checks |
| `tgateway_sync_apply_seconds` | — | Time from receiving a snapshot to completing data-plane application |

There are no nftables ACL counter metrics; authorization is enforced in user
space and nftables counters are diagnostic only.

### Health endpoints

- `GET /healthz`: Always returns `{"status":"ok"}`, indicating only that the process is alive.
- `GET /readyz`: Returns 503 `not_ready` until registration/sync/data-plane application is complete.
- `GET /status`: Returns diagnostic fields such as PeerID, network, revision, ready, relay, sessions, mappings, access grants, site mesh, local prefixes, remote sites, latest sync, errors, and TUN/LAN/real prefixes.

Common commands:

```bash
curl -s http://127.0.0.1:9103/status | jq
curl -s http://127.0.0.1:9102/metrics | grep tgateway_
```

## trelay

trelay has no Prometheus or HTTP health endpoints. Observability comes from:

- Startup/registration/reservation logs.
- The center console's relay list with region/quota.
- Client RTT selection and failover logs.

## tporter (client)

The client has no HTTP or Prometheus endpoints. The engine control channel provides:

- `status`: state, device/user/PeerID, credential expiration, VIP, networks, routes, access grants, gateways, policy revision, current relay, capture state, latest error, traffic counters, and access-grant route counters.
- `status.changed` event: pushed when state changes.
- `traffic` event: pushes `up`/`down` and cumulative values every second.

The helper's `status` additionally provides uplink/downlink bytes/packets and access-grant route results. Desktop logs are located in `app.log` under Electron `userData`; the macOS helper also writes `nethelper.log`, while Linux helper output goes to `app.log`.

## Troubleshooting order

1. `/readyz` is not ready: check registration, sync, relay reservation, and data-plane application errors.
2. `tgateway_sync_errors_total` is increasing: check center reachability, authentication, revision, and logs.
3. `tgateway_drops_total{reason="source_spoof"}`: the client source VIP does not match its PeerID binding.
4. `tgateway_drops_total{reason="destination_denied"}`: the destination/protocol/
   port is outside the signed authorization, or the user lost membership.
5. `tgateway_session_auth_total{result="invalid"}`: signature, tag, peer, gateway,
   or time-window mismatch; check center/gateway clocks (60-second skew).
6. `tgateway_datapath_apply_errors_total{stage="nft"}`: nftables rule or kernel capability issue.
7. `tcenter_overlay_access_grants_unmappable` is increasing: the owning site is offline, the address is outside the site prefix, or there is a mapping conflict.
8. Relay-related failures: check the center relay list, reservation count, and the client's current relay.
