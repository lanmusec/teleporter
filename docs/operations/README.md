# Operations

[English](README.md) | [简体中文](README.zh-CN.md)

## Daily checks

```bash
# 中心
curl -s http://127.0.0.1:8090/v1/healthz | jq
curl -s http://127.0.0.1:9101/metrics | grep tcenter_overlay_

# 网关
curl -s http://127.0.0.1:9103/readyz
curl -s http://127.0.0.1:9103/status | jq
curl -s http://127.0.0.1:9102/metrics | grep -E 'tgateway_(ready|sessions|sync_errors|drops|site_)'
```

At a minimum, monitor:

- Center: `tcenter_overlay_sites_online`, `tcenter_overlay_clients`,
  `tcenter_overlay_access_grants_unmappable`, and the RPC error rate.
- Gateway: `ready`, `sync_errors_total`, `drops_total{reason}`,
  `site_drops_total{reason}`, `datapath_apply_errors_total`.
- Client: user detail pages in the console, client status/events, and `app.log`
  (on macOS, also `nethelper.log`).
- Relay: process/port liveness, center relay list, client's current relay, and switchover logs.

## Pages

| Page | Contents |
| --- | --- |
| [upgrade.md](upgrade.md) | Upgrade order, database migrations, rollback, compatibility boundaries |
| [troubleshooting.md](troubleshooting.md) | Joining, data plane, real address fallback, helper, console, and upgrade issues |
| [security.md](security.md) | Accounts/sessions, invitations, session authorization, credentials, exposure surface, audit, and backups |

## Change principles

1. Upgrade the center, console, gateway, engine, and helper to the same version; do not perform rolling upgrades with mixed versions.
2. Before making changes, back up PostgreSQL, center/relay/gateway identities, certificates, and configuration.
3. Validate on a small scope first (one network/site/client), then expand.
4. After any policy or address change, check the revision, access grant status, and gateway `ready`.
5. During failures, prioritize fail-closed behavior: do not weaken session
   authorization or bypass the relay just to let traffic through.

## Common recovery commands

```bash
# 审计链校验
tcenter audit verify -c /etc/teleporter/tcenter.yaml

# 恢复管理员
tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin
tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin

# 清理网关非正常退出资源
sudo tgateway cleanup -c /etc/teleporter/tgateway.yaml
```

For specific troubleshooting guidance, see [troubleshooting.md](troubleshooting.md).
