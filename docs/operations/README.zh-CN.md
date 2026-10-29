# 运维

[English](README.md) | [简体中文](README.zh-CN.md)

## 日常检查

```bash
# 中心
curl -s http://127.0.0.1:8090/v1/healthz | jq
curl -s http://127.0.0.1:9101/metrics | grep tcenter_overlay_

# 网关
curl -s http://127.0.0.1:9103/readyz
curl -s http://127.0.0.1:9103/status | jq
curl -s http://127.0.0.1:9102/metrics | grep -E 'tgateway_(ready|sessions|sync_errors|drops|site_)'
```

建议至少监控：

- 中心：`tcenter_overlay_sites_online`、`tcenter_overlay_clients`、
  `tcenter_overlay_access_grants_unmappable`、RPC 错误率。
- 网关：`ready`、`sync_errors_total`、`drops_total{reason}`、
  `site_drops_total{reason}`、`datapath_apply_errors_total`。
- 客户端：控制台用户详情页、客户端状态/事件、`app.log`（macOS 另有
  `nethelper.log`）。
- 中继：进程/端口存活、中心 relay 列表、客户端当前 relay 与切换日志。

## 页面

| 页面 | 内容 |
| --- | --- |
| [upgrade.zh-CN.md](upgrade.zh-CN.md) | 升级顺序、数据库迁移、回滚、兼容边界 |
| [troubleshooting.zh-CN.md](troubleshooting.zh-CN.md) | 入网、数据面、真实地址回退、helper、控制台、升级问题 |
| [security.zh-CN.md](security.zh-CN.md) | 账号/会话、邀请、会话授权、凭据、暴露面、审计、备份 |

## 变更原则

1. 中心、控制台、网关、engine、helper 同版本升级，不做滚动混合版本。
2. 变更前备份 PostgreSQL、中心/中继/网关身份、证书和配置。
3. 先小范围验证（一个网络/站点/客户端），再扩大范围。
4. 任何策略/地址变更后，检查 revision、访问授权状态和网关 `ready`。
5. 故障时优先保证 fail-closed：不要为了让流量通过而放宽会话授权或绕过 relay。

## 常用恢复命令

```bash
# 审计链校验
tcenter audit verify -c /etc/teleporter/tcenter.yaml

# 恢复管理员
tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin
tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin

# 清理网关非正常退出资源
sudo tgateway cleanup -c /etc/teleporter/tgateway.yaml
```

具体故障判断见 [troubleshooting.zh-CN.md](troubleshooting.zh-CN.md)。
