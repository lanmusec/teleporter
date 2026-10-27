# 参考

[English](README.md) | [简体中文](README.zh-CN.md)

这些页面描述当前的稳定契约。配置键、协议版本和指标名变更时，应同时修改代码和
对应页面。

| 页面 | 内容 |
| --- | --- |
| [http-api.zh-CN.md](http-api.zh-CN.md) | tcenter 管理 HTTP API、认证、权限、请求/响应字段、错误与审计动作 |
| [configuration.zh-CN.md](configuration.zh-CN.md) | tcenter/trelay/tgateway 的 YAML 配置项、默认值与校验规则 |
| [protocols.zh-CN.md](protocols.zh-CN.md) | libp2p 协议、capability、helper/engine 协议、状态与 journal 版本、数据帧 |
| [metrics.zh-CN.md](metrics.zh-CN.md) | Prometheus 指标、健康/状态端点和关键诊断字段 |
| [cli.zh-CN.md](cli.zh-CN.md) | 可执行文件、命令行参数、tcenter 管理/恢复命令 |

## 契约原则

- 服务端配置和 overlay 状态使用严格解码；未知字段会失败，不会静默忽略。
- 中心、网关、客户端和 helper 的协议版本是硬切契约；旧版本会被明确拒绝。
- API 不保留旧字段别名；已移除的 `/targets`、`/tokens` 等路径没有兼容层。
- 文档中的地址、PeerID、令牌和密码都是占位符，不要直接用于生产。
