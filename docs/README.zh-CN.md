# 文档

[English](README.md) | [简体中文](README.zh-CN.md)

本目录按“当前代码能做什么、怎么部署、怎么运维”组织，不按历史阶段或文档类型组织。
文档以当前代码、示例配置和部署脚本为准；历史设计与 spike 记录不再维护，可从
git 历史中查阅。

本目录每篇文档都有英文默认版本和对应的简体中文版本（文件名带 `.zh-CN.md` 后缀）。

## 阅读路径

| 目标 | 建议顺序 |
| --- | --- |
| 第一次了解项目 | [architecture.zh-CN.md](architecture.zh-CN.md) → [deployment/README.zh-CN.md](deployment/README.zh-CN.md) |
| 部署中心/中继/网关/客户端 | [deployment/README.zh-CN.md](deployment/README.zh-CN.md) → 对应子页面 |
| 日常运维与故障处理 | [operations/README.zh-CN.md](operations/README.zh-CN.md) |
| 查 API/配置/协议/指标 | [reference/README.zh-CN.md](reference/README.zh-CN.md) |
| 修改代码或跑测试 | [development/README.zh-CN.md](development/README.zh-CN.md) |

## 目录

| 路径 | 内容 |
| --- | --- |
| [architecture.zh-CN.md](architecture.zh-CN.md) | 组件、拓扑、数据路径、地址与授权模型、故障恢复、安全边界、限制 |
| [deployment/](deployment/README.zh-CN.md) | 中心、中继、网关、客户端的部署与配置入口 |
| [operations/](operations/README.zh-CN.md) | 升级/回滚、故障排查、安全与备份 |
| [reference/](reference/README.zh-CN.md) | HTTP API、配置、协议、指标、命令行 |
| [development/](development/README.zh-CN.md) | 仓库结构、构建、代码边界、测试与 CI |

## 代码附近的文档

以下文档与具体代码或部署物放在一起，作为相应领域的详细说明：

- [`../deploy/README.zh-CN.md`](../deploy/README.zh-CN.md)：中心/中继 compose/systemd、离线包、HA。
- [`../deploy/gateway/README.zh-CN.md`](../deploy/gateway/README.zh-CN.md)：`tgateway` 安装与多站点。
- [`../deploy/center/offline/README.zh-CN.md`](../deploy/center/offline/README.zh-CN.md)：中心离线包目标机安装。
- [`../deploy/relay/offline/README.zh-CN.md`](../deploy/relay/offline/README.zh-CN.md)：中继离线包目标机安装。
- [`../porter/README.zh-CN.md`](../porter/README.zh-CN.md)：客户端构建与打包。
- [`../porter/nethelper/README.zh-CN.md`](../porter/nethelper/README.zh-CN.md)：特权 helper 与 conduit。
- [`../porter/ui/README.zh-CN.md`](../porter/ui/README.zh-CN.md)：Electron 开发、helper 提权、日志。
- [`../test/overlay/README.zh-CN.md`](../test/overlay/README.zh-CN.md)：隔离 E2E 脚本与安全约束。

## 维护约定

- 配置键、协议版本、指标名或 HTTP 路由变更时，同步更新 `reference/` 对应页面。
- 部署脚本或平台支持变化时，同步更新 `deployment/` 和根 `../README.zh-CN.md` 的平台表。
- 不在文档中写入真实密码、密码哈希、邀请令牌、设备密钥或生产数据库连接串。
- 示例中的主机、网段、PeerID 和密码均为占位符。
