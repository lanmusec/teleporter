# 文档

本目录按“当前代码能做什么、怎么部署、怎么运维”组织，不按历史阶段或文档类型组织。
文档以当前代码、示例配置和部署脚本为准；历史设计与 spike 记录不再维护，可从
git 历史中查阅。

## 阅读路径

| 目标 | 建议顺序 |
| --- | --- |
| 第一次了解项目 | [architecture.md](architecture.md) → [deployment/README.md](deployment/README.md) |
| 部署控制面/网关/客户端 | [deployment/README.md](deployment/README.md) → 对应子页面 |
| 日常运维与故障处理 | [operations/README.md](operations/README.md) |
| 查 API/配置/协议/指标 | [reference/README.md](reference/README.md) |
| 修改代码或跑测试 | [development/README.md](development/README.md) |

## 目录

| 路径 | 内容 |
| --- | --- |
| [architecture.md](architecture.md) | 组件、拓扑、数据路径、地址与授权模型、故障恢复、安全边界、限制 |
| [deployment/](deployment/README.md) | 控制面、网关、客户端的部署与配置入口 |
| [operations/](operations/README.md) | 升级/回滚、故障排查、安全与备份 |
| [reference/](reference/README.md) | HTTP API、配置、协议、指标、命令行 |
| [development/](development/README.md) | 仓库结构、构建、代码边界、测试与 CI |

## 代码附近的文档

以下文档与具体代码或部署物放在一起，作为相应领域的详细说明：

- [`deploy/README.md`](../deploy/README.md)：控制面 compose/systemd、离线包、HA。
- [`deploy/gateway/README.md`](../deploy/gateway/README.md)：`tgateway` 安装与多站点。
- [`deploy/center/offline/README.md`](../deploy/center/offline/README.md)：离线包目标机安装。
- [`porter/README.md`](../porter/README.md)：客户端构建与打包。
- [`porter/nethelper/README.md`](../porter/nethelper/README.md)：特权 helper 与 conduit。
- [`porter/ui/README.md`](../porter/ui/README.md)：Electron 开发、helper 提权、日志。
- [`test/overlay/README.md`](../test/overlay/README.md)：隔离 E2E 脚本与安全约束。

## 维护约定

- 配置键、协议版本、指标名或 HTTP 路由变更时，同步更新 `reference/` 对应页面。
- 部署脚本或平台支持变化时，同步更新 `deployment/` 和根 `README.md` 的平台表。
- 不在文档中写入真实密码、密码哈希、邀请令牌、设备密钥或生产数据库连接串。
- 示例中的主机、网段、PeerID 和密码均为占位符。
