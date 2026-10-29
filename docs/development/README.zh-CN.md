# 开发

[English](README.md) | [简体中文](README.zh-CN.md)

## 仓库结构

| 路径 | 职责 |
| --- | --- |
| `center/` | tcenter：控制面、管理 API、overlay 状态、审计 |
| `center/console/` | React + Vite + TypeScript + Ant Design 控制台 |
| `relay/` | trelay：Circuit Relay v2 |
| `gateway/` | tgateway：Linux TUN/nftables 网关 |
| `porter/engine/` | 客户端 overlay engine |
| `porter/nethelper/` | 特权 TUN/utun helper 与 packet conduit |
| `porter/ui/` | Electron 主进程/preload/renderer |
| `shared/` | 地址、帧、会话授权、helper 协议、relay 选择等共享包 |
| `proto/` | libp2p 控制协议与 capability |
| `deploy/` | compose、nginx、systemd、网关/中心/中继安装包 |
| `test/overlay/` | 隔离 E2E 脚本、无头客户端与证据 |
| `test/platform/` | 平台冒烟脚本（macOS） |
| `docs/` | 当前架构、部署、运维、参考与开发文档 |
| `spikes/` | Linux overlay PoC 二进制 |

## 导入边界

`make check-layout` 强制以下边界：

- `proto/` 和 `shared/` 不能导入 `center`/`relay`/`gateway`；
- `gateway/` 不能导入 `center`/`relay`；
- `center/` 不能导入 `relay`；
- `relay/` 不能导入 `center`。

新增跨组件共享逻辑时放到 `shared/`；不要把角色实现反向导入公共包。

## 构建

```bash
make build          # tcenter、trelay（当前平台）
make build-all      # Linux amd64/arm64 tcenter/trelay/tgateway
make gateway        # bin/tgateway-linux-amd64
make engine         # 宿主平台 tporter-engine
make nethelper-host # 宿主平台 tporter-net-helper
make nethelper      # Linux amd64 helper（E2E/打包）
make client-driver  # 无头 E2E 客户端
make overlay-poc    # Linux overlay PoC
make web            # 控制台 dist
make center-pkg    # 中心离线包
make relay-pkg     # 中继离线包
make packages      # 同时构建中心和中继包
make check-version # 校验 VERSION 与各包版本一致
make gw-pkg         # 网关离线包
make clean
```

发布版本号来自仓库根目录的 `VERSION` 文件（语义化版本，例如 `0.2.0`），通过 ldflags 注入 `shared/version`。`COMMIT` 和 `DATE` 只是诊断元数据，不作为版本号。`make check-version` 校验 `VERSION` 为语义化版本，并与 `porter/ui/package.json`、`center/console/package.json` 保持一致。

## 本地开发

```bash
# 控制面
make build
bin/tcenter -c deploy/center/configs/tcenter.example.yaml

# 网关（需要 Linux root 和配置）
make gateway
sudo bin/tgateway-linux-amd64 -c /path/to/tgateway.yaml --check

# 客户端
make engine nethelper-host
cd porter/ui && npm ci && npm run dev:renderer
cd porter/ui && npm run dev:electron

# 控制台
cd center/console && npm ci && npm run dev
```

开发环境可以使用内存 store，但重启会丢失状态；涉及迁移、并发或恢复的场景必须使用
一次性 PostgreSQL。

## 配置与协议约定

- 服务端配置使用严格 YAML（未知键失败）；新增字段时同步更新示例配置和
  `../reference/configuration.zh-CN.md`。
- 协议 ID、capability、helper/engine 版本是硬切契约；变更时同步更新
  `../reference/protocols.zh-CN.md` 和测试。
- 指标名/标签变更时同步更新 `../reference/metrics.zh-CN.md`。
- HTTP 路由或请求/响应字段变更时同步更新 `../reference/http-api.zh-CN.md`。
- 不在日志、测试或文档中写入真实密码、令牌、设备密钥或生产 DSN。

## CI

`.github/workflows/ci.yml` 在 Linux 上执行：

1. 启动 PostgreSQL 16 服务；
2. 控制台 `npm ci && npm test && npm run build`；
3. `make vet`、`make check-layout`、`make test`；
4. 构建 tcenter/trelay、tgateway、overlay PoC；
5. Electron UI `npm ci && npm test && npm run typecheck && npm run build`；
6. 构建无头客户端和 Linux helper；
7. 交叉编译客户端树（darwin amd64/arm64、windows amd64、linux amd64/arm64）。

PostgreSQL 测试通过 `TELEPORTER_TEST_PG_DSN` 指定隔离数据库。CI 不运行 E2E、
macOS 冒烟、打包或签名，这些需要单独环境。测试方法和 E2E 见
[testing.zh-CN.md](testing.zh-CN.md)。
