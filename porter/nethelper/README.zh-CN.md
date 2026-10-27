# tporter-net-helper

[English](README.md) | [简体中文](README.zh-CN.md)

特权 TUN 组件：由 Electron 主进程安装/提权，engine 通过本地控制 API 驱动。
它只负责创建 TUN、配置客户端虚拟 IP、中心授权的虚拟前缀和访问授权 `/32` 路由，
并在 TUN 与 engine 之间搬运完整 IPv4 包；不做代理、DNS、fake-IP、默认路由或
系统代理。

## 组件与协议

```text
tporter-engine ── JSON-RPC over UDS ──> tporter-net-helper
        │                                   │
        └── /authenticated IPv4 conduit ────┘
                    (UDS + per-session token)
```

- 控制通道：`porter/engine/rpc` 帧格式（4B 长度 + JSON），方法
  `hello` / `start` / `update_access_grant_routes` / `stop` / `status` / `shutdown`。
- 数据通道：独立的 Unix socket 或 Windows 命名管道，使用 `shared/netconduit`：
  - 先做 `TPORTER-CONDUIT/1 <per-session-token>` 握手；
  - 之后每帧为 `uint32 body_len | version=1 | type=1 | IPv4 packet`，
    与 `/teleporter/overlay-data/1.0.0` 相同。
- 控制 token 文件会被读取并保存 SHA-256，但当前控制握手尚未携带或校验 token；
  实际控制边界是 Unix socket 权限/UID 或 Windows 命名管道 DACL。数据 token 每次
  `start` 随机生成，只在控制响应中返回，不落盘。
- Linux 下同时校验 `SO_PEERCRED` UID（默认取 token 文件 owner，可用
  `--allow-uid` 覆盖）。控制/数据 socket 均为 `0600`；运行时目录为 `0700` 且
  归授权 UID 所有，使该用户的 engine 能连接，而 journal 所在的 `--state-dir`
  保持 root-only。二者必须分开，默认数据 socket 与控制 socket 在同一运行时目录。
- Windows 上 helper 以 LocalSystem 服务运行。控制与 conduit 为命名管道，DACL
  授予 `SYSTEM`、`Administrators` 和
  `%ProgramData%\tporter\net-helper\service.json` 中的 SID。服务二进制与状态位于
  `%ProgramData%\tporter\net-helper`，仅 `SYSTEM`/`Administrators` 可写；token 和
  日志额外授予允许用户 SID 读权限。

## 运行

```bash
tporter-net-helper run \
  --state-dir /var/lib/teleporter/nethelper \
  --socket /run/teleporter-nethelper/control.sock \
  --conduit /run/teleporter-nethelper/conduit.sock \
  --token-file /etc/teleporter/nethelper.token \
  --allow-uid 1000 --log-level info
```

engine（或 Electron 启动 engine 时）传入同一 token 文件：

```bash
tporter-engine --helper-socket /run/teleporter-nethelper/control.sock \
  --helper-token-file /etc/teleporter/nethelper.token
```

engine 内置 `--capture` 需要 root，仅用于无头测试；该路径与 net-helper 互斥。

### Windows 服务

```powershell
tporter-net-helper install-service --allow-sid <用户SID>
tporter-net-helper uninstall-service
```

`install-service` 需要管理员权限。它把 helper 与经过校验的 Wintun 文件复制到
`%ProgramData%\tporter\net-helper\bin`，创建 token/state/log，注册自动启动的
LocalSystem `tporter-net-helper` 服务并配置失败重启，最后校验 hello 版本。未指定
`--allow-sid` 时授予安装账户；应用可通过 UAC 修复访问被拒绝的服务。NSIS 安装器
在安装时执行该步骤；MSI 依赖应用首次使用时通过 UAC 修复。卸载命令不会移除
Wintun 驱动；请保留给其他 WireGuard 应用使用。特权冒烟见
`test/platform/windows-smoke.ps1`。

## 路由与恢复

- `start` 只接受 IPv4 虚拟 IP、非默认 IPv4 前缀（最多 256 个）、合法 TUN 名和
  MTU 576–9000；请求前缀不得重叠。
- 只添加 `前缀 dev <tun> src <vip>` 路由；不会改动默认路由、DNS 或其它接口。
- 先写 journal，再创建 TUN/路由；崩溃后下次启动只在接口仍是 TUN 且地址等于
  journal 中虚拟 IP 时清理，避免误删其它进程的资源。正常 `stop`/SIGTERM 会
  删除 TUN、路由并清除 journal。
- engine 检测到 conduit 断开（例如 helper 重启）会保留 overlay 会话，重建
  capture/数据面并重试；超时后才把会话标记为错误。

## 当前范围

- Linux：raw TUN（`capture_linux.go`），已在隔离主机通过完整 E2E。
- macOS：utun 后端（`capture_darwin.go`，基于 wireguard-go tun），使用
  `ifconfig`/`route` 配置 VIP 与授权前缀。已在 arm64 macOS 实验机对真实测试
  tcenter/relay/tgateway 完成特权 smoke：创建 utun、安装授权前缀路由、默认路由
  不变、ICMP/HTTPS/UDP DNS 可达、客户端退出后 utun/路由/journal 清理干净
  （`test/platform/macos-smoke.sh` 可复现）。launchd 服务化、签名/公证、睡眠和
  网络切换恢复仍未验证。
- Windows：Wintun capture（`capture_windows.go`）、Windows IP Helper 地址/路由配置、
  命名管道和 LocalSystem 服务。真实 capture、冲突回退、服务安装/升级/卸载和
  journal 恢复由 Windows 特权测试与 `test/platform/windows-smoke.ps1` 覆盖。
- 安装/服务化/签名：Linux 目前由 Electron 通过 `pkexec` 启动，macOS 通过
  `osascript` 提权启动；Windows 由 NSIS 安装器注册服务（MSI 通过 UAC 安装/修复），
  正式发布仍需 Authenticode 签名。
- 不实现 DNS 虚拟命名、IPv6、代理或默认路由。
