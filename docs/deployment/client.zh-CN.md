# 客户端

[English](client.md) | [简体中文](client.zh-CN.md)

客户端由三个部分组成：

- `tporter-engine`：overlay 会话、relay 选择、VIP/路由计划、数据面；
- `tporter-net-helper`：特权 TUN/utun 和 packet conduit；
- Electron 外壳：登录/登出、首页、网络/可访问资源、设置、日志。

客户端不安装默认路由、不修改系统 DNS，也不提供 SOCKS/HTTP/系统代理模式。

## 安装身份

首次成功 enroll 时，engine 生成一个 libp2p 私钥，Electron 主进程把它保存在
`<userData>/identity.bin`，并使用平台 `safeStorage` 加密。enroll 只上传公钥，
私钥永不离开本机。登出会清除保存的凭据并停止 overlay 会话，但保留私钥；切换
账号、刷新凭据和应用升级都复用它，因此 PeerID 和 VIP 保持稳定。磁盘上只保存
安装私钥和设备元数据；会话凭据仅保留在内存中，不会落盘，因此每次启动应用都需要
重新登录。设备名固定为当前主机名，不可修改。一个安装同时只有一个活跃 overlay
会话；再次登录会顶掉旧会话。

Linux 上 `safeStorage` 使用桌面 Secret Service（gnome-keyring）或 KWallet。没有
密钥环的会话（例如 SSH 或无桌面的启动环境）会退化为 `basic_text` 后端：文件仍
经过硬编码密钥加密，但实际只依赖 `identity.bin` 的 `0600` 文件权限保护。此时
登录页会显示警告；安装并解锁密钥环即可恢复系统级加密。

没有重置按钮。删除 `identity.bin`、清除应用的 Keychain/凭据存储项，或删除整个
`userData` 目录，都会永久生成新的 PeerID。中心按 `(user, peer)` 保留设备行；
不需要的记录请在控制台用户详情页吊销。

## 重连行为

已建立的会话中断后，客户端会按 2/4/8/16/30 秒退避自动重试，最多 5 次。第 5 次
仍失败后停止自动重试，并显示带本地化原因的失败卡片；原始协议/RPC 错误写入客户端
日志。凭据过期/吊销、会话被顶号等认证失败不重试，需要重新登录。连接中和重试中
的卡片提供取消/断开；失败卡片提供重新连接和查看日志，重新连接会开始新的重试周期。
登录成功后如果虚拟网会话未能建立，客户端保留身份并在首页显示同一套重试状态，
不会退回登录页。会话在线但某个网关的数据通道不可达时，首页显示“网关不可达”
提示并标记受影响资源；engine 会独立重试该通道。

## 数据路径

数据先走 relay；网关启用直连时，客户端会机会式升级为 libp2p DCUtR 直连。打洞失败
（例如对称 NAT/CGNAT）时继续使用 relay。设置 → 数据路径 → 仅使用中继 可禁用直连；
直连会向网关和对端暴露本机公网 IP。

## 构建安装包

### Linux / macOS

```bash
./porter/build-linux-macos.sh
```

- Linux：输出 AppImage、deb、rpm 到 `porter/dist/`。
- macOS：输出 dmg、zip 到 `porter/dist/`；未签名包可本地测试。
- 默认执行 `npm ci`、UI 测试和类型检查；可用 `--skip-tests` / `--no-install`。
- Linux 没有 `rpmbuild` 时可用 `--no-rpm`。
- Go 二进制先写入 `bin/`，再 staging 到 `porter/ui/resources/{engine,net-helper}`。

### Windows

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
```

输出 NSIS/MSI 到 `porter\dist\`。NSIS 为 per-machine 安装并在安装时注册
LocalSystem `tporter-net-helper` 服务（二进制位于 `%ProgramData%\tporter\net-helper`，
控制管道 `\\.\pipe\tporter-nethelper-control`）。MSI 仅安装应用，首次使用时由
应用通过 UAC 安装/修复服务；卸载 MSI 会保留服务与 ProgramData 目录，需要在
管理员终端运行 `tporter-net-helper.exe uninstall-service` 手动清理。

首次打包会从 GitHub 下载 Electron、NSIS/7-Zip 以及 MSI 所需的 WiX。可用
`ELECTRON_MIRROR` / `ELECTRON_BUILDER_BINARIES_MIRROR` 指定镜像；离线主机可
从其他构建机复制 `%LOCALAPPDATA%\electron-builder\Cache`。electron-builder
使用自己的 Electron 缓存，不会复用 `%LOCALAPPDATA%\electron\Cache`。无法
下载 WiX 时可加 `-NsisOnly` 只构建 NSIS。

### 使用已有二进制

```bash
TPORTER_ENGINE_BIN=/path/to/tporter-engine \
TPORTER_NETHELPER_BIN=/path/to/tporter-net-helper \
./porter/build-linux-macos.sh --skip-tests
```

Windows 对应环境变量为 `TPORTER_ENGINE_BIN` / `TPORTER_NETHELPER_BIN`。
构建脚本只有设置上述变量时才跳过 Go 编译；仅执行 `make engine nethelper-host`
不会阻止脚本重新编译，但 staging 脚本会回退使用 `bin/` 下的二进制。

## 本地开发

```bash
make engine nethelper-host
cd porter/ui
npm ci
npm run dev:renderer    # 终端 1：Vite
npm run dev:electron    # 终端 2：Electron
```

开发时 engine 默认解析 `<repo>/bin/tporter-engine`，helper 解析
`<repo>/bin/tporter-net-helper`；可用 `TPORTER_ENGINE_PATH` /
`TPORTER_NETHELPER_PATH` 覆盖。

## helper 与权限

- Linux 通过 `pkexec`、macOS 通过 `osascript` 提权启动 helper。
- 控制 socket 默认 `/run/teleporter-nethelper/control.sock`（或 UI 管理的临时目录），
  数据 conduit 在同目录；目录 `0700`、socket `0600`，可选 UID 校验。
- token 文件由 UI 生成并保持 0600；当前控制握手不校验 token，实际认证依赖 socket
  权限与 UID（见 [security.md](../operations/security.zh-CN.md)）。
- 已经运行外部 helper 时，设置 `TPORTER_NETHELPER_ENDPOINT` 和
  `TPORTER_NETHELPER_TOKEN_FILE` 复用，避免启动第二个。
- `TPORTER_DISABLE_HELPER=1` 用于跳过提权的 UI/平台测试；此时 engine 仍可入网并
  展示路由，但 capture 关闭。

## 日志

| 日志 | 位置 |
| --- | --- |
| Electron 主进程 | `<userData>/app.log`（2 MB 轮转） |
| helper | macOS 写入 `<userData>/nethelper.log`；Linux 的 pkexec 输出进入 `app.log`；Windows 写入 `%ProgramData%\tporter\net-helper\nethelper.log` |
| engine/helper（服务化） | 由 launchd/systemd/Windows SCM 收集；UI 日志页可查看关键状态 |

日志包含状态和错误、Peer/路径信息，不包含密码、设备密钥或 helper token。GUI 启动
时 stdout/stderr 可能被丢弃，排障优先看上述文件。

## 平台状态

| 能力 | Linux | macOS | Windows |
| --- | --- | --- | --- |
| engine | ✅ 完整 E2E | ✅ 构建并随 app 使用 | ✅ 构建并随 app 使用 |
| 特权 helper | ✅ 完整 E2E | ⚠️ 特权 smoke 通过；launchd/签名待完成 | ✅ Wintun + 命名管道 + LocalSystem 服务 |
| Electron | ✅ 构建/打包 | ✅ 构建/打包（未签名） | ✅ 构建/打包；NSIS 注册 capture 服务 |

macOS 正式发布需要 Developer ID + notarization；Windows 需要 Authenticode。
macOS 的睡眠/网络切换恢复、launchd 服务化仍未验证。

## 卸载

macOS 包含 root helper、TUN/路由和本地设备凭据，直接拖入废纸篓会留下特权进程和
状态。使用独立卸载器：

```bash
./porter/uninstall-macos.sh --dry-run   # 仅显示将删除的内容
./porter/uninstall-macos.sh             # 输入 uninstall 确认
```

也可以双击 `porter/uninstall-tporter.command` 或加 `--yes`。脚本会停止 App/engine，
通知 helper 清理 utun/路由/journal，删除旧 LaunchDaemon、App、用户数据、token 和
Keychain 项，并检查残留；不会修改其他 VPN、默认路由或系统 DNS，也不会删除中心侧
设备记录（需在控制台用户详情页撤销）。

Windows 上，卸载 NSIS 包会执行服务卸载钩子，并删除
`%ProgramData%\tporter\net-helper` 与应用。卸载 MSI 会保留 LocalSystem 服务和该
目录；请在管理员终端运行：

```powershell
& "$env:ProgramData\tporter\net-helper\bin\tporter-net-helper.exe" uninstall-service
Remove-Item "$env:ProgramData\tporter\net-helper" -Recurse -Force
```

卸载客户端不会删除中心侧设备记录，请在控制台用户详情页撤销。删除 `userData`
前如需保留同一 PeerID，请备份 `identity.bin`。

## 查看更多

- [`../../porter/README.zh-CN.md`](../../porter/README.zh-CN.md)：构建、打包、签名、卸载。
- [`../../porter/nethelper/README.zh-CN.md`](../../porter/nethelper/README.zh-CN.md)：helper 协议、路由
  限界、journal 恢复。
- [`../../porter/ui/README.zh-CN.md`](../../porter/ui/README.zh-CN.md)：Electron 开发、preview、测试。
