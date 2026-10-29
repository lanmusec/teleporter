# tporter 客户端构建

[English](README.md) | [简体中文](README.zh-CN.md)

客户端由 overlay-only 的 `tporter-engine`、特权 `tporter-net-helper` 和 Electron
外壳组成；不包含旧代理 helper、SOCKS/HTTP/系统代理或 fake-IP。

## 一键构建

### Linux / macOS

```bash
./porter/build-linux-macos.sh
```

- Linux：输出 AppImage、deb、rpm 到 `porter/dist/`
- macOS：输出 dmg、zip 到 `porter/dist/`（未签名时可直接本地测试）
- 默认执行 UI 测试、类型检查，并执行 `npm ci`；可用 `--skip-tests` / `--no-install`
- Linux 没有 `rpmbuild` 时可用 `--no-rpm` 只打 AppImage + deb
- Go 二进制写入 `bin/`，再由 `npm run stage-binaries` 放入
  `porter/ui/resources/{engine,net-helper}`

### Windows

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
```

或：

```bat
porter\build-windows.cmd
```

- 输出 NSIS/MSI 到 `porter\dist\`；MSI 需要 WiX，可加 `-NsisOnly`
- 首次打包会从 GitHub 下载 Electron、NSIS/7-Zip 以及 MSI 所需的 WiX。可用
  `ELECTRON_MIRROR` / `ELECTRON_BUILDER_BINARIES_MIRROR` 指定镜像；离线主机可
  从其他构建机复制 `%LOCALAPPDATA%\electron-builder\Cache`。electron-builder
  使用自己的 Electron 缓存，不会复用 `%LOCALAPPDATA%\electron\Cache`
- 支持 `-Arch arm64`、`-SkipTests`、`-NoInstall`
- 自动下载并校验官方 Wintun 0.14.1；离线可用
  `TPORTER_WINTUN_ZIP=<已校验 zip>`
- NSIS 为 per-machine 安装并在安装时注册 LocalSystem `tporter-net-helper` 服务
  （根目录 `%ProgramData%\tporter\net-helper`，日志 `nethelper.log`）。MSI 仅安装
  应用，首次使用时由应用通过 UAC 安装/修复服务；卸载 MSI 会保留服务与
  ProgramData 目录，需要手动清理
- 在禁止 Node 启动 `powershell.exe -EncodedCommand` 的主机上，脚本会通过
  `porter/ui/scripts/electron-builder-compat.cjs` 自动改用 electron-builder 的
  traversal node_modules 收集器

## 使用已有二进制

构建脚本支持跳过 Go 编译：

```bash
TPORTER_ENGINE_BIN=/path/to/tporter-engine \
TPORTER_NETHELPER_BIN=/path/to/tporter-net-helper \
./porter/build-linux-macos.sh --skip-tests
```

Windows 对应环境变量为 `TPORTER_ENGINE_BIN` / `TPORTER_NETHELPER_BIN`。
构建脚本默认会重新编译 Go 二进制；只有设置上述变量时才跳过编译。若二进制已由
`make engine nethelper-host` 生成在 `bin/`，staging 脚本会回退使用它们。

## macOS 卸载

客户端包含 root net-helper、TUN/路由和本地设备凭证，直接拖入废纸篓会留下特权进程
和状态。使用独立卸载器（需管理员授权一次）：

```bash
./porter/uninstall-macos.sh --dry-run   # 只显示将删除的内容
./porter/uninstall-macos.sh             # 输入 uninstall 确认
```

也可以双击 `porter/uninstall-tporter.command`，或加 `--yes` 非交互执行。脚本会：

- 停止 App/engine，并向 root net-helper 发送 SIGTERM，让其清理 utun/路由/journal
- bootout 并删除旧代理版本遗留的 `io.lanmusec.teleporter.helper` /
  `io.lanmusec.teleporter.nethelper` LaunchDaemon
- 删除 App、`~/Library/Application Support/tporter`、token、缓存和
  `tporter Safe Storage` Keychain 项
- 检查残留进程、LaunchServices、Keychain 和 `10.240/10.241` 路由

不会修改其他 utun/VPN、默认路由或系统 DNS，也不会删除 tcenter 侧设备记录；
如需彻底移除设备，请在控制台设备页撤销。

## 版本与签名

- 版本取自 `porter/ui/package.json`；engine/net-helper 的版本、commit 和构建时间
  通过 ldflags 注入，与安装包版本一致。
- 未设置签名证书时 electron-builder 生成未签名包。macOS 正式发布需要 Developer
  ID + notarization；Windows 正式发布需要 Authenticode。
- macOS 的 `engine`/`net-helper` 可执行文件必须和 app 一起用 Developer ID 签名，
  配置见 `porter/ui/electron-builder.yml`。

## 相关文件

- `porter/engine/`：overlay engine（enroll、join/sync、relay-only 数据面）
- `porter/nethelper/`：特权 TUN/utun helper 与认证 packet conduit
- `porter/ui/`：Electron main/preload/renderer、托盘、helper 生命周期
- `porter/ui/scripts/`：engine/net-helper staging、Wintun 下载与校验
