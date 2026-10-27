# tporter Electron 客户端

[English](README.md) | [简体中文](README.zh-CN.md)

用于 `tporter-engine` 和特权 `tporter-net-helper` 的 overlay-only 桌面外壳。
该应用没有 SOCKS/HTTP 代理模式，没有系统代理控制器，没有 fake-IP/DNS
重写，也没有默认路由。

## 开发

构建宿主二进制并安装依赖：

```bash
make engine nethelper-host
cd porter/ui
npm ci
npm run dev:renderer    # terminal 1 (Vite on 127.0.0.1:5173)
npm run dev:electron   # terminal 2
```

开发时，engine 解析到 `<repo>/bin/tporter-engine`，helper 解析到
`<repo>/bin/tporter-net-helper`；可通过 `TPORTER_ENGINE_PATH` /
`TPORTER_NETHELPER_PATH` 覆盖。

在 Linux 上，主进程通过 `pkexec` 启动 helper，并使用应用 userData 目录中的
token 文件。运行时 socket 位于 `/tmp/tporter-nethelper-<uid>` 下，而 helper
journal 仅 root 可访问，位于 `/var/lib/tporter-nethelper-<uid>` 下。macOS 使用
等效的 `osascript` 授权路径，utun 后端已通过特权 overlay smoke 测试
（`test/platform/macos-smoke.sh`）；launchd 安装、签名以及睡眠/网络切换恢复
仍待完成。

Windows 上 helper 以 LocalSystem `tporter-net-helper` 服务运行。NSIS 安装器在
安装时注册服务；MSI 在首次使用时通过 UAC 安装。主进程用 `hello` 探测控制管道，
打包版本会比较服务版本与应用版本；服务缺失、停止、版本过旧或管道 DACL 未授予
当前用户时，会通过 UAC 修复。服务二进制/状态/日志位于
`%ProgramData%\tporter\net-helper`，控制管道为
`\\.\pipe\tporter-nethelper-control`。

对于不应弹出 helper 提权提示的 UI/平台测试，请设置
`TPORTER_DISABLE_HELPER=1`；此时 engine 仍会加入 overlay 并上报
路由/gateway，但 capture 保持禁用。如果特权 helper 已在运行（服务、launchd
或手动测试启动），请同时设置 `TPORTER_NETHELPER_ENDPOINT` 和
`TPORTER_NETHELPER_TOKEN_FILE` 以复用它，而不启动第二个 helper。

主进程诊断信息会追加写入 `<userData>/app.log`（达到 2 MB 时轮转）；macOS
helper 输出写入 `<userData>/nethelper.log`，Windows 服务写入
`%ProgramData%\tporter\net-helper\nethelper.log`。这些文件包含状态/错误以及
Peer 或路径信息，绝不包含密码、设备密钥或 helper token。GUI 启动时会将
stdout/stderr 发送到 `/dev/null`，因此在 capture 或 helper 启动失败时请查看
这些文件。

`renderer/preview.html` 会为 UI 开发渲染一个模拟的 overlay 会话：

```text
http://127.0.0.1:5173/preview.html?page=home
http://127.0.0.1:5173/preview.html?page=settings
```

## 检查

```bash
npm test
npm run typecheck
npm run build
```

## 打包

如需在宿主平台上进行一键构建，请使用 `porter/` 中的脚本：

```bash
./porter/build-linux-macos.sh        # Linux AppImage/deb/rpm or macOS dmg/zip
porter\build-windows.cmd             # Windows NSIS/MSI (PowerShell wrapper)
```

这些脚本会将 engine 和 net-helper 编译到 `<repo>/bin`，运行 UI 检查，对两个
二进制文件执行 staging，并调用 electron-builder。
`npm run package:linux` / `npm run package:mac` / `npm run package:win`
仍然可用，前提是二进制已完成 staging，或已设置 `TPORTER_ENGINE_BIN` /
`TPORTER_NETHELPER_BIN`。macOS/Windows 打包仍需要签名/公证才能分发。Windows
NSIS 为 per-machine 安装并注册 capture 服务；MSI 仅安装应用，依赖应用通过 UAC
修复服务。打包后的应用绝不捆绑代理 helper。
