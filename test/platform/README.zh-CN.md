# 平台客户端 smoke 测试

[English](README.md) | [简体中文](README.zh-CN.md)

## macOS 特权 overlay smoke 测试

`macos-smoke.sh` 验证真实的 macOS 客户端路径：

- 特权 `tporter-net-helper` 创建 utun；
- 生产 engine 通过 relay 加入测试中心；
- 授权的虚拟前缀被路由到 utun，且没有默认路由；
- ICMP、HTTPS 和 UDP DNS 通过 gateway 到达测试 LAN；
- SIGTERM 移除 utun、路由和 helper journal。

前提条件：

- 一台 macOS arm64 测试机，具有管理员终端和 `python3`；
- 宿主上的 `tporter-client-driver` 和 `tporter-net-helper` 由同一 commit
  构建：
  `go build -o bin/tporter-client-driver ./test/overlay/client-driver` 和
  `make nethelper-host`；
- 一个**隔离的**测试中心、一个 relay，以及一台 Linux `tgateway`，其 ACL
  允许访问测试目标；切勿使用生产环境；
- 配置好测试 gateway 的映射前缀，使目标/DNS 偏移可达（默认值：目标偏移
  80，DNS 偏移 1）；
- 目标必须响应 ICMP 和 HTTPS（端口 443，`/` 返回 200；使用 `curl -k`）；
  DNS 目标必须在端口 53 上响应 UDP DNS，且响应与查询 ID 匹配。

以 root 身份运行（脚本只创建临时 utun/路由/状态并在结束后清理）：

```bash
sudo env \
  CENTER='/ip4/203.0.113.20/tcp/14541/p2p/<center-peer-id>' \
  TP_CENTER_PASS='<test-password>' \
  DRIVER_BIN="$PWD/bin/tporter-client-driver" \
  HELPER_BIN="$PWD/bin/tporter-net-helper" \
  ./test/platform/macos-smoke.sh
```

仅使用专用测试账号；切勿将生产密码粘贴到该命令中或提交到仓库。测试只有打印
`SMOKE_PASS` 后才会以 0 退出。通过 SSH 运行时，如果控制台用户并不是应拥有
engine 状态的账号，请显式设置 `TARGET_USER`。

`SMOKE_KEEP=1`（请将其放在 `sudo env` 内，以免被 sudo 丢弃）会在
`/tmp/tporter-mac-smoke.*` 下保留日志和 ready 输出以供调试，同时仍会删除
设备凭据和 helper token。之后请删除该目录。

如果 helper 在意外失败后无法完成清理，脚本会将 journal 保留在
`/var/db/tporter-nethelper-smoke-*` 下，并打印
`SMOKE_RESIDUAL_JOURNAL`/`SMOKE_RESIDUAL_IFACE`；重新运行前请恢复或移除这些
资源。

来自 arm64 测试 MacBookPro 的特权 smoke 结果（2026-10-25）：

```text
utun=utun4 vip=10.240.0.1 route=10.241.0.0/24
default_route=en0
ICMP 3/3 received, HTTPS 200, UDP DNS 61 bytes
client_exited=ok
cleanup_ok=utun_and_route_and_journal_removed
SMOKE_PASS
```

## Windows 特权服务 smoke

`windows-smoke.ps1` 不需要中心，验证 Windows 服务/capture 路径：

- 在 `%ProgramData%\tporter-smoke-*` 下安装隔离的 `tporter-smoke-*`
  LocalSystem 服务，并使用唯一的控制/conduit 管道；
- 启动真实 Wintun capture，验证适配器、VIP、MTU 和路由；
- 停止 capture 后启动一个长持有 capture，强杀服务进程；重启后的服务必须从
  journal 恢复并清理残留资源；
- 再次运行 capture 测试，卸载服务，并确认服务、ProgramData 目录、管道、适配器、
  地址和路由全部消失，默认路由不变。

需要在一次性 Windows 10/11 主机上以管理员 PowerShell 运行，先执行
`porter\build-windows.ps1`（使 `bin\tporter-net-helper.exe` 旁有经过校验的
Wintun 文件），且不存在 `tpsmoke` 适配器或 `tporter-smoke-*` 服务。不要在存在
生产 tporter 服务的主机上运行。
