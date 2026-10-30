# Client

[English](client.md) | [简体中文](client.zh-CN.md)

The client consists of three parts:

- `tporter-engine`: overlay session, relay selection, VIP/route plan, data plane;
- `tporter-net-helper`: privileged TUN/utun and packet conduit;
- Electron shell: login/logout, home, networks/accessible resources, settings, logs.

The client does not install a default route, modify system DNS, or provide
SOCKS/HTTP/system proxy modes.

## Installation Identity

On the first successful enrollment, the engine generates one libp2p key; the
Electron main process stores it in `<userData>/identity.bin`, encrypted with the
platform's `safeStorage` mechanism. Enrollment sends only the public key; the
private key never leaves the machine. Logout clears the saved credential and
stops the overlay session but keeps the key. Account switch, credential refresh,
and application upgrade reuse it, so the PeerID and VIP stay stable. Only the
installation key and device metadata are written to disk; session credentials
are kept in memory and never persisted, so every application launch requires
signing in again. The device name is the current hostname and cannot be edited.
One installation has at most one active overlay session; signing in again
supersedes the previous session.

On Linux, `safeStorage` uses the desktop Secret Service (gnome-keyring) or
KWallet. In sessions without a keyring (for example SSH or headless boots),
Electron selects the `basic_text` backend: the file is still encrypted with a
hardcoded key, so it is protected by `identity.bin`'s `0600` permissions only.
The sign-in page shows a warning in this state; install and unlock a keyring to
restore OS-level encryption.

There is no reset button. Deleting `identity.bin`, clearing the application's
Keychain/credential-store entries, or deleting the whole `userData` directory
permanently creates a new PeerID. The center keeps one device row per
`(user, peer)`; revoke unwanted rows from the user's detail page in the console.

## Reconnect behavior

When an established session drops, the client retries automatically up to five
times with 2/4/8/16/30 second backoff. After the fifth failure it stops and shows
a failure card with a localized reason; raw protocol/RPC errors are written to
the client logs. Authentication failures (expired or revoked credentials,
superseded sessions) do not retry and require signing in again. The connecting
and retrying cards offer cancel/disconnect; the failure card offers reconnect
and a link to the logs, and reconnecting starts a fresh retry cycle. If
enrollment succeeds but the overlay session cannot start, the identity is kept
and the same reconnect states appear on Home instead of returning to the login
form. While the session is online but a gateway data channel is unavailable,
Home shows a gateway-unreachable banner and marks affected resources; the engine
keeps retrying that channel independently.

## Data path

Data starts on the relay and opportunistically upgrades to a libp2p DCUtR direct
connection when the gateway enables it. If hole punching fails (for example
behind symmetric NAT/CGNAT), the relay remains in use. Settings → Data path →
Relay only disables direct paths; direct paths reveal the local public IP to
gateways and peers.

## Build Installation Packages

### Linux / macOS

```bash
./porter/build-linux-macos.sh
```

- Linux: outputs AppImage, deb, and rpm to `porter/dist/`.
- macOS: outputs dmg and zip to `porter/dist/`; unsigned packages can be tested
  locally.
- By default, runs `npm ci`, UI tests, and type checking; `--skip-tests` /
  `--no-install` are available.
- On Linux, `--no-rpm` can be used when `rpmbuild` is unavailable.
- Go binaries are written to `bin/` first, then staged to
  `porter/ui/resources/{engine,net-helper}`.

### Windows

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
```

Outputs NSIS/MSI to `porter\dist\`. The NSIS installer is per-machine and
registers the LocalSystem `tporter-net-helper` service at install time (binaries
under `%ProgramData%\tporter\net-helper`, control pipe
`\\.\pipe\tporter-nethelper-control`). The MSI installs the app only; the app
installs/repairs the service through UAC on first use. MSI uninstall leaves the
service and ProgramData root behind; remove them with an elevated
`tporter-net-helper.exe uninstall-service`.

First packaging downloads Electron, NSIS/7-Zip, and the MSI's WiX from GitHub.
Set `ELECTRON_MIRROR` and `ELECTRON_BUILDER_BINARIES_MIRROR` to download through
mirrors; for offline hosts, copy a populated
`%LOCALAPPDATA%\electron-builder\Cache` from another build machine.
electron-builder uses its own Electron cache and does not reuse
`%LOCALAPPDATA%\electron\Cache`. Add `-NsisOnly` when WiX cannot be downloaded.

### Using Existing Binaries

```bash
TPORTER_ENGINE_BIN=/path/to/tporter-engine \
TPORTER_NETHELPER_BIN=/path/to/tporter-net-helper \
./porter/build-linux-macos.sh --skip-tests
```

The corresponding Windows environment variables are `TPORTER_ENGINE_BIN` /
`TPORTER_NETHELPER_BIN`. The build script skips Go compilation only when the
above variables are set; running only `make engine nethelper-host` does not
prevent the script from recompiling, but the staging script falls back to the
binaries under `bin/`.

## Local Development

```bash
make engine nethelper-host
cd porter/ui
npm ci
npm run dev:renderer    # 终端 1：Vite
npm run dev:electron    # 终端 2：Electron
```

During development, the engine resolves `<repo>/bin/tporter-engine` by default
and the helper resolves `<repo>/bin/tporter-net-helper`; these can be overridden
with `TPORTER_ENGINE_PATH` / `TPORTER_NETHELPER_PATH`.

## helper and Permissions

- On Linux, the helper is started with elevated privileges via `pkexec`; on
  macOS, via `osascript`.
- The control socket defaults to `/run/teleporter-nethelper/control.sock` (or a
  temporary directory managed by the UI), with the data conduit in the same
  directory; the directory is `0700`, the socket is `0600`, and UID verification
  is optional.
- The token file is generated by the UI and kept at 0600; the current control
  handshake does not validate the token, and actual authentication relies on
  socket permissions and UID (see [security.md](../operations/security.md)).
- When an external helper is already running, set
  `TPORTER_NETHELPER_ENDPOINT` and `TPORTER_NETHELPER_TOKEN_FILE` to reuse it and
  avoid starting a second one.
- `TPORTER_DISABLE_HELPER=1` is used for UI/platform tests that skip elevation;
  in this case the engine can still join the network and display routes, but
  capture is disabled.

## Logs

| Log | Location |
| --- | --- |
| Electron main process | `<userData>/app.log` (2 MB rotation) |
| helper | macOS writes to `<userData>/nethelper.log`; Linux pkexec output goes to `app.log`; Windows writes to `%ProgramData%\tporter\net-helper\nethelper.log` |
| engine/helper (service) | Collected by launchd/systemd/Windows SCM; key status can be viewed on the UI logs page |

Logs contain status and errors, Peer/path information, and do not contain
passwords, device keys, or helper tokens. When launched from the GUI, stdout/
stderr may be discarded; prefer the above files for troubleshooting.

## Platform Status

| Capability | Linux | macOS | Windows |
| --- | --- | --- | --- |
| engine | ✅ Full E2E | ✅ Builds and is used with the app | ✅ Builds and is used with the app |
| Privileged helper | ✅ Full E2E | ⚠️ Privileged smoke passed; launchd/signing pending | ✅ Wintun + named pipes + LocalSystem service |
| Electron | ✅ Build/package | ✅ Build/package (unsigned) | ✅ Build/package; NSIS registers the capture service |

A formal macOS release requires Developer ID + notarization; Windows requires
Authenticode. macOS sleep/network-switch recovery and launchd service integration
remain unverified.

## Uninstall

The macOS app includes a root helper, TUN/routes, and local device credentials;
dragging it directly to the Trash leaves privileged processes and state behind.
Use the dedicated uninstaller:

```bash
./porter/uninstall-macos.sh --dry-run   # 仅显示将删除的内容
./porter/uninstall-macos.sh             # 输入 uninstall 确认
```

You can also double-click `porter/uninstall-tporter.command` or add `--yes`. The
script stops the App/engine, instructs the helper to clean up utun/routes/journal,
deletes old LaunchDaemons, the App, user data, tokens, and Keychain entries, and
checks for leftovers; it does not modify other VPNs, default routes, or system
DNS, and does not delete center-side device records (revoke them from the user's
detail page in the console).

On Windows, uninstalling the NSIS package runs the service uninstall hook and
removes `%ProgramData%\tporter\net-helper` and the app. Uninstalling the MSI
leaves the LocalSystem service and that directory behind; from an elevated shell
run:

```powershell
& "$env:ProgramData\tporter\net-helper\bin\tporter-net-helper.exe" uninstall-service
Remove-Item "$env:ProgramData\tporter\net-helper" -Recurse -Force
```

Revoke the device from the user's detail page in the console; uninstalling the
client never deletes center-side records. Back up `identity.bin` before deleting
`userData` if the same PeerID must be preserved.

## See More

- [`../../porter/README.md`](../../porter/README.md): build, packaging, signing, uninstall.
- [`../../porter/nethelper/README.md`](../../porter/nethelper/README.md): helper protocol, route
  bounds, journal recovery.
- [`../../porter/ui/README.md`](../../porter/ui/README.md): Electron development, preview, testing.
