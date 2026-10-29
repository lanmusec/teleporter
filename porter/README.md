# tporter client build

[English](README.md) | [简体中文](README.zh-CN.md)

The client consists of the overlay-only `tporter-engine`, the privileged
`tporter-net-helper`, and an Electron shell; it does not include the legacy proxy
helper, SOCKS/HTTP/system proxy, or fake-IP.

## One-command build

### Linux / macOS

```bash
./porter/build-linux-macos.sh
```

- Linux: outputs AppImage, deb, and rpm to `porter/dist/`
- macOS: outputs dmg and zip to `porter/dist/` (unsigned packages can be tested
  locally as-is)
- By default, runs UI tests, type checking, and `npm ci`; use `--skip-tests` /
  `--no-install`
- On Linux without `rpmbuild`, use `--no-rpm` to build only AppImage + deb
- Go binaries are written to `bin/`, then placed into
  `porter/ui/resources/{engine,net-helper}` by `npm run stage-binaries`

### Windows

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\porter\build-windows.ps1
```

Or:

```bat
porter\build-windows.cmd
```

- Outputs NSIS/MSI to `porter\dist\`; MSI requires WiX; add `-NsisOnly`
- First packaging downloads Electron, NSIS/7-Zip, and the MSI's WiX from GitHub.
  Set `ELECTRON_MIRROR` and `ELECTRON_BUILDER_BINARIES_MIRROR` to use mirrors;
  for offline hosts, copy a populated `%LOCALAPPDATA%\electron-builder\Cache`
  from another build machine. electron-builder uses its own Electron cache and
  does not reuse `%LOCALAPPDATA%\electron\Cache`
- Supports `-Arch arm64`, `-SkipTests`, `-NoInstall`
- Automatically downloads and verifies official Wintun 0.14.1; for offline use,
  `TPORTER_WINTUN_ZIP=<verified-zip>`
- The NSIS installer is per-machine and registers the LocalSystem
  `tporter-net-helper` service at install time (root
  `%ProgramData%\tporter\net-helper`, log `nethelper.log`). The MSI installs the
  app only; the app installs/repairs the service through UAC on first use, and
  MSI uninstall leaves the service/ProgramData root for manual removal
- On hosts that block Node from spawning `powershell.exe -EncodedCommand`, the
  script automatically forces electron-builder's traversal node_modules
  collector via `porter/ui/scripts/electron-builder-compat.cjs`

## Using existing binaries

Build scripts support skipping Go compilation:

```bash
TPORTER_ENGINE_BIN=/path/to/tporter-engine \
TPORTER_NETHELPER_BIN=/path/to/tporter-net-helper \
./porter/build-linux-macos.sh --skip-tests
```

The corresponding Windows environment variables are `TPORTER_ENGINE_BIN` /
`TPORTER_NETHELPER_BIN`. The build scripts recompile the Go binaries by default;
compilation is skipped only when the above variables are set. If the binaries
have already been generated in `bin/` by `make engine nethelper-host`, the
staging script falls back to using them.

## macOS uninstall

The client includes a root net-helper, TUN/routes, and local device credentials;
dragging it directly to the Trash leaves privileged processes and state behind.
Use the dedicated uninstaller (it requires one administrator authorization):

```bash
./porter/uninstall-macos.sh --dry-run   # only shows what will be deleted
./porter/uninstall-macos.sh             # enter uninstall to confirm
```

You can also double-click `porter/uninstall-tporter.command`, or add `--yes` for
non-interactive execution. The script will:

- stop the App/engine and send SIGTERM to the root net-helper, letting it clean
  up utun/routes/journal
- bootout and remove the `io.lanmusec.teleporter.helper` /
  `io.lanmusec.teleporter.nethelper` LaunchDaemons left by legacy proxy versions
- delete the App, `~/Library/Application Support/tporter`, tokens, caches, and
  the `tporter Safe Storage` Keychain item
- check for residual processes, LaunchServices entries, Keychain items, and
  `10.240/10.241` routes

It does not modify other utun/VPNs, the default route, or system DNS, nor does it
delete the device record on the tcenter side; to remove a device completely,
revoke it on the console's Devices page.

## Version and signing

- The version comes from `porter/ui/package.json`; the engine/net-helper version,
  commit, and build time are injected via ldflags and match the installer package
  version.
- Without a signing certificate, electron-builder generates unsigned packages.
  Official macOS releases require a Developer ID + notarization; official
  Windows releases require Authenticode.
- The macOS `engine`/`net-helper` executables must be signed with the app using
  the Developer ID; see `porter/ui/electron-builder.yml` for configuration.

## Related files

- `porter/engine/`: overlay engine (enroll, join/sync, relay-only data plane)
- `porter/nethelper/`: privileged TUN/utun helper and authenticated packet
  conduit
- `porter/ui/`: Electron main/preload/renderer, tray, helper lifecycle
- `porter/ui/scripts/`: engine/net-helper staging, Wintun download and
  verification
