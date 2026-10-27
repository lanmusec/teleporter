# tporter Electron client

[English](README.md) | [简体中文](README.zh-CN.md)

Overlay-only desktop shell for `tporter-engine` and the privileged
`tporter-net-helper`. The app has no SOCKS/HTTP proxy mode, no system-proxy
controller, no fake-IP/DNS rewriting, and no default route.

## Development

Build the host binaries and install dependencies:

```bash
make engine nethelper-host
cd porter/ui
npm ci
npm run dev:renderer    # terminal 1 (Vite on 127.0.0.1:5173)
npm run dev:electron   # terminal 2
```

The engine resolves to `<repo>/bin/tporter-engine` in development and the
helper to `<repo>/bin/tporter-net-helper`; override with
`TPORTER_ENGINE_PATH` / `TPORTER_NETHELPER_PATH`.

On Linux, the main process starts the helper through `pkexec` with a token file
in the app userData directory. The runtime sockets live under
`/tmp/tporter-nethelper-<uid>`, while the helper journal is root-only under
`/var/lib/tporter-nethelper-<uid>`. macOS uses the equivalent `osascript`
authorization path and the utun backend has passed a privileged overlay smoke
test (`test/platform/macos-smoke.sh`); launchd installation, signing and sleep/
network-switch recovery are still pending.

On Windows the helper runs as the LocalSystem `tporter-net-helper` service. The
NSIS installer registers it at setup; the MSI installs it on first use through a
UAC prompt. The main process probes the control pipe with `hello`, compares the
service version with the app version in packaged builds, and repairs the service
through UAC when it is missing, stopped, outdated, or its pipe DACL does not
grant the current user. Service binaries/state/log live under
`%ProgramData%\tporter\net-helper`; the control pipe is
`\\.\pipe\tporter-nethelper-control`.

For UI/platform tests that should not prompt for helper privileges, set
`TPORTER_DISABLE_HELPER=1`; the engine still joins the overlay and reports
routes/gateways, but capture stays disabled. If a privileged helper is already
running (service, launchd, or a manual test start), set both
`TPORTER_NETHELPER_ENDPOINT` and `TPORTER_NETHELPER_TOKEN_FILE` to reuse it
without spawning a second helper.

Main-process diagnostics are appended to
`<userData>/app.log` (rotated at 2 MB); the macOS helper output goes to
`<userData>/nethelper.log`, and the Windows service writes
`%ProgramData%\tporter\net-helper\nethelper.log`. These files contain state/
errors and peer or path information, never passwords, device keys or helper
tokens. GUI launches send stdout/stderr to `/dev/null`, so use these files when
capture or helper startup fails.

`renderer/preview.html` renders a mocked overlay session for UI work:

```text
http://127.0.0.1:5173/preview.html?page=home
http://127.0.0.1:5173/preview.html?page=settings
```

## Checks

```bash
npm test
npm run typecheck
npm run build
```

## Packaging

For one-shot host-platform builds use the scripts in `porter/`:

```bash
./porter/build-linux-macos.sh        # Linux AppImage/deb/rpm or macOS dmg/zip
porter\build-windows.cmd             # Windows NSIS/MSI (PowerShell wrapper)
```

They compile the engine and net-helper into `<repo>/bin`, run the UI checks, stage
both binaries and invoke electron-builder. `npm run package:linux` /
`npm run package:mac` / `npm run package:win` remain available if the binaries
are already staged or `TPORTER_ENGINE_BIN` / `TPORTER_NETHELPER_BIN` are set.
macOS/Windows packaging still needs signing/notarization for distribution. The
Windows NSIS installer is per-machine and registers the capture service; the MSI
installs the app only and relies on the app's UAC repair. A packaged app never
bundles a proxy helper.
