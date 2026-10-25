# tporter Electron client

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
network-switch recovery are still pending. Windows helpers/service installation
are not implemented yet.

For UI/platform tests that should not prompt for helper privileges, set
`TPORTER_DISABLE_HELPER=1`; the engine still joins the overlay and reports
routes/gateways, but capture stays disabled. If a privileged helper is already
running (service, launchd, or a manual test start), set both
`TPORTER_NETHELPER_ENDPOINT` and `TPORTER_NETHELPER_TOKEN_FILE` to reuse it
without spawning a second helper.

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

`npm run package:linux` stages the engine/helper from `<repo>/bin` and builds
AppImage/deb/rpm. macOS/Windows packaging configs are retained, but producing a
functional package requires the platform helper backend and signing/notarization
work tracked in the platform phases. A packaged app never bundles a proxy helper.
