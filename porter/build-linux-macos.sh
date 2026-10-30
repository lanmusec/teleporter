#!/usr/bin/env bash
# Build the tporter overlay PC client (Go engine + privileged net-helper + Electron)
# independently of the Makefile. Linux -> AppImage + deb + rpm; macOS -> dmg + zip.
# Artifacts are written to porter/dist/.
#
# Usage:
#   ./porter/build-linux-macos.sh [--skip-tests] [--no-install] [--no-rpm]
#
# Environment:
#   TPORTER_ENGINE_BIN     Optional: use an existing engine binary (skip Go build)
#   TPORTER_NETHELPER_BIN  Optional: use an existing net-helper binary (skip Go build)
#   CSC_LINK / CSC_KEY_PASSWORD / APPLE_ID / APPLE_APP_SPECIFIC_PASSWORD
#                          macOS signing/notarization (set for releases; unsigned otherwise)
#   ELECTRON_MIRROR / ELECTRON_BUILDER_BINARIES_MIRROR
#                          Optional mirrors for restricted networks (passed through)
#
# Requires: Go 1.26+, Node.js (24+ recommended), npm; Linux rpm packages also
#           need rpmbuild (Debian/Ubuntu: sudo apt-get install rpm;
#           Fedora/RHEL: sudo dnf install rpm-build).
#
# Version: release versions come from the repository VERSION file (semver) and
# must match porter/ui/package.json; COMMIT/DATE are diagnostic metadata only.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

SKIP_TESTS=0
NO_INSTALL=0
NO_RPM=0
for arg in "$@"; do
  case "$arg" in
    --skip-tests) SKIP_TESTS=1 ;;
    --no-install) NO_INSTALL=1 ;;
    --no-rpm) NO_RPM=1 ;;
    -h|--help)
      sed -n '2,22p' "$0"
      exit 0
      ;;
    *)
      echo "unknown argument: $arg (see --help)" >&2
      exit 2
      ;;
  esac
done

die() { echo "error: $*" >&2; exit 1; }

command -v go >/dev/null 2>&1 || die "Go is required (1.26+)"
command -v node >/dev/null 2>&1 || die "Node.js is required (24+ recommended)"
command -v npm >/dev/null 2>&1 || die "npm is required"

OS=$(uname -s)
case "$OS" in
  Linux)
    TARGET=linux
    if [ "$NO_RPM" -eq 0 ]; then
      command -v rpmbuild >/dev/null 2>&1 || die "rpmbuild is required: on Debian/Ubuntu run sudo apt-get install rpm; on Fedora/RHEL run sudo dnf install rpm-build; or pass --no-rpm"
      BUILD_TARGET=(--linux AppImage deb rpm)
    else
      BUILD_TARGET=(--linux AppImage deb)
    fi
    ;;
  Darwin)
    TARGET=mac
    BUILD_TARGET=(--mac dmg zip)
    ;;
  *)
    die "only Linux and macOS are supported (current: $OS); on Windows use build-windows.ps1"
    ;;
esac

[ -f VERSION ] || die "VERSION not found"
[ -f porter/ui/package.json ] || die "porter/ui/package.json not found"
APP_VERSION=$(tr -d '[:space:]' < VERSION)
if ! printf '%s\n' "$APP_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  die "VERSION must be semver (for example 0.2.0); got: $APP_VERSION"
fi
PKG_VERSION=$(node -p "require('./porter/ui/package.json').version")
[ "$PKG_VERSION" = "$APP_VERSION" ] || die "VERSION ($APP_VERSION) does not match porter/ui/package.json ($PKG_VERSION)"
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo none)
DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
MODULE=github.com/lanmusec/teleporter
LDFLAGS="-s -w -X $MODULE/shared/version.Version=$APP_VERSION -X $MODULE/shared/version.Commit=$COMMIT -X $MODULE/shared/version.Date=$DATE"

echo "== tporter overlay client $APP_VERSION ($TARGET, commit $COMMIT) =="

mkdir -p bin
if [ -n "${TPORTER_ENGINE_BIN:-}" ]; then
  [ -x "$TPORTER_ENGINE_BIN" ] || die "TPORTER_ENGINE_BIN is not executable: $TPORTER_ENGINE_BIN"
  echo "-- using existing engine: $TPORTER_ENGINE_BIN"
else
  echo "-- building engine"
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o bin/tporter-engine ./porter/engine
fi

if [ -n "${TPORTER_NETHELPER_BIN:-}" ]; then
  [ -x "$TPORTER_NETHELPER_BIN" ] || die "TPORTER_NETHELPER_BIN is not executable: $TPORTER_NETHELPER_BIN"
  echo "-- using existing net-helper: $TPORTER_NETHELPER_BIN"
else
  echo "-- building privileged net-helper"
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o bin/tporter-net-helper ./porter/nethelper
fi

cd porter/ui
if [ "$NO_INSTALL" -eq 0 ]; then
  echo "-- installing Electron dependencies"
  npm ci --no-audit --no-fund
fi
if [ "$SKIP_TESTS" -eq 0 ]; then
  echo "-- running tests and typecheck"
  npm test
  npm run typecheck
fi

echo "-- building main/preload/renderer"
VERSION="$APP_VERSION" npm run build

echo "-- staging engine/net-helper extraResources"
npm run stage-engine
npm run stage-net-helper

echo "-- packaging $TARGET"
npx electron-builder "${BUILD_TARGET[@]}"

echo
echo "done:"
case "$TARGET" in
  linux) ls -lh ../dist/*.AppImage ../dist/*.deb ../dist/*.rpm 2>/dev/null || true ;;
  mac) ls -lh ../dist/*.dmg ../dist/*.zip 2>/dev/null || true ;;
esac
