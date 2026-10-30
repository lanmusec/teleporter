#!/usr/bin/env bash
# Build the tporter overlay PC client (Go engine + privileged net-helper + Electron)
# standalone, without the Makefile. Linux -> AppImage + deb + rpm; macOS -> dmg + zip;
# output goes to porter/dist/.
#
# Usage:
#   ./porter/build-linux-macos.sh [--skip-tests] [--no-install] [--no-rpm]
#
# Environment variables:
#   TPORTER_ENGINE_BIN     Optional: reuse an existing engine binary (skip Go build)
#   TPORTER_NETHELPER_BIN  Optional: reuse an existing net-helper binary (skip Go build)
#   CSC_LINK / CSC_KEY_PASSWORD / APPLE_ID / APPLE_APP_SPECIFIC_PASSWORD
#                          macOS signing/notarization (set for releases; unsigned if unset)
#   ELECTRON_MIRROR / ELECTRON_BUILDER_BINARIES_MIRROR
#                          Mirror endpoints for restricted networks (passed through)
#
# Requirements: Go 1.26+, Node.js (24+ recommended), npm; rpm target also needs rpmbuild
#       (Debian/Ubuntu: sudo apt-get install rpm; Fedora/RHEL: sudo dnf install rpm-build).
#
# Version: the release version comes from VERSION at the repo root (semver) and must
# match porter/ui/package.json; COMMIT/DATE are diagnostic metadata only.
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
      sed -n '2,23p' "$0"
      exit 0
      ;;
    *)
      echo "未知参数：$arg（使用 --help 查看用法）" >&2
      exit 2
      ;;
  esac
done

die() { echo "错误：$*" >&2; exit 1; }

command -v go >/dev/null 2>&1 || die "缺少 Go（需要 1.26+）"
command -v node >/dev/null 2>&1 || die "缺少 Node.js（建议 24+）"
command -v npm >/dev/null 2>&1 || die "缺少 npm"

OS=$(uname -s)
case "$OS" in
  Linux)
    TARGET=linux
    if [ "$NO_RPM" -eq 0 ]; then
      command -v rpmbuild >/dev/null 2>&1 || die "缺少 rpmbuild：Debian/Ubuntu 执行 sudo apt-get install rpm；Fedora/RHEL 执行 sudo dnf install rpm-build；或加 --no-rpm"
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
    die "仅支持 Linux 或 macOS，当前为 $OS；Windows 请使用 build-windows.ps1"
    ;;
esac

[ -f VERSION ] || die "找不到 VERSION"
[ -f porter/ui/package.json ] || die "找不到 porter/ui/package.json"
APP_VERSION=$(tr -d '[:space:]' < VERSION)
if ! printf '%s\n' "$APP_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  die "VERSION 必须是语义化版本（例如 0.2.0），当前为：$APP_VERSION"
fi
PKG_VERSION=$(node -p "require('./porter/ui/package.json').version")
[ "$PKG_VERSION" = "$APP_VERSION" ] || die "VERSION ($APP_VERSION) 与 porter/ui/package.json ($PKG_VERSION) 不一致"
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo none)
DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
MODULE=github.com/lanmusec/teleporter
LDFLAGS="-s -w -X $MODULE/shared/version.Version=$APP_VERSION -X $MODULE/shared/version.Commit=$COMMIT -X $MODULE/shared/version.Date=$DATE"

echo "== tporter overlay client $APP_VERSION ($TARGET, commit $COMMIT) =="

mkdir -p bin
if [ -n "${TPORTER_ENGINE_BIN:-}" ]; then
  [ -x "$TPORTER_ENGINE_BIN" ] || die "TPORTER_ENGINE_BIN 不可执行：$TPORTER_ENGINE_BIN"
  echo "-- 使用已有 engine：$TPORTER_ENGINE_BIN"
else
  echo "-- 编译 engine"
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o bin/tporter-engine ./porter/engine
fi

if [ -n "${TPORTER_NETHELPER_BIN:-}" ]; then
  [ -x "$TPORTER_NETHELPER_BIN" ] || die "TPORTER_NETHELPER_BIN 不可执行：$TPORTER_NETHELPER_BIN"
  echo "-- 使用已有 net-helper：$TPORTER_NETHELPER_BIN"
else
  echo "-- 编译特权 net-helper"
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o bin/tporter-net-helper ./porter/nethelper
fi

cd porter/ui
if [ "$NO_INSTALL" -eq 0 ]; then
  echo "-- 安装 Electron 依赖"
  npm ci --no-audit --no-fund
fi
if [ "$SKIP_TESTS" -eq 0 ]; then
  echo "-- 测试与类型检查"
  npm test
  npm run typecheck
fi

echo "-- 构建 main/preload/renderer"
VERSION="$APP_VERSION" npm run build

echo "-- 准备 engine/net-helper extraResources"
npm run stage-engine
npm run stage-net-helper

echo "-- 打包 $TARGET"
npx electron-builder "${BUILD_TARGET[@]}"

echo
echo "完成："
case "$TARGET" in
  linux) ls -lh ../dist/*.AppImage ../dist/*.deb ../dist/*.rpm 2>/dev/null || true ;;
  mac) ls -lh ../dist/*.dmg ../dist/*.zip 2>/dev/null || true ;;
esac
