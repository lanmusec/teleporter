#!/usr/bin/env bash
# 单独构建 tporter PC 客户端（Go engine + Electron），不依赖 Makefile。
# Linux → AppImage + deb + rpm；macOS → dmg + zip；产物输出到 porter/dist/。
#
# 用法：
#   ./porter/build-linux-macos.sh [--skip-tests] [--no-install]
#
# 环境变量：
#   TPORTER_ENGINE_BIN   可选：使用已有的 engine 二进制（跳过 Go 编译）
#   TPORTER_HELPER_BIN   可选：使用已有的系统代理 helper 二进制（跳过 Go 编译）
#   TPORTER_NETHELPER_BIN 可选：使用已有的 TUN net-helper 二进制（跳过 Go 编译）
#   CSC_LINK / CSC_KEY_PASSWORD / APPLE_ID / APPLE_APP_SPECIFIC_PASSWORD
#                           macOS 签名/公证（发布时设置）
#   ELECTRON_MIRROR / ELECTRON_BUILDER_BINARIES_MIRROR
#                           网络受限时可指向镜像（脚本会透传）
#
# 依赖：构建 rpm 需要 rpmbuild（Debian/Ubuntu: sudo apt-get install rpm；
#       Fedora/RHEL: sudo dnf install rpm-build）。
#
# 版本：使用 porter/ui/package.json 的 version，保证 engine、renderer
# 与安装包版本一致；发布前请先更新该 version。
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

SKIP_TESTS=0
NO_INSTALL=0
for arg in "$@"; do
  case "$arg" in
    --skip-tests) SKIP_TESTS=1 ;;
    --no-install) NO_INSTALL=1 ;;
    -h|--help)
      sed -n '2,20p' "$0"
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
command -v node >/dev/null 2>&1 || die "缺少 Node.js（建议 24）"
command -v npm >/dev/null 2>&1 || die "缺少 npm"

OS=$(uname -s)
case "$OS" in
  Linux)
    TARGET=linux
    command -v rpmbuild >/dev/null 2>&1 || die "缺少 rpmbuild：Debian/Ubuntu 执行 sudo apt-get install rpm；Fedora/RHEL 执行 sudo dnf install rpm-build"
    BUILD_TARGET="--linux AppImage deb rpm"
    ;;
  Darwin)
    TARGET=mac
    BUILD_TARGET="--mac dmg zip"
    ;;
  *)
    die "仅支持 Linux 或 macOS，当前为 $OS；Windows 请使用 build-windows.ps1"
    ;;
esac

[ -f porter/ui/package.json ] || die "找不到 porter/ui/package.json"
APP_VERSION=$(node -p "require('./porter/ui/package.json').version")
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo none)
DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
MODULE=github.com/lanmusec/teleporter
LDFLAGS="-s -w -X $MODULE/shared/version.Version=$APP_VERSION -X $MODULE/shared/version.Commit=$COMMIT -X $MODULE/shared/version.Date=$DATE"

echo "== tporter client $APP_VERSION ($TARGET, commit $COMMIT) =="

mkdir -p porter/bin
if [ -n "${TPORTER_ENGINE_BIN:-}" ]; then
  [ -x "$TPORTER_ENGINE_BIN" ] || die "TPORTER_ENGINE_BIN 不可执行：$TPORTER_ENGINE_BIN"
  cp "$TPORTER_ENGINE_BIN" porter/bin/tporter-engine
  chmod 0755 porter/bin/tporter-engine
  echo "-- 使用已有 engine：$TPORTER_ENGINE_BIN"
else
  echo "-- 编译 Go engine"
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o porter/bin/tporter-engine ./porter/engine
fi

if [ -n "${TPORTER_HELPER_BIN:-}" ]; then
  [ -x "$TPORTER_HELPER_BIN" ] || die "TPORTER_HELPER_BIN 不可执行：$TPORTER_HELPER_BIN"
  cp "$TPORTER_HELPER_BIN" porter/bin/tporter-helper
  chmod 0755 porter/bin/tporter-helper
  echo "-- 使用已有 helper：$TPORTER_HELPER_BIN"
else
  echo "-- 编译系统代理 helper"
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o porter/bin/tporter-helper ./porter/helper
fi

if [ -n "${TPORTER_NETHELPER_BIN:-}" ]; then
  [ -x "$TPORTER_NETHELPER_BIN" ] || die "TPORTER_NETHELPER_BIN 不可执行：$TPORTER_NETHELPER_BIN"
  cp "$TPORTER_NETHELPER_BIN" porter/bin/tporter-net-helper
  chmod 0755 porter/bin/tporter-net-helper
  echo "-- 使用已有 TUN helper：$TPORTER_NETHELPER_BIN"
else
  echo "-- 编译 TUN net-helper"
  CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o porter/bin/tporter-net-helper ./porter/nethelper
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

echo "-- 准备 engine/helper/net-helper extraResources"
npm run stage-engine
npm run stage-helper
npm run stage-net-helper

echo "-- 打包 $TARGET"
# shellcheck disable=SC2086
npx electron-builder $BUILD_TARGET

echo
echo "完成："
case "$TARGET" in
  linux) ls -lh ../dist/*.AppImage ../dist/*.deb ../dist/*.rpm 2>/dev/null || true ;;
  mac) ls -lh ../dist/*.dmg ../dist/*.zip 2>/dev/null || true ;;
esac
