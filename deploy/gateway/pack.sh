#!/usr/bin/env bash
# 打网关离线包：交叉编译 linux/amd64 与 linux/arm64 的 tgateway，
# 连同安装/卸载脚本、systemd 单元、示例配置与 README 组成
# dist/teleporter-gateway-<version>-linux-<arch>.tar.gz（无需 docker）。
set -euo pipefail
cd "$(dirname "$0")/../.."

VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
COMMIT=${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}
DATE=${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
MODULE=github.com/lanmusec/teleporter
LDFLAGS="-X $MODULE/shared/version.Version=$VERSION -X $MODULE/shared/version.Commit=$COMMIT -X $MODULE/shared/version.Date=$DATE"

echo "== 网关离线包 VERSION=$VERSION COMMIT=$COMMIT =="
mkdir -p dist

for arch in amd64 arm64; do
  pkg="teleporter-gateway-$VERSION-linux-$arch"
  out="dist/$pkg"
  echo "-- 构建 $pkg"
  rm -rf "$out" "dist/$pkg.tar.gz"
  mkdir -p "$out/systemd" "$out/configs"

  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
    go build -trimpath -ldflags "$LDFLAGS" -o "$out/tgateway" ./gateway
  chmod 0755 "$out/tgateway"

  install -m 0755 deploy/gateway/install.sh "$out/install.sh"
  install -m 0755 deploy/gateway/uninstall.sh "$out/uninstall.sh"
  install -m 0644 deploy/gateway/tgateway.service "$out/systemd/tgateway.service"
  install -m 0644 deploy/gateway/configs/tgateway.example.yaml "$out/configs/tgateway.example.yaml"
  install -m 0644 deploy/gateway/README.md "$out/README.md"

  (cd "$out" && sha256sum tgateway install.sh uninstall.sh systemd/tgateway.service | sort -k 2 >SHA256SUMS)

  tar czf "dist/$pkg.tar.gz" -C dist "$pkg"
  echo "   -> dist/$pkg.tar.gz ($(du -h "dist/$pkg.tar.gz" | cut -f 1))"
done

echo
echo "完成："
ls -lh dist/teleporter-gateway-"$VERSION"-linux-*.tar.gz
