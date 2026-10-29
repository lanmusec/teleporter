#!/usr/bin/env bash
# Build the tgateway offline package for Linux amd64/arm64.
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION=${VERSION:-$(cat VERSION 2>/dev/null)}
COMMIT=${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}
DATE=${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}

# Release versions are semantic versions from the repository VERSION file.
# COMMIT and DATE are diagnostic metadata, never the version itself.
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "VERSION must be a semantic version from the repository VERSION file (for example 0.2.0), got: $VERSION" >&2
  exit 1
fi
LDFLAGS="-s -w -X github.com/lanmusec/teleporter/shared/version.Version=$VERSION -X github.com/lanmusec/teleporter/shared/version.Commit=$COMMIT -X github.com/lanmusec/teleporter/shared/version.Date=$DATE"
rm -rf dist/tgateway-*; mkdir -p dist
for arch in amd64 arm64; do
  pkg="dist/tgateway-$VERSION-linux-$arch"
  mkdir -p "$pkg"
  echo "== building linux/$arch =="
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" -o "$pkg/tgateway" ./gateway
  cp deploy/gateway/configs/tgateway.example.yaml "$pkg/"
  cp deploy/gateway/tgateway.service deploy/gateway/99-tgateway.conf "$pkg/"
  cp deploy/gateway/install.sh deploy/gateway/uninstall.sh deploy/gateway/README.md deploy/gateway/README.zh-CN.md "$pkg/"
  chmod +x "$pkg/tgateway" "$pkg/install.sh" "$pkg/uninstall.sh"
  if command -v sha256sum >/dev/null 2>&1; then
    ( cd "$pkg" && sha256sum tgateway tgateway.example.yaml tgateway.service 99-tgateway.conf install.sh uninstall.sh README.md README.zh-CN.md > SHA256SUMS )
  else
    ( cd "$pkg" && shasum -a 256 tgateway tgateway.example.yaml tgateway.service 99-tgateway.conf install.sh uninstall.sh README.md README.zh-CN.md > SHA256SUMS )
  fi
  tar czf "$pkg.tar.gz" -C dist "$(basename "$pkg")"
  echo "built $pkg.tar.gz"
done
