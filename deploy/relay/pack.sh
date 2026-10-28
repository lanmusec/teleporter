#!/usr/bin/env bash
# Build the relay-only offline package: trelay image + compose + config template.
# Output: dist/teleporter-relay-<version>.tar.gz
#
# PACK_DRY_RUN=1 stages files without Docker, so package layout can be checked
# without a Docker daemon.
set -euo pipefail
cd "$(dirname "$0")/../.."

VERSION=${VERSION:-$(cat VERSION 2>/dev/null)}
COMMIT=${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}
DATE=${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
PLATFORM=${PLATFORM:-linux/$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')}
PKG="teleporter-relay-$VERSION"
OUT="dist/$PKG"
DRY_RUN=${PACK_DRY_RUN:-0}

# Release versions are semantic versions from the repository VERSION file.
# COMMIT and DATE are diagnostic metadata, never the version itself.
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "VERSION must be a semantic version from the repository VERSION file (for example 0.2.0), got: $VERSION" >&2
  exit 1
fi

echo "== relay package ${PKG} (COMMIT=${COMMIT}) =="
rm -rf "$OUT"
mkdir -p "$OUT"/{images,configs}

if [ "$DRY_RUN" != 1 ]; then
  echo "-- build trelay image teleporter-trelay:${VERSION}"
  docker build -q --platform "$PLATFORM" -f deploy/center/Dockerfile --target relay \
    --build-arg VERSION="$VERSION" --build-arg COMMIT="$COMMIT" \
    -t "teleporter-trelay:$VERSION" . >/dev/null

  echo "-- save relay image"
  docker save "teleporter-trelay:$VERSION" | gzip > "$OUT/images/relay-image.tar.gz"
else
  echo "-- dry run: skipping image build"
  echo "dry-run" > "$OUT/images/.dry-run"
fi

echo "-- copy deployment files"
cp deploy/relay/offline/docker-compose.yml "$OUT/docker-compose.yml"
cp deploy/relay/offline/.env "$OUT/.env"
cp deploy/relay/offline/trelay.yaml.tpl "$OUT/configs/trelay.yaml.tpl"
cp deploy/relay/offline/up.sh "$OUT/up.sh"
cp deploy/relay/offline/README.md "$OUT/README.md"
cp deploy/relay/offline/README.zh-CN.md "$OUT/README.zh-CN.md"

echo "-- pin package version"
sed "s|__VERSION__|$VERSION|g" "$OUT/up.sh" > "$OUT/up.sh.tmp" && mv "$OUT/up.sh.tmp" "$OUT/up.sh"
sed "s|__VERSION__|$VERSION|g" "$OUT/docker-compose.yml" > "$OUT/docker-compose.yml.tmp" && mv "$OUT/docker-compose.yml.tmp" "$OUT/docker-compose.yml"
chmod +x "$OUT/up.sh"
printf 'version=%s\ncommit=%s\ndate=%s\narch=%s\n' "$VERSION" "$COMMIT" "$DATE" "${PLATFORM#linux/}" > "$OUT/BUILD"

if [ "$DRY_RUN" = 1 ]; then
  echo "-- dry run staged $OUT (not archived):"
  find "$OUT" -maxdepth 2 -type f | sort
  exit 0
fi

echo "-- create archive"
tar czf "dist/$PKG.tar.gz" -C dist "$PKG"

echo
echo "done: dist/$PKG.tar.gz ($(du -h "dist/$PKG.tar.gz" | cut -f1))"
echo "usage: set TCENTER_MULTIADDR and TRELAY_ANNOUNCE_ADDR, then run ./up.sh on the relay host"
