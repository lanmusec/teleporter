#!/usr/bin/env bash
# Build the center-only offline package:
# tcenter image + PostgreSQL/nginx/redis images + console dist + deployment files.
# Output: dist/teleporter-center-<version>.tar.gz
#
# PACK_DRY_RUN=1 stages files and renders version placeholders without Docker or
# npm, so package layout can be checked without a Docker daemon.
set -euo pipefail
cd "$(dirname "$0")/../.."

VERSION=${VERSION:-$(cat VERSION 2>/dev/null)}
COMMIT=${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}
DATE=${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
PLATFORM=${PLATFORM:-linux/$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')}
PKG="teleporter-center-$VERSION"
OUT="dist/$PKG"
PG_IMG=postgres:16-alpine
NGX_IMG=nginx:1.27-alpine
REDIS_IMG=redis:7-alpine
DRY_RUN=${PACK_DRY_RUN:-0}

# Release versions are semantic versions from the repository VERSION file.
# COMMIT and DATE are diagnostic metadata, never the version itself.
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "VERSION must be a semantic version from the repository VERSION file (for example 0.2.0), got: $VERSION" >&2
  exit 1
fi

echo "== center package ${PKG} (COMMIT=${COMMIT}) =="
rm -rf "$OUT"
mkdir -p "$OUT"/{images,configs,nginx,web/dist}

if [ "$DRY_RUN" != 1 ]; then
  echo "-- build tcenter image teleporter-tcenter:${VERSION}"
  docker build -q --platform "$PLATFORM" -f deploy/center/Dockerfile --target center \
    --build-arg VERSION="$VERSION" --build-arg COMMIT="$COMMIT" \
    -t "teleporter-tcenter:$VERSION" . >/dev/null

  echo "-- build console"
  if [ ! -d center/console/node_modules ]; then
    (cd center/console && npm ci --no-audit --no-fund)
  fi
  (cd center/console && VERSION="$VERSION" npm run build >/dev/null)
else
  echo "-- dry run: skipping image and console builds"
  echo "dry-run" > "$OUT/images/.dry-run"
  echo "dry-run" > "$OUT/web/dist/.dry-run"
fi

if [ "$DRY_RUN" != 1 ]; then
  echo "-- pull and save base images"
  docker pull -q "$PG_IMG" >/dev/null
  docker pull -q "$NGX_IMG" >/dev/null
  docker pull -q "$REDIS_IMG" >/dev/null
  docker save "teleporter-tcenter:$VERSION" | gzip > "$OUT/images/tcenter-image.tar.gz"
  docker save "$PG_IMG" | gzip > "$OUT/images/postgres-16-alpine.tar.gz"
  docker save "$NGX_IMG" | gzip > "$OUT/images/nginx-1.27-alpine.tar.gz"
  docker save "$REDIS_IMG" | gzip > "$OUT/images/redis-7-alpine.tar.gz"
  cp -r center/console/dist/. "$OUT/web/dist/"
fi

echo "-- copy deployment files"
cp deploy/center/configs/tcenter.compose.yaml "$OUT/configs/"
cp deploy/center/nginx/console.conf "$OUT/nginx/"
cp deploy/center/offline/docker-compose.yml "$OUT/docker-compose.yml"
cp deploy/center/offline/.env "$OUT/.env"
cp deploy/center/offline/up.sh "$OUT/up.sh"
cp deploy/center/offline/README.md "$OUT/README.md"
cp deploy/center/offline/README.zh-CN.md "$OUT/README.zh-CN.md"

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
echo "usage: see README.md (center) and run ./up.sh on the center host"
