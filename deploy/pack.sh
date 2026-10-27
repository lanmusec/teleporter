#!/usr/bin/env bash
# 打控制面离线包：teleporter 镜像（tcenter+trelay）+ postgres + nginx + 控制台 dist + 部署文件，
# 输出 dist/teleporter-control-<version>.tar.gz（目标机无需外网，仅需 docker/compose）。
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=${VERSION:-$(git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null || echo dev)}
COMMIT=${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}
PKG="teleporter-control-$VERSION"
OUT="dist/$PKG"
PG_IMG=postgres:16-alpine
NGX_IMG=nginx:1.27-alpine
REDIS_IMG=redis:7-alpine

echo "== 离线包 ${PKG}（COMMIT=${COMMIT}） =="
rm -rf "$OUT"
mkdir -p "$OUT"/{images,configs,nginx,web/dist}

echo "-- 构建 tcenter/trelay 镜像 teleporter:$VERSION"
docker build -q -f deploy/center/Dockerfile \
  --build-arg VERSION="$VERSION" --build-arg COMMIT="$COMMIT" \
  -t "teleporter:$VERSION" . >/dev/null

echo "-- 构建控制台前端（VERSION 注入，与 tcenter 镜像同源）"
if [ ! -d center/console/node_modules ]; then
  (cd center/console && npm ci --no-audit --no-fund)
fi
(cd center/console && VERSION="$VERSION" npm run build >/dev/null)

echo "-- 拉取并保存基础镜像"
docker pull -q "$PG_IMG" >/dev/null
docker pull -q "$NGX_IMG" >/dev/null
docker pull -q "$REDIS_IMG" >/dev/null
docker save "teleporter:$VERSION" | gzip > "$OUT/images/teleporter-image.tar.gz"
docker save "$PG_IMG" | gzip > "$OUT/images/postgres-16-alpine.tar.gz"
docker save "$NGX_IMG" | gzip > "$OUT/images/nginx-1.27-alpine.tar.gz"
docker save "$REDIS_IMG" | gzip > "$OUT/images/redis-7-alpine.tar.gz"

echo "-- 拷贝部署文件"
cp -r center/console/dist/. "$OUT/web/dist/"
cp deploy/center/configs/tcenter.compose.yaml "$OUT/configs/"
cp deploy/relay/configs/trelay.compose.yaml.tpl "$OUT/configs/"
cp deploy/center/nginx/console.conf "$OUT/nginx/"
cp deploy/center/offline/up.sh "$OUT/up.sh"
cp deploy/center/offline/README.md "$OUT/README.md"
cp deploy/center/offline/README.zh-CN.md "$OUT/README.zh-CN.md"
chmod +x "$OUT/up.sh"

echo "-- 生成离线 compose（去 build 段、镜像固定版本 tag、dist 路径本地化）"
sed -e '/^    build:$/,/^    image:/{ /^    image:/!d; }' \
    -e "s|image: teleporter:dev|image: teleporter:$VERSION|" \
    -e 's|\./center/configs/|./configs/|' \
    -e 's|\./center/nginx/|./nginx/|' \
    -e 's|\.\./center/console/dist|./web/dist|' \
    deploy/docker-compose.yml > "$OUT/docker-compose.yml"
sed -i "s|__VERSION__|$VERSION|" "$OUT/up.sh"

echo "-- 打包 tar.gz"
tar czf "dist/$PKG.tar.gz" -C dist "$PKG"

echo
echo "完成：dist/$PKG.tar.gz（$(du -h "dist/$PKG.tar.gz" | cut -f1)）"
echo "使用方法见包内 README.md：目标机 tar 解包后 ./up.sh"
