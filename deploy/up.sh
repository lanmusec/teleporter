#!/usr/bin/env bash
# 一键起控制面：postgres + olreg（首启后提取 PeerID）→ 渲染 olrel 配置 → olrel。
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p data/olreg data/olrel

VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
export VERSION

# 构建控制台静态产物（web/dist，由 nginx 容器挂载；版本与 olreg 镜像同源）
if [ ! -f ../web/dist/index.html ]; then
  echo "构建控制台前端（web/dist，VERSION=$VERSION）…"
  (cd ../web && npm ci --no-audit --no-fund && VERSION="$VERSION" npm run build)
fi

docker compose build
docker compose up -d postgres
docker compose up -d olreg

echo "等待 olreg 就绪…"
for _ in $(seq 1 60); do
  docker compose logs olreg 2>/dev/null | grep -q "registry protocol serving" && break
  sleep 1
done
PEER=$(docker compose logs olreg 2>/dev/null | grep -o '"peer_id":"[^"]*"' | head -1 | cut -d'"' -f4 || true)
[ -n "$PEER" ] || { echo "未取到 olreg PeerID："; docker compose logs olreg | tail -10; exit 1; }

sed "s|__OLREG_PEER__|$PEER|" configs/olrel.compose.yaml.tpl > data/olrel.yaml
docker compose up -d olrel
docker compose up -d console

echo
echo "控制面已启动。"
echo "  olreg PeerID : $PEER"
echo "  控制台       : http://127.0.0.1:8080（未配置 admin_password 时认证关闭，见 README）"
echo "  管理 API     : http://127.0.0.1:8090（控制台经 nginx /v1 同源代理）"
echo "  指标         : http://127.0.0.1:9101/metrics"
echo "  网关接入     : olreg_endpoints 指向 <本机公网IP>:4001/udp/.../p2p/$PEER"
