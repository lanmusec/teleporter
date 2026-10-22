#!/usr/bin/env bash
# 一键起控制面：postgres + tcenter（首启后提取 PeerID）→ 渲染 trelay 配置 → trelay。
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p data/tcenter data/trelay

VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo none)
export VERSION COMMIT

# 控制台 HTTPS 证书：certs/ 无证书时自动生成自签（可放自备证书覆盖）
mkdir -p certs
if [ ! -f certs/server.crt ] || [ ! -f certs/server.key ]; then
  echo "未指定证书：生成自签证书（certs/server.crt，SAN 含本机 IP）…"
  command -v openssl >/dev/null || { echo "需要 openssl 生成自签证书，或放置证书到 certs/"; exit 1; }
  SAN="DNS:localhost,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null) ${CERT_EXTRA_IPS:-}; do SAN="$SAN,IP:$ip"; done
  openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
    -keyout certs/server.key -out certs/server.crt \
    -subj "/CN=teleporter-console" -addext "subjectAltName=$SAN" >/dev/null 2>&1
  chmod 600 certs/server.key
fi

# 构建控制台静态产物（center/console/dist，由 nginx 容器挂载；版本与 tcenter 镜像同源）
if [ ! -f ../center/console/dist/index.html ]; then
  echo "构建控制台前端（center/console/dist，VERSION=$VERSION）…"
  (cd ../center/console && npm ci --no-audit --no-fund && VERSION="$VERSION" npm run build)
fi

docker compose build
docker compose up -d postgres
docker compose up -d tcenter

echo "等待 tcenter 就绪…"
for _ in $(seq 1 60); do
  docker compose logs tcenter 2>/dev/null | grep -q "registry protocol serving" && break
  sleep 1
done
PEER=$(docker compose logs tcenter 2>/dev/null | grep -o '"peer_id":"[^"]*"' | head -1 | cut -d'"' -f4 || true)
[ -n "$PEER" ] || { echo "未取到 tcenter PeerID："; docker compose logs tcenter | tail -10; exit 1; }

sed "s|__TCENTER_PEER__|$PEER|" relay/configs/trelay.compose.yaml.tpl > data/trelay.yaml
docker compose up -d trelay
docker compose up -d console

echo
echo "控制面已启动。"
echo "  tcenter PeerID : $PEER"
echo "  控制台       : https://127.0.0.1:8443（自签证书；http://127.0.0.1:8080 跳转 HTTPS）"
echo "  管理 API     : http://127.0.0.1:8090（控制台经 nginx /v1 同源代理）"
echo "  指标         : http://127.0.0.1:9101/metrics"
echo "  网关接入     : tcenter_endpoints 指向 <本机公网IP>:4001/udp/.../p2p/$PEER"
