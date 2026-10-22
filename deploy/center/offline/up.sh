#!/usr/bin/env bash
# 离线控制面一键启动：加载镜像（已加载则跳过）→ postgres → tcenter → 渲染 trelay 配置 → trelay + console。
# 适用无外网目标机；仅需已安装 docker 与 compose 插件。
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p data/tcenter data/trelay

command -v docker >/dev/null || { echo "未安装 docker"; exit 1; }

echo "== 加载镜像（本地已存在且未要求强制刷新则跳过） =="
load_image() { # $1=tar.gz 相对路径  $2=镜像引用
  if [ "${FORCE_LOAD:-0}" != 1 ] && docker image inspect "$2" >/dev/null 2>&1; then
    echo "  $2 已存在，跳过（升级同版本 tag 时用 FORCE_LOAD=1）"
    return
  fi
  echo "  加载 $2 …"
  gzip -dc "$1" | docker load >/dev/null
}
load_image images/teleporter-image.tar.gz "teleporter:__VERSION__"
load_image images/postgres-16-alpine.tar.gz "postgres:16-alpine"
load_image images/nginx-1.27-alpine.tar.gz "nginx:1.27-alpine"
# redis 仅 HA profile 使用；离线包附带时加载（旧包/自定义包可能没有）。
if [ -f images/redis-7-alpine.tar.gz ]; then
  load_image images/redis-7-alpine.tar.gz "redis:7-alpine"
else
  echo "  images/redis-7-alpine.tar.gz 不存在，跳过 redis（单实例 memory 后端无需）"
fi

# 控制台 HTTPS 证书：certs/ 无证书时自动生成自签（可放自备证书 server.crt/server.key 覆盖）
mkdir -p certs
if [ ! -f certs/server.crt ] || [ ! -f certs/server.key ]; then
  echo "== 未指定证书：生成自签证书（certs/server.crt，SAN 含本机 IP） =="
  command -v openssl >/dev/null || { echo "需要 openssl 生成自签证书，或放置证书到 certs/"; exit 1; }
  SAN="DNS:localhost,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null) ${CERT_EXTRA_IPS:-}; do SAN="$SAN,IP:$ip"; done
  openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
    -keyout certs/server.key -out certs/server.crt \
    -subj "/CN=teleporter-console" -addext "subjectAltName=$SAN" >/dev/null 2>&1
  chmod 600 certs/server.key
fi

echo "== 启动 postgres / tcenter =="
docker compose up -d postgres
docker compose up -d tcenter

echo "等待 tcenter 就绪…"
for _ in $(seq 1 60); do
  docker compose logs tcenter 2>/dev/null | grep -q "registry protocol serving" && break
  sleep 1
done
PEER=$(docker compose logs tcenter 2>/dev/null | grep -o '"peer_id":"[^"]*"' | head -1 | cut -d'"' -f4 || true)
[ -n "$PEER" ] || { echo "未取到 tcenter PeerID："; docker compose logs tcenter | tail -10; exit 1; }

sed "s|__TCENTER_PEER__|$PEER|" configs/trelay.compose.yaml.tpl > data/trelay.yaml
docker compose up -d trelay
docker compose up -d console

PUBIP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "控制面已启动。"
echo "  tcenter PeerID : $PEER"
echo "  控制台       : https://127.0.0.1:8443（自签证书；http://127.0.0.1:8080 跳转 HTTPS）"
echo "  管理 API     : http://127.0.0.1:8090（同上经隧道访问）"
echo "  指标         : http://127.0.0.1:9101/metrics"
echo "  网关接入     : tcenter_endpoints 指向 /ip4/$PUBIP/udp/4001/quic-v1/p2p/$PEER"
echo "  生产注意     : 需将 4001/4002 UDP 暴露公网；自备证书放 certs/server.crt+server.key"
echo "                 （或重新运行以 CERT_EXTRA_IPS=<公网IP> 生成含该 IP SAN 的自签证书）"
