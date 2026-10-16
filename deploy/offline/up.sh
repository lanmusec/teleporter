#!/usr/bin/env bash
# 离线控制面一键启动：加载镜像（已加载则跳过）→ postgres → olreg → 渲染 olrel 配置 → olrel + console。
# 适用无外网目标机；仅需已安装 docker 与 compose 插件。
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p data/olreg data/olrel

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
load_image images/overlink-image.tar.gz "overlink:__VERSION__"
load_image images/postgres-16-alpine.tar.gz "postgres:16-alpine"
load_image images/nginx-1.27-alpine.tar.gz "nginx:1.27-alpine"

echo "== 启动 postgres / olreg =="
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

PUBIP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "控制面已启动。"
echo "  olreg PeerID : $PEER"
echo "  控制台       : http://127.0.0.1:8080（默认仅本机；远端经 ssh 隧道：ssh -L 8080:127.0.0.1:8080 root@<本机IP>）"
echo "  管理 API     : http://127.0.0.1:8090（同上经隧道访问）"
echo "  指标         : http://127.0.0.1:9101/metrics"
echo "  网关接入     : olreg_endpoints 指向 /ip4/$PUBIP/udp/4001/quic-v1/p2p/$PEER"
echo "  生产注意     : 需将 4001/4002 UDP 暴露公网；控制台置于 TLS 后开启 admin_cookie_secure"
