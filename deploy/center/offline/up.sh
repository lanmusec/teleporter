#!/usr/bin/env bash
# Start the center-only offline package: images -> postgres/tcenter -> console.
# Requires Docker, Compose v2, and no Internet access after unpacking.
set -euo pipefail
cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME=teleporter
VERSION="__VERSION__"
mkdir -p data/tcenter

command -v docker >/dev/null || { echo "docker is not installed"; exit 1; }
docker info >/dev/null 2>&1 || { echo "cannot connect to the Docker daemon"; exit 1; }
if ! docker compose config >/dev/null 2>&1; then
  echo "docker compose config failed; this package requires Compose v2 with profile support"
  exit 1
fi

if docker volume inspect teleporter_pgdata >/dev/null 2>&1; then
  if [ ! -f data/tcenter/tcenter.key ] && [ "${ALLOW_NEW_IDENTITY:-0}" != 1 ]; then
    echo "existing teleporter_pgdata volume found, but data/tcenter/tcenter.key is missing." >&2
    echo "Copy the old package's data/tcenter/ into this directory first." >&2
    echo "Set ALLOW_NEW_IDENTITY=1 only for a deliberate new center identity." >&2
    exit 1
  fi
  echo "existing teleporter_pgdata volume will be reused"
fi

echo "== load images (skip existing unless FORCE_LOAD=1) =="
load_image() { # $1=archive  $2=image reference
  if [ "${FORCE_LOAD:-0}" != 1 ] && docker image inspect "$2" >/dev/null 2>&1; then
    echo "  $2 already exists; skipping (use FORCE_LOAD=1 to reload)"
    return
  fi
  echo "  loading $2 ..."
  gzip -dc "$1" | docker load >/dev/null
}
load_image images/tcenter-image.tar.gz "teleporter-tcenter:$VERSION"
load_image images/postgres-16-alpine.tar.gz "postgres:16-alpine"
load_image images/nginx-1.27-alpine.tar.gz "nginx:1.27-alpine"
if [ -f images/redis-7-alpine.tar.gz ]; then
  load_image images/redis-7-alpine.tar.gz "redis:7-alpine"
else
  echo "  images/redis-7-alpine.tar.gz not found; Redis is unavailable for the HA profile"
fi

case ",${COMPOSE_PROFILES:-}," in
  *,ha,*) echo "== start Redis (HA profile) =="; docker compose --profile ha up -d redis ;;
esac

mkdir -p certs
if [ ! -f certs/server.crt ] || [ ! -f certs/server.key ]; then
  echo "== no certificate found; generating a self-signed certificate =="
  command -v openssl >/dev/null || { echo "openssl is required to generate a self-signed certificate, or place certs/server.crt and certs/server.key"; exit 1; }
  SAN="DNS:localhost,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null) ${CERT_EXTRA_IPS:-}; do SAN="$SAN,IP:$ip"; done
  openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
    -keyout certs/server.key -out certs/server.crt \
    -subj "/CN=teleporter-console" -addext "subjectAltName=$SAN" >/dev/null 2>&1
  chmod 600 certs/server.key
fi

# Remove a trelay left by the old combined package before starting the new
# center. This is a hard-cutover: the data plane stays down until the relay
# package is started on the relay host.
REMOVED_RELAY=0
for id in $(docker ps -aq \
  --filter label=com.docker.compose.project=teleporter \
  --filter label=com.docker.compose.service=trelay); do
  docker rm -f "$id" >/dev/null
  REMOVED_RELAY=1
done
if [ "$REMOVED_RELAY" = 1 ]; then
  echo "removed the old local trelay container; relay traffic is down until the relay package is started"
fi

echo "== start postgres / tcenter =="
docker compose up -d postgres
docker compose up -d tcenter

echo "waiting for tcenter healthz..."
PEER=""
HEALTH=""
for _ in $(seq 1 60); do
  if HEALTH=$(docker compose exec -T tcenter wget -qO- http://127.0.0.1:8090/v1/healthz 2>/dev/null); then
    PEER=$(printf '%s' "$HEALTH" | sed -n 's/.*"peer_id":"\([^"]*\)".*/\1/p')
    [ -n "$PEER" ] && break
  fi
  sleep 1
done
if [ -z "$PEER" ]; then
  PEER=$(docker compose logs tcenter 2>/dev/null | grep -o '"peer_id":"[^"]*"' | head -1 | cut -d'"' -f4 || true)
fi
[ -n "$PEER" ] || { echo "could not read tcenter PeerID:"; docker compose logs tcenter | tail -20; exit 1; }

BASE_ADDR="${CENTER_PUBLIC_ADDR:-}"
if [ -z "$BASE_ADDR" ]; then
  HOST_IP="${CENTER_PUBLIC_IP:-}"
  if [ -z "$HOST_IP" ]; then
    HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')
  fi
  [ -n "$HOST_IP" ] || HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
  case "$HOST_IP" in
    ""|127.*|0.*|::1) echo "could not determine a usable center address; set CENTER_PUBLIC_ADDR or CENTER_PUBLIC_IP" >&2; exit 1 ;;
  esac
  BASE_ADDR="/ip4/$HOST_IP/udp/4001/quic-v1"
fi
if ! [[ "$BASE_ADDR" =~ ^/(ip4|ip6|dns4|dns6)/[^[:space:]]+/udp/[0-9]+/quic-v1$ ]]; then
  echo "CENTER_PUBLIC_ADDR must be a transport multiaddr such as /ip4/203.0.113.20/udp/4001/quic-v1" >&2
  exit 1
fi
case "$BASE_ADDR" in
  /ip4/127.*|/ip4/0.0.0.0/*|/ip6/::1/*|/ip6/::/*) echo "center address must not be loopback or unspecified" >&2; exit 1 ;;
esac
CENTER_MULTIADDR="$BASE_ADDR/p2p/$PEER"

umask 077
TMP=relay-bootstrap.env.tmp
{
  echo "TELEPORTER_VERSION=$VERSION"
  echo "CENTER_PEER_ID=$PEER"
  echo "TCENTER_MULTIADDR=$CENTER_MULTIADDR"
} > "$TMP"
mv "$TMP" relay-bootstrap.env

echo "== start console =="
docker compose up -d --force-recreate console

echo
echo "center is running."
echo "  tcenter PeerID : $PEER"
echo "  center address : $CENTER_MULTIADDR"
echo "  console        : https://127.0.0.1:8443 (self-signed; http://127.0.0.1:8080 redirects to HTTPS)"
echo "  metrics        : http://127.0.0.1:9101/metrics"
echo "  relay bootstrap: ./relay-bootstrap.env"
echo
echo "On the relay host, unpack teleporter-relay-$VERSION and run:"
echo "  cp /path/to/relay-bootstrap.env ."
echo "  TRELAY_ANNOUNCE_ADDR=/ip4/<relay-public-ip>/udp/4002/quic-v1 ./up.sh"
echo
echo "Notes:"
echo "  - Use CENTER_PUBLIC_ADDR=/dns4/center.example.com/udp/4001/quic-v1 for DNS."
echo "  - Open UDP 4001 to relays, gateways, and clients; keep 8090/9101 on loopback."
echo "  - Set enroll_endpoints in configs/tcenter.compose.yaml for gateway/client setup snippets."
