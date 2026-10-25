#!/usr/bin/env bash
# Install/upgrade tgateway from an offline package directory.
# Usage: sudo ./install.sh --config /path/to/tgateway.yaml [--binary ./tgateway]
set -euo pipefail
cd "$(dirname "$0")"

BIN=./tgateway
CONFIG=
while [ $# -gt 0 ]; do
  case "$1" in
    --config) CONFIG=${2:?--config needs a path}; shift 2 ;;
    --binary) BIN=${2:?--binary needs a path}; shift 2 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }
[ -x "$BIN" ] || { echo "missing tgateway binary: $BIN" >&2; exit 2; }
[ -n "$CONFIG" ] && [ -r "$CONFIG" ] || { echo "--config must point to a readable YAML file" >&2; exit 2; }
for cmd in systemctl nft ip useradd sysctl; do
  command -v "$cmd" >/dev/null || { echo "$cmd is required" >&2; exit 2; }
done
[ -c /dev/net/tun ] || { echo "/dev/net/tun is unavailable" >&2; exit 2; }

echo "== validating config =="
"$BIN" --check -c "$CONFIG"

echo "== installing user, binary, config and systemd unit =="
if ! id teleporter >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/teleporter --shell /usr/sbin/nologin teleporter
fi
install -d -m 0750 -o teleporter -g teleporter /var/lib/teleporter
install -d -m 0755 /etc/teleporter
install -m 0755 "$BIN" /usr/local/bin/tgateway
if [ -f /etc/teleporter/tgateway.yaml ]; then
  cp -a /etc/teleporter/tgateway.yaml "/etc/teleporter/tgateway.yaml.bak-$(date -u +%Y%m%d%H%M%S)"
fi
install -m 0640 -o root -g teleporter "$CONFIG" /etc/teleporter/tgateway.yaml
install -m 0644 tgateway.service /etc/systemd/system/tgateway.service
install -m 0644 99-tgateway.conf /etc/sysctl.d/99-tgateway.conf
sysctl -q -p /etc/sysctl.d/99-tgateway.conf

echo "== starting tgateway =="
systemctl daemon-reload
systemctl enable tgateway >/dev/null
systemctl restart tgateway
ACTIVE=0
for _ in $(seq 1 30); do
  if systemctl is-active --quiet tgateway; then ACTIVE=1; break; fi
  sleep 1
done
READY=0
for _ in $(seq 1 30); do
  if journalctl -u tgateway -n 200 --no-pager 2>/dev/null | grep -q '"msg":"tgateway ready"'; then READY=1; break; fi
  sleep 1
done
if [ "$ACTIVE" -ne 1 ] || [ "$READY" -ne 1 ]; then
  echo "tgateway did not become ready; recent journal:" >&2
  journalctl -u tgateway -n 80 --no-pager >&2 || true
  exit 1
fi
echo
echo "tgateway is ready."
echo "  status : systemctl status tgateway"
echo "  journal: journalctl -u tgateway -f"
echo "  health : curl http://127.0.0.1:9103/readyz"
echo "  metrics: curl http://127.0.0.1:9102/metrics"
echo "After first enrollment, remove enroll_token from /etc/teleporter/tgateway.yaml;"
echo "the center identifies this gateway by its persistent PeerID in known_peers."
