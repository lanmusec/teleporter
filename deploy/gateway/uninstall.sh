#!/usr/bin/env bash
# Stop/remove tgateway. Configuration and identity/state are preserved unless
# --purge is supplied. The kernel's ip_forward value is left unchanged.
set -euo pipefail
PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }
systemctl disable --now tgateway 2>/dev/null || true
if [ -x /usr/local/bin/tgateway ] && [ -r /etc/teleporter/tgateway.yaml ]; then
  /usr/local/bin/tgateway cleanup -c /etc/teleporter/tgateway.yaml >/dev/null 2>&1 || true
fi
rm -f /etc/systemd/system/tgateway.service
systemctl daemon-reload
rm -f /usr/local/bin/tgateway
rm -f /etc/sysctl.d/99-tgateway.conf
if [ "$PURGE" -eq 1 ]; then
  rm -f /etc/teleporter/tgateway.yaml
  rm -rf /var/lib/teleporter
  echo "removed config and state (user teleporter kept)"
else
  echo "kept /etc/teleporter/tgateway.yaml and /var/lib/teleporter"
fi
echo "If the service was killed uncleanly, check for leftover tpgw0/nft table ip tpgw."
