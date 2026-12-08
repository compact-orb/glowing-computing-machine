#!/usr/bin/env bash
# NetworkManager dispatcher hook: retry boot-offline tunnel start and
# trigger immediate MTU/route reconciliation on uplink changes.
set -euo pipefail
IFS=$'\n\t'

iface="${1:-}"
action="${2:-}"

case "${iface}" in
"" | lo | ws-inet | ws-p2p | wg-p2p | vp_*) exit 0 ;;
esac

case "${action}" in
up | down | dhcp4-change) ;;
*) exit 0 ;;
esac

systemctl is-enabled --quiet gcm-tunnel.service 2>/dev/null || exit 0

if systemctl is-active --quiet gcm-tunnel.service 2>/dev/null; then
    systemctl start --no-block gcm-reconcile.service 2>/dev/null || true
elif [[ "${action}" != "down" ]]; then
    systemctl start --no-block gcm-tunnel.service 2>/dev/null || true
fi
