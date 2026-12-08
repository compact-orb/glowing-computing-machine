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
up | down | dhcp4-change | dhcp6-change | connectivity-change) ;;
*) exit 0 ;;
esac

systemctl is-enabled --quiet gcm-tunnel.service 2>/dev/null || exit 0

state="$(
    systemctl show --property=ActiveState --value gcm-tunnel.service \
        2>/dev/null || true
)"
if [[ "${state}" == "active" ]]; then
    if [[ "${action}" == "down" ]]; then
        systemctl start --no-block gcm-reconcile.service 2>/dev/null || true
    else
        systemctl start --no-block gcm-resume.service 2>/dev/null || true
    fi
elif [[ "${state}" != "activating" && "${action}" != "down" ]]; then
    systemctl start --no-block gcm-tunnel.service 2>/dev/null || true
fi
