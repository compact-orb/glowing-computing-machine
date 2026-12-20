# shellcheck shell=bash
# Compatibility facade loading WireGuard link, provisioning, recovery,
# app port-forward, P2P control, and reconciler modules.

[[ -n "${_GCM_NETNS_WG_LOADED:-}" ]] && return 0
readonly _GCM_NETNS_WG_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_self%/*}"
    unset _gcm_self
fi
# shellcheck source=../lib/wg_link.sh
source "${GCM_LIB_DIR}/wg_link.sh"
# shellcheck source=../lib/ws_provision.sh
source "${GCM_LIB_DIR}/ws_provision.sh"
# shellcheck source=../lib/wg_recover.sh
source "${GCM_LIB_DIR}/wg_recover.sh"
# shellcheck source=../lib/p2p_control.sh
source "${GCM_LIB_DIR}/p2p_control.sh"
# shellcheck source=../lib/apps_pf.sh
source "${GCM_LIB_DIR}/apps_pf.sh"
# shellcheck source=../lib/reconciler.sh
source "${GCM_LIB_DIR}/reconciler.sh"
