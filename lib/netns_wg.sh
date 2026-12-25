# shellcheck shell=bash
# Compatibility facade loading WireGuard link, provisioning, recovery,
# app port-forward, P2P control, and reconciler modules.

[[ -n "${_GCM_NETNS_WG_LOADED:-}" ]] && return 0
readonly _GCM_NETNS_WG_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    if [[ ! -L "${BASH_SOURCE[0]}" &&
        -r "${BASH_SOURCE[0]%/*}/lib_dir.sh" ]]; then
        # shellcheck source=../lib/lib_dir.sh
        source "${BASH_SOURCE[0]%/*}/lib_dir.sh"
    else
        _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
        unset _gcm_self
    fi
fi
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
fi
if [[ -z "${_GCM_WS_PROVISION_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_provision.sh
    source "${GCM_LIB_DIR}/ws_provision.sh"
fi
if [[ -z "${_GCM_WG_RECOVER_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_recover.sh
    source "${GCM_LIB_DIR}/wg_recover.sh"
fi
if [[ -z "${_GCM_P2P_CONTROL_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_control.sh
    source "${GCM_LIB_DIR}/p2p_control.sh"
fi
if [[ -z "${_GCM_APPS_PF_LOADED:-}" ]]; then
    # shellcheck source=../lib/apps_pf.sh
    source "${GCM_LIB_DIR}/apps_pf.sh"
fi
if [[ -z "${_GCM_RECONCILER_LOADED:-}" ]]; then
    # shellcheck source=../lib/reconciler.sh
    source "${GCM_LIB_DIR}/reconciler.sh"
fi
