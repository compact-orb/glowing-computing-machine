# shellcheck shell=bash
# Compatibility facade loading P2P sync, API, and CLI lifecycle modules.

[[ -n "${_GCM_P2P_CONTROL_LOADED:-}" ]] && return 0
readonly _GCM_P2P_CONTROL_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="${BASH_SOURCE[0]}"
    if [[ "${_gcm_self}" == /*/* && ! -L "${_gcm_self}" &&
        "${_gcm_self}" != */../* && "${_gcm_self}" != */.. &&
        "${_gcm_self}" != */./* && "${_gcm_self}" != */. &&
        ! -L "${_gcm_self%/*}" ]]; then
        GCM_LIB_DIR="${_gcm_self%/*}"
    else
        _gcm_self="$(realpath "${_gcm_self}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
    fi
    unset _gcm_self
fi
if [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_sync.sh
    source "${GCM_LIB_DIR}/p2p_sync.sh"
fi
if [[ -z "${_GCM_P2P_API_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_api.sh
    source "${GCM_LIB_DIR}/p2p_api.sh"
fi
if [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_lifecycle.sh
    source "${GCM_LIB_DIR}/p2p_lifecycle.sh"
fi
