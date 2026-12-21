# shellcheck shell=bash
# Compatibility facade loading per-app port-forward state, nftables,
# lifecycle, and operations modules.

[[ -n "${_GCM_APPS_PF_LOADED:-}" ]] && return 0
readonly _GCM_APPS_PF_LOADED=1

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
if [[ -z "${_GCM_APPS_STATE_LOADED:-}" ]]; then
    # shellcheck source=../lib/apps_state.sh
    source "${GCM_LIB_DIR}/apps_state.sh"
fi
if [[ -z "${_GCM_APPS_NFT_LOADED:-}" ]]; then
    # shellcheck source=../lib/apps_nft.sh
    source "${GCM_LIB_DIR}/apps_nft.sh"
fi
if [[ -z "${_GCM_APPS_LIFECYCLE_LOADED:-}" ]]; then
    # shellcheck source=../lib/apps_lifecycle.sh
    source "${GCM_LIB_DIR}/apps_lifecycle.sh"
fi
if [[ -z "${_GCM_APPS_OPS_LOADED:-}" ]]; then
    # shellcheck source=../lib/apps_ops.sh
    source "${GCM_LIB_DIR}/apps_ops.sh"
fi
