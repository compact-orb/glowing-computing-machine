# shellcheck shell=bash
# Compatibility facade loading per-app port-forward state, nftables,
# lifecycle, and operations modules.

[[ -n "${_GCM_APPS_PF_LOADED:-}" ]] && return 0
readonly _GCM_APPS_PF_LOADED=1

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
