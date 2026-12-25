# shellcheck shell=bash
# Compatibility facade loading P2P sync, API, and CLI lifecycle modules.

[[ -n "${_GCM_P2P_CONTROL_LOADED:-}" ]] && return 0
readonly _GCM_P2P_CONTROL_LOADED=1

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
