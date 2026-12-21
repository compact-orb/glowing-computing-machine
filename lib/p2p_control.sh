# shellcheck shell=bash
# Compatibility facade loading P2P sync, API, and CLI lifecycle modules.

[[ -n "${_GCM_P2P_CONTROL_LOADED:-}" ]] && return 0
readonly _GCM_P2P_CONTROL_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_p2pc_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_p2pc_self%/*}"
    unset _gcm_p2pc_self
fi
# shellcheck source=../lib/p2p_sync.sh
source "${GCM_LIB_DIR}/p2p_sync.sh"
# shellcheck source=../lib/p2p_api.sh
source "${GCM_LIB_DIR}/p2p_api.sh"
# shellcheck source=../lib/p2p_lifecycle.sh
source "${GCM_LIB_DIR}/p2p_lifecycle.sh"
