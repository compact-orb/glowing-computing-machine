# shellcheck shell=bash
# Compatibility facade loading per-app port-forward state, nftables,
# lifecycle, and operations modules.

[[ -n "${_GCM_APPS_PF_LOADED:-}" ]] && return 0
readonly _GCM_APPS_PF_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_apps_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_apps_self%/*}"
    unset _gcm_apps_self
fi
# shellcheck source=../lib/apps_state.sh
source "${GCM_LIB_DIR}/apps_state.sh"
# shellcheck source=../lib/apps_nft.sh
source "${GCM_LIB_DIR}/apps_nft.sh"
# shellcheck source=../lib/apps_lifecycle.sh
source "${GCM_LIB_DIR}/apps_lifecycle.sh"
# shellcheck source=../lib/apps_ops.sh
source "${GCM_LIB_DIR}/apps_ops.sh"
