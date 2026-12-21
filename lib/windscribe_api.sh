# shellcheck shell=bash
# Compatibility facade loading Windscribe HTTP transport, HashedCIDR,
# inventory, AmneziaWG preset, and interactive auth modules.

[[ -n "${_GCM_WS_API_LOADED:-}" ]] && return 0
readonly _GCM_WS_API_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_self%/*}"
    unset _gcm_self
fi
# shellcheck source=../lib/ws_http.sh
source "${GCM_LIB_DIR}/ws_http.sh"
# shellcheck source=../lib/ws_cidr.sh
source "${GCM_LIB_DIR}/ws_cidr.sh"
# shellcheck source=../lib/ws_inventory.sh
source "${GCM_LIB_DIR}/ws_inventory.sh"
# shellcheck source=../lib/ws_awg.sh
source "${GCM_LIB_DIR}/ws_awg.sh"
# shellcheck source=../lib/ws_auth.sh
source "${GCM_LIB_DIR}/ws_auth.sh"
