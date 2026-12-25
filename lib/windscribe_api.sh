# shellcheck shell=bash
# Compatibility facade loading Windscribe HTTP transport, HashedCIDR,
# inventory, AmneziaWG preset, and interactive auth modules.

[[ -n "${_GCM_WINDSCRIBE_API_LOADED:-}" ]] && return 0
readonly _GCM_WINDSCRIBE_API_LOADED=1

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
if [[ -z "${_GCM_WS_HTTP_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_http.sh
    source "${GCM_LIB_DIR}/ws_http.sh"
fi
if [[ -z "${_GCM_WS_CIDR_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_cidr.sh
    source "${GCM_LIB_DIR}/ws_cidr.sh"
fi
if [[ -z "${_GCM_WS_INVENTORY_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_inventory.sh
    source "${GCM_LIB_DIR}/ws_inventory.sh"
fi
if [[ -z "${_GCM_WS_AWG_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_awg.sh
    source "${GCM_LIB_DIR}/ws_awg.sh"
fi
if [[ -z "${_GCM_WS_AUTH_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_auth.sh
    source "${GCM_LIB_DIR}/ws_auth.sh"
fi
