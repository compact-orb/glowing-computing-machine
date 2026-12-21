# shellcheck shell=bash
# Compatibility facade loading shared core, validation, CLI, curl,
# fingerprint cache, and WireGuard keypair modules.

[[ -n "${_GCM_COMMON_LOADED:-}" ]] && return 0
readonly _GCM_COMMON_LOADED=1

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
if [[ -z "${_GCM_COMMON_CORE_LOADED:-}" ]]; then
    # shellcheck source=../lib/common_core.sh
    source "${GCM_LIB_DIR}/common_core.sh"
fi
if [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]; then
    # shellcheck source=../lib/validate.sh
    source "${GCM_LIB_DIR}/validate.sh"
fi
if [[ -z "${_GCM_CLI_LOADED:-}" ]]; then
    # shellcheck source=../lib/cli.sh
    source "${GCM_LIB_DIR}/cli.sh"
fi
if [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]; then
    # shellcheck source=../lib/curl_helpers.sh
    source "${GCM_LIB_DIR}/curl_helpers.sh"
fi
if [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]; then
    # shellcheck source=../lib/fp_cache.sh
    source "${GCM_LIB_DIR}/fp_cache.sh"
fi
if [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_keys.sh
    source "${GCM_LIB_DIR}/wg_keys.sh"
fi
