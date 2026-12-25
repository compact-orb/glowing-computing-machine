# shellcheck shell=bash
# Compatibility facade loading shared core, validation, CLI, curl,
# fingerprint cache, and WireGuard keypair modules.

[[ -n "${_GCM_COMMON_LOADED:-}" ]] && return 0
readonly _GCM_COMMON_LOADED=1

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
