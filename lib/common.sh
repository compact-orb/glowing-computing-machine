# shellcheck shell=bash
# Compatibility facade loading shared core, validation, CLI, curl,
# fingerprint cache, and WireGuard keypair modules.

[[ -n "${_GCM_COMMON_LOADED:-}" ]] && return 0
readonly _GCM_COMMON_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_common_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_common_self%/*}"
    unset _gcm_common_self
fi
# shellcheck source=../lib/common_core.sh
source "${GCM_LIB_DIR}/common_core.sh"
# shellcheck source=../lib/validate.sh
source "${GCM_LIB_DIR}/validate.sh"
# shellcheck source=../lib/cli.sh
source "${GCM_LIB_DIR}/cli.sh"
# shellcheck source=../lib/curl_helpers.sh
source "${GCM_LIB_DIR}/curl_helpers.sh"
# shellcheck source=../lib/fp_cache.sh
source "${GCM_LIB_DIR}/fp_cache.sh"
# shellcheck source=../lib/wg_keys.sh
source "${GCM_LIB_DIR}/wg_keys.sh"
