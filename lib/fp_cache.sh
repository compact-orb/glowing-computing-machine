# shellcheck shell=bash
# SHA-256 input fingerprint cache helpers for delta reconciliation.

[[ -n "${_GCM_FP_CACHE_LOADED:-}" ]] && return 0
readonly _GCM_FP_CACHE_LOADED=1

if [[ -z "${_GCM_COMMON_CORE_LOADED:-}" ]]; then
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
    # shellcheck source=../lib/common_core.sh
    source "${GCM_LIB_DIR}/common_core.sh"
fi

gcm_fp_hash() {
    local _digest
    _digest="$(printf '%s\0' "$@" | openssl dgst -sha256 -r)" || return 1
    printf '%s\n' "${_digest%% *}"
}

gcm_fp_path() {
    local name="${1:?missing fingerprint name}"
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    printf '%s/fp_%s\n' "${run_dir}" "${name}"
}

gcm_fp_matches() {
    local name="${1:?missing fingerprint name}"
    local want="${2:?missing fingerprint}"
    ((${GCM_FORCE_REFRESH:-0} == 1)) && return 1
    local path cur=""
    path="$(gcm_fp_path "${name}")"
    [[ -r "${path}" ]] || return 1
    cur="$(<"${path}")"
    cur="${cur//[$'\n\r ']/}"
    [[ -n "${cur}" && "${cur}" == "${want}" ]]
}

gcm_fp_write() {
    local name="${1:?missing fingerprint name}"
    local fp="${2:?missing fingerprint}"
    local path
    path="$(gcm_fp_path "${name}")"
    write_file_atomic "${path}" "0600" "${fp}"$'\n'
}

gcm_fp_clear() {
    local name path
    for name in "$@"; do
        path="$(gcm_fp_path "${name}")"
        force_remove "${path}"
    done
}
