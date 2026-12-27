# shellcheck shell=bash
# WireGuard keypair generation, staging, and atomic commit helpers.

[[ -n "${_GCM_WG_KEYS_LOADED:-}" ]] && return 0
readonly _GCM_WG_KEYS_LOADED=1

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
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi

ensure_wg_keypair() {
    local priv_path="${1:?missing private key path}"
    local pub_path="${2:?missing public key path}"
    local pub_mode="${3:-0644}"
    if [[ ! -r "${priv_path}" ]]; then
        local priv pub
        priv="$(wg_exec wg genkey)"
        pub="$(printf '%s' "${priv}" | wg_exec wg pubkey)"
        write_secret_file "${priv_path}" "0600" "${priv}"$'\n'
        write_secret_file "${pub_path}" "${pub_mode}" "${pub}"$'\n'
    elif [[ ! -r "${pub_path}" ]]; then
        local pub
        pub="$(wg_exec wg pubkey <"${priv_path}")"
        write_secret_file "${pub_path}" "${pub_mode}" "${pub}"$'\n'
    fi
}

stage_wg_keypair() {
    local _swk_priv="${1:?missing private key path}"
    local _swk_pub="${2:?missing public key path}"
    local _swk_stage="${3:?missing stage dir}"
    local _swk_pub_mode="${4:-0644}"
    local _swk_outvar="${5:-}"
    local _swk_priv_stage="${_swk_stage}/${_swk_priv##*/}"
    local _swk_pub_stage="${_swk_stage}/${_swk_pub##*/}"
    local _swk_val=""

    create_directory "${_swk_stage}"
    if [[ ! -r "${_swk_priv}" ]]; then
        ensure_wg_keypair "${_swk_priv_stage}" "${_swk_pub_stage}" \
            "${_swk_pub_mode}"
        _swk_val="$(<"${_swk_pub_stage}")"
    elif [[ ! -r "${_swk_pub}" ]]; then
        _swk_val="$(wg_exec wg pubkey <"${_swk_priv}")"
        write_secret_file "${_swk_pub_stage}" "${_swk_pub_mode}" \
            "${_swk_val}"$'\n'
    else
        _swk_val="$(<"${_swk_pub}")"
    fi
    if [[ -n "${_swk_outvar}" ]]; then
        printf -v "${_swk_outvar}" '%s' "${_swk_val}"
    else
        printf '%s\n' "${_swk_val}"
    fi
}

commit_wg_keypair() {
    local priv_path="${1:?missing private key path}"
    local pub_path="${2:?missing public key path}"
    local stage_dir="${3:?missing stage dir}"
    local pub_mode="${4:-0644}"
    local priv_stage="${stage_dir}/${priv_path##*/}"
    local pub_stage="${stage_dir}/${pub_path##*/}"

    if [[ -r "${priv_stage}" ]]; then
        write_file_atomic "${priv_path}" "0600" <"${priv_stage}"
    fi
    if [[ -r "${pub_stage}" ]]; then
        write_file_atomic "${pub_path}" "${pub_mode}" <"${pub_stage}"
    fi
}
