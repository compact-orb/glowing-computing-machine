# shellcheck shell=bash
# Shared curl transport argument and --config formatting helpers.

[[ -n "${_GCM_CURL_HELPERS_LOADED:-}" ]] && return 0
readonly _GCM_CURL_HELPERS_LOADED=1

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

curl_config_escape() {
    local _ce_val="${1-}"
    local _ce_outvar="${2:-}"
    if [[ "${_ce_val}" == *$'\n'* || "${_ce_val}" == *$'\r'* ]]; then
        die "Refusing control characters in curl config value."
    fi
    _ce_val="${_ce_val//\\/\\\\}"
    _ce_val="${_ce_val//\"/\\\"}"
    if [[ -n "${_ce_outvar}" ]]; then
        printf -v "${_ce_outvar}" '%s' "${_ce_val}"
    else
        printf '%s' "${_ce_val}"
    fi
}

curl_tls_args() {
    local _ct_url="${1-}"
    local -n _ct_args="$2"
    local _ct_loopback_re='^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/|$)'
    if [[ ! "${_ct_url}" =~ ${_ct_loopback_re} ]]; then
        _ct_args+=(--proto "=https" --tlsv1.3)
    fi
}

curl_common_args() {
    local -n _cca_args="$1"
    local _cca_url="${2:-}"
    if [[ -n "${_cca_url}" ]]; then
        curl_tls_args "${_cca_url}" _cca_args
    fi
    local _cca_ipv4="${GCM_CURL_FORCE_IPV4:-${WS_CURL_FORCE_IPV4:-0}}"
    if [[ "${_cca_ipv4}" == "1" ]]; then
        _cca_args+=(--ipv4)
    fi
    local _cca_ca="${GCM_CURL_CA_FILE:-${WS_CURL_CA_FILE:-}}"
    if [[ -n "${_cca_ca}" ]]; then
        if [[ -d "${_cca_ca}" ]]; then
            _cca_args+=(--capath "${_cca_ca}")
        else
            _cca_args+=(--cacert "${_cca_ca}")
        fi
    elif gcm_is_android; then
        local _cca_bundle=""
        _cca_bundle="$(gcm_ca_bundle)"
        if [[ -n "${_cca_bundle}" ]]; then
            _cca_args+=(--cacert "${_cca_bundle}")
        elif [[ -d /apex/com.android.conscrypt/cacerts ]]; then
            _cca_args+=(--capath /apex/com.android.conscrypt/cacerts)
        else
            _cca_args+=(--capath /system/etc/security/cacerts)
        fi
    fi
    local _cca_iface="${GCM_CURL_INTERFACE:-${WS_CURL_INTERFACE:-}}"
    if [[ -n "${_cca_iface}" ]]; then
        _cca_args+=(--interface "${_cca_iface}")
    fi
    local _cca_resolve="${GCM_CURL_RESOLVE:-${WS_CURL_RESOLVE:-}}"
    if [[ -n "${_cca_resolve}" ]]; then
        _cca_args+=(--resolve "${_cca_resolve}")
    fi
}

curl_append_config_entry() {
    local -n _cac_lines="$1"
    local _cac_kind="${2:?missing curl config key}"
    local _cac_val="${3-}"
    local _cac_esc=""
    curl_config_escape "${_cac_val}" _cac_esc
    case "${_cac_kind}" in
    url | header | data-urlencode)
        _cac_lines+=("${_cac_kind} = \"${_cac_esc}\"")
        ;;
    *)
        die "Unsupported curl config key '${_cac_kind}'."
        ;;
    esac
}
