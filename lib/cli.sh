# shellcheck shell=bash
# CLI option/flag definition, help formatting, and argument parsing.

[[ -n "${_GCM_CLI_LOADED:-}" ]] && return 0
readonly _GCM_CLI_LOADED=1

if [[ -z "${_GCM_COMMON_CORE_LOADED:-}" ]]; then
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
    # shellcheck source=../lib/common_core.sh
    source "${GCM_LIB_DIR}/common_core.sh"
fi

declare -ga _cli_keys=()
declare -gA _cli_opt_map=()
declare -gA _cli_short_map=()
declare -gA _cli_long_map=()
declare -gA _cli_desc_map=()
declare -gA _cli_req_map=()
declare -gA _cli_def_map=()
declare -gA _cli_flag_map=()
declare -ga CLI_REMAINDER=()
_cli_usage_line=""
_cli_help_footer=""

cli_reset() {
    _cli_keys=()
    _cli_opt_map=()
    _cli_short_map=()
    _cli_long_map=()
    _cli_desc_map=()
    _cli_req_map=()
    _cli_def_map=()
    _cli_flag_map=()
    # shellcheck disable=SC2034
    CLI_REMAINDER=()
    _cli_usage_line=""
    _cli_help_footer=""
}

cli_set_help() {
    _cli_usage_line="${1:-}"
    _cli_help_footer="${2:-}"
}

cli_define_option() {
    local var_name="${1}"
    local switches="${2}"
    local desc="${3}"
    local required="${4:-0}"
    local default="${5:-}"

    _cli_keys+=("${var_name}")
    _cli_desc_map["${var_name}"]="${desc}"
    _cli_req_map["${var_name}"]="${required}"
    _cli_def_map["${var_name}"]="${default}"
    _cli_flag_map["${var_name}"]=0

    local switch
    local -a parts=()
    IFS='|' read -ra parts <<<"${switches}"
    for switch in "${parts[@]}"; do
        _cli_opt_map["${switch}"]="${var_name}"
        if [[ "${switch}" =~ ^-- ]]; then
            _cli_long_map["${var_name}"]="${switch}"
        elif [[ "${switch}" =~ ^-[a-zA-Z0-9]$ ]]; then
            _cli_short_map["${var_name}"]="${switch}"
        fi
    done
}

cli_define_flag() {
    local var_name="${1}"
    local switches="${2}"
    local desc="${3}"
    local default="${4:-0}"

    cli_define_option "${var_name}" "${switches}" "${desc}" 0 "${default}"
    _cli_flag_map["${var_name}"]=1
}

cli_show_help() {
    local usage_hdr="${_cli_usage_line}"
    if [[ -z "${usage_hdr}" ]]; then
        usage_hdr="Usage: ${0##*/} [options]"
    fi
    printf '%s\n\nOptions:\n' "${usage_hdr}"
    local key
    for key in "${_cli_keys[@]}"; do
        local sw_short="${_cli_short_map[${key}]:-}"
        local sw_long="${_cli_long_map[${key}]:-}"
        local sw_comb="${sw_long:-${sw_short}}"
        if [[ -n "${sw_short}" && -n "${sw_long}" ]]; then
            sw_comb="${sw_short}, ${sw_long}"
        fi
        if ((_cli_flag_map[${key}] == 0)); then
            sw_comb="${sw_comb} <val>"
        fi

        local suffix=""
        if ((_cli_flag_map[${key}] == 1)); then
            if [[ -n "${_cli_def_map[${key}]}" &&
                "${_cli_def_map[${key}]}" != "0" ]]; then
                suffix=" (default: ${_cli_def_map[${key}]})"
            fi
        elif ((_cli_req_map[${key}] == 1)); then
            suffix=" (required)"
        elif [[ -n "${_cli_def_map[${key}]}" ]]; then
            suffix=" (default: ${_cli_def_map[${key}]})"
        fi

        printf '  %-24s %s%s\n' "${sw_comb}" \
            "${_cli_desc_map[${key}]}" "${suffix}"
    done
    printf '  %-24s %s\n' "-h, --help" "Show this help message and exit"
    if [[ -n "${_cli_help_footer}" ]]; then
        printf '\n%s\n' "${_cli_help_footer}"
    fi
}

_cli_fail() {
    log_error "$1"
    cli_show_help >&2
    exit 1
}

cli_parse() {
    local _cli_stop_pos=0
    if [[ "${1:-}" == "--stop-on-positional" ]]; then
        _cli_stop_pos=1
        shift
        [[ "${1:-}" == "--" ]] && shift
    fi

    local _cli_key
    for _cli_key in "${_cli_keys[@]}"; do
        printf -v "${_cli_key}" '%s' "${_cli_def_map[${_cli_key}]}"
    done

    local -A _cli_seen=()
    # shellcheck disable=SC2034
    CLI_REMAINDER=()

    while (($# > 0)); do
        local _cli_opt="${1}"
        case "${_cli_opt}" in
        -h | --help)
            cli_show_help
            exit 0
            ;;
        --)
            shift
            # shellcheck disable=SC2034
            CLI_REMAINDER=("$@")
            break
            ;;
        --*=* | -[a-zA-Z0-9]=*)
            local _cli_opt_name="${_cli_opt%%=*}"
            local _cli_var="${_cli_opt_map[${_cli_opt_name}]:-}"
            [[ -n "${_cli_var}" ]] ||
                _cli_fail "Unknown option '${_cli_opt_name}'"
            ((_cli_flag_map[${_cli_var}] == 0)) ||
                _cli_fail "Option '${_cli_opt_name}' takes no value"
            printf -v "${_cli_var}" '%s' "${_cli_opt#*=}"
            _cli_seen["${_cli_var}"]=1
            shift
            ;;
        --* | -[a-zA-Z0-9])
            local _cli_var="${_cli_opt_map[${_cli_opt}]:-}"
            [[ -n "${_cli_var}" ]] || _cli_fail "Unknown option '${_cli_opt}'"
            if ((_cli_flag_map[${_cli_var}] == 1)); then
                printf -v "${_cli_var}" '%s' 1
                _cli_seen["${_cli_var}"]=1
                shift
            else
                (($# >= 2)) ||
                    _cli_fail "Option '${_cli_opt}' requires an argument"
                printf -v "${_cli_var}" '%s' "${2}"
                _cli_seen["${_cli_var}"]=1
                shift 2
            fi
            ;;
        *)
            if ((_cli_stop_pos == 1)); then
                # shellcheck disable=SC2034
                CLI_REMAINDER=("$@")
                break
            fi
            _cli_fail "Unexpected argument '${_cli_opt}'"
            ;;
        esac
    done

    for _cli_key in "${_cli_keys[@]}"; do
        if ((_cli_req_map[${_cli_key}] == 1)) &&
            [[ -z "${_cli_seen[${_cli_key}]:-}" ]]; then
            local _cli_sw="${_cli_long_map[${_cli_key}]:-}"
            _cli_sw="${_cli_sw:-${_cli_short_map[${_cli_key}]:-${_cli_key}}}"
            _cli_fail "Missing required option '${_cli_sw}'"
        fi
    done
}
