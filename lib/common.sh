# shellcheck shell=bash
# Shared helpers for glowing-computing-machine.

[[ -n "${_GCM_COMMON_LOADED:-}" ]] && return 0
readonly _GCM_COMMON_LOADED=1

declare -a _GCM_CLEANUP_STACK=()

# === Logging ===

log_info() {
    local IFS=' '
    printf '[%s] %s\n' "${0##*/}" "${*}"
}

log_warn() {
    local IFS=' '
    printf '[%s] WARNING: %s\n' "${0##*/}" "${*}" >&2
}

log_error() {
    local IFS=' '
    printf '[%s] ERROR: %s\n' "${0##*/}" "${*}" >&2
}

log_debug() {
    if ((${DEBUG:-${GCM_DEBUG:-${GCM_VERBOSE:-0}}} == 0)); then
        return 0
    fi
    local IFS=' '
    printf '[%s] DEBUG: %s\n' "${0##*/}" "${*}" >&2
}

die() {
    log_error "$@"
    exit 1
}

redact_secret() {
    local _rs_val="${1:-}"
    local _rs_outvar="${2:-}"
    local _rs_out
    if [[ -z "${_rs_val}" ]]; then
        _rs_out='<unset>'
    else
        local _rs_len="${#_rs_val}"
        if ((_rs_len <= 8)); then
            printf -v _rs_out '[REDACTED:%d]' "${_rs_len}"
        else
            printf -v _rs_out '%s...[REDACTED:%d]' \
                "${_rs_val:0:4}" "${_rs_len}"
        fi
    fi
    if [[ -n "${_rs_outvar}" ]]; then
        printf -v "${_rs_outvar}" '%s' "${_rs_out}"
    else
        printf '%s' "${_rs_out}"
    fi
}

# === Trap Stack & Temp Workspaces ===

_gcm_run_traps() {
    local rc="$?"
    local idx
    for ((idx = ${#_GCM_CLEANUP_STACK[@]} - 1; idx >= 0; idx--)); do
        eval "${_GCM_CLEANUP_STACK[${idx}]}" || true
    done
    return "${rc}"
}

_gcm_signal_exit() {
    local code="$1"
    exit "${code}"
}

gcm_init_traps() {
    trap '_gcm_run_traps' EXIT
    trap '_gcm_signal_exit 130' INT
    trap '_gcm_signal_exit 143' TERM
}

gcm_push_trap() {
    local cmd="${1:?missing trap command}"
    _GCM_CLEANUP_STACK+=("${cmd}")
}

gcm_pop_trap() {
    local count="${#_GCM_CLEANUP_STACK[@]}"
    if ((count > 0)); then
        unset "_GCM_CLEANUP_STACK[$((count - 1))]"
    fi
}

gcm_mktemp_dir() {
    local base="/dev/shm"
    if [[ ! -d "${base}" || ! -w "${base}" ]]; then
        base="${TMPDIR:-/tmp}"
    fi
    local dir
    dir="$(
        umask 077
        mktemp --directory "${base}/gcm.XXXXXX"
    )"
    local quoted
    printf -v quoted '%q' "${dir}"
    gcm_push_trap "force_remove ${quoted}"
    printf '%s\n' "${dir}"
}

# === File & Directory Helpers ===

create_directory() {
    local dir
    for dir in "$@"; do
        [[ -d "${dir}" ]] && continue
        log_debug "Creating ${dir}"
        mkdir --parents "${dir}"
    done
}

force_remove() {
    log_debug "Force removing ${*}"
    rm --force --recursive "$@"
}

copy_file() {
    log_debug "Copying ${1} to ${2}"
    cp --dereference "${1}" "${2}"
}

install_directory() {
    local mode="${1:?missing mode}"
    shift
    log_debug "Installing directory ${*} (mode ${mode})"
    install --directory --mode="${mode}" "$@"
}

install_file() {
    local mode="${1:?missing mode}"
    local src="${2:?missing source}"
    local dest="${3:?missing destination}"
    log_debug "Installing ${src} to ${dest} (mode ${mode})"
    install --mode="${mode}" "${src}" "${dest}"
}

set_permissions() {
    local mode="${1:?missing mode}"
    shift
    log_debug "Setting permissions ${mode} on ${*}"
    chmod "${mode}" "$@"
}

# === CLI Argument Parsing ===

declare -a _cli_keys=()
declare -A _cli_opt_map=()
declare -A _cli_short_map=()
declare -A _cli_long_map=()
declare -A _cli_desc_map=()
declare -A _cli_req_map=()
declare -A _cli_def_map=()
declare -A _cli_flag_map=()
declare -a CLI_REMAINDER=()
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
            if [[ -z "${_cli_var}" ]]; then
                log_error "Unknown option '${_cli_opt_name}'"
                cli_show_help >&2
                exit 1
            fi
            if ((_cli_flag_map[${_cli_var}] == 1)); then
                log_error "Option '${_cli_opt_name}' takes no value"
                cli_show_help >&2
                exit 1
            fi
            printf -v "${_cli_var}" '%s' "${_cli_opt#*=}"
            _cli_seen["${_cli_var}"]=1
            shift
            ;;
        --* | -[a-zA-Z0-9])
            local _cli_var="${_cli_opt_map[${_cli_opt}]:-}"
            if [[ -z "${_cli_var}" ]]; then
                log_error "Unknown option '${_cli_opt}'"
                cli_show_help >&2
                exit 1
            fi
            if ((_cli_flag_map[${_cli_var}] == 1)); then
                printf -v "${_cli_var}" '%s' 1
                _cli_seen["${_cli_var}"]=1
                shift
            else
                if (($# < 2)); then
                    log_error "Option '${_cli_opt}' requires an argument"
                    cli_show_help >&2
                    exit 1
                fi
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
            log_error "Unexpected argument '${_cli_opt}'"
            cli_show_help >&2
            exit 1
            ;;
        esac
    done

    for _cli_key in "${_cli_keys[@]}"; do
        if ((_cli_req_map[${_cli_key}] == 1)) &&
            [[ -z "${_cli_seen[${_cli_key}]:-}" ]]; then
            local _cli_sw="${_cli_long_map[${_cli_key}]:-}"
            _cli_sw="${_cli_sw:-${_cli_short_map[${_cli_key}]:-${_cli_key}}}"
            log_error "Missing required option '${_cli_sw}'"
            cli_show_help >&2
            exit 1
        fi
    done
}

# === System & File Helpers ===

require_commands() {
    local missing=()
    local -A seen=()
    local cmd
    for cmd in "$@"; do
        if [[ -v seen["${cmd}"] ]]; then
            continue
        fi
        seen["${cmd}"]=1
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            missing+=("${cmd}")
        fi
    done
    if ((${#missing[@]} > 0)); then
        local IFS=' '
        die "Missing required commands: ${missing[*]}"
    fi
}

require_root() {
    if ((EUID != 0)); then
        die "Root privileges (EUID 0) required for this command."
    fi
}

generate_uuid() {
    local _gu_out="${1:-}"
    local _gu_uuid=""
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        IFS= read -r _gu_uuid </proc/sys/kernel/random/uuid
    else
        local _gu_hex
        _gu_hex="$(openssl rand -hex 16)"
        printf -v _gu_uuid '%s-%s-4%s-8%s-%s' \
            "${_gu_hex:0:8}" "${_gu_hex:8:4}" "${_gu_hex:13:3}" \
            "${_gu_hex:17:3}" "${_gu_hex:20:12}"
    fi
    if [[ -n "${_gu_out}" ]]; then
        printf -v "${_gu_out}" '%s' "${_gu_uuid}"
        return 0
    fi
    printf '%s\n' "${_gu_uuid}"
}

strip_ansi() {
    local line=""
    local re=$'\x1b\\[[0-9;?]*[ -/]*[@-~]'
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line//$'\r'/}"
        while [[ "${line}" =~ ${re} ]]; do
            line="${line//"${BASH_REMATCH[0]}"/}"
        done
        printf '%s\n' "${line}"
    done
}

write_file_atomic() {
    local dest="${1:?missing destination}"
    local mode="${2:-0600}"
    local has_content=0 content=""
    if (($# >= 3)); then
        has_content=1
        content="$3"
    fi
    local parent="."
    if [[ "${dest}" == */* ]]; then
        parent="${dest%/*}"
        [[ -n "${parent}" ]] || parent="/"
    fi
    create_directory "${parent}"
    log_debug "Writing ${dest} (mode ${mode})"
    local tmp
    tmp="$(
        umask 077
        mktemp "${dest}.tmp.XXXXXX"
    )"
    if ((has_content == 1)); then
        if ! printf '%s' "${content}" >"${tmp}"; then
            force_remove "${tmp}"
            return 1
        fi
    elif ! cat >"${tmp}"; then
        force_remove "${tmp}"
        return 1
    fi
    if ! set_permissions "${mode}" "${tmp}"; then
        force_remove "${tmp}"
        return 1
    fi
    sync "${tmp}"
    mv --force "${tmp}" "${dest}"
}

write_secret_file() {
    local dest="${1:?missing destination}"
    local mode="${2:?missing mode}"
    local content="${3-}"
    write_file_atomic "${dest}" "${mode}" "${content}"
}

# === Network & Encoding Validation ===

ipv4_to_int() {
    local _v4_ip="${1:-}"
    local _v4_out="${2:-}"
    local _v4_re='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'
    if [[ ! "${_v4_ip}" =~ ${_v4_re} ]]; then
        return 1
    fi
    local _v4_a="${BASH_REMATCH[1]}"
    local _v4_b="${BASH_REMATCH[2]}"
    local _v4_c="${BASH_REMATCH[3]}"
    local _v4_d="${BASH_REMATCH[4]}"
    local _v4_o
    for _v4_o in "${_v4_a}" "${_v4_b}" "${_v4_c}" "${_v4_d}"; do
        if [[ "${_v4_o}" =~ ^0[0-9]+$ ]] || ((_v4_o > 255)); then
            return 1
        fi
    done
    local _v4_val=$(((10#${_v4_a} << 24) | (10#${_v4_b} << 16) | (\
        10#${_v4_c} << 8) | 10#${_v4_d}))
    if [[ -n "${_v4_out}" ]]; then
        printf -v "${_v4_out}" '%u' "${_v4_val}"
    else
        printf '%u\n' "${_v4_val}"
    fi
}

int_to_ipv4() {
    local _iv_val="${1:?missing ipv4 int}"
    local _iv_out="${2:-}"
    if [[ -n "${_iv_out}" ]]; then
        printf -v "${_iv_out}" '%d.%d.%d.%d' \
            $(((_iv_val >> 24) & 255)) \
            $(((_iv_val >> 16) & 255)) \
            $(((_iv_val >> 8) & 255)) \
            $((_iv_val & 255))
        return 0
    fi
    printf '%d.%d.%d.%d\n' \
        $(((_iv_val >> 24) & 255)) \
        $(((_iv_val >> 16) & 255)) \
        $(((_iv_val >> 8) & 255)) \
        $((_iv_val & 255))
}

is_valid_ipv4() {
    local _unused
    ipv4_to_int "${1:-}" _unused
}

is_valid_port() {
    local p="${1:-}"
    [[ "${p}" =~ ^[0-9]+$ ]] && ((10#${p} >= 1 && 10#${p} <= 65535))
}

is_valid_b64_key() {
    local key="${1:-}"
    [[ "${key}" =~ ^[A-Za-z0-9+/]{43}=$ ]]
}

ipv6_expand_bytes() {
    local _v6_addr="${1:-}"
    local _v6_out="${2:-}"
    if [[ -z "${_v6_addr}" || "${_v6_addr}" == *:::* ||
        "${_v6_addr}" == *.* ]]; then
        return 1
    fi
    local _v6_left="" _v6_right=""
    if [[ "${_v6_addr}" == *::* ]]; then
        _v6_left="${_v6_addr%%::*}"
        _v6_right="${_v6_addr#*::}"
        if [[ "${_v6_right}" == *::* ]]; then
            return 1
        fi
    else
        _v6_left="${_v6_addr}"
    fi

    local -a _v6_lp=() _v6_rp=()
    if [[ -n "${_v6_left}" ]]; then
        IFS=':' read -r -a _v6_lp <<<"${_v6_left}"
        if [[ "${_v6_left}" == *: || "${_v6_left}" == :* ]]; then
            return 1
        fi
    fi
    if [[ -n "${_v6_right}" ]]; then
        IFS=':' read -r -a _v6_rp <<<"${_v6_right}"
        if [[ "${_v6_right}" == *: || "${_v6_right}" == :* ]]; then
            return 1
        fi
    fi

    local _v6_tot=$((${#_v6_lp[@]} + ${#_v6_rp[@]}))
    local -a _v6_words=()
    if [[ "${_v6_addr}" == *::* ]]; then
        if ((_v6_tot > 7)); then
            return 1
        fi
        local _v6_zeros=$((8 - _v6_tot))
        local _v6_p _v6_i
        for _v6_p in "${_v6_lp[@]}"; do
            [[ "${_v6_p}" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            _v6_words+=("$((16#${_v6_p}))")
        done
        for ((_v6_i = 0; _v6_i < _v6_zeros; _v6_i++)); do
            _v6_words+=(0)
        done
        for _v6_p in "${_v6_rp[@]}"; do
            [[ "${_v6_p}" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            _v6_words+=("$((16#${_v6_p}))")
        done
    else
        if ((_v6_tot != 8)); then
            return 1
        fi
        local _v6_p
        for _v6_p in "${_v6_lp[@]}"; do
            [[ "${_v6_p}" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            _v6_words+=("$((16#${_v6_p}))")
        done
    fi

    local -a _v6_bytes=()
    local _v6_w
    for _v6_w in "${_v6_words[@]}"; do
        _v6_bytes+=($(((_v6_w >> 8) & 255)) $((_v6_w & 255)))
    done
    local IFS=' '
    if [[ -n "${_v6_out}" ]]; then
        printf -v "${_v6_out}" '%s' "${_v6_bytes[*]}"
    else
        printf '%s\n' "${_v6_bytes[*]}"
    fi
}

is_valid_cidr() {
    local cidr="${1:-}"
    if [[ "${cidr}" != */* ]]; then
        return 1
    fi
    local addr="${cidr%/*}"
    local prefix="${cidr#*/}"
    if [[ ! "${prefix}" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    if [[ "${addr}" == *:* ]]; then
        ((10#${prefix} >= 0 && 10#${prefix} <= 128)) || return 1
        local _unused
        ipv6_expand_bytes "${addr}" _unused
        return $?
    fi
    ((10#${prefix} >= 0 && 10#${prefix} <= 32)) || return 1
    is_valid_ipv4 "${addr}"
}

with_flock() {
    local lock_file="${1:?missing lock path}"
    shift
    if ((${GCM_DRY_RUN:-0} == 1)); then
        "$@"
        return $?
    fi
    if [[ "${lock_file}" == */* ]]; then
        local lock_dir="${lock_file%/*}"
        create_directory "${lock_dir:-/}"
    fi
    local lock_fd
    exec {lock_fd}>"${lock_file}"
    flock "${lock_fd}"
    local rc=0
    "$@" || rc=$?
    flock -u "${lock_fd}" || true
    eval "exec ${lock_fd}>&-"
    return "${rc}"
}
