# shellcheck shell=bash
# Shared helpers for glowing-computing-machine.

[[ -n "${_GCM_COMMON_LOADED:-}" ]] && return 0
readonly _GCM_COMMON_LOADED=1

declare -a _GCM_TRAP_ORDER=()
declare -gA _GCM_TRAP_CMDS=()
declare -gA _GCM_TRAP_IDX=()
declare -gA _GCM_HELD_LOCKS=()
_GCM_TRAP_SEQ=0
_GCM_TRAP_OWNER_PID=""
: "${GCM_RUN_DIR:=/run/gcm}"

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
    local dbg="${GCM_VERBOSE:-${GCM_DEBUG:-${DEBUG:-0}}}"
    if [[ "${dbg}" != "1" ]]; then
        return 0
    fi
    local IFS=' '
    printf '[%s] DEBUG: %s\n' "${0##*/}" "${*}" >&2
}

die() {
    log_error "$@"
    exit 1
}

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
        _cca_args+=(--cacert "${_cca_ca}")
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

# === Trap Stack & Temp Workspaces ===

_gcm_run_traps() {
    local rc="$?"
    if [[ -n "${_GCM_TRAP_OWNER_PID}" &&
        "${_GCM_TRAP_OWNER_PID}" != "${BASHPID}" ]]; then
        return "${rc}"
    fi
    local -a idxs=("${!_GCM_TRAP_ORDER[@]}")
    local pos idx handle cmd
    for ((pos = ${#idxs[@]} - 1; pos >= 0; pos--)); do
        idx="${idxs[${pos}]}"
        handle="${_GCM_TRAP_ORDER[${idx}]}"
        cmd="${_GCM_TRAP_CMDS[${handle}]-}"
        unset "_GCM_TRAP_ORDER[${idx}]"
        unset "_GCM_TRAP_CMDS[${handle}]"
        unset "_GCM_TRAP_IDX[${handle}]"
        [[ -n "${cmd}" ]] || continue
        eval "${cmd}" || true
    done
    return "${rc}"
}

_gcm_signal_exit() {
    local code="$1"
    exit "${code}"
}

gcm_init_traps() {
    _GCM_TRAP_ORDER=()
    _GCM_TRAP_CMDS=()
    _GCM_TRAP_IDX=()
    _GCM_TRAP_SEQ=0
    _GCM_TRAP_OWNER_PID="${BASHPID}"
    trap '_gcm_run_traps' EXIT
    trap '_gcm_signal_exit 130' INT
    trap '_gcm_signal_exit 143' TERM
}

gcm_push_trap() {
    local _gt_cmd="${1:?missing trap command}"
    local _gt_out="${2:-}"
    _GCM_TRAP_SEQ=$((_GCM_TRAP_SEQ + 1))
    local _gt_owner="${_GCM_TRAP_OWNER_PID:-${BASHPID}}"
    local _gt_handle="t_${_gt_owner}_${_GCM_TRAP_SEQ}"
    _GCM_TRAP_ORDER["${_GCM_TRAP_SEQ}"]="${_gt_handle}"
    _GCM_TRAP_CMDS["${_gt_handle}"]="${_gt_cmd}"
    _GCM_TRAP_IDX["${_gt_handle}"]="${_GCM_TRAP_SEQ}"
    if [[ -n "${_gt_out}" ]]; then
        printf -v "${_gt_out}" '%s' "${_gt_handle}"
    fi
}

gcm_disarm_trap() {
    local _gd_handle="${1:-}"
    local _gd_owner="${_GCM_TRAP_OWNER_PID:-${BASHPID}}"
    if [[ ! "${_gd_handle}" =~ ^t_([0-9]+)_([1-9][0-9]*)$ ]] ||
        [[ "${BASH_REMATCH[1]}" != "${_gd_owner}" ]] ||
        ((10#${BASH_REMATCH[2]} > _GCM_TRAP_SEQ)); then
        local _gd_label="<empty>"
        if [[ -n "${_gd_handle}" ]]; then
            _gd_label="$(sanitize_log_value "${_gd_handle}" 64)"
        fi
        log_warn "gcm_disarm_trap: unknown or empty trap handle '${_gd_label}'."
        if ((${GCM_STRICT_TRAPS:-0} == 1)); then
            return 1
        fi
        return 0
    fi
    if [[ -n "${_GCM_TRAP_CMDS[${_gd_handle}]+x}" ]]; then
        local _gd_idx="${_GCM_TRAP_IDX[${_gd_handle}]}"
        unset "_GCM_TRAP_CMDS[${_gd_handle}]"
        unset "_GCM_TRAP_IDX[${_gd_handle}]"
        unset "_GCM_TRAP_ORDER[${_gd_idx}]"
    fi
    return 0
}

# Bash defers TERM/INT traps while a foreground external command (such as
# sleep) is running, whereas `wait` interrupts immediately on signals. Run
# sleep in the background with a cleanup trap so loops exit promptly.
gcm_interruptible_sleep() {
    local _is_dur="${1:?missing sleep duration}"
    local _is_pid="" _is_trap="" _is_rc=0
    sleep -- "${_is_dur}" &
    _is_pid="$!"
    [[ "${_is_pid}" =~ ^[0-9]+$ ]] || die "Invalid sleep PID '${_is_pid}'."
    local _is_cleanup="kill ${_is_pid} 2>/dev/null || true; "
    _is_cleanup+="wait ${_is_pid} 2>/dev/null || true"
    gcm_push_trap "${_is_cleanup}" _is_trap
    wait "${_is_pid}" || _is_rc=$?
    if ((_is_rc != 0)); then
        kill "${_is_pid}" 2>/dev/null || true
        wait "${_is_pid}" 2>/dev/null || true
    fi
    gcm_disarm_trap "${_is_trap}"
    return "${_is_rc}"
}

gcm_run_rollback_step() {
    local step="${1:?missing rollback step name}"
    shift
    (($# > 0)) || return 0
    local tmp_base="${TMPDIR:-/tmp}"
    if [[ "${tmp_base}" != /* || ! -d "${tmp_base}" ||
        ! -w "${tmp_base}" ]]; then
        tmp_base="/tmp"
    fi
    local err_file="" rc=0 err_raw="" err_msg=""
    err_file="$(
        umask 077
        mktemp "${tmp_base}/gcm.rb.XXXXXX" 2>/dev/null || true
    )"
    if [[ -n "${err_file}" ]]; then
        "$@" 2>"${err_file}" || rc=$?
        if ((rc != 0)); then
            err_raw="$(head --bytes=512 "${err_file}" 2>/dev/null || true)"
        fi
        rm --force -- "${err_file}" 2>/dev/null || true
    else
        "$@" 2>/dev/null || rc=$?
    fi
    if ((rc != 0)); then
        err_msg="$(sanitize_log_value "${err_raw}" 200)"
        if [[ -n "${err_msg}" ]]; then
            log_warn "Rollback step '${step}' failed (exit ${rc}): ${err_msg}"
        else
            log_warn "Rollback step '${step}' failed (exit ${rc})."
        fi
    fi
    return 0
}

gcm_mktemp_dir() {
    local _mk_out="${1:-}"
    local _mk_trap_out="${2:-}"
    local _mk_base="${TMPDIR:-/tmp}"
    if [[ "${_mk_base}" != /* || ! -d "${_mk_base}" ||
        ! -w "${_mk_base}" ]]; then
        _mk_base="/tmp"
    fi
    local _mk_dir
    _mk_dir="$(
        umask 077
        mktemp --directory "${_mk_base}/gcm.XXXXXX"
    )"
    local _mk_quoted _mk_handle=""
    printf -v _mk_quoted '%q' "${_mk_dir}"
    gcm_push_trap "force_remove ${_mk_quoted}" _mk_handle
    if [[ -n "${_mk_trap_out}" ]]; then
        printf -v "${_mk_trap_out}" '%s' "${_mk_handle}"
    fi
    if [[ -n "${_mk_out}" ]]; then
        printf -v "${_mk_out}" '%s' "${_mk_dir}"
    else
        printf '%s\n' "${_mk_dir}"
    fi
}

gcm_cleanup_tmp() {
    local _ct_path="${1:-}"
    local _ct_trap="${2:-}"
    if [[ -n "${_ct_path}" ]]; then
        force_remove "${_ct_path}"
    fi
    if [[ -n "${_ct_trap}" ]]; then
        gcm_disarm_trap "${_ct_trap}"
    fi
}

# === File & Directory Helpers ===

create_directory() {
    local dir
    for dir in "$@"; do
        [[ -d "${dir}" ]] && continue
        log_debug "Creating ${dir}"
        mkdir --parents -- "${dir}"
    done
}

force_remove() {
    log_debug "Force removing ${*}"
    rm --force --recursive -- "$@"
}

copy_file() {
    log_debug "Copying ${1} to ${2}"
    cp --dereference -- "${1}" "${2}"
}

install_directory() {
    local mode="${1:?missing mode}"
    shift
    log_debug "Installing directory ${*} (mode ${mode})"
    install --directory --mode="${mode}" -- "$@"
}

set_permissions() {
    local mode="${1:?missing mode}"
    shift
    log_debug "Setting permissions ${mode} on ${*}"
    chmod "${mode}" -- "$@"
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

# === System & Utility Helpers ===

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
        die "Missing required commands: ${missing[*]};" \
            "install the corresponding packages and retry."
    fi
}

require_root() {
    if ((EUID != 0)); then
        die "Root privileges (EUID 0) required; re-run with sudo or as root."
    fi
}

generate_uuid() {
    local _gu_out="${1:-}"
    local _gu_hex _gu_uuid=""
    _gu_hex="$(openssl rand -hex 16)" ||
        die "Unable to generate UUID via openssl"
    printf -v _gu_uuid '%s-%s-4%s-8%s-%s' \
        "${_gu_hex:0:8}" "${_gu_hex:8:4}" "${_gu_hex:13:3}" \
        "${_gu_hex:17:3}" "${_gu_hex:20:12}"
    if [[ -n "${_gu_out}" ]]; then
        printf -v "${_gu_out}" '%s' "${_gu_uuid}"
        return 0
    fi
    printf '%s\n' "${_gu_uuid}"
}

# shellcheck disable=SC2120
strip_ansi() {
    # Strip 7-bit/8-bit OSC, DCS/SOS/PM/APC, CSI, and 2-byte/nF ESC sequences,
    # then drop remaining C0 (except \t and \n) and DEL. Without --utf8, also
    # drop C1 and non-ASCII bytes.
    local keep_utf8=0
    if [[ "${1:-}" == "--utf8" ]]; then
        keep_utf8=1
    fi
    LC_ALL=C tr -d '\000' | LC_ALL=C awk -v keep_utf8="${keep_utf8}" '
        BEGIN {
            osc = "(\033\\]|\235|\302\235)" \
                "([^\007\033\234]|\033+[^\\\\\007\033\234])*" \
                "(\033*\007|\033+\\\\|\033*\302?\234|\033*$)"
            str = "(\033[PX^_]|\302?[\220\230\236\237])" \
                "([^\033\234]|\033+[^\\\\\033\234])*" \
                "(\033+\\\\|\033*\302?\234|\033*$)"
            csi = "(\033\\[|\302?\233)[0-?]*[ -/]*[@-~]"
            esc = "\033[ -/]*[0-~]"
            seq = osc "|" str "|" csi "|" esc
        }
        {
            gsub(seq, "")
            if (keep_utf8) {
                gsub(/\302[\200-\237]/, "")
                gsub(/[\001-\010\013-\037\177]/, "")
            } else {
                gsub(/[\001-\010\013-\037\177-\377]/, "")
            }
            print
        }
    '
}

sanitize_log_value() {
    local _slv_val="${1-}"
    local _slv_max="${2:-128}"
    if [[ -z "${_slv_val}" ]]; then
        printf '%s' '<empty>'
        return 0
    fi
    local LC_ALL=C
    local _slv_re='^[!-~]+( [!-~]+)*$'
    if ((${#_slv_val} <= 2048)) && [[ "${_slv_val}" =~ ${_slv_re} ]]; then
        if ((${#_slv_val} > _slv_max)); then
            printf '%s...' "${_slv_val:0:_slv_max}"
        else
            printf '%s' "${_slv_val}"
        fi
        return 0
    fi
    local _slv_clean
    _slv_clean="$(
        printf '%s' "${_slv_val:0:2048}" |
            strip_ansi |
            LC_ALL=C tr '\n\t' '  ' |
            LC_ALL=C tr -s ' '
    )"
    _slv_clean="${_slv_clean# }"
    _slv_clean="${_slv_clean% }"
    if [[ -z "${_slv_clean}" ]]; then
        printf '%s' '<redacted>'
        return 0
    fi
    if ((${#_slv_clean} > _slv_max)); then
        _slv_clean="${_slv_clean:0:_slv_max}..."
    fi
    printf '%s' "${_slv_clean}"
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
    local tmp _wf_q _wf_trap=""
    tmp="$(
        umask 077
        mktemp "${dest}.tmp.XXXXXX"
    )"
    printf -v _wf_q '%q' "${tmp}"
    gcm_push_trap "force_remove ${_wf_q}" _wf_trap
    if ((has_content == 1)); then
        if ! printf '%s' "${content}" >"${tmp}"; then
            gcm_cleanup_tmp "${tmp}" "${_wf_trap}"
            return 1
        fi
    elif ! cat >"${tmp}"; then
        gcm_cleanup_tmp "${tmp}" "${_wf_trap}"
        return 1
    fi
    if ! set_permissions "${mode}" "${tmp}"; then
        gcm_cleanup_tmp "${tmp}" "${_wf_trap}"
        return 1
    fi
    local resolved_parent
    resolved_parent="$(
        realpath "${parent}" 2>/dev/null || printf '%s' "${parent}"
    )"
    if [[ "${resolved_parent}" != "/run" &&
        "${resolved_parent}" != /run/* ]]; then
        sync -- "${tmp}"
    fi
    mv --force -- "${tmp}" "${dest}"
    gcm_disarm_trap "${_wf_trap}"
}

write_secret_file() {
    local dest="${1:?missing destination}"
    local mode="${2:?missing mode}"
    local content="${3-}"
    write_file_atomic "${dest}" "${mode}" "${content}"
}

_gcm_fp_hash() {
    local _digest
    _digest="$(printf '%s\0' "$@" | openssl dgst -sha256 -r)"
    printf '%s\n' "${_digest%% *}"
}

_gcm_fp_path() {
    local name="${1:?missing fingerprint name}"
    printf '%s/fp_%s\n' "${GCM_RUN_DIR:-/run/gcm}" "${name}"
}

_gcm_fp_matches() {
    local name="${1:?missing fingerprint name}"
    local want="${2:?missing fingerprint}"
    ((${GCM_FORCE_REFRESH:-0} == 1)) && return 1
    local path cur=""
    path="$(_gcm_fp_path "${name}")"
    [[ -r "${path}" ]] || return 1
    cur="$(<"${path}")"
    cur="${cur//[$'\n\r ']/}"
    [[ -n "${cur}" && "${cur}" == "${want}" ]]
}

_gcm_fp_write() {
    local name="${1:?missing fingerprint name}"
    local fp="${2:?missing fingerprint}"
    local path
    path="$(_gcm_fp_path "${name}")"
    write_file_atomic "${path}" "0600" "${fp}"$'\n'
}

_gcm_fp_clear() {
    local -a names=("$@")
    if ((${#names[@]} == 0)); then
        names=(wg_peers dns_guard dns_apply apps_nft)
    fi
    local name path
    for name in "${names[@]}"; do
        path="$(_gcm_fp_path "${name}")"
        force_remove "${path}"
    done
}

ensure_wg_keypair() {
    local priv_path="${1:?missing private key path}"
    local pub_path="${2:?missing public key path}"
    local pub_mode="${3:-0644}"
    if [[ ! -r "${priv_path}" ]]; then
        local priv pub
        priv="$(wg genkey)"
        pub="$(printf '%s' "${priv}" | wg pubkey)"
        write_secret_file "${priv_path}" "0600" "${priv}"$'\n'
        write_secret_file "${pub_path}" "${pub_mode}" "${pub}"$'\n'
    elif [[ ! -r "${pub_path}" ]]; then
        local pub
        pub="$(wg pubkey <"${priv_path}")"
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
        _swk_val="$(wg pubkey <"${_swk_priv}")"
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
    local _iv_str
    printf -v _iv_str '%d.%d.%d.%d' \
        $(((_iv_val >> 24) & 255)) \
        $(((_iv_val >> 16) & 255)) \
        $(((_iv_val >> 8) & 255)) \
        $((_iv_val & 255))
    if [[ -n "${_iv_out}" ]]; then
        printf -v "${_iv_out}" '%s' "${_iv_str}"
    else
        printf '%s\n' "${_iv_str}"
    fi
}

ipv4_host_mask() {
    local _hm_prefix="${1:?missing prefix}"
    local _hm_out="${2:-}"
    local _hm_bits=$((32 - 10#${_hm_prefix}))
    local _hm_val
    if ((_hm_bits == 32)); then
        _hm_val=4294967295
    else
        _hm_val=$(((1 << _hm_bits) - 1))
    fi
    if [[ -n "${_hm_out}" ]]; then
        printf -v "${_hm_out}" '%u' "${_hm_val}"
    else
        printf '%u\n' "${_hm_val}"
    fi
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

is_valid_ws_token() {
    local tok="${1:-}"
    [[ -n "${tok}" && "${tok}" =~ ^[A-Za-z0-9:._~+/=-]+$ ]]
}

is_printable_single_line_ascii() {
    local val="${1-}"
    local max_len="${2:-4096}"
    local LC_ALL=C
    local re='^[ -~]+$'
    [[ -n "${val}" && "${val}" =~ ${re} ]] && ((${#val} <= max_len))
}

is_valid_hostname_label() {
    local lbl="${1:-}"
    [[ "${lbl}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]
}

is_valid_dns_domain() {
    local dom="${1:-}"
    local lbl_re='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    ((${#dom} >= 1 && ${#dom} <= 253)) &&
        [[ "${dom}" =~ ^${lbl_re}(\.${lbl_re})*$ ]] &&
        [[ "${dom}" != "local" && "${dom}" != *.local ]]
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
    local _v6_zeros=0
    if [[ "${_v6_addr}" == *::* ]]; then
        ((_v6_tot <= 7)) || return 1
        _v6_zeros=$((8 - _v6_tot))
    elif ((_v6_tot != 8)); then
        return 1
    fi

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

find_peers_json() {
    local run_dir="${GCM_SYNC_RUN_DIR:-/run/gcm-sync}"
    local state_dir="${GCM_SYNC_STATE_DIR:-/var/lib/gcm-sync}"
    if [[ -r "${run_dir}/peers.json" ]]; then
        printf '%s/peers.json\n' "${run_dir}"
    elif [[ -r "${state_dir}/peers.json" ]]; then
        printf '%s/peers.json\n' "${state_dir}"
    fi
}

jq_read_kv_map() {
    local -n _jqkv_out="${1:?missing out map}"
    local _jqkv_filter="${2:?missing jq filter}"
    shift 2
    _jqkv_out=()

    local _jqkv_prog
    _jqkv_prog="(${_jqkv_filter}) | "
    _jqkv_prog+='if type != "object" then error("expected object")'
    _jqkv_prog+=' else . end | to_entries[] | '
    _jqkv_prog+='(.key | tostring), (.value | tostring) | '
    _jqkv_prog+='if contains("\u0000") then error("NUL byte in field")'
    _jqkv_prog+=' else . end | . + "\u0000"'

    local _jqkv_fd="" _jqkv_pid="" _jqkv_rc=0 _jqkv_count=0
    local _jqkv_k="" _jqkv_v=""
    exec {_jqkv_fd}< <(jq -j "${_jqkv_prog}" "$@")
    _jqkv_pid=$!
    while IFS= read -r -d '' _jqkv_k; do
        if ! IFS= read -r -d '' _jqkv_v; then
            _jqkv_rc=1
            break
        fi
        _jqkv_out["${_jqkv_k}"]="${_jqkv_v}"
        _jqkv_count=$((_jqkv_count + 1))
    done <&"${_jqkv_fd}"
    exec {_jqkv_fd}<&-
    local _jqkv_wait_rc=0
    wait "${_jqkv_pid}" || _jqkv_wait_rc=$?
    ((_jqkv_rc == 0 && _jqkv_wait_rc == 0 && _jqkv_count > 0))
}

_gcm_flock_release() {
    local _gfr_lock="${1:?missing lock path}"
    local _gfr_fd="${2:?missing lock fd}"
    [[ -n "${_GCM_HELD_LOCKS[${_gfr_lock}]:-}" ]] || return 0
    unset "_GCM_HELD_LOCKS[${_gfr_lock}]"
    flock -u "${_gfr_fd}" 2>/dev/null || true
    exec {_gfr_fd}>&-
}

with_flock() {
    local _wf_nonblock=0 _wf_busy_msg=""
    while (($# > 0)); do
        case "$1" in
        --busy-msg)
            _wf_busy_msg="${2:?missing busy message}"
            shift 2
            ;;
        --nonblock)
            _wf_nonblock=1
            shift
            ;;
        --)
            shift
            break
            ;;
        *)
            break
            ;;
        esac
    done
    local _wf_lock_file="${1:?missing lock path}"
    shift
    if ((${GCM_DRY_RUN:-0} == 1)); then
        "$@"
        return $?
    fi
    if [[ -n "${_GCM_HELD_LOCKS[${_wf_lock_file}]:-}" ]]; then
        "$@"
        return $?
    fi
    if [[ "${_wf_lock_file}" == */* ]]; then
        local _wf_lock_dir="${_wf_lock_file%/*}"
        [[ -d "${_wf_lock_dir:-/}" ]] ||
            install_directory 0755 "${_wf_lock_dir:-/}"
    fi
    local _wf_fd
    exec {_wf_fd}>"${_wf_lock_file}"
    if ((_wf_nonblock == 1)); then
        if ! flock --nonblock "${_wf_fd}"; then
            exec {_wf_fd}>&-
            if [[ -n "${_wf_busy_msg}" ]]; then
                log_info "${_wf_busy_msg}"
            fi
            return 0
        fi
    elif ! flock "${_wf_fd}"; then
        local _wf_frc=$?
        exec {_wf_fd}>&-
        return "${_wf_frc}"
    fi
    local _wf_lock_q _wf_trap=""
    printf -v _wf_lock_q '%q' "${_wf_lock_file}"
    _GCM_HELD_LOCKS["${_wf_lock_file}"]=1
    gcm_push_trap "_gcm_flock_release ${_wf_lock_q} ${_wf_fd}" _wf_trap
    "$@"
    local _wf_rc=$?
    _gcm_flock_release "${_wf_lock_file}" "${_wf_fd}"
    gcm_disarm_trap "${_wf_trap}"
    return "${_wf_rc}"
}
