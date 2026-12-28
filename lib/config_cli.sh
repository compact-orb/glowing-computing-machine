# shellcheck shell=bash
# Lazy interactive CLI subcommands for `gcm config`.

[[ -n "${_GCM_CONFIG_CLI_LOADED:-}" ]] && return 0
readonly _GCM_CONFIG_CLI_LOADED=1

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
if [[ -z "${_GCM_COMMON_LOADED:-}" ]]; then
    # shellcheck source=../lib/common.sh
    source "${GCM_LIB_DIR}/common.sh"
fi
if [[ -z "${_GCM_CONFIG_LOADED:-}" ]]; then
    # shellcheck source=../lib/config.sh
    source "${GCM_LIB_DIR}/config.sh"
fi

_config_usage() {
    cat <<'EOF'
Usage: gcm config <command> [args]

Commands:
  show                       Print effective configuration and excludes
  get <KEY>                  Print effective value of a config.env key
  set <KEY> <VALUE> [<KEY> <VALUE>...]  Validate and update config.env key(s)
  boot-lock <on|off>         Enable or disable Android boot kill-switch
                             (Android only)
  excludes list              List configured bypass CIDRs
  excludes add <CIDR>        Validate and add a bypass CIDR
  excludes del <CIDR>        Remove a bypass CIDR
EOF
}

_config_format_env_val() {
    local val="${1-}" outvar="${2:?missing outvar}"
    if [[ -z "${val}" ]]; then
        printf -v "${outvar}" '%s' ""
    elif [[ "${val}" != *[[:space:]#\"\'\\]* ]]; then
        printf -v "${outvar}" '%s' "${val}"
    elif [[ "${val}" != *\"* ]]; then
        printf -v "${outvar}" '"%s"' "${val}"
    elif [[ "${val}" != *\'* ]]; then
        printf -v "${outvar}" "'%s'" "${val}"
    else
        return 1
    fi
}

_config_cmd_set() {
    local cfg_dir="${1:?missing config dir}"
    shift
    (($# >= 2 && $# % 2 == 0)) ||
        die "Usage: gcm config set <KEY> <VALUE> [<KEY> <VALUE>...]"

    local -a order=()
    local -A vals=() lines=() seen=()
    local key="" val="" formatted=""
    while (($# > 0)); do
        key="$1"
        val="${2-}"
        shift 2
        [[ "${key}" =~ ${_GCM_CONFIG_KEYS_RE} ]] ||
            die "Disallowed config key '${key}'."
        if [[ "${val}" == *$'\n'* || "${val}" == *$'\r'* ]]; then
            die "Control characters are not allowed in value for '${key}'."
        fi
        formatted=""
        _config_format_env_val "${val}" formatted ||
            die "Value for '${key}' cannot contain both single and" \
                "double quotes."
        if [[ -z "${vals[${key}]+x}" ]]; then
            order+=("${key}")
        fi
        vals["${key}"]="${val}"
        lines["${key}"]="${key}=${formatted}"
    done

    local tmp_dir tmp_trap=""
    gcm_mktemp_dir tmp_dir tmp_trap
    local staged="${tmp_dir}/config.env"
    local src="${cfg_dir}/config.env"
    local line="" trimmed="" lkey=""
    if [[ -f "${src}" ]]; then
        [[ -r "${src}" ]] || die "Cannot read config file '${src}'."
        while IFS= read -r line || [[ -n "${line}" ]]; do
            line="${line%$'\r'}"
            trim_ws "${line}" trimmed
            if [[ -n "${trimmed}" && "${trimmed}" != \#* &&
                "${trimmed}" == *=* ]]; then
                lkey="${trimmed%%=*}"
                trim_ws "${lkey}" lkey
                if [[ -n "${lines[${lkey}]+x}" ]]; then
                    if [[ -z "${seen[${lkey}]:-}" ]]; then
                        printf '%s\n' "${lines[${lkey}]}" >>"${staged}"
                        seen["${lkey}"]=1
                    fi
                    continue
                fi
            fi
            printf '%s\n' "${line}" >>"${staged}"
        done <"${src}"
    fi
    for key in "${order[@]}"; do
        if [[ -z "${seen[${key}]:-}" ]]; then
            printf '%s\n' "${lines[${key}]}" >>"${staged}"
        fi
    done

    local rc=0
    (
        gcm_init_traps
        local _k
        for _k in "${!_GCM_CONFIG_DEFAULTS[@]}"; do
            printf -v "${_k}" '%s' ""
        done
        config_set_defaults
        parse_env_allowlist "${staged}" "${_GCM_CONFIG_KEYS_RE}"
        for _k in "${order[@]}"; do
            [[ "${!_k:-}" == "${vals[${_k}]}" ]] ||
                die "Failed to round-trip '${_k}' in config.env."
        done
        config_validate
    ) &
    wait "$!" || rc=$?
    if ((rc != 0)); then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return "${rc}"
    fi

    if ((${GCM_DRY_RUN:-0} == 1)); then
        local IFS=' '
        log_info "Dry-run: would set ${order[*]} in ${src}"
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return 0
    fi
    write_file_atomic "${src}" "0640" <"${staged}"
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}

_config_excludes_mutate() {
    local action="${1:?missing action}"
    local excl_f="${2:?missing excludes file}"
    shift 2
    (($# == 1)) || die "Usage: gcm config excludes ${action} <CIDR>"
    local cidr="$1"
    if [[ "${cidr}" == *[$'\r\n\t #']* ]] || ! is_valid_cidr "${cidr}"; then
        die "Invalid CIDR '${cidr}'."
    fi
    if [[ "${action}" == "del" && ! -f "${excl_f}" ]]; then
        return 0
    fi
    if [[ -f "${excl_f}" && ! -r "${excl_f}" ]]; then
        die "Cannot read excludes '${excl_f}'."
    fi

    local tmp_dir tmp_trap=""
    gcm_mktemp_dir tmp_dir tmp_trap
    local staged="${tmp_dir}/excludes.cidr"
    : >"${staged}"
    local matched=0 line="" entry=""
    if [[ -f "${excl_f}" ]]; then
        while IFS= read -r line || [[ -n "${line}" ]]; do
            line="${line%$'\r'}"
            entry="${line%%#*}"
            trim_ws "${entry}" entry
            if [[ "${entry}" == "${cidr}" ]]; then
                matched=1
                if [[ "${action}" == "del" ]]; then
                    continue
                fi
            fi
            printf '%s\n' "${line}" >>"${staged}"
        done <"${excl_f}"
    fi
    if [[ "${action}" == "add" ]]; then
        if ((matched == 0)); then
            printf '%s\n' "${cidr}" >>"${staged}"
        fi
    elif ((matched == 0)); then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return 0
    fi

    local rc=0
    (
        gcm_init_traps
        config_load_excludes "${staged}"
    ) &
    wait "$!" || rc=$?
    if ((rc != 0)); then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return "${rc}"
    fi
    if [[ "${action}" == "add" ]] && ((matched == 1)); then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return 0
    fi
    if ((${GCM_DRY_RUN:-0} == 1)); then
        if [[ "${action}" == "add" ]]; then
            log_info "Dry-run: would add ${cidr} to ${excl_f}"
        else
            log_info "Dry-run: would remove ${cidr} from ${excl_f}"
        fi
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return 0
    fi
    write_file_atomic "${excl_f}" "0640" <"${staged}"
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}

_config_cmd_excludes() {
    local cfg_dir="${1:?missing config dir}"
    local action="${2:-}"
    shift 2 2>/dev/null || shift $#
    local excl_f="${cfg_dir}/excludes.cidr"

    case "${action}" in
    list)
        (($# == 0)) || die "Usage: gcm config excludes list"
        config_load_excludes "${excl_f}"
        local cidr
        for cidr in "${GCM_EXCLUDES_V4[@]}" "${GCM_EXCLUDES_V6[@]}"; do
            [[ -n "${cidr}" ]] && printf '%s\n' "${cidr}"
        done
        ;;
    add | del)
        _config_excludes_mutate "${action}" "${excl_f}" "$@"
        ;;
    *)
        die "Usage: gcm config excludes <list|add <CIDR>|del <CIDR>>"
        ;;
    esac
}

_config_cmd_boot_lock() {
    local cfg_dir="${1:?missing config dir}"
    local mode="${2:?missing boot-lock mode}"
    case "${mode}" in
    on)
        if ((${GCM_DRY_RUN:-0} == 1)); then
            log_info "Dry-run: would enable ${cfg_dir}/boot_killswitch"
        else
            write_file_atomic "${cfg_dir}/boot_killswitch" "0644" $'1\n'
        fi
        ;;
    off)
        if ((${GCM_DRY_RUN:-0} == 1)); then
            log_info "Dry-run: would disable ${cfg_dir}/boot_killswitch"
        else
            force_remove "${cfg_dir}/boot_killswitch"
        fi
        ;;
    *)
        die "Usage: gcm config boot-lock <on|off>"
        ;;
    esac
}

gcm_cmd_config() {
    case "${1:-}" in
    -h | --help | help)
        _config_usage
        return 0
        ;;
    "")
        _config_usage >&2
        return 2
        ;;
    esac
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    local cfg_dir="${GCM_CONFIG_DIR:-$(gcm_default_config_dir)}"
    local _gcc_run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    local subcmd="$1"
    shift

    case "${subcmd}" in
    show)
        (($# == 0)) || die "Usage: gcm config show"
        config_load "${cfg_dir}"
        local -a keys=()
        mapfile -t keys < <(
            printf '%s\n' "${!_GCM_CONFIG_DEFAULTS[@]}" | LC_ALL=C sort
        )
        local k
        for k in "${keys[@]}"; do
            printf '%s=%s\n' "${k}" "${!k:-}"
        done
        local -a all_ex=("${GCM_EXCLUDES_V4[@]}" "${GCM_EXCLUDES_V6[@]}")
        local ex_csv=""
        if ((${#all_ex[@]} > 0)); then
            local IFS=','
            ex_csv="${all_ex[*]}"
        fi
        if gcm_is_android; then
            local bk=0 en=0 bk_raw=""
            if [[ -r "${cfg_dir}/boot_killswitch" ]]; then
                IFS= read -r bk_raw <"${cfg_dir}/boot_killswitch" || true
                trim_ws "${bk_raw}" bk_raw
                [[ "${bk_raw}" == "1" ]] && bk=1
            fi
            [[ -e "${cfg_dir}/enabled" ]] && en=1
            printf '# boot_killswitch=%d\n' "${bk}"
            printf '# enabled=%d\n' "${en}"
        fi
        printf '# excludes=%s\n' "${ex_csv}"
        ;;
    get)
        (($# == 1)) || die "Usage: gcm config get <KEY>"
        local key="$1"
        [[ "${key}" =~ ${_GCM_CONFIG_KEYS_RE} ]] ||
            die "Unknown config key '${key}'."
        config_load "${cfg_dir}"
        printf '%s\n' "${!key:-}"
        ;;
    set)
        (($# >= 2 && $# % 2 == 0)) ||
            die "Usage: gcm config set <KEY> <VALUE> [<KEY> <VALUE>...]"
        with_flock "${_gcc_run_dir}/config.lock" \
            _config_cmd_set "${cfg_dir}" "$@"
        ;;
    boot-lock)
        gcm_is_android ||
            die "gcm config boot-lock is Android-only; on Linux" \
                "manage gcm-boot-killswitch.service."
        (($# == 1)) || die "Usage: gcm config boot-lock <on|off>"
        with_flock "${_gcc_run_dir}/config.lock" \
            _config_cmd_boot_lock "${cfg_dir}" "$1"
        ;;
    excludes)
        case "${1:-}" in
        add | del)
            with_flock "${_gcc_run_dir}/config.lock" \
                _config_cmd_excludes "${cfg_dir}" "$@"
            ;;
        *)
            _config_cmd_excludes "${cfg_dir}" "$@"
            ;;
        esac
        ;;
    *)
        die "Unknown config command '${subcmd}'; run 'gcm config --help'."
        ;;
    esac
}
