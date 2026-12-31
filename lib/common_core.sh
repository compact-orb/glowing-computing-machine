# shellcheck shell=bash
# Core runtime helpers: logging, trap stack, file operations, and locking.

[[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]] && return 0
readonly _GCM_COMMON_CORE_LOADED=1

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
if [[ -z "${_GCM_PLATFORM_LOADED:-}" ]]; then
    # shellcheck source=../lib/platform.sh
    source "${GCM_LIB_DIR}/platform.sh"
fi

declare -ga _GCM_TRAP_ORDER=()
declare -gA _GCM_TRAP_CMDS=()
declare -gA _GCM_TRAP_IDX=()
# Keyed by lock path only (never BASHPID): synchronous subshells inherit
# parent-held locks and would deadlock if they re-acquired flock.
declare -gA _GCM_HELD_LOCKS=()
_GCM_TRAP_SEQ=0
_GCM_TRAP_OWNER_PID=""
if [[ -z "${GCM_RUN_DIR:-}" ]]; then
    GCM_RUN_DIR="$(gcm_default_run_dir)"
fi

# === Runtime & Lock Path Resolvers ===

_gcm_resolve_run_path() {
    local _grp_override="${1:-}"
    local _grp_subpath="${2:?missing subpath}"
    local _grp_out_var="${3:-}"
    local _grp_run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    local _grp_val="${_grp_override:-${_grp_run_dir}/${_grp_subpath}}"
    if [[ -n "${_grp_out_var}" ]]; then
        local -n _grp_out="${_grp_out_var}"
        # shellcheck disable=SC2034
        _grp_out="${_grp_val}"
    else
        printf '%s\n' "${_grp_val}"
    fi
}

gcm_apps_lock_path() {
    _gcm_resolve_run_path "${GCM_APPS_LOCK:-}" "apps.lock" "${1:-}"
}

gcm_reconcile_lock_path() {
    _gcm_resolve_run_path "${GCM_RECONCILE_LOCK:-}" "reconcile.lock" "${1:-}"
}

gcm_p2p_sync_lock_path() {
    _gcm_resolve_run_path "${GCM_P2P_SYNC_LOCK:-}" "p2p_sync.lock" "${1:-}"
}

gcm_apps_run_dir_path() {
    _gcm_resolve_run_path "${GCM_APPS_RUN_DIR:-}" "apps" "${1:-}"
}

gcm_unbound_conf_path() {
    _gcm_resolve_run_path "${GCM_UNBOUND_CONF:-}" "unbound.conf" "${1:-}"
}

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

# === Trap Stack & Temp Workspaces ===

_gcm_run_traps() {
    local rc="$?"
    if [[ -n "${_GCM_TRAP_OWNER_PID}" &&
        "${_GCM_TRAP_OWNER_PID}" != "${BASHPID}" ]]; then
        return "${rc}"
    fi
    trap '' INT TERM
    local -a idxs=("${!_GCM_TRAP_ORDER[@]}")
    local pos idx handle cmd
    for ((pos = ${#idxs[@]} - 1; pos >= 0; pos--)); do
        idx="${idxs[${pos}]}"
        handle="${_GCM_TRAP_ORDER[${idx}]-}"
        [[ -n "${handle}" ]] || continue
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
    if [[ "${_GCM_TRAP_OWNER_PID:-}" != "${BASHPID}" ]]; then
        gcm_init_traps
    fi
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

# SIGTERM sent to a backgrounded Bash subshell does not terminate its
# foreground external child processes (e.g., curl or sleep) because Bash
# defers traps during synchronous external commands. gcm_terminate_pids
# signals parents before descendants to prevent subshells from spawning new
# children during cleanup.
gcm_collect_descendants() {
    local -n _gcd_out="${1:?missing out array}"
    shift
    (($# > 0)) || return 0
    local IFS=' '
    local -a _gcd_queue=("$@")
    local -A _gcd_seen=() _gcd_kids_by_ppid=()
    local _gcd_cur _gcd_f _gcd_line _gcd_child _gcd_p _gcd_ppid
    local -a _gcd_kids=() _gcd_chunks=()
    local _gcd_use_children=0
    if ((${GCM_TEST_FORCE_PROC_STAT:-0} == 0)) &&
        [[ -r "/proc/${BASHPID}/task/${BASHPID}/children" ]]; then
        _gcd_use_children=1
    else
        for _gcd_f in /proc/[0-9]*/stat; do
            _gcd_line=""
            { IFS= read -r _gcd_line <"${_gcd_f}"; } 2>/dev/null || true
            [[ -n "${_gcd_line}" ]] || continue
            _gcd_line="${_gcd_line##*) }"
            [[ "${_gcd_line}" == *" "* ]] || continue
            _gcd_line="${_gcd_line#* }"
            _gcd_ppid="${_gcd_line%% *}"
            case "${_gcd_ppid}" in
            "" | 0* | *[!0123456789]*) continue ;;
            esac
            _gcd_p="${_gcd_f#/proc/}"
            _gcd_p="${_gcd_p%/stat}"
            if [[ -n "${_gcd_kids_by_ppid[${_gcd_ppid}]:-}" ]]; then
                _gcd_kids_by_ppid["${_gcd_ppid}"]+=" ${_gcd_p}"
            else
                _gcd_kids_by_ppid["${_gcd_ppid}"]="${_gcd_p}"
            fi
        done
    fi
    while ((${#_gcd_queue[@]} > 0)); do
        _gcd_cur="${_gcd_queue[0]}"
        _gcd_queue=("${_gcd_queue[@]:1}")
        [[ "${_gcd_cur}" =~ ^[0-9]+$ ]] || continue
        _gcd_chunks=()
        if ((_gcd_use_children == 1)); then
            for _gcd_f in /proc/"${_gcd_cur}"/task/*/children; do
                [[ -r "${_gcd_f}" ]] || continue
                _gcd_line=""
                { IFS= read -r _gcd_line <"${_gcd_f}"; } 2>/dev/null || true
                [[ -n "${_gcd_line}" ]] && _gcd_chunks+=("${_gcd_line}")
            done
        elif [[ -n "${_gcd_kids_by_ppid[${_gcd_cur}]:-}" ]]; then
            _gcd_chunks=("${_gcd_kids_by_ppid[${_gcd_cur}]}")
        fi
        for _gcd_line in "${_gcd_chunks[@]}"; do
            _gcd_kids=()
            read -r -a _gcd_kids <<<"${_gcd_line}" || true
            for _gcd_child in "${_gcd_kids[@]}"; do
                [[ "${_gcd_child}" =~ ^[0-9]+$ ]] || continue
                [[ -z "${_gcd_seen["${_gcd_child}"]:-}" ]] || continue
                _gcd_seen["${_gcd_child}"]=1
                _gcd_out+=("${_gcd_child}")
                _gcd_queue+=("${_gcd_child}")
            done
        done
    done
}

gcm_terminate_pids() {
    (($# > 0)) || return 0
    local -a _gtp_desc=()
    gcm_collect_descendants _gtp_desc "$@"
    local _gtp_p
    for _gtp_p in "$@"; do
        [[ "${_gtp_p}" =~ ^[0-9]+$ ]] || continue
        kill -TERM "${_gtp_p}" 2>/dev/null || true
    done
    for _gtp_p in "${_gtp_desc[@]}"; do
        kill -TERM "${_gtp_p}" 2>/dev/null || true
    done
    for _gtp_p in "$@"; do
        [[ "${_gtp_p}" =~ ^[0-9]+$ ]] || continue
        wait "${_gtp_p}" 2>/dev/null || true
    done
}

gcm_pid_list_remove() {
    local -n _gpr_list="${1:?missing list var}"
    local _gpr_done="${2:?missing pid}"
    local -a _gpr_next=()
    local _gpr_p
    for _gpr_p in "${_gpr_list[@]}"; do
        [[ "${_gpr_p}" == "${_gpr_done}" ]] || _gpr_next+=("${_gpr_p}")
    done
    _gpr_list=("${_gpr_next[@]}")
}

gcm_pidfile_matches() {
    local _gpm_file="${1:?missing pidfile}"
    local _gpm_sub="${2:?missing cmdline substring}"
    local _gpm_out="${3:-}"
    [[ -r "${_gpm_file}" ]] || return 1
    local _gpm_pid=""
    IFS= read -r _gpm_pid <"${_gpm_file}" || true
    _gpm_pid="${_gpm_pid//[$'\r\n\t ']/}"
    [[ "${_gpm_pid}" =~ ^[1-9][0-9]*$ ]] || return 1
    kill -0 "${_gpm_pid}" 2>/dev/null || return 1
    if [[ -r /proc/self/cmdline ]]; then
        [[ -r "/proc/${_gpm_pid}/cmdline" ]] || return 1
        local IFS=' '
        local -a _gpm_args=()
        { mapfile -d '' -t _gpm_args <"/proc/${_gpm_pid}/cmdline"; } \
            2>/dev/null || return 1
        local _gpm_cmd="${_gpm_args[*]}"
        [[ "${_gpm_cmd}" == *"${_gpm_sub}"* ]] || return 1
    fi
    if [[ -n "${_gpm_out}" ]]; then
        printf -v "${_gpm_out}" '%s' "${_gpm_pid}"
    fi
    return 0
}

gcm_stop_pidfile() {
    local _gsp_file="${1:?missing pidfile}"
    local _gsp_pat="${2:?missing cmdline substring}"
    local _gsp_max="${3:-20}"
    [[ "${_gsp_max}" =~ ^[1-9][0-9]*$ ]] ||
        die "Invalid max_polls '${_gsp_max}'; must be a positive integer."
    local _gsp_pid=""
    if ! gcm_pidfile_matches "${_gsp_file}" "${_gsp_pat}" _gsp_pid; then
        force_remove "${_gsp_file}"
        return 0
    fi
    kill -TERM "${_gsp_pid}" 2>/dev/null || true
    local _gsp_i=0 _gsp_st="" _gsp_stat=""
    while ((_gsp_i < _gsp_max)); do
        if [[ -r "/proc/${_gsp_pid}/stat" ]]; then
            _gsp_stat=""
            { IFS= read -r _gsp_stat <"/proc/${_gsp_pid}/stat"; } \
                2>/dev/null || true
            _gsp_stat="${_gsp_stat##*) }"
            read -r _gsp_st _ <<<"${_gsp_stat}" || _gsp_st=""
            if [[ "${_gsp_st}" == "Z" ]]; then
                wait "${_gsp_pid}" 2>/dev/null || true
            fi
        fi
        if ! kill -0 "${_gsp_pid}" 2>/dev/null; then
            force_remove "${_gsp_file}"
            return 0
        fi
        sleep 0.1
        _gsp_i=$((_gsp_i + 1))
    done
    kill -KILL "${_gsp_pid}" 2>/dev/null || true
    sleep 0.1
    wait "${_gsp_pid}" 2>/dev/null || true
    force_remove "${_gsp_file}"
}

_gcm_resolve_tmp_base() {
    local _rtb_out="${1:?missing outvar}"
    local _rtb_base="${TMPDIR:-}"
    if [[ "${_rtb_base}" == /* && -d "${_rtb_base}" &&
        -w "${_rtb_base}" ]]; then
        if ! gcm_is_android || ((EUID != 0)) || [[ -O "${_rtb_base}" ]]; then
            printf -v "${_rtb_out}" '%s' "${_rtb_base}"
            return 0
        fi
    fi
    if [[ -d /tmp && -w /tmp ]] &&
        { ! gcm_is_android || ((EUID != 0)) || [[ -O /tmp ]]; }; then
        printf -v "${_rtb_out}" '%s' "/tmp"
        return 0
    fi
    local _rtb_run="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    local _rtb_fb="${_rtb_run}/tmp"
    if [[ ! -d "${_rtb_run}" ]]; then
        mkdir --parents -- "${_rtb_run}" 2>/dev/null || true
        chmod 0700 -- "${_rtb_run}" 2>/dev/null || true
    fi
    if [[ ! -d "${_rtb_fb}" ]]; then
        mkdir --parents -- "${_rtb_fb}" 2>/dev/null || true
        chmod 0700 -- "${_rtb_fb}" 2>/dev/null || true
    fi
    printf -v "${_rtb_out}" '%s' "${_rtb_fb}"
}

gcm_run_rollback_step() {
    local step="${1:?missing rollback step name}"
    shift
    (($# > 0)) || return 0
    local tmp_base=""
    _gcm_resolve_tmp_base tmp_base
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
    local _mk_base=""
    _gcm_resolve_tmp_base _mk_base
    local _mk_dir
    _mk_dir="$(
        umask 077
        mktemp --directory "${_mk_base}/gcm.XXXXXX"
    )" || return 1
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
        mkdir --parents -- "${dir}" || return 1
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
    create_directory "${parent}" || return 1
    log_debug "Writing ${dest} (mode ${mode})"
    local tmp _wf_q _wf_trap=""
    tmp="$(
        umask 077
        mktemp "${dest}.tmp.XXXXXX"
    )" || return 1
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
    local run_root resolved_parent="" resolved_run="" need_sync=1
    run_root="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    run_root="${run_root%/}"
    [[ -n "${run_root}" ]] || run_root="/"
    if [[ "${parent}" == /* && "${parent}" != *//* &&
        "${parent}" != */./* && "${parent}" != */. &&
        "${parent}" != */../* && "${parent}" != */.. &&
        ! -L "${parent}" && ! -L "${run_root}" ]] &&
        { [[ "${parent}" == "/run" || "${parent}" == /run/* ]] ||
            [[ "${parent}" == "${run_root}" ||
                "${parent}" == "${run_root}/"* ]]; }; then
        need_sync=0
    else
        resolved_parent="$(
            realpath "${parent}" 2>/dev/null || printf '%s' "${parent}"
        )"
        resolved_run="$(
            realpath "${run_root}" 2>/dev/null || printf '%s' "${run_root}"
        )"
        if [[ "${resolved_parent}" == "/run" ||
            "${resolved_parent}" == /run/* ||
            "${resolved_parent}" == "${resolved_run}" ||
            "${resolved_parent}" == "${resolved_run}/"* ]]; then
            need_sync=0
        fi
    fi
    if ((need_sync == 1)); then
        if ! sync -- "${tmp}"; then
            gcm_cleanup_tmp "${tmp}" "${_wf_trap}"
            return 1
        fi
    fi
    if ! mv --force -- "${tmp}" "${dest}"; then
        gcm_cleanup_tmp "${tmp}" "${_wf_trap}"
        return 1
    fi
    gcm_disarm_trap "${_wf_trap}"
}

write_secret_file() {
    local dest="${1:?missing destination}"
    local mode="${2:?missing mode}"
    local content="${3-}"
    write_file_atomic "${dest}" "${mode}" "${content}"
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
        if [[ "${cmd}" == "wg" || "${cmd}" == "awg" ]] && gcm_is_android; then
            if ! gcm_find_wg_bin "${cmd}" >/dev/null 2>&1; then
                missing+=("${cmd}")
            fi
        elif ! command -v "${cmd}" >/dev/null 2>&1; then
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

gcm_lock_is_held() {
    local _glih_lock="${1:?missing lock path}"
    [[ -n "${_GCM_HELD_LOCKS[${_glih_lock}]:-}" ]]
}

# Close all tracked lock FDs in a child subshell before exec'ing a long-lived
# daemon. Never calls flock -u so the parent's open file description stays
# locked until the parent releases it or exits.
gcm_close_held_lock_fds() {
    ((${#_GCM_HELD_LOCKS[@]} == 0)) && return 0
    local _gchl_fd
    for _gchl_fd in "${_GCM_HELD_LOCKS[@]}"; do
        if [[ "${_gchl_fd}" =~ ^[0-9]+$ ]] && ((_gchl_fd > 2)); then
            { exec {_gchl_fd}>&-; } 2>/dev/null || true
        fi
    done
    _GCM_HELD_LOCKS=()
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
    # Short-circuit by lock path (not BASHPID) so synchronous subshells
    # waiting on a parent-held lock do not deadlock on flock.
    if [[ -n "${_GCM_HELD_LOCKS[${_wf_lock_file}]:-}" ]]; then
        "$@"
        return $?
    fi
    if [[ "${_wf_lock_file}" == */* ]]; then
        local _wf_lock_dir="${_wf_lock_file%/*}"
        _wf_lock_dir="${_wf_lock_dir:-/}"
        if [[ ! -d "${_wf_lock_dir}" ]]; then
            local _wf_dir_mode="0755"
            local _wf_sdir="${GCM_STATE_DIR:-$(gcm_default_state_dir)}"
            _wf_sdir="${_wf_sdir%/}"
            if gcm_is_android || [[ -n "${_wf_sdir}" &&
                ("${_wf_lock_dir}" == "${_wf_sdir}" ||
                "${_wf_lock_dir}" == "${_wf_sdir}/"*) ]]; then
                _wf_dir_mode="0700"
            fi
            install_directory "${_wf_dir_mode}" "${_wf_lock_dir}" || return 1
        fi
    fi
    local _wf_fd=""
    exec {_wf_fd}>"${_wf_lock_file}" || return 1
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
    _GCM_HELD_LOCKS["${_wf_lock_file}"]="${_wf_fd}"
    gcm_push_trap "_gcm_flock_release ${_wf_lock_q} ${_wf_fd}" _wf_trap
    "$@"
    local _wf_rc=$?
    _gcm_flock_release "${_wf_lock_file}" "${_wf_fd}"
    gcm_disarm_trap "${_wf_trap}"
    return "${_wf_rc}"
}
