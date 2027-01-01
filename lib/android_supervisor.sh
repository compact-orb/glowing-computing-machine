# shellcheck shell=bash
# Android daemon supervisor, netmon watcher, and connect/disconnect handlers.

[[ -n "${_GCM_ANDROID_SUPERVISOR_LOADED:-}" ]] && return 0
readonly _GCM_ANDROID_SUPERVISOR_LOADED=1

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
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi

_GCM_SIGUSR1_DIRTY=0
_ASUP_NETMON_PID=""
_ASUP_SYNC_PID=""
_ASUP_SYNC_AUTH_ERR=0
_ASUP_SYNC_TOK_SUM=""
_ASUP_SYNC_FAILS=0
_ASUP_SYNC_NEXT_TS=0
_ASUP_SYNC_UPDATED=0
_ASUP_POLL_PID=""
_ASUP_POLL_PREV_REV=""
_ASUP_POLL_ROAM_PENDING=0
_ASUP_POLL_TRAP_ARMED=0
_ASUP_POLL_NOTIFY=0
_ASUP_PREFS_CACHE_KEY=""
_ASUP_PREFS_CACHE_MODE=""
_ASUP_PREFS_CACHE_POLL=""

_asup_stop_stray_gcm_procs() {
    local IFS=' '
    local cfg_dir="${1:?missing cfg dir}"
    local def_cfg=""
    def_cfg="$(gcm_default_config_dir)"
    local -A skip_pids=()
    local cur="${BASHPID}" stat_line="" ppid="" steps=0
    while [[ "${cur}" =~ ^[1-9][0-9]*$ ]] &&
        [[ -z "${skip_pids[${cur}]:-}" ]] && ((steps < 64)); do
        skip_pids["${cur}"]=1
        [[ -r "/proc/${cur}/stat" ]] || break
        { IFS= read -r stat_line <"/proc/${cur}/stat"; } 2>/dev/null || break
        stat_line="${stat_line##*) }"
        read -r _ ppid _ <<<"${stat_line}" || break
        cur="${ppid}"
        steps=$((steps + 1))
    done

    local -a strays=() args=()
    local f="" p="" cmd=""
    for f in /proc/[0-9]*/cmdline; do
        [[ -r "${f}" ]] || continue
        p="${f#/proc/}"
        p="${p%/cmdline}"
        [[ "${p}" =~ ^[1-9][0-9]*$ ]] || continue
        [[ -z "${skip_pids[${p}]:-}" ]] || continue
        args=()
        { mapfile -d '' -t args <"${f}"; } 2>/dev/null || true
        ((${#args[@]} > 0)) || continue
        cmd="${args[*]}"
        [[ "${cmd}" == *gcm* ]] || continue
        [[ "${cmd}" == *"connect --foreground"* ||
            "${cmd}" == *"p2p sync"* ]] || continue
        if [[ "${cmd}" == *"${cfg_dir}"* ]] ||
            [[ "${cfg_dir}" == "${def_cfg}" && "${cmd}" == *"/bin/gcm"* &&
                "${cmd}" != *" -c "* && "${cmd}" != *" --config-dir"* ]]; then
            strays+=("${p}")
        fi
    done
    if ((${#strays[@]} > 0)); then
        gcm_terminate_pids "${strays[@]}"
    fi
}

_asup_gcm_bin() {
    if [[ -n "${GCM_BIN:-}" && -r "${GCM_BIN}" ]]; then
        printf '%s\n' "${GCM_BIN}"
        return 0
    fi
    if [[ -r "${0}" && "${0##*/}" == "gcm" ]]; then
        realpath "${0}" 2>/dev/null || printf '%s\n' "${0}"
        return 0
    fi
    local mod_bin
    mod_bin="$(gcm_mod_dir)/bin/gcm"
    local cand
    for cand in "${GCM_LIB_DIR%/*}/bin/gcm" "${mod_bin}" \
        "$(command -v gcm 2>/dev/null || true)"; do
        if [[ -n "${cand}" && -r "${cand}" ]]; then
            printf '%s\n' "${cand}"
            return 0
        fi
    done
    die "Unable to locate gcm entrypoint binary."
}

_asup_wait_child() {
    local pid="${1:?missing pid}"
    local rc=0
    while true; do
        rc=0
        wait "${pid}" || rc=$?
        if ((rc > 128)) && kill -0 "${pid}" 2>/dev/null; then
            continue
        fi
        return "${rc}"
    done
}

_asup_stop_pid_tree() {
    local -a pids=()
    local pid=""
    for pid in "$@"; do
        [[ "${pid}" =~ ^[1-9][0-9]*$ ]] || continue
        pids+=("${pid}")
    done
    ((${#pids[@]} > 0)) || return 0
    gcm_terminate_pids "${pids[@]}"
}

_asup_pid_is_alive() {
    local pid="${1:-}"
    [[ -n "${pid}" ]] || return 1
    kill -0 "${pid}" 2>/dev/null || return 1
    # kill -0 succeeds on un-reaped zombies, so check /proc/<pid>/stat state.
    # Strip through the last ') ' because comm may contain spaces or parens.
    local stat_line=""
    if [[ -r "/proc/${pid}/stat" ]] &&
        { IFS= read -r stat_line <"/proc/${pid}/stat"; } 2>/dev/null; then
        stat_line="${stat_line##*) }"
        [[ "${stat_line%% *}" != "Z" ]] || return 1
    fi
    return 0
}

_asup_stop_poll_child() {
    if [[ -n "${_ASUP_POLL_PID}" ]]; then
        _asup_stop_pid_tree "${_ASUP_POLL_PID}"
        _ASUP_POLL_PID=""
    fi
    _ASUP_POLL_PREV_REV=""
}

_asup_read_sync_prefs() {
    local _rsp_cfg_dir="${1:?missing cfg dir}"
    local _rsp_out_mode="${2:?missing mode outvar}"
    local _rsp_out_poll="${3:?missing poll outvar}"
    local _rsp_cfg_f="${_rsp_cfg_dir}/config.env"
    local _rsp_env_m="${P2P_SYNC_MODE:-}"
    local _rsp_env_p="${P2P_POLL_SEC:-}"
    local _rsp_meta="absent"
    if [[ -r "${_rsp_cfg_f}" ]]; then
        _rsp_meta="$(
            stat -c '%d:%i:%s:%y:%z' -- "${_rsp_cfg_f}" 2>/dev/null || true
        )"
    fi
    local _rsp_key=""
    if [[ -n "${_rsp_meta}" ]]; then
        _rsp_key="${_rsp_cfg_f}|${_rsp_meta}|${_rsp_env_m}|${_rsp_env_p}"
        if [[ "${_rsp_key}" == "${_ASUP_PREFS_CACHE_KEY}" ]]; then
            printf -v "${_rsp_out_mode}" '%s' "${_ASUP_PREFS_CACHE_MODE}"
            printf -v "${_rsp_out_poll}" '%s' "${_ASUP_PREFS_CACHE_POLL}"
            return 0
        fi
    fi

    local _rsp_mode="${_rsp_env_m:-poll}"
    local _rsp_poll_sec="${_rsp_env_p:-300}"
    if [[ -r "${_rsp_cfg_f}" ]]; then
        local _rsp_vals="" _rsp_m="" _rsp_p="" _rsp_err=""
        local _rsp_tmp="" _rsp_trap="" _rsp_err_f="" _rsp_rc=0
        gcm_mktemp_dir _rsp_tmp _rsp_trap
        _rsp_err_f="${_rsp_tmp}/parse.err"
        _rsp_vals="$(
            local -A _rsp_cfg=()
            config_parse_file "${_rsp_cfg_f}" _rsp_cfg \
                2>"${_rsp_err_f}" || exit $?
            printf '%s\n%s\n' "${_rsp_cfg[P2P_SYNC_MODE]:-}" \
                "${_rsp_cfg[P2P_POLL_SEC]:-}"
        )" || _rsp_rc=$?
        if ((_rsp_rc == 0)); then
            {
                IFS= read -r _rsp_m || true
                IFS= read -r _rsp_p || true
            } <<<"${_rsp_vals}"
            [[ -n "${_rsp_m}" ]] && _rsp_mode="${_rsp_m}"
            [[ -n "${_rsp_p}" ]] && _rsp_poll_sec="${_rsp_p}"
        else
            if [[ -r "${_rsp_err_f}" ]]; then
                IFS= read -r -d '' _rsp_err <"${_rsp_err_f}" || true
            fi
            _rsp_err="$(sanitize_log_value "${_rsp_err}" 200)"
            log_warn "Failed to parse ${_rsp_cfg_f}" \
                "(${_rsp_err}); using default sync preferences."
        fi
        gcm_cleanup_tmp "${_rsp_tmp}" "${_rsp_trap}"
    fi
    validate_p2p_sync_mode "${_rsp_mode}" || _rsp_mode="poll"
    if validate_p2p_poll_sec "${_rsp_poll_sec}"; then
        _rsp_poll_sec="$((10#${_rsp_poll_sec}))"
    else
        _rsp_poll_sec="300"
    fi
    if [[ -n "${_rsp_key}" ]]; then
        _ASUP_PREFS_CACHE_KEY="${_rsp_key}"
        _ASUP_PREFS_CACHE_MODE="${_rsp_mode}"
        _ASUP_PREFS_CACHE_POLL="${_rsp_poll_sec}"
    fi
    printf -v "${_rsp_out_mode}" '%s' "${_rsp_mode}"
    printf -v "${_rsp_out_poll}" '%s' "${_rsp_poll_sec}"
}

_asup_sync_record_failure() {
    local label="${1:?missing label}"
    local sync_rc="${2:?missing rc}"
    local max_cap="${3:-60}"
    if ((sync_rc == 78)); then
        log_error "gcm p2p sync rejected (exit 78 auth_error);" \
            "run 'gcm p2p register' to recover."
        _ASUP_SYNC_AUTH_ERR=1
        _ASUP_SYNC_NEXT_TS=0
        return 0
    fi
    _ASUP_SYNC_FAILS=$((_ASUP_SYNC_FAILS + 1))
    local delay=$((2 ** (_ASUP_SYNC_FAILS > 5 ? 5 : _ASUP_SYNC_FAILS)))
    ((delay > 60)) && delay=60
    ((delay > max_cap)) && delay="${max_cap}"
    _ASUP_SYNC_NEXT_TS=$((SECONDS + delay))
    log_warn "${label} exited (${sync_rc}); retrying in ${delay}s."
}

_asup_sync_check_token() {
    local _sct_cfg_dir="${1:?missing cfg dir}"
    local _sct_run_dir="${2:?missing run dir}"
    local _sct_out_changed="${3:?missing outvar}"
    local _sct_tok_f="${_sct_cfg_dir}/p2p.token"

    if [[ ! -f "${_sct_tok_f}" ]]; then
        local -a _sct_stop_pids=()
        if [[ -n "${_ASUP_SYNC_PID}" ]]; then
            _sct_stop_pids+=("${_ASUP_SYNC_PID}")
            _ASUP_SYNC_PID=""
        fi
        if [[ -n "${_ASUP_POLL_PID}" ]]; then
            _sct_stop_pids+=("${_ASUP_POLL_PID}")
            _ASUP_POLL_PID=""
        fi
        if ((${#_sct_stop_pids[@]} > 0)); then
            _asup_stop_pid_tree "${_sct_stop_pids[@]}"
        fi
        force_remove "${_sct_run_dir}/sync.pid"
        _ASUP_POLL_PREV_REV=""
        _ASUP_POLL_ROAM_PENDING=0
        _ASUP_POLL_NOTIFY=0
        _ASUP_SYNC_AUTH_ERR=0
        _ASUP_SYNC_TOK_SUM=""
        _ASUP_SYNC_FAILS=0
        _ASUP_SYNC_NEXT_TS=0
        _ASUP_SYNC_UPDATED=0
        return 1
    fi

    local _sct_cur_tok="" _sct_changed=0
    if [[ -r "${_sct_tok_f}" ]]; then
        IFS= read -r -d '' _sct_cur_tok <"${_sct_tok_f}" || true
    fi
    if [[ -n "${_sct_cur_tok}" &&
        "${_sct_cur_tok}" != "${_ASUP_SYNC_TOK_SUM}" ]]; then
        _ASUP_SYNC_TOK_SUM="${_sct_cur_tok}"
        _ASUP_SYNC_AUTH_ERR=0
        _ASUP_SYNC_FAILS=0
        _ASUP_SYNC_NEXT_TS=0
        _sct_changed=1
    fi
    ((_ASUP_SYNC_AUTH_ERR == 0)) || return 1
    printf -v "${_sct_out_changed}" '%s' "${_sct_changed}"
    return 0
}

_asup_poll_reap() {
    local sync_poll_sec="${1:?missing sync poll sec}"
    [[ -n "${_ASUP_POLL_PID}" ]] || return 0
    if _asup_pid_is_alive "${_ASUP_POLL_PID}"; then
        return 0
    fi
    local sync_rc=0 prev_rev="${_ASUP_POLL_PREV_REV}"
    _asup_wait_child "${_ASUP_POLL_PID}" 2>/dev/null || sync_rc=$?
    _ASUP_POLL_PID=""
    _ASUP_POLL_PREV_REV=""
    if ((sync_rc == 0)); then
        _ASUP_SYNC_FAILS=0
        _ASUP_SYNC_NEXT_TS=$((SECONDS + sync_poll_sec))
        local def_ss="" sync_state_dir="" cur_rev=""
        def_ss="$(gcm_default_sync_state_dir)"
        sync_state_dir="${GCM_SYNC_STATE_DIR:-${def_ss}}"
        if [[ -r "${sync_state_dir}/last_event_id" ]]; then
            cur_rev="$(<"${sync_state_dir}/last_event_id")"
        fi
        if [[ -n "${cur_rev}" && "${cur_rev}" != "${prev_rev}" ]]; then
            _ASUP_SYNC_UPDATED=1
        fi
    else
        _asup_sync_record_failure "gcm p2p sync --once" "${sync_rc}" \
            "${sync_poll_sec}"
    fi
}

_asup_sync_reconcile_poll() {
    local cfg_dir="${1:?missing cfg dir}"
    local run_dir="${2:?missing run dir}"
    local lock_fd="${3:-}"
    local sync_poll_sec="${4:?missing sync poll sec}"
    local tok_changed="${5:-0}"

    if [[ -n "${_ASUP_SYNC_PID}" ]]; then
        _asup_stop_pid_tree "${_ASUP_SYNC_PID}"
        _ASUP_SYNC_PID=""
        force_remove "${run_dir}/sync.pid"
    fi

    local force_poll=0
    if ((tok_changed == 1 || _ASUP_POLL_ROAM_PENDING == 1)); then
        _ASUP_POLL_ROAM_PENDING=0
        _asup_stop_poll_child
        force_poll=1
    else
        _asup_poll_reap "${sync_poll_sec}"
    fi

    [[ -z "${_ASUP_POLL_PID}" ]] || return 0
    ((_ASUP_SYNC_AUTH_ERR == 0)) || return 0
    ((force_poll == 1 || _ASUP_SYNC_NEXT_TS == 0 || \
    SECONDS >= _ASUP_SYNC_NEXT_TS)) || return 0

    local gcm_bin="" state_dir="${GCM_STATE_DIR:-$(gcm_default_state_dir)}"
    local def_ss="" sync_state_dir="" prev_rev=""
    def_ss="$(gcm_default_sync_state_dir)"
    sync_state_dir="${GCM_SYNC_STATE_DIR:-${def_ss}}"
    if [[ -r "${sync_state_dir}/last_event_id" ]]; then
        prev_rev="$(<"${sync_state_dir}/last_event_id")"
    fi
    gcm_bin="$(_asup_gcm_bin)"
    local sup_pid="${BASHPID}" notify_sup="${_ASUP_POLL_TRAP_ARMED}"
    (
        gcm_init_traps
        if [[ -n "${lock_fd}" ]]; then
            { exec {lock_fd}>&-; } 2>/dev/null || true
        fi
        local child_rc=0
        # Suppress child SIGUSR1 to parent; otherwise a poll update would set
        # _ASUP_SYNC_NEXT_TS=0 / _ASUP_POLL_ROAM_PENDING=1 and re-poll right
        # away instead of letting _asup_poll_reap set _ASUP_SYNC_UPDATED=1.
        GCM_P2P_NO_NOTIFY=1 "${gcm_bin}" -c "${cfg_dir}" \
            -s "${state_dir}" p2p sync --once \
            >>"${run_dir}/gcm-sync.log" 2>&1 || child_rc=$?
        if ((notify_sup == 1)); then
            kill -USR2 "${sup_pid}" 2>/dev/null || true
        fi
        exit "${child_rc}"
    ) &
    _ASUP_POLL_PID="$!"
    _ASUP_POLL_PREV_REV="${prev_rev}"
}

_asup_sync_reconcile_sse() {
    local cfg_dir="${1:?missing cfg dir}"
    local run_dir="${2:?missing run dir}"
    local lock_fd="${3:-}"
    local tok_changed="${4:-0}"

    _asup_stop_poll_child
    _ASUP_POLL_ROAM_PENDING=0

    if [[ -n "${_ASUP_SYNC_PID}" ]] &&
        _asup_pid_is_alive "${_ASUP_SYNC_PID}"; then
        ((tok_changed == 0)) && return 0
        _asup_stop_pid_tree "${_ASUP_SYNC_PID}"
        _ASUP_SYNC_PID=""
        force_remove "${run_dir}/sync.pid"
    elif [[ -n "${_ASUP_SYNC_PID}" ]]; then
        local sync_rc=0
        wait "${_ASUP_SYNC_PID}" || sync_rc=$?
        _ASUP_SYNC_PID=""
        force_remove "${run_dir}/sync.pid"
        if ((tok_changed == 0)); then
            _asup_sync_record_failure "gcm p2p sync" "${sync_rc}" 60
            return 0
        fi
    fi

    ((SECONDS >= _ASUP_SYNC_NEXT_TS)) || return 0

    local gcm_bin="" state_dir="${GCM_STATE_DIR:-$(gcm_default_state_dir)}"
    gcm_bin="$(_asup_gcm_bin)"
    (
        if [[ -n "${lock_fd}" ]]; then
            { exec {lock_fd}>&-; } 2>/dev/null || true
        fi
        exec "${gcm_bin}" -c "${cfg_dir}" -s "${state_dir}" p2p sync \
            >>"${run_dir}/gcm-sync.log" 2>&1
    ) &
    _ASUP_SYNC_PID="$!"
    _ASUP_SYNC_NEXT_TS=0
    write_file_atomic "${run_dir}/sync.pid" "0600" \
        "${_ASUP_SYNC_PID}"$'\n' || true
}

_asup_sync_reconcile() {
    local cfg_dir="${1:?missing cfg dir}"
    local run_dir="${2:?missing run dir}"
    local lock_fd="${3:-}"
    local tok_changed=0
    _asup_sync_check_token "${cfg_dir}" "${run_dir}" tok_changed || return 0

    local sync_mode="poll" sync_poll_sec=300
    _asup_read_sync_prefs "${cfg_dir}" sync_mode sync_poll_sec
    if [[ "${sync_mode}" == "poll" ]]; then
        _asup_sync_reconcile_poll "${cfg_dir}" "${run_dir}" "${lock_fd}" \
            "${sync_poll_sec}" "${tok_changed}"
    else
        _asup_sync_reconcile_sse "${cfg_dir}" "${run_dir}" "${lock_fd}" \
            "${tok_changed}"
    fi
}

_asup_start_netmon() {
    local sup_pid="${1:?missing supervisor pid}"
    local run_dir="${2:?missing run dir}"
    local cfg_dir="${3:?missing cfg dir}"
    local lock_fd="${4:-}"
    command -v ip >/dev/null 2>&1 || return 0

    (
        gcm_init_traps
        if [[ -n "${lock_fd}" ]]; then
            { exec {lock_fd}>&-; } 2>/dev/null || true
        fi
        local ev="" ignore_re="" rule_re="" debounce_end=0
        local ub_re="${GCM_UNBOUND_ADDR//./\\.}" prefs_re=""
        local _old_ifs="${IFS}"
        IFS='|'
        prefs_re="${GCM_ANDROID_RULE_PREFS[*]}"
        IFS="${_old_ifs}"
        ignore_re="(${GCM_IF_INET}|${GCM_IF_WSP2P}|${GCM_IF_P2P}"
        ignore_re+="|${TABLE_INET:-51801}|${TABLE_P2P:-51802}"
        ignore_re+="|${GCM_TABLE_WSP2P}|${ub_re})"
        rule_re="^(\[(RULE|ROUTE|LINK)\][[:space:]]*)?(Deleted[[:space:]]+)?"
        rule_re+="(${prefs_re}):[[:space:]]"
        while [[ -e "${cfg_dir}/enabled" ]] &&
            kill -0 "${sup_pid}" 2>/dev/null; do
            local mon_dir="" mon_trap="" mon_fifo="" mon_pid=""
            local mon_kill_trap=""
            gcm_mktemp_dir mon_dir mon_trap
            mon_fifo="${mon_dir}/mon.fifo"
            mkfifo --mode=0600 "${mon_fifo}"
            ip monitor link route rule >"${mon_fifo}" 2>/dev/null &
            mon_pid="$!"
            gcm_push_trap "gcm_terminate_pids ${mon_pid}" mon_kill_trap
            while IFS= read -r ev; do
                [[ -e "${cfg_dir}/enabled" ]] || break
                kill -0 "${sup_pid}" 2>/dev/null || break
                [[ "${ev}" =~ ${ignore_re} || "${ev}" =~ ${rule_re} ]] &&
                    continue
                debounce_end=$((SECONDS + 2))
                while ((SECONDS < debounce_end)) &&
                    [[ -e "${cfg_dir}/enabled" ]] &&
                    kill -0 "${sup_pid}" 2>/dev/null &&
                    IFS= read -r -t 1 _; do
                    :
                done
                [[ -e "${cfg_dir}/enabled" ]] || break
                kill -0 "${sup_pid}" 2>/dev/null || break
                kill -USR1 "${sup_pid}" 2>/dev/null || break
            done <"${mon_fifo}"
            gcm_terminate_pids "${mon_pid}"
            gcm_disarm_trap "${mon_kill_trap}"
            gcm_cleanup_tmp "${mon_dir}" "${mon_trap}"
            [[ -e "${cfg_dir}/enabled" ]] || break
            kill -0 "${sup_pid}" 2>/dev/null || break
            gcm_interruptible_sleep 2 || true
        done
    ) &
    _ASUP_NETMON_PID="$!"
    write_file_atomic "${run_dir}/netmon.pid" "0600" \
        "${_ASUP_NETMON_PID}"$'\n' || true
}

_asup_cleanup() {
    local run_dir="${1:?missing run dir}"
    local lock_fd="${2:-}"
    local -a child_pids=()
    if [[ -n "${_ASUP_NETMON_PID}" ]]; then
        child_pids+=("${_ASUP_NETMON_PID}")
        _ASUP_NETMON_PID=""
    fi
    if [[ -n "${_ASUP_SYNC_PID}" ]]; then
        child_pids+=("${_ASUP_SYNC_PID}")
        _ASUP_SYNC_PID=""
    fi
    if [[ -n "${_ASUP_POLL_PID}" ]]; then
        child_pids+=("${_ASUP_POLL_PID}")
        _ASUP_POLL_PID=""
    fi
    _ASUP_POLL_PREV_REV=""
    if ((${#child_pids[@]} > 0)); then
        _asup_stop_pid_tree "${child_pids[@]}"
    fi
    force_remove "${run_dir}/netmon.pid" "${run_dir}/sync.pid" \
        "${run_dir}/supervisor.pid"
    if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
        # shellcheck source=../lib/wg_link.sh
        source "${GCM_LIB_DIR}/wg_link.sh"
    fi
    wg_transfer_state_clear "" "" "" "${run_dir}" || true
    if [[ -n "${lock_fd}" ]]; then
        flock -u "${lock_fd}" 2>/dev/null || true
        { exec {lock_fd}>&-; } 2>/dev/null || true
    fi
}

_asup_release_fd() {
    local fd="${1:-}"
    [[ -n "${fd}" ]] || return 0
    flock -u "${fd}" 2>/dev/null || true
    { exec {fd}>&-; } 2>/dev/null || true
}

_asup_run_reconcile_child() {
    local sup_lock_fd="$1"
    local force_flag="$2"
    shift 2
    local rc=0 child_pid="" child_trap=""
    (
        gcm_init_traps
        { exec {sup_lock_fd}>&-; } 2>/dev/null || true
        if [[ -n "${force_flag}" ]]; then
            GCM_FORCE_REFRESH="${force_flag}" gcm_cmd_reconcile "$@"
        else
            gcm_cmd_reconcile "$@"
        fi
    ) &
    child_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${child_pid}" child_trap
    _asup_wait_child "${child_pid}" || rc=$?
    gcm_disarm_trap "${child_trap}"
    return "${rc}"
}

_asup_teardown_run_state() {
    local run_dir="$1"
    local sup_lock_fd="$2"
    local sup_trap="${3:-}"
    local fg_trap="${4:-}"
    _asup_cleanup "${run_dir}" "${sup_lock_fd}"
    if [[ -n "${sup_trap}" ]]; then
        gcm_disarm_trap "${sup_trap}"
    fi
    if [[ -n "${fg_trap}" ]]; then
        gcm_disarm_trap "${fg_trap}"
    fi
}

_asup_init_loop() {
    local cfg_dir="$1"
    local sup_lock_fd="$2"
    local backoff=2 waited_sec=0 warned_wg=0
    while [[ -e "${cfg_dir}/enabled" ]]; do
        if ! gcm_find_wg_bin wg >/dev/null 2>&1 &&
            ((waited_sec >= 60 && warned_wg == 0)); then
            log_warn "wg CLI unavailable after ${waited_sec}s; verify the" \
                "gcm module installation or a root-owned wg binary. Run" \
                "'gcm disconnect' (or Magisk/KSU/APatch Action) to clear" \
                "the active kill-switch firewall, or 'gcm config" \
                "boot-lock off' to disable it on boot."
            warned_wg=1
        fi
        local init_rc=0
        _asup_run_reconcile_child "${sup_lock_fd}" "" --init || init_rc=$?
        if ((init_rc == 0)); then
            return 0
        fi
        [[ -e "${cfg_dir}/enabled" ]] || break
        if ((_GCM_SIGUSR1_DIRTY == 1)); then
            _GCM_SIGUSR1_DIRTY=0
            backoff=2
            gcm_interruptible_sleep 1 || true
            waited_sec=$((waited_sec + 1))
            continue
        fi
        log_warn "reconcile --init failed (exit ${init_rc});" \
            "retrying in ${backoff}s."
        gcm_interruptible_sleep "${backoff}" || true
        if ((_GCM_SIGUSR1_DIRTY == 1)); then
            _GCM_SIGUSR1_DIRTY=0
            backoff=2
        else
            waited_sec=$((waited_sec + backoff))
            backoff=$((backoff * 2))
            ((backoff > 30)) && backoff=30
        fi
    done
    return 1
}

_asup_next_sleep_sec() {
    local now_ts="$1"
    local poll_deadline="$2"
    local sync_next_ts="${3:-0}"
    local target="${poll_deadline}"
    if ((sync_next_ts > 0 && sync_next_ts < target)); then
        target="${sync_next_ts}"
    fi
    local sleep_sec=$((target - now_ts))
    ((sleep_sec < 0)) && sleep_sec=0
    printf '%d\n' "${sleep_sec}"
}

_asup_delta_loop() {
    local cfg_dir="$1"
    local run_dir="$2"
    local sup_lock_fd="$3"
    local poll_sec="${GCM_SUPERVISOR_POLL_SEC:-300}"
    [[ "${poll_sec}" =~ ^[1-9][0-9]*$ ]] || poll_sec=300

    # Keep SIGUSR2 separate from SIGUSR1 so async poll completion wakes the
    # loop to reap without setting _GCM_SIGUSR1_DIRTY and triggering a roam.
    _ASUP_POLL_NOTIFY=0
    _ASUP_POLL_TRAP_ARMED=1
    trap '_ASUP_POLL_NOTIFY=1' USR2

    local next_delta_ts=$((SECONDS + poll_sec))
    while [[ -e "${cfg_dir}/enabled" ]]; do
        _ASUP_POLL_NOTIFY=0
        _asup_sync_reconcile "${cfg_dir}" "${run_dir}" "${sup_lock_fd}"
        local sync_due=0
        if [[ -z "${_ASUP_SYNC_PID}" && -z "${_ASUP_POLL_PID}" ]] &&
            ((_ASUP_SYNC_AUTH_ERR == 0 && _ASUP_SYNC_NEXT_TS > 0)); then
            sync_due="${_ASUP_SYNC_NEXT_TS}"
        fi
        if ((_GCM_SIGUSR1_DIRTY == 0 && \
            _ASUP_SYNC_UPDATED == 0 && _ASUP_POLL_NOTIFY == 0)); then
            local sleep_sec=0
            sleep_sec="$(
                _asup_next_sleep_sec "${SECONDS}" "${next_delta_ts}" \
                    "${sync_due}"
            )"
            # Cap sleep at 5s while a poll child runs to bound the race if
            # SIGUSR2 arrives before gcm_interruptible_sleep starts.
            if [[ -n "${_ASUP_POLL_PID}" ]] && ((sleep_sec > 5)); then
                sleep_sec=5
            fi
            if ((sleep_sec > 0)); then
                gcm_interruptible_sleep "${sleep_sec}" || true
            fi
        fi
        [[ -e "${cfg_dir}/enabled" ]] || break

        local force_flag=0
        # Keep _ASUP_SYNC_UPDATED separate from _GCM_SIGUSR1_DIRTY so a
        # completed poll runs --delta without forcing an immediate re-poll.
        if ((_GCM_SIGUSR1_DIRTY == 1)); then
            _GCM_SIGUSR1_DIRTY=0
            force_flag=1
            _ASUP_SYNC_NEXT_TS=0
            _ASUP_POLL_ROAM_PENDING=1
        elif ((_ASUP_SYNC_UPDATED == 1)); then
            _ASUP_SYNC_UPDATED=0
        elif ((SECONDS < next_delta_ts)); then
            continue
        fi

        local d_rc=0
        _asup_run_reconcile_child "${sup_lock_fd}" "${force_flag}" \
            --delta || d_rc=$?
        if ((d_rc != 0)); then
            log_warn "Supervisor delta reconcile failed (exit ${d_rc});" \
                "will retry."
        fi
        next_delta_ts=$((SECONDS + poll_sec))
    done
    _ASUP_POLL_TRAP_ARMED=0
    trap - USR2
}

android_supervisor_run() {
    local fg="${1:-0}"
    local cfg_dir="${GCM_CONFIG_DIR:-$(gcm_default_config_dir)}"
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would run Android supervisor loop"
        return 0
    fi
    create_directory "${cfg_dir}" "${run_dir}" || return 1

    local sup_lock_fd=""
    exec {sup_lock_fd}>"${run_dir}/supervisor.lock" || return 1
    if ! flock --nonblock "${sup_lock_fd}"; then
        exec {sup_lock_fd}>&-
        log_info "Android gcm supervisor already running;" \
            "skipping duplicate instance."
        return 0
    fi

    if ((${_GCM_ANDROID_CONNECT_SPAWNED:-0} == 1)) &&
        [[ ! -e "${cfg_dir}/enabled" ]]; then
        _asup_release_fd "${sup_lock_fd}"
        return 0
    fi

    local fg_trap="" sup_trap="" run_q=""
    if ((fg == 1)); then
        local _fg_cfg_q=""
        printf -v _fg_cfg_q '%q' "${cfg_dir}"
        gcm_push_trap \
            "[[ ! -e ${_fg_cfg_q}/enabled ]] || android_cmd_disconnect 1" \
            fg_trap
    fi
    printf -v run_q '%q' "${run_dir}"
    gcm_push_trap "_asup_cleanup ${run_q} ${sup_lock_fd}" sup_trap

    if ((${_GCM_ANDROID_CONNECT_SPAWNED:-0} == 0)); then
        if ! write_file_atomic "${cfg_dir}/enabled" "0644" $'1\n'; then
            _asup_teardown_run_state "${run_dir}" "${sup_lock_fd}" \
                "${sup_trap}" "${fg_trap}"
            return 1
        fi
    fi
    if [[ -z "${GCM_ANDROID_HAS_NETNS:-}" ]]; then
        if gcm_android_has_netns >/dev/null 2>&1; then
            GCM_ANDROID_HAS_NETNS=1
        else
            GCM_ANDROID_HAS_NETNS=0
        fi
    fi
    export GCM_ANDROID_HAS_NETNS

    if [[ -z "${_GCM_RECONCILE_DELTA_LOADED:-}" ]]; then
        # shellcheck source=../lib/reconcile_delta.sh
        source "${GCM_LIB_DIR}/reconcile_delta.sh"
    fi

    _GCM_SIGUSR1_DIRTY=0
    _ASUP_NETMON_PID=""
    _ASUP_SYNC_PID=""
    _ASUP_SYNC_AUTH_ERR=0
    _ASUP_SYNC_TOK_SUM=""
    _ASUP_SYNC_FAILS=0
    _ASUP_SYNC_NEXT_TS=0
    _ASUP_SYNC_UPDATED=0
    _ASUP_POLL_PID=""
    _ASUP_POLL_PREV_REV=""
    _ASUP_POLL_ROAM_PENDING=0
    _ASUP_POLL_TRAP_ARMED=0
    _ASUP_POLL_NOTIFY=0
    _ASUP_PREFS_CACHE_KEY=""
    _ASUP_PREFS_CACHE_MODE=""
    _ASUP_PREFS_CACHE_POLL=""

    trap '_GCM_SIGUSR1_DIRTY=1' USR1
    local sup_pid="${BASHPID}"
    if ! write_file_atomic "${run_dir}/supervisor.pid" "0600" \
        "${sup_pid}"$'\n'; then
        _asup_teardown_run_state "${run_dir}" "${sup_lock_fd}" \
            "${sup_trap}" "${fg_trap}"
        return 1
    fi
    _asup_start_netmon "${sup_pid}" "${run_dir}" "${cfg_dir}" "${sup_lock_fd}"

    if _asup_init_loop "${cfg_dir}" "${sup_lock_fd}"; then
        # Pre-warm parent-shell wg/awg cache before delta-loop subshells run.
        local _asup_wg=""
        gcm_resolve_wg_bin wg _asup_wg || true
        gcm_resolve_wg_bin awg _asup_wg || true
        _asup_delta_loop "${cfg_dir}" "${run_dir}" "${sup_lock_fd}"
    fi
    _asup_teardown_run_state "${run_dir}" "${sup_lock_fd}" \
        "${sup_trap}" "${fg_trap}"
}

_asup_with_start_lock() {
    local run_dir="${1:?missing run dir}"
    local cb="${2:?missing callback}"
    shift 2
    local lock_fd="" lock_trap="" rc=0
    exec {lock_fd}>"${run_dir}/supervisor.start.lock" || return 1
    gcm_push_trap "_asup_release_fd ${lock_fd}" lock_trap
    if flock "${lock_fd}"; then
        "${cb}" "${lock_fd}" "$@" || rc=$?
    else
        rc=$?
    fi
    _asup_release_fd "${lock_fd}"
    gcm_disarm_trap "${lock_trap}"
    return "${rc}"
}

_asup_enable_locked() {
    local cfg_dir="${2:?missing cfg dir}"
    if ((${_GCM_ANDROID_CONNECT_SPAWNED:-0} == 0)); then
        write_file_atomic "${cfg_dir}/enabled" "0644" $'1\n' || return 1
    fi
}

_asup_is_running() {
    local run_dir="${1:?missing run dir}"
    local existing_pid="" lock_busy=0 probe_fd=""
    if ! (
        exec {probe_fd}>"${run_dir}/supervisor.lock" &&
            flock --nonblock "${probe_fd}"
    ); then
        lock_busy=1
    fi
    if gcm_pidfile_matches "${run_dir}/supervisor.pid" "gcm" existing_pid ||
        ((lock_busy == 1)); then
        if [[ -n "${existing_pid}" ]]; then
            log_info "Android gcm supervisor already running" \
                "(PID ${existing_pid})."
            kill -USR1 "${existing_pid}" 2>/dev/null || true
        else
            log_info "Android gcm supervisor already running."
        fi
        return 0
    fi
    return 1
}

_asup_spawn_detached() {
    local start_fd="${1:?missing start fd}"
    local cfg_dir="${2:?missing cfg dir}"
    local state_dir="${3:?missing state dir}"
    local log_f="${4:?missing log file}"
    local out_var="${5:?missing out var}"
    local gcm_bin="" launcher="nohup"
    gcm_bin="$(_asup_gcm_bin)" || return 1
    [[ -n "${gcm_bin}" ]] || return 1
    if command -v setsid >/dev/null 2>&1; then
        launcher="setsid"
    fi
    # Close start_fd in the detached child so the long-lived supervisor does
    # not inherit and hold supervisor.start.lock after parent exits.
    (
        { exec {start_fd}>&-; } 2>/dev/null || true
        export _GCM_ANDROID_CONNECT_SPAWNED=1
        exec "${launcher}" "${gcm_bin}" -c "${cfg_dir}" -s "${state_dir}" \
            connect --foreground
    ) </dev/null >>"${log_f}" 2>&1 &
    printf -v "${out_var}" '%s' "$!"
}

_asup_wait_supervisor_ready() {
    local run_dir="${1:?missing run dir}"
    local child_pid="${2:?missing child pid}"
    local i=0
    while ((i < 20)); do
        if gcm_pidfile_matches "${run_dir}/supervisor.pid" "gcm"; then
            return 0
        fi
        kill -0 "${child_pid}" 2>/dev/null || break
        sleep 0.1
        i=$((i + 1))
    done
    gcm_pidfile_matches "${run_dir}/supervisor.pid" "gcm"
}

_asup_connect_detached_locked() {
    local start_fd="${1:?missing start fd}"
    local cfg_dir="${2:?missing cfg dir}"
    local run_dir="${3:?missing run dir}"
    local had_enabled=0
    if ((${_GCM_ANDROID_CONNECT_SPAWNED:-0} == 0)); then
        if [[ -e "${cfg_dir}/enabled" ]]; then
            had_enabled=1
        fi
        write_file_atomic "${cfg_dir}/enabled" "0644" $'1\n' || return 1
    fi
    if _asup_is_running "${run_dir}"; then
        return 0
    fi
    local state_dir="${GCM_STATE_DIR:-$(gcm_default_state_dir)}"
    local log_f="${run_dir}/gcm.log" child_pid=""
    _asup_spawn_detached "${start_fd}" "${cfg_dir}" "${state_dir}" \
        "${log_f}" child_pid || {
        if ((had_enabled == 0)); then
            force_remove "${cfg_dir}/enabled"
        fi
        return 1
    }
    if ! _asup_wait_supervisor_ready "${run_dir}" "${child_pid}"; then
        if ! kill -0 "${child_pid}" 2>/dev/null; then
            wait "${child_pid}" 2>/dev/null || true
        fi
        if ((had_enabled == 0)); then
            force_remove "${cfg_dir}/enabled"
        fi
        log_error "Android gcm supervisor failed to start (log: ${log_f})."
        return 1
    fi
    log_info "Started Android gcm supervisor (log: ${log_f})."
}

android_cmd_connect() {
    local fg="${1:-0}"
    local cfg_dir="${GCM_CONFIG_DIR:-$(gcm_default_config_dir)}"
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would enable and start Android gcm supervisor"
        return 0
    fi

    create_directory "${cfg_dir}" "${run_dir}" || return 1
    # Detached child re-enters connect --foreground with this guard set so it
    # bypasses supervisor.start.lock (still held by parent) and skips
    # rewriting enabled.
    if ((${_GCM_ANDROID_CONNECT_SPAWNED:-0} == 1)); then
        [[ -e "${cfg_dir}/enabled" ]] || return 0
        if ((fg == 1)); then
            android_supervisor_run 1
            return $?
        fi
    fi

    if ((fg == 1)); then
        _asup_with_start_lock "${run_dir}" _asup_enable_locked "${cfg_dir}" ||
            return $?
        android_supervisor_run 1
        return $?
    fi

    _asup_with_start_lock "${run_dir}" _asup_connect_detached_locked \
        "${cfg_dir}" "${run_dir}"
}

_asup_disconnect_locked() {
    local cfg_dir="${2:?missing cfg dir}"
    local run_dir="${3:?missing run dir}"
    force_remove "${cfg_dir}/enabled"
    gcm_stop_pidfile "${run_dir}/supervisor.pid" "gcm"
    local sync_pid="" nm_pid=""
    local -a child_pids=()
    if gcm_pidfile_matches "${run_dir}/sync.pid" "p2p sync" sync_pid; then
        child_pids+=("${sync_pid}")
    fi
    if gcm_pidfile_matches "${run_dir}/netmon.pid" "gcm" nm_pid; then
        child_pids+=("${nm_pid}")
    fi
    if ((${#child_pids[@]} > 0)); then
        _asup_stop_pid_tree "${child_pids[@]}"
    fi
    gcm_stop_pidfile "${run_dir}/sync.pid" "p2p sync"
    force_remove "${run_dir}/netmon.pid"
    _asup_stop_stray_gcm_procs "${cfg_dir}"
    if [[ -z "${_GCM_ANDROID_DNS_LOADED:-}" ]]; then
        # shellcheck source=../lib/android_dns.sh
        source "${GCM_LIB_DIR}/android_dns.sh"
    fi
    android_unbound_stop
    if [[ -z "${_GCM_RECONCILE_TEARDOWN_LOADED:-}" ]]; then
        # shellcheck source=../lib/reconcile_teardown.sh
        source "${GCM_LIB_DIR}/reconcile_teardown.sh"
    fi
    # Hold supervisor.start.lock across GCM_RECONCILE_LOCK teardown and
    # release it last so a concurrent connect cannot race teardown.
    local td_rc=0
    with_flock "${GCM_RECONCILE_LOCK}" teardown_system_impl || td_rc=$?
    return "${td_rc}"
}

android_cmd_disconnect() {
    local sys_mode="${1:-0}"
    local cfg_dir="${GCM_CONFIG_DIR:-$(gcm_default_config_dir)}"
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"

    if ((sys_mode == 1)); then
        if [[ -z "${_GCM_RECONCILE_TEARDOWN_LOADED:-}" ]]; then
            # shellcheck source=../lib/reconcile_teardown.sh
            source "${GCM_LIB_DIR}/reconcile_teardown.sh"
        fi
        with_flock "${GCM_RECONCILE_LOCK}" teardown_system_impl
        return $?
    fi

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would disable and stop Android gcm supervisor"
        return 0
    fi

    create_directory "${run_dir}" || return 1
    _asup_with_start_lock "${run_dir}" _asup_disconnect_locked \
        "${cfg_dir}" "${run_dir}"
}
