# shellcheck shell=bash
# Android supervisor dual-mode P2P sync state machine and child helpers.

[[ -n "${_GCM_ANDROID_SUPERVISOR_SYNC_LOADED:-}" ]] && return 0
readonly _GCM_ANDROID_SUPERVISOR_SYNC_LOADED=1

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

android_sup_sync_reset_state() {
    _ASUP_SYNC_PID=""
    _ASUP_SYNC_AUTH_ERR=0
    _ASUP_SYNC_TOK_SUM=""
    _ASUP_SYNC_FAILS=0
    _ASUP_SYNC_NEXT_TS=0
    _ASUP_SYNC_UPDATED=0
    _ASUP_SYNC_LAST_MODE=""
    _ASUP_POLL_PID=""
    _ASUP_POLL_PREV_REV=""
    _ASUP_POLL_ROAM_PENDING=0
    _ASUP_POLL_TRAP_ARMED=0
    _ASUP_POLL_NOTIFY=0
    _ASUP_PREFS_CACHE_KEY=""
    _ASUP_PREFS_CACHE_MODE=""
    _ASUP_PREFS_CACHE_POLL=""
}

android_sup_sync_reset_state

android_sup_gcm_bin() {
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

android_sup_wait_child() {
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

android_sup_stop_pid_tree() {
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

android_sup_sync_stop_poll() {
    if [[ -n "${_ASUP_POLL_PID}" ]]; then
        android_sup_stop_pid_tree "${_ASUP_POLL_PID}"
        android_sup_wait_child "${_ASUP_POLL_PID}" 2>/dev/null || true
        _ASUP_POLL_PID=""
    fi
    _ASUP_POLL_PREV_REV=""
}

# shellcheck disable=SC2120
android_sup_sync_stop_children() {
    local -a pids=("$@")
    if [[ -n "${_ASUP_SYNC_PID}" ]]; then
        pids+=("${_ASUP_SYNC_PID}")
        _ASUP_SYNC_PID=""
    fi
    if [[ -n "${_ASUP_POLL_PID}" ]]; then
        pids+=("${_ASUP_POLL_PID}")
        _ASUP_POLL_PID=""
    fi
    _ASUP_POLL_PREV_REV=""
    if ((${#pids[@]} > 0)); then
        android_sup_stop_pid_tree "${pids[@]}"
    fi
}

android_sup_sync_arm_trap() {
    # Keep SIGUSR2 separate from SIGUSR1 so async poll completion wakes the
    # loop to reap without setting _GCM_SIGUSR1_DIRTY and triggering a roam.
    _ASUP_POLL_NOTIFY=0
    _ASUP_POLL_TRAP_ARMED=1
    trap '_ASUP_POLL_NOTIFY=1' USR2
}

android_sup_sync_disarm_trap() {
    # Stop and reap the poll child before clearing the USR2 trap so a late
    # SIGUSR2 from an exiting poll child cannot terminate the supervisor.
    android_sup_sync_stop_poll
    _ASUP_POLL_TRAP_ARMED=0
    _ASUP_POLL_NOTIFY=0
    trap - USR2
}

android_sup_sync_clear_notify() {
    _ASUP_POLL_NOTIFY=0
}

android_sup_sync_on_roam() {
    _ASUP_SYNC_NEXT_TS=0
    _ASUP_POLL_ROAM_PENDING=1
}

android_sup_sync_consume_updated() {
    if ((_ASUP_SYNC_UPDATED == 1)); then
        _ASUP_SYNC_UPDATED=0
        return 0
    fi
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

android_sup_sync_sleep_hint() {
    local _sh_now="$1"
    local _sh_poll_deadline="$2"
    local _sh_out="$3"
    if ((_ASUP_SYNC_UPDATED == 1 || _ASUP_POLL_NOTIFY == 1)); then
        printf -v "${_sh_out}" '%d' 0
        return 0
    fi
    local _sh_sync_due=0
    if [[ -z "${_ASUP_SYNC_PID}" && -z "${_ASUP_POLL_PID}" ]] &&
        ((_ASUP_SYNC_AUTH_ERR == 0 && _ASUP_SYNC_NEXT_TS > 0)); then
        _sh_sync_due="${_ASUP_SYNC_NEXT_TS}"
    fi
    local _sh_sleep=0
    _sh_sleep="$(
        _asup_next_sleep_sec "${_sh_now}" "${_sh_poll_deadline}" \
            "${_sh_sync_due}"
    )"
    # Cap sleep at 5s while a poll child runs to bound the race if
    # SIGUSR2 arrives before gcm_interruptible_sleep starts.
    if [[ -n "${_ASUP_POLL_PID}" ]] && ((_sh_sleep > 5)); then
        _sh_sleep=5
    fi
    printf -v "${_sh_out}" '%d' "${_sh_sleep}"
}

_asup_read_last_event_id() {
    local _rle_out="${1:?missing outvar}"
    local _rle_dir="" _rle_rev=""
    _rle_dir="${GCM_SYNC_STATE_DIR:-$(gcm_default_sync_state_dir)}"
    if [[ -r "${_rle_dir}/last_event_id" ]]; then
        _rle_rev="$(<"${_rle_dir}/last_event_id")"
    fi
    printf -v "${_rle_out}" '%s' "${_rle_rev}"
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
                "(${_rsp_err}); using environment or default sync preferences."
        fi
        gcm_cleanup_tmp "${_rsp_tmp}" "${_rsp_trap}"
    fi
    if ! validate_p2p_sync_mode "${_rsp_mode}"; then
        local _rsp_bad_mode=""
        _rsp_bad_mode="$(sanitize_log_value "${_rsp_mode}")"
        log_warn "Invalid P2P_SYNC_MODE '${_rsp_bad_mode}';" \
            "defaulting to poll."
        _rsp_mode="poll"
    fi
    if validate_p2p_poll_sec "${_rsp_poll_sec}"; then
        _rsp_poll_sec="$((10#${_rsp_poll_sec}))"
    else
        local _rsp_bad_poll=""
        _rsp_bad_poll="$(sanitize_log_value "${_rsp_poll_sec}")"
        log_warn "Invalid P2P_POLL_SEC '${_rsp_bad_poll}';" \
            "defaulting to 300."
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
        log_error "${label} rejected (exit 78 auth_error);" \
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
        # shellcheck disable=SC2119
        android_sup_sync_stop_children
        force_remove "${_sct_run_dir}/sync.pid"
        _ASUP_POLL_ROAM_PENDING=0
        _ASUP_POLL_NOTIFY=0
        _ASUP_SYNC_AUTH_ERR=0
        _ASUP_SYNC_TOK_SUM=""
        _ASUP_SYNC_FAILS=0
        _ASUP_SYNC_NEXT_TS=0
        _ASUP_SYNC_UPDATED=0
        _ASUP_SYNC_LAST_MODE=""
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
    android_sup_wait_child "${_ASUP_POLL_PID}" 2>/dev/null || sync_rc=$?
    _ASUP_POLL_PID=""
    _ASUP_POLL_PREV_REV=""
    if ((sync_rc == 0)); then
        _ASUP_SYNC_FAILS=0
        _ASUP_SYNC_NEXT_TS=$((SECONDS + sync_poll_sec))
        local cur_rev=""
        _asup_read_last_event_id cur_rev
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
        android_sup_stop_pid_tree "${_ASUP_SYNC_PID}"
        _ASUP_SYNC_PID=""
        force_remove "${run_dir}/sync.pid"
    fi

    local force_poll=0
    if ((tok_changed == 1 || _ASUP_POLL_ROAM_PENDING == 1)); then
        _ASUP_POLL_ROAM_PENDING=0
        android_sup_sync_stop_poll
        force_poll=1
    else
        _asup_poll_reap "${sync_poll_sec}"
    fi

    [[ -z "${_ASUP_POLL_PID}" ]] || return 0
    ((_ASUP_SYNC_AUTH_ERR == 0)) || return 0
    ((force_poll == 1 || _ASUP_SYNC_NEXT_TS == 0 || \
    SECONDS >= _ASUP_SYNC_NEXT_TS)) || return 0

    local gcm_bin="" state_dir="${GCM_STATE_DIR:-$(gcm_default_state_dir)}"
    local prev_rev=""
    _asup_read_last_event_id prev_rev
    gcm_bin="$(android_sup_gcm_bin)"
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

    android_sup_sync_stop_poll
    _ASUP_POLL_ROAM_PENDING=0

    if [[ -n "${_ASUP_SYNC_PID}" ]] &&
        _asup_pid_is_alive "${_ASUP_SYNC_PID}"; then
        ((tok_changed == 0)) && return 0
        android_sup_stop_pid_tree "${_ASUP_SYNC_PID}"
        _ASUP_SYNC_PID=""
        force_remove "${run_dir}/sync.pid"
    elif [[ -n "${_ASUP_SYNC_PID}" ]]; then
        local sync_rc=0
        android_sup_wait_child "${_ASUP_SYNC_PID}" 2>/dev/null || sync_rc=$?
        _ASUP_SYNC_PID=""
        force_remove "${run_dir}/sync.pid"
        if ((tok_changed == 0)); then
            _asup_sync_record_failure "gcm p2p sync" "${sync_rc}" 60
            return 0
        fi
    fi

    ((SECONDS >= _ASUP_SYNC_NEXT_TS)) || return 0

    local gcm_bin="" state_dir="${GCM_STATE_DIR:-$(gcm_default_state_dir)}"
    gcm_bin="$(android_sup_gcm_bin)"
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

android_sup_sync_reconcile() {
    local cfg_dir="${1:?missing cfg dir}"
    local run_dir="${2:?missing run dir}"
    local lock_fd="${3:-}"
    local tok_changed=0
    _asup_sync_check_token "${cfg_dir}" "${run_dir}" tok_changed || return 0

    local sync_mode="poll" sync_poll_sec=300
    _asup_read_sync_prefs "${cfg_dir}" sync_mode sync_poll_sec
    if [[ -n "${_ASUP_SYNC_LAST_MODE}" &&
        "${sync_mode}" != "${_ASUP_SYNC_LAST_MODE}" ]]; then
        _ASUP_SYNC_NEXT_TS=0
        _ASUP_SYNC_FAILS=0
    fi
    _ASUP_SYNC_LAST_MODE="${sync_mode}"

    if [[ "${sync_mode}" == "poll" ]]; then
        local max_next_ts=$((SECONDS + sync_poll_sec))
        if ((_ASUP_SYNC_NEXT_TS > max_next_ts)); then
            _ASUP_SYNC_NEXT_TS="${max_next_ts}"
        fi
        _asup_sync_reconcile_poll "${cfg_dir}" "${run_dir}" "${lock_fd}" \
            "${sync_poll_sec}" "${tok_changed}"
    else
        _asup_sync_reconcile_sse "${cfg_dir}" "${run_dir}" "${lock_fd}" \
            "${tok_changed}"
    fi
}
