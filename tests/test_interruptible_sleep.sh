#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools python3 flock

tmp_dir="" stub_bin=""
test_init_sandbox

real_sleep="$(command -v sleep)"
cat >"${stub_bin}/sleep" <<EOF
#!/usr/bin/env bash
set -euo pipefail
IFS=\$'\n\t'
if [[ -n "\${SLEEP_ARG_FILE:-}" ]]; then
    arg="\${1:-}"
    if [[ "\${arg}" == "--" ]]; then
        arg="\${2:-}"
    fi
    printf '%s\n' "\${arg}" >"\${SLEEP_ARG_FILE}.tmp"
    mv -f "\${SLEEP_ARG_FILE}.tmp" "\${SLEEP_ARG_FILE}"
fi
if [[ -n "\${SLEEP_PID_FILE:-}" ]]; then
    printf '%s\n' "\$\$" >"\${SLEEP_PID_FILE}.tmp"
    mv -f "\${SLEEP_PID_FILE}.tmp" "\${SLEEP_PID_FILE}"
fi
exec "${real_sleep}" "\$@"
EOF
chmod 0755 "${stub_bin}/sleep"

_wait_for_file() {
    local path="$1"
    local i=0
    while [[ ! -s "${path}" ]]; do
        i=$((i + 1))
        if ((i > 200)); then
            printf 'FAIL [wait_for_file]: timed out waiting for %s\n' \
                "${path}" >&2
            return 1
        fi
        "${real_sleep}" 0.02
    done
}

_assert_pid_dead() {
    local pid="$1" label="$2"
    local i=0
    while kill -0 "${pid}" 2>/dev/null; do
        i=$((i + 1))
        if ((i > 50)); then
            kill -KILL "${pid}" 2>/dev/null || true
            printf 'FAIL [%s]: orphan sleep pid %s still alive\n' \
                "${label}" "${pid}" >&2
            exit 1
        fi
        "${real_sleep}" 0.02
    done
}

# 1. Normal completion returns 0 and disarms the pushed trap cleanly.
(
    export GCM_STRICT_TRAPS=1
    gcm_init_traps
    gcm_interruptible_sleep 0.05
    _assert_eq "0" "${#_GCM_TRAP_CMDS[@]}" "normal sleep disarms trap"
)

# 2. SIGTERM during gcm_interruptible_sleep runs traps in LIFO order, exits
#    143 promptly, and leaves no orphan sleep child process.
_run_signal_test() {
    local sig="$1" expected_rc="$2" mode="$3" label="$4"
    local marker_file="${tmp_dir}/marker_${label}.log"
    local pid_file="${tmp_dir}/sleep_pid_${label}"
    local arg_file="${tmp_dir}/sleep_arg_${label}"
    rm -f "${marker_file}" "${pid_file}" "${arg_file}"

    local proc_pid="" script=""
    if [[ "${mode}" == "backoff" ]]; then
        script='
set -euo pipefail
IFS=$'\''\n\t'\''
source "${REPO_ROOT}/lib/common.sh"
source "${REPO_ROOT}/lib/config.sh"
source "${REPO_ROOT}/lib/p2p_sync.sh"
gcm_init_traps
gcm_push_trap "printf '\''first\n'\'' >> \"${MARKER_FILE}\""
gcm_push_trap "printf '\''second\n'\'' >> \"${MARKER_FILE}\""
_p2p_backoff_sleep 30
'
    else
        script='
set -euo pipefail
IFS=$'\''\n\t'\''
source "${REPO_ROOT}/lib/common.sh"
gcm_init_traps
gcm_push_trap "printf '\''first\n'\'' >> \"${MARKER_FILE}\""
gcm_push_trap "printf '\''second\n'\'' >> \"${MARKER_FILE}\""
gcm_interruptible_sleep 30
'
    fi

    PATH="${stub_bin}:${PATH}" \
        SLEEP_PID_FILE="${pid_file}" \
        SLEEP_ARG_FILE="${arg_file}" \
        REPO_ROOT="${REPO_ROOT}" \
        MARKER_FILE="${marker_file}" \
        python3 -c '
import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp("bash", ["bash", "-c", sys.argv[1]])
' "${script}" &
    proc_pid="$!"

    _wait_for_file "${pid_file}"
    local sleep_pid=""
    sleep_pid="$(<"${pid_file}")"

    local start_ms end_ms elapsed_ms rc=0
    start_ms="$(_now_ms)"
    kill "-${sig}" "${proc_pid}"
    wait "${proc_pid}" || rc=$?
    end_ms="$(_now_ms)"
    elapsed_ms=$((end_ms - start_ms))

    _assert_eq "${expected_rc}" "${rc}" "${label} exit code"
    if ((elapsed_ms >= 2000)); then
        printf 'FAIL [%s]: delayed %dms (expected <2000ms)\n' \
            "${label}" "${elapsed_ms}" >&2
        exit 1
    fi

    local marker_out=""
    marker_out="$(<"${marker_file}")"
    _assert_eq $'second\nfirst' "${marker_out}" "${label} LIFO trap cleanup"
    _assert_pid_dead "${sleep_pid}" "${label}"

    if [[ "${mode}" == "backoff" ]]; then
        local dur=""
        dur="$(<"${arg_file}")"
        if [[ ! "${dur}" =~ ^([0-9]+)\.([0-9]{3})$ ]]; then
            printf 'FAIL [%s]: bad backoff duration %q\n' \
                "${label}" "${dur}" >&2
            exit 1
        fi
        local dur_ms=$((10#${BASH_REMATCH[1]} * 1000 + 10#${BASH_REMATCH[2]}))
        if ((dur_ms < 22500 || dur_ms > 37500)); then
            printf 'FAIL [%s]: backoff %dms outside [22500,37500]\n' \
                "${label}" "${dur_ms}" >&2
            exit 1
        fi
    fi
}

_run_signal_test TERM 143 direct "sigterm_direct"
_run_signal_test INT 130 direct "sigint_direct"
_run_signal_test TERM 143 backoff "sigterm_backoff"

# 3. Non-fatal signal interrupting wait terminates sleep child and disarms trap.
usr1_pid_file="${tmp_dir}/sleep_pid_usr1"
usr1_out_file="${tmp_dir}/usr1.out"
rm -f "${usr1_pid_file}" "${usr1_out_file}"

PATH="${stub_bin}:${PATH}" \
    SLEEP_PID_FILE="${usr1_pid_file}" \
    REPO_ROOT="${REPO_ROOT}" \
    OUT_FILE="${usr1_out_file}" \
    bash -c '
set -euo pipefail
IFS=$'\''\n\t'\''
export GCM_STRICT_TRAPS=1
source "${REPO_ROOT}/lib/common.sh"
gcm_init_traps
usr1_seen=0
trap '\''usr1_seen=1'\'' USR1
rc=0
gcm_interruptible_sleep 30 || rc=$?
printf '\''rc=%d usr1=%d traps=%d\n'\'' \
    "${rc}" "${usr1_seen}" "${#_GCM_TRAP_CMDS[@]}" >"${OUT_FILE}"
' &
usr1_proc="$!"

_wait_for_file "${usr1_pid_file}"
usr1_sleep_pid="$(<"${usr1_pid_file}")"
kill -USR1 "${usr1_proc}"
wait "${usr1_proc}"

usr1_num="$(kill -l USR1)"
expected_usr1_rc=$((128 + usr1_num))
usr1_out="$(<"${usr1_out_file}")"
_assert_eq "rc=${expected_usr1_rc} usr1=1 traps=0" "${usr1_out}" \
    "non-fatal USR1 interrupts wait and disarms trap"
_assert_pid_dead "${usr1_sleep_pid}" "non-fatal USR1"

# 4. Invalid sleep input disarms trap and returns non-zero status.
(
    export GCM_STRICT_TRAPS=1
    gcm_init_traps
    rc=0
    gcm_interruptible_sleep "not-a-number" 2>/dev/null || rc=$?
    if ((rc == 0)); then
        printf 'FAIL [invalid input]: expected non-zero rc\n' >&2
        exit 1
    fi
    _assert_eq "0" "${#_GCM_TRAP_CMDS[@]}" "invalid input disarms trap"
)

# 5. SIGTERM and SIGINT during gcm_cmd_connect --foreground --delta terminate
#    and reap the child before teardown without post-teardown side effects.
_run_fg_delta_signal_test() {
    local sig="$1" expected_rc="$2" label="$3"
    local event_log="${tmp_dir}/fg_events_${label}.log"
    local pid_file="${tmp_dir}/fg_delta_pid_${label}"
    local lock_file="${tmp_dir}/fg_reconcile_${label}.lock"
    local err_log="${tmp_dir}/fg_err_${label}.log"
    rm -f "${event_log}" "${pid_file}" "${lock_file}" "${err_log}"

    local script='
set -euo pipefail
IFS=$'\''\n\t'\''
export GCM_STRICT_TRAPS=1
export GCM_DRY_RUN=0
source "${REPO_ROOT}/lib/reconciler.sh"
gcm_init_traps
eval "$(declare -f gcm_interruptible_sleep |
    sed '\''1s/^gcm_interruptible_sleep/_real_gcm_interruptible_sleep/'\'')"
gcm_interruptible_sleep() {
    [[ "${1:-}" == "45" ]] && return 0
    _real_gcm_interruptible_sleep "$@"
}
require_root() { :; }
require_commands() { :; }
_reconcile_init_impl() {
    printf '\''init\n'\'' >>"${EVENT_LOG}"
}
_reconcile_delta_impl() {
    local -n _r="$1" _p="$2"
    _r=("app1")
    _p=("198.51.100.1")
    gcm_push_trap "printf '\''delta_cleanup\n'\'' >>\"\${EVENT_LOG}\""
    printf '\''delta_enter\n'\'' >>"${EVENT_LOG}"
    printf '\''%s\n'\'' "${BASHPID}" >"${DELTA_PID_FILE}.tmp"
    mv -f "${DELTA_PID_FILE}.tmp" "${DELTA_PID_FILE}"
    gcm_interruptible_sleep 30
}
_app_restart_batch() {
    printf '\''app_restart_batch\n'\'' >>"${EVENT_LOG}"
}
_p2p_sync_endpoint_deferred() {
    printf '\''p2p_sync_endpoint_deferred\n'\'' >>"${EVENT_LOG}"
}
_teardown_system_impl() {
    printf '\''teardown_start\n'\'' >>"${EVENT_LOG}"
}
gcm_cmd_connect --foreground
'

    PATH="${stub_bin}:${PATH}" \
        REPO_ROOT="${REPO_ROOT}" \
        GCM_RECONCILE_LOCK="${lock_file}" \
        EVENT_LOG="${event_log}" \
        DELTA_PID_FILE="${pid_file}" \
        python3 -c '
import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp("bash", ["bash", "-c", sys.argv[1]])
' "${script}" >/dev/null 2>"${err_log}" &
    local proc_pid="$!"

    _wait_for_file "${pid_file}"
    local delta_pid=""
    delta_pid="$(<"${pid_file}")"

    local start_ms end_ms elapsed_ms rc=0
    start_ms="$(_now_ms)"
    kill "-${sig}" "${proc_pid}"
    wait "${proc_pid}" || rc=$?
    end_ms="$(_now_ms)"
    elapsed_ms=$((end_ms - start_ms))

    _assert_eq "${expected_rc}" "${rc}" "${label} exit code"
    if ((elapsed_ms >= 2000)); then
        printf 'FAIL [%s]: delayed %dms (expected <2000ms)\n' \
            "${label}" "${elapsed_ms}" >&2
        exit 1
    fi
    _assert_pid_dead "${delta_pid}" "${label}"

    local expected_events=$'init\ndelta_enter\ndelta_cleanup\nteardown_start'
    local actual_events=""
    actual_events="$(<"${event_log}")"
    _assert_eq "${expected_events}" "${actual_events}" \
        "${label} cleanup before teardown without post-teardown side effects"

    if grep -q "gcm_disarm_trap" "${err_log}"; then
        printf 'FAIL [%s]: unexpected trap warning:\n%s\n' \
            "${label}" "$(<"${err_log}")" >&2
        exit 1
    fi
}

_run_fg_delta_signal_test TERM 143 "fg_delta_sigterm"
_run_fg_delta_signal_test INT 130 "fg_delta_sigint"

# 6. Normal, failing, and non-fatal SIGUSR1-interrupted foreground --delta
#    iterations keep the trap stack balanced under GCM_STRICT_TRAPS=1.
fg_bal_pid_file="${tmp_dir}/fg_bal_delta_pid"
fg_bal_trap_log="${tmp_dir}/fg_bal_traps.log"
fg_bal_err_log="${tmp_dir}/fg_bal_err.log"
fg_bal_lock="${tmp_dir}/fg_bal_reconcile.lock"
rm -f "${fg_bal_pid_file}" "${fg_bal_trap_log}" "${fg_bal_err_log}" \
    "${fg_bal_lock}"

PATH="${stub_bin}:${PATH}" \
    REPO_ROOT="${REPO_ROOT}" \
    GCM_RECONCILE_LOCK="${fg_bal_lock}" \
    DELTA_PID_FILE="${fg_bal_pid_file}" \
    TRAP_LOG="${fg_bal_trap_log}" \
    bash -c '
set -euo pipefail
IFS=$'\''\n\t'\''
export GCM_STRICT_TRAPS=1
export GCM_DRY_RUN=0
source "${REPO_ROOT}/lib/reconciler.sh"
gcm_init_traps
eval "$(declare -f gcm_interruptible_sleep |
    sed '\''1s/^gcm_interruptible_sleep/_real_gcm_interruptible_sleep/'\'')"
iter=0
usr1_seen=0
trap '\''usr1_seen=1'\'' USR1
gcm_interruptible_sleep() {
    if [[ "${1:-}" == "45" ]]; then
        iter=$((iter + 1))
        if ((iter == 4)); then
            printf '\''iter=%d traps=%d usr1=%d\n'\'' \
                "${iter}" "${#_GCM_TRAP_CMDS[@]}" "${usr1_seen}" \
                >>"${TRAP_LOG}"
            exit 0
        fi
        printf '\''iter=%d traps=%d\n'\'' \
            "${iter}" "${#_GCM_TRAP_CMDS[@]}" >>"${TRAP_LOG}"
        return 0
    fi
    _real_gcm_interruptible_sleep "$@"
}
require_root() { :; }
require_commands() { :; }
_reconcile_init_impl() { :; }
_reconcile_delta_impl() {
    case "${iter}" in
    1) return 0 ;;
    2) return 1 ;;
    3)
        printf '\''%s\n'\'' "${BASHPID}" >"${DELTA_PID_FILE}.tmp"
        mv -f "${DELTA_PID_FILE}.tmp" "${DELTA_PID_FILE}"
        gcm_interruptible_sleep 30
        ;;
    esac
}
_teardown_system_impl() { :; }
gcm_cmd_connect --foreground
' >/dev/null 2>"${fg_bal_err_log}" &
fg_bal_proc="$!"

_wait_for_file "${fg_bal_pid_file}"
fg_bal_delta_pid="$(<"${fg_bal_pid_file}")"
kill -USR1 "${fg_bal_proc}"
wait "${fg_bal_proc}"

_assert_pid_dead "${fg_bal_delta_pid}" "fg_delta_usr1"
expected_traps=$'iter=1 traps=1\niter=2 traps=1\n'
expected_traps+=$'iter=3 traps=1\niter=4 traps=1 usr1=1'
actual_traps="$(<"${fg_bal_trap_log}")"
_assert_eq "${expected_traps}" "${actual_traps}" \
    "foreground delta keeps trap stack balanced"
if ! grep -q "Foreground delta failed; will retry." "${fg_bal_err_log}"; then
    printf 'FAIL [fg_delta_balance]: missing retry warning in stderr\n' >&2
    exit 1
fi
if grep -q "gcm_disarm_trap" "${fg_bal_err_log}"; then
    printf 'FAIL [fg_delta_balance]: unexpected trap warning:\n%s\n' \
        "$(<"${fg_bal_err_log}")" >&2
    exit 1
fi

# 7. SIGTERM during gcm_cmd_connect --foreground --delta when
#    _reconcile_delta_impl runs a synchronous foreground external sleep
#    (no exec, no gcm_interruptible_sleep) terminates both subshell and child
#    promptly and runs outer teardown.
fg_ext_events="${tmp_dir}/fg_ext_events.log"
fg_ext_delta_pid_f="${tmp_dir}/fg_ext_delta.pid"
fg_ext_sleep_pid_f="${tmp_dir}/fg_ext_sleep.pid"
fg_ext_lock="${tmp_dir}/fg_ext_reconcile.lock"
fg_ext_err="${tmp_dir}/fg_ext_err.log"
rm -f "${fg_ext_events}" "${fg_ext_delta_pid_f}" "${fg_ext_sleep_pid_f}" \
    "${fg_ext_lock}" "${fg_ext_err}"

fg_ext_script='
set -euo pipefail
IFS=$'\''\n\t'\''
export GCM_STRICT_TRAPS=1
export GCM_DRY_RUN=0
source "${REPO_ROOT}/lib/reconciler.sh"
gcm_init_traps
gcm_interruptible_sleep() {
    [[ "${1:-}" == "45" ]] && return 0
    return 0
}
require_root() { :; }
require_commands() { :; }
_reconcile_init_impl() {
    printf '\''init\n'\'' >>"${EVENT_LOG}"
}
_reconcile_delta_impl() {
    local -n _r="$1" _p="$2"
    _r=("app1")
    _p=("198.51.100.1")
    gcm_push_trap "printf '\''delta_cleanup\n'\'' >>\"\${EVENT_LOG}\""
    printf '\''delta_enter\n'\'' >>"${EVENT_LOG}"
    printf '\''%s\n'\'' "${BASHPID}" >"${DELTA_PID_FILE}.tmp"
    mv -f "${DELTA_PID_FILE}.tmp" "${DELTA_PID_FILE}"
    sleep 30
}
_app_restart_batch() {
    printf '\''app_restart_batch\n'\'' >>"${EVENT_LOG}"
}
_p2p_sync_endpoint_deferred() {
    printf '\''p2p_sync_endpoint_deferred\n'\'' >>"${EVENT_LOG}"
}
_teardown_system_impl() {
    printf '\''teardown_start\n'\'' >>"${EVENT_LOG}"
}
gcm_cmd_connect --foreground
'

PATH="${stub_bin}:${PATH}" \
    REPO_ROOT="${REPO_ROOT}" \
    GCM_RECONCILE_LOCK="${fg_ext_lock}" \
    EVENT_LOG="${fg_ext_events}" \
    DELTA_PID_FILE="${fg_ext_delta_pid_f}" \
    SLEEP_PID_FILE="${fg_ext_sleep_pid_f}" \
    bash -c "${fg_ext_script}" >/dev/null 2>"${fg_ext_err}" &
fg_ext_proc="$!"

_wait_for_file "${fg_ext_delta_pid_f}"
_wait_for_file "${fg_ext_sleep_pid_f}"
fg_ext_delta_pid="$(<"${fg_ext_delta_pid_f}")"
fg_ext_sleep_pid="$(<"${fg_ext_sleep_pid_f}")"

fg_ext_start_ms="$(_now_ms)"
kill -TERM "${fg_ext_proc}"
fg_ext_rc=0
wait "${fg_ext_proc}" || fg_ext_rc=$?
fg_ext_end_ms="$(_now_ms)"
fg_ext_elapsed_ms=$((fg_ext_end_ms - fg_ext_start_ms))

_assert_eq "143" "${fg_ext_rc}" "fg_delta_ext_sigterm exit code"
if ((fg_ext_elapsed_ms >= 2000)); then
    printf 'FAIL [fg_delta_ext_sigterm]: delayed %dms (expected <2000ms)\n' \
        "${fg_ext_elapsed_ms}" >&2
    exit 1
fi
_assert_pid_dead "${fg_ext_delta_pid}" "fg_delta_ext_sigterm subshell"
_assert_pid_dead "${fg_ext_sleep_pid}" "fg_delta_ext_sigterm sleep child"

fg_ext_expected=$'init\ndelta_enter\ndelta_cleanup\nteardown_start'
fg_ext_actual="$(<"${fg_ext_events}")"
_assert_eq "${fg_ext_expected}" "${fg_ext_actual}" \
    "fg_delta_ext_sigterm runs delta_cleanup before teardown_start"

if grep -q "gcm_disarm_trap" "${fg_ext_err}"; then
    printf 'FAIL [fg_delta_ext_sigterm]: unexpected trap warning:\n%s\n' \
        "$(<"${fg_ext_err}")" >&2
    exit 1
fi

printf 'All test_interruptible_sleep.sh tests passed.\n'
