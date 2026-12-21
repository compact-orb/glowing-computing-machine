#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools python3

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

printf 'All test_interruptible_sleep.sh tests passed.\n'
