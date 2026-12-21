#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

tmp_dir="" stub_bin=""
test_init_sandbox

# 16. _app_restart_batch reaps immediate-exit, mixed-failure, and SIGKILLed
#     workers without wait -n errors at concurrency caps 4 and 2.
rb_err="${tmp_dir}/reap_batch.err"
for rb_cap in 4 2; do
    for ((rb_i = 0; rb_i < 10; rb_i++)); do
        : >"${rb_err}"
        bash -c '
            set -euo pipefail
            IFS=$'\''\n\t'\''
            repo="$1"
            cap="$2"
            source "${repo}/lib/common.sh"
            source "${repo}/lib/apps_ops.sh"
            _app_restart_one() {
                case "$1" in
                fail7) return 7 ;;
                fail9) return 9 ;;
                killme) kill -KILL "${BASHPID}" ;;
                *) return 0 ;;
                esac
            }
            GCM_APP_RESTART_CONCURRENCY="${cap}" \
                _app_restart_batch fail7 ok1 fail9 ok2 killme ok3
            ((${#_GCM_APP_RESTART_PIDS[@]} == 0)) || exit 91
        ' _ "${REPO_ROOT}" "${rb_cap}" >/dev/null 2>"${rb_err}"
        grep -q "Failed to restart app 'fail7' (rc=7)." "${rb_err}" ||
            die "cap=${rb_cap} iter=${rb_i}: missing fail7 rc=7 warning"
        grep -q "Failed to restart app 'fail9' (rc=9)." "${rb_err}" ||
            die "cap=${rb_cap} iter=${rb_i}: missing fail9 rc=9 warning"
        grep -q "Failed to restart app 'killme' (rc=137)." "${rb_err}" ||
            die "cap=${rb_cap} iter=${rb_i}: missing killme rc=137 warning"
        if grep -q "Failed to restart app 'ok" "${rb_err}"; then
            die "cap=${rb_cap} iter=${rb_i}: unexpected ok worker warn"
        fi
    done
done
printf 'PASS: _app_restart_batch reaps mixed/immediate/SIGKILL workers.\n'

# 17. SIGTERM during active _app_restart_batch terminates all workers.
rt_pids_f="${tmp_dir}/reap_term.pids"
: >"${rt_pids_f}"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    pids_f="$2"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/apps_ops.sh"
    gcm_init_traps
    _app_restart_one() {
        printf "%s\n" "${BASHPID}" >>"${pids_f}"
        exec sleep 30
    }
    GCM_APP_RESTART_CONCURRENCY=3 \
        _app_restart_batch term1 term2 term3 term4
' _ "${REPO_ROOT}" "${rt_pids_f}" >/dev/null 2>&1 &
p_rt="$!"

for ((_i = 0; _i < 60; _i++)); do
    (($(wc -l <"${rt_pids_f}") >= 3)) && break
    sleep 0.05
done
_assert_eq "3" "$(wc -l <"${rt_pids_f}")" \
    "3 concurrent workers started before SIGTERM"

kill -TERM "${p_rt}"
rt_rc=0
wait "${p_rt}" || rt_rc=$?
((rt_rc != 0)) || die "Expected non-zero exit after SIGTERM"

while IFS= read -r rt_wpid; do
    [[ -n "${rt_wpid}" ]] || continue
    for ((_i = 0; _i < 40; _i++)); do
        kill -0 "${rt_wpid}" 2>/dev/null || break
        sleep 0.05
    done
    if kill -0 "${rt_wpid}" 2>/dev/null; then
        kill -KILL "${rt_wpid}" 2>/dev/null || true
        die "Worker PID ${rt_wpid} survived _app_restart_batch SIGTERM"
    fi
done <"${rt_pids_f}"
printf 'PASS: SIGTERM during _app_restart_batch terminates all workers.\n'

# 18. SIGTERM during _app_restart_batch terminates workers running a
#     synchronous foreground external sleep (no exec, no interruptible sleep)
#     and runs outer teardown promptly with zero surviving child processes.
fg_real_sleep="$(command -v sleep)"
cat >"${stub_bin}/sleep" <<EOF
#!/usr/bin/env bash
set -euo pipefail
IFS=\$'\n\t'
if [[ -n "\${CHILD_PIDS_FILE:-}" && "\${1:-}" == "30" ]]; then
    printf '%s\n' "\$\$" >>"\${CHILD_PIDS_FILE}"
fi
exec "${fg_real_sleep}" "\$@"
EOF
chmod 0755 "${stub_bin}/sleep"

fg_worker_pids="${tmp_dir}/fg_workers.pids"
fg_child_pids="${tmp_dir}/fg_children.pids"
fg_teardown_f="${tmp_dir}/fg_teardown.log"
: >"${fg_worker_pids}"
: >"${fg_child_pids}"
: >"${fg_teardown_f}"

PATH="${stub_bin}:${PATH}" \
    CHILD_PIDS_FILE="${fg_child_pids}" \
    bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    wpids_f="$2"
    td_f="$3"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/apps_ops.sh"
    gcm_init_traps
    gcm_push_trap "printf '\''outer_teardown\n'\'' >>\"${td_f}\""
    _app_restart_one() {
        printf "%s\n" "${BASHPID}" >>"${wpids_f}"
        sleep 30
    }
    GCM_APP_RESTART_CONCURRENCY=3 \
        _app_restart_batch fg1 fg2 fg3 fg4
' _ "${REPO_ROOT}" "${fg_worker_pids}" "${fg_teardown_f}" >/dev/null 2>&1 &
p_fg="$!"

for ((_i = 0; _i < 100; _i++)); do
    if (($(wc -l <"${fg_worker_pids}") >= 3)) &&
        (($(wc -l <"${fg_child_pids}") >= 3)); then
        break
    fi
    "${fg_real_sleep}" 0.05
done
_assert_eq "3" "$(wc -l <"${fg_worker_pids}")" \
    "3 foreground-sleep workers started before SIGTERM"
_assert_eq "3" "$(wc -l <"${fg_child_pids}")" \
    "3 foreground sleep child processes started before SIGTERM"

fg_start_ms="$(_now_ms)"
kill -TERM "${p_fg}"
fg_rc=0
wait "${p_fg}" || fg_rc=$?
fg_end_ms="$(_now_ms)"
fg_elapsed_ms=$((fg_end_ms - fg_start_ms))

_assert_eq "143" "${fg_rc}" "foreground-sleep batch SIGTERM exit code"
if ((fg_elapsed_ms >= 2000)); then
    die "foreground-sleep batch SIGTERM stalled ${fg_elapsed_ms}ms (<2000ms)"
fi
_assert_eq "outer_teardown" "$(<"${fg_teardown_f}")" \
    "outer teardown ran after foreground-sleep batch SIGTERM"

for fg_pid_list in "${fg_worker_pids}" "${fg_child_pids}"; do
    while IFS= read -r fg_pid; do
        [[ -n "${fg_pid}" ]] || continue
        for ((_i = 0; _i < 40; _i++)); do
            kill -0 "${fg_pid}" 2>/dev/null || break
            "${fg_real_sleep}" 0.05
        done
        if kill -0 "${fg_pid}" 2>/dev/null; then
            kill -KILL "${fg_pid}" 2>/dev/null || true
            die "PID ${fg_pid} from ${fg_pid_list} survived SIGTERM"
        fi
    done <"${fg_pid_list}"
done
printf 'PASS: SIGTERM terminates foreground-sleep workers and children.\n'

printf 'All test_app_restart_batch.sh tests passed.\n'
