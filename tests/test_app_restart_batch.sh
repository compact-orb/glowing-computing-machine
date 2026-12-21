#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

tmp_dir=""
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

printf 'All test_app_restart_batch.sh tests passed.\n'
