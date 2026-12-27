#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools flock

tmp_dir=""
test_init_sandbox

# 18. with_flock --nonblock skips busy locks with --busy-msg, creates missing
#     parent directories, and disarms traps safely in subshells without
#     gcm_init_traps.
nb_lock="${tmp_dir}/nb.lock"
nb_ready="${tmp_dir}/nb.ready"
nb_ran="${tmp_dir}/nb.ran"
nb_out="${tmp_dir}/nb.out"
(
    exec {fd}>"${nb_lock}"
    flock "${fd}"
    : >"${nb_ready}"
    sleep 1
) &
p_nb_hold="$!"
for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${nb_ready}" ]] && break
    sleep 0.05
done
[[ -e "${nb_ready}" ]] || die "nb lock holder did not acquire lock"

with_flock --busy-msg "nb lock busy; skipping" --nonblock \
    "${nb_lock}" touch "${nb_ran}" >"${nb_out}" 2>&1
[[ ! -e "${nb_ran}" ]] || die "with_flock --nonblock ran command while busy"
grep -q "nb lock busy; skipping" "${nb_out}" ||
    die "with_flock --nonblock did not log --busy-msg"
kill "${p_nb_hold}" 2>/dev/null || true
wait "${p_nb_hold}" 2>/dev/null || true

nb_sub_lock="${tmp_dir}/missing_dir/sub.lock"
nb_sub_ran="${tmp_dir}/nb_sub.ran"
nb_sub_err="${tmp_dir}/nb_sub.err"
(
    export GCM_STRICT_TRAPS=1
    with_flock --nonblock "${nb_sub_lock}" touch "${nb_sub_ran}"
    [[ -z "${_GCM_HELD_LOCKS[${nb_sub_lock}]:-}" ]] ||
        die "_GCM_HELD_LOCKS not cleared after with_flock --nonblock"
) 2>"${nb_sub_err}"
[[ -e "${nb_sub_ran}" ]] || die "with_flock --nonblock did not run when free"
[[ -d "${tmp_dir}/missing_dir" ]] ||
    die "with_flock did not create missing lock parent directory"
[[ ! -s "${nb_sub_err}" ]] ||
    die "Unexpected stderr without gcm_init_traps: $(<"${nb_sub_err}")"
flock --nonblock "${nb_sub_lock}" true ||
    die "nb_sub_lock remained locked after with_flock --nonblock"
printf 'PASS: with_flock --nonblock skips busy, creates dirs, subshell-safe.\n'

# 19. with_flock preserves set -e inside guarded commands and cleans up
#     _GCM_HELD_LOCKS and lock FD via trap on set -e abort.
ab_lock="${tmp_dir}/abort.lock"
ab_clean="${tmp_dir}/abort.clean"
ab_unreach="${tmp_dir}/abort.unreach"
ab_rc=0
(
    gcm_init_traps

    _check_outer() {
        if [[ -z "${_GCM_HELD_LOCKS[${ab_lock}]:-}" ]] &&
            flock --nonblock "${ab_lock}" true; then
            printf 'cleaned\n' >"${ab_clean}"
        fi
    }
    _fail_inside() {
        false
        printf 'unreachable\n' >"${ab_unreach}"
    }
    gcm_push_trap "_check_outer"
    with_flock "${ab_lock}" _fail_inside
) &
wait "$!" || ab_rc=$?
((ab_rc != 0)) ||
    die "Expected non-zero exit on set -e abort inside with_flock"
[[ ! -e "${ab_unreach}" ]] ||
    die "set -e was disabled inside with_flock guarded command"
_assert_eq "cleaned" "$(<"${ab_clean}")" \
    "with_flock trap unset _GCM_HELD_LOCKS and unlocked FD on set -e abort"
printf 'PASS: with_flock preserves set -e and releases lock on abort.\n'

# 20. gcm_cleanup_tmp removes temp path before disarming trap and handles
#     empty arguments safely.
ct_order="${tmp_dir}/ct.order"
ct_dir_f="${tmp_dir}/ct.dir"
ct_err="${tmp_dir}/ct.err"
(
    export GCM_STRICT_TRAPS=1
    gcm_init_traps

    _orig_fr="$(declare -f force_remove)"
    _orig_dt="$(declare -f gcm_disarm_trap)"
    eval "${_orig_fr/force_remove/_real_force_remove}"
    eval "${_orig_dt/gcm_disarm_trap/_real_gcm_disarm_trap}"
    force_remove() {
        printf 'remove\n' >>"${ct_order}"
        _real_force_remove "$@"
    }
    gcm_disarm_trap() {
        printf 'disarm\n' >>"${ct_order}"
        _real_gcm_disarm_trap "$@"
    }

    d="" h=""
    gcm_mktemp_dir d h
    printf '%s\n' "${d}" >"${ct_dir_f}"
    gcm_cleanup_tmp "${d}" "${h}"
    gcm_cleanup_tmp "" ""
) 2>"${ct_err}"
ct_created="$(<"${ct_dir_f}")"
[[ ! -e "${ct_created}" ]] || die "gcm_cleanup_tmp did not remove temp dir"
_assert_eq $'remove\ndisarm' "$(<"${ct_order}")" \
    "gcm_cleanup_tmp removes path before disarming trap"
[[ ! -s "${ct_err}" ]] ||
    die "Unexpected stderr from gcm_cleanup_tmp: $(<"${ct_err}")"
printf 'PASS: gcm_cleanup_tmp removes temp path before disarming trap.\n'

# 21. write_file_atomic error path removes temp file before disarming trap
#     and leaves no leaked temp files.
wf_dir="${tmp_dir}/wf_err"
wf_dest="${wf_dir}/target.conf"
wf_order="${tmp_dir}/wf.order"
wf_err="${tmp_dir}/wf.err"
create_directory "${wf_dir}"
(
    export GCM_STRICT_TRAPS=1
    gcm_init_traps

    _orig_fr="$(declare -f force_remove)"
    _orig_dt="$(declare -f gcm_disarm_trap)"
    eval "${_orig_fr/force_remove/_real_force_remove}"
    eval "${_orig_dt/gcm_disarm_trap/_real_gcm_disarm_trap}"
    force_remove() {
        printf 'remove\n' >>"${wf_order}"
        _real_force_remove "$@"
    }
    gcm_disarm_trap() {
        printf 'disarm\n' >>"${wf_order}"
        _real_gcm_disarm_trap "$@"
    }
    set_permissions() { return 1; }

    if write_file_atomic "${wf_dest}" "0600" "payload"; then
        exit 1
    fi
) 2>"${wf_err}"
[[ ! -e "${wf_dest}" ]] || die "write_file_atomic created dest on error"
if compgen -G "${wf_dest}.tmp.*" >/dev/null; then
    die "write_file_atomic leaked temp file on error"
fi
_assert_eq $'remove\ndisarm' "$(<"${wf_order}")" \
    "write_file_atomic removes temp file before disarming trap on error"
[[ ! -s "${wf_err}" ]] ||
    die "Unexpected stderr from write_file_atomic error: $(<"${wf_err}")"
printf 'PASS: write_file_atomic cleans up temp file before disarming trap.\n'

# 22. Runtime and lock path resolvers evaluate dynamically at call time,
#     support nameref out-vars without subshells, and honor explicit overrides.
bash "${REPO_ROOT}/tests/helpers/check_common_core_fresh.sh" \
    resolvers "${REPO_ROOT}"
printf 'PASS: runtime and lock path resolvers handle defaults and overrides.\n'

# 23. Function-scoped sourcing of lib/common.sh keeps _GCM_TRAP_ORDER global
#     and cleans up gcm_mktemp_dir directories on exit.
fn_tmp_root="${tmp_dir}/fn_source_tmp"
fn_dir_f="${tmp_dir}/fn_source.dir"
create_directory "${fn_tmp_root}"
TMPDIR="${fn_tmp_root}" \
    bash "${REPO_ROOT}/tests/helpers/check_common_core_fresh.sh" \
    fn_source "${REPO_ROOT}" "${fn_dir_f}"
fn_created="$(<"${fn_dir_f}")"
[[ ! -e "${fn_created}" ]] ||
    die "Function-scoped sourcing leaked temp dir: ${fn_created}"
if compgen -G "${fn_tmp_root}/gcm.*" >/dev/null; then
    die "Function-scoped sourcing left gcm.* dirs in ${fn_tmp_root}"
fi
printf 'PASS: function-scoped sourcing preserves _GCM_TRAP_ORDER.\n'

# 24. Subshell gcm_mktemp_dir failure cleans up without gcm_init_traps while
#     preserving parent trap isolation.
sub_tmp_root="${tmp_dir}/sub_cleanup_tmp"
sub_dir_f="${tmp_dir}/sub_cleanup.dir"
sub_parent_log="${tmp_dir}/sub_parent.log"
create_directory "${sub_tmp_root}"
(
    export TMPDIR="${sub_tmp_root}"
    gcm_init_traps
    gcm_push_trap "printf 'parent\n' >>\"${sub_parent_log}\""

    # Subshell without gcm_push_trap must not run parent traps.
    (true)
    [[ ! -s "${sub_parent_log}" ]]

    # Failing subshell calling gcm_mktemp_dir without gcm_init_traps must
    # auto-initialize its own trap stack, remove its temp dir, and skip parent
    # traps.
    sub_rc=0
    (
        d=""
        gcm_mktemp_dir d
        printf '%s\n' "${d}" >"${sub_dir_f}"
        die "simulated subshell failure"
    ) >/dev/null 2>&1 &
    wait "$!" || sub_rc=$?
    ((sub_rc != 0))
    sub_created="$(<"${sub_dir_f}")"
    [[ ! -e "${sub_created}" ]]
    [[ ! -s "${sub_parent_log}" ]]
)
_assert_eq "parent" "$(<"${sub_parent_log}")" \
    "parent trap runs once on parent exit and never in subshells"
if compgen -G "${sub_tmp_root}/gcm.*" >/dev/null; then
    die "Failing subshell left gcm.* dirs in ${sub_tmp_root}"
fi
printf 'PASS: subshell gcm_mktemp_dir failure cleans up safely.\n'

# 25. All module-level declare -a/-A declarations in lib/*.sh include -g.
bad_decls=""
for lib_f in "${REPO_ROOT}"/lib/*.sh; do
    line_no=0
    while IFS= read -r line; do
        line_no=$((line_no + 1))
        if [[ "${line}" =~ ^declare[[:space:]]+-([^[:space:]]+) ]]; then
            flags="${BASH_REMATCH[1]}"
            if [[ "${flags}" == *[aA]* && "${flags}" != *g* ]]; then
                bad_decls+="${lib_f##*/}:${line_no}: ${line}"$'\n'
            fi
        fi
    done <"${lib_f}"
done
[[ -z "${bad_decls}" ]] ||
    die "Module-level array declarations missing -g:"$'\n'"${bad_decls}"
printf 'PASS: all module-level declare -a/-A in lib/*.sh include -g.\n'

# 26. _gcm_run_traps ignores second SIGTERM mid-trap so cleanup completes.
dbl_ready="${tmp_dir}/dbl.ready"
dbl_in="${tmp_dir}/dbl.in"
dbl_log="${tmp_dir}/dbl.log"
dbl_rc=0
(
    gcm_init_traps
    _dbl_second() {
        : >"${dbl_in}"
        sleep 0.2
        printf 'second\n' >>"${dbl_log}"
    }
    _dbl_first() {
        printf 'first\n' >>"${dbl_log}"
    }
    gcm_push_trap "_dbl_first"
    gcm_push_trap "_dbl_second"
    : >"${dbl_ready}"
    gcm_interruptible_sleep 5 || true
) &
p_dbl="$!"
for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${dbl_ready}" ]] && break
    sleep 0.05
done
[[ -e "${dbl_ready}" ]] || die "double-SIGTERM worker did not start"
kill -TERM "${p_dbl}" 2>/dev/null || true
for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${dbl_in}" ]] && break
    sleep 0.02
done
[[ -e "${dbl_in}" ]] || die "double-SIGTERM worker did not enter trap"
kill -TERM "${p_dbl}" 2>/dev/null || true
wait "${p_dbl}" || dbl_rc=$?
((dbl_rc == 143)) || die "Expected exit 143 on SIGTERM, got ${dbl_rc}"
_assert_eq $'second\nfirst' "$(<"${dbl_log}")" \
    "_gcm_run_traps completes all traps across double SIGTERM"
printf 'PASS: _gcm_run_traps survives double SIGTERM mid-trap.\n'

# 27. gcm_stop_pidfile terminates matching PID (with SIGKILL fallback) and
#     ignores mismatched cmdline while removing the pidfile.
_wait_proc_cmd() {
    local _wpc_pid="$1" _wpc_sub="$2" _wpc_i=0 _wpc_cmd=""
    for ((_wpc_i = 0; _wpc_i < 50; _wpc_i++)); do
        _wpc_cmd="$(tr '\0' ' ' <"/proc/${_wpc_pid}/cmdline" 2>/dev/null ||
            true)"
        [[ "${_wpc_cmd}" == *"${_wpc_sub}"* ]] && return 0
        sleep 0.02
    done
}

sleep 15 &
sp_match="$!"
_wait_proc_cmd "${sp_match}" "sleep"
printf '%s\n' "${sp_match}" >"${tmp_dir}/sp_match.pid"
gcm_stop_pidfile "${tmp_dir}/sp_match.pid" "sleep"
if kill -0 "${sp_match}" 2>/dev/null; then
    die "gcm_stop_pidfile left matching process alive"
fi
[[ ! -e "${tmp_dir}/sp_match.pid" ]] ||
    die "gcm_stop_pidfile did not remove matched pidfile"

stub_term_ign="${tmp_dir}/gcm_ignore_term.sh"
cat >"${stub_term_ign}" <<'EOF'
#!/usr/bin/env bash
trap '' TERM
while true; do
    sleep 5 &
    wait "$!" || true
done
EOF
chmod 0755 "${stub_term_ign}"
(
    bash "${stub_term_ign}" >/dev/null 2>&1 &
    printf '%s\n' "$!" >"${tmp_dir}/sp_stubborn.pid"
)
sp_stubborn="$(<"${tmp_dir}/sp_stubborn.pid")"
gcm_push_trap "kill -KILL ${sp_stubborn} 2>/dev/null || true"
_wait_proc_cmd "${sp_stubborn}" "gcm_ignore_term"
gcm_stop_pidfile "${tmp_dir}/sp_stubborn.pid" "gcm_ignore_term"
for ((_i = 0; _i < 20; _i++)); do
    kill -0 "${sp_stubborn}" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "${sp_stubborn}" 2>/dev/null; then
    die "gcm_stop_pidfile did not SIGKILL stubborn process"
fi
[[ ! -e "${tmp_dir}/sp_stubborn.pid" ]] ||
    die "gcm_stop_pidfile did not remove stubborn pidfile"

# Direct child ignoring SIGTERM must be killed via SIGKILL fallback with
# max_polls=3 without hanging in wait.
bash "${stub_term_ign}" >/dev/null 2>&1 &
sp_direct="$!"
gcm_push_trap "kill -KILL ${sp_direct} 2>/dev/null || true"
_wait_proc_cmd "${sp_direct}" "gcm_ignore_term"
printf '%s\n' "${sp_direct}" >"${tmp_dir}/sp_direct.pid"
gcm_stop_pidfile "${tmp_dir}/sp_direct.pid" "gcm_ignore_term" 3
if kill -0 "${sp_direct}" 2>/dev/null; then
    die "gcm_stop_pidfile did not SIGKILL direct stubborn child"
fi
[[ ! -e "${tmp_dir}/sp_direct.pid" ]] ||
    die "gcm_stop_pidfile did not remove direct child pidfile"

sleep 15 &
sp_mismatch="$!"
gcm_push_trap "gcm_terminate_pids ${sp_mismatch}"
_wait_proc_cmd "${sp_mismatch}" "sleep"
printf '%s\n' "${sp_mismatch}" >"${tmp_dir}/sp_mismatch.pid"
gcm_stop_pidfile "${tmp_dir}/sp_mismatch.pid" "nonexistent-gcm-cmd"
kill -0 "${sp_mismatch}" 2>/dev/null ||
    die "gcm_stop_pidfile killed process with mismatched cmdline"
[[ ! -e "${tmp_dir}/sp_mismatch.pid" ]] ||
    die "gcm_stop_pidfile did not remove mismatched pidfile"
gcm_terminate_pids "${sp_mismatch}"
printf 'PASS: gcm_stop_pidfile handles match, SIGKILL fallback, and mismatch.\n'

# 28. _gcm_resolve_tmp_base rejects non-owned TMPDIR on Android EUID==0.
rtb_run="${tmp_dir}/rtb_run"
rtb_script="${tmp_dir}/rtb_check.sh"
create_directory "${rtb_run}"
cat >"${rtb_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${REPO_ROOT}/lib/common_core.sh"
_gcm_resolve_tmp_base out
printf '%s\n' "\${out}"
EOF
chmod 0755 "${rtb_script}"
if ((EUID == 0)); then
    rtb_bad="${tmp_dir}/rtb_non_owned"
    create_directory "${rtb_bad}"
    chown 65534:65534 "${rtb_bad}"
    rtb_out="$(
        GCM_PLATFORM=android GCM_RUN_DIR="${rtb_run}" TMPDIR="${rtb_bad}" \
            bash "${rtb_script}"
    )"
    _assert_eq "${rtb_run}/tmp" "${rtb_out}" \
        "_gcm_resolve_tmp_base rejects non-owned TMPDIR on Android root"
    printf 'PASS: _gcm_resolve_tmp_base rejects non-owned TMPDIR (root).\n'
elif command -v unshare >/dev/null 2>&1 &&
    unshare -r bash -c '[[ -d /tmp && -w /tmp && ! -O /tmp ]]' \
        >/dev/null 2>&1; then
    rtb_out="$(
        unshare -r env GCM_PLATFORM=android GCM_RUN_DIR="${rtb_run}" \
            TMPDIR=/tmp bash "${rtb_script}"
    )"
    _assert_eq "${rtb_run}/tmp" "${rtb_out}" \
        "_gcm_resolve_tmp_base rejects non-owned TMPDIR on Android EUID==0"
    printf 'PASS: _gcm_resolve_tmp_base rejects non-owned TMPDIR (userns).\n'
fi

# 29. gcm_collect_descendants and gcm_terminate_pids /proc/*/stat fallback.
ps_mid_f="${tmp_dir}/ps_mid.pid"
ps_leaf_f="${tmp_dir}/ps_leaf.pid"
(
    (
        sleep 30 &
        printf '%s\n' "$!" >"${ps_leaf_f}"
        wait
    ) &
    printf '%s\n' "$!" >"${ps_mid_f}"
    wait
) &
ps_root="$!"
gcm_push_trap "GCM_TEST_FORCE_PROC_STAT=1 gcm_terminate_pids ${ps_root}"
for ((i = 0; i < 40; i++)); do
    [[ -s "${ps_mid_f}" && -s "${ps_leaf_f}" ]] && break
    sleep 0.02
done
[[ -s "${ps_mid_f}" && -s "${ps_leaf_f}" ]] ||
    die "nested subshell did not write child PIDs"
ps_mid="$(<"${ps_mid_f}")"
ps_leaf="$(<"${ps_leaf_f}")"
_wait_proc_cmd "${ps_leaf}" "sleep"

declare -a ps_desc=()
GCM_TEST_FORCE_PROC_STAT=1 gcm_collect_descendants ps_desc "${ps_root}"
ps_joined=$'\n'"${ps_desc[*]}"$'\n'
[[ "${ps_joined}" == *$'\n'"${ps_mid}"$'\n'* ]] ||
    die "GCM_TEST_FORCE_PROC_STAT=1 missed mid subshell ${ps_mid}"
[[ "${ps_joined}" == *$'\n'"${ps_leaf}"$'\n'* ]] ||
    die "GCM_TEST_FORCE_PROC_STAT=1 missed leaf sleep ${ps_leaf}"

GCM_TEST_FORCE_PROC_STAT=1 gcm_terminate_pids "${ps_root}"
for p_chk in "${ps_root}" "${ps_mid}" "${ps_leaf}"; do
    for ((i = 0; i < 40; i++)); do
        kill -0 "${p_chk}" 2>/dev/null || break
        sleep 0.02
    done
    if kill -0 "${p_chk}" 2>/dev/null; then
        kill -KILL "${p_chk}" 2>/dev/null || true
        die "GCM_TEST_FORCE_PROC_STAT=1 left PID ${p_chk} alive"
    fi
done
printf 'PASS: gcm_collect_descendants and gcm_terminate_pids /proc/*/stat.\n'

# 30. /proc/*/stat comm with spaces/parens + 1x gcm_collect_descendants scan.
(
    comm_script="${tmp_dir}/w (x) y"
    cat >"${comm_script}" <<'EOF'
#!/usr/bin/env bash
sleep 30 &
wait
EOF
    chmod 0755 "${comm_script}"
    comm_child_f="${tmp_dir}/comm_child.pid"
    (
        "${comm_script}" &
        printf '%s\n' "$!" >"${comm_child_f}"
        wait
    ) &
    comm_root="$!"
    gcm_push_trap "GCM_TEST_FORCE_PROC_STAT=1 gcm_terminate_pids ${comm_root}"
    for ((i = 0; i < 40; i++)); do
        [[ -s "${comm_child_f}" ]] && break
        sleep 0.02
    done
    [[ -s "${comm_child_f}" ]] || die "comm child did not write PID"
    comm_child="$(<"${comm_child_f}")"
    for ((i = 0; i < 40; i++)); do
        stat_line=""
        { IFS= read -r stat_line <"/proc/${comm_child}/stat"; } \
            2>/dev/null || true
        [[ "${stat_line}" == *"(w (x) y)"* ]] && break
        sleep 0.02
    done

    _real_gcd_def="$(declare -f gcm_collect_descendants)"
    eval "_real_${_real_gcd_def}"
    gcd_calls=0
    gcm_collect_descendants() {
        gcd_calls=$((gcd_calls + 1))
        _real_gcm_collect_descendants "$@"
    }

    declare -a comm_desc=()
    GCM_TEST_FORCE_PROC_STAT=1 gcm_collect_descendants comm_desc "${comm_root}"
    comm_joined=$'\n'"${comm_desc[*]}"$'\n'
    [[ "${comm_joined}" == *$'\n'"${comm_child}"$'\n'* ]] ||
        die "comm with spaces/parens missed child ${comm_child}"
    _assert_eq "1" "${gcd_calls}" \
        "gcm_collect_descendants called once directly"

    gcd_calls=0
    GCM_TEST_FORCE_PROC_STAT=1 gcm_terminate_pids "${comm_root}"
    _assert_eq "1" "${gcd_calls}" \
        "gcm_terminate_pids calls gcm_collect_descendants once"
    for p_chk in "${comm_root}" "${comm_child}"; do
        for ((i = 0; i < 40; i++)); do
            kill -0 "${p_chk}" 2>/dev/null || break
            sleep 0.02
        done
        if kill -0 "${p_chk}" 2>/dev/null; then
            kill -KILL "${p_chk}" 2>/dev/null || true
            die "comm with spaces/parens left PID ${p_chk} alive"
        fi
    done
)
printf 'PASS: /proc/*/stat comm with spaces/parens and 1x scan count.\n'

printf 'All test_common_core.sh tests passed.\n'
