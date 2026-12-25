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
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    lock_f="$2"
    clean_f="$3"
    unreach_f="$4"
    source "${repo}/lib/common.sh"
    gcm_init_traps

    _check_outer() {
        if [[ -z "${_GCM_HELD_LOCKS[${lock_f}]:-}" ]] &&
            flock --nonblock "${lock_f}" true; then
            printf "cleaned\n" >"${clean_f}"
        fi
    }
    _fail_inside() {
        false
        printf "unreachable\n" >"${unreach_f}"
    }
    gcm_push_trap "_check_outer"
    with_flock "${lock_f}" _fail_inside
' _ "${REPO_ROOT}" "${ab_lock}" "${ab_clean}" "${ab_unreach}" &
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
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    order_f="$2"
    dir_f="$3"
    export GCM_STRICT_TRAPS=1
    source "${repo}/lib/common.sh"
    gcm_init_traps

    _orig_fr="$(declare -f force_remove)"
    _orig_dt="$(declare -f gcm_disarm_trap)"
    eval "${_orig_fr/force_remove/_real_force_remove}"
    eval "${_orig_dt/gcm_disarm_trap/_real_gcm_disarm_trap}"
    force_remove() {
        printf "remove\n" >>"${order_f}"
        _real_force_remove "$@"
    }
    gcm_disarm_trap() {
        printf "disarm\n" >>"${order_f}"
        _real_gcm_disarm_trap "$@"
    }

    d="" h=""
    gcm_mktemp_dir d h
    printf "%s\n" "${d}" >"${dir_f}"
    gcm_cleanup_tmp "${d}" "${h}"
    gcm_cleanup_tmp "" ""
' _ "${REPO_ROOT}" "${ct_order}" "${ct_dir_f}" 2>"${ct_err}"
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
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    dest="$2"
    order_f="$3"
    export GCM_STRICT_TRAPS=1
    source "${repo}/lib/common.sh"
    gcm_init_traps

    _orig_fr="$(declare -f force_remove)"
    _orig_dt="$(declare -f gcm_disarm_trap)"
    eval "${_orig_fr/force_remove/_real_force_remove}"
    eval "${_orig_dt/gcm_disarm_trap/_real_gcm_disarm_trap}"
    force_remove() {
        printf "remove\n" >>"${order_f}"
        _real_force_remove "$@"
    }
    gcm_disarm_trap() {
        printf "disarm\n" >>"${order_f}"
        _real_gcm_disarm_trap "$@"
    }
    set_permissions() { return 1; }

    if write_file_atomic "${dest}" "0600" "payload"; then
        exit 1
    fi
' _ "${REPO_ROOT}" "${wf_dest}" "${wf_order}" 2>"${wf_err}"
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
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    unset GCM_RUN_DIR GCM_APPS_LOCK GCM_RECONCILE_LOCK GCM_P2P_SYNC_LOCK \
        GCM_APPS_RUN_DIR GCM_UNBOUND_CONF
    source "${repo}/lib/common.sh"

    p=""
    gcm_apps_lock_path p
    [[ "${p}" == "/run/gcm/apps.lock" ]]
    gcm_reconcile_lock_path p
    [[ "${p}" == "/run/gcm/reconcile.lock" ]]
    gcm_p2p_sync_lock_path p
    [[ "${p}" == "/run/gcm/p2p_sync.lock" ]]
    gcm_apps_run_dir_path p
    [[ "${p}" == "/run/gcm/apps" ]]
    gcm_unbound_conf_path p
    [[ "${p}" == "/run/gcm/unbound.conf" ]]

    # Dynamic GCM_RUN_DIR update after sourcing lib/common.sh.
    export GCM_RUN_DIR="/tmp/gcm_custom_run"
    gcm_apps_lock_path p
    [[ "${p}" == "/tmp/gcm_custom_run/apps.lock" ]]
    gcm_reconcile_lock_path p
    [[ "${p}" == "/tmp/gcm_custom_run/reconcile.lock" ]]
    gcm_p2p_sync_lock_path p
    [[ "${p}" == "/tmp/gcm_custom_run/p2p_sync.lock" ]]
    gcm_apps_run_dir_path p
    [[ "${p}" == "/tmp/gcm_custom_run/apps" ]]
    gcm_unbound_conf_path p
    [[ "${p}" == "/tmp/gcm_custom_run/unbound.conf" ]]
    [[ "$(gcm_apps_lock_path)" == "/tmp/gcm_custom_run/apps.lock" ]]

    # Empty GCM_RUN_DIR falls back safely to /run/gcm.
    export GCM_RUN_DIR=""
    gcm_apps_lock_path p
    [[ "${p}" == "/run/gcm/apps.lock" ]]

    # Explicit overrides take precedence over GCM_RUN_DIR.
    export GCM_RUN_DIR="/tmp/gcm_custom_run"
    export GCM_APPS_LOCK="/tmp/ov/a.lock"
    export GCM_RECONCILE_LOCK="/tmp/ov/r.lock"
    export GCM_P2P_SYNC_LOCK="/tmp/ov/s.lock"
    export GCM_APPS_RUN_DIR="/tmp/ov/apps"
    export GCM_UNBOUND_CONF="/tmp/ov/u.conf"
    gcm_apps_lock_path p
    [[ "${p}" == "/tmp/ov/a.lock" ]]
    gcm_reconcile_lock_path p
    [[ "${p}" == "/tmp/ov/r.lock" ]]
    gcm_p2p_sync_lock_path p
    [[ "${p}" == "/tmp/ov/s.lock" ]]
    gcm_apps_run_dir_path p
    [[ "${p}" == "/tmp/ov/apps" ]]
    gcm_unbound_conf_path p
    [[ "${p}" == "/tmp/ov/u.conf" ]]
' _ "${REPO_ROOT}"
printf 'PASS: runtime and lock path resolvers handle defaults and overrides.\n'

# 23. Function-scoped sourcing of lib/common.sh keeps _GCM_TRAP_ORDER global
#     and cleans up gcm_mktemp_dir directories on exit.
fn_tmp_root="${tmp_dir}/fn_source_tmp"
fn_dir_f="${tmp_dir}/fn_source.dir"
create_directory "${fn_tmp_root}"
TMPDIR="${fn_tmp_root}" bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    dir_f="$2"
    _fn_load_and_mktemp() {
        source "${repo}/lib/common.sh"
        gcm_init_traps
        local d=""
        gcm_mktemp_dir d
        printf "%s\n" "${d}" >"${dir_f}"
    }
    _fn_load_and_mktemp
    declare -p _GCM_TRAP_ORDER >/dev/null
    ((${#_GCM_TRAP_ORDER[@]} > 0))
    created="$(<"${dir_f}")"
    [[ -d "${created}" ]]
' _ "${REPO_ROOT}" "${fn_dir_f}"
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
TMPDIR="${sub_tmp_root}" bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    dir_f="$2"
    parent_log="$3"
    source "${repo}/lib/common.sh"
    gcm_init_traps
    gcm_push_trap "printf '\''parent\n'\'' >>\"${parent_log}\""

    # Subshell without gcm_push_trap must not run parent traps.
    (true)
    [[ ! -s "${parent_log}" ]]

    # Failing subshell calling gcm_mktemp_dir without gcm_init_traps must
    # auto-initialize its own trap stack, remove its temp dir, and skip parent
    # traps.
    sub_rc=0
    (
        d=""
        gcm_mktemp_dir d
        printf "%s\n" "${d}" >"${dir_f}"
        die "simulated subshell failure"
    ) >/dev/null 2>&1 &
    wait "$!" || sub_rc=$?
    ((sub_rc != 0))
    sub_created="$(<"${dir_f}")"
    [[ ! -e "${sub_created}" ]]
    [[ ! -s "${parent_log}" ]]
' _ "${REPO_ROOT}" "${sub_dir_f}" "${sub_parent_log}"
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

printf 'All test_common_core.sh tests passed.\n'
