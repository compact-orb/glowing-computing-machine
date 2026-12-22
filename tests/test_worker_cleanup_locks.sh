#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools flock

tmp_dir=""
test_init_sandbox

# 1. SIGTERM during ws_prefetch_tunnel_api with p2p_init_pid under with_flock
#    and gcm_mktemp_dir terminates all 6 workers and releases both locks.
pf_rec_lock="${tmp_dir}/pf_reconcile.lock"
pf_state="${tmp_dir}/pf_state"
pf_pids_f="${tmp_dir}/pf_workers.pids"
pf_tmp_f="${tmp_dir}/pf_tmp.path"
create_directory "${pf_state}"
: >"${pf_pids_f}"
: >"${pf_tmp_f}"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    rec_lock="$2"
    st_dir="$3"
    pids_f="$4"
    tmp_f="$5"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/ws_awg.sh"
    gcm_init_traps

    ws_http_call() {
        printf "%s\n" "${BASHPID}" >>"${pids_f}"
        sleep 30
    }

    _run_prefetch() {
        local run_tmp="" p2p_pid=""
        local pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        gcm_mktemp_dir run_tmp
        printf "%s\n" "${run_tmp}" >"${tmp_f}"
        (
            gcm_init_traps
            ws_wg_init "valid-sess-hash" "${pub}" "dev-p2p" 0 \
                "${run_tmp}/init_p2p.json" "gcm p2p login"
        ) &
        p2p_pid=$!
        ws_prefetch_tunnel_api "valid-sess-hash" "${run_tmp}/inv" "${pub}" \
            "dev-inet" "${run_tmp}/init_inet.json" "${st_dir}" \
            "${run_tmp}/awg_pre.json" "${run_tmp}/awg_meta.txt" "${p2p_pid}"
    }

    with_flock "${rec_lock}" _run_prefetch
' _ "${REPO_ROOT}" "${pf_rec_lock}" "${pf_state}" "${pf_pids_f}" \
    "${pf_tmp_f}" >/dev/null 2>&1 &
p_pf="$!"

for ((_i = 0; _i < 100; _i++)); do
    (($(wc -l <"${pf_pids_f}") >= 6)) && break
    sleep 0.05
done
_assert_eq "6" "$(wc -l <"${pf_pids_f}")" \
    "all 6 prefetch workers started before SIGTERM"
if flock --nonblock "${pf_state}/awg_presets.lock" true; then
    die "Expected awg_presets.lock to be held before SIGTERM"
fi

kill -TERM "${p_pf}"
pf_rc=0
wait "${p_pf}" || pf_rc=$?
((pf_rc != 0)) || die "Expected non-zero exit after prefetch SIGTERM"

while IFS= read -r pf_wpid; do
    [[ -n "${pf_wpid}" ]] || continue
    if kill -0 "${pf_wpid}" 2>/dev/null; then
        kill -KILL "${pf_wpid}" 2>/dev/null || true
        die "Prefetch worker PID ${pf_wpid} survived SIGTERM"
    fi
done <"${pf_pids_f}"
flock --nonblock "${pf_rec_lock}" true ||
    die "reconcile.lock remained locked after prefetch SIGTERM"
flock --nonblock "${pf_state}/awg_presets.lock" true ||
    die "awg_presets.lock remained locked after prefetch SIGTERM"
pf_run_tmp="$(<"${pf_tmp_f}")"
[[ -n "${pf_run_tmp}" && ! -e "${pf_run_tmp}" ]] ||
    die "Prefetch tmp_dir '${pf_run_tmp}' was not removed on SIGTERM"
printf 'PASS: SIGTERM during ws_prefetch_tunnel_api cleans all 6 workers.\n'

# 2. SIGTERM during direct _ws_fetch_inventory terminates all 3 workers.
inv_pids_f="${tmp_dir}/inv_workers.pids"
inv_tmp_f="${tmp_dir}/inv_tmp.path"
: >"${inv_pids_f}"
: >"${inv_tmp_f}"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    pids_f="$2"
    tmp_f="$3"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/ws_inventory.sh"
    gcm_init_traps

    ws_http_call() {
        printf "%s\n" "${BASHPID}" >>"${pids_f}"
        sleep 30
    }

    run_tmp=""
    gcm_mktemp_dir run_tmp
    printf "%s\n" "${run_tmp}" >"${tmp_f}"
    _ws_fetch_inventory "valid-sess-hash" "${run_tmp}/pmap.json" \
        "${run_tmp}/locs.json" "${run_tmp}/srvs.json"
' _ "${REPO_ROOT}" "${inv_pids_f}" "${inv_tmp_f}" >/dev/null 2>&1 &
p_inv="$!"

for ((_i = 0; _i < 100; _i++)); do
    (($(wc -l <"${inv_pids_f}") >= 3)) && break
    sleep 0.05
done
_assert_eq "3" "$(wc -l <"${inv_pids_f}")" \
    "all 3 _ws_fetch_inventory workers started before SIGTERM"

kill -TERM "${p_inv}"
inv_rc=0
wait "${p_inv}" || inv_rc=$?
((inv_rc != 0)) ||
    die "Expected non-zero exit after _ws_fetch_inventory SIGTERM"

while IFS= read -r inv_wpid; do
    [[ -n "${inv_wpid}" ]] || continue
    if kill -0 "${inv_wpid}" 2>/dev/null; then
        kill -KILL "${inv_wpid}" 2>/dev/null || true
        die "Inventory worker PID ${inv_wpid} survived SIGTERM"
    fi
done <"${inv_pids_f}"
inv_run_tmp="$(<"${inv_tmp_f}")"
[[ -n "${inv_run_tmp}" && ! -e "${inv_run_tmp}" ]] ||
    die "Inventory tmp_dir '${inv_run_tmp}' was not removed on SIGTERM"
printf 'PASS: SIGTERM during _ws_fetch_inventory terminates all 3 workers.\n'

# 3. Early error in _reconcile_init_impl after spawning p2p_init_pid cleans
#    up p2p_init_pid before releasing reconcile.lock.
ri_cfg="${tmp_dir}/ri_cfg"
ri_state="${tmp_dir}/ri_state"
ri_lock="${tmp_dir}/ri_reconcile.lock"
ri_pid_f="${tmp_dir}/ri_p2p.pid"
create_directory "${ri_cfg}/p2p" "${ri_state}"
cat >"${ri_cfg}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=1
WS_PROTOCOL=wireguard
EOF
cat >"${ri_cfg}/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-inet-hash
DEVICE_ID_INET=dev-inet
WS_IS_PREMIUM=1
EOF
cat >"${ri_cfg}/p2p/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-p2p-hash
DEVICE_ID_INET=dev-p2p
WS_IS_PREMIUM=1
EOF
printf 'dummy-key\n' >"${ri_cfg}/wg_inet.key"
printf 'dummy-p2p-key\n' >"${ri_cfg}/p2p/wg_inet.key"
printf '%s\n' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' \
    >"${ri_cfg}/p2p/wg_inet.pub"
: >"${ri_pid_f}"

ri_rc=0
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    cfg_dir="$2"
    state_dir="$3"
    rec_lock="$4"
    pid_f="$5"
    export GCM_CONFIG_DIR="${cfg_dir}"
    export GCM_STATE_DIR="${state_dir}"
    export GCM_RECONCILE_LOCK="${rec_lock}"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/reconciler.sh"
    gcm_init_traps

    dns_require_resolved() { return 0; }
    _api_host_and_port() { printf "api.windscribe.com|443\n"; }
    _recover_begin() { return 0; }
    ws_wg_init() {
        printf "%s\n" "${BASHPID}" >"${pid_f}"
        sleep 30
    }
    _reconcile_provision_ws_inet() {
        local _k
        for ((_k = 0; _k < 100; _k++)); do
            [[ -s "${pid_f}" ]] && break
            sleep 0.05
        done
        die "simulated pre-prefetch failure"
    }

    with_flock "${rec_lock}" _reconcile_init_impl
' _ "${REPO_ROOT}" "${ri_cfg}" "${ri_state}" "${ri_lock}" "${ri_pid_f}" \
    >/dev/null 2>&1 &
wait "$!" || ri_rc=$?
((ri_rc != 0)) || die "Expected non-zero exit on _reconcile_init_impl error"
ri_p2p_pid="$(<"${ri_pid_f}")"
[[ "${ri_p2p_pid}" =~ ^[0-9]+$ ]] ||
    die "p2p_init_pid worker did not record PID before early error"
if kill -0 "${ri_p2p_pid}" 2>/dev/null; then
    kill -KILL "${ri_p2p_pid}" 2>/dev/null || true
    die "p2p_init_pid ${ri_p2p_pid} survived early _reconcile_init_impl error"
fi
flock --nonblock "${ri_lock}" true ||
    die "reconcile.lock remained locked after _reconcile_init_impl error"
printf 'PASS: early error in _reconcile_init_impl terminates p2p_init_pid.\n'

printf 'All test_worker_cleanup_locks.sh tests passed.\n'
