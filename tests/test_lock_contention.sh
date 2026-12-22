#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools curl flock jq openssl python3

tmp_dir=""
test_init_sandbox

# Provide deterministic wg stub when wireguard-tools is not installed.
stub_wg_keygen_fallback

# Start mock Windscribe API server.
ws_port_file="${tmp_dir}/ws.port"
WS_PORT_NUM=""
test_start_mock_server WS_PORT_NUM "" "${ws_port_file}" \
    python3 "${REPO_ROOT}/tests/mock_windscribe_api.py" \
    --port-file "${ws_port_file}"
export WS_API_BASE="http://127.0.0.1:${WS_PORT_NUM}"
export WS_RETRY_SLEEP_SEC=0
export GCM_FORCE_STDIN=1

_mode_of() {
    stat --format='%a' "$1"
}

# 1. Login (gcm login / gcm p2p login / gcm app login) does NOT hold
#    GCM_RECONCILE_LOCK, state.lock, or GCM_APPS_LOCK across TTY prompts.
login_cfg="${tmp_dir}/login_cfg"
login_st="${tmp_dir}/login_st"
rec_lock="${tmp_dir}/reconcile.lock"
st_lock="${login_st}/state.lock"
create_directory "${login_cfg}" "${login_st}"

login_fifo="${tmp_dir}/login.fifo"
mkfifo "${login_fifo}"

(
    gcm_init_traps
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck disable=SC2034
    GCM_DRY_RUN=0
    config_set_defaults
    ws_login_interactive "${login_cfg}" "${login_st}" "user_captcha" 0 \
        "${rec_lock}" "${st_lock}" <"${login_fifo}"
) >/dev/null 2>&1 &
login_pid="$!"

# Keep FIFO write-end open so login blocks waiting at password prompt.
exec {fifo_fd}>"${login_fifo}"
sleep 0.25

t0="$(_now_ms)"
flock --nonblock "${rec_lock}" true ||
    die "GCM_RECONCILE_LOCK was held while login waited at TTY prompt"
flock --nonblock "${st_lock}" true ||
    die "state.lock was held while login waited at TTY prompt"
t1="$(_now_ms)"
reconcile_wait_ms=$((t1 - t0))
((reconcile_wait_ms < 500)) ||
    die "Reconcile lock check took too long: ${reconcile_wait_ms}ms"

# Now feed password + CAPTCHA and let login commit atomically.
printf 'goodpass\n9421\n' >&"${fifo_fd}"
exec {fifo_fd}>&-
wait "${login_pid}"

_assert_eq "600" "$(_mode_of "${login_cfg}/auth.env")" "auth.env mode"
_assert_eq "600" "$(_mode_of "${login_cfg}/wg_inet.key")" "wg_inet.key mode"
_assert_eq "644" "$(_mode_of "${login_cfg}/wg_inet.pub")" "wg_inet.pub mode"
_assert_eq "600" "$(_mode_of "${login_cfg}/wg_inet.psk")" "wg_inet.psk mode"
printf 'PASS: login keeps reconcile.lock/state.lock free during TTY prompt'
printf ' (lock check=%dms).\n' "${reconcile_wait_ms}"

# 2. p2p_register_device does NOT hold state.lock during HTTPS /v1/register.
ctrl_port_file="${tmp_dir}/ctrl.port"
inflight_f="${tmp_dir}/reg.inflight"
ctrl_port=""
test_start_mock_server ctrl_port "" "${ctrl_port_file}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    --inflight-file "${inflight_f}" \
    --mode slow_p2p_register \
    --port-file "${ctrl_port_file}"
CTRL_URL="http://127.0.0.1:${ctrl_port}"

p2p_cfg="${tmp_dir}/p2p_cfg"
p2p_st="${tmp_dir}/p2p_st"
create_directory "${p2p_cfg}" "${p2p_st}"
printf 'P2P_SUBNET=198.19.240.0/24\nWS_P2P_ENABLED=0\n' >"${p2p_cfg}/config.env"
printf 'boot-sec\n' >"${p2p_cfg}/bootstrap.secret"
printf 'ctrl-sec\n' >"${p2p_cfg}/control.secret"
set_permissions 0600 "${p2p_cfg}/bootstrap.secret" "${p2p_cfg}/control.secret"

(
    gcm_init_traps
    export GCM_P2P_REQUIRE_INET=0
    export GCM_SYNC_STATE_DIR="${tmp_dir}/sync_st"
    export GCM_SYNC_RUN_DIR="${tmp_dir}/sync_run"
    create_directory "${GCM_SYNC_STATE_DIR}" "${GCM_SYNC_RUN_DIR}"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/p2p_control.sh
    source "${REPO_ROOT}/lib/p2p_control.sh"
    # shellcheck disable=SC2034
    GCM_DRY_RUN=0
    p2p_register_device "${p2p_cfg}" "${p2p_st}" "${CTRL_URL}" "host-lock"
) >/dev/null 2>&1 &
reg_pid="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${inflight_f}" ]] && break
    sleep 0.05
done
[[ -e "${inflight_f}" ]] || die "Register request did not reach server"

flock --nonblock "${p2p_st}/state.lock" true ||
    die "state.lock was held during /v1/register HTTPS call"
wait "${reg_pid}"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/p2p.token")" "p2p.token mode"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/wg_p2p.key")" "wg_p2p.key mode"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/wg_p2p.pub")" "wg_p2p.pub mode"
printf 'PASS: p2p_register_device keeps state.lock free during HTTPS call.\n'

# Helper harness for running _app_up unprivileged with mocked netns/wg/nft.
_run_mocked_app_up() {
    local cfg_d="$1" st_d="$2" run_d="$3" lock_f="$4" app_name="$5"
    local hs_sleep="$6" hs_log="$7" hs_entered="$8" cleanup_log="$9"
    local -a _exec=()
    [[ "${BASHPID}" != "$$" ]] && _exec=(exec)
    "${_exec[@]}" bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1" cfg_d="$2" st_d="$3" run_d="$4" lock_f="$5" app_n="$6"
        hs_sleep="$7" hs_log="$8" hs_entered="$9" cleanup_log="${10}"
        netns_root="${run_d}/fake_netns"
        etc_netns="${run_d}/fake_etc_netns"

        export GCM_CONFIG_DIR="${cfg_d}"
        export GCM_STATE_DIR="${st_d}"
        export GCM_APPS_RUN_DIR="${run_d}"
        export GCM_APPS_LOCK="${lock_f}"
        export GCM_DRY_RUN=0

        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/windscribe_api.sh"
        source "${repo}/lib/netns_wg.sh"
        source "${repo}/lib/apps_pf.sh"
        gcm_init_traps

        require_root() { return 0; }
        require_commands() { return 0; }
        _orig_create_directory() {
            local d
            for d in "$@"; do
                d="${d/#\/run\/netns/${netns_root}}"
                d="${d/#\/etc\/netns/${etc_netns}}"
                [[ -d "${d}" ]] || mkdir --parents -- "${d}"
            done
        }
        create_directory() { _orig_create_directory "$@"; }
        _orig_wfa="$(declare -f write_file_atomic)"
        eval "_real_${_orig_wfa}"
        write_file_atomic() {
            local dest="$1"
            shift
            dest="${dest/#\/etc\/netns/${etc_netns}}"
            _real_write_file_atomic "${dest}" "$@"
        }
        force_remove() {
            local p
            for p in "$@"; do
                p="${p/#\/run\/netns/${netns_root}}"
                p="${p/#\/etc\/netns/${etc_netns}}"
                rm --force --recursive -- "${p}"
            done
        }
        ip() {
            local IFS=" "
            if [[ -n "${cleanup_log}" && "$1" == "link" &&
                "$2" == "del" ]]; then
                printf "ip %s\n" "$*" >>"${cleanup_log}"
            elif [[ -n "${cleanup_log}" && "$1" == "netns" &&
                "$2" == "del" ]]; then
                printf "ip %s\n" "$*" >>"${cleanup_log}"
            fi
            return 0
        }
        nsenter() { return 1; }
        sysctl() { return 0; }
        nft() { return 0; }
        _ns_ip() { return 0; }
        _apply_outer_wg_link() { return 0; }
        _app_apply_ns_nft() { return 0; }
        _app_sync_root_nft() { return 0; }
        wg_compute_outer_mtu() { printf "1420\n"; }
        wg_wait_handshake() {
            local ns="$3"
            local t_start t_end
            t_start="$(
                python3 -c "import time; print(int(time.monotonic()*1000))"
            )"
            if [[ -n "${hs_entered}" ]]; then
                printf "%s\n" "${ns}" >"${hs_entered}"
            fi
            sleep "${hs_sleep}" &
            wait "$!"
            t_end="$(
                python3 -c "import time; print(int(time.monotonic()*1000))"
            )"
            if [[ -n "${hs_log}" ]]; then
                printf "%s %s %s\n" "${ns}" "${t_start}" "${t_end}" \
                    >>"${hs_log}"
            fi
            return 0
        }

        _app_up "${app_n}"
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${lock_f}" \
        "${app_name}" "${hs_sleep}" "${hs_log}" "${hs_entered}" "${cleanup_log}"
}

_setup_app_env() {
    local cfg_d="$1" app_name="$2" slot="$3" ports="$4"
    create_directory "${cfg_d}/apps.d/${app_name}"
    cat >"${cfg_d}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
EOF
    cat >"${cfg_d}/apps.d/${app_name}.conf" <<EOF
APP_SLOT=${slot}
APP_LOCAL_PORTS=${ports}
WS_LOCATION=US
EOF
    copy_file "${login_cfg}/auth.env" "${cfg_d}/apps.d/${app_name}/auth.env"
    copy_file "${login_cfg}/wg_inet.key" \
        "${cfg_d}/apps.d/${app_name}/wg_inet.key"
    copy_file "${login_cfg}/wg_inet.pub" \
        "${cfg_d}/apps.d/${app_name}/wg_inet.pub"
}

# 3. Two concurrent _app_up invocations overlap wg_wait_handshake waits.
app_cfg="${tmp_dir}/app_cfg"
app_st="${tmp_dir}/app_st"
app_run="${tmp_dir}/app_run"
app_lock="${tmp_dir}/apps_parallel.lock"
hs_log="${tmp_dir}/hs.log"
hs_ent1="${tmp_dir}/hs1.entered"
create_directory "${app_cfg}" "${app_st}" "${app_run}"

_setup_app_env "${app_cfg}" "app1" 1 "8081"
_setup_app_env "${app_cfg}" "app2" 2 "8082"

t_par_start="$(_now_ms)"
_run_mocked_app_up "${app_cfg}" "${app_st}" "${app_run}" "${app_lock}" \
    "app1" "1.5" "${hs_log}" "${hs_ent1}" "" >/dev/null 2>&1 &
p1="$!"
_run_mocked_app_up "${app_cfg}" "${app_st}" "${app_run}" "${app_lock}" \
    "app2" "1.5" "${hs_log}" "" "" >/dev/null 2>&1 &
p2="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${hs_ent1}" ]] && break
    sleep 0.05
done
[[ -e "${hs_ent1}" ]] || die "app1 did not enter wg_wait_handshake"

# Verify GCM_APPS_LOCK is free while apps wait in wg_wait_handshake.
flock --nonblock "${app_lock}" true ||
    die "GCM_APPS_LOCK was held during wg_wait_handshake"

wait "${p1}"
wait "${p2}"
t_par_end="$(_now_ms)"
par_elapsed_ms=$((t_par_end - t_par_start))

# Two 1.5s waits in parallel must finish well under 2.8s (serial would be >=3s).
((par_elapsed_ms < 2800)) ||
    die "Concurrent _app_up serialized (${par_elapsed_ms}ms >= 2800ms)"
[[ -r "${app_run}/app1.json" && -r "${app_run}/app2.json" ]] ||
    die "Expected both app1.json and app2.json after commit"
[[ ! -e "${app_run}/app1.pending" && ! -e "${app_run}/app2.pending" ]] ||
    die "Pending markers should be removed after commit"
_assert_eq "644" "$(_mode_of "${app_run}/app1.json")" "app1.json mode"
printf 'PASS: concurrent _app_up overlapped handshakes (%dms for 2x1500ms).\n' \
    "${par_elapsed_ms}"

# 4. Concurrent collision on APP_SLOT and APP_LOCAL_PORTS via pending marker.
col_run="${tmp_dir}/col_run"
col_lock="${tmp_dir}/col.lock"
col_cfg1="${tmp_dir}/col_cfg1"
col_cfg2="${tmp_dir}/col_cfg2"
col_cfg3="${tmp_dir}/col_cfg3"
col_ent="${tmp_dir}/col1.entered"
create_directory "${col_run}" "${col_cfg1}" "${col_cfg2}" "${col_cfg3}"

_setup_app_env "${col_cfg1}" "alpha" 5 "9001"
_setup_app_env "${col_cfg2}" "beta" 5 "9002"
_setup_app_env "${col_cfg3}" "gamma" 6 "9001"

_run_mocked_app_up "${col_cfg1}" "${app_st}" "${col_run}" "${col_lock}" \
    "alpha" "1.0" "" "${col_ent}" "" >/dev/null 2>&1 &
p_alpha="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${col_ent}" ]] && break
    sleep 0.05
done
[[ -e "${col_run}/alpha.pending" ]] ||
    die "Expected alpha.pending while alpha is waiting for handshake"

if _run_mocked_app_up "${col_cfg2}" "${app_st}" "${col_run}" "${col_lock}" \
    "beta" "0.1" "" "" "" >/dev/null 2>&1; then
    die "Expected duplicate APP_SLOT=5 to fail against alpha.pending"
fi
if _run_mocked_app_up "${col_cfg3}" "${app_st}" "${col_run}" "${col_lock}" \
    "gamma" "0.1" "" "" "" >/dev/null 2>&1; then
    die "Expected duplicate APP_LOCAL_PORTS=9001 to fail against alpha.pending"
fi

wait "${p_alpha}"
[[ -r "${col_run}/alpha.json" && ! -e "${col_run}/alpha.pending" ]] ||
    die "alpha should commit cleanly after colliding starts fail"
printf 'PASS: pending reservation rejects duplicate APP_SLOT and ports.\n'

# 5. Interrupting _app_up during wg_wait_handshake cleans up pending + netns.
sig_run="${tmp_dir}/sig_run"
sig_lock="${tmp_dir}/sig.lock"
sig_cfg="${tmp_dir}/sig_cfg"
sig_ent="${tmp_dir}/sig.entered"
sig_log="${tmp_dir}/sig.cleanup"
create_directory "${sig_run}" "${sig_cfg}"
_setup_app_env "${sig_cfg}" "delta" 7 "9007"

_run_mocked_app_up "${sig_cfg}" "${app_st}" "${sig_run}" "${sig_lock}" \
    "delta" "10" "" "${sig_ent}" "${sig_log}" >/dev/null 2>&1 &
p_delta="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${sig_ent}" ]] && break
    sleep 0.05
done
[[ -e "${sig_run}/delta.pending" ]] ||
    die "Expected delta.pending before SIGTERM"

kill -TERM "${p_delta}"
rc_delta=0
wait "${p_delta}" || rc_delta=$?
((rc_delta != 0)) || die "Expected SIGTERM to exit non-zero"

[[ ! -e "${sig_run}/delta.pending" ]] ||
    die "delta.pending was not cleaned up on SIGTERM"
[[ ! -e "${sig_run}/delta.json" ]] ||
    die "delta.json should not exist after interrupted startup"
grep -q "ip link del vp_7" "${sig_log}" ||
    die "Expected vp_7 cleanup on SIGTERM"
grep -q "ip netns del ns_app_delta" "${sig_log}" ||
    die "Expected ns_app_delta cleanup on SIGTERM"

# Retry after interruption must succeed cleanly.
_run_mocked_app_up "${sig_cfg}" "${app_st}" "${sig_run}" "${sig_lock}" \
    "delta" "0.1" "" "" "" >/dev/null 2>&1
[[ -r "${sig_run}/delta.json" && ! -e "${sig_run}/delta.pending" ]] ||
    die "Retry after interrupted _app_up should succeed cleanly"
printf 'PASS: SIGTERM during handshake cleans up and retry succeeds.\n'

# 22. SIGTERM during ws_prefetch_tunnel_api with p2p_init_pid under with_flock
#     and gcm_mktemp_dir terminates all 6 workers and releases both locks.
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

# 23. SIGTERM during direct _ws_fetch_inventory terminates all 3 workers.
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

# 24. Early error in _reconcile_init_impl after spawning p2p_init_pid cleans
#     up p2p_init_pid before releasing reconcile.lock.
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

# 25. Overriding GCM_RUN_DIR with GCM_APPS_LOCK/GCM_RECONCILE_LOCK unset routes
#     all apps_lifecycle.sh and ws_auth.sh locks under GCM_RUN_DIR, preserves
#     with_flock re-entrancy, and lets gcm_cmd_app down remove <name>.pending.
rd_lc_cfg="${tmp_dir}/rd_lc_cfg"
rd_lc_st="${tmp_dir}/rd_lc_st"
rd_lc_run="${tmp_dir}/rd_lc_run"
rd_lc_log="${tmp_dir}/rd_lc_locks.log"
create_directory "${rd_lc_cfg}/apps.d/demo" "${rd_lc_st}" "${rd_lc_run}/apps"
_setup_app_env "${rd_lc_cfg}" "demo" 1 "8081"
: >"${rd_lc_log}"

env -u GCM_APPS_LOCK -u GCM_RECONCILE_LOCK -u GCM_APPS_RUN_DIR \
    bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" cfg_d="$2" st_d="$3" run_d="$4" log_f="$5"
    export GCM_CONFIG_DIR="${cfg_d}" GCM_STATE_DIR="${st_d}"
    export GCM_RUN_DIR="${run_d}" GCM_DRY_RUN=0
    export GCM_NETNS_RUN_DIR="${run_d}/netns"
    export GCM_NETNS_ETC_DIR="${run_d}/etc_netns"

    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/ws_auth.sh"
    source "${repo}/lib/apps_pf.sh"
    gcm_init_traps

    require_root() { return 0; }
    require_commands() { return 0; }
    _run_ip() { return 0; }
    _ns_exists() { return 1; }
    _app_sync_root_nft() { return 0; }

    # Wrap with_flock to verify every lock path resolves under GCM_RUN_DIR
    # and never touches /run/gcm/*.lock.
    _orig_wf="$(declare -f with_flock)"
    eval "${_orig_wf/with_flock/_real_with_flock}"
    with_flock() {
        local _p="$1"
        if [[ "${_p}" != "${GCM_RUN_DIR}/"* &&
            "${_p}" != "${GCM_STATE_DIR}/"* ]]; then
            die "unexpected lock path outside GCM_RUN_DIR: ${_p}"
        fi
        printf "%s\n" "${_p}" >>"${log_f}"
        _real_with_flock "$@"
    }

    # 1-2) ws_auth.sh: ws_cmd_login & ws_cmd_logout (without reconciler.sh).
    ws_login_interactive() {
        printf "login:%s\n" "$5" >>"${log_f}"
    }
    ws_logout_session() {
        printf "logout:%s\n" \
            "${_GCM_HELD_LOCKS[${GCM_RUN_DIR}/reconcile.lock]:-0}" >>"${log_f}"
    }
    ws_cmd_login "u" "d" "${cfg_d}" "${st_d}" "${st_d}" "none"
    ws_cmd_logout "u" "d" "${cfg_d}" "${st_d}"

    # 3) _app_login
    _app_login demo

    # 4) _app_logout
    _app_logout demo

    # 5) gcm_cmd_app down -> _app_down -> _app_teardown_ns re-entrancy +
    #    <name>.pending cleanup.
    printf "{\"name\":\"demo\"}\n" >"${GCM_APPS_RUN_DIR}/demo.json"
    printf "{\"name\":\"demo\"}\n" >"${GCM_APPS_RUN_DIR}/demo.pending"
    gcm_cmd_app down demo
    [[ ! -e "${GCM_APPS_RUN_DIR}/demo.pending" ]] ||
        die "gcm_cmd_app down left demo.pending behind"
    [[ ! -e "${GCM_APPS_RUN_DIR}/demo.json" ]] ||
        die "gcm_cmd_app down left demo.json behind"

    # 6) _app_up_cleanup
    printf "{\"name\":\"demo\"}\n" >"${GCM_APPS_RUN_DIR}/demo.pending"
    _GCM_APP_UP_CTX=([cfg_dir]="${cfg_d}" [committed]=0 [name]="demo"
        [ns]="ns_app_demo" [pending]="${GCM_APPS_RUN_DIR}/demo.pending"
        [restart]=0 [slot]="1")
    _app_up_cleanup
    [[ ! -e "${GCM_APPS_RUN_DIR}/demo.pending" ]] ||
        die "_app_up_cleanup left demo.pending behind"

    # 7) _app_up (mocked provisioning/network)
    ws_provision_fetch_tunnel() { return 0; }
    ws_provision_parse_tunnel() {
        local -n _p="$1"
        _p=([dns]="10.255.255.1" [ep_ip]="198.51.100.1" [ep_port]="443"
            [ip_v4]="100.64.0.2/32" [outer_mtu]="1420" [peer_key]="pk"
            [psk]="psk")
    }
    _app_up_configure_net() { return 0; }
    _app_up demo
    [[ -r "${GCM_APPS_RUN_DIR}/demo.json" ]]
    [[ ! -e "${GCM_APPS_RUN_DIR}/demo.pending" ]]
' _ "${REPO_ROOT}" "${rd_lc_cfg}" "${rd_lc_st}" "${rd_lc_run}" "${rd_lc_log}" \
    >/dev/null 2>&1

grep -q "^login:${rd_lc_run}/reconcile.lock$" "${rd_lc_log}" ||
    die "ws_cmd_login did not pass GCM_RUN_DIR/reconcile.lock"
grep -q "^logout:1$" "${rd_lc_log}" ||
    die "ws_cmd_logout did not hold GCM_RUN_DIR/reconcile.lock"
grep -q "^login:${rd_lc_run}/apps.lock$" "${rd_lc_log}" ||
    die "_app_login did not pass GCM_RUN_DIR/apps.lock"
[[ -e "${rd_lc_run}/reconcile.lock" && -e "${rd_lc_run}/apps.lock" ]] ||
    die "expected reconcile.lock and apps.lock under GCM_RUN_DIR"
printf 'PASS: GCM_RUN_DIR routes app/auth locks and cleans .pending.\n'

printf 'All test_lock_contention.sh tests passed.\n'
