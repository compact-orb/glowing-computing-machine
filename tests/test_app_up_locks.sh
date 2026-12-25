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
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    windscribe \
    --port-file "${ws_port_file}"
export WS_API_BASE="http://127.0.0.1:${WS_PORT_NUM}"
export WS_RETRY_SLEEP_SEC=0

# Helper harness for running _app_up/_app_restart_one/_app_logout unprivileged.
_run_mocked_app_up() {
    local cfg_d="$1" st_d="$2" run_d="$3" lock_f="$4" app_name="$5"
    local hs_sleep="$6" hs_log="$7" hs_entered="$8" cleanup_log="$9"
    local action="${10:-up}"
    local -a _exec=()
    [[ "${BASHPID}" != "$$" ]] && _exec=(exec)
    "${_exec[@]}" bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1" cfg_d="$2" st_d="$3" run_d="$4" lock_f="$5" app_n="$6"
        hs_sleep="$7" hs_log="$8" hs_entered="$9" cleanup_log="${10}"
        action="${11}"
        netns_root="${run_d}/fake_netns"
        etc_netns="${run_d}/fake_etc_netns"

        export GCM_CONFIG_DIR="${cfg_d}"
        export GCM_STATE_DIR="${st_d}"
        export GCM_APPS_RUN_DIR="${run_d}"
        export GCM_APPS_LOCK="${lock_f}"
        export GCM_RECONCILE_LOCK="${run_d}/reconcile.lock"
        export GCM_NETNS_RUN_DIR="${netns_root}"
        export GCM_NETNS_ETC_DIR="${etc_netns}"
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
            if [[ "$1" == "netns" && "$2" == "add" ]]; then
                mkdir --parents -- "${netns_root}"
                : >"${netns_root}/$3"
            elif [[ "$1" == "netns" && "$2" == "del" ]]; then
                rm --force -- "${netns_root}/$3"
                if [[ -n "${cleanup_log}" ]]; then
                    printf "ip %s\n" "$*" >>"${cleanup_log}"
                fi
            elif [[ -n "${cleanup_log}" && "$1" == "link" &&
                "$2" == "del" ]]; then
                printf "ip %s\n" "$*" >>"${cleanup_log}"
            fi
            return 0
        }
        nsenter() {
            if [[ "${action}" == "logout" && "${1:-}" == --net=* ]]; then
                [[ -e "${1#--net=}" ]]
                return $?
            fi
            return 1
        }
        sysctl() { return 0; }
        nft() { return 0; }
        _ns_ip() { return 0; }
        _apply_outer_wg_link() { return 0; }
        _app_apply_ns_nft() { return 0; }
        _app_sync_root_nft() { return 0; }
        _ws_logout_revoke_remote() { return 0; }
        wg_compute_outer_mtu() { printf "1420\n"; }
        wg_wait_handshake() {
            local ns="$3"
            local t_start t_end
            t_start="$(
                python3 -c "import time; print(int(time.monotonic()*1000))"
            )"
            if [[ "${hs_sleep}" == "block" ]]; then
                local fifo="${run_d}/${app_n}.hs.fifo"
                rm --force -- "${fifo}"
                mkfifo "${fifo}"
                if [[ -n "${hs_entered}" ]]; then
                    printf "%s\n" "${ns}" >"${hs_entered}"
                fi
                read -r -t 30 <>"${fifo}" || true
            else
                if [[ -n "${hs_entered}" ]]; then
                    printf "%s\n" "${ns}" >"${hs_entered}"
                fi
                sleep "${hs_sleep}" &
                wait "$!"
            fi
            t_end="$(
                python3 -c "import time; print(int(time.monotonic()*1000))"
            )"
            if [[ -n "${hs_log}" ]]; then
                printf "%s %s %s\n" "${ns}" "${t_start}" "${t_end}" \
                    >>"${hs_log}"
            fi
            return 0
        }

        case "${action}" in
        up) _app_up "${app_n}" ;;
        up_restart) _app_up "${app_n}" 1 ;;
        restart) _app_restart_one "${app_n}" ;;
        logout) _app_logout "${app_n}" ;;
        *) die "Unknown test action: ${action}" ;;
        esac
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${lock_f}" \
        "${app_name}" "${hs_sleep}" "${hs_log}" "${hs_entered}" \
        "${cleanup_log}" "${action}"
}

# 1. Two concurrent _app_up invocations overlap wg_wait_handshake waits.
app_cfg="${tmp_dir}/app_cfg"
app_st="${tmp_dir}/app_st"
app_run="${tmp_dir}/app_run"
app_lock="${tmp_dir}/apps_parallel.lock"
hs_log="${tmp_dir}/hs.log"
hs_ent1="${tmp_dir}/hs1.entered"
create_directory "${app_cfg}" "${app_st}" "${app_run}"

_setup_app_env "${app_cfg}" "app1" 1 "8081"
_setup_app_env "${app_cfg}" "app2" 2 "8082"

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

# Verify monotonic handshake intervals overlapped rather than serialized.
[[ -r "${hs_log}" ]] || die "Missing handshake timestamp log: ${hs_log}"
start1=""
end1=""
start2=""
end2=""
while IFS=' ' read -r hs_ns hs_s hs_e hs_extra; do
    [[ -n "${hs_ns}" ]] || continue
    [[ -z "${hs_extra}" && "${hs_s}" =~ ^[0-9]+$ &&
        "${hs_e}" =~ ^[0-9]+$ ]] ||
        die "Malformed hs_log entry: ${hs_ns} ${hs_s} ${hs_e} ${hs_extra}"
    hs_s=$((10#${hs_s}))
    hs_e=$((10#${hs_e}))
    ((hs_s <= hs_e)) ||
        die "Non-monotonic hs_log entry for ${hs_ns}: ${hs_s} > ${hs_e}"
    case "${hs_ns}" in
    ns_app_app1)
        [[ -z "${start1}" ]] || die "Duplicate hs_log entry for ${hs_ns}"
        start1="${hs_s}"
        end1="${hs_e}"
        ;;
    ns_app_app2)
        [[ -z "${start2}" ]] || die "Duplicate hs_log entry for ${hs_ns}"
        start2="${hs_s}"
        end2="${hs_e}"
        ;;
    *)
        die "Unexpected hs_log namespace: ${hs_ns}"
        ;;
    esac
done <"${hs_log}"
[[ -n "${start1}" && -n "${end1}" ]] ||
    die "Missing ns_app_app1 timestamps in ${hs_log}"
[[ -n "${start2}" && -n "${end2}" ]] ||
    die "Missing ns_app_app2 timestamps in ${hs_log}"

overlap_start=$((start1 > start2 ? start1 : start2))
overlap_end=$((end1 < end2 ? end1 : end2))
if ((overlap_start >= overlap_end)); then
    overlap_msg="Concurrent _app_up serialized"
    overlap_msg+=" (app1=${start1}..${end1}, app2=${start2}..${end2})"
    die "${overlap_msg}"
fi
overlap_ms=$((overlap_end - overlap_start))

[[ -r "${app_run}/app1.json" && -r "${app_run}/app2.json" ]] ||
    die "Expected both app1.json and app2.json after commit"
[[ ! -e "${app_run}/app1.pending" && ! -e "${app_run}/app2.pending" ]] ||
    die "Pending markers should be removed after commit"
_assert_eq "644" "$(_mode_of "${app_run}/app1.json")" "app1.json mode"
printf 'PASS: concurrent _app_up overlapped handshakes (%dms overlap).\n' \
    "${overlap_ms}"

# 2. Concurrent collision on APP_SLOT and APP_LOCAL_PORTS via pending marker.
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

# 3. Interrupting _app_up during wg_wait_handshake cleans up pending + netns.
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

# 4. Overriding GCM_RUN_DIR with GCM_APPS_LOCK/GCM_RECONCILE_LOCK unset routes
#    all apps_lifecycle.sh and ws_auth.sh locks under GCM_RUN_DIR, preserves
#    with_flock re-entrancy, and lets gcm_cmd_app down remove <name>.pending.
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
    _ws_logout_local_cleanup() { return 0; }
    _ws_logout_revoke_remote() { return 0; }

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
        shift 4
        local IFS="|"
        printf "login:%s\n" "$*" >>"${log_f}"
    }
    ws_logout_session() {
        shift 2
        local IFS="|"
        printf "logout:%s\n" "$*" >>"${log_f}"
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

grep -q "^login:${rd_lc_run}/reconcile.lock|${rd_lc_st}/state.lock$" \
    "${rd_lc_log}" ||
    die "ws_cmd_login did not pass reconcile.lock then state.lock"
grep -q "^logout:${rd_lc_run}/reconcile.lock|${rd_lc_st}/state.lock$" \
    "${rd_lc_log}" ||
    die "ws_cmd_logout did not pass reconcile.lock then state.lock"
grep -q "^login:${rd_lc_run}/apps/demo.lock|${rd_lc_run}/apps.lock$" \
    "${rd_lc_log}" ||
    die "_app_login did not pass demo.lock before apps.lock"
[[ -e "${rd_lc_run}/reconcile.lock" && -e "${rd_lc_run}/apps.lock" ]] ||
    die "expected reconcile.lock and apps.lock under GCM_RUN_DIR"
printf 'PASS: GCM_RUN_DIR routes app/auth locks and cleans .pending.\n'

# 5. SIGKILL during wg_wait_handshake leaves <name>.pending; subsequent _app_up
#    reclaims the stale marker and pre-commit artifacts and succeeds.
ku_run="${tmp_dir}/ku_run"
ku_lock="${tmp_dir}/ku.lock"
ku_cfg="${tmp_dir}/ku_cfg"
ku_ent="${tmp_dir}/ku.entered"
ku_log="${tmp_dir}/ku.cleanup"
ku_err="${tmp_dir}/ku.err"
create_directory "${ku_run}" "${ku_cfg}"
_setup_app_env "${ku_cfg}" "killup" 8 "9008"

TMPDIR="${tmp_dir}" _run_mocked_app_up "${ku_cfg}" "${app_st}" "${ku_run}" \
    "${ku_lock}" "killup" "block" "" "${ku_ent}" "" "up" >/dev/null 2>&1 &
p_ku="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${ku_ent}" ]] && break
    sleep 0.05
done
[[ -e "${ku_run}/killup.pending" ]] ||
    die "Expected killup.pending before SIGKILL"

kill -KILL "${p_ku}"
rc_ku=0
wait "${p_ku}" || rc_ku=$?
((rc_ku != 0)) || die "Expected SIGKILL to exit non-zero"

[[ -e "${ku_run}/killup.pending" && ! -e "${ku_run}/killup.json" ]] ||
    die "Expected orphaned killup.pending without killup.json after SIGKILL"
flock --nonblock "${ku_run}/killup.lock" true ||
    die "Expected killup.lock to be released after SIGKILL"

_run_mocked_app_up "${ku_cfg}" "${app_st}" "${ku_run}" "${ku_lock}" \
    "killup" "0.1" "" "" "${ku_log}" "up" >/dev/null 2>"${ku_err}"
[[ -r "${ku_run}/killup.json" && ! -e "${ku_run}/killup.pending" ]] ||
    die "Recovery _app_up should commit killup.json and remove killup.pending"
_assert_eq "killup" "$(jq -r '.name' "${ku_run}/killup.json")" \
    "killup.json name after SIGKILL recovery"
grep -q "ip link del app_tmp_8" "${ku_log}" ||
    die "Expected app_tmp_8 cleanup during stale pending reclamation"
grep -q "ip link del vp_8" "${ku_log}" ||
    die "Expected vp_8 cleanup during stale pending reclamation"
grep -q "ip netns del ns_app_killup" "${ku_log}" ||
    die "Expected ns_app_killup cleanup during stale pending reclamation"
grep -q "Reclaiming stale pending marker" "${ku_err}" ||
    die "Expected warning log during stale pending reclamation"
printf 'PASS: SIGKILL during _app_up is reclaimed cleanly on retry.\n'

# 6. SIGKILL during restart leaves <name>.json + <name>.pending; subsequent
#    _app_restart_one reclaims <name>.pending and executes the restart.
kr_run="${tmp_dir}/kr_run"
kr_lock="${tmp_dir}/kr.lock"
kr_cfg="${tmp_dir}/kr_cfg"
kr_ent1="${tmp_dir}/kr1.entered"
kr_ent2="${tmp_dir}/kr2.entered"
kr_log="${tmp_dir}/kr.cleanup"
kr_err="${tmp_dir}/kr.err"
create_directory "${kr_run}" "${kr_cfg}"
_setup_app_env "${kr_cfg}" "killrst" 9 "9009"

_run_mocked_app_up "${kr_cfg}" "${app_st}" "${kr_run}" "${kr_lock}" \
    "killrst" "0.1" "" "" "" "up" >/dev/null 2>&1
[[ -r "${kr_run}/killrst.json" ]] ||
    die "Expected killrst.json after initial start"

TMPDIR="${tmp_dir}" _run_mocked_app_up "${kr_cfg}" "${app_st}" "${kr_run}" \
    "${kr_lock}" "killrst" "block" "" "${kr_ent1}" "" "up_restart" \
    >/dev/null 2>&1 &
p_kr="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${kr_ent1}" ]] && break
    sleep 0.05
done
[[ -e "${kr_run}/killrst.pending" ]] ||
    die "Expected killrst.pending during restart before SIGKILL"

kill -KILL "${p_kr}"
rc_kr=0
wait "${p_kr}" || rc_kr=$?
((rc_kr != 0)) || die "Expected restart SIGKILL to exit non-zero"

[[ -r "${kr_run}/killrst.json" && -e "${kr_run}/killrst.pending" ]] ||
    die "Expected killrst.json and orphaned killrst.pending after SIGKILL"
flock --nonblock "${kr_run}/killrst.lock" true ||
    die "Expected killrst.lock to be released after SIGKILL"

_run_mocked_app_up "${kr_cfg}" "${app_st}" "${kr_run}" "${kr_lock}" \
    "killrst" "0.1" "" "${kr_ent2}" "${kr_log}" "restart" \
    >/dev/null 2>"${kr_err}"
[[ -e "${kr_ent2}" ]] ||
    die "Expected _app_restart_one to execute restart after reclamation"
[[ -r "${kr_run}/killrst.json" && ! -e "${kr_run}/killrst.pending" ]] ||
    die "Expected killrst.json intact and killrst.pending removed after restart"
grep -q "ip link del app_tmp_9" "${kr_log}" ||
    die "Expected app_tmp_9 cleanup during restart reclamation"
if grep -q "ip netns del ns_app_killrst" "${kr_log}"; then
    die "Restart reclamation must not delete active ns_app_killrst"
fi
grep -q "Reclaiming stale pending marker" "${kr_err}" ||
    die "Expected warning log during restart stale pending reclamation"
printf 'PASS: SIGKILL during restart is reclaimed by _app_restart_one.\n'

# 7. SIGKILL during initial _app_up leaves <name>.pending without <name>.json;
#    subsequent _app_logout reclaims stale artifacts and clears credentials.
kl_run="${tmp_dir}/kl_run"
kl_lock="${tmp_dir}/kl.lock"
kl_cfg="${tmp_dir}/kl_cfg"
kl_ent="${tmp_dir}/kl.entered"
kl_log="${tmp_dir}/kl.cleanup"
kl_err="${tmp_dir}/kl.err"
create_directory "${kl_run}" "${kl_cfg}"
_setup_app_env "${kl_cfg}" "killout" 10 "9010"

TMPDIR="${tmp_dir}" _run_mocked_app_up "${kl_cfg}" "${app_st}" "${kl_run}" \
    "${kl_lock}" "killout" "block" "" "${kl_ent}" "" "up" >/dev/null 2>&1 &
p_kl="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${kl_ent}" ]] && break
    sleep 0.05
done
[[ -e "${kl_run}/killout.pending" ]] ||
    die "Expected killout.pending before SIGKILL"

kill -KILL "${p_kl}"
rc_kl=0
wait "${p_kl}" || rc_kl=$?
((rc_kl != 0)) || die "Expected logout-prep SIGKILL to exit non-zero"

[[ -e "${kl_run}/killout.pending" && ! -e "${kl_run}/killout.json" &&
    -e "${kl_run}/fake_netns/ns_app_killout" &&
    -e "${kl_run}/killout.resolv.conf" &&
    -e "${kl_run}/fake_etc_netns/ns_app_killout/resolv.conf" ]] ||
    die "Expected residual pre-commit artifacts after SIGKILL"
flock --nonblock "${kl_run}/killout.lock" true ||
    die "Expected killout.lock to be released after SIGKILL"

_run_mocked_app_up "${kl_cfg}" "${app_st}" "${kl_run}" "${kl_lock}" \
    "killout" "0.1" "" "" "${kl_log}" "logout" >/dev/null 2>"${kl_err}"
[[ ! -e "${kl_run}/killout.pending" &&
    ! -e "${kl_run}/fake_netns/ns_app_killout" &&
    ! -e "${kl_run}/killout.resolv.conf" &&
    ! -e "${kl_run}/fake_etc_netns/ns_app_killout" &&
    ! -e "${kl_cfg}/apps.d/killout/auth.env" ]] ||
    die "_app_logout did not reclaim stale artifacts and clear auth.env"
grep -q "ip link del app_tmp_10" "${kl_log}" ||
    die "Expected app_tmp_10 cleanup during logout reclamation"
grep -q "ip link del vp_10" "${kl_log}" ||
    die "Expected vp_10 cleanup during logout reclamation"
grep -q "ip netns del ns_app_killout" "${kl_log}" ||
    die "Expected ns_app_killout cleanup during logout reclamation"
grep -q "Reclaiming stale pending marker" "${kl_err}" ||
    die "Expected warning log during logout stale pending reclamation"
printf 'PASS: SIGKILL during _app_up is reclaimed by _app_logout.\n'

printf 'All test_app_up_locks.sh tests passed.\n'
