#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"
# shellcheck source=./reconcile_lock_test_helpers.sh
source "${REPO_ROOT}/tests/reconcile_lock_test_helpers.sh"

test_require_tools curl flock jq openssl python3

tmp_dir=""
test_init_sandbox

stub_wg_keygen_fallback

ws_port_file="${tmp_dir}/ws.port"
WS_PORT_NUM=""
test_start_mock_server WS_PORT_NUM "" "${ws_port_file}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    windscribe \
    --port-file "${ws_port_file}"
export WS_API_BASE="http://127.0.0.1:${WS_PORT_NUM}"
export WS_RETRY_SLEEP_SEC=0

# Helper harness for running gcm_cmd_reconcile --delta with mocked netns/wg/nft.
_run_mocked_delta_reconcile_body() {
    local cfg_d="$1" st_d="$2" run_d="$3" rec_l="$4" app_l="$5"
    local mode="$6" hs_sleep="$7" entered_f="$8" count_log="$9"
    local conc="${10:-4}" release_fifo="${11:-}"
    local netns_root="${run_d}/fake_netns"
    local etc_netns="${run_d}/fake_etc_netns"

    export GCM_CONFIG_DIR="${cfg_d}"
    export GCM_STATE_DIR="${st_d}"
    export GCM_RUN_DIR="${run_d}"
    export GCM_APPS_RUN_DIR="${run_d}"
    export GCM_RECONCILE_LOCK="${rec_l}"
    export GCM_APPS_LOCK="${app_l}"
    export GCM_APP_RESTART_CONCURRENCY="${conc}"
    export GCM_DRY_RUN=0

    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"
    gcm_init_traps

    _mock_root_and_commands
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
    ip() { return 0; }
    nsenter() { return 1; }
    sysctl() { return 0; }
    nft() { return 0; }
    ns_ip() { return 0; }
    apply_outer_wg_link() { return 0; }
    app_apply_ns_nft() { return 0; }
    app_sync_root_nft() { return 0; }
    fw_sync_dns_guard() { return 0; }
    dns_apply() { return 0; }
    find_peers_json() { return 0; }
    wg_compute_outer_mtu() { printf '1420\n'; }
    _mock_wg_link_only "ws-inet"
    wg_link_kind() {
        if [[ "$1" == "ws-inet" ]]; then
            printf 'wireguard\n'
        elif [[ "$1" == "ws-pf" ]]; then
            printf 'wireguard\n'
        fi
    }
    wg_has_stale_handshake() {
        local iface="$2"
        if [[ "${iface}" == "ws-pf" ]]; then
            return 0
        fi
        return 1
    }
    if [[ "${mode}" == "real_app_up" ]]; then
        wg_wait_handshake() {
            local ns="$3"
            local app_n="${ns#ns_app_}"
            if [[ -n "${entered_f}" ]]; then
                printf '%s\n' "${ns}" >>"${entered_f}"
            fi
            if [[ -n "${release_fifo}" ]]; then
                if [[ -d "${release_fifo}" ]]; then
                    _wait_for_fifo_release "${release_fifo}/${app_n}.rel"
                else
                    _wait_for_fifo_release "${release_fifo}"
                fi
            elif [[ "${hs_sleep}" != "0" ]]; then
                sleep "${hs_sleep}" &
                wait "$!"
            fi
            return 0
        }
    elif [[ "${mode}" == "fast_mock" ]]; then
        app_up() {
            local app_n="$1"
            if [[ -n "${entered_f}" ]]; then
                printf '%s\n' "${app_n}" >>"${entered_f}"
            fi
            if [[ -n "${count_log}" ]]; then
                printf '%s\n' "${app_n}" >>"${count_log}"
            fi
            if [[ -n "${release_fifo}" ]]; then
                if [[ -d "${release_fifo}" ]]; then
                    _wait_for_fifo_release "${release_fifo}/${app_n}.rel"
                else
                    _wait_for_fifo_release "${release_fifo}"
                fi
            elif [[ "${hs_sleep}" != "0" ]]; then
                sleep "${hs_sleep}" &
                wait "$!"
            fi
            if [[ "${app_n}" == fail* ]]; then
                return 1
            fi
            return 0
        }
    fi

    gcm_cmd_reconcile --delta
}

_run_mocked_delta_reconcile() {
    if [[ "${BASHPID}" == "$$" ]]; then
        (_run_mocked_delta_reconcile_body "$@")
    else
        _run_mocked_delta_reconcile_body "$@"
    fi
}

_wait_for_line_count() {
    local target="$1" expected="$2" err_msg="$3"
    local _i=0 count=0
    for ((_i = 0; _i < 200; _i++)); do
        if [[ -e "${target}" ]]; then
            count="$(wc -l <"${target}")"
            ((count >= expected)) && return 0
        fi
        sleep 0.05
    done
    die "${err_msg} (got ${count}, expected >= ${expected})"
}

# 6. gcm reconcile --delta keeps GCM_RECONCILE_LOCK and GCM_APPS_LOCK free
#    while stale apps wait in wg_wait_handshake.
rec_cfg="${tmp_dir}/rec_cfg"
rec_st="${tmp_dir}/rec_st"
rec_run="${tmp_dir}/rec_run"
rec_l="${tmp_dir}/delta_rec.lock"
rec_app_l="${tmp_dir}/delta_app.lock"
rec_ent="${tmp_dir}/delta_hs.entered"
rec_rel="${tmp_dir}/delta_hs.rel"
create_directory "${rec_cfg}" "${rec_st}" "${rec_run}"
mkfifo "${rec_rel}"
_setup_app_env "${rec_cfg}" "rec1" 11 "9101"
_write_active_app_json "${rec_run}" "rec1" 11 "9101"

_run_mocked_delta_reconcile "${rec_cfg}" "${rec_st}" "${rec_run}" \
    "${rec_l}" "${rec_app_l}" "real_app_up" "0" "${rec_ent}" "" 4 \
    "${rec_rel}" >/dev/null 2>&1 &
p_rec="$!"

_wait_for_nonempty "${rec_ent}" "rec1 did not enter wg_wait_handshake"

flock --nonblock "${rec_l}" true ||
    die "GCM_RECONCILE_LOCK was held during stale app wg_wait_handshake"
flock --nonblock "${rec_app_l}" true ||
    die "GCM_APPS_LOCK was held during stale app wg_wait_handshake"
printf 'go\n' >"${rec_rel}"
wait "${p_rec}"
printf 'PASS: delta reconcile frees reconcile.lock and apps.lock'
printf ' during handshake.\n'

# 7. Three stale apps run in parallel and respect GCM_APP_RESTART_CONCURRENCY.
tim_cfg="${tmp_dir}/tim_cfg"
tim_st="${tmp_dir}/tim_st"
tim_run="${tmp_dir}/tim_run"
tim_l="${tmp_dir}/tim_rec.lock"
tim_app_l="${tmp_dir}/tim_app.lock"
tim_ent="${tmp_dir}/tim.entered"
tim_log="${tmp_dir}/tim.log"
tim_rel_dir="${tmp_dir}/tim_rel"
create_directory "${tim_cfg}" "${tim_st}" "${tim_run}" "${tim_rel_dir}"
mkfifo "${tim_rel_dir}/par1.rel" "${tim_rel_dir}/par2.rel" \
    "${tim_rel_dir}/par3.rel"
_setup_app_env "${tim_cfg}" "par1" 12 "9111"
_setup_app_env "${tim_cfg}" "par2" 13 "9112"
_setup_app_env "${tim_cfg}" "par3" 14 "9113"
_write_active_app_json "${tim_run}" "par1" 12 "9111"
_write_active_app_json "${tim_run}" "par2" 13 "9112"
_write_active_app_json "${tim_run}" "par3" 14 "9113"

_run_mocked_delta_reconcile "${tim_cfg}" "${tim_st}" "${tim_run}" \
    "${tim_l}" "${tim_app_l}" "fast_mock" "0" "${tim_ent}" "${tim_log}" 4 \
    "${tim_rel_dir}" >/dev/null 2>&1 &
p_par="$!"
_wait_for_line_count "${tim_ent}" 3 \
    "3 stale apps did not overlap under concurrency=4"
printf 'go\n' >"${tim_rel_dir}/par1.rel"
printf 'go\n' >"${tim_rel_dir}/par2.rel"
printf 'go\n' >"${tim_rel_dir}/par3.rel"
wait "${p_par}"
_assert_eq "3" "$(wc -l <"${tim_log}")" "3 stale apps restarted"

: >"${tim_ent}"
: >"${tim_log}"
_run_mocked_delta_reconcile "${tim_cfg}" "${tim_st}" "${tim_run}" \
    "${tim_l}" "${tim_app_l}" "fast_mock" "0" "${tim_ent}" "${tim_log}" 2 \
    "${tim_rel_dir}" >/dev/null 2>&1 &
p_bnd="$!"
_wait_for_line_count "${tim_ent}" 2 \
    "2 stale apps did not enter under concurrency=2"
sleep 0.1
_assert_eq "2" "$(wc -l <"${tim_ent}")" \
    "concurrency=2 held 3rd worker until slot freed"
first_app=""
read -r first_app <"${tim_ent}"
printf 'go\n' >"${tim_rel_dir}/${first_app}.rel"
_wait_for_line_count "${tim_ent}" 3 \
    "3rd stale app did not enter after releasing one worker"
for _app in par1 par2 par3; do
    if [[ "${_app}" != "${first_app}" ]]; then
        printf 'go\n' >"${tim_rel_dir}/${_app}.rel"
    fi
done
wait "${p_bnd}"
_assert_eq "3" "$(wc -l <"${tim_log}")" "bounded concurrency restarted 3 apps"
printf 'PASS: 3 stale restarts overlapped and respected concurrency=2.\n'

# 8. Overlapping restart for the same app name skips cleanly.
ov_cfg="${tmp_dir}/ov_cfg"
ov_st="${tmp_dir}/ov_st"
ov_run="${tmp_dir}/ov_run"
ov_l="${tmp_dir}/ov_rec.lock"
ov_app_l="${tmp_dir}/ov_app.lock"
ov_ent="${tmp_dir}/ov.entered"
ov_rel="${tmp_dir}/ov.rel"
ov_log="${tmp_dir}/ov.log"
create_directory "${ov_cfg}" "${ov_st}" "${ov_run}"
mkfifo "${ov_rel}"
_setup_app_env "${ov_cfg}" "ov1" 15 "9121"
_write_active_app_json "${ov_run}" "ov1" 15 "9121"

_run_mocked_delta_reconcile "${ov_cfg}" "${ov_st}" "${ov_run}" \
    "${ov_l}" "${ov_app_l}" "fast_mock" "0" "${ov_ent}" "${ov_log}" 4 \
    "${ov_rel}" >/dev/null 2>&1 &
p_ov1="$!"

_wait_for_nonempty "${ov_ent}" "ov1 did not enter first restart"

_run_mocked_delta_reconcile "${ov_cfg}" "${ov_st}" "${ov_run}" \
    "${ov_l}" "${ov_app_l}" "fast_mock" "0" "" "${ov_log}" 4 \
    >/dev/null 2>&1
printf 'go\n' >"${ov_rel}"
wait "${p_ov1}"
_assert_eq "1" "$(wc -l <"${ov_log}")" "overlapping restart skipped"
printf 'PASS: overlapping restart for same app skips cleanly.\n'

# 9. Concurrent gcm app down after GCM_RECONCILE_LOCK release prevents
#    queued and in-flight restarts from recreating the stopped app.
dn_cfg="${tmp_dir}/dn_cfg"
dn_st="${tmp_dir}/dn_st"
dn_run="${tmp_dir}/dn_run"
dn_l="${tmp_dir}/dn_rec.lock"
dn_app_l="${tmp_dir}/dn_app.lock"
dn_ent="${tmp_dir}/dn.entered"
dn_rel="${tmp_dir}/dn.rel"
dn_log="${tmp_dir}/dn.log"
create_directory "${dn_cfg}" "${dn_st}" "${dn_run}"
mkfifo "${dn_rel}"
_setup_app_env "${dn_cfg}" "dn1" 16 "9131"
_setup_app_env "${dn_cfg}" "dn2" 17 "9132"
_write_active_app_json "${dn_run}" "dn1" 16 "9131"
_write_active_app_json "${dn_run}" "dn2" 17 "9132"

_run_mocked_delta_reconcile "${dn_cfg}" "${dn_st}" "${dn_run}" \
    "${dn_l}" "${dn_app_l}" "fast_mock" "0" "${dn_ent}" "${dn_log}" 1 \
    "${dn_rel}" >/dev/null 2>&1 &
p_dn="$!"

_wait_for_nonempty "${dn_ent}" "dn1 did not enter restart"

# Simulate gcm app down dn2 under GCM_APPS_LOCK while dn2 is queued.
with_flock "${dn_app_l}" force_remove "${dn_run}/dn2.json"
printf 'go\n' >"${dn_rel}"
wait "${p_dn}"
_assert_eq "1" "$(wc -l <"${dn_log}")" "queued dn2 skipped after app down"
[[ ! -e "${dn_run}/dn2.json" ]] ||
    die "dn2.json was recreated after concurrent app down"

# Also verify in-flight app down during wg_wait_handshake does not recreate.
dn3_ent="${tmp_dir}/dn3.entered"
dn3_rel="${tmp_dir}/dn3.rel"
mkfifo "${dn3_rel}"
_setup_app_env "${dn_cfg}" "dn3" 18 "9133"
force_remove "${dn_run}/dn1.json"
_write_active_app_json "${dn_run}" "dn3" 18 "9133"

_run_mocked_delta_reconcile "${dn_cfg}" "${dn_st}" "${dn_run}" \
    "${dn_l}" "${dn_app_l}" "real_app_up" "0" "${dn3_ent}" "" 4 \
    "${dn3_rel}" >/dev/null 2>&1 &
p_dn3="$!"

_wait_for_nonempty "${dn3_ent}" "dn3 did not enter wg_wait_handshake"

with_flock "${dn_app_l}" force_remove "${dn_run}/dn3.json"
printf 'go\n' >"${dn3_rel}"
wait "${p_dn3}"
[[ ! -e "${dn_run}/dn3.json" && ! -e "${dn_run}/dn3.pending" ]] ||
    die "dn3 state recreated after in-flight app down"
printf 'PASS: concurrent app down prevents queued/in-flight recreation.\n'

# 10. A failing app restart logs a warning without aborting other restarts.
fl_cfg="${tmp_dir}/fl_cfg"
fl_st="${tmp_dir}/fl_st"
fl_run="${tmp_dir}/fl_run"
fl_l="${tmp_dir}/fl_rec.lock"
fl_app_l="${tmp_dir}/fl_app.lock"
fl_log="${tmp_dir}/fl.log"
fl_err="${tmp_dir}/fl.err"
create_directory "${fl_cfg}" "${fl_st}" "${fl_run}"
_setup_app_env "${fl_cfg}" "fail1" 19 "9141"
_setup_app_env "${fl_cfg}" "ok1" 20 "9142"
_write_active_app_json "${fl_run}" "fail1" 19 "9141"
_write_active_app_json "${fl_run}" "ok1" 20 "9142"

_run_mocked_delta_reconcile "${fl_cfg}" "${fl_st}" "${fl_run}" \
    "${fl_l}" "${fl_app_l}" "fast_mock" "0.10" "" "${fl_log}" 4 \
    >/dev/null 2>"${fl_err}"
_assert_eq "2" "$(wc -l <"${fl_log}")" "both fail1 and ok1 attempted"
grep -q "Failed to restart app 'fail1'" "${fl_err}" ||
    die "Expected warning for failed app restart"
printf 'PASS: failed app restart logs warning without aborting others.\n'

printf 'All test_reconcile_app_restart_locks.sh tests passed.\n'
