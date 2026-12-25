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
_run_mocked_delta_reconcile() {
    local cfg_d="$1" st_d="$2" run_d="$3" rec_l="$4" app_l="$5"
    local mode="$6" hs_sleep="$7" entered_f="$8" count_log="$9"
    local conc="${10:-4}" timing_f="${11:-}"
    local -a _exec=()
    [[ "${BASHPID}" != "$$" ]] && _exec=(exec)
    "${_exec[@]}" bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1" cfg_d="$2" st_d="$3" run_d="$4" rec_l="$5" app_l="$6"
        mode="$7" hs_sleep="$8" entered_f="$9" count_log="${10}"
        conc="${11}" timing_f="${12}"
        netns_root="${run_d}/fake_netns"
        etc_netns="${run_d}/fake_etc_netns"

        export GCM_CONFIG_DIR="${cfg_d}"
        export GCM_STATE_DIR="${st_d}"
        export GCM_RUN_DIR="${run_d}"
        export GCM_APPS_RUN_DIR="${run_d}"
        export GCM_RECONCILE_LOCK="${rec_l}"
        export GCM_APPS_LOCK="${app_l}"
        export GCM_APP_RESTART_CONCURRENCY="${conc}"
        export GCM_DRY_RUN=0

        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/windscribe_api.sh"
        source "${repo}/lib/netns_wg.sh"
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
        ip() { return 0; }
        nsenter() { return 1; }
        sysctl() { return 0; }
        nft() { return 0; }
        _ns_ip() { return 0; }
        _apply_outer_wg_link() { return 0; }
        _app_apply_ns_nft() { return 0; }
        _app_sync_root_nft() { return 0; }
        fw_sync_dns_guard() { return 0; }
        dns_apply() { return 0; }
        find_peers_json() { return 0; }
        wg_compute_outer_mtu() { printf "1420\n"; }
        _wg_link_exists() {
            [[ "$1" == "ws-inet" ]] && return 0
            return 1
        }
        _wg_link_kind() {
            if [[ "$1" == "ws-inet" ]]; then
                printf "wireguard\n"
            elif [[ "$1" == "ws-pf" ]]; then
                printf "wireguard\n"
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
                if [[ -n "${entered_f}" ]]; then
                    printf "%s\n" "${ns}" >>"${entered_f}"
                fi
                sleep "${hs_sleep}" &
                wait "$!"
                return 0
            }
        elif [[ "${mode}" == "fast_mock" ]]; then
            _app_up() {
                local app_n="$1"
                if [[ -n "${entered_f}" ]]; then
                    printf "%s\n" "${app_n}" >>"${entered_f}"
                fi
                if [[ -n "${count_log}" ]]; then
                    printf "%s\n" "${app_n}" >>"${count_log}"
                fi
                sleep "${hs_sleep}" &
                wait "$!"
                if [[ "${app_n}" == fail* ]]; then
                    return 1
                fi
                return 0
            }
        fi

        t0_s="${EPOCHREALTIME}"
        gcm_cmd_reconcile --delta
        t1_s="${EPOCHREALTIME}"
        if [[ -n "${timing_f}" ]]; then
            python3 - "${t0_s}" "${t1_s}" >"${timing_f}" <<'"'"'PY'"'"'
import sys
print(int((float(sys.argv[2]) - float(sys.argv[1])) * 1000))
PY
        fi
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${rec_l}" "${app_l}" \
        "${mode}" "${hs_sleep}" "${entered_f}" "${count_log}" "${conc}" \
        "${timing_f}"
}

# 6. gcm reconcile --delta keeps GCM_RECONCILE_LOCK and GCM_APPS_LOCK free
#    while stale apps wait in wg_wait_handshake.
rec_cfg="${tmp_dir}/rec_cfg"
rec_st="${tmp_dir}/rec_st"
rec_run="${tmp_dir}/rec_run"
rec_l="${tmp_dir}/delta_rec.lock"
rec_app_l="${tmp_dir}/delta_app.lock"
rec_ent="${tmp_dir}/delta_hs.entered"
create_directory "${rec_cfg}" "${rec_st}" "${rec_run}"
_setup_app_env "${rec_cfg}" "rec1" 11 "9101"
_write_active_app_json "${rec_run}" "rec1" 11 "9101"

_run_mocked_delta_reconcile "${rec_cfg}" "${rec_st}" "${rec_run}" \
    "${rec_l}" "${rec_app_l}" "real_app_up" "0.6" "${rec_ent}" "" 4 \
    >/dev/null 2>&1 &
p_rec="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rec_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rec_ent}" ]] || die "rec1 did not enter wg_wait_handshake"

flock --nonblock "${rec_l}" true ||
    die "GCM_RECONCILE_LOCK was held during stale app wg_wait_handshake"
flock --nonblock "${rec_app_l}" true ||
    die "GCM_APPS_LOCK was held during stale app wg_wait_handshake"
wait "${p_rec}"
printf 'PASS: delta reconcile frees reconcile.lock and apps.lock'
printf ' during handshake.\n'

# 7. Three stale apps simulating 0.50s restarts run in parallel (< 1200ms)
#    and respect GCM_APP_RESTART_CONCURRENCY.
tim_cfg="${tmp_dir}/tim_cfg"
tim_st="${tmp_dir}/tim_st"
tim_run="${tmp_dir}/tim_run"
tim_l="${tmp_dir}/tim_rec.lock"
tim_app_l="${tmp_dir}/tim_app.lock"
tim_log="${tmp_dir}/tim.log"
tim_ms_f="${tmp_dir}/tim.ms"
create_directory "${tim_cfg}" "${tim_st}" "${tim_run}"
_setup_app_env "${tim_cfg}" "par1" 12 "9111"
_setup_app_env "${tim_cfg}" "par2" 13 "9112"
_setup_app_env "${tim_cfg}" "par3" 14 "9113"
_write_active_app_json "${tim_run}" "par1" 12 "9111"
_write_active_app_json "${tim_run}" "par2" 13 "9112"
_write_active_app_json "${tim_run}" "par3" 14 "9113"

_run_mocked_delta_reconcile "${tim_cfg}" "${tim_st}" "${tim_run}" \
    "${tim_l}" "${tim_app_l}" "fast_mock" "0.50" "" "${tim_log}" 4 \
    "${tim_ms_f}" >/dev/null 2>&1
tim_ms="$(<"${tim_ms_f}")"
_assert_eq "3" "$(wc -l <"${tim_log}")" "3 stale apps restarted"
((tim_ms < 1200)) ||
    die "Three 0.50s stale restarts took ${tim_ms}ms (>= 1200ms)"

: >"${tim_log}"
_run_mocked_delta_reconcile "${tim_cfg}" "${tim_st}" "${tim_run}" \
    "${tim_l}" "${tim_app_l}" "fast_mock" "0.50" "" "${tim_log}" 2 \
    "${tim_ms_f}" >/dev/null 2>&1
bnd_ms="$(<"${tim_ms_f}")"
_assert_eq "3" "$(wc -l <"${tim_log}")" "bounded concurrency restarted 3 apps"
((bnd_ms >= 900)) ||
    die "Expected concurrency=2 to take >=900ms for 3x0.50s, got ${bnd_ms}ms"
printf 'PASS: 3 stale restarts overlapped (%dms < 1200ms; cap=2: %dms).\n' \
    "${tim_ms}" "${bnd_ms}"

# 8. Overlapping restart for the same app name skips cleanly.
ov_cfg="${tmp_dir}/ov_cfg"
ov_st="${tmp_dir}/ov_st"
ov_run="${tmp_dir}/ov_run"
ov_l="${tmp_dir}/ov_rec.lock"
ov_app_l="${tmp_dir}/ov_app.lock"
ov_ent="${tmp_dir}/ov.entered"
ov_log="${tmp_dir}/ov.log"
create_directory "${ov_cfg}" "${ov_st}" "${ov_run}"
_setup_app_env "${ov_cfg}" "ov1" 15 "9121"
_write_active_app_json "${ov_run}" "ov1" 15 "9121"

_run_mocked_delta_reconcile "${ov_cfg}" "${ov_st}" "${ov_run}" \
    "${ov_l}" "${ov_app_l}" "fast_mock" "0.60" "${ov_ent}" "${ov_log}" 4 \
    >/dev/null 2>&1 &
p_ov1="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -s "${ov_ent}" ]] && break
    sleep 0.05
done
[[ -s "${ov_ent}" ]] || die "ov1 did not enter first restart"

_run_mocked_delta_reconcile "${ov_cfg}" "${ov_st}" "${ov_run}" \
    "${ov_l}" "${ov_app_l}" "fast_mock" "0.60" "" "${ov_log}" 4 \
    >/dev/null 2>&1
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
dn_log="${tmp_dir}/dn.log"
create_directory "${dn_cfg}" "${dn_st}" "${dn_run}"
_setup_app_env "${dn_cfg}" "dn1" 16 "9131"
_setup_app_env "${dn_cfg}" "dn2" 17 "9132"
_write_active_app_json "${dn_run}" "dn1" 16 "9131"
_write_active_app_json "${dn_run}" "dn2" 17 "9132"

_run_mocked_delta_reconcile "${dn_cfg}" "${dn_st}" "${dn_run}" \
    "${dn_l}" "${dn_app_l}" "fast_mock" "0.40" "${dn_ent}" "${dn_log}" 1 \
    >/dev/null 2>&1 &
p_dn="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -s "${dn_ent}" ]] && break
    sleep 0.05
done
[[ -s "${dn_ent}" ]] || die "dn1 did not enter restart"

# Simulate gcm app down dn2 under GCM_APPS_LOCK while dn2 is queued.
with_flock "${dn_app_l}" force_remove "${dn_run}/dn2.json"
wait "${p_dn}"
_assert_eq "1" "$(wc -l <"${dn_log}")" "queued dn2 skipped after app down"
[[ ! -e "${dn_run}/dn2.json" ]] ||
    die "dn2.json was recreated after concurrent app down"

# Also verify in-flight app down during wg_wait_handshake does not recreate.
dn3_ent="${tmp_dir}/dn3.entered"
_setup_app_env "${dn_cfg}" "dn3" 18 "9133"
force_remove "${dn_run}/dn1.json"
_write_active_app_json "${dn_run}" "dn3" 18 "9133"

_run_mocked_delta_reconcile "${dn_cfg}" "${dn_st}" "${dn_run}" \
    "${dn_l}" "${dn_app_l}" "real_app_up" "0.50" "${dn3_ent}" "" 4 \
    >/dev/null 2>&1 &
p_dn3="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${dn3_ent}" ]] && break
    sleep 0.05
done
[[ -s "${dn3_ent}" ]] || die "dn3 did not enter wg_wait_handshake"

with_flock "${dn_app_l}" force_remove "${dn_run}/dn3.json"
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
