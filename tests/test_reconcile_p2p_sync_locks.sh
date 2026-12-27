#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./reconcile_lock_test_helpers.sh
source "${REPO_ROOT}/tests/reconcile_lock_test_helpers.sh"

test_require_tools flock jq

tmp_dir=""
test_init_sandbox

# 11. gcm reconcile --delta releases GCM_RECONCILE_LOCK and runs
#     fw_sync_dns_guard before slow deferred _p2p_sync_endpoint finishes.
p2p_cfg="${tmp_dir}/p2p_cfg"
p2p_st="${tmp_dir}/p2p_st"
p2p_run="${tmp_dir}/p2p_run"
p2p_rec_l="${tmp_dir}/p2p_rec.lock"
p2p_sync_l="${tmp_dir}/p2p_sync.lock"
p2p_ent="${tmp_dir}/p2p.entered"
p2p_dns="${tmp_dir}/p2p.dns"
p2p_log="${tmp_dir}/p2p.log"
p2p_rel="${tmp_dir}/p2p.rel"
_setup_p2p_delta_env "${p2p_cfg}" "${p2p_st}" "${p2p_run}"
mkfifo "${p2p_rel}"

_run_mocked_p2p_delta "${p2p_cfg}" "${p2p_st}" "${p2p_run}" \
    "${p2p_rec_l}" "${p2p_sync_l}" 1 "0" "${p2p_ent}" "${p2p_log}" \
    "${p2p_dns}" "" "198.51.100.55" "0" "${p2p_rel}" >/dev/null 2>&1 &
p_p2p="$!"

_wait_for_nonempty "${p2p_ent}" "deferred _p2p_sync_endpoint did not enter I/O"
[[ -s "${p2p_dns}" ]] ||
    die "fw_sync_dns_guard did not run before deferred P2P I/O"

flock --nonblock "${p2p_rec_l}" true ||
    die "GCM_RECONCILE_LOCK was held during deferred _p2p_sync_endpoint I/O"
printf 'go\n' >"${p2p_rel}"
wait "${p_p2p}"
_assert_eq "198.51.100.55:51820" "$(<"${p2p_st}/p2p_endpoint")" \
    "deferred sync wrote p2p_endpoint"
printf 'PASS: delta reconcile frees reconcile.lock during P2P endpoint I/O.\n'

# 12. Overlapping force_refresh=0 delta syncs skip under GCM_P2P_SYNC_LOCK,
#     while force_refresh=1 waits outside GCM_RECONCILE_LOCK and runs next.
ovp_cfg="${tmp_dir}/ovp_cfg"
ovp_st="${tmp_dir}/ovp_st"
ovp_run="${tmp_dir}/ovp_run"
ovp_rec_l="${tmp_dir}/ovp_rec.lock"
ovp_sync_l="${tmp_dir}/ovp_sync.lock"
ovp_ent="${tmp_dir}/ovp.entered"
ovp_log="${tmp_dir}/ovp.log"
ovp_rel="${tmp_dir}/ovp.rel"
ovp3_dns="${tmp_dir}/ovp3.dns"
_setup_p2p_delta_env "${ovp_cfg}" "${ovp_st}" "${ovp_run}"
mkfifo "${ovp_rel}"

_run_mocked_p2p_delta "${ovp_cfg}" "${ovp_st}" "${ovp_run}" \
    "${ovp_rec_l}" "${ovp_sync_l}" 0 "0" "${ovp_ent}" "${ovp_log}" \
    "" "" "198.51.100.61" "0" "${ovp_rel}" >/dev/null 2>&1 &
p_ovp1="$!"

_wait_for_nonempty "${ovp_ent}" "first routine P2P sync did not start"

# Second routine tick (force_refresh=0) must skip immediately.
_run_mocked_p2p_delta "${ovp_cfg}" "${ovp_st}" "${ovp_run}" \
    "${ovp_rec_l}" "${ovp_sync_l}" 0 "0.8" "" "${ovp_log}" \
    "" "" "198.51.100.62" >/dev/null 2>&1

# Concurrent force_refresh=1 tick waits for GCM_P2P_SYNC_LOCK without holding
# GCM_RECONCILE_LOCK, then publishes the updated IP.
_run_mocked_p2p_delta "${ovp_cfg}" "${ovp_st}" "${ovp_run}" \
    "${ovp_rec_l}" "${ovp_sync_l}" 1 "0.05" "" "${ovp_log}" \
    "${ovp3_dns}" "" "198.51.100.63" >/dev/null 2>&1 &
p_ovp3="$!"

_wait_for_nonempty "${ovp3_dns}" \
    "force_refresh=1 tick did not finish delta lock"
_wait_for_unlock "${ovp_rec_l}" \
    "GCM_RECONCILE_LOCK held while force_refresh=1 waited on sync lock"

printf 'go\n' >"${ovp_rel}"
wait "${p_ovp1}"
wait "${p_ovp3}"
_assert_eq "2" "$(grep -c '^myip:' "${ovp_log}")" \
    "routine overlap skipped and forced refresh ran"
_assert_eq "198.51.100.63:51820" "$(<"${ovp_st}/p2p_endpoint")" \
    "forced refresh updated endpoint after routine sync"
printf 'PASS: routine P2P overlap skips; force_refresh=1 waits lock-free.\n'

# 13. Failed force_refresh=1 preserves p2p_endpoint, writes refresh marker,
#     and next routine tick retries and clears the marker.
cp_cfg="${tmp_dir}/cp_cfg"
cp_st="${tmp_dir}/cp_st"
cp_run="${tmp_dir}/cp_run"
cp_rec_l="${tmp_dir}/cp_rec.lock"
cp_sync_l="${tmp_dir}/cp_sync.lock"
cp_log="${tmp_dir}/cp.log"
_setup_p2p_delta_env "${cp_cfg}" "${cp_st}" "${cp_run}"
printf '198.51.100.10:51820\n' >"${cp_st}/p2p_endpoint"

_run_mocked_p2p_delta "${cp_cfg}" "${cp_st}" "${cp_run}" \
    "${cp_rec_l}" "${cp_sync_l}" 1 "0.05" "" "${cp_log}" \
    "" "" "198.51.100.70" "myip" >/dev/null 2>&1
_assert_eq "198.51.100.10:51820" "$(<"${cp_st}/p2p_endpoint")" \
    "p2p_endpoint preserved after failed force_refresh=1"
[[ -e "${cp_st}/p2p_endpoint.refresh" ]] ||
    die "p2p_endpoint.refresh marker missing after failed force_refresh=1"

_run_mocked_p2p_delta "${cp_cfg}" "${cp_st}" "${cp_run}" \
    "${cp_rec_l}" "${cp_sync_l}" 0 "0.05" "" "${cp_log}" \
    "" "" "198.51.100.71" "0" >/dev/null 2>&1
_assert_eq "198.51.100.71:51820" "$(<"${cp_st}/p2p_endpoint")" \
    "routine tick retried pending refresh and updated p2p_endpoint"
[[ ! -e "${cp_st}/p2p_endpoint.refresh" ]] ||
    die "p2p_endpoint.refresh marker not cleared after successful publish"
printf 'PASS: failed force_refresh=1 preserves cache and retries on tick.\n'

# 14. Concurrent wg-p2p removal during in-flight P2P sync prevents writing
#     a stale p2p_endpoint cache file.
td_cfg="${tmp_dir}/td_cfg"
td_st="${tmp_dir}/td_st"
td_run="${tmp_dir}/td_run"
td_rec_l="${tmp_dir}/td_rec.lock"
td_sync_l="${tmp_dir}/td_sync.lock"
td_ent="${tmp_dir}/td.entered"
td_link="${tmp_dir}/td.wg_p2p.up"
td_rel="${tmp_dir}/td.rel"
_setup_p2p_delta_env "${td_cfg}" "${td_st}" "${td_run}"
: >"${td_link}"
mkfifo "${td_rel}"

_run_mocked_p2p_delta "${td_cfg}" "${td_st}" "${td_run}" \
    "${td_rec_l}" "${td_sync_l}" 1 "0" "${td_ent}" "" \
    "" "${td_link}" "198.51.100.80" "0" "${td_rel}" >/dev/null 2>&1 &
p_td="$!"

_wait_for_nonempty "${td_ent}" "teardown race sync did not enter I/O"

# Simulate gcm disconnect --system removing wg-p2p and p2p_endpoint.
force_remove "${td_link}" "${td_st}/p2p_endpoint" \
    "${td_st}/p2p_endpoint.refresh"
printf 'go\n' >"${td_rel}"
wait "${p_td}"
[[ ! -e "${td_st}/p2p_endpoint" && ! -e "${td_st}/p2p_endpoint.refresh" ]] ||
    die "stale p2p_endpoint written after concurrent wg-p2p removal"
printf 'PASS: concurrent wg-p2p removal prevents stale p2p_endpoint.\n'

# 15. _p2p_detect_exit_ip bounds attempts and wall-clock deadline when
#     fw_resolve_api_ips returns four failing IPs, passing timeout overrides.
bnd_log="${tmp_dir}/p2p_probe_bounds.log"
: >"${bnd_log}"
(
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"

    unset WS_API_BASE WS_CURL_RESOLVE
    # shellcheck disable=SC2034
    WS_P2P_ENABLED=1
    # shellcheck disable=SC2034
    WS_INET_ENABLED=1
    fw_resolve_api_ips() {
        printf '203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n'
    }
    ws_myip() {
        printf '%s|%s|%s\n' "${WS_CURL_RESOLVE:-}" \
            "${WS_CURL_CONNECT_TIMEOUT:-}" "${WS_CURL_MAX_TIME:-}" \
            >>"${bnd_log}"
        return 1
    }

    GCM_P2P_PROBE_MAX_ATTEMPTS=2 \
        GCM_P2P_PROBE_BUDGET_SEC=10 \
        GCM_P2P_PROBE_CONNECT_TIMEOUT=3 \
        GCM_P2P_PROBE_MAX_TIME=4 \
        _p2p_detect_exit_ip "${p2p_st}" && exit 1 || true
) >/dev/null 2>&1
_assert_eq "2" "$(wc -l <"${bnd_log}")" "attempt cap stopped at 2 of 4 IPs"
grep -q '|3|4$' "${bnd_log}" ||
    die "Expected per-call WS_CURL timeout overrides (3/4) in ws_myip"

bnd_dl_log="${tmp_dir}/p2p_probe_deadline.log"
: >"${bnd_dl_log}"
(
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"

    unset WS_API_BASE WS_CURL_RESOLVE
    # shellcheck disable=SC2034
    WS_P2P_ENABLED=1
    # shellcheck disable=SC2034
    WS_INET_ENABLED=1
    fw_resolve_api_ips() {
        printf '203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n'
    }
    ws_myip() {
        printf '%s|%s|%s\n' "${WS_CURL_RESOLVE:-}" \
            "${WS_CURL_CONNECT_TIMEOUT:-}" "${WS_CURL_MAX_TIME:-}" \
            >>"${bnd_dl_log}"
        sleep 2.1
        return 1
    }

    # Align to a fresh SECONDS integer boundary so budget=2 never ticks to 0
    # between deadline computation and the first probe attempt under load.
    _s="${SECONDS}"
    while ((SECONDS == _s)); do
        sleep 0.05
    done

    GCM_P2P_PROBE_MAX_ATTEMPTS=4 \
        GCM_P2P_PROBE_BUDGET_SEC=2 \
        GCM_P2P_PROBE_CONNECT_TIMEOUT=5 \
        GCM_P2P_PROBE_MAX_TIME=8 \
        _p2p_detect_exit_ip "${p2p_st}" && exit 1 || true
) >/dev/null 2>&1
_assert_eq "1" "$(wc -l <"${bnd_dl_log}")" "deadline cap stopped after 2s"
grep -Eq '\|(1\|1|2\|2)$' "${bnd_dl_log}" ||
    die "Expected remaining budget clamp (<=2s) in ws_myip"
printf 'PASS: _p2p_detect_exit_ip bounds attempts, deadline, and timeouts.\n'

# 16. _p2p_detect_exit_ip still runs the first probe attempt with budget=1
#     when SECONDS ticks across a boundary during setup, then stops once
#     the budget expires.
bnd_edge_log="${tmp_dir}/p2p_probe_boundary.log"
: >"${bnd_edge_log}"
(
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"

    unset WS_API_BASE WS_CURL_RESOLVE
    # shellcheck disable=SC2034
    WS_P2P_ENABLED=1
    # shellcheck disable=SC2034
    WS_INET_ENABLED=1
    is_valid_ipv4() {
        SECONDS=$((SECONDS + 1))
        return 1
    }
    fw_resolve_api_ips() {
        printf '203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n'
    }
    ws_myip() {
        printf '%s|%s|%s\n' "${WS_CURL_RESOLVE:-}" \
            "${WS_CURL_CONNECT_TIMEOUT:-}" "${WS_CURL_MAX_TIME:-}" \
            >>"${bnd_edge_log}"
        sleep 1.1
        return 1
    }

    GCM_P2P_PROBE_MAX_ATTEMPTS=4 \
        GCM_P2P_PROBE_BUDGET_SEC=1 \
        GCM_P2P_PROBE_CONNECT_TIMEOUT=5 \
        GCM_P2P_PROBE_MAX_TIME=8 \
        _p2p_detect_exit_ip "${p2p_st}" && exit 1 || true
) >/dev/null 2>&1
_assert_eq "1" "$(wc -l <"${bnd_edge_log}")" \
    "budget=1 ran first probe despite setup second-boundary tick"
grep -Eq '^[^|]+:443:203\.0\.113\.1\|1\|1$' "${bnd_edge_log}" ||
    die "Expected first probe to run with 1s timeout clamp"
printf 'PASS: _p2p_detect_exit_ip handles second-boundary tick with budget=1.\n'

# 17. Android no-netns _p2p_detect_exit_ip: resolved-IP retries, single-shot
#     fallback, android_fw_sync_api_ips_p2p pinning, and cleanup on success
#     and failure.
and_pin_log="${tmp_dir}/p2p_and_pin.log"
and_myip_log="${tmp_dir}/p2p_and_myip.log"
: >"${and_pin_log}"
: >"${and_myip_log}"
(
    export GCM_PLATFORM="android"
    export GCM_ANDROID_HAS_NETNS=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"

    unset WS_API_BASE WS_CURL_RESOLVE
    # shellcheck disable=SC2034
    WS_P2P_ENABLED=1
    # shellcheck disable=SC2034
    WS_INET_ENABLED=1
    _GCM_ANDROID_FW_LOADED=1
    android_fw_sync_api_ips_p2p() {
        printf 'pin:%s\n' "$*" >>"${and_pin_log}"
    }
    fw_resolve_api_ips() {
        printf '203.0.113.10\n203.0.113.11\n'
    }
    ws_myip() {
        printf '%s|%s\n' "${WS_CURL_INTERFACE:-}" "${WS_CURL_RESOLVE:-}" \
            >>"${and_myip_log}"
        if [[ "${WS_CURL_RESOLVE:-}" == *":203.0.113.11" ]]; then
            printf '198.51.100.77\n'
            return 0
        fi
        return 1
    }

    got_ip="$(_p2p_detect_exit_ip "${p2p_st}")"
    _assert_eq "198.51.100.77" "${got_ip}" \
        "Android no-netns resolved-IP retry succeeded on second IP"

    # All resolved IPs failing still cleans up gcm_api_ips_p2p.
    ws_myip() { return 1; }
    if _p2p_detect_exit_ip "${p2p_st}" >/dev/null 2>&1; then
        die "Android no-netns resolved-IP probe succeeded when all IPs failed"
    fi
)
exp_pins=$'pin:203.0.113.10\npin:\npin:203.0.113.11\npin:\n'
exp_pins+=$'pin:203.0.113.10\npin:\npin:203.0.113.11\npin:'
_assert_eq "${exp_pins}" "$(<"${and_pin_log}")" \
    "Android resolved-IP retry pins each IP and unpins on success and fail"
_assert_contains "$(<"${and_myip_log}")" "ws-p2p|" \
    "Android no-netns probe binds WS_CURL_INTERFACE=ws-p2p"

# Single-shot fallback (WS_CURL_RESOLVE set): pins and unpins on success/fail.
: >"${and_pin_log}"
(
    export GCM_PLATFORM="android"
    export GCM_ANDROID_HAS_NETNS=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"

    unset WS_API_BASE
    export WS_CURL_RESOLVE="api.windscribe.com:443:203.0.113.20"
    # shellcheck disable=SC2034
    WS_P2P_ENABLED=1
    # shellcheck disable=SC2034
    WS_INET_ENABLED=1
    _GCM_ANDROID_FW_LOADED=1
    android_fw_sync_api_ips_p2p() {
        printf 'pin:%s\n' "$*" >>"${and_pin_log}"
    }
    ws_myip() {
        printf '198.51.100.88\n'
        return 0
    }
    got_ip="$(_p2p_detect_exit_ip "${p2p_st}")"
    _assert_eq "198.51.100.88" "${got_ip}" \
        "Android single-shot fallback returned exit IP"

    ws_myip() { return 1; }
    if _p2p_detect_exit_ip "${p2p_st}" >/dev/null 2>&1; then
        die "Android single-shot fallback succeeded when ws_myip failed"
    fi
)
_assert_eq $'pin:203.0.113.20\npin:\npin:203.0.113.20\npin:' \
    "$(<"${and_pin_log}")" \
    "Android single-shot fallback pins and unpins on both success and failure"
printf 'PASS: Android no-netns _p2p_detect_exit_ip pinning and cleanup.\n'

printf 'All test_reconcile_p2p_sync_locks.sh tests passed.\n'
