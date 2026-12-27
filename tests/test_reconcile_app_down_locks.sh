#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"
# shellcheck source=./reconcile_lock_test_helpers.sh
source "${REPO_ROOT}/tests/reconcile_lock_test_helpers.sh"

test_require_tools flock jq openssl

tmp_dir=""
test_init_sandbox

stub_wg_keygen_fallback

# 16. Concurrent gcm reconcile --delta and gcm app down serialize on
#     GCM_APPS_LOCK with zero set -e aborts and no inet gcm_apps resurrection.
ad_cfg="${tmp_dir}/ad_cfg"
ad_st="${tmp_dir}/ad_st"
ad_run="${tmp_dir}/ad_run"
ad_apps="${ad_run}/apps"
ad_rec_l="${tmp_dir}/ad_rec.lock"
ad_app_l="${tmp_dir}/ad_app.lock"
ad_nft_state="${tmp_dir}/ad_nft.present"
ad_down_ent="${tmp_dir}/ad_down.entered"
ad_delta_ent="${tmp_dir}/ad_delta.entered"
create_directory "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}"
_setup_app_env "${ad_cfg}" "app1" 21 "9151"
_write_active_app_json "${ad_apps}" "app1" 21 "9151"
: >"${ad_nft_state}"
printf 'stale-fp\n' >"${ad_run}/fp_apps_nft"

_run_app_down_race_body() {
    local cfg_d="$1" st_d="$2" run_d="$3" apps_d="$4" app_l="$5"
    local nft_f="$6" hold_s="$7" ent_f="$8"
    local rel_fifo="${9:-}" wait_f="${10:-}"
    local _orig_wf=""
    export GCM_CONFIG_DIR="${cfg_d}" GCM_STATE_DIR="${st_d}"
    export GCM_RUN_DIR="${run_d}" GCM_APPS_RUN_DIR="${apps_d}"
    export GCM_APPS_LOCK="${app_l}" GCM_DRY_RUN=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"
    gcm_init_traps
    _mock_root_and_commands
    if [[ -n "${wait_f}" ]]; then
        _orig_wf="$(declare -f with_flock)"
        eval "_real_${_orig_wf}"
        with_flock() {
            if [[ "${1:-}" == "${app_l}" ]]; then
                printf 'waiting\n' >"${wait_f}"
            fi
            _real_with_flock "$@"
        }
    fi
    _app_teardown_ns() {
        if [[ -n "${ent_f}" ]]; then
            printf 'down_locked\n' >"${ent_f}"
        fi
        if [[ -n "${rel_fifo}" ]]; then
            _wait_for_fifo_release "${rel_fifo}"
        elif [[ "${hold_s}" != "0" ]]; then
            sleep "${hold_s}" &
            wait "$!"
        fi
        force_remove "${GCM_APPS_RUN_DIR}/$1.json"
    }
    run_nft() {
        if [[ "$1" == "list" ]]; then
            [[ -e "${nft_f}" ]]
            return $?
        elif [[ "$1" == "delete" ]]; then
            rm --force -- "${nft_f}"
            return 0
        fi
        cat >/dev/null
        : >"${nft_f}"
    }
    gcm_cmd_app down app1
}

_run_app_down_race() {
    if [[ "${BASHPID}" == "$$" ]]; then
        (_run_app_down_race_body "$@")
    else
        _run_app_down_race_body "$@"
    fi
}

_run_delta_real_apps_body() {
    local cfg_d="$1" st_d="$2" run_d="$3" apps_d="$4" rec_l="$5" app_l="$6"
    local nft_f="$7" nft_log="$8" hold_s="${9:-0}" ent_f="${10:-}"
    local rel_fifo="${11:-}" wait_f="${12:-}"
    local _orig_wf=""
    export GCM_CONFIG_DIR="${cfg_d}" GCM_STATE_DIR="${st_d}"
    export GCM_RUN_DIR="${run_d}" GCM_APPS_RUN_DIR="${apps_d}"
    export GCM_RECONCILE_LOCK="${rec_l}" GCM_APPS_LOCK="${app_l}"
    export GCM_DRY_RUN=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"
    gcm_init_traps
    _mock_root_and_commands
    if [[ -n "${wait_f}" ]]; then
        _orig_wf="$(declare -f with_flock)"
        eval "_real_${_orig_wf}"
        with_flock() {
            if [[ "${1:-}" == "${app_l}" ]]; then
                printf 'waiting\n' >"${wait_f}"
            fi
            _real_with_flock "$@"
        }
    fi
    find_peers_json() { return 0; }
    _mock_wg_link_only "ws-inet"
    wg_link_kind() { printf 'wireguard\n'; }
    wg_has_stale_handshake() { return 1; }
    wg_compute_outer_mtu() {
        if [[ -n "${4:-}" ]]; then
            printf -v "$4" '%s' "1420"
        else
            printf '1420\n'
        fi
    }
    wg_host_links_snapshot() { :; }
    wg_host_links_clear() { :; }
    wg_link_kind_mtu() {
        printf -v "$3" '%s' "wireguard"
        printf -v "$4" '%s' "1420"
    }
    fw_sync_dns_guard() { return 0; }
    dns_apply() { return 0; }
    run_ip() { return 0; }
    ns_ip() { return 0; }
    run_nft() {
        if [[ -n "${nft_log}" ]]; then
            printf '%s\n' "$1" >>"${nft_log}"
        fi
        if [[ -n "${ent_f}" && "$1" == "-f" ]]; then
            printf 'delta_nft\n' >"${ent_f}"
        fi
        if [[ -n "${rel_fifo}" && "$1" == "-f" ]]; then
            _wait_for_fifo_release "${rel_fifo}"
        elif [[ "${hold_s}" != "0" && "$1" == "-f" ]]; then
            sleep "${hold_s}" &
            wait "$!"
        fi
        if [[ "$1" == "list" ]]; then
            [[ -e "${nft_f}" ]]
            return $?
        elif [[ "$1" == "delete" ]]; then
            rm --force -- "${nft_f}"
            return 0
        fi
        cat >/dev/null
        : >"${nft_f}"
    }
    gcm_cmd_reconcile --delta
}

_run_delta_real_apps() {
    if [[ "${BASHPID}" == "$$" ]]; then
        (_run_delta_real_apps_body "$@")
    else
        _run_delta_real_apps_body "$@"
    fi
}

# 16a: gcm app down holds apps.lock while reconcile --delta waits.
ad_down_rel="${tmp_dir}/ad_down.rel"
ad_delta_wait="${tmp_dir}/ad_delta.wait"
mkfifo "${ad_down_rel}"
_run_app_down_race "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_app_l}" "${ad_nft_state}" "0" "${ad_down_ent}" "${ad_down_rel}" \
    >/dev/null 2>&1 &
p_ad_down="$!"
_wait_for_nonempty "${ad_down_ent}" "gcm app down did not acquire apps.lock"

_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "" "0" "" "" \
    "${ad_delta_wait}" >/dev/null 2>&1 &
p_ad_delta_w="$!"
_wait_for_nonempty "${ad_delta_wait}" \
    "reconcile --delta did not reach apps.lock"
printf 'go\n' >"${ad_down_rel}"
wait "${p_ad_down}"
wait "${p_ad_delta_w}"
[[ ! -e "${ad_apps}/app1.json" && ! -e "${ad_nft_state}" &&
    ! -e "${ad_run}/fp_apps_nft" ]] ||
    die "reconcile --delta resurrected inet gcm_apps after gcm app down"

# 16b: reconcile --delta holds apps.lock in app_sync_root_nft while
#      gcm app down waits and then removes table inet gcm_apps cleanly.
ad_delta_rel="${tmp_dir}/ad_delta.rel"
ad_down_wait="${tmp_dir}/ad_down.wait"
mkfifo "${ad_delta_rel}"
_write_active_app_json "${ad_apps}" "app1" 21 "9151"
_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "" "0" "${ad_delta_ent}" \
    "${ad_delta_rel}" >/dev/null 2>&1 &
p_ad_delta="$!"
_wait_for_nonempty "${ad_delta_ent}" "reconcile --delta did not enter nft sync"

_run_app_down_race "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_app_l}" "${ad_nft_state}" "0" "" "" "${ad_down_wait}" \
    >/dev/null 2>&1 &
p_ad_down_w="$!"
_wait_for_nonempty "${ad_down_wait}" "gcm app down did not reach apps.lock"
printf 'go\n' >"${ad_delta_rel}"
wait "${p_ad_delta}"
wait "${p_ad_down_w}"
[[ ! -e "${ad_apps}/app1.json" && ! -e "${ad_nft_state}" &&
    ! -e "${ad_run}/fp_apps_nft" ]] ||
    die "concurrent gcm app down left stale inet gcm_apps or fp_apps_nft"
printf 'PASS: concurrent delta reconcile and app down serialize cleanly.\n'

# 17. Orphaned fp_apps_nft triggers cleanup in full_tunnel mode; subsequent
#     idle ticks with no apps and no fp_apps_nft do not spawn nft.
orph_nft_log="${tmp_dir}/orph_nft.log"
: >"${ad_nft_state}"
printf 'orphan-fp\n' >"${ad_run}/fp_apps_nft"
_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "${orph_nft_log}" \
    >/dev/null 2>&1
[[ ! -e "${ad_nft_state}" && ! -e "${ad_run}/fp_apps_nft" ]] ||
    die "orphaned inet gcm_apps / fp_apps_nft not cleaned on full_tunnel delta"
grep -q '^delete$' "${orph_nft_log}" ||
    die "expected nft delete table on orphaned fp_apps_nft cleanup"

: >"${orph_nft_log}"
_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "${orph_nft_log}" \
    >/dev/null 2>&1
_assert_eq "0" "$(wc -l <"${orph_nft_log}")" \
    "idle host with no apps and no fp_apps_nft skips nft spawns"
printf 'PASS: orphaned fp_apps_nft cleaned and idle host avoids nft spawns.\n'

# 18. app_reconcile_active tolerates missing namespace/device on ws-pf MTU set.
van_run="${tmp_dir}/van_run"
create_directory "${van_run}"
_write_active_app_json "${van_run}" "vanish" 22 "9152"
(
    export GCM_APPS_RUN_DIR="${van_run}"
    export WS_PROTOCOL="wireguard"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/apps_pf.sh
    source "${REPO_ROOT}/lib/apps_pf.sh"
    wg_host_links_snapshot() { :; }
    wg_host_links_clear() { :; }
    wg_link_kind_mtu() {
        printf -v "$3" '%s' "wireguard"
        printf -v "$4" '%s' "1400"
    }
    wg_has_stale_handshake() { return 1; }
    wg_compute_outer_mtu() { printf -v "$4" '%s' "1420"; }
    ns_ip() { return 1; }
    app_reconcile_active
) >/dev/null 2>&1
printf 'PASS: app_reconcile_active tolerates missing ws-pf namespace.\n'

printf 'All test_reconcile_app_down_locks.sh tests passed.\n'
