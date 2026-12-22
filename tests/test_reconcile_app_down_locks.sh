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

_run_app_down_race() {
    local cfg_d="$1" st_d="$2" run_d="$3" apps_d="$4" app_l="$5"
    local nft_f="$6" hold_s="$7" ent_f="$8"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1"
        export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
        export GCM_APPS_RUN_DIR="$5" GCM_APPS_LOCK="$6" GCM_DRY_RUN=0
        nft_f="$7" hold_s="$8" ent_f="$9"
        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/netns_wg.sh"
        require_root() { return 0; }
        require_commands() { return 0; }
        _app_teardown_ns() {
            if [[ -n "${ent_f}" ]]; then
                printf "down_locked\n" >"${ent_f}"
            fi
            if [[ "${hold_s}" != "0" ]]; then
                sleep "${hold_s}" &
                wait "$!"
            fi
            force_remove "${GCM_APPS_RUN_DIR}/$1.json"
        }
        _run_nft() {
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
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${apps_d}" "${app_l}" \
        "${nft_f}" "${hold_s}" "${ent_f}"
}

_run_delta_real_apps() {
    local cfg_d="$1" st_d="$2" run_d="$3" apps_d="$4" rec_l="$5" app_l="$6"
    local nft_f="$7" nft_log="$8" hold_s="${9:-0}" ent_f="${10:-}"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1"
        export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
        export GCM_APPS_RUN_DIR="$5" GCM_RECONCILE_LOCK="$6"
        export GCM_APPS_LOCK="$7" GCM_DRY_RUN=0
        nft_f="$8" nft_log="$9" hold_s="${10}" ent_f="${11}"
        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/netns_wg.sh"
        require_root() { return 0; }
        require_commands() { return 0; }
        find_peers_json() { return 0; }
        _wg_link_exists() { [[ "$1" == "ws-inet" ]]; }
        _wg_link_kind() { printf "wireguard\n"; }
        wg_has_stale_handshake() { return 1; }
        wg_compute_outer_mtu() {
            if [[ -n "${4:-}" ]]; then
                printf -v "$4" "%s" "1420"
            else
                printf "1420\n"
            fi
        }
        _wg_host_links_snapshot() { :; }
        _wg_host_links_clear() { :; }
        _wg_link_kind_mtu() {
            printf -v "$3" "%s" "wireguard"
            printf -v "$4" "%s" "1420"
        }
        fw_sync_dns_guard() { return 0; }
        dns_apply() { return 0; }
        _run_ip() { return 0; }
        _ns_ip() { return 0; }
        _run_nft() {
            if [[ -n "${nft_log}" ]]; then
                printf "%s\n" "$1" >>"${nft_log}"
            fi
            if [[ -n "${ent_f}" && "$1" == "-f" ]]; then
                printf "delta_nft\n" >"${ent_f}"
            fi
            if [[ "${hold_s}" != "0" && "$1" == "-f" ]]; then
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
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${apps_d}" "${rec_l}" \
        "${app_l}" "${nft_f}" "${nft_log}" "${hold_s}" "${ent_f}"
}

# 16a: gcm app down holds apps.lock while reconcile --delta waits.
_run_app_down_race "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_app_l}" "${ad_nft_state}" "0.4" "${ad_down_ent}" >/dev/null 2>&1 &
p_ad_down="$!"
for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${ad_down_ent}" ]] && break
    sleep 0.05
done
[[ -s "${ad_down_ent}" ]] || die "gcm app down did not acquire apps.lock"

_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "" "0" "" >/dev/null 2>&1
wait "${p_ad_down}"
[[ ! -e "${ad_apps}/app1.json" && ! -e "${ad_nft_state}" &&
    ! -e "${ad_run}/fp_apps_nft" ]] ||
    die "reconcile --delta resurrected inet gcm_apps after gcm app down"

# 16b: reconcile --delta holds apps.lock in _app_sync_root_nft while
#      gcm app down waits and then removes table inet gcm_apps cleanly.
_write_active_app_json "${ad_apps}" "app1" 21 "9151"
_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "" "0.4" "${ad_delta_ent}" \
    >/dev/null 2>&1 &
p_ad_delta="$!"
for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${ad_delta_ent}" ]] && break
    sleep 0.05
done
[[ -s "${ad_delta_ent}" ]] || die "reconcile --delta did not enter nft sync"

_run_app_down_race "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_app_l}" "${ad_nft_state}" "0" "" >/dev/null 2>&1
wait "${p_ad_delta}"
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

# 18. _app_reconcile_active tolerates missing namespace/device on ws-pf MTU set.
van_run="${tmp_dir}/van_run"
create_directory "${van_run}"
_write_active_app_json "${van_run}" "vanish" 22 "9152"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_APPS_RUN_DIR="$2"
    export WS_PROTOCOL="wireguard"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/apps_pf.sh"
    _wg_host_links_snapshot() { :; }
    _wg_host_links_clear() { :; }
    _wg_link_kind_mtu() {
        printf -v "$3" "%s" "wireguard"
        printf -v "$4" "%s" "1400"
    }
    wg_has_stale_handshake() { return 1; }
    wg_compute_outer_mtu() { printf -v "$4" "%s" "1420"; }
    _ns_ip() { return 1; }
    _app_reconcile_active
' _ "${REPO_ROOT}" "${van_run}" >/dev/null 2>&1
printf 'PASS: _app_reconcile_active tolerates missing ws-pf namespace.\n'

printf 'All test_reconcile_app_down_locks.sh tests passed.\n'
