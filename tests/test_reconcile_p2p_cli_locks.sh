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

# Helper to seed direct_wan P2P environment for rotate-port / refresh tests.
_setup_direct_wan_env() {
    local cfg_d="$1" st_d="$2" run_d="$3" port="$4"
    create_directory "${cfg_d}" "${st_d}" "${run_d}"
    cat >"${cfg_d}/config.env" <<'EOF'
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
P2P_DIRECT_WAN=1
P2P_SUBNET=198.18.0.0/16
EOF
    cat >"${cfg_d}/p2p.env" <<'EOF'
CONTROL_URL=https://control.example.test
P2P_DEVICE_ID=direct-lock-dev
P2P_ASSIGNED_IP=198.18.0.20
EOF
    printf 'dummy-key\n' >"${cfg_d}/wg_p2p.key"
    printf 'ctrl-secret\n' >"${cfg_d}/control.secret"
    printf 'bearer-tok\n' >"${cfg_d}/p2p.token"
    printf '%s\n' "${port}" >"${st_d}/p2p_port"
    cat >"${st_d}/tunnels.json" <<'EOF'
{
  "p2p_mode": "direct_wan",
  "config_hash": "",
  "ws_inet": null,
  "ws_p2p": null,
  "awg": null
}
EOF
}

# 19. Concurrent gcm p2p rotate-port with slow delta sync:
#     reconcile.lock and state.lock stay free during publish I/O,
#     p2p_endpoint.refresh is marked before releasing locks, and new port wins.
rp_cfg="${tmp_dir}/rp_cfg"
rp_st="${tmp_dir}/rp_st"
rp_run="${tmp_dir}/rp_run"
rp_rec_l="${tmp_dir}/rp_rec.lock"
rp_sync_l="${tmp_dir}/rp_sync.lock"
rp_d_ent="${tmp_dir}/rp_delta.entered"
rp_r_ent="${tmp_dir}/rp_rot.entered"
rp_pub_log="${tmp_dir}/rp_pub.log"
rp_mk_chk="${tmp_dir}/rp_marker.chk"
_setup_direct_wan_env "${rp_cfg}" "${rp_st}" "${rp_run}" "41111"

# Start slow direct_wan delta sync holding GCM_P2P_SYNC_LOCK.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_APPS_RUN_DIR="$4/apps" GCM_APPS_LOCK="$4/apps.lock"
    export GCM_DRY_RUN=0 GCM_FORCE_REFRESH=0
    ent_f="$7" pub_log="$8"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/netns_wg.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    find_peers_json() { return 0; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    _run_ip() {
        if [[ "${1:-}" == "-o" && "${2:-}" == "-4" &&
            "${3:-}" == "addr" && "${4:-}" == "show" &&
            "${5:-}" == "dev" && "${6:-}" == "wg-p2p" ]]; then
            printf "3: wg-p2p    inet 198.18.0.20/32 scope global wg-p2p\n"
        fi
        return 0
    }
    wg_compute_direct_wan_mtu() { printf "1420\n"; }
    wg_apply_peers() { return 0; }
    _wg_get_iface_mtu() { printf -v "$3" "%s" "1420"; }
    dns_apply() { return 0; }
    _app_reconcile_active() { return 0; }
    p2p_publish_endpoint() {
        printf "delta_entered\n" >"${ent_f}"
        sleep 0.6 &
        wait "$!"
        printf "delta:%s\n" "$3" >>"${pub_log}"
        printf -v "$5" "%s" "203.0.113.50"
        return 0
    }
    gcm_cmd_reconcile --delta
' _ "${REPO_ROOT}" "${rp_cfg}" "${rp_st}" "${rp_run}" "${rp_rec_l}" \
    "${rp_sync_l}" "${rp_d_ent}" "${rp_pub_log}" >/dev/null 2>&1 &
p_rp_delta="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rp_d_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rp_d_ent}" ]] || die "slow direct_wan delta did not enter publish"

# Start rotate-port concurrently while slow delta holds GCM_P2P_SYNC_LOCK.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_DRY_RUN=0
    ent_f="$7" pub_log="$8" mk_chk="$9"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_control.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    find_peers_json() { return 0; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    _run_wg() { return 0; }
    p2p_pick_random_port() { printf "42222\n"; }
    p2p_publish_endpoint() {
        printf "rot_entered\n" >"${ent_f}"
        sleep 0.3 &
        wait "$!"
        printf "rotate:%s\n" "$3" >>"${pub_log}"
        printf -v "$5" "%s" "203.0.113.50"
        return 0
    }
    _orig_deferred="$(declare -f _p2p_sync_endpoint_deferred)"
    eval "_real_${_orig_deferred}"
    _p2p_sync_endpoint_deferred() {
        if [[ -e "${GCM_STATE_DIR}/p2p_endpoint.refresh" ]]; then
            printf "marked\n" >"${mk_chk}"
        fi
        _real__p2p_sync_endpoint_deferred "$@"
    }
    gcm_cmd_p2p rotate-port
' _ "${REPO_ROOT}" "${rp_cfg}" "${rp_st}" "${rp_run}" "${rp_rec_l}" \
    "${rp_sync_l}" "${rp_r_ent}" "${rp_pub_log}" "${rp_mk_chk}" \
    >/dev/null 2>&1 &
p_rp_rot="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rp_mk_chk}" ]] && break
    sleep 0.05
done
[[ -s "${rp_mk_chk}" ]] ||
    die "rotate-port did not mark p2p_endpoint.refresh before sync wait"
flock --nonblock "${rp_rec_l}" true ||
    die "reconcile.lock held while rotate-port waited on GCM_P2P_SYNC_LOCK"
flock --nonblock "${rp_st}/state.lock" true ||
    die "state.lock held while rotate-port waited on GCM_P2P_SYNC_LOCK"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rp_r_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rp_r_ent}" ]] || die "rotate-port did not enter publish I/O"
flock --nonblock "${rp_rec_l}" true ||
    die "reconcile.lock held during rotate-port publish HTTP I/O"
flock --nonblock "${rp_st}/state.lock" true ||
    die "state.lock held during rotate-port publish HTTP I/O"

wait "${p_rp_delta}"
wait "${p_rp_rot}"
_assert_eq "rotate:42222" "$(tail -n 1 "${rp_pub_log}")" \
    "rotate-port published new port last"
_assert_eq "203.0.113.50:42222" "$(<"${rp_st}/p2p_endpoint")" \
    "p2p_endpoint has rotated port after concurrent delta"
[[ ! -e "${rp_st}/p2p_endpoint.refresh" ]] ||
    die "p2p_endpoint.refresh not cleared after rotate-port publish"
printf 'PASS: rotate-port defers publish under sync lock without lock hold.\n'

# 20. Concurrent gcm p2p refresh-endpoint with slow delta sync:
#     reconcile.lock and state.lock stay free during I/O and fresh IP wins.
rf_cfg="${tmp_dir}/rf_cfg"
rf_st="${tmp_dir}/rf_st"
rf_run="${tmp_dir}/rf_run"
rf_rec_l="${tmp_dir}/rf_rec.lock"
rf_sync_l="${tmp_dir}/rf_sync.lock"
rf_d_ent="${tmp_dir}/rf_delta.entered"
rf_r_ent="${tmp_dir}/rf_ref.entered"
rf_pub_log="${tmp_dir}/rf_pub.log"
_setup_p2p_delta_env "${rf_cfg}" "${rf_st}" "${rf_run}"

_run_mocked_p2p_delta "${rf_cfg}" "${rf_st}" "${rf_run}" \
    "${rf_rec_l}" "${rf_sync_l}" 0 "0.6" "${rf_d_ent}" "${rf_pub_log}" \
    "" "" "198.51.100.11" >/dev/null 2>&1 &
p_rf_delta="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rf_d_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rf_d_ent}" ]] || die "slow delta for refresh-endpoint did not start"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_DRY_RUN=0
    ent_f="$7" pub_log="$8"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_control.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    find_peers_json() { printf "%s/peers.json\n" "${GCM_RUN_DIR}"; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    fw_resolve_api_ips() { printf "203.0.113.10\n"; }
    ws_myip() {
        printf "ref_entered\n" >"${ent_f}"
        sleep 0.3 &
        wait "$!"
        printf "198.51.100.22\n"
    }
    p2p_publish_endpoint() {
        printf "pub:%s:%s\n" "$2" "$3" >>"${pub_log}"
        return 0
    }
    gcm_cmd_p2p refresh-endpoint
' _ "${REPO_ROOT}" "${rf_cfg}" "${rf_st}" "${rf_run}" "${rf_rec_l}" \
    "${rf_sync_l}" "${rf_r_ent}" "${rf_pub_log}" >/dev/null 2>&1 &
p_rf_cmd="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rf_r_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rf_r_ent}" ]] || die "refresh-endpoint did not enter ws_myip I/O"
flock --nonblock "${rf_rec_l}" true ||
    die "reconcile.lock held during refresh-endpoint I/O"
flock --nonblock "${rf_st}/state.lock" true ||
    die "state.lock held during refresh-endpoint I/O"

wait "${p_rf_delta}"
wait "${p_rf_cmd}"
_assert_eq "pub:198.51.100.22:51820" "$(tail -n 1 "${rf_pub_log}")" \
    "refresh-endpoint published fresh IP last"
_assert_eq "198.51.100.22:51820" "$(<"${rf_st}/p2p_endpoint")" \
    "p2p_endpoint reflects refresh-endpoint IP"
printf 'PASS: refresh-endpoint serializes on sync lock without lock hold.\n'

# 21. Concurrent gcm reconcile --init and --inet-only with slow delta sync:
#     reconcile.lock and state.lock stay free during P2P I/O, refresh marker
#     is set before releasing reconcile.lock, and fresh exit IP wins.
_run_mocked_reconcile_mode() {
    local mode_flag="$1" cfg_d="$2" st_d="$3" run_d="$4" rec_l="$5" sync_l="$6"
    local ent_f="$7" pub_log="$8" mk_chk="$9" exit_ip="${10}"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1" mode_flag="$2"
        export GCM_CONFIG_DIR="$3" GCM_STATE_DIR="$4" GCM_RUN_DIR="$5"
        export GCM_RECONCILE_LOCK="$6" GCM_P2P_SYNC_LOCK="$7"
        export GCM_APPS_RUN_DIR="$5/apps" GCM_APPS_LOCK="$5/apps.lock"
        export GCM_DRY_RUN=0
        ent_f="$8" pub_log="$9" mk_chk="${10}" mock_exit_ip="${11}"
        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/windscribe_api.sh"
        source "${repo}/lib/netns_wg.sh"
        require_root() { return 0; }
        require_commands() { return 0; }
        dns_require_resolved() { return 0; }
        _recover_begin() { return 0; }
        _recover_end() { return 0; }
        fw_apply_ruleset() { return 0; }
        rules_install() { return 0; }
        dns_apply() { return 0; }
        wg_wait_handshake_or_die() { return 0; }
        _reconcile_persist_state() { return 0; }
        _build_ws_inet_json() { printf "{}\n"; }
        _reconcile_check_p2p_collision() { return 0; }
        _setup_wg_p2p_overlay() { return 0; }
        wg_compute_inner_mtu() { printf "1340\n"; }
        _wg_get_iface_mtu() { printf -v "$3" "%s" "1340"; }
        _run_ip() { return 0; }
        _wg_link_exists() { return 0; }
        find_peers_json() { printf "%s/peers.json\n" "${GCM_RUN_DIR}"; }
        _reconcile_provision_ws_inet() {
            local -n _dev_out="$1"
            _dev_out=(
                ["cidr_v4"]="100.64.0.0/16" ["dns"]="10.255.255.1"
                ["ip_v4"]="100.64.0.2/32" ["ip_v6"]=""
                ["peer_key"]="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            )
            printf "{}\n" >"$5/node_inet.json"
        }
        fw_resolve_api_ips() { printf "203.0.113.10\n"; }
        ws_myip() {
            printf "entered\n" >"${ent_f}"
            sleep 0.3 &
            wait "$!"
            printf "%s\n" "${mock_exit_ip}"
        }
        p2p_publish_endpoint() {
            printf "pub:%s:%s\n" "$2" "$3" >>"${pub_log}"
            return 0
        }
        _orig_deferred="$(declare -f _p2p_sync_endpoint_deferred)"
        eval "_real_${_orig_deferred}"
        _p2p_sync_endpoint_deferred() {
            if [[ -e "${GCM_STATE_DIR}/p2p_endpoint.refresh" ]]; then
                printf "marked\n" >"${mk_chk}"
            fi
            _real__p2p_sync_endpoint_deferred "$@"
        }
        gcm_cmd_reconcile "${mode_flag}"
    ' _ "${REPO_ROOT}" "${mode_flag}" "${cfg_d}" "${st_d}" "${run_d}" \
        "${rec_l}" "${sync_l}" "${ent_f}" "${pub_log}" "${mk_chk}" "${exit_ip}"
}

for _rc_mode in "--init" "--inet-only"; do
    _rc_tag="${_rc_mode#--}"
    rc_cfg="${tmp_dir}/rc_${_rc_tag}_cfg"
    rc_st="${tmp_dir}/rc_${_rc_tag}_st"
    rc_run="${tmp_dir}/rc_${_rc_tag}_run"
    rc_rec_l="${tmp_dir}/rc_${_rc_tag}_rec.lock"
    rc_sync_l="${tmp_dir}/rc_${_rc_tag}_sync.lock"
    rc_d_ent="${tmp_dir}/rc_${_rc_tag}_d.ent"
    rc_m_ent="${tmp_dir}/rc_${_rc_tag}_m.ent"
    rc_mk="${tmp_dir}/rc_${_rc_tag}.mk"
    rc_log="${tmp_dir}/rc_${_rc_tag}.log"
    _setup_p2p_delta_env "${rc_cfg}" "${rc_st}" "${rc_run}"
    cat >"${rc_cfg}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
P2P_SUBNET=198.18.0.0/16
EOF
    cat >"${rc_cfg}/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-sess-hash
DEVICE_ID_INET=dev-rec-p2p
WS_IS_PREMIUM=1
EOF
    printf 'dummy-inet-key\n' >"${rc_cfg}/wg_inet.key"

    _run_mocked_p2p_delta "${rc_cfg}" "${rc_st}" "${rc_run}" \
        "${rc_rec_l}" "${rc_sync_l}" 0 "0.6" "${rc_d_ent}" "${rc_log}" \
        "" "" "198.51.100.31" >/dev/null 2>&1 &
    p_rc_d="$!"
    for ((_i = 0; _i < 60; _i++)); do
        [[ -s "${rc_d_ent}" ]] && break
        sleep 0.05
    done
    [[ -s "${rc_d_ent}" ]] || die "slow delta for ${_rc_mode} did not start"

    _run_mocked_reconcile_mode "${_rc_mode}" "${rc_cfg}" "${rc_st}" \
        "${rc_run}" "${rc_rec_l}" "${rc_sync_l}" "${rc_m_ent}" "${rc_log}" \
        "${rc_mk}" "198.51.100.32" >/dev/null 2>&1 &
    p_rc_m="$!"

    for ((_i = 0; _i < 60; _i++)); do
        [[ -s "${rc_mk}" ]] && break
        sleep 0.05
    done
    [[ -s "${rc_mk}" ]] ||
        die "${_rc_mode} did not mark p2p_endpoint.refresh before sync"
    flock --nonblock "${rc_rec_l}" true ||
        die "reconcile.lock held while ${_rc_mode} waited on sync lock"
    flock --nonblock "${rc_st}/state.lock" true ||
        die "state.lock held while ${_rc_mode} waited on sync lock"

    for ((_i = 0; _i < 60; _i++)); do
        [[ -s "${rc_m_ent}" ]] && break
        sleep 0.05
    done
    [[ -s "${rc_m_ent}" ]] || die "${_rc_mode} did not enter P2P ws_myip I/O"
    flock --nonblock "${rc_rec_l}" true ||
        die "reconcile.lock held during ${_rc_mode} P2P I/O"

    wait "${p_rc_d}"
    wait "${p_rc_m}"
    _assert_eq "pub:198.51.100.32:51820" "$(tail -n 1 "${rc_log}")" \
        "${_rc_mode} published fresh IP last"
    _assert_eq "198.51.100.32:51820" "$(<"${rc_st}/p2p_endpoint")" \
        "${_rc_mode} wrote fresh p2p_endpoint"
    [[ ! -e "${rc_st}/p2p_endpoint.refresh" ]] ||
        die "${_rc_mode} left stale p2p_endpoint.refresh"
done
printf 'PASS: reconcile --init and --inet-only defer P2P sync under lock.\n'

# 22. Concurrent gcm p2p unregister drains in-flight GCM_P2P_SYNC_LOCK holder
#     before remote unregister and cleans both p2p_endpoint and .refresh.
un_cfg="${tmp_dir}/un_cfg"
un_st="${tmp_dir}/un_st"
un_run="${tmp_dir}/un_run"
un_rec_l="${tmp_dir}/un_rec.lock"
un_app_l="${tmp_dir}/un_app.lock"
un_sync_l="${tmp_dir}/un_sync.lock"
un_ent="${tmp_dir}/un.entered"
un_ord="${tmp_dir}/un.order"
_setup_p2p_delta_env "${un_cfg}" "${un_st}" "${un_run}"
printf '198.51.100.10:51820\n' >"${un_st}/p2p_endpoint"
printf '1\n' >"${un_st}/p2p_endpoint.refresh"

# Hold GCM_P2P_SYNC_LOCK simulating an in-flight deferred sync.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" sync_l="$2" ent_f="$3" ord_f="$4"
    source "${repo}/lib/common.sh"
    _hold_sync() {
        printf "sync_start\n" >>"${ord_f}"
        printf "1\n" >"${ent_f}"
        sleep 0.5 &
        wait "$!"
        printf "sync_end\n" >>"${ord_f}"
    }
    with_flock "${sync_l}" _hold_sync
' _ "${REPO_ROOT}" "${un_sync_l}" "${un_ent}" "${un_ord}" &
p_un_sync="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${un_ent}" ]] && break
    sleep 0.05
done
[[ -s "${un_ent}" ]] || die "in-flight sync did not acquire GCM_P2P_SYNC_LOCK"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_APPS_LOCK="$6" GCM_P2P_SYNC_LOCK="$7"
    export GCM_APPS_RUN_DIR="$4/apps" GCM_SYNC_STATE_DIR="$3/sync"
    export GCM_SYNC_RUN_DIR="$4/sync" GCM_UNBOUND_CONF="$4/unbound.conf"
    export GCM_DRY_RUN=0
    ord_f="$8"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_control.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    _wg_link_exists() { return 1; }
    _run_ip() { return 0; }
    _del_rules_for_prefs() { return 0; }
    dns_revert() { return 0; }
    _p2p_unregister_remote() {
        printf "unreg_remote\n" >>"${ord_f}"
        return 0
    }
    gcm_cmd_p2p unregister
' _ "${REPO_ROOT}" "${un_cfg}" "${un_st}" "${un_run}" "${un_rec_l}" \
    "${un_app_l}" "${un_sync_l}" "${un_ord}" >/dev/null 2>&1
wait "${p_un_sync}"
_assert_eq $'sync_start\nsync_end\nunreg_remote' "$(<"${un_ord}")" \
    "unregister waited for in-flight sync before remote unregister"
[[ ! -e "${un_st}/p2p_endpoint" && ! -e "${un_st}/p2p_endpoint.refresh" ]] ||
    die "unregister left p2p_endpoint or p2p_endpoint.refresh behind"
printf 'PASS: unregister drains GCM_P2P_SYNC_LOCK and cleans refresh marker.\n'

# 23. _reconcile_queue_p2p_sync direct fallback uses GCM_P2P_SYNC_LOCK.
fb_cfg="${tmp_dir}/fb_cfg"
fb_st="${tmp_dir}/fb_st"
fb_run="${tmp_dir}/fb_run"
fb_sync_l="${tmp_dir}/fb_sync.lock"
fb_ent="${tmp_dir}/fb.entered"
fb_ord="${tmp_dir}/fb.order"
_setup_p2p_delta_env "${fb_cfg}" "${fb_st}" "${fb_run}"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" sync_l="$2" ent_f="$3" ord_f="$4"
    source "${repo}/lib/common.sh"
    _hold_fb() {
        printf "hold_start\n" >>"${ord_f}"
        printf "1\n" >"${ent_f}"
        sleep 0.4 &
        wait "$!"
        printf "hold_end\n" >>"${ord_f}"
    }
    with_flock "${sync_l}" _hold_fb
' _ "${REPO_ROOT}" "${fb_sync_l}" "${fb_ent}" "${fb_ord}" &
p_fb_hold="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${fb_ent}" ]] && break
    sleep 0.05
done
[[ -s "${fb_ent}" ]] || die "fallback lock holder did not acquire lock"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_P2P_SYNC_LOCK="$5" GCM_DRY_RUN=0
    ord_f="$6"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_endpoint.sh"
    config_load "${GCM_CONFIG_DIR}"
    _wg_link_exists() { return 0; }
    fw_resolve_api_ips() { printf "203.0.113.10\n"; }
    ws_myip() { printf "198.51.100.99\n"; }
    p2p_publish_endpoint() {
        printf "fb_pub\n" >>"${ord_f}"
        return 0
    }
    _reconcile_queue_p2p_sync "" "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${GCM_RUN_DIR}/peers.json" 1
' _ "${REPO_ROOT}" "${fb_cfg}" "${fb_st}" "${fb_run}" "${fb_sync_l}" \
    "${fb_ord}" >/dev/null 2>&1
wait "${p_fb_hold}"
_assert_eq $'hold_start\nhold_end\nfb_pub' "$(<"${fb_ord}")" \
    "_reconcile_queue_p2p_sync fallback waited on GCM_P2P_SYNC_LOCK"
printf 'PASS: _reconcile_queue_p2p_sync fallback serializes on sync lock.\n'

# 24. Lock and runtime path defaults derive from GCM_RUN_DIR across modules
#     when individual override env vars are unset.
rd_cfg="${tmp_dir}/rd_cfg"
rd_st="${tmp_dir}/rd_st"
rd_run="${tmp_dir}/rd_run"
rd_log="${tmp_dir}/rd_locks.log"
_setup_p2p_delta_env "${rd_cfg}" "${rd_st}" "${rd_run}"

env -u GCM_RECONCILE_LOCK -u GCM_APPS_LOCK -u GCM_P2P_SYNC_LOCK \
    -u GCM_APPS_RUN_DIR -u GCM_UNBOUND_CONF \
    bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_DRY_RUN=0
    export GCM_NETNS_RUN_DIR="$4/netns" GCM_NETNS_ETC_DIR="$4/etc_netns"
    lock_log="$5"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/reconciler.sh"
    source "${repo}/lib/apps_pf.sh"
    source "${repo}/lib/p2p_lifecycle.sh"
    [[ "${GCM_RECONCILE_LOCK}" == "${GCM_RUN_DIR}/reconcile.lock" ]]
    [[ "${GCM_P2P_SYNC_LOCK}" == "${GCM_RUN_DIR}/p2p_sync.lock" ]]
    [[ "${GCM_APPS_RUN_DIR}" == "${GCM_RUN_DIR}/apps" ]]
    [[ "${GCM_UNBOUND_CONF}" == "${GCM_RUN_DIR}/unbound.conf" ]]
    config_load "${GCM_CONFIG_DIR}"
    _reconcile_delta_sync_wg_p2p() {
        local -n _r="$7"
        _r=0
    }
    fw_sync_dns_guard() { return 0; }
    dns_apply() { return 0; }
    _app_reconcile_active() { return 0; }
    _app_sync_root_nft() {
        printf "sync_nft\n" >>"${lock_log}"
    }
    _wg_link_exists() { return 0; }
    fw_resolve_api_ips() { printf "203.0.113.10\n"; }
    ws_myip() { printf "198.51.100.77\n"; }
    p2p_publish_endpoint() { return 0; }
    create_directory "${GCM_RUN_DIR}/apps"
    printf "{}\n" >"${GCM_RUN_DIR}/apps/demo.json"
    printf "server:\n" >"${GCM_RUN_DIR}/unbound.conf"

    # reconciler.sh + p2p_endpoint.sh
    _reconcile_delta_p2p_and_apps "full_tunnel" "${GCM_CONFIG_DIR}" \
        "${GCM_STATE_DIR}" "" "" 0 0 ""
    _reconcile_queue_p2p_sync "" "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${GCM_RUN_DIR}/peers.json" 1

    # p2p_lifecycle.sh: _p2p_sync_apps_root_nft + unregister + rotate-port
    _p2p_sync_apps_root_nft "${GCM_CONFIG_DIR}" 1
    require_root() { return 0; }
    require_commands() { return 0; }
    _p2p_unregister_impl() {
        local u_conf=""
        gcm_unbound_conf_path u_conf
        force_remove "${u_conf}"
    }
    _p2p_cmd_unregister --local-only
    [[ ! -e "${GCM_RUN_DIR}/unbound.conf" ]]
    _p2p_rotate_port_local() {
        local -n _out="$3"
        _out=([new_port]="51821" [old_port]="51820" [p2p_up]="0")
    }
    _p2p_cmd_rotate_port

    # apps_ops.sh + apps_lifecycle.sh (re-entrant _app_teardown_ns)
    _run_ip() { return 0; }
    _ns_exists() { return 1; }
    printf "{\"name\":\"demo\"}\n" >"${GCM_RUN_DIR}/apps/demo.pending"
    gcm_cmd_app down demo
    [[ ! -e "${GCM_RUN_DIR}/apps/demo.pending" ]]
    [[ ! -e "${GCM_RUN_DIR}/apps/demo.json" ]]
' _ "${REPO_ROOT}" "${rd_cfg}" "${rd_st}" "${rd_run}" "${rd_log}" \
    >/dev/null 2>&1
[[ -e "${rd_run}/reconcile.lock" && -e "${rd_run}/apps.lock" &&
    -e "${rd_run}/p2p_sync.lock" ]] ||
    die "expected reconcile/apps/p2p_sync locks under GCM_RUN_DIR"
_assert_eq "3" "$(grep -c '^sync_nft$' "${rd_log}")" \
    "reconciler, p2p_lifecycle, and apps_ops synced apps under GCM_RUN_DIR"

# Verify ws_auth.sh locks under GCM_RUN_DIR without sourcing reconciler.sh.
rd_ws_run="${tmp_dir}/rd_ws_run"
rd_ws_cfg="${tmp_dir}/rd_ws_cfg"
rd_ws_st="${tmp_dir}/rd_ws_st"
create_directory "${rd_ws_cfg}" "${rd_ws_st}" "${rd_ws_run}"
env -u GCM_RECONCILE_LOCK -u GCM_APPS_LOCK -u GCM_P2P_SYNC_LOCK \
    -u GCM_APPS_RUN_DIR -u GCM_UNBOUND_CONF \
    bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_RUN_DIR="$2" GCM_DRY_RUN=0
    cfg_d="$3" st_d="$4"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/ws_auth.sh"
    [[ -z "${_GCM_RECONCILE_LOADED:-}" ]]
    require_root() { return 0; }
    require_commands() { return 0; }
    ws_login_interactive() {
        [[ "$5" == "${GCM_RUN_DIR}/reconcile.lock" ]]
    }
    _ws_logout_revoke_remote() { return 0; }
    ws_cmd_login "usage" "desc" "${cfg_d}" "${st_d}" "${st_d}" "none"
    ws_cmd_logout "usage" "desc" "${cfg_d}" "${st_d}"
' _ "${REPO_ROOT}" "${rd_ws_run}" "${rd_ws_cfg}" "${rd_ws_st}" >/dev/null 2>&1
[[ -e "${rd_ws_run}/reconcile.lock" ]] ||
    die "ws_cmd_logout did not lock reconcile.lock under GCM_RUN_DIR"

# Verify concurrent _app_up and _reconcile_delta_p2p_and_apps serialize on
# ${GCM_RUN_DIR}/apps.lock when only GCM_RUN_DIR is set.
rd_ser_run="${tmp_dir}/rd_ser_run"
rd_ser_ord="${tmp_dir}/rd_ser.ord"
rd_ser_rdy="${tmp_dir}/rd_ser.rdy"
create_directory "${rd_ser_run}/apps"
: >"${rd_ser_ord}"
(
    env -u GCM_APPS_LOCK -u GCM_APPS_RUN_DIR \
        bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1"
        export GCM_RUN_DIR="$2" GCM_DRY_RUN=0
        ord="$3" rdy="$4"
        source "${repo}/lib/common.sh"
        source "${repo}/lib/apps_lifecycle.sh"
        apps_lock=""
        gcm_apps_lock_path apps_lock
        _hold() {
            printf "app_hold_start\n" >>"${ord}"
            : >"${rdy}"
            sleep 0.4
            printf "app_hold_end\n" >>"${ord}"
        }
        with_flock "${apps_lock}" _hold
    ' _ "${REPO_ROOT}" "${rd_ser_run}" "${rd_ser_ord}" "${rd_ser_rdy}"
) &
p_rd_hold="$!"
for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${rd_ser_rdy}" ]] && break
    sleep 0.05
done
[[ -e "${rd_ser_rdy}" ]] || die "rd_ser holder did not acquire apps.lock"

env -u GCM_RECONCILE_LOCK -u GCM_APPS_LOCK -u GCM_P2P_SYNC_LOCK \
    -u GCM_APPS_RUN_DIR -u GCM_UNBOUND_CONF \
    bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_DRY_RUN=0
    ord="$5"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/reconciler.sh"
    config_load "${GCM_CONFIG_DIR}"
    _reconcile_delta_sync_wg_p2p() {
        local -n _r="$7"
        _r=0
    }
    _app_reconcile_active() { printf "delta_apps\n" >>"${ord}"; }
    _reconcile_delta_p2p_and_apps "ws_p2p_only" "${GCM_CONFIG_DIR}" \
        "${GCM_STATE_DIR}" "" "" 0 0 ""
' _ "${REPO_ROOT}" "${rd_cfg}" "${rd_st}" "${rd_ser_run}" "${rd_ser_ord}" \
    >/dev/null 2>&1
wait "${p_rd_hold}"
_assert_eq $'app_hold_start\napp_hold_end\ndelta_apps' "$(<"${rd_ser_ord}")" \
    "apps_lifecycle and reconciler serialize on GCM_RUN_DIR/apps.lock"
printf 'PASS: lock and runtime defaults derive from GCM_RUN_DIR.\n'

# 25. p2p_register_device runs POST /v1/register unlocked while reconcile.lock
#     is held, serializes _p2p_register_commit behind reconcile.lock, marks
#     p2p_endpoint.refresh when wg-p2p exists, and releases locks before
#     _p2p_register_post_sync.
rg_cfg="${tmp_dir}/rg_cfg"
rg_st="${tmp_dir}/rg_st"
rg_run="${tmp_dir}/rg_run"
rg_rec_l="${tmp_dir}/rg_rec.lock"
rg_sync_l="${tmp_dir}/rg_sync.lock"
rg_rec_ent="${tmp_dir}/rg_rec.entered"
rg_ord="${tmp_dir}/rg.order"
_setup_direct_wan_env "${rg_cfg}" "${rg_st}" "${rg_run}" "41111"
printf 'boot-sec\n' >"${rg_cfg}/bootstrap.secret"
set_permissions 0600 "${rg_cfg}/bootstrap.secret" "${rg_cfg}/control.secret"
printf '203.0.113.50:41111\n' >"${rg_st}/p2p_endpoint"
: >"${rg_ord}"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" rec_l="$2" ent_f="$3" ord_f="$4"
    source "${repo}/lib/common.sh"
    _hold_rec() {
        printf "rec_start\n" >>"${ord_f}"
        printf "1\n" >"${ent_f}"
        sleep 0.5 &
        wait "$!"
        printf "rec_end\n" >>"${ord_f}"
    }
    with_flock "${rec_l}" _hold_rec
' _ "${REPO_ROOT}" "${rg_rec_l}" "${rg_rec_ent}" "${rg_ord}" &
p_rg_rec="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rg_rec_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rg_rec_ent}" ]] || die "reconcile.lock holder did not start"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_SYNC_STATE_DIR="$3/sync" GCM_SYNC_RUN_DIR="$4/sync"
    export GCM_P2P_REQUIRE_INET=0 GCM_DRY_RUN=0
    ord_f="$7"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_control.sh"
    create_directory "${GCM_SYNC_STATE_DIR}" "${GCM_SYNC_RUN_DIR}"
    systemctl() { return 1; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    stage_wg_keypair() {
        printf "new-priv-key\n" >"$3/wg_p2p.key"
        printf "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" \
            >"$3/wg_p2p.pub"
        printf -v "$5" "%s" \
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    }
    _p2p_post_json() {
        local -n _res="$1"
        local _body
        _body="{\"assigned_ip\":\"198.18.0.21\",\"bearer_token\":\"tok-new\","
        _body+="\"revision\":2,\"dns\":null,\"p2p_port\":41111,\"peers\":[]}"
        printf "post_start\n" >>"${ord_f}"
        _res=(
            ["http_code"]="200"
            ["req_id"]="req-rec-race"
            ["body"]="${_body}"
        )
    }
    _orig_commit="$(declare -f _p2p_register_commit)"
    eval "_real_${_orig_commit}"
    _p2p_register_commit() {
        printf "commit_start\n" >>"${ord_f}"
        _real__p2p_register_commit "$@"
    }
    _p2p_register_post_sync() {
        flock --nonblock "${GCM_RECONCILE_LOCK}" true ||
            die "reconcile.lock held in _p2p_register_post_sync"
        flock --nonblock "${GCM_STATE_DIR}/state.lock" true ||
            die "state.lock held in _p2p_register_post_sync"
        flock --nonblock "${GCM_P2P_SYNC_LOCK}" true ||
            die "p2p_sync.lock held in _p2p_register_post_sync"
        printf "post_sync\n" >>"${ord_f}"
    }
    p2p_register_device "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "https://control.example.test" "reg-rec-dev"
' _ "${REPO_ROOT}" "${rg_cfg}" "${rg_st}" "${rg_run}" "${rg_rec_l}" \
    "${rg_sync_l}" "${rg_ord}" >/dev/null 2>&1
wait "${p_rg_rec}"

_assert_eq $'rec_start\npost_start\nrec_end\ncommit_start\npost_sync' \
    "$(<"${rg_ord}")" \
    "p2p_register_device kept POST unlocked and serialized commit"
[[ ! -e "${rg_st}/p2p_endpoint" ]] ||
    die "p2p_register_device did not remove stale p2p_endpoint"
_assert_eq "1" "$(<"${rg_st}/p2p_endpoint.refresh")" \
    "p2p_register_device wrote p2p_endpoint.refresh when wg-p2p exists"

# Verify _p2p_register_commit clears stale p2p_endpoint.refresh when wg-p2p
# does not exist.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" cfg_d="$2" st_d="$3" run_d="$4"
    export GCM_SYNC_STATE_DIR="$3/sync" GCM_SYNC_RUN_DIR="$4/sync"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/p2p_lifecycle.sh"
    systemctl() { return 1; }
    _wg_link_exists() { return 1; }
    stg="" stg_t=""
    gcm_mktemp_dir stg stg_t
    printf "k\n" >"${stg}/wg_p2p.key"
    printf "p\n" >"${stg}/wg_p2p.pub"
    _snap="{\"schema_version\":1,\"revision\":3,\"dns\":null,"
    _snap+="\"p2p_port\":41111,\"peers\":[]}"
    _p2p_register_commit "${cfg_d}" "${st_d}" "${stg}" \
        "https://control.example.test" "reg-nolink" "198.18.0.22" \
        "tok-nolink" "${_snap}" "3"
    gcm_cleanup_tmp "${stg}" "${stg_t}"
' _ "${REPO_ROOT}" "${rg_cfg}" "${rg_st}" "${rg_run}" >/dev/null 2>&1
[[ ! -e "${rg_st}/p2p_endpoint.refresh" ]] ||
    die "_p2p_register_commit left p2p_endpoint.refresh when wg-p2p absent"
printf 'PASS: p2p_register_device serializes commit behind reconcile.lock.\n'

# 26. p2p_register_device racing against an in-flight stale endpoint sync
#     (holding p2p_sync.lock) drains the sync before commit, writes
#     p2p_endpoint.refresh, and a subsequent non-forced delta reconcile still
#     publishes the newly registered device endpoint.
rs_cfg="${tmp_dir}/rs_cfg"
rs_st="${tmp_dir}/rs_st"
rs_run="${tmp_dir}/rs_run"
rs_rec_l="${tmp_dir}/rs_rec.lock"
rs_sync_l="${tmp_dir}/rs_sync.lock"
rs_sync_ent="${tmp_dir}/rs_sync.entered"
rs_ord="${tmp_dir}/rs.order"
rs_pub_log="${tmp_dir}/rs_pub.log"
_setup_direct_wan_env "${rs_cfg}" "${rs_st}" "${rs_run}" "41111"
cat >"${rs_cfg}/p2p.env" <<'EOF'
CONTROL_URL=https://control.example.test
P2P_DEVICE_ID=old-dev
P2P_ASSIGNED_IP=198.18.0.20
EOF
printf 'boot-sec\n' >"${rs_cfg}/bootstrap.secret"
set_permissions 0600 "${rs_cfg}/bootstrap.secret" "${rs_cfg}/control.secret"
: >"${rs_ord}"
: >"${rs_pub_log}"

# Start in-flight stale endpoint sync for old-dev holding p2p_sync.lock.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_P2P_SYNC_LOCK="$5" GCM_DRY_RUN=0
    ent_f="$6" ord_f="$7" pub_log="$8"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_endpoint.sh"
    config_load "${GCM_CONFIG_DIR}"
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    p2p_publish_endpoint() {
        printf "sync_old_start\n" >>"${ord_f}"
        printf "1\n" >"${ent_f}"
        sleep 0.5 &
        wait "$!"
        printf "pub:%s:%s\n" "${P2P_DEVICE_ID}" "$3" >>"${pub_log}"
        printf -v "$5" "%s" "203.0.113.50"
        printf "sync_old_end\n" >>"${ord_f}"
        return 0
    }
    _p2p_sync_endpoint_deferred "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" "" 0
' _ "${REPO_ROOT}" "${rs_cfg}" "${rs_st}" "${rs_run}" "${rs_sync_l}" \
    "${rs_sync_ent}" "${rs_ord}" "${rs_pub_log}" >/dev/null 2>&1 &
p_rs_sync="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rs_sync_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rs_sync_ent}" ]] || die "stale old-dev endpoint sync did not start"

# Concurrently register new-dev while old-dev sync holds p2p_sync.lock.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_SYNC_STATE_DIR="$3/sync" GCM_SYNC_RUN_DIR="$4/sync"
    export GCM_P2P_REQUIRE_INET=0 GCM_DRY_RUN=0
    ord_f="$7"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_control.sh"
    create_directory "${GCM_SYNC_STATE_DIR}" "${GCM_SYNC_RUN_DIR}"
    systemctl() { return 1; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    stage_wg_keypair() {
        printf "new-priv-key\n" >"$3/wg_p2p.key"
        printf "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" \
            >"$3/wg_p2p.pub"
        printf -v "$5" "%s" \
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    }
    _p2p_post_json() {
        local -n _res="$1"
        local _body
        _body="{\"assigned_ip\":\"198.18.0.21\","
        _body+="\"bearer_token\":\"tok-new-dev\",\"revision\":4,"
        _body+="\"dns\":null,\"p2p_port\":41111,\"peers\":[]}"
        printf "reg_post\n" >>"${ord_f}"
        _res=(
            ["http_code"]="200"
            ["req_id"]="req-sync-race"
            ["body"]="${_body}"
        )
    }
    _orig_commit="$(declare -f _p2p_register_commit)"
    eval "_real_${_orig_commit}"
    _p2p_register_commit() {
        printf "reg_commit\n" >>"${ord_f}"
        _real__p2p_register_commit "$@"
    }
    p2p_register_device "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "https://control.example.test" "new-dev"
' _ "${REPO_ROOT}" "${rs_cfg}" "${rs_st}" "${rs_run}" "${rs_rec_l}" \
    "${rs_sync_l}" "${rs_ord}" >/dev/null 2>&1
wait "${p_rs_sync}"

_assert_eq $'sync_old_start\nreg_post\nsync_old_end\nreg_commit' \
    "$(<"${rs_ord}")" \
    "p2p_register_device drained p2p_sync.lock before commit"
[[ ! -e "${rs_st}/p2p_endpoint" ]] ||
    die "stale p2p_endpoint survived concurrent register commit"
_assert_eq "1" "$(<"${rs_st}/p2p_endpoint.refresh")" \
    "p2p_endpoint.refresh set after draining stale endpoint sync"

# Follow-up non-forced delta reconcile must publish new-dev on port 41111.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_APPS_RUN_DIR="$4/apps" GCM_APPS_LOCK="$4/apps.lock"
    export GCM_DRY_RUN=0 GCM_FORCE_REFRESH=0
    pub_log="$7"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/netns_wg.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    find_peers_json() { return 0; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    _run_ip() {
        if [[ "${1:-}" == "-o" && "${2:-}" == "-4" &&
            "${3:-}" == "addr" && "${4:-}" == "show" &&
            "${5:-}" == "dev" && "${6:-}" == "wg-p2p" ]]; then
            printf "3: wg-p2p    inet 198.18.0.21/32 scope global wg-p2p\n"
        fi
        return 0
    }
    wg_compute_direct_wan_mtu() { printf "1420\n"; }
    wg_apply_peers() { return 0; }
    _wg_get_iface_mtu() { printf -v "$3" "%s" "1420"; }
    dns_apply() { return 0; }
    _app_reconcile_active() { return 0; }
    p2p_publish_endpoint() {
        printf "pub:%s:%s\n" "${P2P_DEVICE_ID}" "$3" >>"${pub_log}"
        printf -v "$5" "%s" "203.0.113.50"
        return 0
    }
    gcm_cmd_reconcile --delta
' _ "${REPO_ROOT}" "${rs_cfg}" "${rs_st}" "${rs_run}" "${rs_rec_l}" \
    "${rs_sync_l}" "${rs_pub_log}" >/dev/null 2>&1

_assert_eq "pub:new-dev:41111" "$(tail -n 1 "${rs_pub_log}")" \
    "non-forced delta published new-dev after concurrent stale sync"
_assert_eq "203.0.113.50:41111" "$(<"${rs_st}/p2p_endpoint")" \
    "p2p_endpoint updated after new-dev publish"
[[ ! -e "${rs_st}/p2p_endpoint.refresh" ]] ||
    die "p2p_endpoint.refresh not cleared after new-dev publish"
printf 'PASS: register drains p2p_sync.lock and delta publishes new-dev.\n'

# 27. _p2p_cmd_register fails fast when flock is missing from PATH.
nf_bin="${tmp_dir}/bin_no_flock"
nf_called="${tmp_dir}/nf.called"
create_directory "${nf_bin}"
for _cmd in curl jq openssl wg ip; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"${nf_bin}/${_cmd}"
    chmod 0755 "${nf_bin}/${_cmd}"
done
nf_rc=0
nf_err="$(
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1" nf_bin="$2" called_f="$3"
        export GCM_DRY_RUN=0
        source "${repo}/lib/common.sh"
        source "${repo}/lib/p2p_lifecycle.sh"
        require_root() { return 0; }
        p2p_register_device() {
            printf "called\n" >"${called_f}"
            return 0
        }
        PATH="${nf_bin}" _p2p_cmd_register \
            --control-url "https://control.example.test" \
            --device-id "no-flock-dev"
    ' _ "${REPO_ROOT}" "${nf_bin}" "${nf_called}" 2>&1
)" || nf_rc=$?
((nf_rc != 0)) || die "_p2p_cmd_register should fail when flock is missing"
_assert_contains "${nf_err}" "flock" "_p2p_cmd_register missing flock error"
[[ ! -e "${nf_called}" ]] ||
    die "_p2p_cmd_register invoked p2p_register_device despite missing flock"
printf 'PASS: _p2p_cmd_register fails fast when flock is missing.\n'

printf 'All test_reconcile_p2p_cli_locks.sh tests passed.\n'
