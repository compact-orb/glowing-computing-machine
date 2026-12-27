# shellcheck shell=bash
# Shared fixtures for reconcile lock contention shell test suites.

[[ -n "${_GCM_RECONCILE_LOCK_TEST_HELPERS_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILE_LOCK_TEST_HELPERS_LOADED=1

# Shared wait and FIFO barrier helpers for lock contention test suites.
_wait_for_nonempty() {
    local target="$1"
    local err_msg="$2"
    local _i=0
    for ((_i = 0; _i < 200; _i++)); do
        [[ -s "${target}" ]] && return 0
        sleep 0.05
    done
    die "${err_msg}"
}

_wait_for_unlock() {
    local lock_f="$1"
    local err_msg="$2"
    local _i=0
    for ((_i = 0; _i < 100; _i++)); do
        flock --nonblock "${lock_f}" true && return 0
        sleep 0.05
    done
    die "${err_msg}"
}

_wait_for_fifo_release() {
    local fifo="$1"
    read -r -t 30 <>"${fifo}" || true
}

# Helper to write minimal active app state JSON for delta reconcile tests.
_write_active_app_json() {
    local run_d="$1" app_n="$2" slot="$3" ports="$4"
    cat >"${run_d}/${app_n}.json" <<EOF
{
    "name": "${app_n}",
    "ns": "ns_app_${app_n}",
    "vp_if": "vp_${slot}",
    "host_ip": "169.254.240.$((slot * 4 + 1))",
    "app_ip": "169.254.240.$((slot * 4 + 2))",
    "allow_p2p": "0",
    "ports": "${ports}",
    "endpoint": "198.51.100.10:443",
    "protocol": "wireguard",
    "awg_s4": 0,
    "config_hash": ""
}
EOF
}

# Helper to seed a minimal P2P delta reconcile environment.
_setup_p2p_delta_env() {
    local cfg_d="$1"
    local st_d="$2"
    local run_d="$3"
    create_directory "${cfg_d}" "${st_d}" "${run_d}"
    cat >"${cfg_d}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=1
P2P_SUBNET=198.18.0.0/16
EOF
    cat >"${cfg_d}/p2p.env" <<'EOF'
CONTROL_URL=https://control.example.test
P2P_DEVICE_ID=lock-test-dev
P2P_ASSIGNED_IP=198.18.0.10
EOF
    printf 'dummy-key\n' >"${cfg_d}/wg_p2p.key"
    printf 'ctrl-secret\n' >"${cfg_d}/control.secret"
    printf 'bearer-tok\n' >"${cfg_d}/p2p.token"
    cat >"${run_d}/peers.json" <<'EOF'
{
  "p2p_port": 51820,
  "dns_upstreams": ["1.1.1.1@853#cloudflare-dns.com"],
  "peers": [
    {
      "device_id": "lock-test-dev",
      "assigned_ip": "198.18.0.10",
      "wg_p2p_pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "p2p_port": 51820,
      "endpoint": "198.51.100.10:51820"
    }
  ]
}
EOF
    cat >"${st_d}/tunnels.json" <<'EOF'
{
  "config_hash": "",
  "ws_inet": {
    "endpoint_ip": "203.0.113.1",
    "ipv6": "",
    "dns": "10.255.255.1"
  },
  "ws_p2p": {
    "endpoint_ip": "203.0.113.2",
    "awg_s4": 0
  },
  "awg": {"s4": 0}
}
EOF
}

# Shared mock helpers for lock contention and reconcile test subshells.
_mock_root_and_commands() {
    require_root() { return 0; }
    require_commands() { return 0; }
}

_mock_wg_link_only() {
    _GCM_MOCK_WG_LINK_IFACE="$1"
    wg_link_exists() { [[ "$1" == "${_GCM_MOCK_WG_LINK_IFACE}" ]]; }
}

_mock_run_ip_wg_p2p() {
    _GCM_MOCK_WG_P2P_ADDR="$1"
    run_ip() {
        if [[ "${1:-}" == "-o" && "${2:-}" == "-4" &&
            "${3:-}" == "addr" && "${4:-}" == "show" &&
            "${5:-}" == "dev" && "${6:-}" == "wg-p2p" ]]; then
            printf '3: wg-p2p    inet %s scope global wg-p2p\n' \
                "${_GCM_MOCK_WG_P2P_ADDR}"
        fi
        return 0
    }
}

_run_mocked_p2p_delta_body() {
    local cfg_d="$1"
    local st_d="$2"
    local run_d="$3"
    local rec_l="$4"
    local sync_l="$5"
    local force_ep="$6"
    local io_sleep="$7"
    local entered_f="$8"
    local log_f="$9"
    local dns_done_f="${10:-}"
    local link_flag="${11:-}"
    local mock_exit_ip="${12:-198.51.100.55}"
    local fail_mode="${13:-0}"
    local release_fifo="${14:-}"
    # shellcheck disable=SC2154
    local repo_root="${REPO_ROOT:?REPO_ROOT is not set}"
    local mock_peers_f="${run_d}/peers.json"

    export GCM_CONFIG_DIR="${cfg_d}"
    export GCM_STATE_DIR="${st_d}"
    export GCM_RUN_DIR="${run_d}"
    export GCM_RECONCILE_LOCK="${rec_l}"
    export GCM_P2P_SYNC_LOCK="${sync_l}"
    export GCM_APPS_RUN_DIR="${run_d}/apps"
    export GCM_APPS_LOCK="${run_d}/apps.lock"
    export GCM_DRY_RUN=0
    export GCM_FORCE_REFRESH="${force_ep}"

    # shellcheck source=../lib/common.sh
    source "${repo_root}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${repo_root}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${repo_root}/lib/windscribe_api.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${repo_root}/lib/netns_wg.sh"
    gcm_init_traps

    _mock_root_and_commands
    find_peers_json() { printf '%s\n' "${mock_peers_f}"; }
    wg_link_exists() {
        if [[ -n "${link_flag}" && "$1" == "${GCM_IF_P2P}" ]]; then
            [[ -e "${link_flag}" ]]
            return $?
        fi
        [[ "$1" == "${GCM_IF_INET}" || "$1" == "${GCM_IF_P2P}" ||
            ("$1" == "${GCM_IF_WSP2P}" && "${WS_P2P_ENABLED:-1}" == "1") ]]
    }
    wg_link_kind() { printf 'wireguard\n'; }
    wg_has_stale_handshake() { return 1; }
    wg_compute_outer_mtu() { printf '1420\n'; }
    wg_compute_inner_mtu() { printf '1340\n'; }
    _mock_run_ip_wg_p2p "198.18.0.10/32"
    wg_get_iface_mtu() { printf -v "$3" '%s' "1420"; }
    refresh_ws_p2p_mtu() { return 0; }
    wg_apply_peers() { return 0; }
    fw_sync_dns_guard() {
        if [[ -n "${dns_done_f}" ]]; then
            printf 'dns_ok\n' >"${dns_done_f}"
        fi
        return 0
    }
    dns_apply() { return 0; }
    app_reconcile_active() { return 0; }
    fw_resolve_api_ips() { printf '203.0.113.10\n'; }
    ws_myip() {
        if [[ -n "${entered_f}" ]]; then
            printf 'entered\n' >>"${entered_f}"
        fi
        if [[ -n "${log_f}" ]]; then
            printf 'myip:%s\n' "${GCM_FORCE_REFRESH}" >>"${log_f}"
        fi
        if [[ -n "${release_fifo}" ]]; then
            _wait_for_fifo_release "${release_fifo}"
        else
            sleep "${io_sleep}" &
            wait "$!"
        fi
        if [[ "${fail_mode}" == "myip" ]]; then
            return 1
        fi
        printf '%s\n' "${mock_exit_ip}"
    }
    p2p_publish_endpoint() {
        if [[ -n "${log_f}" ]]; then
            printf 'pub:%s:%s\n' "$2" "$3" >>"${log_f}"
        fi
        if [[ "${fail_mode}" == "publish" ]]; then
            return 1
        fi
        return 0
    }

    gcm_cmd_reconcile --delta
}

_run_mocked_p2p_delta() {
    if [[ "${BASHPID}" == "$$" ]]; then
        (_run_mocked_p2p_delta_body "$@")
    else
        _run_mocked_p2p_delta_body "$@"
    fi
}
