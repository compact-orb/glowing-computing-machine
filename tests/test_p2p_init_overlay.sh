#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools jq

tmp_dir="" stub_bin="" cfg_dir="" state_dir="" call_log=""
test_init_sandbox

# === Group 1: init_ws_p2p_transport (lib/ws_provision.sh) ===
(
    # shellcheck source=../lib/ws_provision.sh
    source "${REPO_ROOT}/lib/ws_provision.sh"

    work_tmp="${tmp_dir}/g1_tmp"
    create_directory "${cfg_dir}/p2p" "${work_tmp}"

    export WS_P2P_LOCATION="NL"
    export WS_PORT="443"
    MOCK_FETCH_AWG_OUT=""

    ws_provision_fetch_tunnel() {
        local -n _mock_req="$1"
        local k=""
        printf 'ws_provision_fetch_tunnel\n' >>"${call_log}"
        for k in awg_json device_id init_out inv_dir is_premium location \
            login_cmd node_out pre_init pub_key require_p2p reuse_inv \
            session_hash state_dir tmp_dir ws_port; do
            printf 'req.%s=%s\n' "${k}" "${_mock_req[${k}]-}" >>"${call_log}"
        done
        if [[ -n "${MOCK_FETCH_AWG_OUT}" ]]; then
            _mock_req["awg_json"]="${MOCK_FETCH_AWG_OUT}"
        fi
    }
    _configure_ws_p2p_dev() {
        local -n _mock_dev="$1"
        printf '_configure_ws_p2p_dev|%s|%s|%s|%s|%s\n' \
            "$1" "$2" "$3" "$4" "${5:-}" >>"${call_log}"
        _mock_dev["peer_key"]="p2p-peer-key-1"
        _mock_dev["cidr_v4"]="100.64.20.0/24"
    }

    # 1a) Missing P2P Windscribe auth fails before fetch
    _reset_log
    rm -f "${cfg_dir}/p2p/auth.env" "${cfg_dir}/p2p/wg_inet.key" \
        "${cfg_dir}/p2p/wg_inet.pub"
    err_f="${tmp_dir}/g1_no_auth.err"
    rc=0
    (
        gcm_init_traps
        # shellcheck disable=SC2034
        declare -A out_1a=()
        init_ws_p2p_transport out_1a "${cfg_dir}" "${work_tmp}"
    ) >/dev/null 2>"${err_f}" &
    wait "$!" || rc=$?
    _assert_eq "1" "${rc}" "missing P2P auth exits 1"
    _assert_contains "$(<"${err_f}")" "gcm p2p login" \
        "missing P2P auth mentions gcm p2p login"
    _assert_eq "" "$(<"${call_log}")" "missing P2P auth skips fetch"

    # 1b) Valid auth.env but missing wg_inet.key fails before fetch
    _reset_log
    cat >"${cfg_dir}/p2p/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-p2p-session
DEVICE_ID_INET=dev-p2p-01
WS_IS_PREMIUM=1
EOF
    err_f="${tmp_dir}/g1_no_key.err"
    rc=0
    (
        gcm_init_traps
        # shellcheck disable=SC2034
        declare -A out_1b=()
        init_ws_p2p_transport out_1b "${cfg_dir}" "${work_tmp}"
    ) >/dev/null 2>"${err_f}" &
    wait "$!" || rc=$?
    _assert_eq "1" "${rc}" "missing wg_inet.key exits 1"
    _assert_contains "$(<"${err_f}")" "gcm p2p login" \
        "missing wg_inet.key mentions gcm p2p login"
    _assert_eq "" "$(<"${call_log}")" "missing wg_inet.key skips fetch"

    # 1c) Fresh inventory (inv_dir omitted) + awg_json propagation
    _reset_log
    printf 'priv-key-p2p\n' >"${cfg_dir}/p2p/wg_inet.key"
    chmod 0600 "${cfg_dir}/p2p/wg_inet.key"
    printf 'pub-key-p2p\n' >"${cfg_dir}/p2p/wg_inet.pub"
    MOCK_FETCH_AWG_OUT="${work_tmp}/resolved_awg.json"
    declare -A out_1c=()
    init_ws_p2p_transport out_1c "${cfg_dir}" "${work_tmp}" \
        "${work_tmp}/initial_awg.json"
    expected_1c="ws_provision_fetch_tunnel
req.awg_json=${work_tmp}/initial_awg.json
req.device_id=dev-p2p-01
req.init_out=${work_tmp}/init_p2p.json
req.inv_dir=${work_tmp}/inv_p2p
req.is_premium=1
req.location=NL
req.login_cmd=gcm p2p login
req.node_out=${work_tmp}/node_p2p.json
req.pre_init=
req.pub_key=pub-key-p2p
req.require_p2p=1
req.reuse_inv=0
req.session_hash=valid-p2p-session
req.state_dir=${state_dir}
req.tmp_dir=${work_tmp}
req.ws_port=443
_configure_ws_p2p_dev|out_1c|${cfg_dir}/p2p|${work_tmp}/node_p2p.json\
|${work_tmp}/init_p2p.json|${work_tmp}/resolved_awg.json"
    _assert_eq "${expected_1c}" "$(<"${call_log}")" \
        "fresh inv_dir builds request map and configures ws-p2p"
    _assert_eq "${work_tmp}/resolved_awg.json" "${out_1c["awg_json"]}" \
        "awg_json propagated to caller nameref map"
    _assert_eq "p2p-peer-key-1" "${out_1c["peer_key"]}" \
        "peer_key retained in caller nameref map"

    # 1d) Reused inventory + pre_init forwarded with reuse_inv=1
    _reset_log
    MOCK_FETCH_AWG_OUT=""
    declare -A out_1d=()
    init_ws_p2p_transport out_1d "${cfg_dir}" "${work_tmp}" "" \
        "${work_tmp}/shared_inv" "${work_tmp}/pre_init.json"
    expected_1d="ws_provision_fetch_tunnel
req.awg_json=
req.device_id=dev-p2p-01
req.init_out=${work_tmp}/init_p2p.json
req.inv_dir=${work_tmp}/shared_inv
req.is_premium=1
req.location=NL
req.login_cmd=gcm p2p login
req.node_out=${work_tmp}/node_p2p.json
req.pre_init=${work_tmp}/pre_init.json
req.pub_key=pub-key-p2p
req.require_p2p=1
req.reuse_inv=1
req.session_hash=valid-p2p-session
req.state_dir=${state_dir}
req.tmp_dir=${work_tmp}
req.ws_port=443
_configure_ws_p2p_dev|out_1d|${cfg_dir}/p2p|${work_tmp}/node_p2p.json\
|${work_tmp}/init_p2p.json|"
    _assert_eq "${expected_1d}" "$(<"${call_log}")" \
        "reused inv_dir sets reuse_inv=1 and forwards pre_init"
    _assert_eq "" "${out_1d["awg_json"]}" \
        "empty awg_json propagated cleanly"
)

# === Group 2: setup_wg_p2p_overlay (lib/p2p_endpoint.sh) ===
(
    # shellcheck source=../lib/p2p_endpoint.sh
    source "${REPO_ROOT}/lib/p2p_endpoint.sh"

    stub_noop_log sysctl
    export PATH="${stub_bin}:${PATH}"

    g2_cfg="${tmp_dir}/g2_cfg"
    g2_state="${tmp_dir}/g2_state"
    create_directory "${g2_cfg}" "${g2_state}"
    peers_valid="${tmp_dir}/g2_peers.json"
    printf '{"p2p_port":51900,"peers":[]}\n' >"${peers_valid}"

    MOCK_LINK_EXISTS=0
    wg_link_exists() {
        printf 'wg_link_exists %s\n' "$1" >>"${call_log}"
        ((MOCK_LINK_EXISTS == 1))
    }
    wg_compute_direct_wan_mtu() {
        printf 'wg_compute_direct_wan_mtu\n' >>"${call_log}"
        printf '1420\n'
    }
    p2p_ensure_direct_port() {
        printf 'p2p_ensure_direct_port %s\n' "$1" >>"${call_log}"
        printf '51890\n'
    }
    wg_compute_inner_mtu() {
        printf 'wg_compute_inner_mtu|%s|%s\n' "$1" "${2:-}" >>"${call_log}"
        printf '1340\n'
    }
    run_ip() {
        local IFS=' '
        printf 'run_ip %s\n' "$*" >>"${call_log}"
    }
    ns_ip() {
        local IFS=' '
        printf 'ns_ip %s\n' "$*" >>"${call_log}"
    }
    wg_apply_peers() {
        printf 'wg_apply_peers|%s|%s|%s|%s\n' \
            "$1" "$2" "$3" "${4:-}" >>"${call_log}"
    }

    # 2a) Missing wg_p2p.key returns 1 with no side effects
    _reset_log
    cat >"${g2_cfg}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.18.0.10
EOF
    rc=0
    setup_wg_p2p_overlay "${g2_cfg}" "${g2_state}" "${peers_valid}" || rc=$?
    _assert_eq "1" "${rc}" "missing wg_p2p.key returns 1"
    _assert_eq "" "$(<"${call_log}")" "missing wg_p2p.key makes no calls"

    # 2b) Invalid P2P_ASSIGNED_IP returns 1 with no side effects
    _reset_log
    printf 'p2p-priv-key\n' >"${g2_cfg}/wg_p2p.key"
    chmod 0600 "${g2_cfg}/wg_p2p.key"
    cat >"${g2_cfg}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=not-an-ip
EOF
    rc=0
    setup_wg_p2p_overlay "${g2_cfg}" "${g2_state}" "${peers_valid}" || rc=$?
    _assert_eq "1" "${rc}" "invalid P2P_ASSIGNED_IP returns 1"
    _assert_eq "" "$(<"${call_log}")" "invalid P2P_ASSIGNED_IP makes no calls"

    # Valid p2p.env for remaining cases
    cat >"${g2_cfg}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.18.0.10
EOF

    # 2c) direct_wan deletes and recreates link in root netns, no sysctl
    _reset_log
    WS_INET_ENABLED=0
    WS_P2P_ENABLED=0
    MOCK_LINK_EXISTS=0
    setup_wg_p2p_overlay "${g2_cfg}" "${g2_state}" "${peers_valid}"
    expected_2c="wg_compute_direct_wan_mtu
p2p_ensure_direct_port ${g2_state}
run_ip link del ${GCM_IF_P2P}
run_ip link add ${GCM_IF_P2P} type wireguard
run_ip -4 addr flush dev ${GCM_IF_P2P}
run_ip -4 addr add 198.18.0.10/32 dev ${GCM_IF_P2P}
run_ip link set ${GCM_IF_P2P} mtu 1420 up
wg_apply_peers|${GCM_IF_P2P}|${g2_cfg}/wg_p2p.key|51890|${peers_valid}"
    _assert_eq "${expected_2c}" "$(<"${call_log}")" \
        "direct_wan creates link with direct MTU/port and skips sysctl"

    # 2d) direct_wan deletes and recreates existing link to reset netns anchor
    _reset_log
    MOCK_LINK_EXISTS=1
    setup_wg_p2p_overlay "${g2_cfg}" "${g2_state}" "${peers_valid}"
    expected_2d="wg_compute_direct_wan_mtu
p2p_ensure_direct_port ${g2_state}
run_ip link del ${GCM_IF_P2P}
run_ip link add ${GCM_IF_P2P} type wireguard
run_ip -4 addr flush dev ${GCM_IF_P2P}
run_ip -4 addr add 198.18.0.10/32 dev ${GCM_IF_P2P}
run_ip link set ${GCM_IF_P2P} mtu 1420 up
wg_apply_peers|${GCM_IF_P2P}|${g2_cfg}/wg_p2p.key|51890|${peers_valid}"
    _assert_eq "${expected_2d}" "$(<"${call_log}")" \
        "direct_wan recreates existing wg-p2p link in root netns"

    # 2e) ws_p2p_only creates link inside GCM_P2P_NS and moves to root $$
    _reset_log
    WS_INET_ENABLED=0
    WS_P2P_ENABLED=1
    setup_wg_p2p_overlay "${g2_cfg}" "${g2_state}" "${peers_valid}"
    expected_2e="wg_compute_inner_mtu|${GCM_IF_WSP2P}|${GCM_P2P_NS}
run_ip link del ${GCM_IF_P2P}
ns_ip ${GCM_P2P_NS} link del ${GCM_IF_P2P}
ns_ip ${GCM_P2P_NS} link add ${GCM_IF_P2P} type wireguard
ns_ip ${GCM_P2P_NS} link set ${GCM_IF_P2P} netns $$
run_ip -4 addr flush dev ${GCM_IF_P2P}
run_ip -4 addr add 198.18.0.10/32 dev ${GCM_IF_P2P}
run_ip link set ${GCM_IF_P2P} mtu 1340 up
wg_apply_peers|${GCM_IF_P2P}|${g2_cfg}/wg_p2p.key|51900|${peers_valid}"
    _assert_eq "${expected_2e}" "$(<"${call_log}")" \
        "ws_p2p_only anchors wg-p2p socket in GCM_P2P_NS and moves to root"

    # 2f) full_tunnel with WS_P2P_ENABLED=1 also anchors in GCM_P2P_NS
    #     and falls back to listen_port=0 when peers_f is absent
    _reset_log
    WS_INET_ENABLED=1
    WS_P2P_ENABLED=1
    setup_wg_p2p_overlay "${g2_cfg}" "${g2_state}" ""
    expected_2f="wg_compute_inner_mtu|${GCM_IF_WSP2P}|${GCM_P2P_NS}
run_ip link del ${GCM_IF_P2P}
ns_ip ${GCM_P2P_NS} link del ${GCM_IF_P2P}
ns_ip ${GCM_P2P_NS} link add ${GCM_IF_P2P} type wireguard
ns_ip ${GCM_P2P_NS} link set ${GCM_IF_P2P} netns $$
run_ip -4 addr flush dev ${GCM_IF_P2P}
run_ip -4 addr add 198.18.0.10/32 dev ${GCM_IF_P2P}
run_ip link set ${GCM_IF_P2P} mtu 1340 up
wg_apply_peers|${GCM_IF_P2P}|${g2_cfg}/wg_p2p.key|0|"
    _assert_eq "${expected_2f}" "$(<"${call_log}")" \
        "full_tunnel with WS_P2P_ENABLED=1 anchors in GCM_P2P_NS"

    # 2g) full_tunnel with WS_P2P_ENABLED=0 computes MTU from GCM_IF_INET
    #     and enables sysctl forwarding when app JSON exists in apps_run_dir
    _reset_log
    WS_INET_ENABLED=1
    WS_P2P_ENABLED=0
    MOCK_LINK_EXISTS=0
    apps_dir=""
    gcm_apps_run_dir_path apps_dir
    create_directory "${apps_dir}"
    printf '{"name":"app1"}\n' >"${apps_dir}/app1.json"
    setup_wg_p2p_overlay "${g2_cfg}" "${g2_state}" "${peers_valid}"
    expected_2g="wg_compute_inner_mtu|${GCM_IF_INET}|
run_ip link del ${GCM_IF_P2P}
run_ip link add ${GCM_IF_P2P} type wireguard
run_ip -4 addr flush dev ${GCM_IF_P2P}
run_ip -4 addr add 198.18.0.10/32 dev ${GCM_IF_P2P}
run_ip link set ${GCM_IF_P2P} mtu 1340 up
wg_apply_peers|${GCM_IF_P2P}|${g2_cfg}/wg_p2p.key|51900|${peers_valid}
sysctl -w net.ipv4.conf.${GCM_IF_P2P}.forwarding=1"
    _assert_eq "${expected_2g}" "$(<"${call_log}")" \
        "full_tunnel uses GCM_IF_INET MTU and enables sysctl with app JSON"

    # 2h) full_tunnel recreates link and skips sysctl when apps_run_dir empty
    _reset_log
    rm -f "${apps_dir}/app1.json"
    MOCK_LINK_EXISTS=1
    setup_wg_p2p_overlay "${g2_cfg}" "${g2_state}" "${peers_valid}"
    expected_2h="wg_compute_inner_mtu|${GCM_IF_INET}|
run_ip link del ${GCM_IF_P2P}
run_ip link add ${GCM_IF_P2P} type wireguard
run_ip -4 addr flush dev ${GCM_IF_P2P}
run_ip -4 addr add 198.18.0.10/32 dev ${GCM_IF_P2P}
run_ip link set ${GCM_IF_P2P} mtu 1340 up
wg_apply_peers|${GCM_IF_P2P}|${g2_cfg}/wg_p2p.key|51900|${peers_valid}"
    _assert_eq "${expected_2h}" "$(<"${call_log}")" \
        "full_tunnel recreates link in root netns and skips sysctl"
)

# === Group 3: reconcile_init_p2p_only & _reconcile_p2p_only_cleanup ===
(
    # shellcheck source=../lib/reconcile_init.sh
    source "${REPO_ROOT}/lib/reconcile_init.sh"

    g3_cfg="${tmp_dir}/g3_cfg"
    g3_state="${tmp_dir}/g3_state"
    create_directory "${g3_cfg}" "${g3_state}"
    g3_peers="${tmp_dir}/g3_peers.json"
    printf '{"p2p_port":51901,"peers":[]}\n' >"${g3_peers}"

    export HANDSHAKE_WAIT_SEC=15
    export P2P_SUBNET="198.18.0.0/16"
    MOCK_COLLISION_OK=1
    MOCK_AWG_S4=""
    MOCK_FAIL_STEP=""
    MOCK_TEARDOWN_RC=0

    gcm_fp_clear() {
        local IFS=' '
        printf 'gcm_fp_clear %s\n' "$*" >>"${call_log}"
    }
    config_awg_fingerprint() {
        printf 'cfg-hash-g3\n'
    }
    clear_gcm_rules() {
        printf 'clear_gcm_rules\n' >>"${call_log}"
    }
    find_peers_json() {
        printf '%s\n' "${g3_peers}"
    }
    reconcile_teardown_ws_inet() {
        printf 'reconcile_teardown_ws_inet %s\n' "$1" >>"${call_log}"
    }
    reconcile_teardown_ws_links() {
        printf 'reconcile_teardown_ws_links %s\n' "$1" >>"${call_log}"
    }
    dns_revert() {
        printf 'dns_revert|%s\n' "$1" >>"${call_log}"
    }
    run_ip() {
        local IFS=' '
        printf 'run_ip|%s\n' "$*" >>"${call_log}"
    }
    dns_require_resolved() {
        printf 'dns_require_resolved\n' >>"${call_log}"
    }
    awg_preflight() {
        printf 'awg_preflight\n' >>"${call_log}"
    }
    init_ws_p2p_transport() {
        local -n _m_dev="$1"
        printf 'init_ws_p2p_transport|%s|%s|%s\n' \
            "$1" "$2" "${4:+awg_path}" >>"${call_log}"
        _m_dev["peer_key"]="ws-p2p-peer-key"
        _m_dev["cidr_v4"]="100.64.30.0/24"
        if [[ -n "${4:-}" && -n "${MOCK_AWG_S4}" ]]; then
            printf '{"s4":%s}\n' "${MOCK_AWG_S4}" >"$4"
            _m_dev["awg_json"]="$4"
        fi
    }
    reconcile_check_p2p_collision() {
        printf 'reconcile_check_p2p_collision|%s|%s\n' \
            "$1" "${2:-}" >>"${call_log}"
        ((MOCK_COLLISION_OK == 1))
    }
    setup_wg_p2p_overlay() {
        printf 'setup_wg_p2p_overlay|%s|%s|%s\n' "$1" "$2" "$3" >>"${call_log}"
        if [[ "${MOCK_FAIL_STEP}" == "overlay" ]]; then
            return 1
        fi
    }
    fw_teardown() {
        printf 'fw_teardown\n' >>"${call_log}"
    }
    rules_install_p2p_only() {
        printf 'rules_install_p2p_only|%s|%s\n' "$1" "$2" >>"${call_log}"
    }
    wg_wait_handshake_or_die() {
        printf 'wg_wait_handshake_or_die|%s|%s|%s|%s|%s|%s\n' \
            "$1" "$2" "$3" "$4" "$5" "$6" >>"${call_log}"
        if [[ "${MOCK_FAIL_STEP}" == "handshake" ]]; then
            die "simulated handshake timeout"
        fi
    }
    build_ws_p2p_json() {
        printf 'build_ws_p2p_json|%s|%s|%s\n' "$1" "$2" "$3" >>"${call_log}"
        printf '{"proto":"%s","s4":%s}\n' "$2" "$3"
    }
    reconcile_persist_state() {
        printf 'reconcile_persist_state|%s|%s|%s|%s|%s|%s\n' \
            "$1" "$2" "$3" "${4:+has_awg}" "$5" "$6" >>"${call_log}"
    }
    dns_apply() {
        printf 'dns_apply|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" >>"${call_log}"
    }
    p2p_mark_refresh_pending() {
        printf 'p2p_mark_refresh_pending|%s|%s\n' "$1" "$2" >>"${call_log}"
    }
    reconcile_queue_p2p_sync() {
        printf 'reconcile_queue_p2p_sync|%s|%s|%s|%s|%s\n' \
            "$1" "$2" "$3" "$4" "$5" >>"${call_log}"
    }
    teardown_system_impl() {
        printf 'teardown_system_impl\n' >>"${call_log}"
        return "${MOCK_TEARDOWN_RC}"
    }

    printf 'p2p-key\n' >"${g3_cfg}/wg_p2p.key"
    chmod 0600 "${g3_cfg}/wg_p2p.key"
    cat >"${g3_cfg}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.18.0.22
EOF

    fp_domains="$(
        IFS=' '
        printf '%s' "${_GCM_RECONCILE_FP_DOMAINS[*]}"
    )"

    # 3a) direct_wan success + trap disarm (teardown_system_impl NOT called)
    _reset_log
    (
        gcm_init_traps
        export WS_INET_ENABLED=0 WS_P2P_ENABLED=0 P2P_DIRECT_WAN=1
        export WS_PROTOCOL="wireguard"
        reconcile_init_p2p_only "${g3_cfg}" "${g3_state}" "sync_var_3a"
    )
    expected_3a="gcm_fp_clear ${fp_domains}
clear_gcm_rules
reconcile_teardown_ws_links 1
fw_teardown
reconcile_check_p2p_collision|198.18.0.0/16|
setup_wg_p2p_overlay|${g3_cfg}|${g3_state}|${g3_peers}
rules_install_p2p_only|0|1
reconcile_persist_state|${g3_state}|direct_wan|cfg-hash-g3||null|null
dns_apply|${GCM_IF_P2P}|${GCM_ROBERT_DNS_DEFAULT}|0|${g3_peers}
p2p_mark_refresh_pending|${g3_state}|${g3_state}/p2p_endpoint.refresh
reconcile_queue_p2p_sync|sync_var_3a|${g3_cfg}|${g3_state}|${g3_peers}|1"
    _assert_eq "${expected_3a}" "$(<"${call_log}")" \
        "direct_wan tears down WS links, configures overlay, disarms trap"

    # 3b) Invalid mode rejection when WS_P2P_ENABLED=0 and P2P_DIRECT_WAN=0
    _reset_log
    err_f="${tmp_dir}/g3_invalid_mode.err"
    rc=0
    (
        gcm_init_traps
        export WS_INET_ENABLED=0 WS_P2P_ENABLED=0 P2P_DIRECT_WAN=0
        gcm_runtime_mode() { printf 'ws_p2p_only\n'; }
        reconcile_init_p2p_only "${g3_cfg}" "${g3_state}"
    ) >/dev/null 2>"${err_f}" &
    wait "$!" || rc=$?
    _assert_eq "1" "${rc}" "invalid P2P-only mode exits 1"
    _assert_contains "$(<"${err_f}")" \
        "WS_P2P_ENABLED=1 or P2P_DIRECT_WAN=1 required when" \
        "invalid mode logs required-flag error"
    _assert_contains "$(<"${call_log}")" "teardown_system_impl" \
        "invalid mode failure triggers rollback teardown"

    # 3c) ws_p2p_only WireGuard flow + trap disarm on success
    _reset_log
    (
        gcm_init_traps
        export WS_INET_ENABLED=0 WS_P2P_ENABLED=1 P2P_DIRECT_WAN=0
        export WS_PROTOCOL="wireguard"
        MOCK_AWG_S4=""
        reconcile_init_p2p_only "${g3_cfg}" "${g3_state}" "sync_var_3c"
    )
    expected_3c="gcm_fp_clear ${fp_domains}
clear_gcm_rules
reconcile_teardown_ws_inet 1
fw_teardown
dns_require_resolved
init_ws_p2p_transport|p2p_dev|${g3_cfg}|
reconcile_check_p2p_collision|198.18.0.0/16|100.64.30.0/24
setup_wg_p2p_overlay|${g3_cfg}|${g3_state}|${g3_peers}
rules_install_p2p_only|1|1
wg_wait_handshake_or_die|${GCM_IF_WSP2P}|15|${GCM_P2P_NS}|ws-p2p-peer-key\
|wireguard|${GCM_IF_WSP2P} handshake
build_ws_p2p_json|p2p_dev|wireguard|0
reconcile_persist_state|${g3_state}|ws_p2p_only|cfg-hash-g3||null\
|{\"proto\":\"wireguard\",\"s4\":0}
dns_apply|${GCM_IF_P2P}|${GCM_ROBERT_DNS_DEFAULT}|0|${g3_peers}
p2p_mark_refresh_pending|${g3_state}|${g3_state}/p2p_endpoint.refresh
reconcile_queue_p2p_sync|sync_var_3c|${g3_cfg}|${g3_state}|${g3_peers}|1"
    _assert_eq "${expected_3c}" "$(<"${call_log}")" \
        "ws_p2p_only wireguard flow orders steps and disarms trap"

    # 3d) ws_p2p_only AmneziaWG flow runs awg_preflight and extracts .s4
    _reset_log
    (
        gcm_init_traps
        export WS_INET_ENABLED=0 WS_P2P_ENABLED=1 P2P_DIRECT_WAN=0
        export WS_PROTOCOL="amneziawg"
        MOCK_AWG_S4="42"
        reconcile_init_p2p_only "${g3_cfg}" "${g3_state}" "sync_var_3d"
    )
    expected_3d="gcm_fp_clear ${fp_domains}
clear_gcm_rules
reconcile_teardown_ws_inet 1
fw_teardown
dns_require_resolved
awg_preflight
init_ws_p2p_transport|p2p_dev|${g3_cfg}|awg_path
reconcile_check_p2p_collision|198.18.0.0/16|100.64.30.0/24
setup_wg_p2p_overlay|${g3_cfg}|${g3_state}|${g3_peers}
rules_install_p2p_only|1|1
wg_wait_handshake_or_die|${GCM_IF_WSP2P}|15|${GCM_P2P_NS}|ws-p2p-peer-key\
|amneziawg|${GCM_IF_WSP2P} handshake
build_ws_p2p_json|p2p_dev|amneziawg|42
reconcile_persist_state|${g3_state}|ws_p2p_only|cfg-hash-g3|has_awg|null\
|{\"proto\":\"amneziawg\",\"s4\":42}
dns_apply|${GCM_IF_P2P}|${GCM_ROBERT_DNS_DEFAULT}|0|${g3_peers}
p2p_mark_refresh_pending|${g3_state}|${g3_state}/p2p_endpoint.refresh
reconcile_queue_p2p_sync|sync_var_3d|${g3_cfg}|${g3_state}|${g3_peers}|1"
    _assert_eq "${expected_3d}" "$(<"${call_log}")" \
        "ws_p2p_only amneziawg runs preflight and extracts .s4"

    # 3e) Overlay skipped on missing wg_p2p.key -> has_wg_p2p=0, no split DNS
    _reset_log
    rm -f "${g3_cfg}/wg_p2p.key"
    (
        gcm_init_traps
        export WS_INET_ENABLED=0 WS_P2P_ENABLED=1 WS_PROTOCOL="wireguard"
        MOCK_AWG_S4=""
        reconcile_init_p2p_only "${g3_cfg}" "${g3_state}" "sync_var_3e"
    )
    _assert_not_contains "$(<"${call_log}")" "setup_wg_p2p_overlay" \
        "missing wg_p2p.key skips overlay"
    _assert_contains "$(<"${call_log}")" "rules_install_p2p_only|1|0" \
        "missing wg_p2p.key passes has_wg_p2p=0"
    _assert_not_contains "$(<"${call_log}")" "dns_apply|" \
        "missing wg_p2p.key skips dns_apply"
    _assert_not_contains "$(<"${call_log}")" "reconcile_queue_p2p_sync" \
        "missing wg_p2p.key skips deferred P2P sync"

    # 3f) Overlay skipped on invalid P2P_ASSIGNED_IP
    _reset_log
    printf 'p2p-key\n' >"${g3_cfg}/wg_p2p.key"
    chmod 0600 "${g3_cfg}/wg_p2p.key"
    cat >"${g3_cfg}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=999.0.0.1
EOF
    (
        gcm_init_traps
        export WS_INET_ENABLED=0 WS_P2P_ENABLED=1 WS_PROTOCOL="wireguard"
        reconcile_init_p2p_only "${g3_cfg}" "${g3_state}"
    )
    _assert_not_contains "$(<"${call_log}")" "setup_wg_p2p_overlay" \
        "invalid P2P_ASSIGNED_IP skips overlay"
    _assert_contains "$(<"${call_log}")" "rules_install_p2p_only|1|0" \
        "invalid P2P_ASSIGNED_IP passes has_wg_p2p=0"

    # 3g) Overlay skipped on subnet collision
    _reset_log
    cat >"${g3_cfg}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.18.0.22
EOF
    (
        gcm_init_traps
        export WS_INET_ENABLED=0 WS_P2P_ENABLED=1 WS_PROTOCOL="wireguard"
        MOCK_COLLISION_OK=0
        reconcile_init_p2p_only "${g3_cfg}" "${g3_state}"
    )
    _assert_contains "$(<"${call_log}")" \
        "reconcile_check_p2p_collision|198.18.0.0/16|100.64.30.0/24" \
        "collision path checks P2P_SUBNET against ws-p2p CIDR"
    _assert_not_contains "$(<"${call_log}")" "setup_wg_p2p_overlay" \
        "subnet collision skips overlay"
    _assert_contains "$(<"${call_log}")" "rules_install_p2p_only|1|0" \
        "subnet collision passes has_wg_p2p=0"
    _assert_not_contains "$(<"${call_log}")" "reconcile_queue_p2p_sync" \
        "subnet collision skips deferred sync"

    # 3h) Intermediate failure triggers _reconcile_p2p_only_cleanup rollback
    _reset_log
    err_f="${tmp_dir}/g3_rollback.err"
    rc=0
    (
        gcm_init_traps
        export WS_INET_ENABLED=0 WS_P2P_ENABLED=1 WS_PROTOCOL="wireguard"
        MOCK_COLLISION_OK=1
        MOCK_FAIL_STEP="handshake"
        reconcile_init_p2p_only "${g3_cfg}" "${g3_state}" "sync_var_3h"
    ) >/dev/null 2>"${err_f}" &
    wait "$!" || rc=$?
    _assert_eq "1" "${rc}" "handshake failure exits 1"
    _assert_contains "$(<"${err_f}")" "simulated handshake timeout" \
        "handshake failure logs error"
    _assert_contains "$(<"${call_log}")" "teardown_system_impl" \
        "intermediate failure triggers rollback teardown_system_impl"
    _assert_not_contains "$(<"${call_log}")" "reconcile_persist_state" \
        "intermediate failure aborts before state persistence"

    # 3i) _reconcile_p2p_only_cleanup ignores non-zero teardown_system_impl
    _reset_log
    MOCK_TEARDOWN_RC=1
    _reconcile_p2p_only_cleanup
    _assert_eq "teardown_system_impl" "$(<"${call_log}")" \
        "_reconcile_p2p_only_cleanup invokes teardown_system_impl and succeeds"
)

# === Group 4: _reconcile_init_p2p_layers (lib/reconcile_init.sh) ===
(
    # shellcheck source=../lib/reconcile_init.sh
    source "${REPO_ROOT}/lib/reconcile_init.sh"

    g4_cfg="${tmp_dir}/g4_cfg"
    g4_state="${tmp_dir}/g4_state"
    g4_tmp="${tmp_dir}/g4_tmp"
    create_directory "${g4_cfg}" "${g4_state}" "${g4_tmp}"
    g4_peers="${tmp_dir}/g4_peers.json"
    printf '{"p2p_port":51902,"peers":[]}\n' >"${g4_peers}"

    printf 'p2p-key\n' >"${g4_cfg}/wg_p2p.key"
    chmod 0600 "${g4_cfg}/wg_p2p.key"
    cat >"${g4_cfg}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.18.1.5
EOF

    export P2P_SUBNET="198.18.0.0/16"
    MOCK_P2P_CIDR="100.64.40.0/24"

    init_ws_p2p_transport() {
        local -n _m4_dev="$1"
        printf 'init_ws_p2p_transport|%s|%s|%s|%s|%s|%s\n' \
            "$1" "$2" "$3" "${4:-}" "${5:-}" "${6:-}" >>"${call_log}"
        _m4_dev["peer_key"]="ws-p2p-layer-key"
        _m4_dev["cidr_v4"]="${MOCK_P2P_CIDR}"
    }
    build_ws_p2p_json() {
        printf 'build_ws_p2p_json|%s|%s|%s\n' "$1" "$2" "$3" >>"${call_log}"
        printf '{"peer":"%s","s4":%s}\n' "$2" "$3"
    }
    find_peers_json() {
        printf '%s\n' "${g4_peers}"
    }
    reconcile_teardown_ws_p2p() {
        printf 'reconcile_teardown_ws_p2p\n' >>"${call_log}"
    }
    setup_wg_p2p_overlay() {
        printf 'setup_wg_p2p_overlay|%s|%s|%s\n' "$1" "$2" "$3" >>"${call_log}"
    }
    run_ip() {
        local IFS=' '
        printf 'run_ip %s\n' "$*" >>"${call_log}"
    }

    # 4a) Full-tunnel with WS_P2P_ENABLED=1: reuses ${tmp_dir}/inv, forwards
    #     pre_init, checks dual-CIDR collision, populates nameref map
    _reset_log
    export WS_P2P_ENABLED=1 WS_PROTOCOL="amneziawg"
    MOCK_P2P_CIDR="100.64.40.0/24"
    declare -A out_4a=()
    _reconcile_init_p2p_layers out_4a "${g4_cfg}" "${g4_state}" "${g4_tmp}" \
        "${g4_tmp}/awg.json" "17" "${g4_tmp}/init_p2p.json" "10.64.0.0/16"
    expected_4a="init_ws_p2p_transport|_ripl_p2p_dev|${g4_cfg}|${g4_tmp}\
|${g4_tmp}/awg.json|${g4_tmp}/inv|${g4_tmp}/init_p2p.json
build_ws_p2p_json|_ripl_p2p_dev|amneziawg|17
run_ip -4 route show table main
setup_wg_p2p_overlay|${g4_cfg}|${g4_state}|${g4_peers}"
    _assert_eq "${expected_4a}" "$(<"${call_log}")" \
        "WS_P2P_ENABLED=1 reuses inv, forwards pre_init, runs overlay"
    _assert_eq "1" "${out_4a["has_wg_p2p"]}" "4a has_wg_p2p=1"
    _assert_eq "${g4_peers}" "${out_4a["peers_f"]}" "4a peers_f populated"
    _assert_eq "198.18.1.5/32" "${out_4a["wg_p2p_ip"]}" "4a wg_p2p_ip set"
    _assert_eq '{"peer":"amneziawg","s4":17}' "${out_4a["ws_p2p_json"]}" \
        "4a ws_p2p_json populated"
    _assert_eq "ws-p2p-layer-key" "${out_4a["ws_p2p_peer_key"]}" \
        "4a ws_p2p_peer_key populated"

    # 4b) Full-tunnel with WS_P2P_ENABLED=0: tears down ws-p2p + ns_p2p,
    #     then sets overlay
    _reset_log
    export WS_P2P_ENABLED=0
    declare -A out_4b=()
    _reconcile_init_p2p_layers out_4b "${g4_cfg}" "${g4_state}" "${g4_tmp}" \
        "" "0" "" "10.64.0.0/16"
    expected_4b="reconcile_teardown_ws_p2p
run_ip -4 route show table main
setup_wg_p2p_overlay|${g4_cfg}|${g4_state}|${g4_peers}"
    _assert_eq "${expected_4b}" "$(<"${call_log}")" \
        "WS_P2P_ENABLED=0 tears down ws-p2p/ns_p2p and sets up overlay"
    _assert_eq "1" "${out_4b["has_wg_p2p"]}" "4b has_wg_p2p=1"
    _assert_eq "198.18.1.5/32" "${out_4b["wg_p2p_ip"]}" "4b wg_p2p_ip set"
    _assert_eq "null" "${out_4b["ws_p2p_json"]}" "4b ws_p2p_json is null"
    _assert_eq "" "${out_4b["ws_p2p_peer_key"]}" "4b ws_p2p_peer_key empty"

    # 4c) Dual-CIDR collision against inet_cidr disables overlay fail-closed
    _reset_log
    export WS_P2P_ENABLED=1 WS_PROTOCOL="wireguard"
    MOCK_P2P_CIDR="100.64.40.0/24"
    declare -A out_4c=()
    _reconcile_init_p2p_layers out_4c "${g4_cfg}" "${g4_state}" "${g4_tmp}" \
        "" "0" "${g4_tmp}/init_p2p.json" "198.18.0.0/16" 2>/dev/null
    expected_4c="init_ws_p2p_transport|_ripl_p2p_dev|${g4_cfg}|${g4_tmp}\
||${g4_tmp}/inv|${g4_tmp}/init_p2p.json
build_ws_p2p_json|_ripl_p2p_dev|wireguard|0
run_ip link del ${GCM_IF_P2P}"
    _assert_eq "${expected_4c}" "$(<"${call_log}")" \
        "inet_cidr collision tears down wg-p2p fail-closed and skips overlay"
    _assert_eq "0" "${out_4c["has_wg_p2p"]}" "4c has_wg_p2p=0 on inet clash"
    _assert_eq "" "${out_4c["wg_p2p_ip"]}" "4c wg_p2p_ip empty on inet clash"
    _assert_eq "ws-p2p-layer-key" "${out_4c["ws_p2p_peer_key"]}" \
        "4c preserves ws_p2p_peer_key on inet clash"

    # 4d) Dual-CIDR collision against p2p_dev[cidr_v4] disables overlay
    _reset_log
    export WS_P2P_ENABLED=1 WS_PROTOCOL="wireguard"
    MOCK_P2P_CIDR="198.18.10.0/24"
    declare -A out_4d=()
    _reconcile_init_p2p_layers out_4d "${g4_cfg}" "${g4_state}" "${g4_tmp}" \
        "" "0" "${g4_tmp}/init_p2p.json" "10.64.0.0/16" 2>/dev/null
    expected_4d="init_ws_p2p_transport|_ripl_p2p_dev|${g4_cfg}|${g4_tmp}\
||${g4_tmp}/inv|${g4_tmp}/init_p2p.json
build_ws_p2p_json|_ripl_p2p_dev|wireguard|0
run_ip link del ${GCM_IF_P2P}"
    _assert_eq "${expected_4d}" "$(<"${call_log}")" \
        "p2p_dev[cidr_v4] collision tears down wg-p2p and skips overlay"
    _assert_eq "0" "${out_4d["has_wg_p2p"]}" "4d has_wg_p2p=0 on p2p clash"
    _assert_eq "" "${out_4d["wg_p2p_ip"]}" "4d wg_p2p_ip empty on p2p clash"
    _assert_eq '{"peer":"wireguard","s4":0}' "${out_4d["ws_p2p_json"]}" \
        "4d preserves ws_p2p_json on p2p clash"

    # 4e) Missing wg_p2p.key skips overlay while preserving ws-p2p outputs
    _reset_log
    rm -f "${g4_cfg}/wg_p2p.key"
    export WS_P2P_ENABLED=1
    MOCK_P2P_CIDR="100.64.40.0/24"
    declare -A out_4e=()
    _reconcile_init_p2p_layers out_4e "${g4_cfg}" "${g4_state}" "${g4_tmp}" \
        "" "0" "" "10.64.0.0/16"
    _assert_not_contains "$(<"${call_log}")" "setup_wg_p2p_overlay" \
        "4e missing key skips overlay"
    _assert_eq "0" "${out_4e["has_wg_p2p"]}" "4e has_wg_p2p=0"
    _assert_eq "" "${out_4e["wg_p2p_ip"]}" "4e wg_p2p_ip empty"
    _assert_eq "ws-p2p-layer-key" "${out_4e["ws_p2p_peer_key"]}" \
        "4e preserves ws_p2p_peer_key"
)

printf 'PASS: P2P init and overlay unit tests\n'
