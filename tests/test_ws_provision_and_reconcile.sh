#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

assert_unset() {
    local var="$1" msg="$2"
    if declare -p "${var}" >/dev/null 2>&1; then
        printf 'FAIL [%s]: %s is defined\n' "${msg}" "${var}" >&2
        exit 1
    fi
}

# === Test 1: Module isolation (no apps_pf.sh or recovery state leakage) ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"

    _assert_eq "" "${_GCM_APPS_PF_LOADED:-}" \
        "wg_link.sh must not source apps_pf.sh"
    _assert_eq "" "${_GCM_WG_RECOVER_LOADED:-}" \
        "wg_link.sh must not source wg_recover.sh"
    _assert_eq "" "${_GCM_RECONCILER_LOADED:-}" \
        "wg_link.sh must not source reconciler.sh"
    assert_unset "_GCM_RECOVER_CTX" \
        "wg_link.sh must not define _GCM_RECOVER_CTX"

    # shellcheck source=../lib/apps_nft.sh
    source "${REPO_ROOT}/lib/apps_nft.sh"

    _assert_eq "1" "${_GCM_APPS_STATE_LOADED:-}" "apps_state.sh loaded"
    _assert_eq "1" "${_GCM_APPS_NFT_LOADED:-}" "apps_nft.sh loaded"
    _assert_eq "" "${_GCM_WS_PROVISION_LOADED:-}" \
        "apps_nft.sh must not source ws_provision.sh"
    _assert_eq "" "${_GCM_WG_RECOVER_LOADED:-}" \
        "apps_nft.sh must not source wg_recover.sh"
    _assert_eq "" "${_GCM_APPS_LIFECYCLE_LOADED:-}" \
        "apps_nft.sh must not source apps_lifecycle.sh"
    _assert_eq "" "${_GCM_APPS_OPS_LOADED:-}" \
        "apps_nft.sh must not source apps_ops.sh"
    _assert_eq "" "${_GCM_APPS_PF_LOADED:-}" \
        "apps_nft.sh must not source apps_pf.sh"

    # shellcheck source=../lib/ws_provision.sh
    source "${REPO_ROOT}/lib/ws_provision.sh"

    _assert_eq "" "${_GCM_APPS_PF_LOADED:-}" \
        "ws_provision.sh must not source apps_pf.sh"
    _assert_eq "" "${_GCM_WG_RECOVER_LOADED:-}" \
        "ws_provision.sh must not source wg_recover.sh"
    assert_unset "_GCM_RECOVER_CTX" \
        "ws_provision.sh must not define _GCM_RECOVER_CTX"

    # shellcheck source=../lib/apps_pf.sh
    source "${REPO_ROOT}/lib/apps_pf.sh"

    _assert_eq "1" "${_GCM_APPS_PF_LOADED:-}" "apps_pf.sh loaded"
    _assert_eq "" "${_GCM_WG_RECOVER_LOADED:-}" \
        "apps_pf.sh must not source wg_recover.sh"
    _assert_eq "" "${_GCM_RECONCILER_LOADED:-}" \
        "apps_pf.sh must not source reconciler.sh"
    assert_unset "_GCM_RECOVER_CTX" \
        "apps_pf.sh must not define _GCM_RECOVER_CTX"
)

# === Test 1b: Module isolation for p2p_{api,endpoint,lifecycle} & state ===
(
    # shellcheck source=../lib/p2p_api.sh
    source "${REPO_ROOT}/lib/p2p_api.sh"

    _assert_eq "1" "${_GCM_P2P_API_LOADED:-}" "p2p_api.sh loaded"
    _assert_eq "1" "${_GCM_P2P_SYNC_LOADED:-}" "p2p_api.sh sources p2p_sync.sh"
    _assert_eq "" "${_GCM_P2P_ENDPOINT_LOADED:-}" \
        "p2p_api.sh must not source p2p_endpoint.sh"
    _assert_eq "" "${_GCM_WG_LINK_LOADED:-}" \
        "p2p_api.sh must not source wg_link.sh"
    _assert_eq "" "${_GCM_WS_API_LOADED:-}" \
        "p2p_api.sh must not source windscribe_api.sh"
    _assert_eq "" "${_GCM_P2P_LIFECYCLE_LOADED:-}" \
        "p2p_api.sh must not source p2p_lifecycle.sh"
    _assert_eq "" "${_GCM_RECONCILER_LOADED:-}" \
        "p2p_api.sh must not source reconciler.sh"
    _assert_eq "" "${_GCM_RECONCILE_STATE_LOADED:-}" \
        "p2p_api.sh must not source reconcile_state.sh"
    for fn in _p2p_is_valid_unicast_ipv4 p2p_ensure_direct_port \
        _p2p_post_json p2p_publish_endpoint; do
        if ! declare -F "${fn}" >/dev/null 2>&1; then
            printf 'FAIL: p2p_api.sh must define %s\n' "${fn}" >&2
            exit 1
        fi
    done
)
(
    # shellcheck source=../lib/p2p_endpoint.sh
    source "${REPO_ROOT}/lib/p2p_endpoint.sh"

    _assert_eq "1" "${_GCM_P2P_ENDPOINT_LOADED:-}" "p2p_endpoint.sh loaded"
    _assert_eq "1" "${_GCM_P2P_API_LOADED:-}" \
        "p2p_endpoint.sh sources p2p_api.sh"
    _assert_eq "" "${_GCM_P2P_LIFECYCLE_LOADED:-}" \
        "p2p_endpoint.sh must not source p2p_lifecycle.sh"
    _assert_eq "" "${_GCM_RECONCILER_LOADED:-}" \
        "p2p_endpoint.sh must not source reconciler.sh"
    _assert_eq "" "${_GCM_RECONCILE_STATE_LOADED:-}" \
        "p2p_endpoint.sh must not source reconcile_state.sh"
    for fn in _p2p_sync_endpoint p2p_ensure_direct_port \
        _p2p_is_valid_unicast_ipv4 p2p_publish_endpoint; do
        if ! declare -F "${fn}" >/dev/null 2>&1; then
            printf 'FAIL: p2p_endpoint.sh must define %s\n' "${fn}" >&2
            exit 1
        fi
    done
)
(
    # shellcheck source=../lib/p2p_lifecycle.sh
    source "${REPO_ROOT}/lib/p2p_lifecycle.sh"

    _assert_eq "1" "${_GCM_P2P_LIFECYCLE_LOADED:-}" "p2p_lifecycle.sh loaded"
    _assert_eq "1" "${_GCM_P2P_API_LOADED:-}" \
        "p2p_lifecycle.sh sources p2p_api.sh"
    _assert_eq "1" "${_GCM_P2P_ENDPOINT_LOADED:-}" \
        "p2p_lifecycle.sh sources p2p_endpoint.sh"
    _assert_eq "" "${_GCM_RECONCILER_LOADED:-}" \
        "p2p_lifecycle.sh must not source reconciler.sh"
    _assert_eq "" "${_GCM_RECONCILE_STATE_LOADED:-}" \
        "p2p_lifecycle.sh must not source reconcile_state.sh"
    if ! declare -F _p2p_sync_endpoint >/dev/null 2>&1; then
        printf 'FAIL: p2p_lifecycle.sh must define _p2p_sync_endpoint\n' >&2
        exit 1
    fi
    if declare -F _p2p_ensure_reconciler >/dev/null 2>&1; then
        printf 'FAIL: _p2p_ensure_reconciler must be removed\n' >&2
        exit 1
    fi
)
(
    # shellcheck source=../lib/reconcile_state.sh
    source "${REPO_ROOT}/lib/reconcile_state.sh"

    _assert_eq "1" "${_GCM_RECONCILE_STATE_LOADED:-}" \
        "reconcile_state.sh loaded"
    _assert_eq "" "${_GCM_RECONCILER_LOADED:-}" \
        "reconcile_state.sh must not source reconciler.sh"
    if ! declare -F _reconcile_state_load >/dev/null 2>&1; then
        printf 'FAIL: reconcile_state.sh must define _reconcile_state_load\n' \
            >&2
        exit 1
    fi
)

# === Test 2: Shared ws_provision_parse_tunnel for ws-inet, ws-p2p, ws-pf ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/ws_provision.sh
    source "${REPO_ROOT}/lib/ws_provision.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir

    # Mock outer MTU calculation to test deterministic values and AWG S4.
    _mock_wan_mtu=1500
    _run_ip() {
        if [[ "$1" == "route" && "$2" == "get" ]]; then
            printf '198.51.100.10 dev eth0 mtu %s\n' "${_mock_wan_mtu}"
            return 0
        fi
        return 0
    }

    pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    psk="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    peer="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="

    node_f="${tmp_dir}/node.json"
    init_f="${tmp_dir}/init.json"
    awg_f="${tmp_dir}/awg.json"
    cat >"${node_f}" <<EOF
{"endpoint_ip":"198.51.100.10","port":443,"wg_pubkey":"${peer}","srv_ipv6":1}
EOF
    cat >"${init_f}" <<EOF
{
  "data": {
    "config": {
      "PresharedKey": "${psk}",
      "DNS": "10.255.255.2,10.255.255.3",
      "HashedCIDR": ["100.64.0.0/16"],
      "HashedCIDRv6": ["fd00:1234::/64"]
    }
  }
}
EOF
    printf '{"s4":200}\n' >"${awg_f}"

    # 2a) ws-inet (wireguard): derives IPv4 + IPv6, DNS, MTU=1420.
    WS_PROTOCOL="wireguard"
    declare -A prov=()
    ws_provision_parse_tunnel prov "${node_f}" "${init_f}" "${pub}" \
        "0x51801" "" 1 "any" "inet"
    _assert_eq "198.51.100.10" "${prov[ep_ip]}" "inet ep_ip"
    _assert_eq "443" "${prov[ep_port]}" "inet ep_port"
    _assert_eq "${peer}" "${prov[peer_key]}" "inet peer_key"
    _assert_eq "${psk}" "${prov[psk]}" "inet psk"
    _assert_eq "10.255.255.2" "${prov[dns]}" "inet first dns"
    _assert_eq "1" "${prov[effective_v6]}" "inet effective_v6"
    _assert_eq "0.0.0.0/0, ::/0" "${prov[allowed_ips]}" "inet allowed_ips"
    _assert_eq "1420" "${prov[outer_mtu]}" "inet outer_mtu"
    _assert_eq "0" "${prov[awg_s4]}" "inet awg_s4"
    [[ "${prov[ip_v4]}" == 100.64.* ]] || {
        printf 'FAIL [inet ip_v4]: %s\n' "${prov[ip_v4]}" >&2
        exit 1
    }
    [[ "${prov[ip_v6]}" == fd00:1234:* ]] || {
        printf 'FAIL [inet ip_v6]: %s\n' "${prov[ip_v6]}" >&2
        exit 1
    }

    # 2b) ws-inet (amneziawg with s4=200 -> MTU=1220 < 1280): disables IPv6.
    WS_PROTOCOL="amneziawg"
    prov=()
    ws_provision_parse_tunnel prov "${node_f}" "${init_f}" "${pub}" \
        "0x51801" "${awg_f}" 1 "any" "inet" 2>/dev/null
    _assert_eq "1220" "${prov[outer_mtu]}" "awg outer_mtu with s4=200"
    _assert_eq "200" "${prov[awg_s4]}" "awg s4=200"
    _assert_eq "0" "${prov[effective_v6]}" "awg disables v6 when mtu < 1280"
    _assert_eq "" "${prov[ip_v6]}" "awg clears ip_v6 when mtu < 1280"
    _assert_eq "0.0.0.0/0" "${prov[allowed_ips]}" "awg allowed_ips v4 only"

    # 2c) ws-p2p: IPv4-only, no DNS validation, uses s4=200.
    prov=()
    ws_provision_parse_tunnel prov "${node_f}" "${init_f}" "${pub}" \
        "0x51802" "${awg_f}" 0 "none" "p2p"
    _assert_eq "1220" "${prov[outer_mtu]}" "ws-p2p outer_mtu"
    _assert_eq "0" "${prov[effective_v6]}" "ws-p2p no v6"
    _assert_eq "" "${prov[dns]}" "ws-p2p dns skipped"

    # 2d) ws-pf (app): IPv4-only DNS validation rejects IPv6 DNS.
    WS_PROTOCOL="wireguard"
    prov=()
    ws_provision_parse_tunnel prov "${node_f}" "${init_f}" "${pub}" \
        "0x51811" "" 0 "ipv4" "app 'demo'"
    _assert_eq "10.255.255.2" "${prov[dns]}" "ws-pf ipv4 dns"
    _assert_eq "1420" "${prov[outer_mtu]}" "ws-pf outer_mtu"

    init_v6dns="${tmp_dir}/init_v6dns.json"
    cat >"${init_v6dns}" <<EOF
{
  "data": {
    "config": {
      "PresharedKey": "${psk}",
      "DNS": "2606:4700:4700::1111",
      "HashedCIDR": ["100.64.0.0/16"]
    }
  }
}
EOF
    if (
        ws_provision_parse_tunnel prov "${node_f}" "${init_v6dns}" "${pub}" \
            "0x51811" "" 0 "ipv4" "app 'demo'"
    ) >/dev/null 2>&1; then
        printf 'FAIL [ws-pf rejects ipv6 dns]: expected failure\n' >&2
        exit 1
    fi

    # 2e) jq spawn-count regression: <=2 for WireGuard, <=3 for AmneziaWG.
    real_jq="$(command -v jq)"
    jq_wrap_dir="${tmp_dir}/jq_wrap"
    jq_count_f="${tmp_dir}/jq_count"
    create_directory "${jq_wrap_dir}"
    cat >"${jq_wrap_dir}/jq" <<EOF
#!/usr/bin/env bash
printf '1\n' >>"${jq_count_f}"
exec "${real_jq}" "\$@"
EOF
    chmod 0755 "${jq_wrap_dir}/jq"

    WS_PROTOCOL="wireguard"
    prov=()
    : >"${jq_count_f}"
    PATH="${jq_wrap_dir}:${PATH}" \
        ws_provision_parse_tunnel prov "${node_f}" "${init_f}" "${pub}" \
        "0x51801" "" 1 "any" "inet"
    wg_jq_cnt="$(wc -l <"${jq_count_f}")"
    if ((wg_jq_cnt > 2)); then
        printf 'FAIL [wg parse jq count]: expected <=2, got %s\n' \
            "${wg_jq_cnt}" >&2
        exit 1
    fi

    WS_PROTOCOL="amneziawg"
    prov=()
    : >"${jq_count_f}"
    PATH="${jq_wrap_dir}:${PATH}" \
        ws_provision_parse_tunnel prov "${node_f}" "${init_f}" "${pub}" \
        "0x51801" "${awg_f}" 1 "any" "inet" 2>/dev/null
    awg_jq_cnt="$(wc -l <"${jq_count_f}")"
    if ((awg_jq_cnt > 3)); then
        printf 'FAIL [awg parse jq count]: expected <=3, got %s\n' \
            "${awg_jq_cnt}" >&2
        exit 1
    fi

    # 2f) Default DNS (10.255.255.1), empty HashedCIDRv6, and NUL rejection.
    init_defaults="${tmp_dir}/init_defaults.json"
    cat >"${init_defaults}" <<EOF
{
  "data": {
    "config": {
      "PresharedKey": "${psk}",
      "HashedCIDR": ["100.64.0.0/16"],
      "HashedCIDRv6": []
    }
  }
}
EOF
    WS_PROTOCOL="wireguard"
    prov=()
    ws_provision_parse_tunnel prov "${node_f}" "${init_defaults}" "${pub}" \
        "0x51801" "" 1 "any" "inet"
    _assert_eq "10.255.255.1" "${prov[dns]}" "default DNS when omitted"
    _assert_eq "0" "${prov[effective_v6]}" "empty HashedCIDRv6 disables v6"
    _assert_eq "" "${prov[ip_v6]}" "empty HashedCIDRv6 leaves ip_v6 empty"
    _assert_eq "0.0.0.0/0" "${prov[allowed_ips]}" \
        "empty HashedCIDRv6 uses v4 allowed_ips"

    init_nul="${tmp_dir}/init_nul.json"
    cat >"${init_nul}" <<EOF
{
  "data": {
    "config": {
      "PresharedKey": "${psk}",
      "DNS": "10.255.255.2\\u0000bad",
      "HashedCIDR": ["100.64.0.0/16"]
    }
  }
}
EOF
    if (
        ws_provision_parse_tunnel prov "${node_f}" "${init_nul}" "${pub}" \
            "0x51801" "" 0 "ipv4" "inet"
    ) >/dev/null 2>&1; then
        printf 'FAIL [parse rejects NUL byte]: expected failure\n' >&2
        exit 1
    fi
)

# === Test 3: Shared ws_provision_fetch_tunnel (fresh + reuse_inv + AWG) ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/ws_provision.sh
    source "${REPO_ROOT}/lib/ws_provision.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    call_log="${tmp_dir}/calls.log"

    _awg_preflight() { printf 'awg_preflight\n' >>"${call_log}"; }
    ws_prefetch_tunnel_api() {
        printf 'prefetch|%s|%s|%s\n' "$2" "$5" "${9:-}" >>"${call_log}"
        create_directory "$2"
        printf '{"init":1}\n' >"$5"
        [[ -n "${7:-}" ]] && printf '{"presets":[]}\n' >"$7"
        [[ -n "${8:-}" ]] && printf 'api\n' >"$8"
    }
    ws_wg_init() {
        printf 'wg_init|%s\n' "$5" >>"${call_log}"
        printf '{"init":2}\n' >"$5"
    }
    ws_select_node() {
        printf 'select_node|%s|%s|%s\n' "$2" "$3" "$7" >>"${call_log}"
        printf '{"amneziawg_config_id":"preset-1"}\n' >"$6"
    }
    ws_resolve_awg_preset() {
        printf 'resolve_awg|%s|%s\n' "$4" "$5" >>"${call_log}"
        printf '{"s4":64}\n' >"$5"
    }

    # 3a) Fresh fetch with amneziawg + extra_wait_pid.
    export WS_PROTOCOL="amneziawg"
    export WS_AWG_PRESET=""
    declare -A req1=(
        [session_hash]="sess"
        [pub_key]="pub"
        [device_id]="dev1"
        [location]="US"
        [require_p2p]="0"
        [ws_port]="443"
        [state_dir]="${tmp_dir}/state"
        [tmp_dir]="${tmp_dir}"
        [node_out]="${tmp_dir}/node1.json"
        [init_out]="${tmp_dir}/init1.json"
        [inv_dir]="${tmp_dir}/inv1"
        [reuse_inv]="0"
        [extra_wait_pid]="99999"
    )
    : >"${call_log}"
    ws_provision_fetch_tunnel req1
    _assert_eq "${tmp_dir}/next_awg.json" "${req1[awg_json]}" \
        "fresh awg_json path"
    _assert_eq "1" "$(grep -c '^awg_preflight$' "${call_log}")" \
        "fresh calls _awg_preflight"
    _assert_eq "1" \
        "$(grep -c "^prefetch|${tmp_dir}/inv1|${tmp_dir}/init1.json|99999$" \
            "${call_log}")" "fresh calls ws_prefetch_tunnel_api with extra pid"
    _assert_eq "1" \
        "$(grep -c "^select_node|US|0|${tmp_dir}/inv1$" "${call_log}")" \
        "fresh calls ws_select_node"
    _assert_eq "1" \
        "$(grep -c "^resolve_awg|preset-1|${tmp_dir}/next_awg.json$" \
            "${call_log}")" "fresh calls ws_resolve_awg_preset"

    # 3b) Reuse inv_dir + pre_init + already-readable awg_json skips prefetch.
    : >"${call_log}"
    printf '{"pre":true}\n' >"${tmp_dir}/pre_init.json"
    # shellcheck disable=SC2034
    declare -A req2=(
        [session_hash]="sess"
        [pub_key]="pub"
        [device_id]="dev1"
        [location]="CA"
        [require_p2p]="1"
        [ws_port]="443"
        [state_dir]="${tmp_dir}/state"
        [tmp_dir]="${tmp_dir}"
        [node_out]="${tmp_dir}/node2.json"
        [init_out]="${tmp_dir}/init2.json"
        [awg_json]="${req1[awg_json]}"
        [inv_dir]="${tmp_dir}/inv1"
        [reuse_inv]="1"
        [pre_init]="${tmp_dir}/pre_init.json"
    )
    ws_provision_fetch_tunnel req2
    _assert_eq "0" "$(grep -c '^awg_preflight$' "${call_log}")" \
        "reuse skips _awg_preflight when awg_json readable"
    _assert_eq "0" "$(grep -c '^prefetch|' "${call_log}")" \
        "reuse skips ws_prefetch_tunnel_api"
    _assert_eq "0" "$(grep -c '^wg_init|' "${call_log}")" \
        "reuse with pre_init skips ws_wg_init"
    _assert_eq '{"pre":true}' "$(<"${tmp_dir}/init2.json")" \
        "reuse copies pre_init to init_out"
    _assert_eq "1" \
        "$(grep -c "^select_node|CA|1|${tmp_dir}/inv1$" "${call_log}")" \
        "reuse calls ws_select_node with inv_dir"
)

# === Test 4: Shared P2P collision & delta wg-p2p reconciliation helpers ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/reconciler.sh
    source "${REPO_ROOT}/lib/reconciler.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    cfg_dir="${tmp_dir}/cfg"
    state_dir="${tmp_dir}/state"
    create_directory "${cfg_dir}" "${state_dir}"
    printf 'dummykey\n' >"${cfg_dir}/wg_p2p.key"
    peers_f="${tmp_dir}/peers.json"
    printf '{"p2p_port":51888,"peers":[]}\n' >"${peers_f}"

    ops_log="${tmp_dir}/ops.log"
    _run_ip() {
        local IFS=' '
        printf 'ip|%s\n' "$*" >>"${ops_log}"
        if [[ "$1" == "-4" && "$2" == "route" ]]; then
            return 0
        fi
        return 0
    }

    # 4a) _reconcile_check_p2p_collision: non-overlapping passes, no link del.
    : >"${ops_log}"
    _reconcile_check_p2p_collision "198.19.240.0/24" "100.64.0.0/16"
    _assert_eq "0" "$(grep -c 'ip|link del wg-p2p' "${ops_log}")" \
        "no collision does not delete wg-p2p"

    # 4b) _reconcile_check_p2p_collision: overlapping deletes wg-p2p.
    : >"${ops_log}"
    rc=0
    _reconcile_check_p2p_collision "198.19.240.0/24" "198.19.0.0/16" \
        2>/dev/null || rc=$?
    _assert_eq "1" "${rc}" "collision returns 1"
    _assert_eq "1" "$(grep -c '^ip|link del wg-p2p$' "${ops_log}")" \
        "collision deletes wg-p2p fail-closed"

    # 4c) _reconcile_delta_sync_wg_p2p: missing wg-p2p sets reinit=1.
    export P2P_ASSIGNED_IP="198.19.240.2"
    _wg_link_exists() { return 1; }
    reinit_flag=0
    declare -a sync_q=()
    _reconcile_delta_sync_wg_p2p "direct_wan" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 0 reinit_flag
    _assert_eq "1" "${reinit_flag}" "missing wg-p2p sets reinit=1"
    _assert_eq "0" "${#sync_q[@]}" "missing wg-p2p does not queue sync"

    # 4d) _reconcile_delta_sync_wg_p2p across all three modes when link up.
    _wg_link_exists() { return 0; }
    p2p_ensure_direct_port() { printf '51999\n'; }
    wg_compute_direct_wan_mtu() { printf '1380\n'; }
    wg_compute_inner_mtu() {
        printf 'inner_mtu|%s|%s\n' "$1" "${2:-}" >>"${ops_log}"
        if [[ "$1" == "ws-p2p" ]]; then
            printf '1300\n'
        else
            printf '1340\n'
        fi
    }
    _wg_get_iface_mtu() { printf -v "$3" '%s' "1400"; }
    wg_apply_peers() {
        printf 'apply_peers|%s|%s\n' "$1" "$3" >>"${ops_log}"
    }
    dns_apply() { printf 'dns_apply|%s\n' "$1" >>"${ops_log}"; }

    # direct_wan
    : >"${ops_log}"
    sync_q=()
    _reconcile_delta_sync_wg_p2p "direct_wan" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 1 reinit_flag
    _assert_eq "0" "${reinit_flag}" "direct_wan reinit=0"
    _assert_eq "1" "$(grep -c '^apply_peers|wg-p2p|51999$' "${ops_log}")" \
        "direct_wan applies peers with direct port"
    _assert_eq "1" "$(grep -c '^ip|link set wg-p2p mtu 1380$' "${ops_log}")" \
        "direct_wan updates wg-p2p mtu"
    _assert_eq "1" "$(grep -c '^dns_apply|wg-p2p$' "${ops_log}")" \
        "direct_wan applies split-dns"
    _assert_eq "4" "${#sync_q[@]}" "direct_wan queues deferred p2p sync"
    _assert_eq "1" "${sync_q[3]}" "direct_wan preserves force_ep=1"

    # ws_p2p_only
    : >"${ops_log}"
    sync_q=()
    _reconcile_delta_sync_wg_p2p "ws_p2p_only" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 0 reinit_flag
    _assert_eq "0" "${reinit_flag}" "ws_p2p_only reinit=0"
    _assert_eq "1" "$(grep -c '^apply_peers|wg-p2p|51888$' "${ops_log}")" \
        "ws_p2p_only applies peers with peer port"
    _assert_eq "1" "$(grep -c '^inner_mtu|ws-p2p|ns_p2p$' "${ops_log}")" \
        "ws_p2p_only computes inner mtu from ws-p2p"
    _assert_eq "1" "$(grep -c '^ip|link set wg-p2p mtu 1300$' "${ops_log}")" \
        "ws_p2p_only updates wg-p2p mtu"
    _assert_eq "1" "$(grep -c '^dns_apply|wg-p2p$' "${ops_log}")" \
        "ws_p2p_only applies split-dns"
    _assert_eq "4" "${#sync_q[@]}" "ws_p2p_only queues deferred p2p sync"

    # full_tunnel (WS_P2P_ENABLED=0 -> inner mtu from ws-inet, no dns_apply)
    export WS_P2P_ENABLED=0
    : >"${ops_log}"
    sync_q=()
    _reconcile_delta_sync_wg_p2p "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 0 reinit_flag
    _assert_eq "0" "${reinit_flag}" "full_tunnel reinit=0"
    _assert_eq "1" "$(grep -c '^inner_mtu|ws-inet|$' "${ops_log}")" \
        "full_tunnel (WS_P2P_ENABLED=0) computes inner mtu from ws-inet"
    _assert_eq "1" "$(grep -c '^ip|link set wg-p2p mtu 1340$' "${ops_log}")" \
        "full_tunnel updates wg-p2p mtu"
    _assert_eq "0" "$(grep -c '^dns_apply|' "${ops_log}")" \
        "full_tunnel leaves dns_apply to caller"
    _assert_eq "4" "${#sync_q[@]}" "full_tunnel queues deferred p2p sync"
)

# === Test 5: Diagnostics (mode wording, handshake wrapper, strict lint) ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/reconciler.sh
    source "${REPO_ROOT}/lib/reconciler.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    err_f="${tmp_dir}/err.txt"

    # 5a) ws_provision_fetch_tunnel forwards optional login_cmd key.
    fwd_log="${tmp_dir}/fwd.log"
    ws_prefetch_tunnel_api() {
        printf 'prefetch|%s\n' "${10:-}" >>"${fwd_log}"
        create_directory "$2"
        printf '{"init":1}\n' >"$5"
    }
    ws_select_node() {
        printf 'select|%s\n' "${8:-}" >>"${fwd_log}"
        printf '{}\n' >"$6"
    }
    export WS_PROTOCOL="wireguard"
    # shellcheck disable=SC2034
    declare -A fwd_req=(
        [session_hash]="sess"
        [pub_key]="pub"
        [device_id]="dev1"
        [location]="US"
        [require_p2p]="1"
        [ws_port]="443"
        [state_dir]="${tmp_dir}/st"
        [tmp_dir]="${tmp_dir}"
        [node_out]="${tmp_dir}/n.json"
        [init_out]="${tmp_dir}/i.json"
        [inv_dir]="${tmp_dir}/inv"
        [reuse_inv]="0"
        [login_cmd]="gcm app login demo"
    )
    ws_provision_fetch_tunnel fwd_req
    _assert_eq "1" "$(grep -c '^prefetch|gcm app login demo$' "${fwd_log}")" \
        "ws_provision_fetch_tunnel forwards login_cmd to prefetch"
    _assert_eq "1" "$(grep -c '^select|gcm app login demo$' "${fwd_log}")" \
        "ws_provision_fetch_tunnel forwards login_cmd to select_node"

    # 5b) _reconcile_inet_only_impl reports actual gcm_runtime_mode.
    cfg_dir="${tmp_dir}/cfg"
    create_directory "${cfg_dir}"
    export GCM_CONFIG_DIR="${cfg_dir}"
    export GCM_STATE_DIR="${tmp_dir}/st"

    printf 'WS_INET_ENABLED=0\nWS_P2P_ENABLED=0\nP2P_DIRECT_WAN=1\n' \
        >"${cfg_dir}/config.env"
    if (_reconcile_inet_only_impl) 2>"${err_f}"; then
        printf 'FAIL: expected _reconcile_inet_only_impl to fail\n' >&2
        exit 1
    fi
    err_txt="$(<"${err_f}")"
    if [[ "${err_txt}" != *"direct_wan"* ||
        "${err_txt}" == *"P2P-only mode"* ]]; then
        printf 'FAIL [direct_wan mode]: %s\n' "${err_txt}" >&2
        exit 1
    fi

    printf 'WS_INET_ENABLED=0\nWS_P2P_ENABLED=1\n' >"${cfg_dir}/config.env"
    if (_reconcile_inet_only_impl) 2>"${err_f}"; then
        printf 'FAIL: expected _reconcile_inet_only_impl to fail\n' >&2
        exit 1
    fi
    err_txt="$(<"${err_f}")"
    if [[ "${err_txt}" != *"ws_p2p_only"* ]]; then
        printf 'FAIL [ws_p2p_only mode]: %s\n' "${err_txt}" >&2
        exit 1
    fi

    # 5c) wg_wait_handshake_or_die includes wait duration, context, and hints.
    wg_wait_handshake() { return 1; }
    if (wg_wait_handshake_or_die "ws-p2p" 12 "ns_p2p" "peer" "wireguard" \
        "ws-p2p handshake") 2>"${err_f}"; then
        printf 'FAIL: expected wg_wait_handshake_or_die to fail\n' >&2
        exit 1
    fi
    err_txt="$(<"${err_f}")"
    if [[ "${err_txt}" != *"12s"* ||
        "${err_txt}" != *"ws-p2p handshake"* ||
        "${err_txt}" != *"HANDSHAKE_WAIT_SEC"* ]]; then
        printf 'FAIL [ws-p2p timeout]: %s\n' "${err_txt}" >&2
        exit 1
    fi

    # 5d) tests/lint.sh --require-tools prints ERROR without SKIP prefix.
    mini_bin="${tmp_dir}/mini_bin"
    create_directory "${mini_bin}"
    for cmd in bash env find realpath sort; do
        cmd_p="$(command -v "${cmd}" 2>/dev/null || true)"
        if [[ -n "${cmd_p}" ]]; then
            ln -s "${cmd_p}" "${mini_bin}/${cmd}"
        fi
    done
    py_exe="$(python3 -c 'import sys; print(sys.executable)')"
    ln -s "${py_exe}" "${mini_bin}/python3"

    rc=0
    out_lint="$(PATH="${mini_bin}" "${REPO_ROOT}/tests/lint.sh" \
        --require-tools 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" "lint --require-tools fails without shellcheck"
    if [[ "${out_lint}" != *"ERROR: shellcheck is not installed"* ||
        "${out_lint}" == *"ERROR: SKIP:"* ]]; then
        printf 'FAIL [lint missing shellcheck]: %s\n' "${out_lint}" >&2
        exit 1
    fi

    cat >"${mini_bin}/shellcheck" <<'SH'
#!/usr/bin/env bash
exit 0
SH
    chmod 0755 "${mini_bin}/shellcheck"
    rc=0
    out_lint="$(PATH="${mini_bin}" "${REPO_ROOT}/tests/lint.sh" \
        --require-tools 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" "lint --require-tools fails without shfmt"
    if [[ "${out_lint}" != *"ERROR: shfmt is not installed"* ||
        "${out_lint}" == *"ERROR: SKIP:"* ]]; then
        printf 'FAIL [lint missing shfmt]: %s\n' "${out_lint}" >&2
        exit 1
    fi

    out_skip="$(PATH="${mini_bin}" "${REPO_ROOT}/tests/lint.sh" 2>&1)"
    if [[ "${out_skip}" != *"SKIP: shfmt is not installed"* ]]; then
        printf 'FAIL [lint non-strict skip]: %s\n' "${out_skip}" >&2
        exit 1
    fi
)

# === Test 6: Nameref maps, jq_read_kv_map, and non-clobbering config loads ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/ws_provision.sh
    source "${REPO_ROOT}/lib/ws_provision.sh"
    # shellcheck source=../lib/wg_recover.sh
    source "${REPO_ROOT}/lib/wg_recover.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir

    # 6a) jq_read_kv_map decodes multiline values and rejects malformed/NUL.
    declare -A kv_ok=()
    jq_read_kv_map kv_ok '.' \
        <<<$'{"a":"line1\\nline2","b":42,"c":false,"d":""}'
    _assert_eq $'line1\nline2' "${kv_ok[a]}" "jq_read_kv_map multiline value"
    _assert_eq "42" "${kv_ok[b]}" "jq_read_kv_map numeric value"
    _assert_eq "false" "${kv_ok[c]}" "jq_read_kv_map boolean value"
    _assert_eq "" "${kv_ok[d]}" "jq_read_kv_map empty string value"

    # shellcheck disable=SC2034
    declare -A kv_bad=()
    if jq_read_kv_map kv_bad '.' <<<'not-json' 2>/dev/null; then
        printf 'FAIL: jq_read_kv_map should reject malformed JSON\n' >&2
        exit 1
    fi
    if jq_read_kv_map kv_bad '.' <<<'[]' 2>/dev/null; then
        printf 'FAIL: jq_read_kv_map should reject non-object JSON\n' >&2
        exit 1
    fi
    if jq_read_kv_map kv_bad '.' <<<'{"x":"a\u0000b"}' 2>/dev/null; then
        printf 'FAIL: jq_read_kv_map should reject NUL in value\n' >&2
        exit 1
    fi

    # 6b) config_load_app & config_load_auth into maps do not clobber globals.
    app_dir="${tmp_dir}/cfg/apps/demo"
    create_directory "${app_dir}"
    printf 'APP_SLOT=9\nWS_LOCATION=DE\nWS_PORT=1194\nAPP_ALLOW_P2P=1\n' \
        >"${app_dir}/config.env"
    printf 'SESSION_AUTH_HASH=12345678:1:abcdef0123456789\n' \
        >"${app_dir}/auth.env"
    printf 'DEVICE_ID_INET=dev-app\nWS_IS_PREMIUM=1\n' >>"${app_dir}/auth.env"

    SESSION_AUTH_HASH="orig-sess"
    DEVICE_ID_INET="orig-dev"
    WS_IS_PREMIUM="0"
    APP_SLOT="1"
    WS_LOCATION="US"
    WS_PORT="443"
    APP_ALLOW_P2P="0"

    declare -A auth_m=()
    config_load_auth "${app_dir}" auth_m
    _assert_eq "12345678:1:abcdef0123456789" "${auth_m[SESSION_AUTH_HASH]}" \
        "config_load_auth map session"
    _assert_eq "dev-app" "${auth_m[DEVICE_ID_INET]}" \
        "config_load_auth map device_id"
    _assert_eq "1" "${auth_m[WS_IS_PREMIUM]}" \
        "config_load_auth map is_premium"
    _assert_eq "orig-sess" "${SESSION_AUTH_HASH}" \
        "config_load_auth map preserves global session"
    _assert_eq "orig-dev" "${DEVICE_ID_INET}" \
        "config_load_auth map preserves global device_id"
    _assert_eq "0" "${WS_IS_PREMIUM}" \
        "config_load_auth map preserves global is_premium"

    declare -A app_m=()
    config_load_app "${app_dir}/config.env" app_m
    _assert_eq "9" "${app_m[APP_SLOT]}" "config_load_app map slot"
    _assert_eq "DE" "${app_m[WS_LOCATION]}" "config_load_app map location"
    _assert_eq "1194" "${app_m[WS_PORT]}" "config_load_app map port"
    _assert_eq "1" "${app_m[APP_ALLOW_P2P]}" "config_load_app map allow_p2p"
    _assert_eq "1" "${APP_SLOT}" "config_load_app map preserves global slot"
    _assert_eq "US" "${WS_LOCATION}" \
        "config_load_app map preserves global location"
    _assert_eq "443" "${WS_PORT}" "config_load_app map preserves global port"
    _assert_eq "0" "${APP_ALLOW_P2P}" \
        "config_load_app map preserves global allow_p2p"

    # 6c) _configure_ws_inet_dev and _configure_ws_p2p_dev emit zero stdout.
    config_set_defaults
    _apply_outer_wg_link() { return 0; }
    _wg_link_exists() { return 1; }
    _run_ip() { return 0; }
    _run_wg() { return 0; }
    _ns_ip() { return 0; }
    nsenter() { return 0; }
    wg_compute_outer_mtu() { printf '1420\n'; }
    cfg_t="${tmp_dir}/t_cfg"
    create_directory "${cfg_t}"
    create_directory() {
        [[ "${1:-}" == "/run/netns" ]] && return 0
        mkdir -p -- "$@"
    }
    node_f="${tmp_dir}/node.json"
    init_f="${tmp_dir}/init.json"
    pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    printf '%s\n' "${pub}" >"${cfg_t}/wg_inet.pub"
    printf '{"endpoint_ip":"198.51.100.10","port":443,"wg_pubkey":"%s",' \
        "${pub}" >"${node_f}"
    printf '"srv_ipv6":0,"hostname":"us1.example","location":"US",' \
        >>"${node_f}"
    printf '"city":"NY"}\n' >>"${node_f}"
    printf '{"data":{"config":{"HashedCIDR":["100.64.0.0/10"],' >"${init_f}"
    printf '"DNS":"10.255.255.1","PresharedKey":"%s"}}}\n' \
        "${pub}" >>"${init_f}"

    declare -A inet_res=()
    out_file="${tmp_dir}/inet.stdout"
    _configure_ws_inet_dev inet_res "${cfg_t}" "${node_f}" "${init_f}" \
        >"${out_file}"
    _assert_eq "" "$(<"${out_file}")" "_configure_ws_inet_dev emits zero stdout"
    _assert_eq "198.51.100.10" "${inet_res[ep_ip]}" "inet_res ep_ip"
    _assert_eq "443" "${inet_res[ep_port]}" "inet_res ep_port"
    _assert_eq "10.255.255.1" "${inet_res[dns]}" "inet_res dns"
    _assert_eq "1420" "${inet_res[outer_mtu]}" "inet_res outer_mtu"

    declare -A p2p_res=()
    out_file="${tmp_dir}/p2p.stdout"
    _configure_ws_p2p_dev p2p_res "${cfg_t}" "${node_f}" "${init_f}" \
        >"${out_file}"
    _assert_eq "" "$(<"${out_file}")" "_configure_ws_p2p_dev emits zero stdout"
    _assert_eq "198.51.100.10" "${p2p_res[ep_ip]}" "p2p_res ep_ip"
    _assert_eq "443" "${p2p_res[ep_port]}" "p2p_res ep_port"
    if [[ "${p2p_res[ip_v4]}" != 100.*/32 ]]; then
        printf 'FAIL [p2p_res ip_v4]: %s\n' "${p2p_res[ip_v4]}" >&2
        exit 1
    fi

    # 6d) _recover_begin uses nameref request map and outputs api_ips via ref.
    _wg_link_kind() { printf 'wireguard\n'; }
    fw_cached_api_ips() { printf '198.51.100.1\n198.51.100.2\n'; }
    rules_suspend_catchall() { return 0; }
    dns_revert() { return 0; }
    fw_apply_ruleset() { return 0; }
    fw_flush_api_ips() { return 0; }
    # shellcheck disable=SC2034
    declare -A rec_req=(
        [has_wgp2p]="1"
        [prev_dns]="10.255.255.1"
        [prev_ep]="198.51.100.9"
        [prev_key]="test-key"
        [prev_mtu]="1420"
        [prev_port]="443"
        [prev_v4]="100.64.1.2/32"
        [prev_wgp2p]="198.19.240.1/24"
    )
    declare -a api_ips_out=()
    _recover_begin api_ips_out "${tmp_dir}/st" rec_req
    _assert_eq "2" "${#api_ips_out[@]}" \
        "_recover_begin populates api_ips_out array"
    _assert_eq "198.51.100.1" "${api_ips_out[0]}" \
        "_recover_begin first api_ip"
    _assert_eq "198.51.100.9" "${_GCM_RECOVER_CTX[prev_ep]}" \
        "_recover_begin stores prev_ep in context"
    _assert_eq "1" "${_GCM_RECOVER_CTX[has_wgp2p]}" \
        "_recover_begin stores has_wgp2p in context"
    _recover_end
)

# === Test 7: _reconcile_delta_p2p_and_apps, _reconcile_persist_state, ===
# ===         and unified _p2p_sync_endpoint ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/reconciler.sh
    source "${REPO_ROOT}/lib/reconciler.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    cfg_dir="${tmp_dir}/cfg"
    state_dir="${tmp_dir}/state"
    apps_dir="${tmp_dir}/apps"
    create_directory "${cfg_dir}" "${state_dir}" "${apps_dir}"
    export GCM_APPS_RUN_DIR="${apps_dir}"
    printf '{"name":"demo"}\n' >"${apps_dir}/demo.json"

    trace_log="${tmp_dir}/trace.log"
    find_peers_json() { printf '%s/peers.json\n' "${tmp_dir}"; }
    config_load_p2p() { printf 'load_p2p|%s\n' "$1" >>"${trace_log}"; }
    _mock_reinit=0
    _reconcile_delta_sync_wg_p2p() {
        printf 'sync_wg|%s|%s\n' "$1" "$6" >>"${trace_log}"
        printf -v "$7" '%s' "${_mock_reinit}"
    }
    _reconcile_init_p2p_only() {
        printf 'init_p2p_only|%s\n' "$1" >>"${trace_log}"
    }
    _reconcile_init_impl() {
        printf 'init_impl\n' >>"${trace_log}"
    }
    fw_sync_dns_guard() { printf 'dns_guard|%s\n' "$1" >>"${trace_log}"; }
    dns_apply() {
        printf 'dns_apply|%s|%s|%s\n' "$1" "$2" "$3" >>"${trace_log}"
    }
    _app_reconcile_active() {
        printf 'app_reconcile|%s\n' "${1:-}" >>"${trace_log}"
    }
    _app_sync_root_nft() { printf 'app_nft|%s\n' "$1" >>"${trace_log}"; }

    # 7a) direct_wan normal + reinit
    : >"${trace_log}"
    _mock_reinit=0
    _reconcile_delta_p2p_and_apps "direct_wan" "${cfg_dir}" "${state_dir}" \
        "r_apps" "p_sync" 1
    _assert_eq "1" "$(grep -c '^sync_wg|direct_wan|1$' "${trace_log}")" \
        "delta tail direct_wan syncs wg-p2p"
    _assert_eq "1" "$(grep -c '^app_reconcile|r_apps$' "${trace_log}")" \
        "delta tail direct_wan reconciles apps"
    _assert_eq "0" "$(grep -c '^dns_guard|' "${trace_log}")" \
        "delta tail direct_wan skips dns_guard"

    : >"${trace_log}"
    _mock_reinit=1
    _reconcile_delta_p2p_and_apps "ws_p2p_only" "${cfg_dir}" "${state_dir}" \
        "r_apps" "p_sync" 0
    _assert_eq "1" "$(grep -c "^init_p2p_only|${cfg_dir}$" "${trace_log}")" \
        "delta tail ws_p2p_only reinit calls _reconcile_init_p2p_only"
    _assert_eq "0" "$(grep -c '^app_reconcile|' "${trace_log}")" \
        "delta tail stops on reinit"

    # 7b) full_tunnel normal + reinit
    : >"${trace_log}"
    _mock_reinit=0
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "r_apps" "p_sync" 0 1 "10.255.255.2"
    _assert_eq "1" "$(grep -c '^dns_guard|1$' "${trace_log}")" \
        "delta tail full_tunnel syncs dns_guard"
    _assert_eq "1" "$(grep -c '^dns_apply|ws-inet|10.255.255.2|1$' \
        "${trace_log}")" "delta tail full_tunnel applies dns"
    _assert_eq "1" "$(grep -c "^app_nft|${cfg_dir}$" "${trace_log}")" \
        "delta tail full_tunnel syncs root app nft"

    : >"${trace_log}"
    _mock_reinit=1
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "r_apps" "p_sync" 0 0 "10.255.255.1"
    _assert_eq "1" "$(grep -c '^init_impl$' "${trace_log}")" \
        "delta tail full_tunnel reinit calls _reconcile_init_impl"

    # 7c) _reconcile_persist_state writes/removes awg_active.json & tunnels.json
    export WS_PROTOCOL="amneziawg"
    awg_src="${tmp_dir}/awg.json"
    printf '{"preset":"P1","jc":3,"jmin":40,"jmax":70,"s4":32}\n' >"${awg_src}"
    node_f="${tmp_dir}/node.json"
    printf '{"host":"us-nyc-1.windscribe.com"}\n' >"${node_f}"
    # shellcheck disable=SC2034
    declare -A inet_dev_t=(
        [cidr_v4]="100.64.0.0/16"
        [dns]="10.255.255.1"
        [effective_v6]="0"
        [ep_ip]="198.51.100.1"
        [ep_port]="443"
        [ip_v4]="100.64.0.2/32"
        [ip_v6]=""
        [outer_mtu]="1388"
        [peer_key]="k1"
    )
    inet_json="$(_build_ws_inet_json "${node_f}" inet_dev_t)"
    _reconcile_persist_state "${state_dir}" "full_tunnel" "hash123" \
        "${awg_src}" "${inet_json}" "null" "198.51.100.5" "198.51.100.6"
    _assert_eq "1" \
        "$([[ -r "${state_dir}/awg_active.json" ]] && echo 1 || echo 0)" \
        "persist_state writes awg_active.json"
    t_json="$(tunnels_state_read "${state_dir}")"
    _assert_eq "full_tunnel|amneziawg|hash123|us-nyc-1.windscribe.com|2" \
        "$(jq -r '[.p2p_mode, .protocol, .config_hash, .ws_inet.host,
            (.api_ips | length | tostring)] | join("|")' <<<"${t_json}")" \
        "persist_state writes full_tunnel tunnels.json schema"

    export WS_PROTOCOL="wireguard"
    _reconcile_persist_state "${state_dir}" "direct_wan" "hash456" \
        "" "null" "null"
    _assert_eq "0" \
        "$([[ -e "${state_dir}/awg_active.json" ]] && echo 1 || echo 0)" \
        "persist_state removes stale awg_active.json when awg_json empty"
    t_json="$(tunnels_state_read "${state_dir}")"
    _assert_eq "direct_wan|null|null|null" \
        "$(jq -r '[.p2p_mode, (.awg | tostring), (.ws_inet | tostring),
            (.ws_p2p | tostring)] | join("|")' <<<"${t_json}")" \
        "persist_state writes direct_wan tunnels.json schema"

    # 7d) Unified _p2p_sync_endpoint across direct_wan and epf
    export GCM_DRY_RUN=0
    printf 'secret\n' >"${cfg_dir}/control.secret"
    printf 'token\n' >"${cfg_dir}/p2p.token"
    config_load_p2p() {
        # shellcheck disable=SC2034
        CONTROL_URL="https://ctrl.example"
        # shellcheck disable=SC2034
        P2P_DEVICE_ID="dev-1"
    }
    _wg_link_exists() { return 0; }
    p2p_ensure_direct_port() { printf '51820\n'; }
    gcm_runtime_mode() { printf 'direct_wan\n'; }
    pub_calls=0
    p2p_publish_endpoint() {
        pub_calls=$((pub_calls + 1))
        if [[ "$4" == "direct" ]]; then
            printf -v "$5" '%s' "203.0.113.9"
        fi
        return 0
    }
    _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "" 0
    _assert_eq "1" "${pub_calls}" "direct_wan publishes when cache empty"
    _assert_eq "203.0.113.9:51820" "$(<"${state_dir}/p2p_endpoint")" \
        "direct_wan writes ep_cache"
    _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "" 0
    _assert_eq "1" "${pub_calls}" "direct_wan skips publish on cache hit"

    gcm_runtime_mode() { printf 'ws_p2p_only\n'; }
    peers_f="${tmp_dir}/epf_peers.json"
    printf '{"p2p_port":0}\n' >"${peers_f}"
    _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 0
    _assert_eq "0" \
        "$([[ -e "${state_dir}/p2p_endpoint" ]] && echo 1 || echo 0)" \
        "epf port=0 clears ep_cache"

    # 7e) _reconcile_state_load & _reconcile_state_parse_json (NUL-delimited)
    declare -A st_map=()
    st_json='{"schema_version":1,"p2p_mode":"full_tunnel",'
    st_json+='"config_hash":"h|1","awg":{"s4":16},'
    st_json+='"ws_inet":{"ipv4":"100.64.0.2/32","ipv6":"","dns":"",'
    st_json+='"endpoint_ip":"198.51.100.1","port":443,"wg_pubkey":"pk|1",'
    st_json+='"mtu":1404},"ws_p2p":{"endpoint_ip":"198.51.100.2",'
    st_json+='"hashed_v4":"100.65.0.0/16"}}'
    tunnels_state_write "${state_dir}" "${st_json}"
    _reconcile_state_load st_map "${state_dir}"
    _assert_eq "full_tunnel" "${st_map[p2p_mode]}" "state_load p2p_mode"
    _assert_eq "h|1" "${st_map[config_hash]}" "state_load preserves pipe char"
    _assert_eq "pk|1" "${st_map[ws_inet_wg_pubkey]}" \
        "state_load pubkey preserves pipe char"
    _assert_eq "10.255.255.1" "${st_map[ws_inet_dns]}" \
        "state_load defaults empty dns"
    _assert_eq "16" "${st_map[awg_s4]}" "state_load awg_s4"
    _assert_eq "16" "${st_map[ws_p2p_awg_s4]}" \
        "state_load ws_p2p_awg_s4 falls back to awg.s4"
    _assert_eq "198.51.100.2" "${st_map[ws_p2p_endpoint_ip]}" \
        "state_load ws_p2p_endpoint_ip"
    if _reconcile_state_parse_json st_map ""; then
        printf 'FAIL: empty json must fail _reconcile_state_parse_json\n' >&2
        exit 1
    fi

    # 7f) Shared _reconcile_protocol_drifted predicate
    if _reconcile_protocol_drifted "wireguard" "wireguard" "abc" "abc"; then
        printf 'FAIL: matching wireguard/hash must not drift\n' >&2
        exit 1
    fi
    if ! _reconcile_protocol_drifted "" "wireguard" "abc" "abc"; then
        printf 'FAIL: empty kind must drift\n' >&2
        exit 1
    fi
    if ! _reconcile_protocol_drifted "wireguard" "amneziawg" "abc" "abc"; then
        printf 'FAIL: protocol mismatch must drift\n' >&2
        exit 1
    fi
    if ! _reconcile_protocol_drifted "amneziawg" "amneziawg" "abc" "def"; then
        printf 'FAIL: hash mismatch must drift\n' >&2
        exit 1
    fi
    if ! _reconcile_protocol_drifted "amneziawg" "amneziawg" "" "def"; then
        printf 'FAIL: empty prev_hash with amneziawg must drift\n' >&2
        exit 1
    fi
    if _reconcile_protocol_drifted "wireguard" "wireguard" "" "def"; then
        printf 'FAIL: empty prev_hash with wireguard must not drift\n' >&2
        exit 1
    fi
)

# === Test 8: Non-fatal warnings on failed systemctl starts ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/reconciler.sh
    source "${REPO_ROOT}/lib/reconciler.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    cfg_dir="${tmp_dir}/cfg"
    state_dir="${tmp_dir}/state"
    create_directory "${cfg_dir}" "${state_dir}"
    printf 'tok\n' >"${cfg_dir}/p2p.token"

    sc_log="${tmp_dir}/systemctl.log"
    err_f="${tmp_dir}/err.log"

    # 8a) gcm_cmd_connect warns when reconcile units fail to start, preserves
    # systemctl stderr, returns 0, and still starts gcm-sync.service.
    export GCM_CONFIG_DIR="${cfg_dir}"
    export GCM_DRY_RUN=0
    require_root() { return 0; }
    systemctl() {
        local IFS=' '
        printf '%s\n' "$*" >>"${sc_log}"
        local want="start gcm-reconcile.path gcm-reconcile-watchdog.timer"
        if [[ "$*" == "${want}" ]]; then
            printf 'mock-reconcile-start-error\n' >&2
            return 1
        fi
        return 0
    }

    : >"${sc_log}"
    rc=0
    gcm_cmd_connect >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq "0" "${rc}" "gcm_cmd_connect returns 0 on reconcile start error"
    err_txt="$(<"${err_f}")"
    [[ "${err_txt}" == *"WARNING:"* &&
        "${err_txt}" == *"gcm-reconcile.path"* &&
        "${err_txt}" == *"gcm-reconcile-watchdog.timer"* &&
        "${err_txt}" == *"systemctl status"* ]] || {
        printf 'FAIL [gcm_cmd_connect warning]: %s\n' "${err_txt}" >&2
        exit 1
    }
    [[ "${err_txt}" == *"mock-reconcile-start-error"* ]] || {
        printf 'FAIL [gcm_cmd_connect stderr]: %s\n' "${err_txt}" >&2
        exit 1
    }
    _assert_eq "1" "$(grep -cFx "start gcm-sync.service" "${sc_log}")" \
        "gcm_cmd_connect still starts gcm-sync.service after warning"

    # 8b) _reconcile_delta_full_tunnel warns when gcm-tunnel.service fails to
    # queue, preserves systemctl stderr, returns 0, and skips _reconcile_init.
    _wg_link_exists() { return 1; }
    _reconcile_init_impl() {
        printf 'init_called\n' >>"${sc_log}"
    }
    systemctl() {
        local IFS=' '
        printf '%s\n' "$*" >>"${sc_log}"
        if [[ "$1" == "is-failed" ]]; then
            return 0
        fi
        if [[ "$*" == "start --no-block gcm-tunnel.service" ]]; then
            printf 'mock-tunnel-start-error\n' >&2
            return 1
        fi
        return 0
    }

    : >"${sc_log}"
    rc=0
    INVOCATION_ID="test-inv" _reconcile_delta_full_tunnel "${cfg_dir}" \
        "${state_dir}" "wireguard" "hash1" "reinit" "sync" 0 \
        >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq "0" "${rc}" \
        "_reconcile_delta_full_tunnel returns 0 on start error"
    err_txt="$(<"${err_f}")"
    [[ "${err_txt}" == *"WARNING:"* &&
        "${err_txt}" == *"gcm-tunnel.service"* &&
        "${err_txt}" == *"systemctl status gcm-tunnel.service"* ]] || {
        printf 'FAIL [delta full_tunnel warning]: %s\n' "${err_txt}" >&2
        exit 1
    }
    [[ "${err_txt}" == *"mock-tunnel-start-error"* ]] || {
        printf 'FAIL [delta full_tunnel stderr]: %s\n' "${err_txt}" >&2
        exit 1
    }
    _assert_eq "0" "$(grep -cFx "init_called" "${sc_log}")" \
        "_reconcile_delta_full_tunnel does not fall through to init"
)

printf 'PASS: ws_provision and reconciler helper unit tests verified.\n'
