#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools jq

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
    _assert_eq "1" "${_GCM_P2P_PROTO_LOADED:-}" \
        "p2p_api.sh sources p2p_proto.sh"
    _assert_eq "" "${_GCM_P2P_SYNC_LOADED:-}" \
        "p2p_api.sh must not source p2p_sync.sh"
    _assert_eq "" "${_GCM_P2P_ENDPOINT_LOADED:-}" \
        "p2p_api.sh must not source p2p_endpoint.sh"
    _assert_eq "" "${_GCM_WG_LINK_LOADED:-}" \
        "p2p_api.sh must not source wg_link.sh"
    _assert_eq "" "${_GCM_WINDSCRIBE_API_LOADED:-}" \
        "p2p_api.sh must not source windscribe_api.sh"
    _assert_eq "" "${_GCM_P2P_LIFECYCLE_LOADED:-}" \
        "p2p_api.sh must not source p2p_lifecycle.sh"
    _assert_eq "" "${_GCM_RECONCILER_LOADED:-}" \
        "p2p_api.sh must not source reconciler.sh"
    _assert_eq "" "${_GCM_RECONCILE_STATE_LOADED:-}" \
        "p2p_api.sh must not source reconcile_state.sh"
    for fn in p2p_is_valid_unicast_ipv4 p2p_ensure_direct_port \
        p2p_post_json p2p_publish_endpoint; do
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
    _assert_eq "1" "${_GCM_P2P_PROTO_LOADED:-}" \
        "p2p_endpoint.sh sources p2p_proto.sh"
    _assert_eq "" "${_GCM_P2P_SYNC_LOADED:-}" \
        "p2p_endpoint.sh must not source p2p_sync.sh"
    _assert_eq "" "${_GCM_P2P_LIFECYCLE_LOADED:-}" \
        "p2p_endpoint.sh must not source p2p_lifecycle.sh"
    _assert_eq "" "${_GCM_RECONCILER_LOADED:-}" \
        "p2p_endpoint.sh must not source reconciler.sh"
    _assert_eq "" "${_GCM_RECONCILE_STATE_LOADED:-}" \
        "p2p_endpoint.sh must not source reconcile_state.sh"
    for fn in _p2p_sync_endpoint p2p_ensure_direct_port \
        p2p_is_valid_unicast_ipv4 p2p_publish_endpoint; do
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
    _assert_eq "1" "${_GCM_P2P_PROTO_LOADED:-}" \
        "p2p_lifecycle.sh sources p2p_proto.sh"
    _assert_eq "" "${_GCM_P2P_SYNC_LOADED:-}" \
        "p2p_lifecycle.sh must not source p2p_sync.sh"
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
    if ! declare -F reconcile_state_load >/dev/null 2>&1; then
        printf 'FAIL: reconcile_state.sh must define reconcile_state_load\n' \
            >&2
        exit 1
    fi
)

# shellcheck disable=SC2034
tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
mock_state="" call_log=""
test_init_sandbox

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
    run_ip() {
        if [[ "$1" == "route" && "$2" == "get" ]]; then
            printf '198.51.100.10 dev eth0 mtu %s\n' "${_mock_wan_mtu}"
            return 0
        fi
        return 0
    }

    pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    psk="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
    peer="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="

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

    awg_preflight() { printf 'awg_preflight\n' >>"${call_log}"; }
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
        "fresh calls awg_preflight"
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
        "reuse skips awg_preflight when awg_json readable"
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
    wg_p2p_live_ips="198.19.240.2/32"
    run_ip() {
        local IFS=' '
        if [[ "${1:-}" == "-o" && "${2:-}" == "-4" && "${3:-}" == "addr" &&
            "${4:-}" == "show" && "${5:-}" == "dev" &&
            "${6:-}" == "wg-p2p" ]]; then
            local _ip_line=""
            while IFS= read -r _ip_line; do
                [[ -n "${_ip_line}" ]] || continue
                printf '3: wg-p2p    inet %s scope global wg-p2p\\\n' \
                    "${_ip_line}"
            done <<<"${wg_p2p_live_ips}"
            return 0
        fi
        printf 'ip|%s\n' "$*" >>"${ops_log}"
        if [[ "$1" == "-4" && "$2" == "route" ]]; then
            return 0
        fi
        return 0
    }

    # 4a) reconcile_check_p2p_collision: non-overlapping passes, no link del.
    : >"${ops_log}"
    reconcile_check_p2p_collision "198.19.240.0/24" "100.64.0.0/16"
    _assert_eq "0" "$(grep -c 'ip|link del wg-p2p' "${ops_log}")" \
        "no collision does not delete wg-p2p"

    # 4b) reconcile_check_p2p_collision: overlapping deletes wg-p2p.
    : >"${ops_log}"
    rc=0
    reconcile_check_p2p_collision "198.19.240.0/24" "198.19.0.0/16" \
        2>/dev/null || rc=$?
    _assert_eq "1" "${rc}" "collision returns 1"
    _assert_eq "1" "$(grep -c '^ip|link del wg-p2p$' "${ops_log}")" \
        "collision deletes wg-p2p fail-closed"

    # 4c) reconcile_delta_sync_wg_p2p: missing wg-p2p sets reinit=1.
    export P2P_ASSIGNED_IP="198.19.240.2"
    wg_link_exists() { return 1; }
    reinit_flag=0
    declare -a sync_q=()
    reconcile_delta_sync_wg_p2p "direct_wan" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 0 reinit_flag
    _assert_eq "1" "${reinit_flag}" "missing wg-p2p sets reinit=1"
    _assert_eq "0" "${#sync_q[@]}" "missing wg-p2p does not queue sync"

    # 4d) reconcile_delta_sync_wg_p2p across all three modes when link up
    #     and live IPv4 matches P2P_ASSIGNED_IP/32 (zero addr/route mutations).
    wg_link_exists() { return 0; }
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
    wg_get_iface_mtu() { printf -v "$3" '%s' "1400"; }
    wg_apply_peers() {
        printf 'apply_peers|%s|%s\n' "$1" "$3" >>"${ops_log}"
    }
    dns_apply() { printf 'dns_apply|%s\n' "$1" >>"${ops_log}"; }

    # direct_wan
    : >"${ops_log}"
    sync_q=()
    ip_changed=0
    reconcile_delta_sync_wg_p2p "direct_wan" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 1 reinit_flag ip_changed
    _assert_eq "0" "${reinit_flag}" "direct_wan reinit=0"
    _assert_eq "0" "${ip_changed}" "direct_wan unchanged IP ip_changed=0"
    _assert_eq "0" "$(grep -c '^ip|-4 addr ' "${ops_log}")" \
        "direct_wan unchanged IP skips ip addr"
    _assert_eq "0" "$(grep -c '^ip|-4 route ' "${ops_log}")" \
        "direct_wan unchanged IP skips ip route"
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
    ip_changed=0
    reconcile_delta_sync_wg_p2p "ws_p2p_only" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 0 reinit_flag ip_changed
    _assert_eq "0" "${reinit_flag}" "ws_p2p_only reinit=0"
    _assert_eq "0" "${ip_changed}" "ws_p2p_only unchanged IP ip_changed=0"
    _assert_eq "0" "$(grep -c '^ip|-4 addr ' "${ops_log}")" \
        "ws_p2p_only unchanged IP skips ip addr"
    _assert_eq "0" "$(grep -c '^ip|-4 route ' "${ops_log}")" \
        "ws_p2p_only unchanged IP skips ip route"
    _assert_eq "1" "$(grep -c '^apply_peers|wg-p2p|51888$' "${ops_log}")" \
        "ws_p2p_only applies peers with peer port"
    _assert_eq "1" "$(grep -c '^inner_mtu|ws-p2p|ns_p2p$' "${ops_log}")" \
        "ws_p2p_only computes inner mtu from ws-p2p"
    _assert_eq "1" "$(grep -c '^ip|link set wg-p2p mtu 1300$' "${ops_log}")" \
        "ws_p2p_only updates wg-p2p mtu"
    _assert_eq "1" "$(grep -c '^dns_apply|wg-p2p$' "${ops_log}")" \
        "ws_p2p_only applies split-dns"
    _assert_eq "4" "${#sync_q[@]}" "ws_p2p_only queues deferred p2p sync"
    _assert_eq "0" "${sync_q[3]}" "ws_p2p_only unchanged IP keeps force_ep=0"

    # full_tunnel (WS_P2P_ENABLED=0 -> inner mtu from ws-inet, no dns_apply)
    export WS_P2P_ENABLED=0
    : >"${ops_log}"
    sync_q=()
    ip_changed=0
    reconcile_delta_sync_wg_p2p "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 0 reinit_flag ip_changed
    _assert_eq "0" "${reinit_flag}" "full_tunnel reinit=0"
    _assert_eq "0" "${ip_changed}" "full_tunnel unchanged IP ip_changed=0"
    _assert_eq "0" "$(grep -c '^ip|-4 addr ' "${ops_log}")" \
        "full_tunnel unchanged IP skips ip addr"
    _assert_eq "0" "$(grep -c '^ip|-4 route ' "${ops_log}")" \
        "full_tunnel unchanged IP skips ip route"
    _assert_eq "1" "$(grep -c '^inner_mtu|ws-inet|$' "${ops_log}")" \
        "full_tunnel (WS_P2P_ENABLED=0) computes inner mtu from ws-inet"
    _assert_eq "1" "$(grep -c '^ip|link set wg-p2p mtu 1340$' "${ops_log}")" \
        "full_tunnel updates wg-p2p mtu"
    _assert_eq "0" "$(grep -c '^dns_apply|' "${ops_log}")" \
        "full_tunnel leaves dns_apply to caller"
    _assert_eq "4" "${#sync_q[@]}" "full_tunnel queues deferred p2p sync"
    _assert_eq "0" "${sync_q[3]}" "full_tunnel unchanged IP keeps force_ep=0"

    # 4e) P2P_ASSIGNED_IP drift across direct_wan, ws_p2p_only, and full_tunnel
    export P2P_SUBNET="198.19.240.0/24"
    export TABLE_P2P="51802"
    export P2P_ASSIGNED_IP="198.19.240.25"
    for mode in direct_wan ws_p2p_only full_tunnel; do
        wg_p2p_live_ips="198.19.240.10/32"
        : >"${ops_log}"
        sync_q=()
        ip_changed=0
        reconcile_delta_sync_wg_p2p "${mode}" "${cfg_dir}" "${state_dir}" \
            "${peers_f}" sync_q 0 reinit_flag ip_changed
        _assert_eq "0" "${reinit_flag}" "${mode} IP drift reinit=0"
        _assert_eq "1" "${ip_changed}" "${mode} IP drift sets ip_changed=1"
        _assert_eq "1" "$(grep -c '^ip|-4 addr flush dev wg-p2p$' \
            "${ops_log}")" "${mode} IP drift flushes wg-p2p addr"
        _assert_eq "1" "$(grep -c \
            '^ip|-4 addr add 198\.19\.240\.25/32 dev wg-p2p$' "${ops_log}")" \
            "${mode} IP drift adds new wg-p2p addr"
        _assert_eq "1" "$(grep -c '^ip|link set wg-p2p up$' "${ops_log}")" \
            "${mode} IP drift brings wg-p2p up"
        _assert_eq "1" "$(grep -c \
            '^ip|-4 route replace 198\.19\.240\.0/24 dev wg-p2p table 51802$' \
            "${ops_log}")" "${mode} IP drift replaces P2P_SUBNET route"
        _assert_eq "1" "${sync_q[3]}" "${mode} IP drift forces endpoint sync"
    done

    # Duplicate/extra live IPv4 address on wg-p2p also triggers in-place flush.
    wg_p2p_live_ips=$'198.19.240.10/32\n198.19.240.25/32'
    : >"${ops_log}"
    sync_q=()
    ip_changed=0
    reconcile_delta_sync_wg_p2p "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" sync_q 0 reinit_flag ip_changed
    _assert_eq "1" "${ip_changed}" "multi-IP drift sets ip_changed=1"
    _assert_eq "1" "$(grep -c '^ip|-4 addr flush dev wg-p2p$' "${ops_log}")" \
        "multi-IP drift flushes wg-p2p"

    # 4f) _reconcile_delta_p2p_and_apps full_tunnel: fw_sync_wg_raw_pre when
    #     ws_inet_v4 is present, and reconcile_init_impl fallback when missing
    #     on IP drift (preserving ws-inet anti-spoofing rules).
    printf 'P2P_ASSIGNED_IP=198.19.240.25\n' >"${cfg_dir}/p2p.env"
    find_peers_json() { printf '%s\n' "${peers_f}"; }
    fw_sync_dns_guard() { printf 'dns_guard|%s\n' "$1" >>"${ops_log}"; }
    fw_sync_wg_raw_pre() {
        printf 'wg_raw_pre|%s|%s|%s\n' "$1" "$2" "$3" >>"${ops_log}"
    }
    reconcile_init_impl() {
        printf 'init_impl|%s\n' "${1:-}" >>"${ops_log}"
    }

    wg_p2p_live_ips="198.19.240.10/32"
    : >"${ops_log}"
    sync_q=()
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "" sync_q 0 1 "10.255.255.1" "100.64.0.2/32" "fd00::2/128"
    _assert_eq "0" "$(grep -c '^init_impl|' "${ops_log}")" \
        "full_tunnel IP drift with ws_inet_v4 avoids full reinit"
    _assert_eq "1" "$(grep -c \
        '^wg_raw_pre|100\.64\.0\.2/32|fd00::2/128|198\.19\.240\.25/32$' \
        "${ops_log}")" \
        "full_tunnel IP drift updates wg_raw_pre with ws_inet and new wg_p2p"
    _assert_eq "1" "${sync_q[3]}" \
        "full_tunnel IP drift forces deferred p2p endpoint sync"

    # Missing ws_inet_v4 + IP drift -> falls back to reconcile_init_impl.
    wg_p2p_live_ips="198.19.240.10/32"
    : >"${ops_log}"
    sync_q=()
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "" sync_q 0 0 "10.255.255.1" "" ""
    _assert_eq "1" "$(grep -c '^init_impl|sync_q$' "${ops_log}")" \
        "missing ws_inet_v4 on IP drift falls back to reconcile_init_impl"
    _assert_eq "0" "$(grep -c '^wg_raw_pre|' "${ops_log}")" \
        "missing ws_inet_v4 on IP drift skips fw_sync_wg_raw_pre"

    # Missing ws_inet_v4 + unchanged IP -> skips fw_sync_wg_raw_pre & reinit.
    wg_p2p_live_ips="198.19.240.25/32"
    : >"${ops_log}"
    sync_q=()
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "" sync_q 0 0 "10.255.255.1" "" ""
    _assert_eq "0" "$(grep -c '^init_impl|' "${ops_log}")" \
        "missing ws_inet_v4 with unchanged IP avoids reinit"
    _assert_eq "0" "$(grep -c '^wg_raw_pre|' "${ops_log}")" \
        "missing ws_inet_v4 with unchanged IP skips fw_sync_wg_raw_pre"
)

# === Test 4g: fw_sync_wg_raw_pre fingerprint caching & ruleset parity ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"

    gcm_init_traps
    config_set_defaults
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    export GCM_RUN_DIR="${tmp_dir}/run"
    export GCM_DRY_RUN=0
    export GCM_FORCE_REFRESH=0
    create_directory "${GCM_RUN_DIR}"

    nft_log="${tmp_dir}/nft.log"
    nft_body="${tmp_dir}/nft.body"
    nft_table_present=1
    run_nft() {
        if [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
            ((nft_table_present == 1))
            return $?
        fi
        if [[ "${1:-}" == "-f" && "${2:-}" == "-" ]]; then
            cat >"${nft_body}"
            printf 'nft_apply\n' >>"${nft_log}"
            return 0
        fi
        printf 'nft|%s\n' "$*" >>"${nft_log}"
        return 0
    }

    # First sync writes wg_raw_pre rules and caches fingerprint.
    : >"${nft_log}"
    fw_sync_wg_raw_pre "100.64.0.2/32" "fd00::2/128" "198.19.240.10/32"
    _assert_eq "1" "$(grep -c '^nft_apply$' "${nft_log}")" \
        "fw_sync_wg_raw_pre applies on cold fingerprint"
    body="$(<"${nft_body}")"
    _assert_contains "${body}" "flush chain inet gcm wg_raw_pre" \
        "fw_sync_wg_raw_pre flushes wg_raw_pre chain"
    _assert_contains "${body}" \
        'iifname != "ws-inet" ip daddr 100.64.0.2/32' \
        "fw_sync_wg_raw_pre emits ws-inet IPv4 rule"
    _assert_contains "${body}" \
        'iifname != "ws-inet" ip6 daddr fd00::2/128' \
        "fw_sync_wg_raw_pre emits ws-inet IPv6 rule"
    _assert_contains "${body}" \
        'iifname != "wg-p2p" ip daddr 198.19.240.10/32' \
        "fw_sync_wg_raw_pre emits wg-p2p IPv4 rule"

    # Second call with identical inputs hits fingerprint cache (zero nft).
    : >"${nft_log}"
    fw_sync_wg_raw_pre "100.64.0.2/32" "fd00::2/128" "198.19.240.10/32"
    _assert_eq "0" "$(grep -c '^nft_apply$' "${nft_log}")" \
        "fw_sync_wg_raw_pre skips nft on matching fingerprint"

    # Changed wg_p2p_v4 invalidates cache and emits updated rule.
    : >"${nft_log}"
    fw_sync_wg_raw_pre "100.64.0.2/32" "fd00::2/128" "198.19.240.25/32"
    _assert_eq "1" "$(grep -c '^nft_apply$' "${nft_log}")" \
        "fw_sync_wg_raw_pre reapplies when wg_p2p_v4 changes"
    body="$(<"${nft_body}")"
    _assert_contains "${body}" \
        'iifname != "wg-p2p" ip daddr 198.19.240.25/32' \
        "fw_sync_wg_raw_pre emits updated wg-p2p IPv4 rule"

    # GCM_FORCE_REFRESH=1 bypasses cache.
    : >"${nft_log}"
    GCM_FORCE_REFRESH=1 \
        fw_sync_wg_raw_pre "100.64.0.2/32" "fd00::2/128" "198.19.240.25/32"
    _assert_eq "1" "$(grep -c '^nft_apply$' "${nft_log}")" \
        "GCM_FORCE_REFRESH=1 bypasses wg_raw_pre fingerprint"

    # fw_apply_ruleset clears wg_raw_pre fingerprint alongside dns_guard.
    [[ -f "${GCM_RUN_DIR}/fp_wg_raw_pre" ]] || {
        printf 'FAIL: expected fp_wg_raw_pre before fw_apply_ruleset\n' >&2
        exit 1
    }
    find_peers_json() { return 1; }
    fw_apply_ruleset "100.64.0.2/32" "fd00::2/128" "198.19.240.25/32" 443
    [[ ! -e "${GCM_RUN_DIR}/fp_wg_raw_pre" ]] || {
        printf 'FAIL: fw_apply_ruleset did not clear fp_wg_raw_pre\n' >&2
        exit 1
    }

    # Invalid CIDR is rejected fail-closed.
    rc=0
    (
        fw_sync_wg_raw_pre "not-a-cidr" "" "198.19.240.25/32"
    ) >/dev/null 2>&1 &
    wait "$!" || rc=$?
    _assert_eq "1" "$((rc != 0 ? 1 : 0))" \
        "fw_sync_wg_raw_pre rejects invalid CIDR"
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

    # 8b) reconcile_delta_impl warns when gcm-tunnel.service fails to queue
    # on failed state, preserves systemctl stderr, returns 0, and skips init.
    export GCM_STATE_DIR="${state_dir}"
    _reconcile_delta_full_tunnel() {
        printf 'dispatch_full_tunnel\n' >>"${sc_log}"
    }
    reconcile_init_impl() {
        printf 'init_called\n' >>"${sc_log}"
    }
    systemctl() {
        local IFS=' '
        printf '%s\n' "$*" >>"${sc_log}"
        if [[ "$1" == "show" ]]; then
            printf 'failed\n'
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
    INVOCATION_ID="test-inv" reconcile_delta_impl "reinit" "sync" \
        >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq "0" "${rc}" \
        "reconcile_delta_impl returns 0 on failed-recovery start error"
    err_txt="$(<"${err_f}")"
    [[ "${err_txt}" == *"WARNING:"* &&
        "${err_txt}" == *"gcm-tunnel.service"* &&
        "${err_txt}" == *"systemctl status gcm-tunnel.service"* ]] || {
        printf 'FAIL [delta failed warning]: %s\n' "${err_txt}" >&2
        exit 1
    }
    [[ "${err_txt}" == *"mock-tunnel-start-error"* ]] || {
        printf 'FAIL [delta failed stderr]: %s\n' "${err_txt}" >&2
        exit 1
    }
    _assert_eq "0" "$(grep -cFx "dispatch_full_tunnel" "${sc_log}")" \
        "reconcile_delta_impl does not dispatch on failed state"
    _assert_eq "0" "$(grep -cFx "init_called" "${sc_log}")" \
        "reconcile_delta_impl does not fall through to init"

    # 8c) gcm_cmd_disconnect stops watchdog and resume units alongside timer
    # and sync before disabling gcm-tunnel.service.
    systemctl() {
        local IFS=' '
        printf '%s\n' "$*" >>"${sc_log}"
        return 0
    }
    : >"${sc_log}"
    gcm_cmd_disconnect >/dev/null 2>&1
    want_stop="stop gcm-reconcile-watchdog.timer gcm-watchdog.service"
    want_stop+=" gcm-resume.service gcm-sync.service"
    _assert_eq "1" "$(grep -cFx "${want_stop}" "${sc_log}")" \
        "gcm_cmd_disconnect stops timer, watchdog, resume, and sync"
    _assert_eq "1" "$(
        grep -cFx "disable --now gcm-tunnel.service" "${sc_log}"
    )" "gcm_cmd_disconnect disables and stops gcm-tunnel.service"
    _assert_eq "1" "$(
        grep -cFx "stop gcm-boot-killswitch.service" "${sc_log}"
    )" "gcm_cmd_disconnect stops gcm-boot-killswitch.service"
)

# === Test 9: Centralized systemd state gate in reconcile_delta_impl ===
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

    export GCM_CONFIG_DIR="${cfg_dir}"
    export GCM_STATE_DIR="${state_dir}"
    export GCM_DRY_RUN=0

    sc_log="${tmp_dir}/sc.log"
    ops_log="${tmp_dir}/ops.log"
    out_f="${tmp_dir}/out.log"
    err_f="${tmp_dir}/err.log"
    mock_state="active"

    systemctl() {
        local IFS=' '
        printf '%s\n' "$*" >>"${sc_log}"
        if [[ "$1" == "show" ]]; then
            printf '%s\n' "${mock_state}"
            return 0
        fi
        return 0
    }
    _reconcile_delta_full_tunnel() {
        printf 'dispatch:full_tunnel\n' >>"${ops_log}"
    }
    _reconcile_delta_ws_p2p_only() {
        printf 'dispatch:ws_p2p_only\n' >>"${ops_log}"
    }
    _reconcile_delta_direct_wan() {
        printf 'dispatch:direct_wan\n' >>"${ops_log}"
    }

    for mode in full_tunnel ws_p2p_only direct_wan; do
        case "${mode}" in
        full_tunnel)
            cat >"${cfg_dir}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
P2P_DIRECT_WAN=0
EOF
            ;;
        ws_p2p_only)
            cat >"${cfg_dir}/config.env" <<'EOF'
WS_INET_ENABLED=0
WS_P2P_ENABLED=1
P2P_DIRECT_WAN=0
EOF
            ;;
        direct_wan)
            cat >"${cfg_dir}/config.env" <<'EOF'
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
P2P_DIRECT_WAN=1
EOF
            ;;
        esac

        # active -> dispatches to mode handler without queuing start
        mock_state="active"
        : >"${sc_log}"
        : >"${ops_log}"
        INVOCATION_ID="test-inv" reconcile_delta_impl "reinit" "sync" \
            >"${out_f}" 2>"${err_f}"
        _assert_eq "1" "$(
            grep -cFx \
                "show --property=ActiveState --value gcm-tunnel.service" \
                "${sc_log}"
        )" "${mode} active queries ActiveState"
        _assert_eq "0" "$(
            grep -cFx "start --no-block gcm-tunnel.service" "${sc_log}"
        )" "${mode} active does not queue tunnel start"
        _assert_eq "1" "$(
            grep -cFx "dispatch:${mode}" "${ops_log}"
        )" "${mode} active dispatches delta handler"

        # failed -> queues non-blocking start, skips dispatch, returns 0
        mock_state="failed"
        : >"${sc_log}"
        : >"${ops_log}"
        rc=0
        INVOCATION_ID="test-inv" reconcile_delta_impl "reinit" "sync" \
            >"${out_f}" 2>"${err_f}" || rc=$?
        _assert_eq "0" "${rc}" "${mode} failed returns 0"
        _assert_eq "1" "$(
            grep -cFx "start --no-block gcm-tunnel.service" "${sc_log}"
        )" "${mode} failed queues non-blocking tunnel start"
        _assert_eq "0" "$(grep -c '^dispatch:' "${ops_log}")" \
            "${mode} failed skips delta dispatch"

        # deactivating, inactive, activating -> skip with info log, return 0
        for st in deactivating inactive activating; do
            mock_state="${st}"
            : >"${sc_log}"
            : >"${ops_log}"
            rc=0
            INVOCATION_ID="test-inv" reconcile_delta_impl "reinit" "sync" \
                >"${out_f}" 2>"${err_f}" || rc=$?
            _assert_eq "0" "${rc}" "${mode} ${st} returns 0"
            _assert_eq "0" "$(
                grep -cFx "start --no-block gcm-tunnel.service" "${sc_log}"
            )" "${mode} ${st} does not queue tunnel start"
            _assert_eq "0" "$(grep -c '^dispatch:' "${ops_log}")" \
                "${mode} ${st} skips delta dispatch"
            out_txt="$(<"${out_f}")"
            [[ "${out_txt}" == *"Skipping delta reconcile:"* &&
                "${out_txt}" == *"${st}"* ]] || {
                printf 'FAIL [%s %s info log]: %s\n' \
                    "${mode}" "${st}" "${out_txt}" >&2
                exit 1
            }
        done

        # foreground mode (INVOCATION_ID unset) -> bypasses gate completely
        mock_state="inactive"
        : >"${sc_log}"
        : >"${ops_log}"
        (
            unset INVOCATION_ID
            reconcile_delta_impl "reinit" "sync" >"${out_f}" 2>"${err_f}"
        )
        _assert_eq "0" "$(grep -c '^show ' "${sc_log}")" \
            "${mode} foreground bypasses systemctl show"
        _assert_eq "1" "$(
            grep -cFx "dispatch:${mode}" "${ops_log}"
        )" "${mode} foreground dispatches delta handler"
    done
)

# === Test 11: reconcile_teardown_ws_links & _reconcile_preserve_p2p ===
(
    # shellcheck source=../lib/reconcile_init.sh
    source "${REPO_ROOT}/lib/reconcile_init.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    ops_log="${tmp_dir}/ops.log"

    dns_revert() { printf 'dns_revert|%s\n' "$1" >>"${ops_log}"; }
    run_ip() {
        local IFS=' '
        printf 'ip|%s\n' "$*" >>"${ops_log}"
    }
    ns_ip() {
        local IFS=' '
        printf 'ns_ip|%s\n' "$*" >>"${ops_log}"
    }

    : >"${ops_log}"
    reconcile_teardown_ws_links 0
    _assert_eq "0" "$(grep -c '^dns_revert|' "${ops_log}")" \
        "teardown_ws_links 0 skips dns_revert"
    _assert_eq "1" "$(grep -cFx "ip|link del ${GCM_IF_INET}" "${ops_log}")" \
        "teardown_ws_links deletes GCM_IF_INET"
    _assert_eq "1" \
        "$(grep -cFx "ns_ip|${GCM_P2P_NS} link del ${GCM_IF_WSP2P}" \
            "${ops_log}")" "teardown_ws_links deletes ns ws-p2p"
    _assert_eq "1" "$(grep -cFx "ip|netns del ${GCM_P2P_NS}" "${ops_log}")" \
        "teardown_ws_links deletes GCM_P2P_NS"

    : >"${ops_log}"
    reconcile_teardown_ws_links 1
    _assert_eq "1" "$(grep -cFx "dns_revert|${GCM_IF_INET}" "${ops_log}")" \
        "teardown_ws_links 1 reverts GCM_IF_INET DNS"

    # _reconcile_preserve_p2p_on_switch: WS_P2P_ENABLED=0 MTU update
    cfg_d="${tmp_dir}/cfg"
    create_directory "${cfg_d}"
    printf 'key\n' >"${cfg_d}/wg_p2p.key"
    P2P_SUBNET="198.19.240.0/24"
    P2P_ASSIGNED_IP="198.19.240.10"
    WS_P2P_ENABLED=0
    reconcile_check_p2p_collision() { return 0; }
    wg_link_exists() { [[ "$1" == "${GCM_IF_P2P}" ]]; }
    wg_compute_inner_mtu() { printf '1340\n'; }
    wg_get_iface_mtu() { printf -v "$3" '%s' "1300"; }

    : >"${ops_log}"
    has_p2p=0
    v4_p2p="198.19.240.10/32"
    _reconcile_preserve_p2p_on_switch has_p2p v4_p2p "${cfg_d}" \
        "100.64.0.0/16" ""
    _assert_eq "1" "${has_p2p}" "preserve_p2p keeps wg-p2p when no collision"
    _assert_eq "198.19.240.10/32" "${v4_p2p}" "preserve_p2p keeps v4"
    _assert_eq "1" \
        "$(grep -cFx "ip|link set ${GCM_IF_P2P} mtu 1340" "${ops_log}")" \
        "preserve_p2p updates inner MTU on switch"

    # Collision clears wg_p2p_v4 and sets has_wg_p2p=0.
    reconcile_check_p2p_collision() { return 1; }
    _reconcile_preserve_p2p_on_switch has_p2p v4_p2p "${cfg_d}" \
        "198.19.240.0/24" ""
    _assert_eq "0" "${has_p2p}" "preserve_p2p clears has_wg_p2p on collision"
    _assert_eq "" "${v4_p2p}" "preserve_p2p clears wg_p2p_v4 on collision"

    # WS_P2P_ENABLED=1 passes both inet and ws-p2p CIDRs.
    WS_P2P_ENABLED=1
    v4_p2p="198.19.240.10/32"
    reconcile_check_p2p_collision() {
        printf 'coll|%s|%s|%s\n' "$1" "$2" "$3" >>"${ops_log}"
        return 0
    }
    : >"${ops_log}"
    _reconcile_preserve_p2p_on_switch has_p2p v4_p2p "${cfg_d}" \
        "100.64.0.0/16" "100.65.0.0/16"
    _assert_eq "1" "${has_p2p}" "preserve_p2p WS_P2P_ENABLED=1 sets has_p2p"
    _assert_eq "1" \
        "$(grep -cFx "coll|198.19.240.0/24|100.64.0.0/16|100.65.0.0/16" \
            "${ops_log}")" "preserve_p2p checks both CIDRs"
)

# === Test 12: _configure_ws_p2p_dev clears namespaced transfer state ===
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
    t12_dir=""
    gcm_mktemp_dir t12_dir
    export GCM_RUN_DIR="${t12_dir}/run"
    export GCM_NETNS_RUN_DIR="${t12_dir}/netns"
    t12_cfg="${t12_dir}/cfg"
    create_directory "${GCM_RUN_DIR}" "${GCM_NETNS_RUN_DIR}" "${t12_cfg}"

    # shellcheck disable=SC2034
    MARK_P2P="0x51802"
    WS_PROTOCOL="wireguard"
    gcm_p2p_netns() { printf -v "$1" '%s' "${GCM_P2P_NS}"; }
    nsenter() { return 0; }
    ns_ip() { return 0; }
    run_ip() { return 0; }
    apply_outer_wg_link() { return 0; }
    ws_provision_parse_tunnel() {
        # shellcheck disable=SC2034
        local -n _out="$1"
        _out['psk']="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
        _out['peer_key']="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="
        _out['ep_ip']="198.51.100.10"
        _out['ep_port']="443"
        _out['ip_v4']="100.64.0.2/32"
        _out['outer_mtu']="1420"
    }

    ns_st="${GCM_RUN_DIR}/wg_transfer_${GCM_P2P_NS}_${GCM_IF_WSP2P}_p1.state"
    ns_base="${GCM_RUN_DIR}/wg_transfer_${GCM_P2P_NS}_${GCM_IF_WSP2P}.state"
    inet_st="${GCM_RUN_DIR}/wg_transfer_${GCM_IF_INET}_p1.state"
    other_st="${GCM_RUN_DIR}/wg_transfer_otherns_${GCM_IF_WSP2P}_p1.state"
    printf '1 2 3\n' >"${ns_st}"
    printf '1 2 3\n' >"${ns_base}"
    printf '1 2 3\n' >"${inet_st}"
    printf '1 2 3\n' >"${other_st}"

    # shellcheck disable=SC2034
    declare -A cwp_out=()
    _configure_ws_p2p_dev cwp_out "${t12_cfg}" "" "" ""

    [[ ! -e "${ns_st}" && ! -e "${ns_base}" ]] ||
        die "_configure_ws_p2p_dev did not clear namespaced ws-p2p state"
    [[ -e "${inet_st}" && -e "${other_st}" ]] ||
        die "_configure_ws_p2p_dev removed unrelated transfer state files"
)

printf 'PASS: ws_provision and reconciler helper unit tests verified.\n'
