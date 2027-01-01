#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

tmp_dir="" stub_bin="" cfg_dir="" state_dir="" mock_state="" call_log=""
test_init_sandbox

# === Group 1: _recover_restore_ws_inet early returns & atomic PSK ===
(
    # shellcheck source=../lib/wg_recover.sh
    source "${REPO_ROOT}/lib/wg_recover.sh"

    wg_link_exists() {
        printf 'wg_link_exists %s\n' "$1" >>"${call_log}"
        return 1
    }
    run_ip() {
        local IFS=' '
        printf 'run_ip %s\n' "$*" >>"${call_log}"
    }
    apply_outer_wg_link() {
        local IFS=' '
        printf 'apply_outer_wg_link %s\n' "$*" >>"${call_log}"
    }

    # Missing prev_key returns early with no side effects
    _reset_log
    _recover_reset_ctx
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.10"
    _GCM_RECOVER_CTX['prev_port']="443"
    _GCM_RECOVER_CTX['prev_psk']="psk-should-not-write"
    _recover_restore_ws_inet
    _assert_eq "" "$(<"${call_log}")" "missing prev_key skips restore"
    if [[ -e "${cfg_dir}/wg_inet.psk" ]]; then
        printf 'FAIL [missing prev_key]: unexpected wg_inet.psk\n' >&2
        exit 1
    fi

    # Missing prev_ep returns early
    _reset_log
    _recover_reset_ctx
    _GCM_RECOVER_CTX['prev_key']="peer-key-1"
    _GCM_RECOVER_CTX['prev_port']="443"
    _recover_restore_ws_inet
    _assert_eq "" "$(<"${call_log}")" "missing prev_ep skips restore"

    # Missing prev_port returns early
    _reset_log
    _recover_reset_ctx
    _GCM_RECOVER_CTX['prev_key']="peer-key-1"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.10"
    _recover_restore_ws_inet
    _assert_eq "" "$(<"${call_log}")" "missing prev_port skips restore"

    # Atomic wg_inet.psk write (0600) + early return when wg_inet.key missing
    _reset_log
    _recover_reset_ctx
    rm -f "${cfg_dir}/wg_inet.key" "${cfg_dir}/wg_inet.psk"
    _GCM_RECOVER_CTX['prev_key']="peer-key-1"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.10"
    _GCM_RECOVER_CTX['prev_port']="443"
    _GCM_RECOVER_CTX['prev_psk']="secret-psk-value"
    _recover_restore_ws_inet
    _assert_eq "secret-psk-value" "$(<"${cfg_dir}/wg_inet.psk")" \
        "prev_psk written atomically to wg_inet.psk"
    _assert_eq "600" "$(_mode_of "${cfg_dir}/wg_inet.psk")" \
        "wg_inet.psk has mode 0600"
    _assert_eq "" "$(<"${call_log}")" \
        "missing wg_inet.key returns early after writing psk"

    # Missing wg_inet.psk (when prev_psk empty) returns early
    _reset_log
    _recover_reset_ctx
    rm -f "${cfg_dir}/wg_inet.psk"
    printf 'priv-key-data\n' >"${cfg_dir}/wg_inet.key"
    chmod 0600 "${cfg_dir}/wg_inet.key"
    _GCM_RECOVER_CTX['prev_key']="peer-key-1"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.10"
    _GCM_RECOVER_CTX['prev_port']="443"
    _recover_restore_ws_inet
    _assert_eq "" "$(<"${call_log}")" \
        "missing wg_inet.psk returns early before link ops"
)

# === Group 2: _recover_restore_ws_inet link, peers, protocols, addr & MTU ===
(
    # shellcheck source=../lib/wg_recover.sh
    source "${REPO_ROOT}/lib/wg_recover.sh"
    MARK_INET="${GCM_FWMARK_INET_DEFAULT}"

    printf 'priv-key-data\n' >"${cfg_dir}/wg_inet.key"
    chmod 0600 "${cfg_dir}/wg_inet.key"

    MOCK_LINK_EXISTS=1
    MOCK_LIVE_KIND="wireguard"
    MOCK_LIVE_PEERS=""

    wg_link_exists() {
        ((MOCK_LINK_EXISTS == 1))
    }
    wg_link_kind() {
        printf '%s\n' "${MOCK_LIVE_KIND}"
    }
    run_ip() {
        local IFS=' '
        printf 'run_ip %s\n' "$*" >>"${call_log}"
    }
    run_wg() {
        if [[ "${1:-}" == "show" && "${3:-}" == "peers" ]]; then
            printf '%s\n' "${MOCK_LIVE_PEERS}"
            return 0
        fi
        local IFS=' '
        printf 'run_wg %s\n' "$*" >>"${call_log}"
    }
    run_wg_kind() {
        local IFS=' '
        printf 'run_wg_kind %s\n' "$*" >>"${call_log}"
    }
    apply_outer_wg_link() {
        local IFS='|'
        printf 'apply_outer_wg_link|%s\n' "$*" >>"${call_log}"
    }

    # 2a) Matching wireguard link: prunes stale peers, IPv4-only, default MTU
    _reset_log
    _recover_reset_ctx
    MOCK_LINK_EXISTS=1
    MOCK_LIVE_KIND="wireguard"
    MOCK_LIVE_PEERS=$'stale-peer-a\ntarget-peer-key\nstale-peer-b'
    _GCM_RECOVER_CTX['prev_key']="target-peer-key"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.20"
    _GCM_RECOVER_CTX['prev_port']="443"
    _GCM_RECOVER_CTX['prev_psk']="psk-v4-only"
    _GCM_RECOVER_CTX['prev_v4']="100.64.10.2/32"
    _GCM_RECOVER_CTX['prev_kind']="wireguard"
    _recover_restore_ws_inet
    expected_apply="apply_outer_wg_link|${GCM_IF_INET}|wireguard|${MARK_INET}"
    expected_apply+="|${cfg_dir}/wg_inet.key|${cfg_dir}/wg_inet.psk"
    expected_apply+="|target-peer-key|198.51.100.20|443|0.0.0.0/0|"
    expected_wg_v4="run_wg set ${GCM_IF_INET} peer stale-peer-a remove
run_wg set ${GCM_IF_INET} peer stale-peer-b remove
${expected_apply}
run_ip -4 addr flush dev ${GCM_IF_INET}
run_ip -6 addr flush dev ${GCM_IF_INET} scope global
run_ip -4 addr add 100.64.10.2/32 dev ${GCM_IF_INET}
run_ip link set ${GCM_IF_INET} mtu 1420 up"
    _assert_eq "${expected_wg_v4}" "$(<"${call_log}")" \
        "wireguard restore prunes stale peers, uses IPv4-only and MTU 1420"

    # 2b) Kind mismatch (amneziawg -> wireguard) + IPv6 + custom MTU
    _reset_log
    _recover_reset_ctx
    MOCK_LINK_EXISTS=1
    MOCK_LIVE_KIND="amneziawg"
    MOCK_LIVE_PEERS=""
    _GCM_RECOVER_CTX['prev_key']="target-peer-v6"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.21"
    _GCM_RECOVER_CTX['prev_port']="51820"
    _GCM_RECOVER_CTX['prev_psk']="psk-v6"
    _GCM_RECOVER_CTX['prev_v4']="100.64.10.3/32"
    _GCM_RECOVER_CTX['prev_v6']="fd00::3/128"
    _GCM_RECOVER_CTX['prev_mtu']="1360"
    _GCM_RECOVER_CTX['prev_kind']="wireguard"
    _recover_restore_ws_inet
    expected_apply="apply_outer_wg_link|${GCM_IF_INET}|wireguard|${MARK_INET}"
    expected_apply+="|${cfg_dir}/wg_inet.key|${cfg_dir}/wg_inet.psk"
    expected_apply+="|target-peer-v6|198.51.100.21|51820|0.0.0.0/0, ::/0|"
    expected_mismatch="run_ip link del ${GCM_IF_INET}
run_ip link add ${GCM_IF_INET} type wireguard
${expected_apply}
run_ip -4 addr flush dev ${GCM_IF_INET}
run_ip -6 addr flush dev ${GCM_IF_INET} scope global
run_ip -4 addr add 100.64.10.3/32 dev ${GCM_IF_INET}
run_ip -6 addr add fd00::3/128 dev ${GCM_IF_INET}
run_ip link set ${GCM_IF_INET} mtu 1360 up"
    _assert_eq "${expected_mismatch}" "$(<"${call_log}")" \
        "kind mismatch recreates link, restores IPv4/IPv6 and custom MTU"

    # 2c) Absent link + amneziawg preset restore (prev_awg_json)
    _reset_log
    _recover_reset_ctx
    MOCK_LINK_EXISTS=0
    awg_json="${tmp_dir}/saved_awg.json"
    printf '{"title":"Preset A"}\n' >"${awg_json}"
    _GCM_RECOVER_CTX['prev_key']="awg-peer-1"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.22"
    _GCM_RECOVER_CTX['prev_port']="443"
    _GCM_RECOVER_CTX['prev_psk']="psk-awg"
    _GCM_RECOVER_CTX['prev_v4']="100.64.10.4/32"
    _GCM_RECOVER_CTX['prev_kind']="amneziawg"
    _GCM_RECOVER_CTX['prev_awg_json']="${awg_json}"
    _recover_restore_ws_inet
    expected_apply="apply_outer_wg_link|${GCM_IF_INET}|amneziawg|${MARK_INET}"
    expected_apply+="|${cfg_dir}/wg_inet.key|${cfg_dir}/wg_inet.psk"
    expected_apply+="|awg-peer-1|198.51.100.22|443|0.0.0.0/0|${awg_json}"
    expected_awg_json="run_ip link add ${GCM_IF_INET} type amneziawg
${expected_apply}
run_ip -4 addr flush dev ${GCM_IF_INET}
run_ip -6 addr flush dev ${GCM_IF_INET} scope global
run_ip -4 addr add 100.64.10.4/32 dev ${GCM_IF_INET}
run_ip link set ${GCM_IF_INET} mtu 1420 up"
    _assert_eq "${expected_awg_json}" "$(<"${call_log}")" \
        "absent link creates amneziawg and restores from prev_awg_json"

    # 2d) Existing amneziawg link + awg setconf fallback (prev_awg_conf)
    _reset_log
    _recover_reset_ctx
    MOCK_LINK_EXISTS=1
    MOCK_LIVE_KIND="amneziawg"
    awg_conf="${tmp_dir}/saved_awg.conf"
    printf '[Interface]\nPrivateKey = dummy\n' >"${awg_conf}"
    st_inet="${GCM_RUN_DIR}/wg_transfer_${GCM_IF_INET}_awgpeer.state"
    st_p2p="${GCM_RUN_DIR}/wg_transfer_${GCM_IF_WSP2P}_peer.state"
    st_p2p_ns="${GCM_RUN_DIR}/wg_transfer_${GCM_P2P_NS}_${GCM_IF_WSP2P}_p.state"
    printf '1 2 3\n' >"${st_inet}"
    printf '1 2 3\n' >"${st_p2p}"
    printf '1 2 3\n' >"${st_p2p_ns}"
    _GCM_RECOVER_CTX['prev_key']="awg-peer-2"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.23"
    _GCM_RECOVER_CTX['prev_port']="443"
    _GCM_RECOVER_CTX['prev_psk']="psk-awg-conf"
    _GCM_RECOVER_CTX['prev_v4']="100.64.10.5/32"
    _GCM_RECOVER_CTX['prev_kind']="amneziawg"
    _GCM_RECOVER_CTX['prev_awg_conf']="${awg_conf}"
    _recover_restore_ws_inet
    expected_awg_conf="run_wg_kind amneziawg setconf ${GCM_IF_INET} ${awg_conf}
run_ip -4 addr flush dev ${GCM_IF_INET}
run_ip -6 addr flush dev ${GCM_IF_INET} scope global
run_ip -4 addr add 100.64.10.5/32 dev ${GCM_IF_INET}
run_ip link set ${GCM_IF_INET} mtu 1420 up"
    _assert_eq "${expected_awg_conf}" "$(<"${call_log}")" \
        "amneziawg setconf fallback skips recreate/prune and restores link"
    [[ ! -e "${st_inet}" ]] ||
        die "prev_awg_conf rollback did not clear ${GCM_IF_INET} transfer state"
    [[ -e "${st_p2p}" && -e "${st_p2p_ns}" ]] ||
        die "prev_awg_conf rollback removed unrelated transfer state files"
    rm -f "${st_p2p}" "${st_p2p_ns}"

    # 2e) amneziawg with missing preset and showconf logs error
    _reset_log
    _recover_reset_ctx
    MOCK_LINK_EXISTS=1
    MOCK_LIVE_KIND="amneziawg"
    err_f="${tmp_dir}/awg_missing.err"
    _GCM_RECOVER_CTX['prev_key']="awg-peer-3"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.24"
    _GCM_RECOVER_CTX['prev_port']="443"
    _GCM_RECOVER_CTX['prev_psk']="psk-awg-missing"
    _GCM_RECOVER_CTX['prev_v4']="100.64.10.6/32"
    _GCM_RECOVER_CTX['prev_kind']="amneziawg"
    _GCM_RECOVER_CTX['prev_awg_json']="${tmp_dir}/nonexistent.json"
    _GCM_RECOVER_CTX['prev_awg_conf']="${tmp_dir}/nonexistent.conf"
    _recover_restore_ws_inet 2>"${err_f}"
    _assert_contains "$(<"${err_f}")" \
        "Cannot restore ws-inet (amneziawg): no saved preset or showconf." \
        "amneziawg missing artifacts logs error"
    _assert_not_contains "$(<"${call_log}")" "apply_outer_wg_link" \
        "amneziawg missing artifacts skips apply_outer_wg_link"
    _assert_not_contains "$(<"${call_log}")" "run_wg_kind" \
        "amneziawg missing artifacts skips run_wg_kind"
    _assert_contains "$(<"${call_log}")" \
        "run_ip link set ${GCM_IF_INET} mtu 1420 up" \
        "amneziawg missing artifacts still brings link up"
)

# === Group 3: _recover_cleanup failed init, boot lock & active rollback ===
(
    stub_systemctl unit
    export PATH="${stub_bin}:${PATH}"

    # shellcheck source=../lib/wg_recover.sh
    source "${REPO_ROOT}/lib/wg_recover.sh"
    MARK_INET="${GCM_FWMARK_INET_DEFAULT}"

    fw_apply_boot_lock() {
        printf 'fw_apply_boot_lock\n' >>"${call_log}"
    }
    fw_flush_api_ips() {
        printf 'fw_flush_api_ips\n' >>"${call_log}"
    }
    teardown_system_impl() {
        printf 'teardown_system_impl\n' >>"${call_log}"
    }

    # 3a) Empty prev_v4 + teardown defined + boot-killswitch active + dry_run=0
    _reset_log
    _recover_reset_ctx
    : >"${mock_state}/active_gcm-boot-killswitch.service"
    export GCM_DRY_RUN=0
    export WS_CURL_RESOLVE="api.test:443:198.51.100.1"
    _GCM_RECOVER_CTX['active']=1
    _GCM_RECOVER_CTX['prev_v4']=""
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.9"
    _GCM_RECOVER_CTX['set_resolve']=1
    _recover_cleanup
    expected_fail_init="teardown_system_impl
systemctl is-active --quiet gcm-boot-killswitch.service
fw_apply_boot_lock
fw_flush_api_ips"
    _assert_eq "${expected_fail_init}" "$(<"${call_log}")" \
        "failed init runs teardown, re-arms boot lock, and flushes API IPs"
    _assert_eq "" "${WS_CURL_RESOLVE:-}" \
        "WS_CURL_RESOLVE unset when set_resolve=1"
    _assert_eq "0" "${_GCM_RECOVER_CTX[active]}" "ctx active reset"
    _assert_eq "0" "${_GCM_RECOVER_CTX[set_resolve]}" "ctx set_resolve reset"
    _assert_eq "" "${_GCM_RECOVER_CTX[prev_ep]}" "ctx prev_ep reset"
    _assert_eq "443" "${_GCM_RECOVER_CTX[api_port]}" "ctx api_port reset"

    # 3b) Empty prev_v4 + GCM_DRY_RUN=1 skips fw_apply_boot_lock
    _reset_log
    _recover_reset_ctx
    export GCM_DRY_RUN=1
    export WS_CURL_RESOLVE="keep.test:443:198.51.100.2"
    _GCM_RECOVER_CTX['active']=1
    _GCM_RECOVER_CTX['prev_v4']=""
    _GCM_RECOVER_CTX['set_resolve']=0
    _recover_cleanup
    expected_dry="teardown_system_impl
fw_flush_api_ips"
    _assert_eq "${expected_dry}" "$(<"${call_log}")" \
        "failed init in dry-run skips boot kill-switch re-arm"
    _assert_eq "keep.test:443:198.51.100.2" "${WS_CURL_RESOLVE:-}" \
        "WS_CURL_RESOLVE preserved when set_resolve=0"

    # 3c) Empty prev_v4 + boot-killswitch inactive skips fw_apply_boot_lock
    _reset_log
    _recover_reset_ctx
    rm -f "${mock_state}/active_gcm-boot-killswitch.service"
    export GCM_DRY_RUN=0
    _GCM_RECOVER_CTX['active']=1
    _GCM_RECOVER_CTX['prev_v4']=""
    _recover_cleanup
    expected_inactive="teardown_system_impl
systemctl is-active --quiet gcm-boot-killswitch.service
fw_flush_api_ips"
    _assert_eq "${expected_inactive}" "$(<"${call_log}")" \
        "inactive boot kill-switch skips fw_apply_boot_lock"

    # 3d) Empty prev_v4 without teardown_system_impl defined
    unset -f teardown_system_impl
    _reset_log
    _recover_reset_ctx
    : >"${mock_state}/active_gcm-boot-killswitch.service"
    export GCM_DRY_RUN=0
    _GCM_RECOVER_CTX['active']=1
    _GCM_RECOVER_CTX['prev_v4']=""
    _recover_cleanup
    expected_no_td="systemctl is-active --quiet gcm-boot-killswitch.service
fw_apply_boot_lock
fw_flush_api_ips"
    _assert_eq "${expected_no_td}" "$(<"${call_log}")" \
        "missing teardown_system_impl still re-arms boot lock and flushes IPs"

    # 3e) Non-empty prev_v4 executes real _recover_restore_ws_inet end-to-end
    printf 'priv-key-data\n' >"${cfg_dir}/wg_inet.key"
    chmod 0600 "${cfg_dir}/wg_inet.key"
    wg_link_exists() { return 1; }
    run_ip() {
        local IFS=' '
        printf 'run_ip %s\n' "$*" >>"${call_log}"
    }
    apply_outer_wg_link() {
        local IFS='|'
        printf 'apply_outer_wg_link|%s\n' "$*" >>"${call_log}"
    }
    fw_cached_api_ips() { printf '198.51.100.50\n'; }
    fw_apply_ruleset() {
        local IFS='|'
        printf 'fw_apply_ruleset|%s\n' "$*" >>"${call_log}"
    }
    rules_install() {
        local IFS=' '
        printf 'rules_install %s\n' "$*" >>"${call_log}"
    }
    find_peers_json() { printf '/tmp/peers.json\n'; }
    dns_apply() {
        local IFS='|'
        printf 'dns_apply|%s\n' "$*" >>"${call_log}"
    }

    _reset_log
    _recover_reset_ctx
    _GCM_RECOVER_CTX['active']=1
    _GCM_RECOVER_CTX['prev_v4']="100.64.20.2/32"
    _GCM_RECOVER_CTX['prev_v6']=""
    _GCM_RECOVER_CTX['prev_wgp2p']="198.19.240.1/24"
    _GCM_RECOVER_CTX['has_wgp2p']=1
    _GCM_RECOVER_CTX['has_v6']=0
    _GCM_RECOVER_CTX['api_port']=8443
    _GCM_RECOVER_CTX['prev_dns']="10.255.255.1"
    _GCM_RECOVER_CTX['prev_key']="e2e-peer-key"
    _GCM_RECOVER_CTX['prev_ep']="198.51.100.30"
    _GCM_RECOVER_CTX['prev_port']="443"
    _GCM_RECOVER_CTX['prev_psk']="e2e-psk"
    _GCM_RECOVER_CTX['prev_kind']="wireguard"
    _recover_cleanup
    expected_apply="apply_outer_wg_link|${GCM_IF_INET}|wireguard|${MARK_INET}"
    expected_apply+="|${cfg_dir}/wg_inet.key|${cfg_dir}/wg_inet.psk"
    expected_apply+="|e2e-peer-key|198.51.100.30|443|0.0.0.0/0|"
    expected_e2e="run_ip link add ${GCM_IF_INET} type wireguard
${expected_apply}
run_ip -4 addr flush dev ${GCM_IF_INET}
run_ip -6 addr flush dev ${GCM_IF_INET} scope global
run_ip -4 addr add 100.64.20.2/32 dev ${GCM_IF_INET}
run_ip link set ${GCM_IF_INET} mtu 1420 up
fw_apply_ruleset|100.64.20.2/32||198.19.240.1/24|8443|198.51.100.50
rules_install 1 0
dns_apply|${GCM_IF_INET}|10.255.255.1|0|/tmp/peers.json
fw_flush_api_ips"
    _assert_eq "${expected_e2e}" "$(<"${call_log}")" \
        "_recover_cleanup runs real _recover_restore_ws_inet and rollback"
)

# === Group 4: recover_begin & recover_end snapshots, DNS & WS_CURL_RESOLVE ===
(
    # shellcheck source=../lib/wg_recover.sh
    source "${REPO_ROOT}/lib/wg_recover.sh"

    MOCK_API_HOST="api.windscribe.com"
    MOCK_API_PORT="443"
    MOCK_LINK_KIND="amneziawg"
    MOCK_CACHED_IPS=""
    MOCK_RESOLVED_IPS=""
    MOCK_HAS_DNS_GUARD=1

    api_host_and_port() {
        printf '%s|%s\n' "${MOCK_API_HOST}" "${MOCK_API_PORT}"
    }
    wg_link_kind() {
        printf '%s\n' "${MOCK_LINK_KIND}"
    }
    fw_cached_api_ips() {
        if [[ -n "${MOCK_CACHED_IPS}" ]]; then
            printf '%s\n' "${MOCK_CACHED_IPS}"
        fi
    }
    fw_resolve_api_ips() {
        printf 'fw_resolve_api_ips %s\n' "$1" >>"${call_log}"
        if [[ -n "${MOCK_RESOLVED_IPS}" ]]; then
            printf '%s\n' "${MOCK_RESOLVED_IPS}"
        fi
    }
    run_nft() {
        local IFS=' '
        printf 'run_nft %s\n' "$*" >>"${call_log}"
        if [[ "${1:-}" == "list" && "${2:-}" == "chain" &&
            "${4:-}" == "dns_guard" ]]; then
            ((MOCK_HAS_DNS_GUARD == 1))
            return $?
        fi
        return 0
    }
    fw_temp_allow_boot_dns() {
        printf 'fw_temp_allow_boot_dns\n' >>"${call_log}"
    }
    rules_suspend_catchall() {
        printf 'rules_suspend_catchall\n' >>"${call_log}"
    }
    dns_revert() {
        printf 'dns_revert %s\n' "$1" >>"${call_log}"
    }
    fw_apply_ruleset() {
        local IFS='|'
        printf 'fw_apply_ruleset|%s\n' "$*" >>"${call_log}"
    }
    fw_flush_api_ips() {
        printf 'fw_flush_api_ips\n' >>"${call_log}"
    }

    # 4a) AmneziaWG snapshot from awg_active.json (0600) + cache-miss DNS
    #     fallback (hostname + dns_guard) + WS_CURL_RESOLVE export & cleanup
    awg_dir_a="${tmp_dir}/awg_snap_a"
    create_directory "${awg_dir_a}"
    printf '{"title":"ActivePreset"}\n' >"${state_dir}/awg_active.json"
    _reset_log
    unset WS_CURL_RESOLVE || true
    MOCK_API_HOST="api.windscribe.com"
    MOCK_API_PORT="443"
    MOCK_LINK_KIND="amneziawg"
    MOCK_CACHED_IPS=""
    MOCK_RESOLVED_IPS=$'198.51.100.1\n198.51.100.2'
    MOCK_HAS_DNS_GUARD=1
    # shellcheck disable=SC2034
    declare -A req_a=(
        [prev_awg_dir]="${awg_dir_a}"
        [prev_v4]="100.64.1.2/32"
        [prev_v6]="fd00::2/128"
    )
    declare -a ips_a=()
    recover_begin ips_a "${state_dir}" req_a
    _assert_eq "2" "${#ips_a[@]}" "cache-miss resolved 2 IPs"
    _assert_eq "198.51.100.1" "${ips_a[0]}" "first resolved IP"
    _assert_eq "198.51.100.2" "${ips_a[1]}" "second resolved IP"
    _assert_eq "${awg_dir_a}/prev_awg.json" \
        "${_GCM_RECOVER_CTX[prev_awg_json]}" "prev_awg_json recorded"
    _assert_eq "" "${_GCM_RECOVER_CTX[prev_awg_conf]}" \
        "prev_awg_conf empty when json exists"
    _assert_eq '{"title":"ActivePreset"}' \
        "$(<"${awg_dir_a}/prev_awg.json")" "prev_awg.json content matches"
    _assert_eq "600" "$(_mode_of "${awg_dir_a}/prev_awg.json")" \
        "prev_awg.json mode is 0600"
    _assert_eq "1" "${_GCM_RECOVER_CTX[has_v6]}" "has_v6 set for prev_v6"
    _assert_eq "api.windscribe.com:443:198.51.100.1,198.51.100.2" \
        "${WS_CURL_RESOLVE:-}" "WS_CURL_RESOLVE exported for hostname"
    _assert_eq "1" "${_GCM_RECOVER_CTX[set_resolve]}" "set_resolve=1"
    expected_begin_a="run_nft list chain ${GCM_NFT_TABLE} dns_guard
fw_temp_allow_boot_dns
fw_resolve_api_ips ${state_dir}
rules_suspend_catchall
dns_revert ${GCM_IF_INET}
fw_apply_ruleset|100.64.1.2/32|fd00::2/128||443|198.51.100.1|198.51.100.2"
    _assert_eq "${expected_begin_a}" "$(<"${call_log}")" \
        "recover_begin runs boot DNS fallback and applies ruleset"

    saved_trap="${_GCM_RECOVER_CTX[trap_handle]}"
    if [[ -z "${saved_trap}" ]]; then
        printf 'FAIL [recover_begin]: empty trap_handle\n' >&2
        exit 1
    fi
    _reset_log
    recover_end
    _assert_eq "fw_flush_api_ips" "$(<"${call_log}")" \
        "recover_end flushes API IPs without rollback"
    _assert_eq "" "${WS_CURL_RESOLVE:-}" \
        "recover_end clears WS_CURL_RESOLVE"
    _assert_eq "0" "${_GCM_RECOVER_CTX[active]}" "recover_end resets active"
    _assert_eq "" "${_GCM_RECOVER_CTX[trap_handle]}" \
        "recover_end resets trap_handle"
    if [[ -n "${_GCM_TRAP_CMDS[${saved_trap}]+x}" ]]; then
        printf 'FAIL [recover_end]: trap %s still armed\n' "${saved_trap}" >&2
        exit 1
    fi

    # 4b) AmneziaWG snapshot fallback via awg showconf (0600) + missing
    #     dns_guard chain skips fw_temp_allow_boot_dns
    rm -f "${state_dir}/awg_active.json"
    awg_dir_b="${tmp_dir}/awg_snap_b"
    create_directory "${awg_dir_b}"
    stub_write awg <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "showconf" ]]; then
    printf '[Interface]\nPrivateKey = stub-awg-key\n'
    exit 0
fi
exit 1
EOF
    export PATH="${stub_bin}:${PATH}"
    _reset_log
    unset WS_CURL_RESOLVE || true
    MOCK_API_HOST="api.windscribe.com"
    MOCK_API_PORT="443"
    MOCK_LINK_KIND="amneziawg"
    MOCK_CACHED_IPS=""
    MOCK_RESOLVED_IPS="198.51.100.3"
    MOCK_HAS_DNS_GUARD=0
    # shellcheck disable=SC2034
    declare -A req_b=(
        [prev_awg_dir]="${awg_dir_b}"
    )
    declare -a ips_b=()
    recover_begin ips_b "${state_dir}" req_b
    _assert_eq "198.51.100.3" "${ips_b[0]}" "showconf fallback resolved IP"
    _assert_eq "${awg_dir_b}/prev_awg.conf" \
        "${_GCM_RECOVER_CTX[prev_awg_conf]}" "prev_awg_conf recorded"
    _assert_eq "" "${_GCM_RECOVER_CTX[prev_awg_json]}" \
        "prev_awg_json empty on showconf fallback"
    _assert_eq $'[Interface]\nPrivateKey = stub-awg-key' \
        "$(<"${awg_dir_b}/prev_awg.conf")" "prev_awg.conf content matches"
    _assert_eq "600" "$(_mode_of "${awg_dir_b}/prev_awg.conf")" \
        "prev_awg.conf mode is 0600"
    _assert_not_contains "$(<"${call_log}")" "fw_temp_allow_boot_dns" \
        "missing dns_guard skips fw_temp_allow_boot_dns"
    _assert_contains "$(<"${call_log}")" "fw_resolve_api_ips ${state_dir}" \
        "missing dns_guard still calls fw_resolve_api_ips"
    recover_end
    rm -f "${stub_bin}/awg"

    # 4c) IPv4 endpoint: skips fw_temp_allow_boot_dns and leaves
    #     WS_CURL_RESOLVE unset
    _reset_log
    unset WS_CURL_RESOLVE || true
    MOCK_API_HOST="198.51.100.5"
    MOCK_API_PORT="443"
    MOCK_LINK_KIND="wireguard"
    MOCK_CACHED_IPS=""
    MOCK_RESOLVED_IPS="198.51.100.5"
    MOCK_HAS_DNS_GUARD=1
    declare -a ips_c=()
    recover_begin ips_c "${state_dir}"
    _assert_eq "198.51.100.5" "${ips_c[0]}" "IPv4 endpoint resolved IP"
    _assert_not_contains "$(<"${call_log}")" "fw_temp_allow_boot_dns" \
        "IPv4 endpoint skips fw_temp_allow_boot_dns"
    _assert_eq "" "${WS_CURL_RESOLVE:-}" \
        "IPv4 endpoint does not export WS_CURL_RESOLVE"
    _assert_eq "0" "${_GCM_RECOVER_CTX[set_resolve]}" \
        "IPv4 endpoint leaves set_resolve=0"
    recover_end

    # 4d) Pre-set WS_CURL_RESOLVE is preserved across recover_begin/recover_end
    _reset_log
    export WS_CURL_RESOLVE="preset.host:443:203.0.113.9"
    MOCK_API_HOST="api.windscribe.com"
    MOCK_API_PORT="443"
    MOCK_LINK_KIND="wireguard"
    MOCK_CACHED_IPS="198.51.100.6"
    declare -a ips_d=()
    recover_begin ips_d "${state_dir}"
    _assert_eq "198.51.100.6" "${ips_d[0]}" "cached IPv4 returned for preset"
    _assert_eq "preset.host:443:203.0.113.9" "${WS_CURL_RESOLVE:-}" \
        "pre-set WS_CURL_RESOLVE untouched by recover_begin"
    _assert_eq "0" "${_GCM_RECOVER_CTX[set_resolve]}" \
        "pre-set WS_CURL_RESOLVE leaves set_resolve=0"
    recover_end
    _assert_eq "preset.host:443:203.0.113.9" "${WS_CURL_RESOLVE:-}" \
        "pre-set WS_CURL_RESOLVE preserved by recover_end"

    # 4e) Disarmed trap does not fire _recover_cleanup on subshell exit
    _reset_log
    (
        # shellcheck disable=SC2034
        declare -a ips_e=()
        recover_begin ips_e "${state_dir}"
        recover_end
        _reset_log
    )
    _assert_eq "" "$(<"${call_log}")" \
        "disarmed recovery trap does not re-run on subshell exit"

    # 4f) Empty resolution aborts via die and triggers EXIT cleanup trap
    err_f="${tmp_dir}/resolve_fail.err"
    _reset_log
    rc=0
    (
        MOCK_API_HOST="api.windscribe.com"
        MOCK_CACHED_IPS=""
        MOCK_RESOLVED_IPS=""
        MOCK_HAS_DNS_GUARD=1
        teardown_system_impl() {
            printf 'teardown_on_die\n' >>"${call_log}"
        }
        # shellcheck disable=SC2034
        declare -a ips_f=()
        recover_begin ips_f "${state_dir}"
    ) >/dev/null 2>"${err_f}" &
    wait "$!" || rc=$?
    _assert_eq "1" "${rc}" "empty resolution exits non-zero"
    _assert_contains "$(<"${err_f}")" \
        "Unable to resolve Windscribe API endpoint (api.windscribe.com)" \
        "empty resolution logs die message"
    _assert_contains "$(<"${call_log}")" "teardown_on_die" \
        "die during recover_begin triggers EXIT rollback trap"
    _assert_contains "$(<"${call_log}")" "fw_flush_api_ips" \
        "die during recover_begin flushes API IPs via EXIT trap"
)

printf 'PASS: wg_recover.sh rollback and recovery unit tests\n'
