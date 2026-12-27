#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools jq openssl

tmp_dir="" call_log=""
test_init_sandbox

# === Test 1: config_awg_fingerprint ignores host mode toggles ===
(
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"

    config_set_defaults
    export WS_PROTOCOL="amneziawg"
    export WS_AWG_PRESET="Balanced"
    export WS_INET_ENABLED=1 WS_P2P_ENABLED=1 P2P_DIRECT_WAN=0
    fp_ft_p2p="$(config_awg_fingerprint)"

    export WS_INET_ENABLED=1 WS_P2P_ENABLED=0 P2P_DIRECT_WAN=0
    fp_ft_inet="$(config_awg_fingerprint)"

    export WS_INET_ENABLED=0 WS_P2P_ENABLED=1 P2P_DIRECT_WAN=0
    fp_p2p_only="$(config_awg_fingerprint)"

    export WS_INET_ENABLED=0 WS_P2P_ENABLED=0 P2P_DIRECT_WAN=1
    fp_direct="$(config_awg_fingerprint)"

    _assert_eq "${fp_ft_p2p}" "${fp_ft_inet}" \
        "toggling WS_P2P_ENABLED keeps config_awg_fingerprint unchanged"
    _assert_eq "${fp_ft_p2p}" "${fp_p2p_only}" \
        "switching to ws_p2p_only keeps config_awg_fingerprint unchanged"
    _assert_eq "${fp_ft_p2p}" "${fp_direct}" \
        "switching to direct_wan keeps config_awg_fingerprint unchanged"
)

# === Test 2: reconcile_state_load backward compatibility & persistence ===
(
    # shellcheck source=../lib/reconcile_state.sh
    source "${REPO_ROOT}/lib/reconcile_state.sh"

    st_dir="${tmp_dir}/t2_state"
    create_directory "${st_dir}"
    export WS_PROTOCOL="wireguard"

    # 2a) Persist and reload all 4 effective host modes.
    reconcile_persist_state "${st_dir}" "full_tunnel" "h1" "" \
        '{"ipv4":"100.64.0.2/32"}' '{"endpoint_ip":"198.51.100.2"}'
    declare -A m=()
    reconcile_state_load m "${st_dir}"
    _assert_eq "full_tunnel:ws_p2p" "${m[host_mode]}" "persist ft:ws_p2p"
    _assert_eq "1" "${m[ws_p2p_enabled]}" "persist ft:ws_p2p enabled=1"

    reconcile_persist_state "${st_dir}" "full_tunnel" "h1" "" \
        '{"ipv4":"100.64.0.2/32"}' "null"
    reconcile_state_load m "${st_dir}"
    _assert_eq "full_tunnel:ws_inet" "${m[host_mode]}" "persist ft:ws_inet"
    _assert_eq "0" "${m[ws_p2p_enabled]}" "persist ft:ws_inet enabled=0"

    reconcile_persist_state "${st_dir}" "ws_p2p_only" "h1" "" \
        "null" '{"endpoint_ip":"198.51.100.2"}'
    reconcile_state_load m "${st_dir}"
    _assert_eq "ws_p2p_only" "${m[host_mode]}" "persist ws_p2p_only"
    _assert_eq "1" "${m[ws_p2p_enabled]}" "persist ws_p2p_only enabled=1"

    reconcile_persist_state "${st_dir}" "direct_wan" "h1" "" "null" "null"
    reconcile_state_load m "${st_dir}"
    _assert_eq "direct_wan" "${m[host_mode]}" "persist direct_wan"
    _assert_eq "0" "${m[ws_p2p_enabled]}" "persist direct_wan enabled=0"

    # 2b) Legacy tunnels.json omitting host_mode and ws_p2p_enabled.
    ep='{"endpoint_ip":"1.2.3.4"}'
    v4='{"ipv4":"100.64.0.2/32"}'
    legacy_cases=(
        "{\"schema_version\":1,\"p2p_mode\":\"full_tunnel\",\"ws_p2p\":${ep}}|full_tunnel:ws_p2p|1" # gcm-lint: long-line
        '{"schema_version":1,"p2p_mode":"full_tunnel","ws_p2p":null}|full_tunnel:ws_inet|0'         # gcm-lint: long-line
        "{\"schema_version\":1,\"p2p_mode\":\"ws_p2p\",\"ws_p2p\":${ep}}|full_tunnel:ws_p2p|1"      # gcm-lint: long-line
        '{"schema_version":1,"p2p_mode":"ws_inet","ws_p2p":null}|full_tunnel:ws_inet|0'             # gcm-lint: long-line
        "{\"schema_version\":1,\"p2p_mode\":\"ws_p2p_only\",\"ws_p2p\":${ep}}|ws_p2p_only|1"        # gcm-lint: long-line
        '{"schema_version":1,"p2p_mode":"direct_wan","ws_p2p":null}|direct_wan|0'                   # gcm-lint: long-line
        "{\"schema_version\":1,\"ws_inet\":${v4},\"ws_p2p\":${ep}}|full_tunnel:ws_p2p|1"            # gcm-lint: long-line
    )
    for pair in "${legacy_cases[@]}"; do
        IFS='|' read -r raw_j want_hm want_en <<<"${pair}"
        printf '%s\n' "${raw_j}" >"${st_dir}/tunnels.json"
        reconcile_state_load m "${st_dir}"
        _assert_eq "${want_hm}" "${m[host_mode]}" "legacy host_mode ${want_hm}"
        _assert_eq "${want_en}" "${m[ws_p2p_enabled]}" \
            "legacy ws_p2p_enabled ${want_hm}"
    done
)

# === Test 3: Targeted teardown helpers in reconcile_teardown.sh ===
(
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${REPO_ROOT}/lib/reconcile_teardown.sh"

    dns_revert() { printf 'dns_revert|%s\n' "$1" >>"${call_log}"; }
    run_ip() {
        local IFS=' '
        printf 'ip|%s\n' "$*" >>"${call_log}"
    }
    ns_ip() {
        local IFS=' '
        printf 'ns_ip|%s\n' "$*" >>"${call_log}"
    }

    _reset_log
    reconcile_teardown_ws_inet 1
    _assert_eq "dns_revert|${GCM_IF_INET}
ip|link del ${GCM_IF_INET}" "$(<"${call_log}")" \
        "reconcile_teardown_ws_inet 1 reverts DNS and deletes ws-inet only"

    _reset_log
    reconcile_teardown_ws_p2p
    _assert_eq "ns_ip|${GCM_P2P_NS} link del ${GCM_IF_WSP2P}
ip|link del ${GCM_IF_WSP2P}
ip|netns del ${GCM_P2P_NS}" "$(<"${call_log}")" \
        "reconcile_teardown_ws_p2p removes ws-p2p and ns_p2p only"
)

# === Tests 4-6: All 12 directed transitions (--init & --delta) + steady ===
(
    # shellcheck source=../lib/reconcile_delta.sh
    source "${REPO_ROOT}/lib/reconcile_delta.sh"

    m_cfg="${tmp_dir}/m_cfg"
    m_state="${tmp_dir}/m_state"
    create_directory "${m_cfg}" "${m_cfg}/p2p" "${m_state}"
    export GCM_CONFIG_DIR="${m_cfg}"
    export GCM_STATE_DIR="${m_state}"
    export GCM_DRY_RUN=0

    cat >"${m_cfg}/auth.env" <<'EOF'
SESSION_AUTH_HASH=sess-inet
DEVICE_ID_INET=dev-inet
WS_IS_PREMIUM=1
EOF
    printf 'inet-priv\n' >"${m_cfg}/wg_inet.key"
    printf 'inet-pub\n' >"${m_cfg}/wg_inet.pub"
    printf 'p2p-priv\n' >"${m_cfg}/wg_p2p.key"
    chmod 0600 "${m_cfg}/wg_inet.key" "${m_cfg}/wg_p2p.key"
    cat >"${m_cfg}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.18.0.10
EOF
    peers_f="${tmp_dir}/m_peers.json"
    printf '{"p2p_port":51900,"peers":[]}\n' >"${peers_f}"

    # Simulated kernel/network state tracked in shell variables.
    LIVE_WS_INET=0
    LIVE_WS_P2P=0
    LIVE_NS_P2P=0
    LIVE_WG_P2P=0
    LIVE_WG_P2P_ANCHOR=""
    LIVE_WS_INET_DNS=0
    LIVE_FW_ACTIVE=0
    INIT_COUNT=0
    P2P_ONLY_INIT_COUNT=0
    DELTA_SYNC_COUNT=0

    _write_mode_config() {
        local mode="$1"
        case "${mode}" in
        full_tunnel:ws_p2p)
            cat >"${m_cfg}/config.env" <<'EOF'
P2P_SUBNET=198.18.0.0/16
WS_INET_ENABLED=1
WS_P2P_ENABLED=1
P2P_DIRECT_WAN=0
EOF
            ;;
        full_tunnel:ws_inet)
            cat >"${m_cfg}/config.env" <<'EOF'
P2P_SUBNET=198.18.0.0/16
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
P2P_DIRECT_WAN=0
EOF
            ;;
        ws_p2p_only)
            cat >"${m_cfg}/config.env" <<'EOF'
P2P_SUBNET=198.18.0.0/16
WS_INET_ENABLED=0
WS_P2P_ENABLED=1
P2P_DIRECT_WAN=0
EOF
            ;;
        direct_wan)
            cat >"${m_cfg}/config.env" <<'EOF'
P2P_SUBNET=198.18.0.0/16
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
P2P_DIRECT_WAN=1
EOF
            ;;
        esac
    }

    # Stateful mocks for kernel/netns/Windscribe/firewall/DNS primitives.
    dns_require_resolved() { return 0; }
    find_peers_json() { printf '%s\n' "${peers_f}"; }
    api_host_and_port() { printf 'api.windscribe.com|443\n'; }
    recover_begin() {
        local -n _rb_ips="$1"
        _rb_ips=("198.51.100.1")
    }
    recover_end() { return 0; }
    clear_gcm_rules() { return 0; }
    rules_install() { return 0; }
    rules_install_p2p_only() { return 0; }
    fw_apply_ruleset() { LIVE_FW_ACTIVE=1; }
    fw_teardown() { LIVE_FW_ACTIVE=0; }
    fw_sync_dns_guard() { return 0; }
    fw_sync_wg_raw_pre() { return 0; }
    dns_apply() {
        if [[ "$1" == "${GCM_IF_INET}" ]]; then
            LIVE_WS_INET_DNS=1
        fi
    }
    dns_revert() {
        if [[ "$1" == "${GCM_IF_INET}" ]]; then
            LIVE_WS_INET_DNS=0
        fi
    }
    wg_wait_handshake_or_die() { return 0; }
    wg_has_stale_handshake() { return 1; }
    p2p_mark_refresh_pending() { return 0; }
    reconcile_queue_p2p_sync() { return 0; }
    refresh_ws_p2p_mtu() { return 0; }
    wg_compute_outer_mtu() { printf '1420\n'; }
    wg_compute_direct_wan_mtu() { printf '1420\n'; }
    wg_compute_inner_mtu() { printf '1340\n'; }
    wg_get_iface_mtu() { printf -v "$3" '%s' "1340"; }
    p2p_ensure_direct_port() { printf '51890\n'; }
    wg_apply_peers() { return 0; }
    reconcile_check_p2p_collision() { return 0; }

    wg_link_exists() {
        local dev="$1" ns="${2:-}"
        if [[ "${dev}" == "${GCM_IF_INET}" && -z "${ns}" ]]; then
            ((LIVE_WS_INET == 1))
        elif [[ "${dev}" == "${GCM_IF_WSP2P}" &&
            "${ns}" == "${GCM_P2P_NS}" ]]; then
            ((LIVE_WS_P2P == 1 && LIVE_NS_P2P == 1))
        elif [[ "${dev}" == "${GCM_IF_P2P}" && -z "${ns}" ]]; then
            ((LIVE_WG_P2P == 1))
        else
            return 1
        fi
    }
    wg_link_kind() {
        if wg_link_exists "$1" "${2:-}"; then
            printf 'wireguard\n'
        fi
    }
    run_ip() {
        if [[ "${1:-}" == "link" && "${2:-}" == "del" ]]; then
            case "${3:-}" in
            "${GCM_IF_INET}") LIVE_WS_INET=0 ;;
            "${GCM_IF_P2P}")
                LIVE_WG_P2P=0
                LIVE_WG_P2P_ANCHOR=""
                ;;
            esac
        elif [[ "${1:-}" == "link" && "${2:-}" == "add" &&
            "${3:-}" == "${GCM_IF_P2P}" ]]; then
            LIVE_WG_P2P=1
            LIVE_WG_P2P_ANCHOR="root"
        elif [[ "${1:-}" == "netns" && "${2:-}" == "del" &&
            "${3:-}" == "${GCM_P2P_NS}" ]]; then
            LIVE_NS_P2P=0
            LIVE_WS_P2P=0
        elif [[ "${1:-}" == "-o" && "${2:-}" == "-4" &&
            "${3:-}" == "addr" && "${4:-}" == "show" &&
            "${5:-}" == "dev" && "${6:-}" == "${GCM_IF_P2P}" ]]; then
            printf '3: wg-p2p    inet 198.18.0.10/32 scope global wg-p2p\\\n'
        fi
    }
    ns_ip() {
        local ns="$1"
        shift
        if [[ "${ns}" == "${GCM_P2P_NS}" && "${1:-}" == "link" ]]; then
            if [[ "${2:-}" == "del" && "${3:-}" == "${GCM_IF_WSP2P}" ]]; then
                LIVE_WS_P2P=0
            elif [[ "${2:-}" == "add" && "${3:-}" == "${GCM_IF_P2P}" ]]; then
                LIVE_WG_P2P=1
                LIVE_WG_P2P_ANCHOR="${GCM_P2P_NS}"
            fi
        fi
    }
    _reconcile_start_p2p_init_bg() {
        printf -v "$3" '%s' "${2}/init_p2p.json"
        printf -v "$4" '%s' ""
        printf -v "$5" '%s' ""
    }
    _reconcile_provision_ws_inet() {
        local -n _mp_dev="$1"
        local -n _mp_awg="$2"
        local tmp_d="$5"
        printf '{"host":"us-nyc-1.windscribe.com"}\n' \
            >"${tmp_d}/node_inet.json"
        _mp_awg=""
        _mp_dev=(
            ["cidr_v4"]="100.64.0.0/16" ["dns"]="10.255.255.1"
            ["effective_v6"]="0" ["ep_ip"]="198.51.100.10" ["ep_port"]="443"
            ["ip_v4"]="100.64.0.2/32" ["ip_v6"]="" ["outer_mtu"]="1420"
            ["peer_key"]="inet-peer-k"
        )
        LIVE_WS_INET=1
    }
    init_ws_p2p_transport() {
        local -n _mp2_dev="$1"
        _mp2_dev=(
            ["awg_json"]="" ["cidr_v4"]="100.65.0.0/16"
            ["ep_ip"]="198.51.100.20" ["ep_port"]="443"
            ["ip_v4"]="100.65.0.2/32" ["outer_mtu"]="1420"
            ["peer_key"]="p2p-peer-k"
        )
        LIVE_NS_P2P=1
        LIVE_WS_P2P=1
    }

    # Wrap init and delta sync to count invocations without altering behavior.
    _wrap_fn() {
        local fn="$1"
        eval "_real_${fn}() $(declare -f "${fn}" | tail -n +2)"
    }
    _wrap_fn reconcile_init_impl
    # shellcheck disable=SC2120
    reconcile_init_impl() {
        INIT_COUNT=$((INIT_COUNT + 1))
        _real_reconcile_init_impl "$@"
    }
    _wrap_fn reconcile_init_p2p_only
    reconcile_init_p2p_only() {
        P2P_ONLY_INIT_COUNT=$((P2P_ONLY_INIT_COUNT + 1))
        _real_reconcile_init_p2p_only "$@"
    }
    _wrap_fn reconcile_delta_sync_wg_p2p
    reconcile_delta_sync_wg_p2p() {
        DELTA_SYNC_COUNT=$((DELTA_SYNC_COUNT + 1))
        _real_reconcile_delta_sync_wg_p2p "$@"
    }

    _assert_mode_state() {
        local want="$1" ctx="$2"
        local -A st=()
        reconcile_state_load st "${m_state}"
        _assert_eq "${want}" "${st[host_mode]}" "${ctx}: persisted host_mode"
        _assert_eq "1" "${LIVE_WG_P2P}" "${ctx}: wg-p2p up"
        case "${want}" in
        full_tunnel:ws_p2p)
            _assert_eq "1" "${LIVE_WS_INET}" "${ctx}: ws-inet up"
            _assert_eq "1" "${LIVE_WS_P2P}" "${ctx}: ws-p2p up"
            _assert_eq "1" "${LIVE_NS_P2P}" "${ctx}: ns_p2p up"
            _assert_eq "${GCM_P2P_NS}" "${LIVE_WG_P2P_ANCHOR}" \
                "${ctx}: wg-p2p anchored in ns_p2p"
            _assert_eq "1" "${LIVE_WS_INET_DNS}" "${ctx}: ws-inet DNS active"
            _assert_eq "1" "${LIVE_FW_ACTIVE}" "${ctx}: fw active"
            _assert_eq "1" "${st[ws_p2p_enabled]}" "${ctx}: ws_p2p_enabled=1"
            ;;
        full_tunnel:ws_inet)
            _assert_eq "1" "${LIVE_WS_INET}" "${ctx}: ws-inet up"
            _assert_eq "0" "${LIVE_WS_P2P}" "${ctx}: ws-p2p removed"
            _assert_eq "0" "${LIVE_NS_P2P}" "${ctx}: ns_p2p removed"
            _assert_eq "root" "${LIVE_WG_P2P_ANCHOR}" \
                "${ctx}: wg-p2p anchored in root"
            _assert_eq "1" "${LIVE_WS_INET_DNS}" "${ctx}: ws-inet DNS active"
            _assert_eq "1" "${LIVE_FW_ACTIVE}" "${ctx}: fw active"
            _assert_eq "0" "${st[ws_p2p_enabled]}" "${ctx}: ws_p2p_enabled=0"
            ;;
        ws_p2p_only)
            _assert_eq "0" "${LIVE_WS_INET}" "${ctx}: ws-inet removed"
            _assert_eq "1" "${LIVE_WS_P2P}" "${ctx}: ws-p2p up"
            _assert_eq "1" "${LIVE_NS_P2P}" "${ctx}: ns_p2p up"
            _assert_eq "${GCM_P2P_NS}" "${LIVE_WG_P2P_ANCHOR}" \
                "${ctx}: wg-p2p anchored in ns_p2p"
            _assert_eq "0" "${LIVE_WS_INET_DNS}" "${ctx}: ws-inet DNS reverted"
            _assert_eq "0" "${LIVE_FW_ACTIVE}" "${ctx}: fw torn down"
            _assert_eq "1" "${st[ws_p2p_enabled]}" "${ctx}: ws_p2p_enabled=1"
            ;;
        direct_wan)
            _assert_eq "0" "${LIVE_WS_INET}" "${ctx}: ws-inet removed"
            _assert_eq "0" "${LIVE_WS_P2P}" "${ctx}: ws-p2p removed"
            _assert_eq "0" "${LIVE_NS_P2P}" "${ctx}: ns_p2p removed"
            _assert_eq "root" "${LIVE_WG_P2P_ANCHOR}" \
                "${ctx}: wg-p2p anchored in root"
            _assert_eq "0" "${LIVE_WS_INET_DNS}" "${ctx}: ws-inet DNS reverted"
            _assert_eq "0" "${LIVE_FW_ACTIVE}" "${ctx}: fw torn down"
            _assert_eq "0" "${st[ws_p2p_enabled]}" "${ctx}: ws_p2p_enabled=0"
            ;;
        esac
    }

    modes=(full_tunnel:ws_p2p full_tunnel:ws_inet ws_p2p_only direct_wan)

    # Test 4: All 12 directed transitions on --init.
    for src in "${modes[@]}"; do
        for dst in "${modes[@]}"; do
            [[ "${src}" == "${dst}" ]] && continue
            _write_mode_config "${src}"
            reconcile_init_impl
            _assert_mode_state "${src}" "init-seed ${src}"

            _write_mode_config "${dst}"
            reconcile_init_impl
            _assert_mode_state "${dst}" "init ${src}->${dst}"
        done
    done

    # Test 5: All 12 directed transitions on --delta trigger full re-init.
    for src in "${modes[@]}"; do
        for dst in "${modes[@]}"; do
            [[ "${src}" == "${dst}" ]] && continue
            _write_mode_config "${src}"
            reconcile_init_impl
            _assert_mode_state "${src}" "delta-seed ${src}"

            INIT_COUNT=0
            P2P_ONLY_INIT_COUNT=0
            DELTA_SYNC_COUNT=0
            _write_mode_config "${dst}"
            reconcile_delta_impl
            _assert_eq "1" "$((INIT_COUNT + P2P_ONLY_INIT_COUNT > 0 ? 1 : 0))" \
                "delta ${src}->${dst} triggers full re-init"
            _assert_eq "0" "${DELTA_SYNC_COUNT}" \
                "delta ${src}->${dst} skips in-place delta sync"
            _assert_mode_state "${dst}" "delta ${src}->${dst}"
        done
    done

    # Test 6: Steady-state --delta stays in place for all 4 modes.
    for mode in "${modes[@]}"; do
        _write_mode_config "${mode}"
        reconcile_init_impl
        _assert_mode_state "${mode}" "steady-seed ${mode}"

        INIT_COUNT=0
        P2P_ONLY_INIT_COUNT=0
        DELTA_SYNC_COUNT=0
        reconcile_delta_impl
        _assert_eq "0" "${INIT_COUNT}" "steady ${mode} skips full init"
        _assert_eq "0" "${P2P_ONLY_INIT_COUNT}" \
            "steady ${mode} skips p2p-only init"
        _assert_eq "1" "${DELTA_SYNC_COUNT}" \
            "steady ${mode} runs in-place delta wg-p2p sync"
        _assert_mode_state "${mode}" "steady ${mode}"
    done
)

printf 'PASS: reconcile cross-mode transition unit tests verified.\n'
