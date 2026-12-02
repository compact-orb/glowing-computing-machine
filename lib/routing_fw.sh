# shellcheck shell=bash
# Policy routing (ip rule), nftables inet gcm kill switch, and DNS control.

[[ -n "${_GCM_ROUTING_FW_LOADED:-}" ]] && return 0
readonly _GCM_ROUTING_FW_LOADED=1

readonly GCM_NFT_TABLE="inet gcm"
readonly -a GCM_RULE_PREFS=(50 100 101 200 300 301 500 501 600)

_run_ip() {
    log_debug "ip $*"
    ip "$@"
}

_run_nft() {
    log_debug "nft $*"
    nft "$@"
}

_run_resolvectl() {
    log_debug "resolvectl $*"
    resolvectl "$@"
}

_api_host_and_port() {
    local url
    url="$(_ws_api_base)"
    local no_scheme="${url#*://}"
    local hostport="${no_scheme%%/*}"
    local host="${hostport%%:*}"
    local port=""
    if [[ "${hostport}" == *:* ]]; then
        port="${hostport##*:}"
    elif [[ "${url}" == http://* ]]; then
        port="80"
    else
        port="443"
    fi
    printf '%s|%s\n' "${host}" "${port}"
}

fw_resolve_api_ips() {
    local state_dir="${1:?missing state dir}"
    local host port
    IFS='|' read -r host port < <(_api_host_and_port)
    if is_valid_ipv4 "${host}"; then
        printf '%s\n' "${host}"
        return 0
    fi
    local resolved
    resolved="$(
        getent ahostsv4 "${host}" 2>/dev/null |
            awk '!seen[$1]++ {print $1}' || true
    )"
    if [[ -n "${resolved}" ]]; then
        printf '%s\n' "${resolved}"
        return 0
    fi
    if [[ -r "${state_dir}/tunnels.json" ]]; then
        jq -r '.api_ips[]? // empty' "${state_dir}/tunnels.json" 2>/dev/null
    fi
}

_split_custom_dns() {
    local -n out_v4="$1"
    local -n out_v6="$2"
    out_v4=()
    out_v6=()
    [[ "${DNS_MODE}" == "custom" && -n "${DNS_CUSTOM_IPS}" ]] || return 0
    local normalized="${DNS_CUSTOM_IPS//,/ }"
    local -a tokens=()
    IFS=' ' read -r -a tokens <<<"${normalized}"
    local ip
    for ip in "${tokens[@]}"; do
        [[ -n "${ip}" ]] || continue
        if [[ "${ip}" == *:* ]]; then
            out_v6+=("${ip}")
        else
            out_v4+=("${ip}")
        fi
    done
}

_join_nft_elements() {
    # shellcheck disable=SC2034
    local -n out_str="$1"
    shift
    local -a elems=("$@")
    # shellcheck disable=SC2034
    out_str=""
    ((${#elems[@]} > 0)) || return 0
    local out="" e
    for e in "${elems[@]}"; do
        if [[ -n "${out}" ]]; then
            out+=", ${e}"
        else
            out="${e}"
        fi
    done
    # shellcheck disable=SC2034
    out_str="{ ${out} }"
}

_nft_add_chain() {
    local name="$1"
    local spec="${2:-}"
    if [[ -n "${spec}" ]]; then
        printf 'add chain %s %s { %s }\n' "${GCM_NFT_TABLE}" "${name}" "${spec}"
    else
        printf 'add chain %s %s\n' "${GCM_NFT_TABLE}" "${name}"
    fi
    printf 'flush chain %s %s\n' "${GCM_NFT_TABLE}" "${name}"
}

_nft_rule() {
    local chain="$1"
    shift
    local IFS=' '
    printf 'add rule %s %s %s\n' "${GCM_NFT_TABLE}" "${chain}" "$*"
}

fw_render_ruleset() {
    local ws_inet_v4="${1:-}"
    local ws_inet_v6="${2:-}"
    local wg_p2p_v4="${3:-}"
    local api_port="${4:-443}"
    shift 4 || true
    local -a api_ips=("$@")

    local -a dns4=() dns6=()
    _split_custom_dns dns4 dns6

    local ex4_str ex6_str api_str d4_str d6_str
    _join_nft_elements ex4_str "${GCM_EXCLUDES_V4[@]}"
    _join_nft_elements ex6_str "${GCM_EXCLUDES_V6[@]}"
    _join_nft_elements api_str "${api_ips[@]}"
    _join_nft_elements d4_str "${dns4[@]}"
    _join_nft_elements d6_str "${dns6[@]}"

    local s_ex4="add set ${GCM_NFT_TABLE} excludes_v4"
    local s_ex6="add set ${GCM_NFT_TABLE} excludes_v6"
    printf '%s\n' \
        "add table ${GCM_NFT_TABLE}" \
        "${s_ex4} { type ipv4_addr; flags interval; }" \
        "flush set ${GCM_NFT_TABLE} excludes_v4" \
        "${s_ex6} { type ipv6_addr; flags interval; }" \
        "flush set ${GCM_NFT_TABLE} excludes_v6" \
        "add set ${GCM_NFT_TABLE} dns_custom_v4 { type ipv4_addr; }" \
        "flush set ${GCM_NFT_TABLE} dns_custom_v4" \
        "add set ${GCM_NFT_TABLE} dns_custom_v6 { type ipv6_addr; }" \
        "flush set ${GCM_NFT_TABLE} dns_custom_v6" \
        "add set ${GCM_NFT_TABLE} api_ips { type ipv4_addr; }" \
        "flush set ${GCM_NFT_TABLE} api_ips"
    [[ -n "${ex4_str}" ]] &&
        printf 'add element %s excludes_v4 %s\n' "${GCM_NFT_TABLE}" "${ex4_str}"
    [[ -n "${ex6_str}" ]] &&
        printf 'add element %s excludes_v6 %s\n' "${GCM_NFT_TABLE}" "${ex6_str}"
    [[ -n "${d4_str}" ]] &&
        printf 'add element %s dns_custom_v4 %s\n' \
            "${GCM_NFT_TABLE}" "${d4_str}"
    [[ -n "${d6_str}" ]] &&
        printf 'add element %s dns_custom_v6 %s\n' \
            "${GCM_NFT_TABLE}" "${d6_str}"
    [[ -n "${api_str}" ]] &&
        printf 'add element %s api_ips %s\n' "${GCM_NFT_TABLE}" "${api_str}"

    _nft_add_chain wg_raw_pre "type filter hook prerouting priority -300;"
    _nft_add_chain wg_mangle_post "type filter hook postrouting priority -150;"
    _nft_add_chain wg_mangle_pre "type filter hook prerouting priority -150;"
    _nft_add_chain input "type filter hook input priority 0; policy drop;"
    _nft_add_chain output "type filter hook output priority 0; policy drop;"
    _nft_add_chain forward "type filter hook forward priority 0; policy accept;"

    _nft_rule forward 'iifname { "ws-inet", "wg-p2p" } counter drop'
    _nft_rule forward 'oifname { "ws-inet", "wg-p2p" } counter drop'

    if [[ -n "${ws_inet_v4}" ]]; then
        _nft_rule wg_raw_pre \
            "iifname != \"ws-inet\" ip daddr ${ws_inet_v4}" \
            "fib saddr type != local counter drop"
    fi
    if [[ -n "${ws_inet_v6}" ]]; then
        _nft_rule wg_raw_pre \
            "iifname != \"ws-inet\" ip6 daddr ${ws_inet_v6}" \
            "fib saddr type != local counter drop"
    fi
    if [[ -n "${wg_p2p_v4}" ]]; then
        _nft_rule wg_raw_pre \
            "iifname != \"wg-p2p\" ip daddr ${wg_p2p_v4}" \
            "fib saddr type != local counter drop"
    fi

    _nft_rule wg_mangle_post \
        "meta l4proto udp meta mark & 0xfff00 == 0x51800" \
        "ct mark set meta mark"
    _nft_rule wg_mangle_pre \
        "meta l4proto udp ct mark & 0xfff00 == 0x51800" \
        "meta mark set ct mark"

    local nd_in="nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert"
    local mld_types="mld-listener-query, mld-listener-report"
    local nd_out="nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert"
    local icmp_in="{ ${nd_in}, ${mld_types}, mld2-listener-report }"
    local icmp_out="{ ${nd_out}, ${mld_types}, mld2-listener-report }"
    local lan_v4="{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,"
    lan_v4+=" 169.254.0.0/16, 224.0.0.0/4 }"

    _nft_rule input 'iifname "lo" counter accept'
    _nft_rule input 'ct state established,related counter accept'
    _nft_rule input 'iifname "ws-inet" counter accept'
    _nft_rule input 'iifname "wg-p2p" counter accept'
    _nft_rule input 'udp sport 67 udp dport 68 counter accept'
    _nft_rule input 'udp sport 547 udp dport 546 counter accept'
    _nft_rule input \
        "ip6 saddr fe80::/10 meta l4proto ipv6-icmp" \
        "icmpv6 type ${icmp_in} counter accept"
    _nft_rule input 'ip saddr @excludes_v4 counter accept'
    _nft_rule input 'ip6 saddr @excludes_v6 counter accept'

    if ((ALLOW_LAN_BYPASS == 1)); then
        _nft_rule input \
            'iifname != "ws-inet" ip saddr 10.255.255.0/24 counter drop'
        _nft_rule input "ip saddr ${lan_v4} counter accept"
        _nft_rule input 'ip6 saddr { fc00::/7, ff00::/8 } counter accept'
    fi

    _nft_rule output 'oifname "lo" counter accept'
    _nft_rule output 'ct state established,related counter accept'
    _nft_rule output \
        "ip daddr ${P2P_SUBNET} oifname != \"wg-p2p\" counter drop"
    _nft_rule output \
        "oifname \"wg-p2p\" ip daddr ${P2P_SUBNET} counter accept"
    _nft_rule output 'oifname "ws-inet" counter accept'
    _nft_rule output 'udp sport 68 udp dport 67 counter accept'
    _nft_rule output 'udp sport 546 udp dport 547 counter accept'
    _nft_rule output \
        "ip6 daddr { fe80::/10, ff02::/16 } meta l4proto ipv6-icmp" \
        "icmpv6 type ${icmp_out} counter accept"
    _nft_rule output \
        'meta l4proto udp meta mark & 0xfff00 == 0x51800 counter accept'
    _nft_rule output \
        "ip daddr @api_ips tcp dport ${api_port} counter accept"

    if [[ "${DNS_MODE}" == "custom" ]]; then
        _nft_rule output \
            'ip daddr @dns_custom_v4 meta l4proto { tcp, udp }' \
            'th dport { 53, 853 } counter accept'
        _nft_rule output \
            'ip6 daddr @dns_custom_v6 meta l4proto { tcp, udp }' \
            'th dport { 53, 853 } counter accept'
    fi

    _nft_rule output \
        'oifname != "ws-inet" meta l4proto { tcp, udp }' \
        'th dport { 53, 853 } counter drop'
    _nft_rule output 'ip daddr @excludes_v4 counter accept'
    _nft_rule output 'ip6 daddr @excludes_v6 counter accept'

    if ((ALLOW_LAN_BYPASS == 1)); then
        _nft_rule output \
            'oifname != "ws-inet" ip daddr 10.255.255.0/24 counter drop'
        _nft_rule output "ip daddr ${lan_v4} counter accept"
        _nft_rule output 'ip6 daddr { fc00::/7, ff00::/8 } counter accept'
    fi

    if [[ -z "${ws_inet_v6}" ]]; then
        _nft_rule output 'meta nfproto ipv6 counter drop'
    fi
}

fw_apply_ruleset() {
    local ws_inet_v4="${1:-}"
    local ws_inet_v6="${2:-}"
    local wg_p2p_v4="${3:-}"
    local api_port="${4:-443}"
    shift 4 || true
    local -a api_ips=("$@")

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would apply nftables ${GCM_NFT_TABLE}"
        return 0
    fi

    fw_render_ruleset "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${api_ips[@]}" | _run_nft -f -
}

fw_flush_api_ips() {
    ((GCM_DRY_RUN == 1)) && return 0
    _run_nft flush set "${GCM_NFT_TABLE}" api_ips 2>/dev/null || true
}

fw_teardown() {
    ((GCM_DRY_RUN == 1)) && return 0
    if _run_nft list table "${GCM_NFT_TABLE}" >/dev/null 2>&1; then
        _run_nft delete table "${GCM_NFT_TABLE}"
    fi
}

_clear_gcm_rules() {
    local pref
    for pref in "${GCM_RULE_PREFS[@]}"; do
        while _run_ip -4 rule del pref "${pref}" 2>/dev/null; do :; done
        while _run_ip -6 rule del pref "${pref}" 2>/dev/null; do :; done
    done
}

rules_suspend_catchall() {
    ((GCM_DRY_RUN == 1)) && return 0
    while _run_ip -4 rule del pref 50 2>/dev/null; do :; done
    while _run_ip -6 rule del pref 50 2>/dev/null; do :; done
    while _run_ip -4 rule del pref 600 2>/dev/null; do :; done
    while _run_ip -6 rule del pref 600 2>/dev/null; do :; done
}

rules_install() {
    local has_ws_p2p="${1:-0}"
    local has_wg_p2p="${2:-0}"
    local has_v6="${3:-0}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would install ip rules (50..600)"
        return 0
    fi

    _clear_gcm_rules

    _run_ip -4 route replace default dev ws-inet table "${TABLE_INET}"
    _run_ip -4 route replace blackhole default metric 10000 \
        table "${TABLE_INET}"
    if ((has_v6 == 1)); then
        _run_ip -6 route replace default dev ws-inet table "${TABLE_INET}"
    fi
    _run_ip -6 route replace blackhole default metric 10000 \
        table "${TABLE_INET}"

    if ((has_wg_p2p == 1)); then
        _run_ip -4 route replace "${P2P_SUBNET}" dev wg-p2p \
            table "${TABLE_P2P}"
    else
        _run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
    fi

    _run_ip -4 rule add to 10.255.255.0/24 lookup "${TABLE_INET}" pref 50
    _run_ip -4 rule add to "${P2P_SUBNET}" lookup "${TABLE_P2P}" pref 100
    _run_ip -4 rule add to "${P2P_SUBNET}" blackhole pref 101
    _run_ip -4 rule add suppress_prefixlength 0 lookup main pref 200
    _run_ip -6 rule add suppress_prefixlength 0 lookup main pref 200

    local cidr
    for cidr in "${GCM_EXCLUDES_V4[@]}"; do
        _run_ip -4 rule add to "${cidr}" lookup main pref 300
        _run_ip -4 rule add to "${cidr}" blackhole pref 301
    done
    for cidr in "${GCM_EXCLUDES_V6[@]}"; do
        _run_ip -6 rule add to "${cidr}" lookup main pref 300
        _run_ip -6 rule add to "${cidr}" blackhole pref 301
    done

    if ((has_ws_p2p == 1)); then
        _run_ip -4 rule add fwmark "${MARK_P2P}" lookup main pref 500
    fi
    _run_ip -4 rule add fwmark "${MARK_INET}" lookup main pref 501
    _run_ip -4 rule add not fwmark "${MARK_INET}" lookup "${TABLE_INET}" \
        pref 600
    if ((has_v6 == 1)); then
        _run_ip -6 rule add not fwmark "${MARK_INET}" lookup "${TABLE_INET}" \
            pref 600
    fi
}

rules_teardown() {
    ((GCM_DRY_RUN == 1)) && return 0
    _clear_gcm_rules
    _run_ip -4 route flush table "${TABLE_INET}" 2>/dev/null || true
    _run_ip -6 route flush table "${TABLE_INET}" 2>/dev/null || true
    _run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
}

dns_apply() {
    local iface="${1:?missing iface}"
    local robert_dns="${2:-10.255.255.1}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would configure resolvectl on ${iface}"
        return 0
    fi
    if ((${GCM_SKIP_RESOLVECTL:-0} == 1)); then
        return 0
    fi

    local -a dns_servers=()
    if [[ "${DNS_MODE}" == "custom" ]]; then
        local -a d4=() d6=()
        _split_custom_dns d4 d6
        dns_servers=("${d4[@]}" "${d6[@]}")
        _run_resolvectl dns "${iface}" "${dns_servers[@]}"
        _run_resolvectl domain "${iface}" "~."
        _run_resolvectl dnssec "${iface}" "${DNS_DNSSEC}"
        _run_resolvectl dnsovertls "${iface}" "${DNS_DOT}"
    else
        _run_resolvectl dns "${iface}" "${robert_dns}"
        _run_resolvectl domain "${iface}" "~."
        _run_resolvectl dnssec "${iface}" no
        _run_resolvectl dnsovertls "${iface}" no
    fi
}

dns_revert() {
    local iface="${1:?missing iface}"
    ((GCM_DRY_RUN == 1)) && return 0
    ((${GCM_SKIP_RESOLVECTL:-0} == 1)) && return 0
    _run_resolvectl revert "${iface}" 2>/dev/null || true
}
