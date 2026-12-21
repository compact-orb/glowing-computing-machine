# shellcheck shell=bash
# Policy routing (ip rule), nftables inet gcm kill switch, and DNS control.

[[ -n "${_GCM_ROUTING_FW_LOADED:-}" ]] && return 0
readonly _GCM_ROUTING_FW_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_rfw_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_rfw_self%/*}"
    unset _gcm_rfw_self
fi
# shellcheck source=../lib/unbound_dns.sh
source "${GCM_LIB_DIR}/unbound_dns.sh"
if [[ -z "${_GCM_WS_API_LOADED:-}" ]]; then
    # shellcheck source=../lib/windscribe_api.sh
    source "${GCM_LIB_DIR}/windscribe_api.sh"
fi

readonly GCM_NFT_TABLE="inet gcm"
# Rule priorities: 50=DNS/10.255.255/24, 100-101=P2P, 200=main non-default,
# 300-301=excludes, 500-501=fwmark bypass, 600=catchall.
readonly -a GCM_RULE_PREFS=(50 100 101 200 300 301 500 501 600)

_run_ip() {
    log_debug "ip $*"
    ip "$@"
}

_run_nft() {
    log_debug "nft $*"
    nft "$@"
}

_api_host_and_port() {
    local url
    url="$(_ws_api_base)"
    local no_scheme="${url#*://}"
    local hostport="${no_scheme%%/*}"
    local host="${hostport}"
    local port=""
    if [[ "${hostport}" =~ ^\[([^\]]+)\]:([0-9]+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
    elif [[ "${hostport}" =~ ^\[([^\]]+)\]$ ]]; then
        host="${BASH_REMATCH[1]}"
    elif [[ "${hostport}" == *:* ]]; then
        host="${hostport%%:*}"
        port="${hostport##*:}"
    fi
    if [[ -z "${port}" ]]; then
        if [[ "${url}" == http://* ]]; then
            port="80"
        else
            port="443"
        fi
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
    fw_cached_api_ips "${state_dir}"
}

fw_cached_api_ips() {
    local state_dir="${1:?missing state dir}"
    if [[ -r "${state_dir}/tunnels.json" ]]; then
        jq -r '.api_ips[]? // empty' "${state_dir}/tunnels.json" \
            2>/dev/null || true
    fi
}

fw_temp_allow_boot_dns() {
    ((GCM_DRY_RUN == 1)) && return 0
    if _run_nft list chain "${GCM_NFT_TABLE}" dns_guard >/dev/null 2>&1; then
        _run_nft flush chain "${GCM_NFT_TABLE}" dns_guard
        _run_nft add rule "${GCM_NFT_TABLE}" dns_guard \
            'meta l4proto { tcp, udp } th dport 53 counter accept'
    fi
    if _run_nft list chain "${GCM_NFT_TABLE}" output >/dev/null 2>&1; then
        _run_nft insert rule "${GCM_NFT_TABLE}" output \
            'meta l4proto { tcp, udp } th dport 53 counter accept'
    fi
    _gcm_fp_clear dns_guard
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

_fw_emit_dns_guard_rules() {
    local dns_mode="$1"
    local has_v6="$2"
    local has_d4="$3"
    local has_d6="$4"
    # Block non-loopback :53/:853 before conntrack established/related so
    # pre-existing flows or direct plaintext queries cannot leak.
    _nft_rule dns_guard 'oifname "lo" counter accept'
    _nft_rule dns_guard \
        'oifname "vp_*" ip daddr 169.254.240.0/22 counter accept'
    if [[ "${dns_mode}" == "dot" ]] &&
        ((has_d4 > 0 || (has_v6 == 1 && has_d6 > 0))); then
        if ((has_d4 > 0)); then
            _nft_rule dns_guard \
                'oifname "ws-inet" ip daddr @dns_upstreams_v4' \
                'tcp dport 853 counter accept'
        fi
        if ((has_v6 == 1 && has_d6 > 0)); then
            _nft_rule dns_guard \
                'oifname "ws-inet" ip6 daddr @dns_upstreams_v6' \
                'tcp dport 853 counter accept'
        fi
    else
        _nft_rule dns_guard \
            'oifname "ws-inet" ip daddr 10.255.255.0/24' \
            'meta l4proto { tcp, udp } th dport 53 counter accept'
    fi
    _nft_rule dns_guard \
        'meta l4proto { tcp, udp } th dport { 53, 853 } counter drop'
}

fw_sync_dns_guard() {
    local has_v6="${1:-0}"
    ((GCM_DRY_RUN == 1)) && return 0
    _run_nft list table "${GCM_NFT_TABLE}" >/dev/null 2>&1 || return 0

    local -a dns4=() dns6=()
    local peers_f="" dns_mode="" _dns_dom="" _dns_ups=""
    peers_f="$(find_peers_json || true)"
    _dns_effective_policy "${peers_f}" dns_mode _dns_dom _dns_ups
    dns_upstream_ips dns4 dns6 "${peers_f}"

    local d4_str="" d6_str=""
    _join_nft_elements d4_str "${dns4[@]}"
    _join_nft_elements d6_str "${dns6[@]}"

    local fp
    fp="$(_gcm_fp_hash "${has_v6}" "${dns_mode}" "${d4_str}" "${d6_str}")"
    if _gcm_fp_matches "dns_guard" "${fp}"; then
        log_debug "dns_guard fingerprint unchanged; skipping nft flush."
        return 0
    fi

    {
        printf '%s\n' \
            "flush set ${GCM_NFT_TABLE} dns_upstreams_v4" \
            "flush set ${GCM_NFT_TABLE} dns_upstreams_v6" \
            "flush chain ${GCM_NFT_TABLE} dns_guard"
        [[ -n "${d4_str}" ]] &&
            printf 'add element %s dns_upstreams_v4 %s\n' \
                "${GCM_NFT_TABLE}" "${d4_str}"
        [[ -n "${d6_str}" ]] &&
            printf 'add element %s dns_upstreams_v6 %s\n' \
                "${GCM_NFT_TABLE}" "${d6_str}"
        _fw_emit_dns_guard_rules "${dns_mode}" "${has_v6}" \
            "${#dns4[@]}" "${#dns6[@]}"
    } | _run_nft -f -
    _gcm_fp_write "dns_guard" "${fp}"
}

fw_render_ruleset() {
    local ws_inet_v4="${1:-}"
    local ws_inet_v6="${2:-}"
    local wg_p2p_v4="${3:-}"
    local api_port="${4:-443}"
    shift 4 || true
    local -a raw_api_ips=("$@")

    is_valid_port "${api_port}" ||
        die "fw_render_ruleset: invalid api_port '${api_port}'."
    [[ -z "${ws_inet_v4}" ]] || is_valid_cidr "${ws_inet_v4}" ||
        die "fw_render_ruleset: invalid ws_inet_v4 '${ws_inet_v4}'."
    [[ -z "${ws_inet_v6}" ]] || is_valid_cidr "${ws_inet_v6}" ||
        die "fw_render_ruleset: invalid ws_inet_v6 '${ws_inet_v6}'."
    [[ -z "${wg_p2p_v4}" ]] || is_valid_cidr "${wg_p2p_v4}" ||
        die "fw_render_ruleset: invalid wg_p2p_v4 '${wg_p2p_v4}'."
    local -a api_ips=()
    local _aip
    for _aip in "${raw_api_ips[@]}"; do
        [[ -n "${_aip}" ]] || continue
        is_valid_ipv4 "${_aip}" ||
            die "fw_render_ruleset: invalid API IP '${_aip}'."
        api_ips+=("${_aip}")
    done

    local -a dns4=() dns6=()
    local peers_f="" dns_mode="" _dns_dom="" _dns_ups=""
    peers_f="$(find_peers_json || true)"
    _dns_effective_policy "${peers_f}" dns_mode _dns_dom _dns_ups
    dns_upstream_ips dns4 dns6 "${peers_f}"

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
        "${s_ex4} { type ipv4_addr; flags interval; auto-merge; }" \
        "flush set ${GCM_NFT_TABLE} excludes_v4" \
        "${s_ex6} { type ipv6_addr; flags interval; auto-merge; }" \
        "flush set ${GCM_NFT_TABLE} excludes_v6" \
        "add set ${GCM_NFT_TABLE} dns_upstreams_v4 { type ipv4_addr; }" \
        "flush set ${GCM_NFT_TABLE} dns_upstreams_v4" \
        "add set ${GCM_NFT_TABLE} dns_upstreams_v6 { type ipv6_addr; }" \
        "flush set ${GCM_NFT_TABLE} dns_upstreams_v6" \
        "add set ${GCM_NFT_TABLE} api_ips { type ipv4_addr; }" \
        "flush set ${GCM_NFT_TABLE} api_ips"
    [[ -n "${ex4_str}" ]] &&
        printf 'add element %s excludes_v4 %s\n' "${GCM_NFT_TABLE}" "${ex4_str}"
    [[ -n "${ex6_str}" ]] &&
        printf 'add element %s excludes_v6 %s\n' "${GCM_NFT_TABLE}" "${ex6_str}"
    [[ -n "${d4_str}" ]] &&
        printf 'add element %s dns_upstreams_v4 %s\n' \
            "${GCM_NFT_TABLE}" "${d4_str}"
    [[ -n "${d6_str}" ]] &&
        printf 'add element %s dns_upstreams_v6 %s\n' \
            "${GCM_NFT_TABLE}" "${d6_str}"
    [[ -n "${api_str}" ]] &&
        printf 'add element %s api_ips %s\n' "${GCM_NFT_TABLE}" "${api_str}"

    _nft_add_chain wg_raw_pre "type filter hook prerouting priority -300;"
    _nft_add_chain wg_mangle_post "type filter hook postrouting priority -150;"
    _nft_add_chain wg_mangle_pre "type filter hook prerouting priority -150;"
    _nft_add_chain dns_guard \
        "type filter hook output priority -25; policy accept;"
    _nft_add_chain input "type filter hook input priority -10; policy drop;"
    _nft_add_chain output "type filter hook output priority -10; policy drop;"
    _nft_add_chain forward \
        "type filter hook forward priority -10; policy accept;"

    _nft_rule forward 'ct state established,related counter accept'
    _nft_rule forward 'tcp flags syn tcp option maxseg size set rt mtu'
    _nft_rule forward \
        "iifname \"wg-p2p\" oifname \"vp_*\" ip saddr ${P2P_SUBNET}" \
        "counter accept"
    _nft_rule forward \
        "iifname \"vp_*\" oifname \"wg-p2p\" ip daddr ${P2P_SUBNET}" \
        "counter accept"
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

    local has_v6=0
    [[ -n "${ws_inet_v6}" ]] && has_v6=1
    _fw_emit_dns_guard_rules "${dns_mode}" "${has_v6}" \
        "${#dns4[@]}" "${#dns6[@]}"

    local nd_in="nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert"
    local mld_types="mld-listener-query, mld-listener-report"
    local nd_out="nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert"
    local icmp_in="{ ${nd_in}, ${mld_types}, mld2-listener-report }"
    local icmp_out="{ ${nd_out}, ${mld_types}, mld2-listener-report }"
    local rfc1918_v4="{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,"
    rfc1918_v4+=" 169.254.0.0/16, 224.0.0.0/4 }"

    _nft_rule input 'iifname "lo" counter accept'
    _nft_rule input \
        'icmp type destination-unreachable icmp code frag-needed' \
        'counter accept'
    _nft_rule input \
        'meta nfproto ipv6 icmpv6 type packet-too-big counter accept'
    _nft_rule input \
        'iifname "vp_*" ip saddr 169.254.240.0/22' \
        'ct state established,related counter accept'
    _nft_rule input \
        "iifname \"vp_*\" ip saddr 169.254.240.0/22" \
        "ip daddr ${P2P_SUBNET} counter accept"
    _nft_rule input 'iifname "ws-inet" ip saddr 10.255.255.0/24 counter accept'
    _nft_rule input \
        "iifname \"ws-inet\" ip saddr ${rfc1918_v4} counter drop"
    _nft_rule input \
        'iifname "ws-inet" ip6 saddr { fc00::/7, ff00::/8 } counter drop'
    _nft_rule input 'ct state established,related counter accept'
    _nft_rule input 'iifname "ws-inet" meta nfproto ipv4 counter accept'
    if [[ -n "${ws_inet_v6}" ]]; then
        _nft_rule input 'iifname "ws-inet" meta nfproto ipv6 counter accept'
        _nft_rule input \
            'iifname "ws-inet" icmpv6 type { 1, 2, 3, 4 } counter accept'
    fi
    _nft_rule input 'iifname "wg-p2p" counter accept'
    _nft_rule input \
        'meta nfproto ipv4 udp sport 67 udp dport 68 counter accept'
    _nft_rule input \
        'meta nfproto ipv6 udp sport 547 udp dport 546 counter accept'
    _nft_rule input \
        "ip6 saddr fe80::/10 meta l4proto ipv6-icmp" \
        "icmpv6 type ${icmp_in} counter accept"
    _nft_rule input \
        'iifname != "ws-inet" ip saddr @excludes_v4 counter accept'
    _nft_rule input \
        'iifname != "ws-inet" ip6 saddr @excludes_v6 counter accept'

    if ((ALLOW_LAN_BYPASS == 1)); then
        _nft_rule input \
            'iifname != "ws-inet" ip saddr 10.255.255.0/24 counter drop'
        _nft_rule input \
            'iifname != "ws-inet" ip daddr 224.0.0.251 udp dport 5353' \
            'counter accept'
        _nft_rule input \
            'iifname != "ws-inet" ip6 daddr ff02::fb udp dport 5353' \
            'counter accept'
        _nft_rule input \
            "iifname != \"ws-inet\" ip saddr ${rfc1918_v4} counter accept"
        _nft_rule input \
            'iifname != "ws-inet" ip6 saddr { fc00::/7, fe80::/10, ff00::/8 }' \
            'counter accept'
    fi

    _nft_rule output 'tcp flags syn tcp option maxseg size set rt mtu'
    _nft_rule output 'oifname "lo" counter accept'
    _nft_rule output 'oifname "vp_*" ip daddr 169.254.240.0/22 counter accept'
    _nft_rule output \
        'oifname "ws-inet" ip daddr 10.255.255.0/24 counter accept'
    _nft_rule output \
        "oifname \"ws-inet\" ip daddr ${rfc1918_v4} counter drop"
    _nft_rule output \
        'oifname "ws-inet" ip6 daddr { fc00::/7, ff00::/8 } counter drop'
    if [[ -n "${ws_inet_v6}" ]]; then
        _nft_rule output \
            'oifname { "ws-inet", "wg-p2p" } ct state' \
            'established,related counter accept'
    else
        _nft_rule output \
            'oifname { "ws-inet", "wg-p2p" } meta nfproto ipv4' \
            'ct state established,related counter accept'
    fi
    _nft_rule output \
        "ip daddr ${P2P_SUBNET} oifname != \"wg-p2p\" counter drop"
    _nft_rule output \
        "oifname \"wg-p2p\" ip daddr ${P2P_SUBNET} counter accept"
    _nft_rule output 'oifname "ws-inet" meta nfproto ipv4 counter accept'
    if [[ -n "${ws_inet_v6}" ]]; then
        _nft_rule output 'oifname "ws-inet" meta nfproto ipv6 counter accept'
    fi
    _nft_rule output \
        'oifname != "ws-inet" meta l4proto { tcp, udp }' \
        'th dport { 137, 138, 5355 } counter drop'
    _nft_rule output \
        'meta nfproto ipv4 udp sport 68 udp dport 67 counter accept'
    _nft_rule output \
        'meta nfproto ipv6 udp sport 546 udp dport 547 counter accept'
    _nft_rule output \
        "ip6 daddr { fe80::/10, ff02::/16 } meta l4proto ipv6-icmp" \
        "icmpv6 type ${icmp_out} counter accept"
    _nft_rule output \
        'meta l4proto udp meta mark & 0xfff00 == 0x51800 counter accept'
    _nft_rule output \
        "meta skuid 0 ip daddr @api_ips tcp dport ${api_port} counter accept"
    _nft_rule output \
        'oifname != "ws-inet" ip daddr @excludes_v4 counter accept'
    _nft_rule output \
        'oifname != "ws-inet" ip6 daddr @excludes_v6 counter accept'

    if ((ALLOW_LAN_BYPASS == 1)); then
        _nft_rule output \
            'oifname != "ws-inet" ip daddr 10.255.255.0/24 counter drop'
        _nft_rule output \
            'oifname != "ws-inet" ip daddr 224.0.0.251 udp dport 5353' \
            'counter accept'
        _nft_rule output \
            'oifname != "ws-inet" ip6 daddr ff02::fb udp dport 5353' \
            'counter accept'
        _nft_rule output \
            "oifname != \"ws-inet\" ip daddr ${rfc1918_v4} counter accept"
        _nft_rule output \
            'oifname != "ws-inet" ip6 daddr { fc00::/7, fe80::/10, ff00::/8 }' \
            'counter accept'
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
    _gcm_fp_clear dns_guard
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
    _gcm_fp_clear dns_guard
}

_del_rules_for_prefs() {
    (($# > 0)) || return 0
    local fam batch pref prefs=""
    for pref in "$@"; do
        prefs+="${prefs:+ }${pref}"
    done

    for fam in -4 -6; do
        batch="$(
            { _run_ip "${fam}" rule list 2>/dev/null || true; } |
                awk -F: -v prefs="${prefs}" '
                    BEGIN {
                        n = split(prefs, a, " ")
                        for (i = 1; i <= n; i++) want[a[i]] = 1
                    }
                    NF >= 2 && ($1 in want) { print "rule del pref " $1 }
                '
        )"
        if [[ -n "${batch}" ]]; then
            _run_ip "${fam}" -force -batch - <<<"${batch}" 2>/dev/null || true
        fi
    done
}

_clear_gcm_rules() {
    _del_rules_for_prefs "${GCM_RULE_PREFS[@]}"
}

rules_suspend_catchall() {
    ((GCM_DRY_RUN == 1)) && return 0
    _del_rules_for_prefs 50 600
}

fw_apply_boot_lock() {
    ((GCM_DRY_RUN == 1)) && return 0
    ((${WS_INET_ENABLED:-1} == 1)) || return 0
    fw_apply_ruleset "" "" "" 443
}

rules_install() {
    local has_wg_p2p="${1:-0}"
    local has_v6="${2:-0}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would install ip rules (50..600)"
        return 0
    fi

    _run_ip -4 route replace default dev ws-inet table "${TABLE_INET}"
    _run_ip -4 route replace blackhole default metric 10000 \
        table "${TABLE_INET}"
    if ((has_v6 == 1)); then
        _run_ip -6 route replace default dev ws-inet table "${TABLE_INET}"
    else
        _run_ip -6 route del default table "${TABLE_INET}" 2>/dev/null || true
    fi
    _run_ip -6 route replace blackhole default metric 10000 \
        table "${TABLE_INET}"

    if ((has_wg_p2p == 1)); then
        _run_ip -4 route replace "${P2P_SUBNET}" dev wg-p2p \
            table "${TABLE_P2P}"
    else
        _run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
    fi

    local batch_v4="" batch_v6=""
    _clear_gcm_rules

    batch_v4+="rule add to 10.255.255.0/24 lookup ${TABLE_INET} pref 50"$'\n'
    batch_v4+="rule add to ${P2P_SUBNET} lookup ${TABLE_P2P} pref 100"$'\n'
    batch_v4+="rule add to ${P2P_SUBNET} blackhole pref 101"$'\n'
    batch_v4+="rule add suppress_prefixlength 0 lookup main pref 200"$'\n'
    batch_v6+="rule add suppress_prefixlength 0 lookup main pref 200"$'\n'

    local cidr
    for cidr in "${GCM_EXCLUDES_V4[@]}"; do
        batch_v4+="rule add to ${cidr} lookup main pref 300"$'\n'
        batch_v4+="rule add to ${cidr} blackhole pref 301"$'\n'
    done
    for cidr in "${GCM_EXCLUDES_V6[@]}"; do
        batch_v6+="rule add to ${cidr} lookup main pref 300"$'\n'
        batch_v6+="rule add to ${cidr} blackhole pref 301"$'\n'
    done

    batch_v4+="rule add fwmark 0x51800/0xfff00 lookup main pref 500"$'\n'
    batch_v6+="rule add fwmark 0x51800/0xfff00 lookup main pref 501"$'\n'
    batch_v4+="rule add not fwmark 0x51800/0xfff00 lookup ${TABLE_INET}"
    batch_v4+=" pref 600"$'\n'
    # Keep IPv6 catchall so blackhole default catches leaks on v4-only.
    batch_v6+="rule add not fwmark 0x51800/0xfff00 lookup ${TABLE_INET}"
    batch_v6+=" pref 600"$'\n'

    _run_ip -4 -batch - <<<"${batch_v4}"
    _run_ip -6 -batch - <<<"${batch_v6}"
}

rules_install_p2p_only() {
    local has_ws_p2p="${1:-0}"
    local has_wg_p2p="${2:-0}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would install P2P-only ip rules"
        return 0
    fi

    _run_ip -4 route flush table "${TABLE_INET}" 2>/dev/null || true
    _run_ip -6 route flush table "${TABLE_INET}" 2>/dev/null || true
    if ((has_wg_p2p == 1)); then
        _run_ip -4 route replace "${P2P_SUBNET}" dev wg-p2p \
            table "${TABLE_P2P}"
    else
        _run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
    fi

    local batch_v4=""
    _clear_gcm_rules
    batch_v4+="rule add to ${P2P_SUBNET} lookup ${TABLE_P2P} pref 100"$'\n'
    batch_v4+="rule add to ${P2P_SUBNET} blackhole pref 101"$'\n'
    if ((has_ws_p2p == 1)); then
        batch_v4+="rule add fwmark 0x51800/0xfff00 lookup main pref 500"$'\n'
    fi
    _run_ip -4 -batch - <<<"${batch_v4}"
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
    local has_v6="${3:-0}"
    local peers_f="${4:-}"
    unbound_dns_apply "${iface}" "${robert_dns}" "${has_v6}" "${peers_f}"
}

dns_revert() {
    local iface="${1:?missing iface}"
    unbound_dns_revert "${iface}"
}
