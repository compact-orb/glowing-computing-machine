# shellcheck shell=bash
# Policy routing (ip rule), nftables inet gcm kill switch, and DNS control.

[[ -n "${_GCM_ROUTING_FW_LOADED:-}" ]] && return 0
readonly _GCM_ROUTING_FW_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    if [[ ! -L "${BASH_SOURCE[0]}" &&
        -r "${BASH_SOURCE[0]%/*}/lib_dir.sh" ]]; then
        # shellcheck source=../lib/lib_dir.sh
        source "${BASH_SOURCE[0]%/*}/lib_dir.sh"
    else
        _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
        unset _gcm_self
    fi
fi
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi
if [[ -z "${_GCM_UNBOUND_DNS_LOADED:-}" ]]; then
    # shellcheck source=../lib/unbound_dns.sh
    source "${GCM_LIB_DIR}/unbound_dns.sh"
fi
if [[ -z "${_GCM_WS_HTTP_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_http.sh
    source "${GCM_LIB_DIR}/ws_http.sh"
fi

_rfw_load_android_fw() {
    if [[ -z "${_GCM_ANDROID_FW_LOADED:-}" ]]; then
        # shellcheck source=../lib/android_fw.sh
        source "${GCM_LIB_DIR}/android_fw.sh"
    fi
}

_rfw_load_android_net() {
    if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
        # shellcheck source=../lib/android_net.sh
        source "${GCM_LIB_DIR}/android_net.sh"
    fi
}

_rfw_load_android_dns() {
    if [[ -z "${_GCM_ANDROID_DNS_LOADED:-}" ]]; then
        # shellcheck source=../lib/android_dns.sh
        source "${GCM_LIB_DIR}/android_dns.sh"
    fi
}

api_host_and_port() {
    local url
    url="$(ws_api_base)"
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
    IFS='|' read -r host port < <(api_host_and_port)
    if is_valid_ipv4 "${host}"; then
        printf '%s\n' "${host}"
        return 0
    fi
    local resolved
    if gcm_is_android; then
        _rfw_load_android_dns
        resolved="$(android_resolve_api_ips "${host}" || true)"
    else
        resolved="$(
            getent ahostsv4 "${host}" 2>/dev/null |
                awk '!seen[$1]++ {print $1}' || true
        )"
    fi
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
    if gcm_is_android; then
        _rfw_load_android_fw
        android_fw_temp_allow_boot_dns
        return $?
    fi
    ((GCM_DRY_RUN == 1)) && return 0
    if run_nft list chain "${GCM_NFT_TABLE}" dns_guard >/dev/null 2>&1; then
        run_nft flush chain "${GCM_NFT_TABLE}" dns_guard
        run_nft add rule "${GCM_NFT_TABLE}" dns_guard \
            'meta l4proto { tcp, udp } th dport 53 counter accept'
    fi
    if run_nft list chain "${GCM_NFT_TABLE}" output >/dev/null 2>&1; then
        run_nft insert rule "${GCM_NFT_TABLE}" output \
            'meta l4proto { tcp, udp } th dport 53 counter accept'
    fi
    gcm_fp_clear dns_guard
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
    local table="$1"
    local name="$2"
    local spec="${3:-}"
    if [[ -n "${spec}" ]]; then
        printf 'add chain %s %s { %s }\n' "${table}" "${name}" "${spec}"
    else
        printf 'add chain %s %s\n' "${table}" "${name}"
    fi
    printf 'flush chain %s %s\n' "${table}" "${name}"
}

_nft_rule() {
    local table="$1"
    local chain="$2"
    shift 2
    local IFS=' '
    printf 'add rule %s %s %s\n' "${table}" "${chain}" "$*"
}

_fw_emit_dns_guard_rules() {
    local table="$1"
    local dns_mode="$2"
    local has_v6="$3"
    local has_d4="$4"
    local has_d6="$5"
    # Block non-loopback :53/:853 before conntrack established/related so
    # pre-existing flows or direct plaintext queries cannot leak.
    _nft_rule "${table}" dns_guard 'oifname "lo" counter accept'
    _nft_rule "${table}" dns_guard \
        "oifname \"${GCM_APP_IF_PREFIX}*\" ip daddr ${GCM_APP_SUBNET}" \
        'counter accept'
    if [[ "${dns_mode}" == "dot" ]] &&
        ((has_d4 > 0 || (has_v6 == 1 && has_d6 > 0))); then
        if ((has_d4 > 0)); then
            _nft_rule "${table}" dns_guard \
                "oifname \"${GCM_IF_INET}\" ip daddr @dns_upstreams_v4" \
                'tcp dport 853 counter accept'
        fi
        if ((has_v6 == 1 && has_d6 > 0)); then
            _nft_rule "${table}" dns_guard \
                "oifname \"${GCM_IF_INET}\" ip6 daddr @dns_upstreams_v6" \
                'tcp dport 853 counter accept'
        fi
    else
        _nft_rule "${table}" dns_guard \
            "oifname \"${GCM_IF_INET}\" ip daddr ${GCM_ROBERT_DNS_SUBNET}" \
            'meta l4proto { tcp, udp } th dport 53 counter accept'
    fi
    _nft_rule "${table}" dns_guard \
        'meta l4proto { tcp, udp } th dport { 53, 853 } counter drop'
}

fw_sync_dns_guard() {
    if gcm_is_android; then
        _rfw_load_android_fw
        android_fw_sync_dns_guard "$@"
        return $?
    fi
    local has_v6="${1:-0}"
    ((GCM_DRY_RUN == 1)) && return 0
    run_nft list table "${GCM_NFT_TABLE}" >/dev/null 2>&1 || return 0

    local -a dns4=() dns6=()
    local peers_f="" dns_mode="" _dns_dom="" _dns_ups=""
    peers_f="$(find_peers_json || true)"
    dns_effective_policy "${peers_f}" dns_mode _dns_dom _dns_ups
    dns_upstream_ips dns4 dns6 "${peers_f}" "${_dns_ups}"

    local d4_str="" d6_str=""
    _join_nft_elements d4_str "${dns4[@]}"
    _join_nft_elements d6_str "${dns6[@]}"

    local fp
    fp="$(gcm_fp_hash "${has_v6}" "${dns_mode}" "${d4_str}" "${d6_str}")"
    if gcm_fp_matches "dns_guard" "${fp}"; then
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
        _fw_emit_dns_guard_rules "${GCM_NFT_TABLE}" "${dns_mode}" "${has_v6}" \
            "${#dns4[@]}" "${#dns6[@]}"
    } | run_nft -f - || return 1
    gcm_fp_write "dns_guard" "${fp}"
}

_fw_emit_sets() {
    local table="$1"
    local ex4_str="$2" ex6_str="$3" d4_str="$4" d6_str="$5" api_str="$6"
    local s_ex4="add set ${table} excludes_v4"
    local s_ex6="add set ${table} excludes_v6"
    printf '%s\n' \
        "add table ${table}" \
        "${s_ex4} { type ipv4_addr; flags interval; auto-merge; }" \
        "flush set ${table} excludes_v4" \
        "${s_ex6} { type ipv6_addr; flags interval; auto-merge; }" \
        "flush set ${table} excludes_v6" \
        "add set ${table} dns_upstreams_v4 { type ipv4_addr; }" \
        "flush set ${table} dns_upstreams_v4" \
        "add set ${table} dns_upstreams_v6 { type ipv6_addr; }" \
        "flush set ${table} dns_upstreams_v6" \
        "add set ${table} api_ips { type ipv4_addr; }" \
        "flush set ${table} api_ips"
    if [[ -n "${ex4_str}" ]]; then
        printf 'add element %s excludes_v4 %s\n' "${table}" "${ex4_str}"
    fi
    if [[ -n "${ex6_str}" ]]; then
        printf 'add element %s excludes_v6 %s\n' "${table}" "${ex6_str}"
    fi
    if [[ -n "${d4_str}" ]]; then
        printf 'add element %s dns_upstreams_v4 %s\n' "${table}" "${d4_str}"
    fi
    if [[ -n "${d6_str}" ]]; then
        printf 'add element %s dns_upstreams_v6 %s\n' "${table}" "${d6_str}"
    fi
    if [[ -n "${api_str}" ]]; then
        printf 'add element %s api_ips %s\n' "${table}" "${api_str}"
    fi
}

_fw_emit_chains() {
    local table="$1"
    _nft_add_chain "${table}" wg_raw_pre \
        "type filter hook prerouting priority -300;"
    _nft_add_chain "${table}" wg_mangle_post \
        "type filter hook postrouting priority -150;"
    _nft_add_chain "${table}" wg_mangle_pre \
        "type filter hook prerouting priority -150;"
    _nft_add_chain "${table}" dns_guard \
        "type filter hook output priority -25; policy accept;"
    _nft_add_chain "${table}" input \
        "type filter hook input priority -10; policy drop;"
    _nft_add_chain "${table}" output \
        "type filter hook output priority -10; policy drop;"
    _nft_add_chain "${table}" forward \
        "type filter hook forward priority -10; policy accept;"
}

_fw_emit_forward_rules() {
    local table="$1"
    _nft_rule "${table}" forward 'ct state established,related counter accept'
    _nft_rule "${table}" forward \
        'tcp flags syn tcp option maxseg size set rt mtu'
    _nft_rule "${table}" forward \
        "iifname \"${GCM_IF_P2P}\" oifname \"${GCM_APP_IF_PREFIX}*\"" \
        "ip saddr ${P2P_SUBNET} counter accept"
    _nft_rule "${table}" forward \
        "iifname \"${GCM_APP_IF_PREFIX}*\" oifname \"${GCM_IF_P2P}\"" \
        "ip daddr ${P2P_SUBNET} counter accept"
    _nft_rule "${table}" forward \
        "iifname { \"${GCM_IF_INET}\", \"${GCM_IF_P2P}\" } counter drop"
    _nft_rule "${table}" forward \
        "oifname { \"${GCM_IF_INET}\", \"${GCM_IF_P2P}\" } counter drop"
}

_fw_emit_wg_raw_pre_rules() {
    local table="$1"
    local ws_inet_v4="${2:-}" ws_inet_v6="${3:-}" wg_p2p_v4="${4:-}"
    if [[ -n "${ws_inet_v4}" ]]; then
        _nft_rule "${table}" wg_raw_pre \
            "iifname != \"${GCM_IF_INET}\" ip daddr ${ws_inet_v4}" \
            "fib saddr type != local counter drop"
    fi
    if [[ -n "${ws_inet_v6}" ]]; then
        _nft_rule "${table}" wg_raw_pre \
            "iifname != \"${GCM_IF_INET}\" ip6 daddr ${ws_inet_v6}" \
            "fib saddr type != local counter drop"
    fi
    if [[ -n "${wg_p2p_v4}" ]]; then
        _nft_rule "${table}" wg_raw_pre \
            "iifname != \"${GCM_IF_P2P}\" ip daddr ${wg_p2p_v4}" \
            "fib saddr type != local counter drop"
    fi
}

fw_sync_wg_raw_pre() {
    if gcm_is_android; then
        _rfw_load_android_fw
        android_fw_sync_wg_raw_pre "$@"
        return $?
    fi
    local ws_inet_v4="${1:-}"
    local ws_inet_v6="${2:-}"
    local wg_p2p_v4="${3:-}"
    ((GCM_DRY_RUN == 1)) && return 0

    [[ -z "${ws_inet_v4}" ]] || is_valid_cidr "${ws_inet_v4}" ||
        die "Invalid ws_inet_v4 '${ws_inet_v4}'."
    [[ -z "${ws_inet_v6}" ]] || is_valid_cidr "${ws_inet_v6}" ||
        die "Invalid ws_inet_v6 '${ws_inet_v6}'."
    [[ -z "${wg_p2p_v4}" ]] || is_valid_cidr "${wg_p2p_v4}" ||
        die "Invalid wg_p2p_v4 '${wg_p2p_v4}'."
    run_nft list table "${GCM_NFT_TABLE}" >/dev/null 2>&1 || return 0

    local fp
    fp="$(gcm_fp_hash "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}")"
    if gcm_fp_matches "wg_raw_pre" "${fp}"; then
        log_debug "wg_raw_pre fingerprint unchanged; skipping nft flush."
        return 0
    fi

    {
        printf 'flush chain %s wg_raw_pre\n' "${GCM_NFT_TABLE}"
        _fw_emit_wg_raw_pre_rules "${GCM_NFT_TABLE}" "${ws_inet_v4}" \
            "${ws_inet_v6}" "${wg_p2p_v4}"
    } | run_nft -f - || return 1
    gcm_fp_write "wg_raw_pre" "${fp}"
}

_fw_emit_raw_mangle_rules() {
    local table="$1"
    local ws_inet_v4="$2" ws_inet_v6="$3" wg_p2p_v4="$4"
    _fw_emit_wg_raw_pre_rules "${table}" "${ws_inet_v4}" \
        "${ws_inet_v6}" "${wg_p2p_v4}"

    _nft_rule "${table}" wg_mangle_post \
        "meta l4proto udp meta mark & ${GCM_FWMARK_MASK} ==" \
        "${GCM_FWMARK_DOMAIN} ct mark set meta mark"
    _nft_rule "${table}" wg_mangle_pre \
        "meta l4proto udp ct mark & ${GCM_FWMARK_MASK} ==" \
        "${GCM_FWMARK_DOMAIN} meta mark set ct mark"
}

_fw_emit_lan_bypass_rules() {
    local table="$1" chain="$2" if_dir="$3" addr_dir="$4" rfc1918_v4="$5"
    ((ALLOW_LAN_BYPASS == 1)) || return 0
    _nft_rule "${table}" "${chain}" \
        "${if_dir} != \"${GCM_IF_INET}\" ip ${addr_dir}" \
        "${GCM_ROBERT_DNS_SUBNET} counter drop"
    _nft_rule "${table}" "${chain}" \
        "${if_dir} != \"${GCM_IF_INET}\" ip daddr 224.0.0.251 udp dport 5353" \
        'counter accept'
    _nft_rule "${table}" "${chain}" \
        "${if_dir} != \"${GCM_IF_INET}\" ip6 daddr ff02::fb udp dport 5353" \
        'counter accept'
    _nft_rule "${table}" "${chain}" \
        "${if_dir} != \"${GCM_IF_INET}\" ip ${addr_dir} ${rfc1918_v4}" \
        'counter accept'
    _nft_rule "${table}" "${chain}" \
        "${if_dir} != \"${GCM_IF_INET}\" ip6 ${addr_dir}" \
        '{ fc00::/7, fe80::/10, ff00::/8 } counter accept'
}

_fw_emit_input_rules() {
    local table="$1" ws_inet_v6="$2" rfc1918_v4="$3"
    local nd_in="nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert"
    local mld_types="mld-listener-query, mld-listener-report"
    local icmp_in="{ ${nd_in}, ${mld_types}, mld2-listener-report }"

    _nft_rule "${table}" input 'iifname "lo" counter accept'
    _nft_rule "${table}" input \
        'icmp type destination-unreachable icmp code frag-needed' \
        'counter accept'
    _nft_rule "${table}" input \
        'meta nfproto ipv6 icmpv6 type packet-too-big counter accept'
    _nft_rule "${table}" input \
        "iifname \"${GCM_APP_IF_PREFIX}*\" ip saddr ${GCM_APP_SUBNET}" \
        'ct state established,related counter accept'
    _nft_rule "${table}" input \
        "iifname \"${GCM_APP_IF_PREFIX}*\" ip saddr ${GCM_APP_SUBNET}" \
        "ip daddr ${P2P_SUBNET} counter accept"
    _nft_rule "${table}" input \
        "iifname \"${GCM_IF_INET}\" ip saddr ${GCM_ROBERT_DNS_SUBNET}" \
        'counter accept'
    _nft_rule "${table}" input \
        "iifname \"${GCM_IF_INET}\" ip saddr ${rfc1918_v4} counter drop"
    _nft_rule "${table}" input \
        "iifname \"${GCM_IF_INET}\" ip6 saddr { fc00::/7, ff00::/8 }" \
        'counter drop'
    _nft_rule "${table}" input 'ct state established,related counter accept'
    _nft_rule "${table}" input \
        "iifname \"${GCM_IF_INET}\" meta nfproto ipv4 counter accept"
    if [[ -n "${ws_inet_v6}" ]]; then
        _nft_rule "${table}" input \
            "iifname \"${GCM_IF_INET}\" meta nfproto ipv6 counter accept"
        _nft_rule "${table}" input \
            "iifname \"${GCM_IF_INET}\" icmpv6 type { 1, 2, 3, 4 }" \
            'counter accept'
    fi
    _nft_rule "${table}" input "iifname \"${GCM_IF_P2P}\" counter accept"
    _nft_rule "${table}" input \
        'meta nfproto ipv4 udp sport 67 udp dport 68 counter accept'
    _nft_rule "${table}" input \
        'meta nfproto ipv6 udp sport 547 udp dport 546 counter accept'
    _nft_rule "${table}" input \
        "ip6 saddr fe80::/10 meta l4proto ipv6-icmp" \
        "icmpv6 type ${icmp_in} counter accept"
    _nft_rule "${table}" input \
        "iifname != \"${GCM_IF_INET}\" ip saddr @excludes_v4 counter accept"
    _nft_rule "${table}" input \
        "iifname != \"${GCM_IF_INET}\" ip6 saddr @excludes_v6 counter accept"
    _fw_emit_lan_bypass_rules "${table}" input iifname saddr "${rfc1918_v4}"
}

_fw_emit_output_rules() {
    local table="$1" ws_inet_v6="$2" api_port="$3" rfc1918_v4="$4"
    local mld_types="mld-listener-query, mld-listener-report"
    local nd_out="nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert"
    local icmp_out="{ ${nd_out}, ${mld_types}, mld2-listener-report }"

    _nft_rule "${table}" output \
        'tcp flags syn tcp option maxseg size set rt mtu'
    _nft_rule "${table}" output 'oifname "lo" counter accept'
    _nft_rule "${table}" output \
        "oifname \"${GCM_APP_IF_PREFIX}*\" ip daddr ${GCM_APP_SUBNET}" \
        'counter accept'
    _nft_rule "${table}" output \
        "oifname \"${GCM_IF_INET}\" ip daddr ${GCM_ROBERT_DNS_SUBNET}" \
        'counter accept'
    _nft_rule "${table}" output \
        "oifname \"${GCM_IF_INET}\" ip daddr ${rfc1918_v4} counter drop"
    _nft_rule "${table}" output \
        "oifname \"${GCM_IF_INET}\" ip6 daddr { fc00::/7, ff00::/8 }" \
        'counter drop'
    if [[ -n "${ws_inet_v6}" ]]; then
        _nft_rule "${table}" output \
            "oifname { \"${GCM_IF_INET}\", \"${GCM_IF_P2P}\" } ct state" \
            'established,related counter accept'
    else
        _nft_rule "${table}" output \
            "oifname { \"${GCM_IF_INET}\", \"${GCM_IF_P2P}\" }" \
            'meta nfproto ipv4 ct state established,related counter accept'
    fi
    _nft_rule "${table}" output \
        "ip daddr ${P2P_SUBNET} oifname != \"${GCM_IF_P2P}\" counter drop"
    _nft_rule "${table}" output \
        "oifname \"${GCM_IF_P2P}\" ip daddr ${P2P_SUBNET} counter accept"
    _nft_rule "${table}" output \
        "oifname \"${GCM_IF_INET}\" meta nfproto ipv4 counter accept"
    if [[ -n "${ws_inet_v6}" ]]; then
        _nft_rule "${table}" output \
            "oifname \"${GCM_IF_INET}\" meta nfproto ipv6 counter accept"
    fi
    _nft_rule "${table}" output \
        "oifname != \"${GCM_IF_INET}\" meta l4proto { tcp, udp }" \
        'th dport { 137, 138, 5355 } counter drop'
    _nft_rule "${table}" output \
        'meta nfproto ipv4 udp sport 68 udp dport 67 counter accept'
    _nft_rule "${table}" output \
        'meta nfproto ipv6 udp sport 546 udp dport 547 counter accept'
    _nft_rule "${table}" output \
        "ip6 daddr { fe80::/10, ff02::/16 } meta l4proto ipv6-icmp" \
        "icmpv6 type ${icmp_out} counter accept"
    _nft_rule "${table}" output \
        "meta l4proto udp meta mark & ${GCM_FWMARK_MASK} ==" \
        "${GCM_FWMARK_DOMAIN} counter accept"
    _nft_rule "${table}" output \
        "meta skuid 0 ip daddr @api_ips tcp dport ${api_port} counter accept"
    _nft_rule "${table}" output \
        "oifname != \"${GCM_IF_INET}\" ip daddr @excludes_v4 counter accept"
    _nft_rule "${table}" output \
        "oifname != \"${GCM_IF_INET}\" ip6 daddr @excludes_v6 counter accept"
    _fw_emit_lan_bypass_rules "${table}" output oifname daddr "${rfc1918_v4}"
}

fw_render_ruleset() {
    local ws_inet_v4="${1:-}"
    local ws_inet_v6="${2:-}"
    local wg_p2p_v4="${3:-}"
    local api_port="${4:-443}"
    shift 4 || true
    local -a raw_api_ips=("$@")

    is_valid_port "${api_port}" ||
        die "Invalid api_port '${api_port}'."
    [[ -z "${ws_inet_v4}" ]] || is_valid_cidr "${ws_inet_v4}" ||
        die "Invalid ws_inet_v4 '${ws_inet_v4}'."
    [[ -z "${ws_inet_v6}" ]] || is_valid_cidr "${ws_inet_v6}" ||
        die "Invalid ws_inet_v6 '${ws_inet_v6}'."
    [[ -z "${wg_p2p_v4}" ]] || is_valid_cidr "${wg_p2p_v4}" ||
        die "Invalid wg_p2p_v4 '${wg_p2p_v4}'."
    local -a api_ips=()
    local _aip
    for _aip in "${raw_api_ips[@]}"; do
        [[ -n "${_aip}" ]] || continue
        is_valid_ipv4 "${_aip}" ||
            die "Invalid API IP '${_aip}'."
        api_ips+=("${_aip}")
    done

    local -a dns4=() dns6=()
    local peers_f="" dns_mode="" _dns_dom="" _dns_ups=""
    peers_f="$(find_peers_json || true)"
    dns_effective_policy "${peers_f}" dns_mode _dns_dom _dns_ups
    dns_upstream_ips dns4 dns6 "${peers_f}" "${_dns_ups}"

    local ex4_str ex6_str api_str d4_str d6_str
    _join_nft_elements ex4_str "${GCM_EXCLUDES_V4[@]}"
    _join_nft_elements ex6_str "${GCM_EXCLUDES_V6[@]}"
    _join_nft_elements api_str "${api_ips[@]}"
    _join_nft_elements d4_str "${dns4[@]}"
    _join_nft_elements d6_str "${dns6[@]}"

    local has_v6=0
    [[ -n "${ws_inet_v6}" ]] && has_v6=1
    local rfc1918_v4="{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,"
    rfc1918_v4+=" 169.254.0.0/16, 224.0.0.0/4 }"

    _fw_emit_sets "${GCM_NFT_TABLE}" "${ex4_str}" "${ex6_str}" \
        "${d4_str}" "${d6_str}" "${api_str}"
    _fw_emit_chains "${GCM_NFT_TABLE}"
    _fw_emit_forward_rules "${GCM_NFT_TABLE}"
    _fw_emit_raw_mangle_rules "${GCM_NFT_TABLE}" "${ws_inet_v4}" \
        "${ws_inet_v6}" "${wg_p2p_v4}"
    _fw_emit_dns_guard_rules "${GCM_NFT_TABLE}" "${dns_mode}" "${has_v6}" \
        "${#dns4[@]}" "${#dns6[@]}"
    _fw_emit_input_rules "${GCM_NFT_TABLE}" "${ws_inet_v6}" "${rfc1918_v4}"
    _fw_emit_output_rules "${GCM_NFT_TABLE}" "${ws_inet_v6}" "${api_port}" \
        "${rfc1918_v4}"
}

fw_apply_ruleset() {
    if gcm_is_android; then
        _rfw_load_android_fw
        android_fw_apply_ruleset "$@"
        return $?
    fi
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

    local -a ps=()
    local rc=0
    if fw_render_ruleset "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${api_ips[@]}" | run_nft -f -; then
        ps=("${PIPESTATUS[@]}")
    else
        ps=("${PIPESTATUS[@]}")
        rc=1
    fi
    if ((rc != 0 || ${ps[0]:-0} != 0 || ${ps[1]:-0} != 0)); then
        return 1
    fi
    gcm_fp_clear dns_guard wg_raw_pre
}

fw_flush_api_ips() {
    if gcm_is_android; then
        _rfw_load_android_fw
        android_fw_flush_api_ips
        return $?
    fi
    ((GCM_DRY_RUN == 1)) && return 0
    run_nft flush set "${GCM_NFT_TABLE}" api_ips 2>/dev/null || true
}

fw_teardown() {
    if gcm_is_android; then
        _rfw_load_android_fw
        android_fw_teardown
        return $?
    fi
    ((GCM_DRY_RUN == 1)) && return 0
    if run_nft list table "${GCM_NFT_TABLE}" >/dev/null 2>&1; then
        run_nft delete table "${GCM_NFT_TABLE}" || return 1
    fi
    gcm_fp_clear dns_guard wg_raw_pre
}

del_rules_for_prefs() {
    (($# > 0)) || return 0
    local fam batch pref prefs=""
    for pref in "$@"; do
        prefs+="${prefs:+ }${pref}"
    done

    for fam in -4 -6; do
        batch="$(
            { run_ip "${fam}" rule list 2>/dev/null || true; } |
                awk -F: -v prefs="${prefs}" '
                    BEGIN {
                        n = split(prefs, a, " ")
                        for (i = 1; i <= n; i++) want[a[i]] = 1
                    }
                    NF >= 2 && ($1 in want) { print "rule del pref " $1 }
                '
        )"
        if [[ -n "${batch}" ]]; then
            run_ip "${fam}" -force -batch - <<<"${batch}" 2>/dev/null || true
        fi
    done
}

clear_gcm_rules() {
    if gcm_is_android; then
        _rfw_load_android_net
        android_rules_clear
        return $?
    fi
    del_rules_for_prefs "${GCM_RULE_PREFS[@]}"
}

rules_suspend_catchall() {
    if gcm_is_android; then
        _rfw_load_android_net
        android_rules_suspend_catchall
        return $?
    fi
    ((GCM_DRY_RUN == 1)) && return 0
    del_rules_for_prefs 50 600
}

fw_apply_boot_lock() {
    ((GCM_DRY_RUN == 1)) && return 0
    ((${WS_INET_ENABLED:-1} == 1)) || return 0
    fw_apply_ruleset "" "" "" 443
}

rules_install() {
    if gcm_is_android; then
        _rfw_load_android_net
        android_rules_install "$@"
        return $?
    fi
    local has_wg_p2p="${1:-0}"
    local has_v6="${2:-0}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would install ip rules (50..600)"
        return 0
    fi

    run_ip -4 route replace default dev "${GCM_IF_INET}" \
        table "${TABLE_INET}" || return 1
    run_ip -4 route replace blackhole default metric 10000 \
        table "${TABLE_INET}" || return 1
    if ((has_v6 == 1)); then
        run_ip -6 route replace default dev "${GCM_IF_INET}" \
            table "${TABLE_INET}" || return 1
    else
        run_ip -6 route del default table "${TABLE_INET}" 2>/dev/null || true
    fi
    run_ip -6 route replace blackhole default metric 10000 \
        table "${TABLE_INET}" || return 1

    if ((has_wg_p2p == 1)); then
        run_ip -4 route replace "${P2P_SUBNET}" dev "${GCM_IF_P2P}" \
            table "${TABLE_P2P}" || return 1
    else
        run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
    fi

    local batch_v4="" batch_v6=""
    clear_gcm_rules

    batch_v4+="rule add to ${GCM_ROBERT_DNS_SUBNET}"
    batch_v4+=" lookup ${TABLE_INET} pref 50"$'\n'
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

    batch_v4+="rule add fwmark ${GCM_FWMARK_SPEC} lookup main pref 500"$'\n'
    batch_v6+="rule add fwmark ${GCM_FWMARK_SPEC} lookup main pref 501"$'\n'
    batch_v4+="rule add not fwmark ${GCM_FWMARK_SPEC} lookup ${TABLE_INET}"
    batch_v4+=" pref 600"$'\n'
    # Keep IPv6 catchall so blackhole default catches leaks on v4-only.
    batch_v6+="rule add not fwmark ${GCM_FWMARK_SPEC} lookup ${TABLE_INET}"
    batch_v6+=" pref 600"$'\n'

    run_ip -4 -batch - <<<"${batch_v4}" || return 1
    run_ip -6 -batch - <<<"${batch_v6}" || return 1
}

rules_install_p2p_only() {
    if gcm_is_android; then
        _rfw_load_android_net
        android_rules_install_p2p_only "$@"
        return $?
    fi
    local has_ws_p2p="${1:-0}"
    local has_wg_p2p="${2:-0}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would install P2P-only ip rules"
        return 0
    fi

    run_ip -4 route flush table "${TABLE_INET}" 2>/dev/null || true
    run_ip -6 route flush table "${TABLE_INET}" 2>/dev/null || true
    if ((has_wg_p2p == 1)); then
        run_ip -4 route replace "${P2P_SUBNET}" dev "${GCM_IF_P2P}" \
            table "${TABLE_P2P}" || return 1
    else
        run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
    fi

    local batch_v4=""
    clear_gcm_rules
    batch_v4+="rule add to ${P2P_SUBNET} lookup ${TABLE_P2P} pref 100"$'\n'
    batch_v4+="rule add to ${P2P_SUBNET} blackhole pref 101"$'\n'
    if ((has_ws_p2p == 1)); then
        batch_v4+="rule add fwmark ${GCM_FWMARK_SPEC}"
        batch_v4+=" lookup main pref 500"$'\n'
    fi
    run_ip -4 -batch - <<<"${batch_v4}" || return 1
}

rules_teardown() {
    if gcm_is_android; then
        _rfw_load_android_net
        android_rules_teardown "$@"
        return $?
    fi
    ((GCM_DRY_RUN == 1)) && return 0
    clear_gcm_rules
    run_ip -4 route flush table "${TABLE_INET}" 2>/dev/null || true
    run_ip -6 route flush table "${TABLE_INET}" 2>/dev/null || true
    run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
}

dns_apply() {
    local iface="${1:?missing iface}"
    local robert_dns="${2:-${GCM_ROBERT_DNS_DEFAULT}}"
    local has_v6="${3:-0}"
    local peers_f="${4:-}"
    unbound_dns_apply "${iface}" "${robert_dns}" "${has_v6}" "${peers_f}"
}

dns_revert() {
    local iface="${1:?missing iface}"
    unbound_dns_revert "${iface}"
}
