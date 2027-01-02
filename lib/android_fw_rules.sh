# shellcheck shell=bash
# Android iptables / ip6tables pure firewall rule emitters and constants.

[[ -n "${_GCM_ANDROID_FW_RULES_LOADED:-}" ]] && return 0
readonly _GCM_ANDROID_FW_RULES_LOADED=1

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
if [[ -z "${_GCM_COMMON_LOADED:-}" ]]; then
    # shellcheck source=../lib/common.sh
    source "${GCM_LIB_DIR}/common.sh"
fi
if [[ -z "${_GCM_CONFIG_LOADED:-}" ]]; then
    # shellcheck source=../lib/config.sh
    source "${GCM_LIB_DIR}/config.sh"
fi
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi

readonly -a _AFW_RFC1918_V4=(
    "10.0.0.0/8"
    "172.16.0.0/12"
    "192.168.0.0/16"
    "169.254.0.0/16"
    "224.0.0.0/4"
)
readonly -a _AFW_ULA_MCAST_V6=(
    "fc00::/7"
    "ff00::/8"
)
readonly -a _AFW_LAN_V6=(
    "fc00::/7"
    "fe80::/10"
    "ff00::/8"
)
readonly -a _AFW_DNS_GUARD_DROP_TUPLES=(
    "tcp:53"
    "udp:53"
    "tcp:853"
    "udp:853"
)
readonly -a _AFW_BOOT_DNS_TUPLES=(
    "udp:53"
    "tcp:53"
    "tcp:853"
)

_afw_emit_dns_guard_drops() {
    local tup="" proto="" port=""
    for tup in "${_AFW_DNS_GUARD_DROP_TUPLES[@]}"; do
        IFS=':' read -r proto port <<<"${tup}"
        printf -- '-A gcm_dns_guard -p %s -m %s --dport %s -j DROP\n' \
            "${proto}" "${proto}" "${port}"
    done
}

android_fw_emit_boot_dns_guard() {
    printf ':gcm_dns_guard - [0:0]\n'
    local tup="" proto="" port=""
    for tup in "${_AFW_BOOT_DNS_TUPLES[@]}"; do
        IFS=':' read -r proto port <<<"${tup}"
        printf -- '-A gcm_dns_guard -m owner --uid-owner 0 -p %s -m %s ' \
            "${proto}" "${proto}"
        printf -- '--dport %s -j ACCEPT\n' "${port}"
    done
    _afw_emit_dns_guard_drops
}

android_fw_emit_boot_dns_output_rule() {
    local proto="${1:?missing proto}"
    local port="${2:?missing port}"
    printf -- '-I gcm_output 1 -m owner --uid-owner 0 -p %s -m %s ' \
        "${proto}" "${proto}"
    printf -- '--dport %s -j ACCEPT\n' "${port}"
}

_afw_emit_mangle() {
    local fam="$1" ws_v4="$2" ws_v6="$3" wg_p2p_v4="$4"
    local with_tcpmss="${5:-1}"
    printf '*mangle\n'
    printf ':gcm_mangle_pre - [0:0]\n'
    printf ':gcm_mangle_fwd - [0:0]\n'
    if [[ "${fam}" == "v4" ]]; then
        if [[ -n "${ws_v4}" || -n "${wg_p2p_v4}" ]]; then
            printf '%s\n' '-A gcm_mangle_pre -i lo -j RETURN'
        fi
        if [[ -n "${ws_v4}" ]]; then
            local ip4="${ws_v4%%/*}"
            printf -- '-A gcm_mangle_pre ! -i %s ' "${GCM_IF_INET}"
            printf -- '-d %s/32 ! -s %s/32 -j DROP\n' "${ip4}" "${ip4}"
        fi
        if [[ -n "${wg_p2p_v4}" ]]; then
            local pip4="${wg_p2p_v4%%/*}"
            printf -- '-A gcm_mangle_pre ! -i %s ' "${GCM_IF_P2P}"
            printf -- '-d %s/32 ! -s %s/32 -j DROP\n' "${pip4}" "${pip4}"
        fi
    elif [[ -n "${ws_v6}" ]]; then
        local ip6="${ws_v6%%/*}"
        printf '%s\n' '-A gcm_mangle_pre -i lo -j RETURN'
        printf -- '-A gcm_mangle_pre ! -i %s ' "${GCM_IF_INET}"
        printf -- '-d %s/128 ! -s %s/128 -j DROP\n' "${ip6}" "${ip6}"
    fi
    if ((with_tcpmss == 1)); then
        printf -- '-A gcm_mangle_fwd -p tcp -m tcp --tcp-flags SYN,RST SYN '
        printf -- '-j TCPMSS --clamp-mss-to-pmtu\n'
    fi
    printf 'COMMIT\n'
}

android_fw_emit_mangle() {
    _afw_emit_mangle "$@"
}

_afw_emit_dns_guard_v4() {
    local dns_mode="$1" has_v6="$2" has_d6="$3"
    shift 3
    local -a dns4=("$@")
    printf ':gcm_dns_guard - [0:0]\n'
    printf '%s\n' '-A gcm_dns_guard -o lo -j ACCEPT'
    if [[ "${dns_mode}" == "dot" ]] &&
        ((${#dns4[@]} > 0 || (has_v6 == 1 && has_d6 > 0))); then
        local ip
        for ip in "${dns4[@]}"; do
            printf -- '-A gcm_dns_guard -o %s -d %s/32 -p tcp -m tcp ' \
                "${GCM_IF_INET}" "${ip}"
            printf -- '--dport 853 -j ACCEPT\n'
        done
    else
        printf -- '-A gcm_dns_guard -o %s -d %s -p tcp -m tcp ' \
            "${GCM_IF_INET}" "${GCM_ROBERT_DNS_SUBNET}"
        printf -- '--dport 53 -j ACCEPT\n'
        printf -- '-A gcm_dns_guard -o %s -d %s -p udp -m udp ' \
            "${GCM_IF_INET}" "${GCM_ROBERT_DNS_SUBNET}"
        printf -- '--dport 53 -j ACCEPT\n'
    fi
    _afw_emit_dns_guard_drops
}

android_fw_emit_dns_guard_v4() {
    _afw_emit_dns_guard_v4 "$@"
}

_afw_emit_dns_guard_v6() {
    local dns_mode="$1" has_v6="$2"
    shift 2
    local -a dns6=("$@")
    printf ':gcm_dns_guard - [0:0]\n'
    printf '%s\n' '-A gcm_dns_guard -o lo -j ACCEPT'
    if [[ "${dns_mode}" == "dot" ]] &&
        ((has_v6 == 1 && ${#dns6[@]} > 0)); then
        local ip
        for ip in "${dns6[@]}"; do
            printf -- '-A gcm_dns_guard -o %s -d %s/128 -p tcp -m tcp ' \
                "${GCM_IF_INET}" "${ip}"
            printf -- '--dport 853 -j ACCEPT\n'
        done
    fi
    _afw_emit_dns_guard_drops
}

android_fw_emit_dns_guard_v6() {
    _afw_emit_dns_guard_v6 "$@"
}

_afw_emit_ims_chains() {
    local _aic_fam="${1:?missing family (v4|v6)}"
    local -n _aic_nets="${2:?missing ims array}"
    printf ':gcm_ims_in - [0:0]\n'
    printf ':gcm_ims_out - [0:0]\n'
    local -A _aic_seen=()
    local _aic_ent="" _aic_if="" _aic_t4="" _aic_t6="" _aic_tbl=""
    for _aic_ent in "${_aic_nets[@]}"; do
        IFS='|' read -r _ _aic_if _aic_t4 _aic_t6 <<<"${_aic_ent}"
        if [[ "${_aic_fam}" == "v4" ]]; then
            _aic_tbl="${_aic_t4}"
        else
            _aic_tbl="${_aic_t6}"
        fi
        [[ -n "${_aic_tbl}" && -n "${_aic_if}" ]] || continue
        [[ -z "${_aic_seen["${_aic_if}"]:-}" ]] || continue
        _aic_seen["${_aic_if}"]=1
        printf -- '-A gcm_ims_in -i %s -j ACCEPT\n' "${_aic_if}"
        # 0xc0000/0xc0000 = AOSP PERMISSION_SYSTEM + PERMISSION_NETWORK bits.
        printf -- '-A gcm_ims_out -o %s -m mark --mark %s ' \
            "${_aic_if}" "${GCM_ANDROID_PERM_SYS_SPEC}"
        printf -- '-j ACCEPT\n'
        printf -- '-A gcm_ims_out -o %s -m owner --uid-owner 0 -j ACCEPT\n' \
            "${_aic_if}"
        printf -- '-A gcm_ims_out -o %s -m conntrack ' "${_aic_if}"
        printf -- '--ctstate ESTABLISHED,RELATED -j ACCEPT\n'
    done
}

android_fw_emit_ims_chains() {
    _afw_emit_ims_chains "$@"
}

_afw_emit_fcm_out_chain() {
    local fam="${1:?missing family (v4|v6)}"
    local fcm_uid="${2:-}"
    printf ':gcm_fcm_out - [0:0]\n'
    if [[ -n "${fcm_uid}" ]]; then
        # Paired with pref 560 policy routing: return on loopback, tunnels,
        # P2P, and LAN/link-local/ULA/multicast so only GMS TCP 5228:5230 to
        # public destinations on physical uplinks is accepted here.
        printf -- '-A gcm_fcm_out -o lo -j RETURN\n'
        printf -- '-A gcm_fcm_out -o %s -j RETURN\n' "${GCM_IF_INET}"
        printf -- '-A gcm_fcm_out -o %s -j RETURN\n' "${GCM_IF_P2P}"
        printf -- '-A gcm_fcm_out -o %s -j RETURN\n' "${GCM_IF_WSP2P}"
        local cidr=""
        if [[ "${fam}" == "v4" ]]; then
            if [[ -n "${P2P_SUBNET:-}" ]]; then
                printf -- '-A gcm_fcm_out -d %s -j RETURN\n' "${P2P_SUBNET}"
            fi
            # Keep RFC 6598 CGNAT excluded here without adding it to
            # _AFW_RFC1918_V4 (ws-inet uses 100.64.0.0/10 tunnel addresses).
            printf -- '-A gcm_fcm_out -d 100.64.0.0/10 -j RETURN\n'
            for cidr in "${_AFW_RFC1918_V4[@]}"; do
                printf -- '-A gcm_fcm_out -d %s -j RETURN\n' "${cidr}"
            done
        elif [[ "${fam}" == "v6" ]]; then
            for cidr in "${_AFW_LAN_V6[@]}"; do
                printf -- '-A gcm_fcm_out -d %s -j RETURN\n' "${cidr}"
            done
        fi
        printf -- '-A gcm_fcm_out -m owner --uid-owner %s ' "${fcm_uid}"
        printf -- '-p tcp -m tcp --dport %s -j ACCEPT\n' \
            "${GCM_ANDROID_FCM_PORTS_IPT}"
    fi
}

android_fw_emit_fcm_out_chain() {
    _afw_emit_fcm_out_chain "$@"
}

_afw_emit_excludes_chains() {
    local -n _aec_cidrs="${1:?missing cidr array}"
    printf ':gcm_excludes_in - [0:0]\n'
    printf ':gcm_excludes_out - [0:0]\n'
    local _aec_ex=""
    for _aec_ex in "${_aec_cidrs[@]}"; do
        printf -- '-A gcm_excludes_in -s %s -j ACCEPT\n' "${_aec_ex}"
        printf -- '-A gcm_excludes_out -d %s -j ACCEPT\n' "${_aec_ex}"
    done
}

_afw_emit_forward_chain() {
    printf ':gcm_forward - [0:0]\n'
    printf -- '-A gcm_forward -i %s -j DROP\n' "${GCM_IF_INET}"
    printf -- '-A gcm_forward -o %s -j DROP\n' "${GCM_IF_INET}"
    printf -- '-A gcm_forward -i %s -j DROP\n' "${GCM_IF_P2P}"
    printf -- '-A gcm_forward -o %s -j DROP\n' "${GCM_IF_P2P}"
}

_afw_emit_leak_port_drops() {
    local lp=""
    for lp in 137 138 5355; do
        printf -- '-A gcm_output ! -o %s -p udp -m udp --dport %d -j DROP\n' \
            "${GCM_IF_INET}" "${lp}"
        printf -- '-A gcm_output ! -o %s -p tcp -m tcp --dport %d -j DROP\n' \
            "${GCM_IF_INET}" "${lp}"
    done
}

_afw_emit_lan_bypass() {
    local _alb_ch="$1" _alb_if_f="$2" _alb_addr_f="$3" _alb_mdns="$4"
    local -n _alb_nets="${5:?missing net array}"
    local _alb_drop_dst="${6:-}"
    if [[ -n "${_alb_drop_dst}" ]]; then
        printf -- '-A %s ! %s %s %s %s -j DROP\n' \
            "${_alb_ch}" "${_alb_if_f}" "${GCM_IF_INET}" \
            "${_alb_addr_f}" "${_alb_drop_dst}"
    fi
    printf -- '-A %s ! %s %s -d %s -p udp -m udp --dport 5353 -j ACCEPT\n' \
        "${_alb_ch}" "${_alb_if_f}" "${GCM_IF_INET}" "${_alb_mdns}"
    local _alb_net=""
    for _alb_net in "${_alb_nets[@]}"; do
        printf -- '-A %s ! %s %s %s %s -j ACCEPT\n' \
            "${_alb_ch}" "${_alb_if_f}" "${GCM_IF_INET}" \
            "${_alb_addr_f}" "${_alb_net}"
    done
}

_afw_emit_input_v4() {
    local need_p2p_api="${1:-0}"
    printf ':gcm_input - [0:0]\n'
    printf '%s\n' \
        '-A gcm_input -i lo -j ACCEPT' \
        '-A gcm_input -j gcm_ims_in'
    printf -- '-A gcm_input -p icmp -m icmp --icmp-type %s -j ACCEPT\n' \
        'fragmentation-needed'
    printf -- '-A gcm_input -i %s -s %s -j ACCEPT\n' \
        "${GCM_IF_INET}" "${GCM_ROBERT_DNS_SUBNET}"
    local net=""
    for net in "${_AFW_RFC1918_V4[@]}"; do
        printf -- '-A gcm_input -i %s -s %s -j DROP\n' "${GCM_IF_INET}" "${net}"
    done
    if ((need_p2p_api == 1)); then
        for net in "${_AFW_RFC1918_V4[@]}"; do
            printf -- '-A gcm_input -i %s -s %s -j DROP\n' \
                "${GCM_IF_WSP2P}" "${net}"
        done
    fi
    printf '%s\n' \
        '-A gcm_input -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
    printf -- '-A gcm_input -i %s -j ACCEPT\n' "${GCM_IF_INET}"
    printf -- '-A gcm_input -i %s -j ACCEPT\n' "${GCM_IF_P2P}"
    if ((need_p2p_api == 1)); then
        printf -- '-A gcm_input -i %s -p udp -m udp -j ACCEPT\n' \
            "${GCM_IF_WSP2P}"
    fi
    printf '%s\n' \
        '-A gcm_input -p udp -m udp --sport 67 --dport 68 -j ACCEPT'
    printf -- '-A gcm_input ! -i %s -j gcm_excludes_in\n' "${GCM_IF_INET}"
    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        _afw_emit_lan_bypass gcm_input -i -s "224.0.0.251/32" \
            _AFW_RFC1918_V4 "${GCM_ROBERT_DNS_SUBNET}"
    fi
    printf '%s\n' '-A gcm_input -j DROP'
}

_afw_emit_output_v4() {
    local api_port="${1:?missing api port}"
    local need_p2p_api="${2:-0}"
    printf ':gcm_output - [0:0]\n'
    printf '%s\n' \
        '-A gcm_output -j gcm_ims_out' \
        '-A gcm_output -j gcm_dns_guard' \
        '-A gcm_output -o lo -j ACCEPT'
    printf -- '-A gcm_output -o %s -d %s -j ACCEPT\n' \
        "${GCM_IF_INET}" "${GCM_ROBERT_DNS_SUBNET}"
    local net=""
    for net in "${_AFW_RFC1918_V4[@]}"; do
        printf -- '-A gcm_output -o %s -d %s -j DROP\n' \
            "${GCM_IF_INET}" "${net}"
    done
    printf -- '-A gcm_output -o %s -m conntrack ' "${GCM_IF_INET}"
    printf -- '--ctstate ESTABLISHED,RELATED -j ACCEPT\n'
    printf -- '-A gcm_output -o %s -m conntrack ' "${GCM_IF_P2P}"
    printf -- '--ctstate ESTABLISHED,RELATED -j ACCEPT\n'
    printf -- '-A gcm_output -d %s ! -o %s -j DROP\n' \
        "${P2P_SUBNET}" "${GCM_IF_P2P}"
    printf -- '-A gcm_output -o %s -d %s -j ACCEPT\n' \
        "${GCM_IF_P2P}" "${P2P_SUBNET}"
    printf -- '-A gcm_output -o %s -j ACCEPT\n' "${GCM_IF_INET}"
    _afw_emit_leak_port_drops
    printf '%s\n' '-A gcm_output -p udp -m udp --sport 68 --dport 67 -j ACCEPT'
    printf -- '-A gcm_output -p udp -m mark --mark %s/%s -j ACCEPT\n' \
        "${GCM_ANDROID_FWMARK_DOMAIN}" "${GCM_ANDROID_FWMARK_MASK}"
    printf '%s\n' '-A gcm_output -j gcm_fcm_out'
    printf -- '-A gcm_output -m owner --uid-owner 0 -p tcp -m tcp '
    printf -- '--dport %s -j gcm_api_ips\n' "${api_port}"
    if ((need_p2p_api == 1)); then
        printf -- '-A gcm_output -o %s -m owner --uid-owner 0 ' \
            "${GCM_IF_WSP2P}"
        printf -- '-p tcp -m tcp --dport %s -j gcm_api_ips_p2p\n' "${api_port}"
    fi
    printf -- '-A gcm_output ! -o %s -j gcm_excludes_out\n' "${GCM_IF_INET}"
    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        _afw_emit_lan_bypass gcm_output -o -d "224.0.0.251/32" \
            _AFW_RFC1918_V4 "${GCM_ROBERT_DNS_SUBNET}"
    fi
    printf '%s\n' '-A gcm_output -j DROP'
}

_afw_emit_filter_v4() {
    local dns_mode="$1" has_v6="$2" has_d6="$3" api_port="$4"
    local ims_var="$5" d4_count="$6" api_count="$7" fcm_uid="$8"
    shift 8
    local -a dns4=("${@:1:d4_count}")
    shift "${d4_count}"
    local -a api_ips=("${@:1:api_count}")

    local need_p2p_api=0
    if ((${WS_P2P_ENABLED:-0} == 1)) && ! gcm_android_has_netns; then
        need_p2p_api=1
    fi

    printf '*filter\n'
    _afw_emit_dns_guard_v4 "${dns_mode}" "${has_v6}" "${has_d6}" "${dns4[@]}"
    _afw_emit_ims_chains v4 "${ims_var}"
    _afw_emit_fcm_out_chain v4 "${fcm_uid}"

    printf ':gcm_api_ips - [0:0]\n'
    local aip=""
    for aip in "${api_ips[@]}"; do
        printf -- '-A gcm_api_ips -d %s/32 -j ACCEPT\n' "${aip}"
    done

    printf ':gcm_api_ips_p2p - [0:0]\n'
    if ((need_p2p_api == 1)); then
        for aip in "${api_ips[@]}"; do
            printf -- '-A gcm_api_ips_p2p -d %s/32 -j ACCEPT\n' "${aip}"
        done
    fi

    _afw_emit_excludes_chains GCM_EXCLUDES_V4
    _afw_emit_input_v4 "${need_p2p_api}"
    _afw_emit_output_v4 "${api_port}" "${need_p2p_api}"
    _afw_emit_forward_chain
    printf 'COMMIT\n'
}

android_fw_emit_filter_v4() {
    _afw_emit_filter_v4 "$@"
}

_afw_emit_input_v6() {
    local has_v6="${1:-0}"
    printf ':gcm_input - [0:0]\n'
    printf '%s\n' \
        '-A gcm_input -i lo -j ACCEPT' \
        '-A gcm_input -j gcm_ims_in'
    printf -- '-A gcm_input -p ipv6-icmp -m icmp6 %s\n' \
        '--icmpv6-type packet-too-big -j ACCEPT'
    local net6=""
    for net6 in "${_AFW_ULA_MCAST_V6[@]}"; do
        printf -- '-A gcm_input -i %s -s %s -j DROP\n' \
            "${GCM_IF_INET}" "${net6}"
    done
    printf '%s\n' \
        '-A gcm_input -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
    if ((has_v6 == 1)); then
        printf -- '-A gcm_input -i %s -j ACCEPT\n' "${GCM_IF_INET}"
        local ic=""
        for ic in 1 2 3 4; do
            printf -- '-A gcm_input -i %s -p ipv6-icmp -m icmp6 ' \
                "${GCM_IF_INET}"
            printf -- '--icmpv6-type %d -j ACCEPT\n' "${ic}"
        done
    fi
    printf '%s\n' \
        '-A gcm_input -p udp -m udp --sport 547 --dport 546 -j ACCEPT'
    local nd_t=""
    for nd_t in 130 131 132 134 135 136 143; do
        printf -- '-A gcm_input -s fe80::/10 -p ipv6-icmp -m icmp6 '
        printf -- '--icmpv6-type %d -j ACCEPT\n' "${nd_t}"
    done
    printf -- '-A gcm_input ! -i %s -j gcm_excludes_in\n' "${GCM_IF_INET}"
    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        _afw_emit_lan_bypass gcm_input -i -s "ff02::fb/128" _AFW_LAN_V6
    fi
    printf '%s\n' '-A gcm_input -j DROP'
}

_afw_emit_output_v6() {
    local has_v6="${1:-0}"
    printf ':gcm_output - [0:0]\n'
    printf '%s\n' \
        '-A gcm_output -j gcm_ims_out' \
        '-A gcm_output -j gcm_dns_guard' \
        '-A gcm_output -o lo -j ACCEPT'
    local net6=""
    for net6 in "${_AFW_ULA_MCAST_V6[@]}"; do
        printf -- '-A gcm_output -o %s -d %s -j DROP\n' \
            "${GCM_IF_INET}" "${net6}"
    done
    if ((has_v6 == 1)); then
        printf -- '-A gcm_output -o %s -m conntrack ' "${GCM_IF_INET}"
        printf -- '--ctstate ESTABLISHED,RELATED -j ACCEPT\n'
        printf -- '-A gcm_output -o %s -j ACCEPT\n' "${GCM_IF_INET}"
    fi
    _afw_emit_leak_port_drops
    printf -- '-A gcm_output -p udp -m udp --sport 546 --dport 547 %s\n' \
        '-j ACCEPT'
    local nd_t=""
    for nd_t in 130 131 132 133 135 136 143; do
        printf -- '-A gcm_output -d fe80::/10 -p ipv6-icmp -m icmp6 '
        printf -- '--icmpv6-type %d -j ACCEPT\n' "${nd_t}"
        printf -- '-A gcm_output -d ff02::/16 -p ipv6-icmp -m icmp6 '
        printf -- '--icmpv6-type %d -j ACCEPT\n' "${nd_t}"
    done
    printf -- '-A gcm_output -p udp -m mark --mark %s/%s -j ACCEPT\n' \
        "${GCM_ANDROID_FWMARK_DOMAIN}" "${GCM_ANDROID_FWMARK_MASK}"
    printf '%s\n' '-A gcm_output -j gcm_fcm_out'
    printf -- '-A gcm_output ! -o %s -j gcm_excludes_out\n' "${GCM_IF_INET}"
    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        _afw_emit_lan_bypass gcm_output -o -d "ff02::fb/128" _AFW_LAN_V6
    fi
    printf '%s\n' '-A gcm_output -j DROP'
}

_afw_emit_filter_v6() {
    local dns_mode="$1" has_v6="$2" ims_var="$3" fcm_uid="$4"
    shift 4
    local -a dns6=("$@")

    printf '*filter\n'
    _afw_emit_dns_guard_v6 "${dns_mode}" "${has_v6}" "${dns6[@]}"
    _afw_emit_ims_chains v6 "${ims_var}"
    _afw_emit_fcm_out_chain v6 "${fcm_uid}"
    _afw_emit_excludes_chains GCM_EXCLUDES_V6
    _afw_emit_input_v6 "${has_v6}"
    _afw_emit_output_v6 "${has_v6}"
    _afw_emit_forward_chain
    printf 'COMMIT\n'
}

android_fw_emit_filter_v6() {
    _afw_emit_filter_v6 "$@"
}
