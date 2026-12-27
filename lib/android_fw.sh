# shellcheck shell=bash
# Android iptables / ip6tables isolated gcm_* firewall management.

[[ -n "${_GCM_ANDROID_FW_LOADED:-}" ]] && return 0
readonly _GCM_ANDROID_FW_LOADED=1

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
if [[ -z "${_GCM_UNBOUND_DNS_LOADED:-}" ]]; then
    # shellcheck source=../lib/unbound_dns.sh
    source "${GCM_LIB_DIR}/unbound_dns.sh"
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
readonly -a _AFW_FILTER_CHAINS=(
    gcm_input
    gcm_output
    gcm_forward
    gcm_dns_guard
    gcm_api_ips
    gcm_api_ips_p2p
    gcm_excludes_in
    gcm_excludes_out
)
readonly -a _AFW_MANGLE_CHAINS=(
    gcm_mangle_pre
    gcm_mangle_fwd
)
readonly -a _AFW_HOOK_SPECS=(
    "mangle:PREROUTING:gcm_mangle_pre"
    "mangle:FORWARD:gcm_mangle_fwd"
    "filter:INPUT:gcm_input"
    "filter:OUTPUT:gcm_output"
    "filter:FORWARD:gcm_forward"
)

_afw_ipt() {
    local bin="${1:?missing iptables bin}"
    shift
    log_debug "${bin} -w $*"
    "${bin}" -w "$@"
}

_afw_ipt_restore() {
    local bin="${1:?missing restore bin}"
    log_debug "${bin} --noflush"
    "${bin}" --noflush
}

_afw_ensure_hook_head() {
    local ipt="${1:?missing ipt}"
    local table="${2:?missing table}"
    local hook="${3:?missing hook}"
    local chain="${4:?missing chain}"

    local rules="" line="" first_rule="" count=0
    rules="$(_afw_ipt "${ipt}" -t "${table}" -S "${hook}" 2>/dev/null || true)"
    while IFS= read -r line; do
        [[ "${line}" == "-A ${hook} "* ]] || continue
        [[ -z "${first_rule}" ]] && first_rule="${line}"
        if [[ "${line}" == "-A ${hook} -j ${chain}" ]]; then
            count=$((count + 1))
        fi
    done <<<"${rules}"

    if ((count == 1)) && [[ "${first_rule}" == "-A ${hook} -j ${chain}" ]]; then
        return 0
    fi
    local d_tries=0
    while ((d_tries < 64)) &&
        _afw_ipt "${ipt}" -t "${table}" -D "${hook}" -j "${chain}" \
            >/dev/null 2>&1; do
        d_tries=$((d_tries + 1))
    done
    _afw_ipt "${ipt}" -t "${table}" -I "${hook}" 1 -j "${chain}"
}

_afw_parse_save_dump() {
    local _aps_dump="${1:-}"
    local -n _aps_has_ch="${2:?missing has_ch map}"
    local _aps_first_r_var="${3:-}"
    local _aps_jcnt_var="${4:-}"
    _aps_has_ch=()
    if [[ -n "${_aps_first_r_var}" ]]; then
        local -n _aps_first_r="${_aps_first_r_var}"
        _aps_first_r=()
    fi
    if [[ -n "${_aps_jcnt_var}" ]]; then
        local -n _aps_jcnt="${_aps_jcnt_var}"
        _aps_jcnt=()
    fi
    local _aps_tbl="" _aps_line="" _aps_ch="" _aps_h="" _aps_tgt=""
    while IFS= read -r _aps_line; do
        case "${_aps_line}" in
        \**)
            _aps_tbl="${_aps_line#\*}"
            ;;
        :*)
            _aps_ch="${_aps_line#:}"
            _aps_ch="${_aps_ch%% *}"
            _aps_has_ch["${_aps_tbl}:${_aps_ch}"]=1
            ;;
        "-A "*)
            _aps_h="${_aps_line#-A }"
            _aps_tgt="${_aps_h#* }"
            _aps_h="${_aps_h%% *}"
            local _aps_k="${_aps_tbl}:${_aps_h}"
            if [[ -n "${_aps_first_r_var}" &&
                -z "${_aps_first_r[${_aps_k}]:-}" ]]; then
                _aps_first_r["${_aps_k}"]="${_aps_line}"
            fi
            if [[ -n "${_aps_jcnt_var}" && "${_aps_tgt}" == "-j "* ]]; then
                _aps_tgt="${_aps_tgt#-j }"
                _aps_tgt="${_aps_tgt%% *}"
                local _aps_jk="${_aps_k}:${_aps_tgt}"
                _aps_jcnt["${_aps_jk}"]=$((${_aps_jcnt["${_aps_jk}"]:-0} + 1))
            fi
            ;;
        COMMIT)
            _aps_tbl=""
            ;;
        esac
    done <<<"${_aps_dump}"
}

android_fw_ensure_hooks() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    local ipt save_bin="" dump=""
    local spec tbl hook ch
    for ipt in iptables ip6tables; do
        save_bin="${ipt}-save"
        dump=""
        if command -v "${save_bin}" >/dev/null 2>&1; then
            dump="$("${save_bin}" 2>/dev/null || true)"
        fi
        if [[ -n "${dump}" ]]; then
            local -A has_ch=() first_r=() jump_cnt=()
            _afw_parse_save_dump "${dump}" has_ch first_r jump_cnt
            for spec in "${_AFW_HOOK_SPECS[@]}"; do
                IFS=':' read -r tbl hook ch <<<"${spec}"
                local ck="${tbl}:${ch}" hk="${tbl}:${hook}"
                local jk="${hk}:${ch}"
                [[ -n "${has_ch[${ck}]:-}" ]] || continue
                if ((${jump_cnt[${jk}]:-0} != 1)) ||
                    [[ "${first_r[${hk}]:-}" != "-A ${hook} -j ${ch}" ]]; then
                    _afw_ensure_hook_head "${ipt}" "${tbl}" "${hook}" "${ch}" ||
                        return 1
                fi
            done
        else
            for spec in "${_AFW_HOOK_SPECS[@]}"; do
                IFS=':' read -r tbl hook ch <<<"${spec}"
                if _afw_ipt "${ipt}" -t "${tbl}" -L "${ch}" -n \
                    >/dev/null 2>&1; then
                    _afw_ensure_hook_head "${ipt}" "${tbl}" "${hook}" "${ch}" ||
                        return 1
                fi
            done
        fi
    done
}

_afw_emit_mangle() {
    local fam="$1" ws_v4="$2" ws_v6="$3" wg_p2p_v4="$4" with_tcpmss="${5:-1}"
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
    printf '%s\n' \
        '-A gcm_dns_guard -p tcp -m tcp --dport 53 -j DROP' \
        '-A gcm_dns_guard -p udp -m udp --dport 53 -j DROP' \
        '-A gcm_dns_guard -p tcp -m tcp --dport 853 -j DROP' \
        '-A gcm_dns_guard -p udp -m udp --dport 853 -j DROP'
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
    printf '%s\n' \
        '-A gcm_dns_guard -p tcp -m tcp --dport 53 -j DROP' \
        '-A gcm_dns_guard -p udp -m udp --dport 53 -j DROP' \
        '-A gcm_dns_guard -p tcp -m tcp --dport 853 -j DROP' \
        '-A gcm_dns_guard -p udp -m udp --dport 853 -j DROP'
}

_afw_emit_filter_v4() {
    local dns_mode="$1" has_v6="$2" has_d6="$3" api_port="$4"
    local d4_count="$5" api_count="$6"
    shift 6
    local -a dns4=("${@:1:d4_count}")
    shift "${d4_count}"
    local -a api_ips=("${@:1:api_count}")

    local need_p2p_api=0
    if ((${WS_P2P_ENABLED:-0} == 1)) && ! gcm_android_has_netns; then
        need_p2p_api=1
    fi

    printf '*filter\n'
    _afw_emit_dns_guard_v4 "${dns_mode}" "${has_v6}" "${has_d6}" "${dns4[@]}"

    printf ':gcm_api_ips - [0:0]\n'
    local aip
    for aip in "${api_ips[@]}"; do
        printf -- '-A gcm_api_ips -d %s/32 -j ACCEPT\n' "${aip}"
    done

    printf ':gcm_api_ips_p2p - [0:0]\n'
    if ((need_p2p_api == 1)); then
        for aip in "${api_ips[@]}"; do
            printf -- '-A gcm_api_ips_p2p -d %s/32 -j ACCEPT\n' "${aip}"
        done
    fi

    printf ':gcm_excludes_in - [0:0]\n'
    printf ':gcm_excludes_out - [0:0]\n'
    local ex
    for ex in "${GCM_EXCLUDES_V4[@]}"; do
        printf -- '-A gcm_excludes_in -s %s -j ACCEPT\n' "${ex}"
        printf -- '-A gcm_excludes_out -d %s -j ACCEPT\n' "${ex}"
    done

    printf ':gcm_input - [0:0]\n'
    printf '%s\n' '-A gcm_input -i lo -j ACCEPT'
    printf -- '-A gcm_input -p icmp -m icmp --icmp-type %s -j ACCEPT\n' \
        'fragmentation-needed'
    printf -- '-A gcm_input -i %s -s %s -j ACCEPT\n' \
        "${GCM_IF_INET}" "${GCM_ROBERT_DNS_SUBNET}"
    local net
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
        printf -- '-A gcm_input ! -i %s -s %s -j DROP\n' \
            "${GCM_IF_INET}" "${GCM_ROBERT_DNS_SUBNET}"
        printf -- '-A gcm_input ! -i %s -d 224.0.0.251/32 ' "${GCM_IF_INET}"
        printf -- '-p udp -m udp --dport 5353 -j ACCEPT\n'
        for net in "${_AFW_RFC1918_V4[@]}"; do
            printf -- '-A gcm_input ! -i %s -s %s -j ACCEPT\n' \
                "${GCM_IF_INET}" "${net}"
        done
    fi
    printf '%s\n' '-A gcm_input -j DROP'

    printf ':gcm_output - [0:0]\n'
    printf '%s\n' \
        '-A gcm_output -j gcm_dns_guard' \
        '-A gcm_output -o lo -j ACCEPT'
    printf -- '-A gcm_output -o %s -d %s -j ACCEPT\n' \
        "${GCM_IF_INET}" "${GCM_ROBERT_DNS_SUBNET}"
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
    local lp
    for lp in 137 138 5355; do
        printf -- '-A gcm_output ! -o %s -p udp -m udp --dport %d -j DROP\n' \
            "${GCM_IF_INET}" "${lp}"
        printf -- '-A gcm_output ! -o %s -p tcp -m tcp --dport %d -j DROP\n' \
            "${GCM_IF_INET}" "${lp}"
    done
    printf '%s\n' '-A gcm_output -p udp -m udp --sport 68 --dport 67 -j ACCEPT'
    printf -- '-A gcm_output -p udp -m mark --mark %s/%s -j ACCEPT\n' \
        "${GCM_ANDROID_FWMARK_DOMAIN}" "${GCM_ANDROID_FWMARK_MASK}"
    printf -- '-A gcm_output -m owner --uid-owner 0 -p tcp -m tcp '
    printf -- '--dport %s -j gcm_api_ips\n' "${api_port}"
    if ((need_p2p_api == 1)); then
        printf -- '-A gcm_output -o %s -m owner --uid-owner 0 ' \
            "${GCM_IF_WSP2P}"
        printf -- '-p tcp -m tcp --dport %s -j gcm_api_ips_p2p\n' "${api_port}"
    fi
    printf -- '-A gcm_output ! -o %s -j gcm_excludes_out\n' "${GCM_IF_INET}"
    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        printf -- '-A gcm_output ! -o %s -d %s -j DROP\n' \
            "${GCM_IF_INET}" "${GCM_ROBERT_DNS_SUBNET}"
        printf -- '-A gcm_output ! -o %s -d 224.0.0.251/32 ' "${GCM_IF_INET}"
        printf -- '-p udp -m udp --dport 5353 -j ACCEPT\n'
        for net in "${_AFW_RFC1918_V4[@]}"; do
            printf -- '-A gcm_output ! -o %s -d %s -j ACCEPT\n' \
                "${GCM_IF_INET}" "${net}"
        done
    fi
    printf '%s\n' '-A gcm_output -j DROP'

    printf ':gcm_forward - [0:0]\n'
    printf -- '-A gcm_forward -i %s -j DROP\n' "${GCM_IF_INET}"
    printf -- '-A gcm_forward -o %s -j DROP\n' "${GCM_IF_INET}"
    printf -- '-A gcm_forward -i %s -j DROP\n' "${GCM_IF_P2P}"
    printf -- '-A gcm_forward -o %s -j DROP\n' "${GCM_IF_P2P}"
    printf 'COMMIT\n'
}

_afw_emit_filter_v6() {
    local dns_mode="$1" has_v6="$2"
    shift 2
    local -a dns6=("$@")

    printf '*filter\n'
    _afw_emit_dns_guard_v6 "${dns_mode}" "${has_v6}" "${dns6[@]}"

    printf ':gcm_excludes_in - [0:0]\n'
    printf ':gcm_excludes_out - [0:0]\n'
    local ex
    for ex in "${GCM_EXCLUDES_V6[@]}"; do
        printf -- '-A gcm_excludes_in -s %s -j ACCEPT\n' "${ex}"
        printf -- '-A gcm_excludes_out -d %s -j ACCEPT\n' "${ex}"
    done

    printf ':gcm_input - [0:0]\n'
    printf '%s\n' '-A gcm_input -i lo -j ACCEPT'
    printf -- '-A gcm_input -p ipv6-icmp -m icmp6 %s\n' \
        '--icmpv6-type packet-too-big -j ACCEPT'
    local net6
    for net6 in "${_AFW_ULA_MCAST_V6[@]}"; do
        printf -- '-A gcm_input -i %s -s %s -j DROP\n' \
            "${GCM_IF_INET}" "${net6}"
    done
    printf '%s\n' \
        '-A gcm_input -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
    if ((has_v6 == 1)); then
        printf -- '-A gcm_input -i %s -j ACCEPT\n' "${GCM_IF_INET}"
        local ic
        for ic in 1 2 3 4; do
            printf -- '-A gcm_input -i %s -p ipv6-icmp -m icmp6 ' \
                "${GCM_IF_INET}"
            printf -- '--icmpv6-type %d -j ACCEPT\n' "${ic}"
        done
    fi
    printf '%s\n' \
        '-A gcm_input -p udp -m udp --sport 547 --dport 546 -j ACCEPT'
    local nd_t
    for nd_t in 130 131 132 134 135 136 143; do
        printf -- '-A gcm_input -s fe80::/10 -p ipv6-icmp -m icmp6 '
        printf -- '--icmpv6-type %d -j ACCEPT\n' "${nd_t}"
    done
    printf -- '-A gcm_input ! -i %s -j gcm_excludes_in\n' "${GCM_IF_INET}"
    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        printf -- '-A gcm_input ! -i %s -d ff02::fb/128 ' "${GCM_IF_INET}"
        printf -- '-p udp -m udp --dport 5353 -j ACCEPT\n'
        for net6 in "${_AFW_LAN_V6[@]}"; do
            printf -- '-A gcm_input ! -i %s -s %s -j ACCEPT\n' \
                "${GCM_IF_INET}" "${net6}"
        done
    fi
    printf '%s\n' '-A gcm_input -j DROP'

    printf ':gcm_output - [0:0]\n'
    printf '%s\n' \
        '-A gcm_output -j gcm_dns_guard' \
        '-A gcm_output -o lo -j ACCEPT'
    for net6 in "${_AFW_ULA_MCAST_V6[@]}"; do
        printf -- '-A gcm_output -o %s -d %s -j DROP\n' \
            "${GCM_IF_INET}" "${net6}"
    done
    if ((has_v6 == 1)); then
        printf -- '-A gcm_output -o %s -m conntrack ' "${GCM_IF_INET}"
        printf -- '--ctstate ESTABLISHED,RELATED -j ACCEPT\n'
        printf -- '-A gcm_output -o %s -j ACCEPT\n' "${GCM_IF_INET}"
    fi
    local lp
    for lp in 137 138 5355; do
        printf -- '-A gcm_output ! -o %s -p udp -m udp --dport %d -j DROP\n' \
            "${GCM_IF_INET}" "${lp}"
        printf -- '-A gcm_output ! -o %s -p tcp -m tcp --dport %d -j DROP\n' \
            "${GCM_IF_INET}" "${lp}"
    done
    printf -- '-A gcm_output -p udp -m udp --sport 546 --dport 547 %s\n' \
        '-j ACCEPT'
    for nd_t in 130 131 132 133 135 136 143; do
        printf -- '-A gcm_output -d fe80::/10 -p ipv6-icmp -m icmp6 '
        printf -- '--icmpv6-type %d -j ACCEPT\n' "${nd_t}"
        printf -- '-A gcm_output -d ff02::/16 -p ipv6-icmp -m icmp6 '
        printf -- '--icmpv6-type %d -j ACCEPT\n' "${nd_t}"
    done
    printf -- '-A gcm_output -p udp -m mark --mark %s/%s -j ACCEPT\n' \
        "${GCM_ANDROID_FWMARK_DOMAIN}" "${GCM_ANDROID_FWMARK_MASK}"
    printf -- '-A gcm_output ! -o %s -j gcm_excludes_out\n' "${GCM_IF_INET}"
    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        printf -- '-A gcm_output ! -o %s -d ff02::fb/128 ' "${GCM_IF_INET}"
        printf -- '-p udp -m udp --dport 5353 -j ACCEPT\n'
        for net6 in "${_AFW_LAN_V6[@]}"; do
            printf -- '-A gcm_output ! -o %s -d %s -j ACCEPT\n' \
                "${GCM_IF_INET}" "${net6}"
        done
    fi
    printf '%s\n' '-A gcm_output -j DROP'

    printf ':gcm_forward - [0:0]\n'
    printf -- '-A gcm_forward -i %s -j DROP\n' "${GCM_IF_INET}"
    printf -- '-A gcm_forward -o %s -j DROP\n' "${GCM_IF_INET}"
    printf -- '-A gcm_forward -i %s -j DROP\n' "${GCM_IF_P2P}"
    printf -- '-A gcm_forward -o %s -j DROP\n' "${GCM_IF_P2P}"
    printf 'COMMIT\n'
}

_afw_effective_dns_policy() {
    local _edp_mode_out="${1:?missing mode outvar}"
    local _edp_d4_name="${2:?missing dns4 outvar}"
    local _edp_d6_name="${3:?missing dns6 outvar}"
    local -n _edp_d4="${_edp_d4_name}"
    local -n _edp_d6="${_edp_d6_name}"
    # shellcheck disable=SC2034
    _edp_d4=()
    # shellcheck disable=SC2034
    _edp_d6=()

    local _edp_peers="" _edp_mode="" _edp_dom="" _edp_ups=""
    _edp_peers="$(find_peers_json || true)"
    dns_effective_policy "${_edp_peers}" _edp_mode _edp_dom _edp_ups
    dns_upstream_ips "${_edp_d4_name}" "${_edp_d6_name}" "${_edp_peers}" \
        "${_edp_ups}"
    printf -v "${_edp_mode_out}" '%s' "${_edp_mode}"
}

android_fw_apply_ruleset() {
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
    local aip
    for aip in "${raw_api_ips[@]}"; do
        [[ -n "${aip}" ]] || continue
        is_valid_ipv4 "${aip}" || die "Invalid API IP '${aip}'."
        api_ips+=("${aip}")
    done

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would apply Android iptables/ip6tables ruleset"
        return 0
    fi

    local -a dns4=() dns6=()
    local dns_mode=""
    _afw_effective_dns_policy dns_mode dns4 dns6

    local has_v6=0
    [[ -n "${ws_inet_v6}" ]] && has_v6=1

    local m4="" m6=""
    m4="$(_afw_emit_mangle v4 "${ws_inet_v4}" "${ws_inet_v6}" \
        "${wg_p2p_v4}" 1)"
    if ! _afw_ipt_restore iptables-restore <<<"${m4}" 2>/dev/null; then
        m4="$(_afw_emit_mangle v4 "${ws_inet_v4}" "${ws_inet_v6}" \
            "${wg_p2p_v4}" 0)"
        _afw_ipt_restore iptables-restore <<<"${m4}" || return 1
    fi
    m6="$(_afw_emit_mangle v6 "${ws_inet_v4}" "${ws_inet_v6}" \
        "${wg_p2p_v4}" 1)"
    if ! _afw_ipt_restore ip6tables-restore <<<"${m6}" 2>/dev/null; then
        m6="$(_afw_emit_mangle v6 "${ws_inet_v4}" "${ws_inet_v6}" \
            "${wg_p2p_v4}" 0)"
        _afw_ipt_restore ip6tables-restore <<<"${m6}" || return 1
    fi

    _afw_emit_filter_v4 "${dns_mode}" "${has_v6}" "${#dns6[@]}" "${api_port}" \
        "${#dns4[@]}" "${#api_ips[@]}" "${dns4[@]}" "${api_ips[@]}" |
        _afw_ipt_restore iptables-restore || return 1

    _afw_emit_filter_v6 "${dns_mode}" "${has_v6}" "${dns6[@]}" |
        _afw_ipt_restore ip6tables-restore || return 1

    android_fw_ensure_hooks || return 1
    gcm_fp_clear dns_guard wg_raw_pre
}

android_fw_sync_dns_guard() {
    local has_v6="${1:-0}"
    local skip_hooks="${2:-0}"
    ((GCM_DRY_RUN == 1)) && return 0
    _afw_ipt iptables -t filter -L gcm_dns_guard -n >/dev/null 2>&1 || return 0

    local -a dns4=() dns6=()
    local dns_mode=""
    _afw_effective_dns_policy dns_mode dns4 dns6

    local d4_str="" d6_str="" fp=""
    d4_str="${dns4[*]}"
    d6_str="${dns6[*]}"
    fp="$(gcm_fp_hash "${has_v6}" "${dns_mode}" "${d4_str}" "${d6_str}")"
    if gcm_fp_matches "dns_guard" "${fp}"; then
        ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
        log_debug "dns_guard fingerprint unchanged; skipping iptables flush."
        return 0
    fi

    {
        printf '*filter\n'
        _afw_emit_dns_guard_v4 "${dns_mode}" "${has_v6}" "${#dns6[@]}" \
            "${dns4[@]}"
        printf 'COMMIT\n'
    } | _afw_ipt_restore iptables-restore || return 1

    {
        printf '*filter\n'
        _afw_emit_dns_guard_v6 "${dns_mode}" "${has_v6}" "${dns6[@]}"
        printf 'COMMIT\n'
    } | _afw_ipt_restore ip6tables-restore || return 1

    ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
    gcm_fp_write "dns_guard" "${fp}"
}

android_fw_sync_wg_raw_pre() {
    local ws_inet_v4="${1:-}"
    local ws_inet_v6="${2:-}"
    local wg_p2p_v4="${3:-}"
    local skip_hooks="${4:-0}"
    ((GCM_DRY_RUN == 1)) && return 0

    [[ -z "${ws_inet_v4}" ]] || is_valid_cidr "${ws_inet_v4}" ||
        die "Invalid ws_inet_v4 '${ws_inet_v4}'."
    [[ -z "${ws_inet_v6}" ]] || is_valid_cidr "${ws_inet_v6}" ||
        die "Invalid ws_inet_v6 '${ws_inet_v6}'."
    [[ -z "${wg_p2p_v4}" ]] || is_valid_cidr "${wg_p2p_v4}" ||
        die "Invalid wg_p2p_v4 '${wg_p2p_v4}'."
    _afw_ipt iptables -t mangle -L gcm_mangle_pre -n >/dev/null 2>&1 || return 0

    local fp
    fp="$(gcm_fp_hash "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}")"
    if gcm_fp_matches "wg_raw_pre" "${fp}"; then
        ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
        log_debug "wg_raw_pre fingerprint unchanged; skipping mangle flush."
        return 0
    fi

    local m4="" m6=""
    m4="$(_afw_emit_mangle v4 "${ws_inet_v4}" "${ws_inet_v6}" \
        "${wg_p2p_v4}" 1)"
    if ! _afw_ipt_restore iptables-restore <<<"${m4}" 2>/dev/null; then
        m4="$(_afw_emit_mangle v4 "${ws_inet_v4}" "${ws_inet_v6}" \
            "${wg_p2p_v4}" 0)"
        _afw_ipt_restore iptables-restore <<<"${m4}" || return 1
    fi
    m6="$(_afw_emit_mangle v6 "${ws_inet_v4}" "${ws_inet_v6}" \
        "${wg_p2p_v4}" 1)"
    if ! _afw_ipt_restore ip6tables-restore <<<"${m6}" 2>/dev/null; then
        m6="$(_afw_emit_mangle v6 "${ws_inet_v4}" "${ws_inet_v6}" \
            "${wg_p2p_v4}" 0)"
        _afw_ipt_restore ip6tables-restore <<<"${m6}" || return 1
    fi

    ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
    gcm_fp_write "wg_raw_pre" "${fp}"
}

android_fw_temp_allow_boot_dns() {
    ((GCM_DRY_RUN == 1)) && return 0
    local ipt save_bin="" dump="" has_dg=0 has_out=0 batch=""
    local k_dg="filter:gcm_dns_guard" k_out="filter:gcm_output"
    local -A has_ch=()
    for ipt in iptables ip6tables; do
        save_bin="${ipt}-save"
        dump=""
        has_dg=0
        has_out=0
        if command -v "${save_bin}" >/dev/null 2>&1; then
            dump="$("${save_bin}" 2>/dev/null || true)"
        fi
        if [[ -n "${dump}" ]]; then
            has_ch=()
            _afw_parse_save_dump "${dump}" has_ch
            [[ -n "${has_ch[${k_dg}]:-}" ]] && has_dg=1
            [[ -n "${has_ch[${k_out}]:-}" ]] && has_out=1
        else
            if _afw_ipt "${ipt}" -t filter -L gcm_dns_guard -n \
                >/dev/null 2>&1; then
                has_dg=1
            fi
            if _afw_ipt "${ipt}" -t filter -L gcm_output -n \
                >/dev/null 2>&1; then
                has_out=1
            fi
        fi
        ((has_dg == 1 || has_out == 1)) || continue
        batch="*filter"$'\n'
        if ((has_dg == 1)); then
            batch+=":gcm_dns_guard - [0:0]"$'\n'
            batch+="-A gcm_dns_guard -m owner --uid-owner 0 -p udp -m udp"
            batch+=" --dport 53 -j ACCEPT"$'\n'
            batch+="-A gcm_dns_guard -m owner --uid-owner 0 -p tcp -m tcp"
            batch+=" --dport 53 -j ACCEPT"$'\n'
            batch+="-A gcm_dns_guard -m owner --uid-owner 0 -p tcp -m tcp"
            batch+=" --dport 853 -j ACCEPT"$'\n'
            batch+="-A gcm_dns_guard -p tcp -m tcp --dport 53 -j DROP"$'\n'
            batch+="-A gcm_dns_guard -p udp -m udp --dport 53 -j DROP"$'\n'
            batch+="-A gcm_dns_guard -p tcp -m tcp --dport 853 -j DROP"$'\n'
            batch+="-A gcm_dns_guard -p udp -m udp --dport 853 -j DROP"$'\n'
        fi
        if ((has_out == 1)); then
            batch+="-I gcm_output 1 -m owner --uid-owner 0 -p tcp -m tcp"
            batch+=" --dport 853 -j ACCEPT"$'\n'
            batch+="-I gcm_output 1 -m owner --uid-owner 0 -p tcp -m tcp"
            batch+=" --dport 53 -j ACCEPT"$'\n'
            batch+="-I gcm_output 1 -m owner --uid-owner 0 -p udp -m udp"
            batch+=" --dport 53 -j ACCEPT"$'\n'
        fi
        batch+="COMMIT"$'\n'
        _afw_ipt_restore "${ipt}-restore" <<<"${batch}" || return 1
    done
    gcm_fp_clear dns_guard
}

android_fw_flush_api_ips() {
    ((GCM_DRY_RUN == 1)) && return 0
    _afw_ipt iptables -t filter -F gcm_api_ips 2>/dev/null || true
    _afw_ipt iptables -t filter -F gcm_api_ips_p2p 2>/dev/null || true
}

android_fw_sync_api_ips_p2p() {
    ((GCM_DRY_RUN == 1)) && return 0
    _afw_ipt iptables -t filter -L gcm_output -n >/dev/null 2>&1 || return 0
    {
        printf '*filter\n'
        printf ':gcm_api_ips_p2p - [0:0]\n'
        local aip
        for aip in "$@"; do
            is_valid_ipv4 "${aip}" || continue
            printf -- '-A gcm_api_ips_p2p -d %s/32 -j ACCEPT\n' "${aip}"
        done
        printf 'COMMIT\n'
    } | _afw_ipt_restore iptables-restore || return 1
}

android_fw_teardown() {
    ((GCM_DRY_RUN == 1)) && return 0
    local ipt save_bin="" rest_bin="" dump=""
    local spec tbl hook ch d_tries
    for ipt in iptables ip6tables; do
        save_bin="${ipt}-save"
        rest_bin="${ipt}-restore"
        dump=""
        if command -v "${save_bin}" >/dev/null 2>&1; then
            dump="$("${save_bin}" 2>/dev/null || true)"
        fi
        if [[ -n "${dump}" ]]; then
            local -A has_ch=() jump_cnt=()
            _afw_parse_save_dump "${dump}" has_ch "" jump_cnt
            for spec in "${_AFW_HOOK_SPECS[@]}"; do
                IFS=':' read -r tbl hook ch <<<"${spec}"
                local jk="${tbl}:${hook}:${ch}"
                ((${jump_cnt[${jk}]:-0} > 0)) || continue
                d_tries=0
                while ((d_tries < 64)) &&
                    _afw_ipt "${ipt}" -t "${tbl}" -D "${hook}" -j "${ch}" \
                        >/dev/null 2>&1; do
                    d_tries=$((d_tries + 1))
                done
            done
            local batch="" m_lines="" f_lines="" m_del="" f_del="" ck=""
            for ch in "${_AFW_MANGLE_CHAINS[@]}"; do
                ck="mangle:${ch}"
                if [[ -n "${has_ch[${ck}]:-}" ]]; then
                    m_lines+=":${ch} - [0:0]"$'\n'
                    m_del+="-X ${ch}"$'\n'
                fi
            done
            for ch in "${_AFW_FILTER_CHAINS[@]}"; do
                ck="filter:${ch}"
                if [[ -n "${has_ch[${ck}]:-}" ]]; then
                    f_lines+=":${ch} - [0:0]"$'\n'
                    f_del+="-X ${ch}"$'\n'
                fi
            done
            if [[ -n "${m_lines}" ]]; then
                batch+="*mangle"$'\n'"${m_lines}${m_del}COMMIT"$'\n'
            fi
            if [[ -n "${f_lines}" ]]; then
                batch+="*filter"$'\n'"${f_lines}${f_del}COMMIT"$'\n'
            fi
            if [[ -n "${batch}" ]]; then
                _afw_ipt_restore "${rest_bin}" <<<"${batch}" \
                    >/dev/null 2>&1 || true
            fi
        else
            for spec in "${_AFW_HOOK_SPECS[@]}"; do
                IFS=':' read -r tbl hook ch <<<"${spec}"
                d_tries=0
                while ((d_tries < 64)) &&
                    _afw_ipt "${ipt}" -t "${tbl}" -D "${hook}" -j "${ch}" \
                        >/dev/null 2>&1; do
                    d_tries=$((d_tries + 1))
                done
            done
            for ch in "${_AFW_FILTER_CHAINS[@]}"; do
                _afw_ipt "${ipt}" -t filter -F "${ch}" >/dev/null 2>&1 || true
            done
            for ch in "${_AFW_FILTER_CHAINS[@]}"; do
                _afw_ipt "${ipt}" -t filter -X "${ch}" >/dev/null 2>&1 || true
            done
            for ch in "${_AFW_MANGLE_CHAINS[@]}"; do
                _afw_ipt "${ipt}" -t mangle -F "${ch}" >/dev/null 2>&1 || true
            done
            for ch in "${_AFW_MANGLE_CHAINS[@]}"; do
                _afw_ipt "${ipt}" -t mangle -X "${ch}" >/dev/null 2>&1 || true
            done
        fi
    done
    gcm_fp_clear dns_guard wg_raw_pre
}
