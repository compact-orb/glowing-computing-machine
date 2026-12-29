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
if [[ -z "${_GCM_ANDROID_NET_DISCOVER_LOADED:-}" ]]; then
    # shellcheck source=../lib/android_net_discover.sh
    source "${GCM_LIB_DIR}/android_net_discover.sh"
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
    gcm_ims_in
    gcm_ims_out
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
    log_debug "${bin} -w --noflush"
    "${bin}" -w --noflush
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

_afw_stream_save_tables() {
    local save_bin="${1:?missing save bin}"
    shift
    local tbl="" part="" buf="" failed=0
    for tbl in "$@"; do
        if ! part="$("${save_bin}" -t "${tbl}" 2>/dev/null)"; then
            failed=1
            break
        fi
        if [[ -n "${part}" ]]; then
            buf+="${part}"$'\n'
        fi
    done
    if ((failed == 1)); then
        buf=""
        if ! buf="$("${save_bin}" 2>/dev/null)"; then
            return 1
        fi
        if [[ -n "${buf}" ]]; then
            buf+=$'\n'
        fi
    fi
    if [[ -n "${buf}" ]]; then
        printf '%s' "${buf}"
    fi
}

# Deduplicate *table sections via seen_tbl[t] so a partial per-table -t dump
# followed by a full iptables-save fallback never parses a table twice.
_afw_awk_parse_save() {
    local tables="${1:?missing tables}"
    awk -v tables="${tables}" '
        BEGIN {
            n = split(tables, req_arr, /[ \t]+/)
            for (i = 1; i <= n; i++) {
                if (req_arr[i] != "") {
                    want_tbl[req_arr[i]] = 1
                }
            }
            lines = 0
            tbl = ""
            in_tbl = 0
            skip = 0
            committed = 0
            bad = 0
        }
        {
            lines++
            sub(/\r$/, "")
            if (/^\*/) {
                if (in_tbl) {
                    bad = 1
                    exit 1
                }
                t = substr($0, 2)
                in_tbl = 1
                if (!(t in want_tbl) || seen_tbl[t]) {
                    tbl = ""
                    skip = 1
                } else {
                    tbl = t
                    skip = 0
                }
                next
            }
            if ($0 == "COMMIT") {
                if (!in_tbl) {
                    bad = 1
                    exit 1
                }
                if (tbl != "") {
                    seen_tbl[tbl] = 1
                    committed++
                }
                in_tbl = 0
                tbl = ""
                skip = 0
                next
            }
            if (skip || tbl == "") {
                next
            }
            if (/^:gcm_/) {
                c = $1
                sub(/^:/, "", c)
                printf "CH\t%s:%s\n", tbl, c
                next
            }
            if ($1 == "-A" && ($2 == "PREROUTING" || $2 == "FORWARD" ||
                $2 == "INPUT" || $2 == "OUTPUT")) {
                hk = tbl ":" $2
                if (!(hk in first_seen)) {
                    first_seen[hk] = 1
                    printf "FR\t%s\t%s\n", hk, $0
                }
                if ($3 == "-j" && $4 != "") {
                    jcnt[hk ":" $4]++
                }
                next
            }
            if (tbl == "filter" && $1 == "-A" && $2 == "gcm_output") {
                if ($0 ~ /-m owner --uid-owner 0([ \t]|$)/ &&
                    $0 ~ /-j ACCEPT([ \t]*$)/ &&
                    $0 !~ /[ \t]-[odis][ \t]/ && $0 !~ /[ \t]![ \t]/) {
                    if ($0 ~ /-p udp([ \t]|$)/ &&
                        $0 ~ /--dport 53([ \t]|$)/) {
                        bd["udp:53"] = 1
                    } else if ($0 ~ /-p tcp([ \t]|$)/ &&
                        $0 ~ /--dport 53([ \t]|$)/) {
                        bd["tcp:53"] = 1
                    } else if ($0 ~ /-p tcp([ \t]|$)/ &&
                        $0 ~ /--dport 853([ \t]|$)/) {
                        bd["tcp:853"] = 1
                    }
                }
            }
        }
        END {
            if (bad || lines == 0 || in_tbl || committed == 0) {
                exit 1
            }
            for (k in jcnt) {
                printf "JC\t%s\t%d\n", k, jcnt[k]
            }
            for (k in bd) {
                printf "BD\t%s\n", k
            }
            print "OK"
        }
    ' 2>/dev/null
}

_afw_probe_family_state() {
    local _apf_ipt="${1:?missing ipt}"
    local _apf_tables="${2:?missing tables}"
    local -n _apf_has_ch="${3:?missing has_ch map}"
    local _apf_first_var="${4:-}"
    local _apf_jcnt_var="${5:-}"
    local _apf_bd_var="${6:-}"
    _apf_has_ch=()
    if [[ -n "${_apf_first_var}" ]]; then
        local -n _apf_first="${_apf_first_var}"
        _apf_first=()
    fi
    if [[ -n "${_apf_jcnt_var}" ]]; then
        local -n _apf_jcnt="${_apf_jcnt_var}"
        _apf_jcnt=()
    fi
    if [[ -n "${_apf_bd_var}" ]]; then
        local -n _apf_bd="${_apf_bd_var}"
        _apf_bd=()
    fi

    local _apf_save="${_apf_ipt}-save"
    command -v "${_apf_save}" >/dev/null 2>&1 || return 1
    command -v awk >/dev/null 2>&1 || return 1

    local -a _apf_tbls=()
    IFS=' ' read -r -a _apf_tbls <<<"${_apf_tables}"
    local _apf_dump="" _apf_parsed=""
    if ! _apf_dump="$(
        _afw_stream_save_tables "${_apf_save}" "${_apf_tbls[@]}"
    )" || [[ -z "${_apf_dump}" ]]; then
        return 1
    fi
    if ! _apf_parsed="$(
        _afw_awk_parse_save "${_apf_tables}" <<<"${_apf_dump}"
    )" || [[ -z "${_apf_parsed}" ]]; then
        return 1
    fi
    if [[ "${_apf_parsed}" != "OK" &&
        "${_apf_parsed}" != *$'\n'"OK" ]]; then
        return 1
    fi

    local _apf_tag="" _apf_k="" _apf_v="" _apf_ok=0
    while IFS=$'\t' read -r _apf_tag _apf_k _apf_v; do
        case "${_apf_tag}" in
        CH)
            _apf_has_ch["${_apf_k}"]=1
            ;;
        FR)
            [[ -n "${_apf_first_var}" ]] && _apf_first["${_apf_k}"]="${_apf_v}"
            ;;
        JC)
            [[ -n "${_apf_jcnt_var}" ]] && _apf_jcnt["${_apf_k}"]="${_apf_v}"
            ;;
        BD)
            [[ -n "${_apf_bd_var}" ]] && _apf_bd["${_apf_k}"]=1
            ;;
        OK)
            _apf_ok=1
            ;;
        esac
    done <<<"${_apf_parsed}"
    ((_apf_ok == 1))
}

android_fw_ensure_hooks() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    local ipt="" spec="" tbl="" hook="" ch=""
    for ipt in iptables ip6tables; do
        local -A has_ch=() first_r=() jump_cnt=()
        if _afw_probe_family_state "${ipt}" "mangle filter" \
            has_ch first_r jump_cnt ""; then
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
        [[ -z "${_aic_seen[${_aic_if}]:-}" ]] || continue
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
    local ims_var="$5" d4_count="$6" api_count="$7"
    shift 7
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
    printf -- '-A gcm_output ! -o %s -j gcm_excludes_out\n' "${GCM_IF_INET}"
    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        _afw_emit_lan_bypass gcm_output -o -d "ff02::fb/128" _AFW_LAN_V6
    fi
    printf '%s\n' '-A gcm_output -j DROP'
}

_afw_emit_filter_v6() {
    local dns_mode="$1" has_v6="$2" ims_var="$3"
    shift 3
    local -a dns6=("$@")

    printf '*filter\n'
    _afw_emit_dns_guard_v6 "${dns_mode}" "${has_v6}" "${dns6[@]}"
    _afw_emit_ims_chains v6 "${ims_var}"
    _afw_emit_excludes_chains GCM_EXCLUDES_V6
    _afw_emit_input_v6 "${has_v6}"
    _afw_emit_output_v6 "${has_v6}"
    _afw_emit_forward_chain
    printf 'COMMIT\n'
}

_afw_apply_mangle_with_fallback() {
    local ws_v4="${1:-}" ws_v6="${2:-}" wg_p2p_v4="${3:-}"
    local fam="" rest_bin="" body="" err="" err_lc=""
    for fam in v4 v6; do
        if [[ "${fam}" == "v4" ]]; then
            rest_bin="iptables-restore"
        else
            rest_bin="ip6tables-restore"
        fi
        body="$(_afw_emit_mangle "${fam}" "${ws_v4}" "${ws_v6}" \
            "${wg_p2p_v4}" 1)"
        if ! err="$(
            _afw_ipt_restore "${rest_bin}" <<<"${body}" 2>&1 >/dev/null
        )"; then
            err="${err//$'\r'/ }"
            err="${err//$'\n'/ }"
            trim_ws "${err}" err
            err_lc="${err,,}"
            # Abort on xtables lock contention rather than misreading it as
            # missing TCPMSS support and silently retrying without TCPMSS.
            if [[ "${err_lc}" == *"xtables lock"* ||
                "${err_lc}" == *"another app is currently holding"* ||
                "${err_lc}" == *"holding the xtables"* ||
                "${err_lc}" == *"failed to acquire lock"* ]]; then
                log_error "${rest_bin} mangle restore failed" \
                    "(xtables lock): ${err}"
                return 1
            fi
            log_warn "${rest_bin} mangle restore with TCPMSS failed" \
                "(${fam}${err:+: ${err}}); retrying without TCPMSS."
            body="$(_afw_emit_mangle "${fam}" "${ws_v4}" "${ws_v6}" \
                "${wg_p2p_v4}" 0)"
            _afw_ipt_restore "${rest_bin}" <<<"${body}" || return 1
        fi
    done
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
    # shellcheck disable=SC2034
    local -a ims_nets=()
    local dns_mode=""
    _afw_effective_dns_policy dns_mode dns4 dns6
    android_net_ims_networks ims_nets

    local has_v6=0
    [[ -n "${ws_inet_v6}" ]] && has_v6=1

    gcm_fp_clear dns_guard wg_raw_pre ims_fw
    _afw_apply_mangle_with_fallback "${ws_inet_v4}" "${ws_inet_v6}" \
        "${wg_p2p_v4}" || return 1

    _afw_emit_filter_v4 "${dns_mode}" "${has_v6}" "${#dns6[@]}" "${api_port}" \
        ims_nets "${#dns4[@]}" "${#api_ips[@]}" "${dns4[@]}" "${api_ips[@]}" |
        _afw_ipt_restore iptables-restore || return 1

    _afw_emit_filter_v6 "${dns_mode}" "${has_v6}" ims_nets "${dns6[@]}" |
        _afw_ipt_restore ip6tables-restore || return 1

    android_fw_ensure_hooks || return 1
}

android_fw_sync_ims() {
    local skip_hooks="${1:-0}"
    ((GCM_DRY_RUN == 1)) && return 0
    _afw_ipt iptables -t filter -L gcm_ims_out -n >/dev/null 2>&1 || return 0

    local -a ims_nets=()
    android_net_ims_networks ims_nets

    local fp=""
    fp="$(gcm_fp_hash "${ims_nets[*]}")"
    if gcm_fp_matches "ims_fw" "${fp}"; then
        ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
        log_debug "ims_fw fingerprint unchanged; skipping iptables flush."
        return 0
    fi

    gcm_fp_clear ims_fw
    {
        printf '*filter\n'
        _afw_emit_ims_chains v4 ims_nets
        printf 'COMMIT\n'
    } | _afw_ipt_restore iptables-restore || return 1

    {
        printf '*filter\n'
        _afw_emit_ims_chains v6 ims_nets
        printf 'COMMIT\n'
    } | _afw_ipt_restore ip6tables-restore || return 1

    ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
    gcm_fp_write "ims_fw" "${fp}"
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

    gcm_fp_clear dns_guard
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

    local fp=""
    fp="$(gcm_fp_hash "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}")"
    if gcm_fp_matches "wg_raw_pre" "${fp}"; then
        ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
        log_debug "wg_raw_pre fingerprint unchanged; skipping mangle flush."
        return 0
    fi

    gcm_fp_clear wg_raw_pre
    _afw_apply_mangle_with_fallback "${ws_inet_v4}" "${ws_inet_v6}" \
        "${wg_p2p_v4}" || return 1

    ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
    gcm_fp_write "wg_raw_pre" "${fp}"
}

_afw_has_boot_dns_rule() {
    local ipt="${1:?missing ipt}"
    local proto="${2:?missing proto}"
    local dport="${3:?missing dport}"
    _afw_ipt "${ipt}" -t filter -C gcm_output -m owner --uid-owner 0 \
        -p "${proto}" -m "${proto}" --dport "${dport}" -j ACCEPT \
        >/dev/null 2>&1
}

android_fw_temp_allow_boot_dns() {
    ((GCM_DRY_RUN == 1)) && return 0
    gcm_fp_clear dns_guard
    local ipt="" has_dg=0 has_out=0 batch="" out_rules=""
    local k_dg="filter:gcm_dns_guard" k_out="filter:gcm_output"
    local k_t853="tcp:853" k_t53="tcp:53" k_u53="udp:53"
    local need_t853=0 need_t53=0 need_u53=0
    local -A has_ch=() boot_dns=()
    for ipt in iptables ip6tables; do
        has_dg=0
        has_out=0
        need_t853=0
        need_t53=0
        need_u53=0
        if _afw_probe_family_state "${ipt}" "filter" has_ch "" "" boot_dns; then
            [[ -n "${has_ch[${k_dg}]:-}" ]] && has_dg=1
            [[ -n "${has_ch[${k_out}]:-}" ]] && has_out=1
            if ((has_out == 1)); then
                [[ -z "${boot_dns[${k_t853}]:-}" ]] && need_t853=1
                [[ -z "${boot_dns[${k_t53}]:-}" ]] && need_t53=1
                [[ -z "${boot_dns[${k_u53}]:-}" ]] && need_u53=1
            fi
        else
            if _afw_ipt "${ipt}" -t filter -L gcm_dns_guard -n \
                >/dev/null 2>&1; then
                has_dg=1
            fi
            if _afw_ipt "${ipt}" -t filter -L gcm_output -n \
                >/dev/null 2>&1; then
                has_out=1
                _afw_has_boot_dns_rule "${ipt}" tcp 853 || need_t853=1
                _afw_has_boot_dns_rule "${ipt}" tcp 53 || need_t53=1
                _afw_has_boot_dns_rule "${ipt}" udp 53 || need_u53=1
            fi
        fi
        ((has_dg == 1 || need_t853 == 1 || need_t53 == 1 || need_u53 == 1)) ||
            continue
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
        out_rules=""
        if ((need_t853 == 1)); then
            out_rules+="-I gcm_output 1 -m owner --uid-owner 0 -p tcp -m tcp"
            out_rules+=" --dport 853 -j ACCEPT"$'\n'
        fi
        if ((need_t53 == 1)); then
            out_rules+="-I gcm_output 1 -m owner --uid-owner 0 -p tcp -m tcp"
            out_rules+=" --dport 53 -j ACCEPT"$'\n'
        fi
        if ((need_u53 == 1)); then
            out_rules+="-I gcm_output 1 -m owner --uid-owner 0 -p udp -m udp"
            out_rules+=" --dport 53 -j ACCEPT"$'\n'
        fi
        batch+="${out_rules}COMMIT"$'\n'
        _afw_ipt_restore "${ipt}-restore" <<<"${batch}" || return 1
    done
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
        local aip=""
        for aip in "$@"; do
            is_valid_ipv4 "${aip}" || continue
            printf -- '-A gcm_api_ips_p2p -d %s/32 -j ACCEPT\n' "${aip}"
        done
        printf 'COMMIT\n'
    } | _afw_ipt_restore iptables-restore || return 1
}

_afw_teardown_chains_fallback() {
    local ipt="${1:?missing ipt}"
    local ch=""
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
}

android_fw_teardown() {
    ((GCM_DRY_RUN == 1)) && return 0
    local ipt="" rest_bin="" spec="" tbl="" hook="" ch="" d_tries=0
    for ipt in iptables ip6tables; do
        rest_bin="${ipt}-restore"
        local -A has_ch=() jump_cnt=()
        if _afw_probe_family_state "${ipt}" "mangle filter" \
            has_ch "" jump_cnt ""; then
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
                if ! _afw_ipt_restore "${rest_bin}" <<<"${batch}" \
                    >/dev/null 2>&1; then
                    _afw_teardown_chains_fallback "${ipt}"
                fi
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
            _afw_teardown_chains_fallback "${ipt}"
        fi
    done
    gcm_fp_clear dns_guard wg_raw_pre ims_fw
}
