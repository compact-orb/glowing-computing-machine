# shellcheck shell=bash
# Android dumpsys dnsresolver parsing and physical-DNS management.

[[ -n "${_GCM_ANDROID_DNS_PHYS_LOADED:-}" ]] && return 0
readonly _GCM_ANDROID_DNS_PHYS_LOADED=1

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
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi
if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
    # shellcheck source=../lib/android_net.sh
    source "${GCM_LIB_DIR}/android_net.sh"
fi

_adns_validate_raw_dns_ip() {
    local _vrd_raw="${1-}"
    local _vrd_out="${2:?missing outvar}"

    [[ -n "${_vrd_raw}" ]] || return 1
    if [[ "${_vrd_raw}" == *$'\n'* || "${_vrd_raw}" == *$'\r'* ||
        "${_vrd_raw}" =~ [[:space:]] ]]; then
        return 1
    fi
    local _vrd_ip="${_vrd_raw}"
    if [[ "${_vrd_ip}" == "["?*"]" && "${_vrd_ip}" == *:* ]]; then
        _vrd_ip="${_vrd_ip:1:${#_vrd_ip}-2}"
    fi
    if [[ "${_vrd_ip}" == *:* ]]; then
        # shellcheck disable=SC2034
        local _vrd_bytes=""
        ipv6_expand_bytes "${_vrd_ip}" _vrd_bytes || return 1
    else
        is_valid_ipv4 "${_vrd_ip}" || return 1
    fi
    printf -v "${_vrd_out}" '%s' "${_vrd_ip}"
}

_adns_validate_phys_dns_ip() {
    local _vpd_raw="${1-}"
    local _vpd_eff_v6="${2:-0}"
    local _vpd_out="${3:?missing outvar}"

    local _vpd_ip=""
    _adns_validate_raw_dns_ip "${_vpd_raw}" _vpd_ip || return 1
    [[ "${_vpd_ip}" != "${GCM_UNBOUND_ADDR}" ]] || return 1

    if [[ "${_vpd_ip}" == *:* ]]; then
        ((_vpd_eff_v6 == 1)) || return 1
        local _vpd_bytes=""
        ipv6_expand_bytes "${_vpd_ip}" _vpd_bytes || return 1
        case "${_vpd_bytes}" in
        "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0" | \
            "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1" | \
            "0 0 0 0 0 0 0 0 0 0 255 255 "*)
            return 1
            ;;
        esac
        local -a _vpd_b=()
        IFS=' ' read -r -a _vpd_b <<<"${_vpd_bytes}"
        if ((_vpd_b[0] == 255)) ||
            ((_vpd_b[0] == 254 && (_vpd_b[1] & 192) == 128)); then
            return 1
        fi
        printf -v "${_vpd_out}" '%s' "${_vpd_ip}"
        return 0
    fi

    local _vpd_int=0
    ipv4_to_int "${_vpd_ip}" _vpd_int || return 1
    local _vpd_o1=$(((_vpd_int >> 24) & 255))
    ((_vpd_o1 == 0 || _vpd_o1 == 127 || _vpd_o1 >= 224)) && return 1

    local _vpd_rbase="${GCM_ROBERT_DNS_SUBNET%/*}"
    local _vpd_rpref="${GCM_ROBERT_DNS_SUBNET#*/}"
    local _vpd_rint=0 _vpd_rmask=0
    if ipv4_to_int "${_vpd_rbase}" _vpd_rint &&
        ipv4_host_mask "${_vpd_rpref}" _vpd_rmask; then
        if (((_vpd_int & ~_vpd_rmask) == (_vpd_rint & ~_vpd_rmask))); then
            return 1
        fi
    fi
    printf -v "${_vpd_out}" '%s' "${_vpd_ip}"
}

_adns_phys_dns_file() {
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    printf '%s/android_phys_dns\n' "${run_dir}"
}

_adns_validate_domain_tok() {
    local tok="${1-}"
    local LC_ALL=C
    local re='^[!-~]+$'
    ((${#tok} >= 1 && ${#tok} <= 253)) || return 1
    [[ "${tok}" =~ ${re} && "${tok}" != *,* &&
        "${tok}" != "<none>" && "${tok}" != "null" ]]
}

_adns_parse_dumpsys_dns() {
    awk '
        function emit_toks(tag, nid_v, text,    parts, n, i, tok) {
            n = split(text, parts, /[, \t]+/)
            for (i = 1; i <= n; i++) {
                tok = parts[i]
                if (tag == "SRV") sub(/^\//, "", tok)
                if (tok == "" ||
                    (tag == "DOM" && (tok == "<none>" || tok == "null"))) {
                    continue
                }
                print tag, nid_v, tok
            }
        }
        function extract_bracket(str,    pos, depth, end, len, k, ch) {
            pos = index(str, "[")
            if (pos <= 0) return ""
            depth = 0; end = 0; len = length(str)
            for (k = pos; k <= len; k++) {
                ch = substr(str, k, 1)
                if (ch == "[") depth++
                else if (ch == "]") {
                    if (--depth == 0) { end = k; break }
                }
            }
            _eb_end = end
            return (end > pos) ? substr(str, pos + 1, end - pos - 1) \
                : substr(str, pos + 1)
        }
        BEGIN {
            nid = ""; in_srv = 0; srv_ind = -1
            stop_re = "^[ \t]*(Log|DnsEvent|QueryLog|PrivateDnsLog"
            stop_re = stop_re "|Event log|DNS event log):[ \t]*$"
        }
        {
            sub(/\r$/, "")
            if ($0 ~ stop_re) exit
            if (/^[ \t]*$/) { in_srv = 0; next }
            match($0, /^[ \t]*/); ind = RLENGTH
            if (in_srv && ind <= srv_ind) in_srv = 0
            if (/^[ \t]*[Nn]et[Ii]d[ \t]*[:=][ \t]*[0-9]+([^0-9]|$)/) {
                line = $0
                sub(/^[ \t]*[Nn]et[Ii]d[ \t]*[:=][ \t]*/, "", line)
                sub(/[^0-9].*$/, "", line)
                nid = line; in_srv = 0
                if (nid != "") print "NID", nid
                next
            }
            if (nid == "") next
            if (/^[ \t]*(dnsServers|DNS servers)[ \t]*[:=][ \t]*\[/) {
                in_srv = 0; _eb_end = 0
                emit_toks("SRV", nid, extract_bracket($0))
                if (_eb_end > 0) {
                    rest = substr($0, _eb_end + 1)
                    if (match(rest, /[Dd]omains[ \t]*[:=][ \t]*\[/)) {
                        emit_toks("DOM", nid,
                            extract_bracket(substr(rest, RSTART)))
                    }
                }
                next
            }
            if (/^[ \t]*DNS servers:/) {
                in_srv = 1; srv_ind = ind; line = $0
                sub(/^[ \t]*DNS servers:/, "", line); sub(/#.*$/, "", line)
                emit_toks("SRV", nid, line); next
            }
            if (/^[ \t]*[Dd]omains[ \t]*[:=][ \t]*\[/) {
                emit_toks("DOM", nid, extract_bracket($0)); next
            }
            if (/^[ \t]*([Ss]earch[ \t]+domains|Domains):[ \t]*/) {
                line = $0
                sub(/^[ \t]*([Ss]earch[ \t]+domains|Domains):[ \t]*/, "", line)
                emit_toks("DOM", nid, line); next
            }
            if (/^[ \t]*Private DNS mode:[ \t]*/) {
                line = $0
                sub(/^[ \t]*Private DNS mode:[ \t]*/, "", line)
                sub(/[ \t].*$/, "", line)
                if (line != "") print "PDNS", nid, line
                next
            }
            if (in_srv) {
                line = $0; sub(/^[ \t]+/, "", line)
                n = split(line, tok, /[ \t]+/)
                cand = (n >= 2 && tok[1] ~ /^[0-9]+[:)]$/) ? tok[2] \
                    : (n >= 1 ? tok[1] : "")
                sub(/,$/, "", cand); sub(/^\//, "", cand)
                if (cand != "") print "SRV", nid, cand
            }
        }
    ' 2>/dev/null || true
}

android_dns_read_resolver_state() {
    local -n _ards_live="${1:?missing live map}"
    local -n _ards_srvs="${2:?missing srvs map}"
    local -n _ards_doms="${3:?missing doms map}"
    local _ards_have_o="${4:?missing have outvar}"
    local _ards_pdns_v="${5:-}"
    local _ards_ord_v="${6:-}"
    _ards_live=()
    _ards_srvs=()
    _ards_doms=()
    if [[ -n "${_ards_pdns_v}" ]]; then
        local -n _ards_pdns="${_ards_pdns_v}"
        # shellcheck disable=SC2034
        _ards_pdns=()
    fi
    if [[ -n "${_ards_ord_v}" ]]; then
        local -n _ards_ord="${_ards_ord_v}"
        # shellcheck disable=SC2034
        _ards_ord=()
    fi
    printf -v "${_ards_have_o}" '%d' 0

    command -v dumpsys >/dev/null 2>&1 || return 0
    local -A _ards_sseen=() _ards_dseen=()
    local _ards_tag="" _ards_nid="" _ards_val="" _ards_norm="" _ards_have=0
    local _ards_k=""
    while IFS=' ' read -r _ards_tag _ards_nid _ards_val; do
        [[ "${_ards_nid}" =~ ^[0-9]+$ ]] || continue
        case "${_ards_tag}" in
        NID)
            if [[ -z "${_ards_live[${_ards_nid}]:-}" ]]; then
                _ards_live["${_ards_nid}"]=1
                [[ -n "${_ards_ord_v}" ]] && _ards_ord+=("${_ards_nid}")
            fi
            _ards_have=1
            ;;
        SRV)
            _ards_norm=""
            _adns_validate_raw_dns_ip "${_ards_val}" _ards_norm || continue
            _ards_k="${_ards_nid}|${_ards_norm}"
            if [[ -z "${_ards_sseen[${_ards_k}]:-}" ]]; then
                _ards_sseen["${_ards_k}"]=1
                _ards_srvs["${_ards_nid}"]+="${_ards_srvs[${_ards_nid}]:+,}"
                _ards_srvs["${_ards_nid}"]+="${_ards_norm}"
            fi
            ;;
        DOM)
            _adns_validate_domain_tok "${_ards_val}" || continue
            _ards_k="${_ards_nid}|${_ards_val}"
            if [[ -z "${_ards_dseen[${_ards_k}]:-}" ]]; then
                _ards_dseen["${_ards_k}"]=1
                _ards_doms["${_ards_nid}"]+="${_ards_doms[${_ards_nid}]:+,}"
                _ards_doms["${_ards_nid}"]+="${_ards_val}"
            fi
            ;;
        PDNS)
            [[ -n "${_ards_pdns_v}" ]] &&
                _ards_pdns["${_ards_nid}"]="${_ards_val}"
            ;;
        esac
    done < <(
        dumpsys dnsresolver 2>/dev/null | _adns_parse_dumpsys_dns || true
    )
    printf -v "${_ards_have_o}" '%d' "${_ards_have}"
}

_adns_load_saved_phys_dns() {
    local -n _alsp_srvs="${1:?missing srvs map}"
    local -n _alsp_doms="${2:?missing doms map}"
    _alsp_srvs=()
    _alsp_doms=()
    local _alsp_f=""
    _alsp_f="$(_adns_phys_dns_file)"
    [[ -r "${_alsp_f}" ]] || return 0
    local _alsp_nid="" _alsp_s="" _alsp_d=""
    while IFS=$'\t' read -r _alsp_nid _alsp_s _alsp_d ||
        [[ -n "${_alsp_nid}" ]]; do
        _alsp_d="${_alsp_d%$'\r'}"
        _alsp_s="${_alsp_s%$'\r'}"
        [[ "${_alsp_nid}" =~ ^[0-9]+$ && -n "${_alsp_s}" ]] || continue
        if ((10#${_alsp_nid} < 100 || 10#${_alsp_nid} > 65535)); then
            continue
        fi
        _alsp_srvs["${_alsp_nid}"]="${_alsp_s}"
        _alsp_doms["${_alsp_nid}"]="${_alsp_d}"
    done <"${_alsp_f}"
}

_adns_save_phys_dns() {
    local -n _assp_srvs="${1:?missing srvs map}"
    local -n _assp_doms="${2:?missing doms map}"
    local _assp_f=""
    _assp_f="$(_adns_phys_dns_file)"
    if ((${#_assp_srvs[@]} == 0)); then
        force_remove "${_assp_f}"
        return 0
    fi
    local _assp_dir="${_assp_f%/*}"
    create_directory "${_assp_dir}" || return 1
    local _assp_body="" _assp_nid=""
    for _assp_nid in "${!_assp_srvs[@]}"; do
        _assp_body+="${_assp_nid}"$'\t'"${_assp_srvs[${_assp_nid}]}"
        _assp_body+=$'\t'"${_assp_doms[${_assp_nid}]:-}"$'\n'
    done
    write_file_atomic "${_assp_f}" "0600" "${_assp_body}"
}

_adns_filter_non_unbound_csv() {
    local csv="${1-}"
    local out_var="${2:?missing outvar}"
    local -a toks=()
    local tok="" res=""
    IFS=',' read -r -a toks <<<"${csv}"
    for tok in "${toks[@]}"; do
        [[ -n "${tok}" && "${tok}" != "${GCM_UNBOUND_ADDR}" ]] || continue
        res+="${res:+,}${tok}"
    done
    printf -v "${out_var}" '%s' "${res}"
}

android_dns_override_phys() {
    local cur_nid="${1:-}"
    local domain="${2:-}"
    ((${GCM_DRY_RUN:-0} == 1)) && return 0

    local -a inet_nids=()
    local pnid=""
    while IFS= read -r pnid; do
        [[ "${pnid}" =~ ^[0-9]+$ ]] && inet_nids+=("${pnid}")
    done < <(android_net_phys_internet_netids "${cur_nid}")

    local -A live_nids=() cur_srvs=() cur_doms=() cur_pdns=()
    local have_ds=0
    android_dns_read_resolver_state \
        live_nids cur_srvs cur_doms have_ds cur_pdns
    ((have_ds == 1)) || return 0

    # shellcheck disable=SC2034
    local -A saved_srvs=() saved_doms=()
    _adns_load_saved_phys_dns saved_srvs saved_doms

    local dirty=0 snid=""
    for snid in "${!saved_srvs[@]}"; do
        if [[ -z "${live_nids[${snid}]:-}" ]]; then
            unset "saved_srvs[${snid}]" "saved_doms[${snid}]"
            dirty=1
        fi
    done

    local cs="" cd="" cp="" orig_s=""
    for pnid in "${inet_nids[@]}"; do
        [[ -n "${live_nids[${pnid}]:-}" ]] || continue
        cs="${cur_srvs[${pnid}]:-}"
        cd="${cur_doms[${pnid}]:-}"
        cp="${cur_pdns[${pnid}]:-}"
        cp="${cp^^}"
        if [[ "${cs}" == "${GCM_UNBOUND_ADDR}" ]]; then
            # Re-call android_dns_set when Private DNS flips to STRICT or
            # OPPORTUNISTIC so IDnsResolver clears TLS fields for Unbound.
            if [[ "${cd}" != "${domain}" ||
                "${cp}" == "STRICT" || "${cp}" == "OPPORTUNISTIC" ]]; then
                android_dns_set "${pnid}" "${GCM_UNBOUND_ADDR}" \
                    "${domain}" ||
                    log_warn "Failed to update DNS/TLS state on physical" \
                        "netId ${pnid}."
            fi
            continue
        fi
        orig_s=""
        _adns_filter_non_unbound_csv "${cs}" orig_s
        [[ -n "${orig_s}" ]] || continue

        local had_prev=0 prev_s="" prev_d=""
        if [[ -n "${saved_srvs[${pnid}]+x}" ]]; then
            had_prev=1
            prev_s="${saved_srvs[${pnid}]}"
            prev_d="${saved_doms[${pnid}]:-}"
        fi
        # Persist original DNS before overriding so a crash mid-apply still
        # allows restore; roll back the saved entry if android_dns_set fails.
        saved_srvs["${pnid}"]="${orig_s}"
        saved_doms["${pnid}"]="${cd}"
        dirty=1
        _adns_save_phys_dns saved_srvs saved_doms || return 1
        dirty=0
        if ! android_dns_set "${pnid}" "${GCM_UNBOUND_ADDR}" "${domain}"; then
            log_warn "Failed to override DNS on physical netId ${pnid}."
            if ((had_prev == 1)); then
                saved_srvs["${pnid}"]="${prev_s}"
                saved_doms["${pnid}"]="${prev_d}"
            else
                unset "saved_srvs[${pnid}]" "saved_doms[${pnid}]"
            fi
            dirty=1
        fi
    done

    if ((dirty == 1)); then
        _adns_save_phys_dns saved_srvs saved_doms || true
    fi
}

android_dns_restore_phys() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    local state_f=""
    state_f="$(_adns_phys_dns_file)"
    [[ -r "${state_f}" ]] || return 0

    # shellcheck disable=SC2034
    local -A saved_srvs=() saved_doms=()
    _adns_load_saved_phys_dns saved_srvs saved_doms
    if ((${#saved_srvs[@]} == 0)); then
        force_remove "${state_f}"
        return 0
    fi

    # shellcheck disable=SC2034
    local -A live_nids=() cur_srvs=() cur_doms=()
    local have_ds=0
    android_dns_read_resolver_state live_nids cur_srvs cur_doms have_ds

    # shellcheck disable=SC2034
    local -A rem_srvs=() rem_doms=()
    local nid="" orig_s="" orig_d="" cs="" restored=0
    for nid in "${!saved_srvs[@]}"; do
        orig_s="${saved_srvs[${nid}]}"
        orig_d="${saved_doms[${nid}]:-}"
        if ((have_ds == 1)); then
            [[ -n "${live_nids[${nid}]:-}" ]] || continue
            cs="${cur_srvs[${nid}]:-}"
            if [[ -n "${cs}" && "${cs}" != "${GCM_UNBOUND_ADDR}" ]]; then
                continue
            fi
        fi
        if android_dns_set "${nid}" "${orig_s}" "${orig_d}"; then
            restored=1
        else
            log_warn "Failed to restore physical DNS on netId ${nid}."
            # shellcheck disable=SC2034
            rem_srvs["${nid}"]="${orig_s}"
            # shellcheck disable=SC2034
            rem_doms["${nid}"]="${orig_d}"
        fi
    done

    if ((restored == 1)) && command -v settings >/dev/null 2>&1; then
        local pdns_mode=""
        pdns_mode="$(settings get global private_dns_mode 2>/dev/null || true)"
        pdns_mode="${pdns_mode//[$'\r\n\t ']/}"
        if [[ "${pdns_mode}" == "hostname" ]]; then
            log_warn "Restored physical DNS servers/domains only; Android" \
                "Strict Private DNS TLS settings require network reconnect" \
                "or toggling Private DNS."
        fi
    fi

    _adns_save_phys_dns rem_srvs rem_doms || true
}

android_dns_discover_phys() {
    local _dpd_skip_nid="${1:-}"
    local _dpd_eff_v6="${2:-0}"
    local -n _dpd_out="${3:?missing out array}"
    _dpd_out=()

    local _dpd_norm="" _dpd_have=0
    # shellcheck disable=SC2034
    local -A _dpd_live=() _dpd_srvs=() _dpd_doms=()
    local -a _dpd_ord=()
    android_dns_read_resolver_state \
        _dpd_live _dpd_srvs _dpd_doms _dpd_have "" _dpd_ord
    if ((_dpd_have == 1)); then
        local -a _dpd_nids=() _dpd_toks=()
        local -A _dpd_nips=()
        local _dpd_nid="" _dpd_cand="" _dpd_csv=""
        for _dpd_nid in "${_dpd_ord[@]}"; do
            if [[ -n "${_dpd_skip_nid}" &&
                "${_dpd_nid}" == "${_dpd_skip_nid}" ]]; then
                continue
            fi
            _dpd_csv="${_dpd_srvs[${_dpd_nid}]:-}"
            [[ -n "${_dpd_csv}" ]] || continue
            IFS=',' read -r -a _dpd_toks <<<"${_dpd_csv}"
            for _dpd_cand in "${_dpd_toks[@]}"; do
                _dpd_norm=""
                _adns_validate_phys_dns_ip "${_dpd_cand}" "${_dpd_eff_v6}" \
                    _dpd_norm || continue
                if [[ -z "${_dpd_nips[${_dpd_nid}]:-}" ]]; then
                    _dpd_nids+=("${_dpd_nid}")
                fi
                _dpd_nips["${_dpd_nid}"]+="${_dpd_norm}"$'\n'
            done
        done

        local _dpd_chosen=""
        if ((${#_dpd_nids[@]} > 1)); then
            local _dpd_pref=""
            _dpd_pref="$(android_net_default_phys_netid "${_dpd_skip_nid}")"
            if [[ -n "${_dpd_pref}" &&
                -n "${_dpd_nips[${_dpd_pref}]:-}" ]]; then
                _dpd_chosen="${_dpd_pref}"
            else
                _dpd_chosen="${_dpd_nids[0]}"
            fi
        elif ((${#_dpd_nids[@]} == 1)); then
            _dpd_chosen="${_dpd_nids[0]}"
        fi
        if [[ -n "${_dpd_chosen}" ]]; then
            local _dpd_line=""
            while IFS= read -r _dpd_line; do
                [[ -n "${_dpd_line}" ]] || continue
                _dpd_out+=("${_dpd_line}")
            done <<<"${_dpd_nips[${_dpd_chosen}]}"
            return 0
        fi
    fi

    if command -v getprop >/dev/null 2>&1; then
        local _dpd_i="" _dpd_val=""
        local -A _dpd_gseen=()
        for _dpd_i in 1 2 3 4; do
            _dpd_val="$(getprop "net.dns${_dpd_i}" 2>/dev/null || true)"
            _dpd_val="${_dpd_val%$'\r'}"
            [[ "${_dpd_val}" == *$'\n'* || "${_dpd_val}" == *$'\r'* ]] &&
                continue
            trim_ws "${_dpd_val}" _dpd_val
            [[ -n "${_dpd_val}" ]] || continue
            _dpd_norm=""
            _adns_validate_phys_dns_ip "${_dpd_val}" "${_dpd_eff_v6}" \
                _dpd_norm || continue
            if [[ -z "${_dpd_gseen[${_dpd_norm}]:-}" ]]; then
                _dpd_gseen["${_dpd_norm}"]=1
                _dpd_out+=("${_dpd_norm}")
            fi
        done
    fi
}
