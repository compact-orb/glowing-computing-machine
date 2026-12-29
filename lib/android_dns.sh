# shellcheck shell=bash
# Android IDnsResolver Binder integration and PID-managed Unbound DNS.

[[ -n "${_GCM_ANDROID_DNS_LOADED:-}" ]] && return 0
readonly _GCM_ANDROID_DNS_LOADED=1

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
if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
    # shellcheck source=../lib/android_net.sh
    source "${GCM_LIB_DIR}/android_net.sh"
fi

_adns_helper_bin() {
    if declare -F gcm-android-helper >/dev/null 2>&1; then
        printf 'gcm-android-helper\n'
        return 0
    fi
    if [[ -n "${GCM_ANDROID_HELPER:-}" && -x "${GCM_ANDROID_HELPER}" ]]; then
        printf '%s\n' "${GCM_ANDROID_HELPER}"
        return 0
    fi
    local found=""
    found="$(command -v gcm-android-helper 2>/dev/null || true)"
    if [[ -n "${found}" ]]; then
        printf '%s\n' "${found}"
        return 0
    fi
    local mod_bin
    mod_bin="$(gcm_mod_dir)/bin/gcm-android-helper"
    if [[ -x "${mod_bin}" ]]; then
        printf '%s\n' "${mod_bin}"
        return 0
    fi
    return 1
}

android_resolve_api_ips() {
    local host="${1:?missing host}"
    local helper=""
    helper="$(_adns_helper_bin)" || {
        log_error "Missing gcm-android-helper for Android DNS resolution."
        return 1
    }
    local tmp_dir="" tmp_trap="" err_f="" raw="" err_msg="" rc=0
    gcm_mktemp_dir tmp_dir tmp_trap
    err_f="${tmp_dir}/resolve.err"
    raw="$("${helper}" resolve "${host}" 2>"${err_f}")" || rc=$?
    if ((rc != 0)); then
        if [[ -r "${err_f}" ]]; then
            IFS= read -r -d '' err_msg <"${err_f}" || true
            err_msg="${err_msg//$'\r'/ }"
            err_msg="${err_msg//$'\n'/ }"
            trim_ws "${err_msg}" err_msg
        fi
        log_warn "gcm-android-helper resolve '${host}' failed" \
            "(exit ${rc}${err_msg:+: ${err_msg}})."
    fi
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"

    local line=""
    local -A seen=()
    while IFS= read -r line; do
        line="${line//[$'\r\n\t ']/}"
        [[ -n "${line}" ]] || continue
        is_valid_ipv4 "${line}" || continue
        if [[ -z "${seen[${line}]:-}" ]]; then
            seen["${line}"]=1
            printf '%s\n' "${line}"
        fi
    done <<<"${raw}"
}

android_dns_set() {
    local netid="${1:?missing netid}"
    local servers_csv="${2:?missing servers csv}"
    local domains_csv="${3:-}"
    ((${GCM_DRY_RUN:-0} == 1)) && return 0

    local helper=""
    helper="$(_adns_helper_bin)" || {
        log_error "Missing gcm-android-helper for Android dns-set."
        return 1
    }
    if [[ -n "${domains_csv}" ]]; then
        "${helper}" dns-set "${netid}" "${servers_csv}" "${domains_csv}"
    else
        "${helper}" dns-set "${netid}" "${servers_csv}"
    fi
}

android_unbound_pidfile() {
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    printf '%s\n' "${GCM_UNBOUND_PIDFILE:-${run_dir}/unbound.pid}"
}

android_unbound_is_running() {
    local pid_out="${1:-}"
    local pidfile=""
    pidfile="$(android_unbound_pidfile)"
    gcm_pidfile_matches "${pidfile}" "unbound" "${pid_out}"
}

android_unbound_stop() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    local pidfile=""
    pidfile="$(android_unbound_pidfile)"
    gcm_stop_pidfile "${pidfile}" "unbound" 30
}

_adns_unbound_start_or_reload() {
    local changed="${1:-0}"
    local need_restart="${2:-0}"
    local pidfile pid="" running=0
    pidfile="$(android_unbound_pidfile)"
    android_unbound_is_running pid && running=1

    if ((running == 1 && changed == 0 && need_restart == 0)); then
        if unbound_wait_listen; then
            return 0
        fi
        need_restart=1
    fi

    if ((running == 1 && need_restart == 0)); then
        if kill -HUP "${pid}" 2>/dev/null; then
            sleep 0.1
            if kill -0 "${pid}" 2>/dev/null &&
                unbound_wait_listen &&
                kill -0 "${pid}" 2>/dev/null; then
                return 0
            fi
        fi
        log_warn "unbound SIGHUP reload failed; restarting daemon."
        need_restart=1
    fi

    if ((running == 1 && need_restart == 1)); then
        android_unbound_stop
    fi

    force_remove "${pidfile}"
    unbound -c "${GCM_UNBOUND_CONF}" || return 1
    if ! unbound_wait_listen; then
        log_error "unbound failed to bind ${GCM_UNBOUND_ADDR}:53."
        android_unbound_stop
        return 1
    fi
}

_adns_conf_do_ip6() {
    local conf_f="${1:?missing conf}"
    [[ -r "${conf_f}" ]] || return 0
    awk '$1 == "do-ip6:" { print $2; exit }' "${conf_f}" 2>/dev/null || true
}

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
    local mode="${1:-servers}"
    awk -v mode="${mode}" '
        function emit_srv(nid_v, tok) {
            sub(/^\//, "", tok)
            if (tok == "") {
                return
            }
            if (mode == "full") {
                print "SRV", nid_v, tok
            } else {
                print nid_v, tok
            }
        }
        function emit_tokens(nid_v, text,    parts, n, i) {
            n = split(text, parts, /[, \t]+/)
            for (i = 1; i <= n; i++) {
                emit_srv(nid_v, parts[i])
            }
        }
        function emit_doms(nid_v, text,    parts, n, i, tok) {
            if (mode != "full") {
                return
            }
            n = split(text, parts, /[, \t]+/)
            for (i = 1; i <= n; i++) {
                tok = parts[i]
                if (tok != "" && tok != "<none>" && tok != "null") {
                    print "DOM", nid_v, tok
                }
            }
        }
        function extract_bracket(str,    pos, depth, end, len, k, ch) {
            pos = index(str, "[")
            if (pos <= 0) {
                return ""
            }
            depth = 0
            end = 0
            len = length(str)
            for (k = pos; k <= len; k++) {
                ch = substr(str, k, 1)
                if (ch == "[") {
                    depth++
                } else if (ch == "]") {
                    depth--
                    if (depth == 0) {
                        end = k
                        break
                    }
                }
            }
            _eb_end = end
            if (end > pos) {
                return substr(str, pos + 1, end - pos - 1)
            }
            return substr(str, pos + 1)
        }
        BEGIN {
            nid = ""
            in_srv = 0
            srv_ind = -1
            stop_re = "^[ \t]*(Log|DnsEvent|QueryLog|PrivateDnsLog"
            stop_re = stop_re "|Event log|DNS event log):[ \t]*$"
        }
        {
            sub(/\r$/, "")
            if ($0 ~ stop_re) {
                exit
            }
            if (/^[ \t]*$/) {
                in_srv = 0
                next
            }
            match($0, /^[ \t]*/)
            ind = RLENGTH
            if (in_srv && ind <= srv_ind) {
                in_srv = 0
            }
            if (/^[ \t]*[Nn]et[Ii]d[ \t]*[:=][ \t]*[0-9]+([^0-9]|$)/) {
                line = $0
                sub(/^[ \t]*[Nn]et[Ii]d[ \t]*[:=][ \t]*/, "", line)
                sub(/[^0-9].*$/, "", line)
                nid = line
                in_srv = 0
                if (mode == "full" && nid != "") {
                    print "NID", nid
                }
                next
            }
            if (nid == "") {
                next
            }
            if (/^[ \t]*(dnsServers|DNS servers)[ \t]*[:=][ \t]*\[/) {
                in_srv = 0
                _eb_end = 0
                line = extract_bracket($0)
                emit_tokens(nid, line)
                if (mode == "full" && _eb_end > 0) {
                    rest = substr($0, _eb_end + 1)
                    if (match(rest, /[Dd]omains[ \t]*[:=][ \t]*\[/)) {
                        dstr = substr(rest, RSTART)
                        emit_doms(nid, extract_bracket(dstr))
                    }
                }
                next
            }
            if (/^[ \t]*DNS servers:/) {
                in_srv = 1
                srv_ind = ind
                line = $0
                sub(/^[ \t]*DNS servers:/, "", line)
                sub(/#.*$/, "", line)
                emit_tokens(nid, line)
                next
            }
            if (mode == "full") {
                if (/^[ \t]*[Ss]earch[ \t]+domains:[ \t]*/) {
                    line = $0
                    sub(/^[ \t]*[Ss]earch[ \t]+domains:[ \t]*/, "", line)
                    emit_doms(nid, line)
                    next
                }
                if (/^[ \t]*Domains:[ \t]*/) {
                    line = $0
                    sub(/^[ \t]*Domains:[ \t]*/, "", line)
                    emit_doms(nid, line)
                    next
                }
                if (/^[ \t]*domains[ \t]*[:=][ \t]*\[/) {
                    emit_doms(nid, extract_bracket($0))
                    next
                }
                if (/^[ \t]*Private DNS mode:[ \t]*/) {
                    line = $0
                    sub(/^[ \t]*Private DNS mode:[ \t]*/, "", line)
                    sub(/[ \t].*$/, "", line)
                    if (line != "") {
                        print "PDNS", nid, line
                    }
                    next
                }
            }
            if (in_srv) {
                line = $0
                sub(/^[ \t]+/, "", line)
                n = split(line, tok, /[ \t]+/)
                if (n >= 2 && tok[1] ~ /^[0-9]+[:)]$/) {
                    cand = tok[2]
                } else if (n >= 1) {
                    cand = tok[1]
                } else {
                    next
                }
                sub(/,$/, "", cand)
                emit_srv(nid, cand)
            }
        }
    ' 2>/dev/null || true
}

_adns_read_dnsresolver_state() {
    local -n _ards_live="${1:?missing live map}"
    local -n _ards_srvs="${2:?missing srvs map}"
    local -n _ards_doms="${3:?missing doms map}"
    local _ards_have_o="${4:?missing have outvar}"
    local _ards_pdns_v="${5:-}"
    _ards_live=()
    _ards_srvs=()
    _ards_doms=()
    if [[ -n "${_ards_pdns_v}" ]]; then
        local -n _ards_pdns="${_ards_pdns_v}"
        # shellcheck disable=SC2034
        _ards_pdns=()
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
            _ards_live["${_ards_nid}"]=1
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
        dumpsys dnsresolver 2>/dev/null |
            _adns_parse_dumpsys_dns full || true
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

_adns_override_phys_dns() {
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
    _adns_read_dnsresolver_state live_nids cur_srvs cur_doms have_ds cur_pdns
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
    _adns_read_dnsresolver_state live_nids cur_srvs cur_doms have_ds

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

_adns_discover_phys_dns() {
    local _dpd_skip_nid="${1:-}"
    local _dpd_eff_v6="${2:-0}"
    local -n _dpd_out="${3:?missing out array}"
    _dpd_out=()

    local _dpd_norm=""
    if command -v dumpsys >/dev/null 2>&1; then
        local -a _dpd_nids=()
        local -A _dpd_nseen=() _dpd_nips=() _dpd_ise=()
        local _dpd_nid="" _dpd_cand="" _dpd_k=""
        while IFS=' ' read -r _dpd_nid _dpd_cand; do
            [[ "${_dpd_nid}" =~ ^[0-9]+$ && -n "${_dpd_cand}" ]] || continue
            if [[ -n "${_dpd_skip_nid}" &&
                "${_dpd_nid}" == "${_dpd_skip_nid}" ]]; then
                continue
            fi
            _dpd_norm=""
            _adns_validate_phys_dns_ip "${_dpd_cand}" "${_dpd_eff_v6}" \
                _dpd_norm || continue
            if [[ -z "${_dpd_nseen[${_dpd_nid}]:-}" ]]; then
                _dpd_nseen["${_dpd_nid}"]=1
                _dpd_nids+=("${_dpd_nid}")
            fi
            _dpd_k="${_dpd_nid}|${_dpd_norm}"
            if [[ -z "${_dpd_ise[${_dpd_k}]:-}" ]]; then
                _dpd_ise["${_dpd_k}"]=1
                _dpd_nips["${_dpd_nid}"]+="${_dpd_norm}"$'\n'
            fi
        done < <(
            dumpsys dnsresolver 2>/dev/null | _adns_parse_dumpsys_dns || true
        )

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

_adns_emit_phys_forward_zone() {
    (($# > 0)) || return 0
    printf '%s\n' \
        'forward-zone:' \
        '    name: "."' \
        '    forward-tls-upstream: no'
    local ip
    for ip in "$@"; do
        printf '    forward-addr: %s@53\n' "${ip}"
    done
}

_adns_compute_fp() {
    local target_if="$1" vpn_mode="$2"
    local has_v6="$3" eff_v6="$4" robert_dns="$5" cur_nid="$6"
    local cfg_dir="$7" peers_f="${8:-}" phys_dns_str="${9:-}"
    local p2p_env_tag="0:" peers_tag="0:" conf_exists=0
    if [[ -r "${cfg_dir}/p2p.env" ]]; then
        p2p_env_tag="1:$(<"${cfg_dir}/p2p.env")"
    fi
    if [[ -n "${peers_f}" && -r "${peers_f}" ]]; then
        peers_tag="1:$(<"${peers_f}")"
    fi
    [[ -r "${GCM_UNBOUND_CONF}" ]] && conf_exists=1
    gcm_fp_hash "${target_if}" "${vpn_mode}" "${has_v6}" "${eff_v6}" \
        "${robert_dns}" "${cur_nid}" "${p2p_env_tag}" "${peers_tag}" \
        "${conf_exists}" "${phys_dns_str}"
}

# Stored dns_apply fingerprint uses two-tier "input_fp:render_fp" format:
# input_fp short-circuits unchanged inputs; render_fp skips Unbound reload
# and dns-set when rendered config, netId, and domain are unchanged.
_adns_read_stored_fp() {
    local _arsf_in_out="${1:?missing in outvar}"
    local _arsf_out_out="${2:?missing out outvar}"
    printf -v "${_arsf_in_out}" '%s' ""
    printf -v "${_arsf_out_out}" '%s' ""
    ((${GCM_FORCE_REFRESH:-0} == 0)) || return 0
    local _arsf_path="" _arsf_raw=""
    _arsf_path="$(gcm_fp_path "dns_apply")"
    [[ -r "${_arsf_path}" ]] || return 0
    _arsf_raw="$(<"${_arsf_path}")"
    _arsf_raw="${_arsf_raw//[$'\n\r ']/}"
    printf -v "${_arsf_in_out}" '%s' "${_arsf_raw%%:*}"
    if [[ "${_arsf_raw}" == *:* ]]; then
        printf -v "${_arsf_out_out}" '%s' "${_arsf_raw#*:}"
    fi
}

_adns_compute_render_fp() {
    local target_if="$1" vpn_mode="$2" has_v6="$3" cur_nid="$4"
    local domain="$5" conf_body="$6"
    gcm_fp_hash "${target_if}" "${vpn_mode}" "${has_v6}" "${cur_nid}" \
        "${GCM_UNBOUND_ADDR}" "${domain}" "${conf_body}"
}

_adns_prepare_context() {
    local _apc_iface="$1" _apc_has_v6="$2" _apc_peers_f="$3"
    local _apc_vmode_o="$4" _apc_tif_o="$5" _apc_ev6_o="$6"
    local _apc_nid_o="$7" _apc_live_o="$8"
    local _apc_mode_o="$9" _apc_dom_o="${10}" _apc_ups_o="${11}"
    local -n _apc_pdns="${12}"
    local _apc_pdns_str_o="${13}"

    local _apc_vmode="full_tunnel" _apc_ev6="${_apc_has_v6}"
    local _apc_tif="${_apc_iface}"
    if ((${WS_INET_ENABLED:-1} == 0)); then
        _apc_vmode="p2p_only"
        _apc_tif="${GCM_IF_P2P}"
        _apc_ev6=0
        android_net_phys_has_v6 && _apc_ev6=1
    fi

    local _apc_nid="" _apc_live=0
    if _apc_nid="$(android_net_read_netid 2>/dev/null)" &&
        android_net_vpn_is_live "${_apc_nid}" "${_apc_tif}"; then
        _apc_live=1
    fi

    local _apc_mode="" _apc_dom="" _apc_ups=""
    dns_effective_policy "${_apc_peers_f}" \
        _apc_mode _apc_dom _apc_ups || return 1

    _apc_pdns=()
    local _apc_pstr=""
    if ((${WS_INET_ENABLED:-1} == 0)); then
        local -a _apc_dv4=() _apc_dv6=()
        if [[ "${_apc_mode}" == "dot" && -n "${_apc_ups}" ]]; then
            dns_upstream_ips _apc_dv4 _apc_dv6 "${_apc_peers_f}" "${_apc_ups}"
        fi
        if [[ "${_apc_mode}" != "dot" ]] ||
            ((${#_apc_dv4[@]} == 0 && _apc_ev6 == 0)) ||
            ((${#_apc_dv4[@]} == 0 && ${#_apc_dv6[@]} == 0)); then
            _adns_discover_phys_dns "${_apc_nid}" "${_apc_ev6}" _apc_pdns
            local _apc_ip=""
            for _apc_ip in "${_apc_pdns[@]}"; do
                _apc_pstr+="${_apc_pstr:+,}${_apc_ip}"
            done
        fi
    fi

    printf -v "${_apc_vmode_o}" '%s' "${_apc_vmode}"
    printf -v "${_apc_tif_o}" '%s' "${_apc_tif}"
    printf -v "${_apc_ev6_o}" '%d' "${_apc_ev6}"
    printf -v "${_apc_nid_o}" '%s' "${_apc_nid}"
    printf -v "${_apc_live_o}" '%d' "${_apc_live}"
    printf -v "${_apc_mode_o}" '%s' "${_apc_mode}"
    printf -v "${_apc_dom_o}" '%s' "${_apc_dom}"
    printf -v "${_apc_ups_o}" '%s' "${_apc_ups}"
    printf -v "${_apc_pdns_str_o}" '%s' "${_apc_pstr}"
}

_adns_render_and_sync_conf() {
    local _ars_mode="$1" _ars_dom="$2" _ars_ups="$3" _ars_ev6="$4"
    local _ars_rdns="$5" _ars_cfg="$6" _ars_peers="$7"
    local -n _ars_pdns="${8}"
    local _ars_body_o="$9" _ars_chg_o="${10}" _ars_rst_o="${11}"

    local _ars_ca="" _ars_pidf="" _ars_prev6="" _ars_next6="no" _ars_rst=0
    _ars_ca="$(gcm_ca_bundle)"
    _ars_pidf="$(android_unbound_pidfile)"
    ((_ars_ev6 == 1)) && _ars_next6="yes"
    _ars_prev6="$(_adns_conf_do_ip6 "${GCM_UNBOUND_CONF}")"
    if [[ -n "${_ars_prev6}" && "${_ars_prev6}" != "${_ars_next6}" ]]; then
        _ars_rst=1
    fi

    local _ars_body="" _ars_chg=0
    _ars_body="$(
        unbound_render_conf "${_ars_mode}" "${_ars_dom}" "${_ars_ups}" \
            "${_ars_ev6}" "${_ars_rdns}" "${_ars_cfg}" "${_ars_peers}" \
            "${_ars_pidf}" "${_ars_ca}"
    )" || return 1
    if ((${WS_INET_ENABLED:-1} == 0 && ${#_ars_pdns[@]} > 0)) &&
        [[ "${_ars_body}" != *"forward-zone:"* ]]; then
        _ars_body+=$'\n'"$(_adns_emit_phys_forward_zone "${_ars_pdns[@]}")"
    fi
    if [[ "${_ars_body}" == *"forward-tls-upstream: yes"* &&
        -z "${_ars_ca}" ]]; then
        log_error "DoT upstreams require a readable CA bundle" \
            "(set GCM_CA_BUNDLE or place it at" \
            "$(gcm_mod_dir)/etc/ssl/certs/ca-certificates.crt)."
        return 1
    fi
    unbound_sync_conf_file "${_ars_body}" _ars_chg || return 1
    if ((_ars_chg == 1)); then
        gcm_fp_clear dns_apply
    fi

    printf -v "${_ars_body_o}" '%s' "${_ars_body}"
    printf -v "${_ars_chg_o}" '%d' "${_ars_chg}"
    printf -v "${_ars_rst_o}" '%d' "${_ars_rst}"
}

_adns_apply_netd_vpn() {
    local _anv_live="$1" _anv_was_run="$2" _anv_tif="$3"
    local _anv_vmode="$4" _anv_has_v6="$5" _anv_dom="$6"
    local _anv_nid_var="$7"
    local _anv_nid="${!_anv_nid_var}"
    local _anv_rv6=0
    [[ "${_anv_vmode}" == "full_tunnel" && "${_anv_has_v6}" == "1" ]] &&
        _anv_rv6=1

    if ((_anv_live == 1)); then
        android_dns_set "${_anv_nid}" "${GCM_UNBOUND_ADDR}" "${_anv_dom}" ||
            return 1
        return 0
    fi

    # On cold-start VPN setup failure, stop Unbound only if we started it
    # (was_running == 0); preserve a pre-existing running instance.
    if ! android_net_create_vpn "${_anv_tif}" _anv_nid; then
        ((_anv_was_run == 0)) && android_unbound_stop
        return 1
    fi
    if ! android_dns_set "${_anv_nid}" "${GCM_UNBOUND_ADDR}" "${_anv_dom}"; then
        android_net_destroy_vpn
        ((_anv_was_run == 0)) && android_unbound_stop
        return 1
    fi
    if ! android_net_add_routes_and_users "${_anv_nid}" "${_anv_tif}" \
        "${_anv_rv6}" "${_anv_vmode}"; then
        android_net_destroy_vpn
        ((_anv_was_run == 0)) && android_unbound_stop
        return 1
    fi
    printf -v "${_anv_nid_var}" '%s' "${_anv_nid}"
}

android_dns_apply() {
    local iface="${1:?missing iface}"
    local robert_dns="${2:-${GCM_ROBERT_DNS_DEFAULT}}"
    local has_v6="${3:-0}"
    local peers_f="${4:-}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would configure Android DNS on ${iface}"
        return 0
    fi

    local cfg_dir="${GCM_CONFIG_DIR:-$(gcm_default_config_dir)}"
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    create_directory "${run_dir}" || return 1

    if ((${WS_INET_ENABLED:-1} == 0)); then
        android_dns_restore_phys || true
    fi

    local vpn_mode="" target_if="" eff_v6=0 cur_nid="" is_live=0
    local mode="" domain="" upstreams="" phys_dns_str=""
    # shellcheck disable=SC2034
    local -a phys_dns=()
    _adns_prepare_context "${iface}" "${has_v6}" "${peers_f}" \
        vpn_mode target_if eff_v6 cur_nid is_live \
        mode domain upstreams phys_dns phys_dns_str || return 1

    local stored_in_fp="" stored_out_fp="" was_running=0 input_fp=""
    _adns_read_stored_fp stored_in_fp stored_out_fp
    android_unbound_is_running && was_running=1
    input_fp="$(_adns_compute_fp "${target_if}" "${vpn_mode}" \
        "${has_v6}" "${eff_v6}" "${robert_dns}" "${cur_nid}" "${cfg_dir}" \
        "${peers_f}" "${phys_dns_str}")" || return 1
    if ((is_live == 1 && was_running == 1 && ${GCM_FORCE_REFRESH:-0} == 0)) &&
        [[ -n "${stored_in_fp}" && "${stored_in_fp}" == "${input_fp}" ]]; then
        if [[ "${vpn_mode}" == "full_tunnel" ]]; then
            _adns_override_phys_dns "${cur_nid}" "${domain}" || true
        fi
        log_debug "Android DNS fingerprint unchanged; skipping dns apply."
        return 0
    fi

    local conf_body="" changed=0 need_restart=0
    _adns_render_and_sync_conf "${mode}" "${domain}" "${upstreams}" \
        "${eff_v6}" "${robert_dns}" "${cfg_dir}" "${peers_f}" \
        phys_dns conf_body changed need_restart || return 1

    local render_fp=""
    if ((is_live == 1)); then
        render_fp="$(_adns_compute_render_fp "${target_if}" "${vpn_mode}" \
            "${has_v6}" "${cur_nid}" "${domain}" "${conf_body}")" || return 1
        # Second-tier render_fp match: inputs changed (e.g. roaming) but
        # rendered config, netId, and domain did not, so refresh the stored
        # input_fp:render_fp pair without reloading Unbound or calling dns-set.
        if ((was_running == 1 && changed == 0 && need_restart == 0)) &&
            ((${GCM_FORCE_REFRESH:-0} == 0)) &&
            [[ -n "${stored_out_fp}" &&
                "${stored_out_fp}" == "${render_fp}" ]]; then
            if [[ "${vpn_mode}" == "full_tunnel" ]]; then
                _adns_override_phys_dns "${cur_nid}" "${domain}" || true
            fi
            gcm_fp_write "dns_apply" "${input_fp}:${render_fp}" || return 1
            log_debug "Android DNS rendered config unchanged;" \
                "skipping reload and dns-set."
            return 0
        fi
    fi

    gcm_fp_clear dns_apply
    _adns_unbound_start_or_reload "${changed}" "${need_restart}" || return 1
    _adns_apply_netd_vpn "${is_live}" "${was_running}" "${target_if}" \
        "${vpn_mode}" "${has_v6}" "${domain}" cur_nid || return 1
    if [[ "${vpn_mode}" == "full_tunnel" ]]; then
        _adns_override_phys_dns "${cur_nid}" "${domain}" || true
    fi

    if ((is_live == 0)); then
        input_fp="$(_adns_compute_fp "${target_if}" "${vpn_mode}" \
            "${has_v6}" "${eff_v6}" "${robert_dns}" "${cur_nid}" "${cfg_dir}" \
            "${peers_f}" "${phys_dns_str}")" || return 1
        render_fp="$(_adns_compute_render_fp "${target_if}" "${vpn_mode}" \
            "${has_v6}" "${cur_nid}" "${domain}" "${conf_body}")" || return 1
    elif ((changed == 1)); then
        input_fp="$(_adns_compute_fp "${target_if}" "${vpn_mode}" \
            "${has_v6}" "${eff_v6}" "${robert_dns}" "${cur_nid}" "${cfg_dir}" \
            "${peers_f}" "${phys_dns_str}")" || return 1
    fi
    gcm_fp_write "dns_apply" "${input_fp}:${render_fp}" || return 1
}

android_dns_revert() {
    ((GCM_DRY_RUN == 1)) && return 0
    android_dns_restore_phys || true
    android_net_destroy_vpn
    android_unbound_stop
    gcm_fp_clear dns_apply
}
