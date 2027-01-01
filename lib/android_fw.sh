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
if [[ -z "${_GCM_ANDROID_FW_RULES_LOADED:-}" ]]; then
    # shellcheck source=../lib/android_fw_rules.sh
    source "${GCM_LIB_DIR}/android_fw_rules.sh"
fi
if [[ -z "${_GCM_UNBOUND_DNS_LOADED:-}" ]]; then
    # shellcheck source=../lib/unbound_dns.sh
    source "${GCM_LIB_DIR}/unbound_dns.sh"
fi
if [[ -z "${_GCM_ANDROID_NET_DISCOVER_LOADED:-}" ]]; then
    # shellcheck source=../lib/android_net_discover.sh
    source "${GCM_LIB_DIR}/android_net_discover.sh"
fi

readonly -a _AFW_FILTER_CHAINS=(
    gcm_input
    gcm_output
    gcm_forward
    gcm_dns_guard
    gcm_ims_in
    gcm_ims_out
    gcm_fcm_out
    gcm_api_ips
    gcm_api_ips_p2p
    gcm_excludes_in
    gcm_excludes_out
)
readonly -a _AFW_MANGLE_CHAINS=(
    gcm_mangle_pre
    gcm_mangle_fwd
    gcm_mangle_out
)
readonly -a _AFW_HOOK_SPECS=(
    "mangle:PREROUTING:gcm_mangle_pre"
    "mangle:FORWARD:gcm_mangle_fwd"
    "mangle:OUTPUT:gcm_mangle_out"
    "filter:INPUT:gcm_input"
    "filter:OUTPUT:gcm_output"
    "filter:FORWARD:gcm_forward"
)

readonly _AFW_AWK_MATCH_BOOT_DNS='
    function match_boot_dns(line,    i, n, f, proto, dport, key) {
        if (line !~ /-m owner --uid-owner 0([ \t]|$)/ ||
            line !~ /-j ACCEPT([ \t]*$)/ ||
            line ~ /[ \t]-[odis][ \t]/ || line ~ /[ \t]![ \t]/) {
            return
        }
        n = split(line, f, /[ \t]+/)
        proto = ""; dport = ""
        for (i = 3; i < n; i++) {
            if (f[i] == "-p") proto = f[i + 1]
            else if (f[i] == "--dport") dport = f[i + 1]
        }
        key = proto ":" dport
        if (proto != "" && dport != "" && (key in want_bd)) bd[key] = 1
    }
'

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

_afw_delete_hook_jumps() {
    local ipt="${1:?missing ipt}"
    local table="${2:?missing table}"
    local hook="${3:?missing hook}"
    local chain="${4:?missing chain}"
    local d_tries=0
    while ((d_tries < 64)) &&
        _afw_ipt "${ipt}" -t "${table}" -D "${hook}" -j "${chain}" \
            >/dev/null 2>&1; do
        d_tries=$((d_tries + 1))
    done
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
    _afw_delete_hook_jumps "${ipt}" "${table}" "${hook}" "${chain}"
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
        [[ -n "${part}" ]] && buf+="${part}"$'\n'
    done
    if ((failed == 1)); then
        buf=""
        if ! buf="$("${save_bin}" 2>/dev/null)"; then
            return 1
        fi
        [[ -n "${buf}" ]] && buf+=$'\n'
    fi
    [[ -n "${buf}" ]] && printf '%s' "${buf}"
}

# Deduplicate *table sections via seen_tbl[t] so a partial per-table -t dump
# followed by a full iptables-save fallback never parses a table twice.
_afw_awk_parse_save() {
    local tables="${1:?missing tables}"
    local boot_tuples="${2:-}"
    if [[ -z "${boot_tuples}" ]]; then
        local t=""
        for t in "${_AFW_BOOT_DNS_TUPLES[@]}"; do
            boot_tuples+="${boot_tuples:+ }${t}"
        done
    fi
    awk -v tables="${tables}" -v boot_tuples="${boot_tuples}" \
        "${_AFW_AWK_MATCH_BOOT_DNS}"'
        BEGIN {
            n = split(tables, req_arr, /[ \t]+/)
            for (i = 1; i <= n; i++) {
                if (req_arr[i] != "") want_tbl[req_arr[i]] = 1
            }
            nb = split(boot_tuples, bd_arr, /[ \t]+/)
            for (i = 1; i <= nb; i++) {
                if (bd_arr[i] != "") want_bd[bd_arr[i]] = 1
            }
            lines = 0; tbl = ""; in_tbl = 0; skip = 0; committed = 0; bad = 0
        }
        {
            lines++
            sub(/\r$/, "")
            if (/^\*/) {
                if (in_tbl) { bad = 1; exit 1 }
                t = substr($0, 2)
                in_tbl = 1
                if (!(t in want_tbl) || seen_tbl[t]) {
                    tbl = ""; skip = 1
                } else {
                    tbl = t; skip = 0
                }
                next
            }
            if ($0 == "COMMIT") {
                if (!in_tbl) { bad = 1; exit 1 }
                if (tbl != "") { seen_tbl[tbl] = 1; committed++ }
                in_tbl = 0; tbl = ""; skip = 0
                next
            }
            if (skip || tbl == "") next
            if (/^:gcm_/) {
                c = $1; sub(/^:/, "", c)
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
                if ($3 == "-j" && $4 != "") jcnt[hk ":" $4]++
                next
            }
            if (tbl == "filter" && $1 == "-A" && $2 == "gcm_output") {
                match_boot_dns($0)
            }
        }
        END {
            if (bad || lines == 0 || in_tbl || committed == 0) exit 1
            for (k in jcnt) printf "JC\t%s\t%d\n", k, jcnt[k]
            for (k in bd) printf "BD\t%s\n", k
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
        CH) _apf_has_ch["${_apf_k}"]=1 ;;
        FR) [[ -n "${_apf_first_var}" ]] &&
            _apf_first["${_apf_k}"]="${_apf_v}" ;;
        JC) [[ -n "${_apf_jcnt_var}" ]] &&
            _apf_jcnt["${_apf_k}"]="${_apf_v}" ;;
        BD) [[ -n "${_apf_bd_var}" ]] && _apf_bd["${_apf_k}"]=1 ;;
        OK) _apf_ok=1 ;;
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
                [[ -n "${has_ch["${ck}"]:-}" ]] || continue
                if ((${jump_cnt["${jk}"]:-0} != 1)) ||
                    [[ "${first_r["${hk}"]:-}" != "-A ${hook} -j ${ch}" ]]; then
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

android_fw_resolve_fcm_uid() {
    [[ "${ANDROID_FCM_BYPASS:-1}" == "1" ]] || return 0
    local pkg="com.google.android.gms"
    local plist="${GCM_ANDROID_PACKAGES_LIST:-/data/system/packages.list}"
    local uid="" name="" p_uid="" _rest=""
    if [[ -r "${plist}" && -s "${plist}" ]]; then
        if command -v awk >/dev/null 2>&1; then
            uid="$(
                awk -v p="${pkg}" \
                    '$1 == p && $2 ~ /^[0-9]+$/ { print $2; exit }' \
                    "${plist}" 2>/dev/null || true
            )"
        else
            while IFS=' ' read -r name p_uid _rest; do
                if [[ "${name}" == "${pkg}" && "${p_uid}" =~ ^[0-9]+$ ]]; then
                    uid="${p_uid}"
                    break
                fi
            done <"${plist}"
        fi
    elif command -v pm >/dev/null 2>&1; then
        # Guarded by elif so non-empty packages.list without GMS (e.g.
        # de-Googled ROMs) skips slow Binder pm fallback calls.
        local pm_out=""
        local pm_re='package:com\.google\.android\.gms[[:space:]]+uid:([0-9]+)'
        pm_out="$(pm list packages -U --user 0 "${pkg}" 2>/dev/null || true)"
        [[ -n "${pm_out}" ]] ||
            pm_out="$(pm list packages -U "${pkg}" 2>/dev/null || true)"
        if [[ "${pm_out}" =~ ${pm_re} ]]; then
            uid="${BASH_REMATCH[1]}"
        fi
    fi
    # Enforce Android FIRST_APPLICATION_UID (10000) so root and system UIDs
    # can never inherit the FCM TCP 5228:5230 kill-switch bypass.
    if [[ "${uid}" =~ ^[0-9]+$ ]] && ((10#${uid} >= 10000)); then
        printf '%s\n' "${uid}"
        return 0
    fi
    log_debug "ANDROID_FCM_BYPASS=1 but ${pkg} UID not found; failing closed."
    return 0
}

_afw_apply_mangle_with_fallback() {
    local ws_v4="${1:-}" ws_v6="${2:-}" wg_p2p_v4="${3:-}" fcm_uid="${4:-}"
    local fam="" rest_bin="" body="" err="" err_lc=""
    for fam in v4 v6; do
        if [[ "${fam}" == "v4" ]]; then
            rest_bin="iptables-restore"
        else
            rest_bin="ip6tables-restore"
        fi
        body="$(android_fw_emit_mangle "${fam}" "${ws_v4}" "${ws_v6}" \
            "${wg_p2p_v4}" 1 "${fcm_uid}")"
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
            body="$(android_fw_emit_mangle "${fam}" "${ws_v4}" "${ws_v6}" \
                "${wg_p2p_v4}" 0 "${fcm_uid}")"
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

_afw_chain_ready() {
    local table="${1:?missing table}"
    local chain="${2:?missing chain}"
    ((GCM_DRY_RUN == 1)) && return 1
    _afw_ipt iptables -t "${table}" -L "${chain}" -n >/dev/null 2>&1
}

_afw_sync_fingerprinted() {
    local fp_name="${1:?missing fp_name}"
    local table="${2:-}"
    local chain="${3:-}"
    local skip_hooks="${4:?missing skip_hooks}"
    local fp="${5:?missing fp}"
    local apply_fn="${6:?missing apply_fn}"
    shift 6

    ((GCM_DRY_RUN == 1)) && return 0
    if [[ -n "${table}" && -n "${chain}" ]]; then
        _afw_ipt iptables -t "${table}" -L "${chain}" -n >/dev/null 2>&1 ||
            return 0
    fi
    if gcm_fp_matches "${fp_name}" "${fp}"; then
        ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
        log_debug "${fp_name} fingerprint unchanged; skipping flush."
        return 0
    fi

    gcm_fp_clear "${fp_name}"
    "${apply_fn}" "$@" || return 1
    ((skip_hooks == 1)) || android_fw_ensure_hooks || return 1
    gcm_fp_write "${fp_name}" "${fp}"
}

_afw_restore_filter_pair() {
    local v4_body="${1:?missing v4 body}"
    local v6_body="${2:?missing v6 body}"
    printf '*filter\n%s\nCOMMIT\n' "${v4_body}" |
        _afw_ipt_restore iptables-restore || return 1
    printf '*filter\n%s\nCOMMIT\n' "${v6_body}" |
        _afw_ipt_restore ip6tables-restore || return 1
}

_afw_restore_ims() {
    local ims_var="${1:?missing ims var}"
    local v4_body="" v6_body=""
    v4_body="$(android_fw_emit_ims_chains v4 "${ims_var}")"
    v6_body="$(android_fw_emit_ims_chains v6 "${ims_var}")"
    _afw_restore_filter_pair "${v4_body}" "${v6_body}"
}

_afw_restore_fcm_out() {
    local fcm_uid="${1:-}"
    local body=""
    body="$(android_fw_emit_fcm_out_chain "${fcm_uid}")"
    _afw_restore_filter_pair "${body}" "${body}"
}

_afw_apply_mangle_and_fcm() {
    local ws_v4="${1:-}" ws_v6="${2:-}" wg_p2p_v4="${3:-}" fcm_uid="${4:-}"
    if [[ -n "${fcm_uid}" ]]; then
        # Update filter allow chain before marking in mangle to avoid drops.
        _afw_restore_fcm_out "${fcm_uid}" || return 1
        _afw_apply_mangle_with_fallback "${ws_v4}" "${ws_v6}" \
            "${wg_p2p_v4}" "${fcm_uid}" || return 1
    else
        # Stop marking in mangle before flushing filter allow chain.
        _afw_apply_mangle_with_fallback "${ws_v4}" "${ws_v6}" \
            "${wg_p2p_v4}" "" || return 1
        _afw_restore_fcm_out "" || return 1
    fi
}

_afw_restore_dns_guard() {
    local dns_mode="$1" has_v6="$2" d4_count="$3" d6_count="$4"
    shift 4
    local -a dns4=("${@:1:d4_count}")
    shift "${d4_count}"
    local -a dns6=("${@:1:d6_count}")
    local v4_body="" v6_body=""
    v4_body="$(android_fw_emit_dns_guard_v4 "${dns_mode}" "${has_v6}" \
        "${d6_count}" "${dns4[@]}")"
    v6_body="$(android_fw_emit_dns_guard_v6 "${dns_mode}" "${has_v6}" \
        "${dns6[@]}")"
    _afw_restore_filter_pair "${v4_body}" "${v6_body}"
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
    local fcm_uid=""
    fcm_uid="$(android_fw_resolve_fcm_uid)"

    gcm_fp_clear dns_guard wg_raw_pre ims_fw
    _afw_apply_mangle_with_fallback "${ws_inet_v4}" "${ws_inet_v6}" \
        "${wg_p2p_v4}" "${fcm_uid}" || return 1

    android_fw_emit_filter_v4 "${dns_mode}" "${has_v6}" "${#dns6[@]}" \
        "${api_port}" ims_nets "${#dns4[@]}" "${#api_ips[@]}" "${fcm_uid}" \
        "${dns4[@]}" "${api_ips[@]}" |
        _afw_ipt_restore iptables-restore || return 1

    android_fw_emit_filter_v6 "${dns_mode}" "${has_v6}" ims_nets \
        "${fcm_uid}" "${dns6[@]}" |
        _afw_ipt_restore ip6tables-restore || return 1

    android_fw_ensure_hooks || return 1
}

android_fw_sync_ims() {
    local skip_hooks="${1:-0}"
    _afw_chain_ready filter gcm_ims_out || return 0

    local -a ims_nets=()
    android_net_ims_networks ims_nets

    local fp=""
    fp="$(gcm_fp_hash "${ims_nets[*]}")"
    _afw_sync_fingerprinted "ims_fw" "" "" "${skip_hooks}" "${fp}" \
        _afw_restore_ims ims_nets
}

android_fw_sync_dns_guard() {
    local has_v6="${1:-0}"
    local skip_hooks="${2:-0}"
    _afw_chain_ready filter gcm_dns_guard || return 0

    local -a dns4=() dns6=()
    local dns_mode=""
    _afw_effective_dns_policy dns_mode dns4 dns6

    local d4_str="" d6_str="" fp=""
    d4_str="${dns4[*]}"
    d6_str="${dns6[*]}"
    fp="$(gcm_fp_hash "${has_v6}" "${dns_mode}" "${d4_str}" "${d6_str}")"
    _afw_sync_fingerprinted "dns_guard" "" "" "${skip_hooks}" "${fp}" \
        _afw_restore_dns_guard "${dns_mode}" "${has_v6}" \
        "${#dns4[@]}" "${#dns6[@]}" "${dns4[@]}" "${dns6[@]}"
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

    local fcm_uid="" fp=""
    fcm_uid="$(android_fw_resolve_fcm_uid)"
    fp="$(gcm_fp_hash "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" \
        "${ANDROID_FCM_BYPASS:-1}" "${fcm_uid}")"
    _afw_sync_fingerprinted "wg_raw_pre" "mangle" "gcm_mangle_pre" \
        "${skip_hooks}" "${fp}" _afw_apply_mangle_and_fcm \
        "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" "${fcm_uid}"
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
    local ipt="" has_dg=0 has_out=0 need_any=0 batch=""
    local k_dg="filter:gcm_dns_guard" k_out="filter:gcm_output"
    local tup="" proto="" port="" i=0
    local -A has_ch=() boot_dns=() need_bd=()
    for ipt in iptables ip6tables; do
        has_dg=0
        has_out=0
        need_any=0
        need_bd=()
        if _afw_probe_family_state "${ipt}" "filter" has_ch "" "" boot_dns; then
            [[ -n "${has_ch["${k_dg}"]:-}" ]] && has_dg=1
            [[ -n "${has_ch["${k_out}"]:-}" ]] && has_out=1
            if ((has_out == 1)); then
                for tup in "${_AFW_BOOT_DNS_TUPLES[@]}"; do
                    if [[ -z "${boot_dns["${tup}"]:-}" ]]; then
                        need_bd["${tup}"]=1
                        need_any=1
                    fi
                done
            fi
        else
            _afw_ipt "${ipt}" -t filter -L gcm_dns_guard -n \
                >/dev/null 2>&1 && has_dg=1
            if _afw_ipt "${ipt}" -t filter -L gcm_output -n \
                >/dev/null 2>&1; then
                has_out=1
                for tup in "${_AFW_BOOT_DNS_TUPLES[@]}"; do
                    IFS=':' read -r proto port <<<"${tup}"
                    if ! _afw_has_boot_dns_rule "${ipt}" \
                        "${proto}" "${port}"; then
                        need_bd["${tup}"]=1
                        need_any=1
                    fi
                done
            fi
        fi
        ((has_dg == 1 || need_any == 1)) || continue
        batch="*filter"$'\n'
        if ((has_dg == 1)); then
            batch+="$(android_fw_emit_boot_dns_guard)"$'\n'
        fi
        # Emit -I gcm_output 1 in reverse tuple order (tcp:853, tcp:53, udp:53)
        # so the resulting head order in gcm_output is udp:53, tcp:53, tcp:853.
        for ((i = ${#_AFW_BOOT_DNS_TUPLES[@]} - 1; i >= 0; i--)); do
            tup="${_AFW_BOOT_DNS_TUPLES[i]}"
            [[ -n "${need_bd["${tup}"]:-}" ]] || continue
            IFS=':' read -r proto port <<<"${tup}"
            batch+="$(android_fw_emit_boot_dns_output_rule \
                "${proto}" "${port}")"$'\n'
        done
        batch+="COMMIT"$'\n'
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
    local ch="" op=""
    for op in -F -X; do
        for ch in "${_AFW_FILTER_CHAINS[@]}"; do
            _afw_ipt "${ipt}" -t filter "${op}" "${ch}" >/dev/null 2>&1 || true
        done
    done
    for op in -F -X; do
        for ch in "${_AFW_MANGLE_CHAINS[@]}"; do
            _afw_ipt "${ipt}" -t mangle "${op}" "${ch}" >/dev/null 2>&1 || true
        done
    done
}

android_fw_teardown() {
    ((GCM_DRY_RUN == 1)) && return 0
    local ipt="" rest_bin="" spec="" tbl="" hook="" ch=""
    for ipt in iptables ip6tables; do
        rest_bin="${ipt}-restore"
        local -A has_ch=() jump_cnt=()
        if _afw_probe_family_state "${ipt}" "mangle filter" \
            has_ch "" jump_cnt ""; then
            for spec in "${_AFW_HOOK_SPECS[@]}"; do
                IFS=':' read -r tbl hook ch <<<"${spec}"
                local jk="${tbl}:${hook}:${ch}"
                ((${jump_cnt["${jk}"]:-0} > 0)) || continue
                _afw_delete_hook_jumps "${ipt}" "${tbl}" "${hook}" "${ch}"
            done
            local batch="" m_lines="" f_lines="" m_del="" f_del="" ck=""
            for ch in "${_AFW_MANGLE_CHAINS[@]}"; do
                ck="mangle:${ch}"
                if [[ -n "${has_ch["${ck}"]:-}" ]]; then
                    m_lines+=":${ch} - [0:0]"$'\n'
                    m_del+="-X ${ch}"$'\n'
                fi
            done
            for ch in "${_AFW_FILTER_CHAINS[@]}"; do
                ck="filter:${ch}"
                if [[ -n "${has_ch["${ck}"]:-}" ]]; then
                    f_lines+=":${ch} - [0:0]"$'\n'
                    f_del+="-X ${ch}"$'\n'
                fi
            done
            [[ -n "${m_lines}" ]] &&
                batch+="*mangle"$'\n'"${m_lines}${m_del}COMMIT"$'\n'
            [[ -n "${f_lines}" ]] &&
                batch+="*filter"$'\n'"${f_lines}${f_del}COMMIT"$'\n'
            if [[ -n "${batch}" ]] &&
                ! _afw_ipt_restore "${rest_bin}" <<<"${batch}" \
                    >/dev/null 2>&1; then
                _afw_teardown_chains_fallback "${ipt}"
            fi
        else
            for spec in "${_AFW_HOOK_SPECS[@]}"; do
                IFS=':' read -r tbl hook ch <<<"${spec}"
                _afw_delete_hook_jumps "${ipt}" "${tbl}" "${hook}" "${ch}"
            done
            _afw_teardown_chains_fallback "${ipt}"
        fi
    done
    gcm_fp_clear dns_guard wg_raw_pre ims_fw
}
