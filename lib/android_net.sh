# shellcheck shell=bash
# Android ndc VPN lifecycle, netId allocation, and policy routing rules.

[[ -n "${_GCM_ANDROID_NET_LOADED:-}" ]] && return 0
readonly _GCM_ANDROID_NET_LOADED=1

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
if [[ -z "${_GCM_ANDROID_NET_DISCOVER_LOADED:-}" ]]; then
    # shellcheck source=../lib/android_net_discover.sh
    source "${GCM_LIB_DIR}/android_net_discover.sh"
fi

_GCM_ANDROID_SDK_CACHE=""
_GCM_ANDROID_LAST_NDC_CODE=""
_GCM_ANDROID_LAST_NDC_OUT=""

_anet_netid_file() {
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    printf '%s/android_netid\n' "${run_dir}"
}

_anet_captive_state_file() {
    local state_dir="${GCM_STATE_DIR:-$(gcm_default_state_dir)}"
    printf '%s/android_captive_portal_mode\n' "${state_dir}"
}

_anet_captive_run_mark() {
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    printf '%s/captive_portal_applied\n' "${run_dir}"
}

_anet_fcm_unsupported_file() {
    local fam="${1:?missing family (-4|-6)}"
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    local suffix="v6"
    [[ "${fam}" == "-4" ]] && suffix="v4"
    printf '%s/android_fcm_unsupported_%s\n' "${run_dir}" "${suffix}"
}

_anet_fcm_unsupported_clear() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    force_remove \
        "$(_anet_fcm_unsupported_file -4)" \
        "$(_anet_fcm_unsupported_file -6)"
}

android_net_captive_portal_apply() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    command -v settings >/dev/null 2>&1 || return 0

    local state_file="" run_mark="" state_dir="" run_dir="" cur=""
    state_file="$(_anet_captive_state_file)"
    run_mark="$(_anet_captive_run_mark)"
    [[ -f "${run_mark}" && -f "${state_file}" ]] && return 0

    if [[ ! -f "${state_file}" ]]; then
        cur="$(settings get global captive_portal_mode 2>/dev/null || true)"
        cur="${cur//$'\r'/}"
        cur="${cur//$'\n'/}"
        cur="${cur//$'\t'/}"
        cur="${cur// /}"
        [[ "${cur}" == "0" ]] && return 0
        if [[ "${cur}" != "null" && ! "${cur}" =~ ^[0-9]+$ ]]; then
            log_warn "Unexpected captive_portal_mode; leaving unchanged"
            return 0
        fi
        state_dir="${state_file%/*}"
        create_directory "${state_dir}" || return 0
        write_file_atomic "${state_file}" "0600" "${cur}"$'\n' || return 0
    fi

    if settings put global captive_portal_mode 0 >/dev/null 2>&1; then
        run_dir="${run_mark%/*}"
        create_directory "${run_dir}" || return 0
        write_file_atomic "${run_mark}" "0600" $'1\n' || true
    else
        log_warn "Failed to set captive_portal_mode=0"
    fi
}

android_net_captive_portal_restore() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0

    local state_file="" run_mark="" saved=""
    run_mark="$(_anet_captive_run_mark)"
    force_remove "${run_mark}"

    state_file="$(_anet_captive_state_file)"
    [[ -r "${state_file}" ]] || return 0
    command -v settings >/dev/null 2>&1 || return 0

    saved="$(<"${state_file}")"
    saved="${saved//$'\r'/}"
    saved="${saved//$'\n'/}"
    saved="${saved//$'\t'/}"
    saved="${saved// /}"

    if [[ "${saved}" == "null" ]]; then
        if settings delete global captive_portal_mode >/dev/null 2>&1; then
            force_remove "${state_file}"
        else
            log_warn "Failed to delete captive_portal_mode during restore"
        fi
    elif [[ "${saved}" =~ ^[0-9]+$ ]]; then
        if settings put global captive_portal_mode "${saved}" \
            >/dev/null 2>&1; then
            force_remove "${state_file}"
        else
            log_warn "Failed to restore captive_portal_mode=${saved}"
        fi
    else
        log_warn "Invalid saved captive_portal_mode; discarding"
        force_remove "${state_file}"
    fi
}

android_ndc() {
    local out="" summary="" rc=0 code=""
    _GCM_ANDROID_LAST_NDC_CODE=""
    _GCM_ANDROID_LAST_NDC_OUT=""
    log_debug "ndc $*"
    out="$(ndc "$@" 2>&1)" || rc=$?
    summary="${out//$'\r'/ }"
    summary="${summary//$'\n'/ }"
    trim_ws "${summary}" summary
    _GCM_ANDROID_LAST_NDC_OUT="${summary}"
    local first_line="${out%%$'\n'*}"
    if [[ "${first_line}" =~ ^([0-9]{3})([[:space:]]|$) ]]; then
        code="${BASH_REMATCH[1]}"
        _GCM_ANDROID_LAST_NDC_CODE="${code}"
        if ((10#${code} >= 400 && 10#${code} <= 599)); then
            log_debug "ndc $* failed (${code}): ${out}"
            return 1
        fi
        return 0
    fi
    if ((rc != 0)); then
        log_debug "ndc $* exited ${rc}: ${out}"
        return "${rc}"
    fi
    return 0
}

android_net_sdk_version() {
    if [[ -n "${GCM_ANDROID_SDK:-}" ]]; then
        [[ "${GCM_ANDROID_SDK}" =~ ^[0-9]+$ ]] ||
            die "Invalid GCM_ANDROID_SDK '${GCM_ANDROID_SDK}'."
        printf '%d\n' "$((10#${GCM_ANDROID_SDK}))"
        return 0
    fi
    if [[ -n "${_GCM_ANDROID_SDK_CACHE}" ]]; then
        printf '%s\n' "${_GCM_ANDROID_SDK_CACHE}"
        return 0
    fi
    local sdk=""
    if command -v getprop >/dev/null 2>&1; then
        sdk="$(getprop ro.build.version.sdk 2>/dev/null || true)"
        sdk="${sdk//[$'\r\n\t ']/}"
    fi
    if [[ ! "${sdk}" =~ ^[0-9]+$ ]]; then
        die "Unable to determine Android SDK version from" \
            "getprop ro.build.version.sdk ('${sdk}')."
    fi
    _GCM_ANDROID_SDK_CACHE="$((10#${sdk}))"
    printf '%s\n' "${_GCM_ANDROID_SDK_CACHE}"
}

android_net_read_netid() {
    local nid_file nid=""
    nid_file="$(_anet_netid_file)"
    [[ -r "${nid_file}" ]] || return 1
    IFS= read -r nid <"${nid_file}" || true
    nid="${nid//[$'\r\n\t ']/}"
    if [[ "${nid}" =~ ^[0-9]+$ ]] &&
        ((10#${nid} >= 100 && 10#${nid} <= 65535)); then
        printf '%d\n' "$((10#${nid}))"
        return 0
    fi
    return 1
}

android_net_iface_lookup_regex() {
    local -A _anl_rt=() _anl_seen=()
    local -a _anl_toks=()
    local _anl_if _anl_ifidx _anl_t
    android_net_load_rt_tables _anl_rt
    for _anl_if in "$@"; do
        [[ -n "${_anl_if}" ]] || continue
        for _anl_t in "${_anl_if}" "${_anl_rt[${_anl_if}]:-}"; do
            if [[ -n "${_anl_t}" && -z "${_anl_seen[${_anl_t}]:-}" ]]; then
                _anl_seen["${_anl_t}"]=1
                _anl_toks+=("${_anl_t}")
            fi
        done
        if [[ -r "/sys/class/net/${_anl_if}/ifindex" ]]; then
            IFS= read -r _anl_ifidx <"/sys/class/net/${_anl_if}/ifindex" ||
                true
            _anl_ifidx="${_anl_ifidx//[$'\r\n\t ']/}"
            if [[ "${_anl_ifidx}" =~ ^[0-9]+$ ]]; then
                _anl_t="$((1000 + 10#${_anl_ifidx}))"
                if [[ -z "${_anl_seen[${_anl_t}]:-}" ]]; then
                    _anl_seen["${_anl_t}"]=1
                    _anl_toks+=("${_anl_t}")
                fi
            fi
        fi
    done
    local IFS='|'
    printf '(%s)\n' "${_anl_toks[*]}"
}

android_net_vpn_rule_regex() {
    local lookup_re=""
    if (($# > 0)); then
        lookup_re="$(android_net_iface_lookup_regex "$@")"
    else
        lookup_re="$(
            android_net_iface_lookup_regex "${GCM_IF_INET}" "${GCM_IF_P2P}"
        )"
    fi
    local re="fwmark[[:space:]]+(0x[0-9a-fA-F]+)/"
    re+="(0x[0-9a-fA-F]*ffff)[[:space:]](.*[[:space:]])?"
    re+="lookup[[:space:]]+${lookup_re}([[:space:]]|\$)"
    printf '%s\n' "${re}"
}

android_net_destroy_vpn() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    local nid_file old_nid=""
    nid_file="$(_anet_netid_file)"
    if old_nid="$(android_net_read_netid 2>/dev/null)"; then
        android_ndc network destroy "${old_nid}" >/dev/null 2>&1 || true
    fi

    local rule_line orphan_nid orphan_re=""
    orphan_re="$(android_net_vpn_rule_regex)"
    while IFS= read -r rule_line; do
        if [[ "${rule_line}" =~ ${orphan_re} ]]; then
            orphan_nid=$((BASH_REMATCH[1] & 0xffff))
            if ((orphan_nid >= 100 && orphan_nid <= 65535)) &&
                [[ "${orphan_nid}" != "${old_nid}" ]]; then
                android_ndc network destroy "${orphan_nid}" \
                    >/dev/null 2>&1 || true
            fi
        fi
    done < <(run_ip -4 rule show 2>/dev/null || true)

    force_remove "${nid_file}"
    # Invalidate cached rules after destroying the VPN network.
    android_net_snapshot_clear
}

android_net_vpn_is_live() {
    local netid="${1:?missing netid}"
    local iface="${2:-}"
    local want_nid=$((10#${netid})) pat=""
    if [[ -n "${iface}" ]]; then
        pat="$(android_net_vpn_rule_regex "${iface}")"
    else
        pat="$(android_net_vpn_rule_regex)"
    fi
    local rules4="" line=""
    android_net_get_rules -4 rules4
    [[ -n "${rules4}" ]] || return 1
    while IFS= read -r line; do
        if [[ "${line}" =~ ${pat} ]] &&
            (((BASH_REMATCH[1] & 0xffff) == want_nid)); then
            return 0
        fi
    done < <(
        awk '
            /fwmark[ \t]+0x[0-9a-fA-F]+\/0x[0-9a-fA-F]*ffff/ &&
            /lookup[ \t]+/
        ' <<<"${rules4}" 2>/dev/null || true
    )
    return 1
}

android_net_create_vpn() {
    local iface="${1:?missing iface}"
    local out_var="${2:?missing out netid var}"
    ((${GCM_DRY_RUN:-0} == 1)) && return 0

    local sdk
    sdk="$(android_net_sdk_version)" || return 1
    android_net_destroy_vpn

    local -A used_nids=()
    local fam rule_line used_id
    local mark_re='fwmark[[:space:]]+0x([0-9a-fA-F]+)/0x[0-9a-fA-F]*ffff'
    for fam in -4 -6; do
        while IFS= read -r rule_line; do
            if [[ "${rule_line}" =~ ${mark_re} ]]; then
                used_id=$((16#${BASH_REMATCH[1]} & 0xffff))
                used_nids["${used_id}"]=1
            fi
        done < <(run_ip "${fam}" rule show 2>/dev/null || true)
    done

    local attempt=0 tries=0 cand=0 created=0
    local -a create_args=()
    while ((attempt < 8 && tries < 64)); do
        tries=$((tries + 1))
        # Pick a 16-bit netId in 10000..60000 (above AOSP reserved IDs <100).
        cand=$((10000 + (((RANDOM << 15) ^ RANDOM) % 50001)))
        if [[ -n "${used_nids[${cand}]:-}" ]]; then
            continue
        fi
        used_nids["${cand}"]=1
        attempt=$((attempt + 1))
        # Android 11 (SDK < 31) takes two VPN flags; Android 12+ takes one.
        if ((sdk < 31)); then
            create_args=(network create "${cand}" vpn 1 1)
        else
            create_args=(network create "${cand}" vpn 1)
        fi
        if android_ndc "${create_args[@]}"; then
            created=1
            break
        fi
        local err_det="${_GCM_ANDROID_LAST_NDC_OUT}"
        if [[ "${_GCM_ANDROID_LAST_NDC_CODE}" == "400" ]]; then
            log_warn "ndc network create ${cand} returned 400 (EEXIST);" \
                "retrying${err_det:+ (${err_det})}."
            continue
        fi
        local err_code="${_GCM_ANDROID_LAST_NDC_CODE:-unknown}"
        log_error "ndc network create ${cand} failed" \
            "(code=${err_code}${err_det:+: ${err_det}})."
        return 1
    done
    if ((created == 0)); then
        log_error "Failed to allocate unused Android netId after 8 attempts."
        return 1
    fi

    if ! android_ndc network interface add "${cand}" "${iface}"; then
        local if_det="${_GCM_ANDROID_LAST_NDC_OUT}"
        log_error "ndc network interface add ${cand} ${iface}" \
            "failed${if_det:+: ${if_det}}."
        android_ndc network destroy "${cand}" >/dev/null 2>&1 || true
        return 1
    fi

    local nid_file
    nid_file="$(_anet_netid_file)"
    write_file_atomic "${nid_file}" "0600" "${cand}"$'\n' || {
        android_ndc network destroy "${cand}" >/dev/null 2>&1 || true
        # Invalidate cached rules after rolling back the created VPN network.
        android_net_snapshot_clear
        return 1
    }
    # Invalidate cached rules now that netd added the new VPN network.
    android_net_snapshot_clear
    printf -v "${out_var}" '%d' "${cand}"
}

android_net_add_routes_and_users() {
    local netid="${1:?missing netid}"
    local iface="${2:?missing iface}"
    local has_v6="${3:-0}"
    local mode="${4:-full_tunnel}"
    ((${GCM_DRY_RUN:-0} == 1)) && return 0

    local ndc_det=""
    if [[ "${mode}" == "full_tunnel" ]]; then
        android_ndc network route add "${netid}" "${iface}" 0.0.0.0/0 || {
            ndc_det="${_GCM_ANDROID_LAST_NDC_OUT}"
            log_error "ndc network route add ${netid} ${iface}" \
                "0.0.0.0/0 failed${ndc_det:+: ${ndc_det}}."
            return 1
        }
        if ((has_v6 == 1)); then
            android_ndc network route add "${netid}" "${iface}" ::/0 || {
                ndc_det="${_GCM_ANDROID_LAST_NDC_OUT}"
                log_error "ndc network route add ${netid} ${iface}" \
                    "::/0 failed${ndc_det:+: ${ndc_det}}."
                return 1
            }
        fi
    else
        android_ndc network route add "${netid}" "${iface}" \
            "${P2P_SUBNET}" || {
            ndc_det="${_GCM_ANDROID_LAST_NDC_OUT}"
            log_error "ndc network route add ${netid} ${iface}" \
                "${P2P_SUBNET} failed${ndc_det:+: ${ndc_det}}."
            return 1
        }
    fi

    # 0-99999999 covers multi-user/work-profile UIDs; fall back to 0-99999
    # on older ROMs that cap the netd UID range.
    if ! android_ndc network users add "${netid}" 0-99999999; then
        ndc_det="${_GCM_ANDROID_LAST_NDC_OUT}"
        log_warn "ndc users add 0-99999999" \
            "rejected${ndc_det:+ (${ndc_det})}; falling back to 0-99999."
        android_ndc network users add "${netid}" 0-99999 || {
            ndc_det="${_GCM_ANDROID_LAST_NDC_OUT}"
            log_error "ndc network users add ${netid}" \
                "0-99999 failed${ndc_det:+: ${ndc_det}}."
            return 1
        }
    fi
}

android_rules_clear() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    gcm_fp_clear android_rules
    del_rules_for_prefs "${GCM_ANDROID_RULE_PREFS[@]}"
}

android_rules_suspend_catchall() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    gcm_fp_clear android_rules
    del_rules_for_prefs 50 600
    android_net_destroy_vpn
}

_anet_sync_inet_routes() {
    local has_v6="${1:-0}"
    run_ip -4 route replace default dev "${GCM_IF_INET}" \
        table "${TABLE_INET}" || return 1
    run_ip -4 route replace blackhole default metric 10000 \
        table "${TABLE_INET}" || return 1
    if ((has_v6 == 1)); then
        run_ip -6 route replace default dev "${GCM_IF_INET}" \
            table "${TABLE_INET}" || return 1
        run_ip -6 route replace blackhole default metric 10000 \
            table "${TABLE_INET}" || return 1
    else
        # Use unreachable (ENETUNREACH) on IPv4-only tunnels so dual-stack
        # apps fall back to IPv4 immediately instead of stalling on drops.
        run_ip -6 route replace unreachable default metric 10000 \
            table "${TABLE_INET}" || return 1
        run_ip -6 route del default dev "${GCM_IF_INET}" \
            table "${TABLE_INET}" 2>/dev/null || true
    fi
}

_anet_use_wsp2p_ul() {
    local enabled="${1:-0}"
    ((enabled == 1)) && ! gcm_android_has_netns
}

_anet_sync_p2p_routes() {
    local has_wg_p2p="${1:-0}"
    local use_wsp2p_ul="${2:-0}"
    if ((has_wg_p2p == 1)); then
        run_ip -4 route replace "${P2P_SUBNET}" dev "${GCM_IF_P2P}" \
            table "${TABLE_P2P}" || return 1
    else
        run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
    fi
    if ((use_wsp2p_ul == 1)); then
        run_ip -4 route replace default dev "${GCM_IF_WSP2P}" \
            table "${GCM_TABLE_WSP2P}" || return 1
    else
        run_ip -4 route flush table "${GCM_TABLE_WSP2P}" 2>/dev/null || true
    fi
}

_anet_emit_p2p_head_rules() {
    local -n _aeph_batch="${1:?missing batch var}"
    _aeph_batch+="rule add to ${P2P_SUBNET} lookup ${TABLE_P2P} pref 100"$'\n'
    _aeph_batch+="rule add to ${P2P_SUBNET} blackhole pref 101"$'\n'
}

_anet_emit_p2p_tail_rules() {
    local _aept_ul="${1:-0}"
    local _aept_add_fw="${2:-0}"
    local _aept_tbl="${3:-}"
    local -n _aept_batch="${4:?missing batch var}"
    if ((_aept_ul == 1)); then
        _aept_batch+="rule add fwmark ${GCM_ANDROID_WGP2P_UL_SPEC}"
        _aept_batch+=" lookup ${GCM_TABLE_WSP2P} pref 490"$'\n'
        _aept_batch+="rule add oif ${GCM_IF_WSP2P}"
        _aept_batch+=" lookup ${GCM_TABLE_WSP2P} pref 491"$'\n'
    fi
    if ((_aept_add_fw == 1)) && [[ -n "${_aept_tbl}" ]]; then
        _aept_batch+="rule add fwmark ${GCM_ANDROID_FWMARK_SPEC}"
        _aept_batch+=" lookup ${_aept_tbl} pref 500"$'\n'
    fi
}

# Installed unconditionally for DHCP/NDP/mDNS even when ALLOW_LAN_BYPASS=0;
# lib/android_fw.sh enforces LAN blocking in iptables/ip6tables.
_anet_emit_local_pref200_rules() {
    local -n _aelp_tbls="${1:?missing tables array}"
    local -n _aelp_batch="${2:?missing batch var}"
    local _aelp_tbl=""
    for _aelp_tbl in "${_aelp_tbls[@]}"; do
        _aelp_batch+="rule add suppress_prefixlength 0"
        _aelp_batch+=" lookup ${_aelp_tbl} pref 200"$'\n'
    done
    _aelp_batch+="rule add suppress_prefixlength 0 lookup 97 pref 200"$'\n'
}

_anet_emit_exclude_rules() {
    local -n _aeex_cidrs="${1:?missing cidrs array}"
    local -n _aeex_def="${2:?missing def tables array}"
    local -n _aeex_batch="${3:?missing batch var}"
    local _aeex_cidr="" _aeex_tbl=""
    for _aeex_cidr in "${_aeex_cidrs[@]}"; do
        for _aeex_tbl in "${_aeex_def[@]}"; do
            _aeex_batch+="rule add to ${_aeex_cidr}"
            _aeex_batch+=" lookup ${_aeex_tbl} pref 300"$'\n'
        done
        _aeex_batch+="rule add to ${_aeex_cidr} blackhole pref 301"$'\n'
    done
}

# Bypass verified restricted non-INTERNET IMS/EIMS carrier networks before
# pref 600. AOSP RouteController bits: 0xd0000/0xdffff = explicitlySelected +
# PERMISSION_SYSTEM + PERMISSION_NETWORK + 16-bit netId; 0xc0000/0xc0000 =
# PERMISSION_SYSTEM + PERMISSION_NETWORK.
_anet_emit_ims_pref550_rules() {
    local _aeim_fam="${1:?missing family (v4|v6)}"
    local -n _aeim_nets="${2:?missing ims array}"
    local -n _aeim_batch="${3:?missing batch var}"
    local _aeim_ent="" _aeim_nid="" _aeim_if="" _aeim_t4="" _aeim_t6=""
    local _aeim_tbl="" _aeim_mark=""
    local _aeim_imask="${GCM_ANDROID_IMS_MARK_MASK}"
    local _aeim_pspec="${GCM_ANDROID_PERM_SYS_SPEC}"
    for _aeim_ent in "${_aeim_nets[@]}"; do
        IFS='|' read -r _aeim_nid _aeim_if _aeim_t4 _aeim_t6 <<<"${_aeim_ent}"
        if [[ "${_aeim_fam}" == "v4" ]]; then
            _aeim_tbl="${_aeim_t4}"
        else
            _aeim_tbl="${_aeim_t6}"
        fi
        [[ -n "${_aeim_tbl}" ]] || continue
        printf -v _aeim_mark '0x%x' \
            "$((GCM_ANDROID_IMS_MARK_BASE | 10#${_aeim_nid}))"
        _aeim_batch+="rule add fwmark ${_aeim_mark}/${_aeim_imask} iif lo"
        _aeim_batch+=" lookup ${_aeim_tbl} pref 550"$'\n'
        _aeim_batch+="rule add fwmark ${_aeim_pspec} iif lo oif ${_aeim_if}"
        _aeim_batch+=" lookup ${_aeim_tbl} pref 550"$'\n'
        _aeim_batch+="rule add iif lo oif ${_aeim_if} uidrange 0-0"
        _aeim_batch+=" lookup ${_aeim_tbl} pref 550"$'\n'
    done
}

# Route GMS TCP 5228-5230 on the physical uplink before pref 600 so the
# initial connect() route lookup binds the physical source IP directly.
_anet_emit_fcm_pref560_rules() {
    local _aefp_uid="${1:-}"
    local -n _aefp_defs="${2:?missing def tables array}"
    local -n _aefp_batch="${3:?missing batch var}"
    [[ -n "${_aefp_uid}" ]] || return 0
    local _aefp_tbl=""
    for _aefp_tbl in "${_aefp_defs[@]}"; do
        _aefp_batch+="rule add iif lo ipproto tcp"
        _aefp_batch+=" dport ${GCM_ANDROID_FCM_PORTS_IP}"
        _aefp_batch+=" uidrange ${_aefp_uid}-${_aefp_uid}"
        _aefp_batch+=" lookup ${_aefp_tbl} pref 560"$'\n'
    done
}

# Install pref 560 in a separate batch after pref 50..600 so an unsupported
# kernel/ip aborting ip -batch - (-EINVAL, -EOPNOTSUPP, or syntax error) cannot
# partially commit pref 50..550 while dropping pref 600.
_anet_apply_fcm_rules() {
    local fam="${1:?missing family (-4|-6)}"
    local fcm_batch="${2:-}"
    [[ -n "${fcm_batch}" ]] || return 0
    local mark=""
    mark="$(_anet_fcm_unsupported_file "${fam}")"
    [[ -f "${mark}" ]] && return 0
    local err="" err_lc=""
    if err="$(run_ip "${fam}" -batch - <<<"${fcm_batch}" 2>&1 >/dev/null)"; then
        return 0
    fi
    err="${err//$'\r'/ }"
    err="${err//$'\n'/ }"
    trim_ws "${err}" err
    err_lc="${err,,}"
    local tries=0
    while ((tries < 64)) &&
        run_ip "${fam}" rule del pref 560 >/dev/null 2>&1; do
        tries=$((tries + 1))
    done
    # Only cache permanently on syntax/kernel-support errors so transient
    # roaming/netlink failures self-heal on the next android_rules_sync.
    if [[ "${err_lc}" == *"invalid argument"* ||
        "${err_lc}" == *"not supported"* ||
        "${err_lc}" == *"unknown"* ||
        "${err_lc}" == *"error: argument"* ||
        "${err_lc}" == *"syntax"* ]]; then
        log_warn "Kernel/ip rejected pref 560 ipproto/dport rule" \
            "(${fam}${err:+: ${err}}); ANDROID_FCM_BYPASS falling back to" \
            "${GCM_IF_INET}."
        if ((${GCM_DRY_RUN:-0} == 0)); then
            write_file_atomic "${mark}" "0600" $'1\n' || true
        fi
        return 0
    fi
    log_warn "Transient pref 560 ip rule error" \
        "(${fam}${err:+: ${err}}); will retry on next sync."
    return 1
}

_anet_apply_full_rules() {
    local has_wg_p2p="${1:-0}"
    local has_v6="${2:-0}"
    local sync_mode="${3:-0}"

    if ((GCM_DRY_RUN == 1)); then
        if ((sync_mode == 0)); then
            log_info "Dry-run: would install Android ip rules (50..600)"
        fi
        return 0
    fi

    local use_wsp2p_ul=0
    _anet_use_wsp2p_ul "${WS_P2P_ENABLED:-0}" && use_wsp2p_ul=1

    # shellcheck disable=SC2034
    local -A rt_name=() rt_rev=() ex_set=()
    android_net_load_rt_tables rt_name rt_rev
    android_net_build_excluded_set rt_name rt_rev ex_set

    local rules4="" rules6=""
    android_net_get_rules -4 rules4
    android_net_get_rules -6 rules6

    local -a phys4_def=() phys6_def=() phys4_all=() phys6_all=()
    local -a ims_nets=()
    local has_netd_v4=0 has_netd_v6=0
    android_net_analyze_rules "${rules4}" rt_name ex_set \
        phys4_def phys4_all has_netd_v4 rt_rev
    android_net_analyze_rules "${rules6}" rt_name ex_set \
        phys6_def phys6_all has_netd_v6 rt_rev
    android_net_ims_networks ims_nets "${rules4}" "${rules6}" rt_name ex_set
    local fcm_uid=""
    android_net_resolve_fcm_uid fcm_uid

    local fp=""
    fp="$(
        gcm_fp_hash "${has_wg_p2p}" "${has_v6}" "${use_wsp2p_ul}" \
            "${P2P_SUBNET}" "${GCM_EXCLUDES_V4[*]}" "${GCM_EXCLUDES_V6[*]}" \
            "${phys4_def[*]}" "${phys6_def[*]}" \
            "${phys4_all[*]}" "${phys6_all[*]}" \
            "${has_netd_v4}" "${has_netd_v6}" "${ims_nets[*]}" \
            "${ANDROID_FCM_BYPASS:-1}" "${fcm_uid}"
    )"
    if ((sync_mode == 1)) && gcm_fp_matches "android_rules" "${fp}"; then
        log_debug "android_rules fingerprint unchanged; skipping rule refresh."
        return 0
    fi

    gcm_fp_clear android_rules
    _anet_sync_inet_routes "${has_v6}" || return 1
    _anet_sync_p2p_routes "${has_wg_p2p}" "${use_wsp2p_ul}" || return 1

    local batch_v4="" batch_v6="" fcm_v4="" fcm_v6=""
    android_rules_clear
    batch_v4+="rule add to ${GCM_ROBERT_DNS_SUBNET}"
    batch_v4+=" lookup ${TABLE_INET} pref 50"$'\n'
    _anet_emit_p2p_head_rules batch_v4

    _anet_emit_local_pref200_rules phys4_all batch_v4
    _anet_emit_local_pref200_rules phys6_all batch_v6

    _anet_emit_exclude_rules GCM_EXCLUDES_V4 phys4_def batch_v4
    _anet_emit_exclude_rules GCM_EXCLUDES_V6 phys6_def batch_v6

    local add_fw4=0
    ((has_netd_v4 == 0 && ${#phys4_def[@]} > 0)) && add_fw4=1
    _anet_emit_p2p_tail_rules "${use_wsp2p_ul}" "${add_fw4}" \
        "${phys4_def[0]:-}" batch_v4
    if ((has_v6 == 1 && has_netd_v6 == 0 && ${#phys6_def[@]} > 0)); then
        batch_v6+="rule add fwmark ${GCM_ANDROID_FWMARK_SPEC}"
        batch_v6+=" lookup ${phys6_def[0]} pref 501"$'\n'
    fi

    _anet_emit_ims_pref550_rules v4 ims_nets batch_v4
    _anet_emit_ims_pref550_rules v6 ims_nets batch_v6

    # Omit iif lo: Linux FIB_RULE_INVERT negates all match selectors together,
    # so "not fwmark ... iif lo" would match non-lo packets as well.
    batch_v4+="rule add not fwmark ${GCM_ANDROID_FWMARK_SPEC}"
    batch_v4+=" lookup ${TABLE_INET} pref 600"$'\n'
    batch_v6+="rule add not fwmark ${GCM_ANDROID_FWMARK_SPEC}"
    batch_v6+=" lookup ${TABLE_INET} pref 600"$'\n'

    run_ip -4 -batch - <<<"${batch_v4}" || return 1
    run_ip -6 -batch - <<<"${batch_v6}" || return 1
    _anet_emit_fcm_pref560_rules "${fcm_uid}" phys4_def fcm_v4
    _anet_emit_fcm_pref560_rules "${fcm_uid}" phys6_def fcm_v6
    local fcm_transient=0
    _anet_apply_fcm_rules -4 "${fcm_v4}" || fcm_transient=1
    _anet_apply_fcm_rules -6 "${fcm_v6}" || fcm_transient=1
    if ((fcm_transient == 0)); then
        gcm_fp_write "android_rules" "${fp}"
    fi
    return 0
}

android_rules_install() {
    _anet_fcm_unsupported_clear
    _anet_apply_full_rules "${1:-0}" "${2:-0}" 0 || return 1
    android_net_captive_portal_apply
}

android_rules_sync() {
    _anet_apply_full_rules "${1:-0}" "${2:-0}" 1
}

_anet_apply_p2p_only_rules() {
    local has_ws_p2p="${1:-0}"
    local has_wg_p2p="${2:-0}"
    local sync_mode="${3:-0}"

    if ((GCM_DRY_RUN == 1)); then
        if ((sync_mode == 0)); then
            log_info "Dry-run: would install Android P2P-only ip rules"
        fi
        return 0
    fi

    local use_wsp2p_ul=0
    _anet_use_wsp2p_ul "${has_ws_p2p}" && use_wsp2p_ul=1

    # shellcheck disable=SC2034
    local -A rt_name=() rt_rev=() ex_set=()
    android_net_load_rt_tables rt_name rt_rev
    android_net_build_excluded_set rt_name rt_rev ex_set

    local rules4=""
    android_net_get_rules -4 rules4
    local -a phys4_def=() phys4_all=()
    local has_netd_v4=0
    android_net_analyze_rules "${rules4}" rt_name ex_set \
        phys4_def phys4_all has_netd_v4 rt_rev

    local fp=""
    fp="$(
        gcm_fp_hash "p2p_only" "${has_ws_p2p}" "${has_wg_p2p}" \
            "${use_wsp2p_ul}" "${P2P_SUBNET}" "${phys4_def[*]}" \
            "${has_netd_v4}"
    )"
    if ((sync_mode == 1)) && gcm_fp_matches "android_rules" "${fp}"; then
        log_debug "android_rules (p2p_only) fingerprint unchanged;" \
            "skipping rule refresh."
        return 0
    fi

    gcm_fp_clear android_rules
    run_ip -4 route flush table "${TABLE_INET}" 2>/dev/null || true
    run_ip -6 route flush table "${TABLE_INET}" 2>/dev/null || true
    _anet_sync_p2p_routes "${has_wg_p2p}" "${use_wsp2p_ul}" || return 1

    local batch_v4="" add_fw4=0
    android_rules_clear
    _anet_emit_p2p_head_rules batch_v4
    ((has_ws_p2p == 1 && has_netd_v4 == 0 && ${#phys4_def[@]} > 0)) &&
        add_fw4=1
    _anet_emit_p2p_tail_rules "${use_wsp2p_ul}" "${add_fw4}" \
        "${phys4_def[0]:-}" batch_v4
    run_ip -4 -batch - <<<"${batch_v4}" || return 1
    gcm_fp_write "android_rules" "${fp}"
}

android_rules_install_p2p_only() {
    _anet_apply_p2p_only_rules "${1:-0}" "${2:-0}" 0 || return 1
    android_net_captive_portal_restore
}

android_rules_sync_p2p_only() {
    _anet_apply_p2p_only_rules "${1:-0}" "${2:-0}" 1
}

android_rules_teardown() {
    local skip_vpn="${1:-0}"
    ((GCM_DRY_RUN == 1)) && return 0
    ((skip_vpn == 1)) || android_net_destroy_vpn
    android_rules_clear
    _anet_fcm_unsupported_clear
    # Invalidate cached rules after clearing GCM policy rules.
    android_net_snapshot_clear
    run_ip -4 route flush table "${TABLE_INET}" 2>/dev/null || true
    run_ip -6 route flush table "${TABLE_INET}" 2>/dev/null || true
    run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
    run_ip -4 route flush table "${GCM_TABLE_WSP2P}" 2>/dev/null || true
}
