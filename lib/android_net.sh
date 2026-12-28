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

_GCM_ANDROID_SDK_CACHE=""
_GCM_ANDROID_LAST_NDC_CODE=""
_GCM_ANDROID_LAST_NDC_OUT=""
_ANET_SNAP_ACTIVE=0
_ANET_SNAP_HAS_R4=0
_ANET_SNAP_R4=""
_ANET_SNAP_HAS_RT=0
declare -gA _ANET_SNAP_RT=()
declare -gA _ANET_SNAP_REV=()

_anet_snapshot_clear() {
    _ANET_SNAP_HAS_R4=0
    _ANET_SNAP_R4=""
    _ANET_SNAP_HAS_RT=0
    _ANET_SNAP_RT=()
    _ANET_SNAP_REV=()
}

# Cycle-scoped ip -4 rule show snapshot: caches rule/table lookups for a
# single reconcile/status cycle; mutating paths clear it via
# _anet_snapshot_clear, and callers end it with android_net_snapshot_end.
android_net_snapshot_begin() {
    _ANET_SNAP_ACTIVE=1
    _anet_snapshot_clear
}

android_net_snapshot_end() {
    _ANET_SNAP_ACTIVE=0
    _anet_snapshot_clear
}

_anet_get_rules4() {
    local _agr_out="${1:?missing outvar}"
    if ((_ANET_SNAP_ACTIVE == 1)); then
        if ((_ANET_SNAP_HAS_R4 == 0)); then
            _ANET_SNAP_R4="$(run_ip -4 rule show 2>/dev/null || true)"
            _ANET_SNAP_HAS_R4=1
        fi
        printf -v "${_agr_out}" '%s' "${_ANET_SNAP_R4}"
        return 0
    fi
    local _agr_val=""
    _agr_val="$(run_ip -4 rule show 2>/dev/null || true)"
    printf -v "${_agr_out}" '%s' "${_agr_val}"
}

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
    _anet_load_rt_tables _anl_rt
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
    _anet_snapshot_clear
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
    _anet_get_rules4 rules4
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
        _anet_snapshot_clear
        return 1
    }
    # Invalidate cached rules now that netd added the new VPN network.
    _anet_snapshot_clear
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

_anet_load_rt_tables() {
    local -n _alrt_map="${1:?missing map var}"
    _alrt_map=()
    local _alrt_rev_var="${2:-}"
    if [[ -n "${_alrt_rev_var}" ]]; then
        local -n _alrt_rev="${_alrt_rev_var}"
        # shellcheck disable=SC2034
        _alrt_rev=()
    fi
    local _alrt_k=""
    if ((_ANET_SNAP_ACTIVE == 1 && _ANET_SNAP_HAS_RT == 1)); then
        for _alrt_k in "${!_ANET_SNAP_RT[@]}"; do
            _alrt_map["${_alrt_k}"]="${_ANET_SNAP_RT[${_alrt_k}]}"
        done
        if [[ -n "${_alrt_rev_var}" ]]; then
            for _alrt_k in "${!_ANET_SNAP_REV[@]}"; do
                _alrt_rev["${_alrt_k}"]="${_ANET_SNAP_REV[${_alrt_k}]}"
            done
        fi
        return 0
    fi
    local rt_f="${GCM_ANDROID_RT_TABLES:-/data/misc/net/rt_tables}"
    if [[ -r "${rt_f}" ]]; then
        local line tid tname
        while IFS= read -r line || [[ -n "${line}" ]]; do
            line="${line%$'\r'}"
            line="${line%%#*}"
            trim_ws "${line}" line
            [[ -n "${line}" ]] || continue
            IFS=$' \t' read -r tid tname _ <<<"${line}" || true
            [[ "${tid}" =~ ^[0-9]+$ && -n "${tname}" ]] || continue
            _alrt_map["${tname}"]="${tid}"
            if [[ -n "${_alrt_rev_var}" ]]; then
                _alrt_rev["${tid}"]="${tname}"
            fi
            if ((_ANET_SNAP_ACTIVE == 1)); then
                _ANET_SNAP_RT["${tname}"]="${tid}"
                _ANET_SNAP_REV["${tid}"]="${tname}"
            fi
        done <"${rt_f}"
    fi
    if ((_ANET_SNAP_ACTIVE == 1)); then
        _ANET_SNAP_HAS_RT=1
    fi
}

_anet_iface_table_id() {
    local _ait_if="${1:?missing iface}"
    local _ait_out="${2:?missing outvar}"
    [[ -r "/sys/class/net/${_ait_if}/ifindex" ]] || return 1
    local _ait_idx=""
    IFS= read -r _ait_idx <"/sys/class/net/${_ait_if}/ifindex" || true
    _ait_idx="${_ait_idx//[$'\r\n\t ']/}"
    [[ "${_ait_idx}" =~ ^[0-9]+$ ]] || return 1
    printf -v "${_ait_out}" '%d' "$((1000 + 10#${_ait_idx}))"
}

_anet_build_excluded_set() {
    local _abes_rt_var="${1:-}"
    local _abes_rev_var="${2:-}"
    local -n _abes_out="${3:?missing out set}"
    _abes_out=()

    local _abes_tok="" _abes_tid=""
    # Table 97 is AOSP's built-in local_network routing table ID.
    for _abes_tok in \
        "${GCM_IF_INET}" "${GCM_IF_WSP2P}" "${GCM_IF_P2P}" \
        local main default unspec dummy0 local_network \
        0 97 253 254 255 \
        "${TABLE_INET:-51801}" "${TABLE_P2P:-51802}" "${GCM_TABLE_WSP2P}"; do
        [[ -n "${_abes_tok}" ]] && _abes_out["${_abes_tok}"]=1
    done
    if [[ -n "${_abes_rt_var}" ]]; then
        local -n _abes_rt="${_abes_rt_var}"
        for _abes_tok in dummy0 local_network \
            "${GCM_IF_INET}" "${GCM_IF_WSP2P}" "${GCM_IF_P2P}"; do
            _abes_tid="${_abes_rt[${_abes_tok}]:-}"
            [[ -n "${_abes_tid}" ]] && _abes_out["${_abes_tid}"]=1
        done
    fi
    if [[ -n "${_abes_rev_var}" ]]; then
        local -n _abes_rev="${_abes_rev_var}"
        for _abes_tid in "${!_abes_rev[@]}"; do
            case "${_abes_rev[${_abes_tid}]:-}" in
            dummy0 | local_network | \
                "${GCM_IF_INET}" | "${GCM_IF_WSP2P}" | "${GCM_IF_P2P}")
                _abes_out["${_abes_tid}"]=1
                ;;
            esac
        done
    fi
    for _abes_tok in dummy0 "${GCM_IF_INET}" "${GCM_IF_WSP2P}" \
        "${GCM_IF_P2P}"; do
        if _anet_iface_table_id "${_abes_tok}" _abes_tid; then
            _abes_out["${_abes_tid}"]=1
        fi
    done
}

_anet_resolve_table_token() {
    local _art_tok="${1:-}"
    local -n _art_rt="${2:?missing rt map}"
    local -n _art_ex="${3:?missing excluded set}"
    local _art_out="${4:?missing outvar}"
    [[ -n "${_art_tok}" && -z "${_art_ex[${_art_tok}]:-}" ]] || return 1

    local _art_res="" _art_if_tid=""
    if [[ "${_art_tok}" =~ ^[0-9]+$ ]]; then
        _art_res="${_art_tok}"
    elif [[ -n "${_art_rt[${_art_tok}]:-}" ]]; then
        _art_res="${_art_rt[${_art_tok}]}"
    elif _anet_iface_table_id "${_art_tok}" _art_if_tid; then
        _art_res="${_art_if_tid}"
    else
        _art_res="${_art_tok}"
    fi
    [[ -n "${_art_res}" && -z "${_art_ex[${_art_res}]:-}" ]] || return 1
    printf -v "${_art_out}" '%s' "${_art_res}"
}

_anet_rule_includes_uid0() {
    local line="${1:-}"
    local re='[[:space:]]uidrange[[:space:]]+([0-9]+)-([0-9]+)'
    if [[ "${line}" =~ ${re} ]]; then
        ((10#${BASH_REMATCH[1]} <= 0 && 10#${BASH_REMATCH[2]} >= 0)) ||
            return 1
    fi
    return 0
}

_anet_rule_matches_gcm_marks() {
    local line="${1:-}"
    local m_re='[[:space:]]fwmark[[:space:]]+(0x[0-9a-fA-F]+)/(0x[0-9a-fA-F]+)'
    if [[ "${line}" =~ ${m_re} ]]; then
        local m_val="${BASH_REMATCH[1]}" m_mask="${BASH_REMATCH[2]}"
        (((GCM_ANDROID_MARK_INET & m_mask) == m_val)) &&
            (((GCM_ANDROID_MARK_P2P & m_mask) == m_val)) || return 1
    fi
    return 0
}

_anet_analyze_rules() {
    local _aar_rules="${1:-}"
    local _aar_rt_var="${2:?missing rt var}"
    local _aar_ex_var="${3:?missing ex var}"
    local -n _aar_def="${4:?missing def out}"
    local -n _aar_all="${5:?missing all out}"
    local _aar_hnd_out="${6:?missing has_netd out}"
    _aar_def=()
    _aar_all=()
    printf -v "${_aar_hnd_out}" '%d' 0
    [[ -n "${_aar_rules}" ]] || return 0

    # AOSP RouteController tiers: 31000 primary default, 29000 fallback,
    # 26000 non-default physical ("all" only), 23000 legacy/OEM default.
    local -a _aar_t31=() _aar_t29=() _aar_t23=()
    local -A _aar_s_all=() _aar_s31=() _aar_s29=() _aar_s23=()
    local _aar_lre='[[:space:]]lookup[[:space:]]+([^[:space:]]+)'
    local _aar_line="" _aar_pref="" _aar_res="" _aar_hnd=0

    while IFS= read -r _aar_line; do
        [[ -n "${_aar_line}" ]] || continue
        _aar_pref="${_aar_line%%:*}"
        _aar_pref="${_aar_pref//[$'\t ']/}"
        _anet_rule_includes_uid0 "${_aar_line}" || continue
        [[ "${_aar_line}" =~ ${_aar_lre} ]] || continue
        _anet_resolve_table_token "${BASH_REMATCH[1]}" "${_aar_rt_var}" \
            "${_aar_ex_var}" _aar_res || continue

        if [[ -z "${_aar_s_all[${_aar_res}]:-}" ]]; then
            _aar_s_all["${_aar_res}"]=1
            _aar_all+=("${_aar_res}")
        fi
        # For _aar_def, gate only tiers 31000 and 29000 on GCM's outer marks
        # so restricted default rules fall back to a reachable tier (23000).
        case "${_aar_pref}" in
        31000)
            _anet_rule_matches_gcm_marks "${_aar_line}" || continue
            _aar_hnd=1
            if [[ -z "${_aar_s31[${_aar_res}]:-}" ]]; then
                _aar_s31["${_aar_res}"]=1
                _aar_t31+=("${_aar_res}")
            fi
            ;;
        29000)
            _anet_rule_matches_gcm_marks "${_aar_line}" || continue
            _aar_hnd=1
            if [[ -z "${_aar_s29[${_aar_res}]:-}" ]]; then
                _aar_s29["${_aar_res}"]=1
                _aar_t29+=("${_aar_res}")
            fi
            ;;
        23000)
            if [[ -z "${_aar_s23[${_aar_res}]:-}" ]]; then
                _aar_s23["${_aar_res}"]=1
                _aar_t23+=("${_aar_res}")
            fi
            ;;
        esac
    done < <(
        awk '/^[ \t]*(31000|29000|26000|23000):/' <<<"${_aar_rules}" \
            2>/dev/null || true
    )

    if ((${#_aar_t31[@]} > 0)); then
        _aar_def=("${_aar_t31[@]}")
    elif ((${#_aar_t29[@]} > 0)); then
        _aar_def=("${_aar_t29[@]}")
    elif ((${#_aar_t23[@]} > 0)); then
        _aar_def=("${_aar_t23[@]}")
    fi
    printf -v "${_aar_hnd_out}" '%d' "${_aar_hnd}"
}

android_net_phys_tables() {
    local _anpt_fam="${1:?missing family (-4|-6)}"
    local _anpt_mode="${2:-default}"
    local -n _anpt_out="${3:?missing out array}"
    _anpt_out=()

    local _anpt_rt_var="${5:-}" _anpt_rev_var="${6:-}"
    if [[ -z "${_anpt_rt_var}" ]]; then
        local -A _anpt_local_rt=() _anpt_local_rev=()
        _anet_load_rt_tables _anpt_local_rt _anpt_local_rev
        _anpt_rt_var="_anpt_local_rt"
        _anpt_rev_var="_anpt_local_rev"
    fi

    local _anpt_rules=""
    if (($# >= 4)); then
        _anpt_rules="$4"
    elif [[ "${_anpt_fam}" == "-4" ]]; then
        _anet_get_rules4 _anpt_rules
    else
        _anpt_rules="$(run_ip "${_anpt_fam}" rule show 2>/dev/null || true)"
    fi
    [[ -n "${_anpt_rules}" ]] || return 0

    local -A _anpt_ex=()
    _anet_build_excluded_set "${_anpt_rt_var}" "${_anpt_rev_var}" _anpt_ex
    local -a _anpt_def=() _anpt_all=()
    local _anpt_hnd=0
    _anet_analyze_rules "${_anpt_rules}" "${_anpt_rt_var}" _anpt_ex \
        _anpt_def _anpt_all _anpt_hnd
    if [[ "${_anpt_mode}" == "all" ]]; then
        _anpt_out=("${_anpt_all[@]}")
    else
        _anpt_out=("${_anpt_def[@]}")
    fi
}

android_net_phys_has_v6() {
    local -a phys6=()
    android_net_phys_tables -6 default phys6
    local tbl=""
    for tbl in "${phys6[@]}"; do
        if run_ip -6 route show table "${tbl}" 2>/dev/null |
            grep -Eq '^default([[:space:]]|$)'; then
            return 0
        fi
    done
    return 1
}

_anet_has_netd_default_rules() {
    local _hnd_fam="${1:?missing family}"
    local _hnd_rules=""
    if (($# >= 2)); then
        _hnd_rules="$2"
    elif [[ "${_hnd_fam}" == "-4" ]]; then
        _anet_get_rules4 _hnd_rules
    else
        _hnd_rules="$(run_ip "${_hnd_fam}" rule show 2>/dev/null || true)"
    fi
    [[ -n "${_hnd_rules}" ]] || return 1
    local _hnd_rt_var="${3:-}" _hnd_rev_var="${4:-}"
    if [[ -z "${_hnd_rt_var}" ]]; then
        local -A _hnd_rt=() _hnd_rev=()
        _anet_load_rt_tables _hnd_rt _hnd_rev
        _hnd_rt_var="_hnd_rt"
        _hnd_rev_var="_hnd_rev"
    fi
    local -A _hnd_ex=()
    _anet_build_excluded_set "${_hnd_rt_var}" "${_hnd_rev_var}" _hnd_ex
    local -a _hnd_def=() _hnd_all=()
    local _hnd_has=0
    _anet_analyze_rules "${_hnd_rules}" "${_hnd_rt_var}" _hnd_ex \
        _hnd_def _hnd_all _hnd_has
    ((_hnd_has == 1))
}

android_rules_clear() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    gcm_fp_clear android_rules
    del_rules_for_prefs "${GCM_ANDROID_RULE_PREFS[@]}"
}

android_rules_suspend_catchall() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    android_net_destroy_vpn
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

_anet_apply_full_rules() {
    local has_wg_p2p="${1:-0}"
    local has_v6="${2:-0}"
    local sync_mode="${3:-0}"

    if ((GCM_DRY_RUN == 1)); then
        if ((sync_mode == 0)); then
            log_info "Dry-run: would install Android ip rules (100..501)"
        fi
        return 0
    fi

    local use_wsp2p_ul=0
    _anet_use_wsp2p_ul "${WS_P2P_ENABLED:-0}" && use_wsp2p_ul=1

    # shellcheck disable=SC2034
    local -A rt_name=() rt_rev=() ex_set=()
    _anet_load_rt_tables rt_name rt_rev
    _anet_build_excluded_set rt_name rt_rev ex_set

    local rules4="" rules6=""
    _anet_get_rules4 rules4
    rules6="$(run_ip -6 rule show 2>/dev/null || true)"

    local -a phys4_def=() phys6_def=() phys4_all=() phys6_all=()
    local has_netd_v4=0 has_netd_v6=0
    _anet_analyze_rules "${rules4}" rt_name ex_set \
        phys4_def phys4_all has_netd_v4
    _anet_analyze_rules "${rules6}" rt_name ex_set \
        phys6_def phys6_all has_netd_v6

    local fp=""
    fp="$(
        gcm_fp_hash "${has_wg_p2p}" "${has_v6}" "${use_wsp2p_ul}" \
            "${P2P_SUBNET}" "${ALLOW_LAN_BYPASS:-1}" \
            "${GCM_EXCLUDES_V4[*]}" "${GCM_EXCLUDES_V6[*]}" \
            "${phys4_def[*]}" "${phys6_def[*]}" \
            "${phys4_all[*]}" "${phys6_all[*]}" \
            "${has_netd_v4}" "${has_netd_v6}"
    )"
    if ((sync_mode == 1)) && gcm_fp_matches "android_rules" "${fp}"; then
        log_debug "android_rules fingerprint unchanged; skipping rule refresh."
        return 0
    fi

    gcm_fp_clear android_rules
    _anet_sync_p2p_routes "${has_wg_p2p}" "${use_wsp2p_ul}" || return 1

    local batch_v4="" batch_v6="" tbl cidr
    android_rules_clear
    _anet_emit_p2p_head_rules batch_v4

    if ((${ALLOW_LAN_BYPASS:-1} == 1)); then
        for tbl in "${phys4_all[@]}"; do
            batch_v4+="rule add suppress_prefixlength 0"
            batch_v4+=" lookup ${tbl} pref 200"$'\n'
        done
        batch_v4+="rule add suppress_prefixlength 0 lookup 97 pref 200"$'\n'
        for tbl in "${phys6_all[@]}"; do
            batch_v6+="rule add suppress_prefixlength 0"
            batch_v6+=" lookup ${tbl} pref 200"$'\n'
        done
        batch_v6+="rule add suppress_prefixlength 0 lookup 97 pref 200"$'\n'
    fi

    for cidr in "${GCM_EXCLUDES_V4[@]}"; do
        for tbl in "${phys4_def[@]}"; do
            batch_v4+="rule add to ${cidr} lookup ${tbl} pref 300"$'\n'
        done
        batch_v4+="rule add to ${cidr} blackhole pref 301"$'\n'
    done
    for cidr in "${GCM_EXCLUDES_V6[@]}"; do
        for tbl in "${phys6_def[@]}"; do
            batch_v6+="rule add to ${cidr} lookup ${tbl} pref 300"$'\n'
        done
        batch_v6+="rule add to ${cidr} blackhole pref 301"$'\n'
    done

    local add_fw4=0
    ((has_netd_v4 == 0 && ${#phys4_def[@]} > 0)) && add_fw4=1
    _anet_emit_p2p_tail_rules "${use_wsp2p_ul}" "${add_fw4}" \
        "${phys4_def[0]:-}" batch_v4
    if ((has_v6 == 1 && has_netd_v6 == 0 && ${#phys6_def[@]} > 0)); then
        batch_v6+="rule add fwmark ${GCM_ANDROID_FWMARK_SPEC}"
        batch_v6+=" lookup ${phys6_def[0]} pref 501"$'\n'
    fi

    if [[ -n "${batch_v4}" ]]; then
        run_ip -4 -batch - <<<"${batch_v4}" || return 1
    fi
    if [[ -n "${batch_v6}" ]]; then
        run_ip -6 -batch - <<<"${batch_v6}" || return 1
    fi
    gcm_fp_write "android_rules" "${fp}"
}

android_rules_install() {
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
    _anet_load_rt_tables rt_name rt_rev
    _anet_build_excluded_set rt_name rt_rev ex_set

    local rules4=""
    _anet_get_rules4 rules4
    local -a phys4_def=() phys4_all=()
    local has_netd_v4=0
    _anet_analyze_rules "${rules4}" rt_name ex_set \
        phys4_def phys4_all has_netd_v4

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
    # Invalidate cached rules after clearing GCM policy rules.
    _anet_snapshot_clear
    run_ip -4 route flush table "${TABLE_INET}" 2>/dev/null || true
    run_ip -6 route flush table "${TABLE_INET}" 2>/dev/null || true
    run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true
    run_ip -4 route flush table "${GCM_TABLE_WSP2P}" 2>/dev/null || true
}
