# shellcheck shell=bash
# Low-level WireGuard/AmneziaWG link primitives, MTU helpers, and CIDR checks.

[[ -n "${_GCM_WG_LINK_LOADED:-}" ]] && return 0
readonly _GCM_WG_LINK_LOADED=1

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

readonly _GCM_WG_OVERHEAD=80
readonly _GCM_MIN_MTU=1280

_ipv4_cidrs_overlap() {
    local c1="$1" c2="$2"
    [[ "${c1}" == */* ]] || c1="${c1}/32"
    [[ "${c2}" == */* ]] || c2="${c2}/32"
    local ip1="${c1%/*}" p1="${c1#*/}"
    local ip2="${c2%/*}" p2="${c2#*/}"
    local i1 i2
    ipv4_to_int "${ip1}" i1 || return 1
    ipv4_to_int "${ip2}" i2 || return 1
    local min_p=$((10#${p1} < 10#${p2} ? 10#${p1} : 10#${p2}))
    if ((min_p == 0)); then
        return 0
    fi
    local host_mask
    ipv4_host_mask "${min_p}" host_mask
    local mask=$(((~host_mask) & 0xFFFFFFFF))
    (((i1 & mask) == (i2 & mask)))
}

wg_check_p2p_collision() {
    local p2p_subnet="${1:?missing p2p subnet}"
    shift || true
    local h_cidr
    for h_cidr in "$@"; do
        [[ -n "${h_cidr}" ]] || continue
        if _ipv4_cidrs_overlap "${p2p_subnet}" "${h_cidr}"; then
            log_error "P2P_SUBNET ${p2p_subnet} overlaps ${h_cidr}"
            return 1
        fi
    done
    local line dst
    while IFS= read -r line; do
        dst="${line%% *}"
        [[ "${dst}" == "default" || "${dst}" == *:* ]] && continue
        is_valid_cidr "${dst}" || is_valid_ipv4 "${dst}" || continue
        if _ipv4_cidrs_overlap "${p2p_subnet}" "${dst}"; then
            log_error "P2P_SUBNET ${p2p_subnet} overlaps main route ${dst}"
            return 1
        fi
    done < <(run_ip -4 route show table main 2>/dev/null || true)
    return 0
}

declare -gA _GCM_HOST_LINK_MTU=()
declare -gA _GCM_OUTER_WAN_MTU_CACHE=()
_GCM_HOST_LINK_MTU_LOADED=0

wg_host_links_snapshot() {
    _GCM_HOST_LINK_MTU=()
    _GCM_OUTER_WAN_MTU_CACHE=()
    _GCM_HOST_LINK_MTU_LOADED=1
    local _hl_raw="" _hl_line _hl_name
    local _hl_mtu_re='[[:space:]]mtu[[:space:]]+([0-9]+)'
    _hl_raw="$(run_ip -o link show 2>/dev/null || true)"
    while IFS= read -r _hl_line; do
        [[ "${_hl_line}" == *": "* ]] || continue
        _hl_name="${_hl_line#*: }"
        _hl_name="${_hl_name%%: *}"
        _hl_name="${_hl_name%%@*}"
        [[ -n "${_hl_name}" ]] || continue
        if [[ "${_hl_line}" =~ ${_hl_mtu_re} ]]; then
            _GCM_HOST_LINK_MTU["${_hl_name}"]="${BASH_REMATCH[1]}"
        else
            _GCM_HOST_LINK_MTU["${_hl_name}"]=""
        fi
    done <<<"${_hl_raw}"
}

wg_host_links_clear() {
    _GCM_HOST_LINK_MTU=()
    _GCM_OUTER_WAN_MTU_CACHE=()
    _GCM_HOST_LINK_MTU_LOADED=0
}

ns_ip() {
    local ns="${1:?missing netns}"
    shift
    local netns_dir
    netns_dir="$(gcm_netns_run_dir)"
    log_debug "netns(${ns}): ip $*"
    nsenter --net="${netns_dir}/${ns}" -- ip "$@"
}

wg_sysctl_set() {
    local key="${1:?missing sysctl key}"
    local val="${2:?missing sysctl value}"
    if command -v sysctl >/dev/null 2>&1 &&
        sysctl -w "${key}=${val}" >/dev/null 2>&1; then
        return 0
    fi
    local proc_path="/proc/sys/${key//.//}"
    if [[ -w "${proc_path}" ]]; then
        printf '%s\n' "${val}" >"${proc_path}" 2>/dev/null || true
    fi
}

run_wg() {
    log_debug "wg $*"
    wg_exec wg "$@"
}

wg_get_iface_mtu() {
    local _gm_iface="$1"
    local _gm_ns="${2:-}"
    local _gm_out="${3:-}"
    local _gm_info="" _gm_mtu=""
    if [[ -n "${_gm_ns}" ]]; then
        _gm_info="$(ns_ip "${_gm_ns}" link show dev "${_gm_iface}" \
            2>/dev/null || true)"
    else
        _gm_info="$(run_ip link show dev "${_gm_iface}" 2>/dev/null || true)"
    fi
    if [[ "${_gm_info}" =~ [[:space:]]mtu[[:space:]]+([0-9]+) ]]; then
        _gm_mtu="${BASH_REMATCH[1]}"
    fi
    if [[ -n "${_gm_out}" ]]; then
        printf -v "${_gm_out}" '%s' "${_gm_mtu}"
    else
        printf '%s\n' "${_gm_mtu}"
    fi
}

wg_link_exists() {
    local iface="${1:?missing iface}"
    local ns="${2:-}"
    if [[ -n "${ns}" ]]; then
        ns_ip "${ns}" link show dev "${iface}" >/dev/null 2>&1
    else
        run_ip link show dev "${iface}" >/dev/null 2>&1
    fi
}

wg_link_kind_mtu() {
    local _lkm_iface="${1:?missing iface}"
    local _lkm_ns="${2:-}"
    local _lkm_kind_out="${3:-}"
    local _lkm_mtu_out="${4:-}"
    local _lkm_raw="" _lkm_kind="" _lkm_mtu=""
    if [[ -n "${_lkm_ns}" ]]; then
        _lkm_raw="$(
            ns_ip "${_lkm_ns}" -j -d link show dev "${_lkm_iface}" \
                2>/dev/null || true
        )"
    else
        _lkm_raw="$(
            run_ip -j -d link show dev "${_lkm_iface}" 2>/dev/null || true
        )"
    fi
    if [[ -n "${_lkm_raw}" ]]; then
        local _lkm_kind_re='"info_kind"[[:space:]]*:[[:space:]]*"([^"]+)"'
        local _lkm_mtu_re='"mtu"[[:space:]]*:[[:space:]]*([0-9]+)'
        if [[ "${_lkm_raw}" =~ ${_lkm_kind_re} ]]; then
            _lkm_kind="${BASH_REMATCH[1]}"
        fi
        if [[ "${_lkm_raw}" =~ ${_lkm_mtu_re} ]]; then
            _lkm_mtu="${BASH_REMATCH[1]}"
        fi
    fi
    if [[ -n "${_lkm_kind_out}" ]]; then
        printf -v "${_lkm_kind_out}" '%s' "${_lkm_kind}"
    fi
    if [[ -n "${_lkm_mtu_out}" ]]; then
        printf -v "${_lkm_mtu_out}" '%s' "${_lkm_mtu}"
    fi
    if [[ -z "${_lkm_kind_out}" && -z "${_lkm_mtu_out}" ]]; then
        printf '%s|%s\n' "${_lkm_kind}" "${_lkm_mtu}"
    fi
}

wg_link_kind() {
    local _lk_kind=""
    wg_link_kind_mtu "${1:?missing iface}" "${2:-}" _lk_kind
    [[ -n "${_lk_kind}" ]] && printf '%s\n' "${_lk_kind}"
    return 0
}

wg_tool_for_kind() {
    local kind="${1:-wireguard}"
    if [[ "${kind}" == "amneziawg" ]]; then
        printf 'awg\n'
    else
        printf 'wg\n'
    fi
}

run_wg_kind() {
    local kind="${1:?missing kind}"
    shift
    local tool
    tool="$(wg_tool_for_kind "${kind}")"
    log_debug "${tool} $*"
    wg_exec "${tool}" "$@"
}

ns_wg_kind() {
    local ns="${1:?missing netns}"
    local kind="${2:?missing kind}"
    shift 2
    local tool netns_dir
    tool="$(wg_tool_for_kind "${kind}")"
    netns_dir="$(gcm_netns_run_dir)"
    log_debug "netns(${ns}): ${tool} $*"
    wg_exec --netns "${netns_dir}/${ns}" "${tool}" "$@"
}

awg_preflight() {
    if gcm_is_android; then
        gcm_find_wg_bin awg >/dev/null ||
            die "WS_PROTOCOL=amneziawg requires a trusted 'awg' binary" \
                "(reinstall the gcm module or provide a root-owned awg)."
        gcm_android_probe_wg_kernel amneziawg ||
            die "AmneziaWG kernel support is unavailable on this device;" \
                "install an AmneziaWG kernel/module or set" \
                "WS_PROTOCOL=wireguard."
        return 0
    fi
    command -v awg >/dev/null 2>&1 ||
        die "WS_PROTOCOL=amneziawg requires 'awg' (net-vpn/amneziawg-tools)."
    if [[ ! -d /sys/module/amneziawg ]]; then
        modprobe amneziawg 2>/dev/null || true
    fi
    if [[ ! -d /sys/module/amneziawg ]]; then
        local probe
        printf -v probe 'awg_%x' "${BASHPID}"
        if run_ip link add "${probe}" type amneziawg 2>/dev/null; then
            run_ip link del "${probe}" 2>/dev/null || true
        fi
    fi
    if [[ ! -d /sys/module/amneziawg ]]; then
        die "AmneziaWG kernel module is not loaded. Install" \
            "net-vpn/amneziawg-modules, add 'amneziawg' to" \
            "/etc/modules-load.d/amneziawg.conf (run 'emerge @module-rebuild'" \
            "after kernel upgrades), or set WS_PROTOCOL=wireguard."
    fi
}

_awg_emit_kv_if_set() {
    local key="$1" val="$2"
    [[ -n "${val}" && "${val}" != "0" ]] || return 0
    printf '%s = %s\n' "${key}" "${val}"
}

awg_summary_json() {
    local awg_json="${1:-}"
    if [[ -z "${awg_json}" || ! -r "${awg_json}" ]]; then
        printf 'null\n'
        return 0
    fi
    jq -c '{
        id, title, source, fetch_error, awg_version,
        jc, jmin, jmax, s1, s2, s3, s4,
        overrides, config_hash
    }' "${awg_json}" 2>/dev/null || printf 'null\n'
}

_awg_load_and_validate_params() {
    local _al_iface="${1:?missing iface}"
    local _al_priv_f="${2:?missing priv key file}"
    local _al_psk_f="${3:?missing psk file}"
    local _al_json="${4:-}"
    local -n _al_priv="${5:?missing priv outvar}"
    local -n _al_psk="${6:?missing psk outvar}"
    local -n _al_awg="${7:?missing awg map}"

    [[ -n "${_al_json}" && -r "${_al_json}" ]] ||
        die "Missing resolved AmneziaWG preset JSON for ${_al_iface}."
    [[ -r "${_al_priv_f}" && -r "${_al_psk_f}" ]] ||
        die "Missing WireGuard key/psk files for ${_al_iface}."

    _al_priv="$(<"${_al_priv_f}")"
    _al_priv="${_al_priv//[$'\r\n ']/}"
    _al_psk="$(<"${_al_psk_f}")"
    _al_psk="${_al_psk//[$'\r\n ']/}"
    is_valid_b64_key "${_al_priv}" ||
        die "Invalid private key for ${_al_iface}."
    is_valid_b64_key "${_al_psk}" ||
        die "Invalid preshared key for ${_al_iface}."

    local _al_filter
    _al_filter='{
        jc: (.jc // 0), jmin: (.jmin // 0), jmax: (.jmax // 0),
        s1: (.s1 // 0), s2: (.s2 // 0), s3: (.s3 // 0), s4: (.s4 // 0),
        h1: (.h1 // ""), h2: (.h2 // ""), h3: (.h3 // ""), h4: (.h4 // ""),
        i1: (.i1 // ""), i2: (.i2 // ""), i3: (.i3 // ""), i4: (.i4 // ""),
        i5: (.i5 // "")
    } | map_values(
        tostring |
        if contains("\u0000") then
            error("NUL byte in AWG field")
        else . end
    )'
    if ! jq_read_kv_map _al_awg "${_al_filter}" "${_al_json}"; then
        die "Failed to parse AmneziaWG preset JSON for ${_al_iface}."
    fi

    local _al_k _al_v
    for _al_k in h1 h2 h3 h4 i1 i2 i3 i4 i5; do
        _al_v="${_al_awg[${_al_k}]:-}"
        if [[ -n "${_al_v}" ]] &&
            ! is_printable_single_line_ascii "${_al_v}" 4096; then
            die "Non-printable AmneziaWG field ${_al_k^^} for ${_al_iface}."
        fi
    done
}

_wg_effective_ws_keepalive() {
    if [[ -n "${WS_KEEPALIVE_SEC:-}" ]]; then
        printf '%s\n' "${WS_KEEPALIVE_SEC}"
    else
        gcm_default_ws_keepalive
    fi
}

_awg_write_conf_file() {
    local _awc_conf="${1:?missing conf file}"
    local _awc_priv="${2:?missing priv key}"
    local _awc_mark="${3:?missing fwmark}"
    local _awc_peer="${4:?missing peer key}"
    local _awc_psk="${5:?missing psk}"
    local _awc_ip="${6:?missing ep ip}"
    local _awc_port="${7:?missing ep port}"
    local _awc_allowed="${8:?missing allowed ips}"
    local -n _awc_awg="${9:?missing awg map}"
    local _awc_ka="${10:-0}"

    local _awc_rc=0
    # Isolate umask 077 for secret files in a subshell; use `&` and
    # `wait "$!" || _awc_rc=$?` so Bash preserves set -e (errexit) inside it.
    (
        gcm_init_traps
        umask 077
        {
            printf '[Interface]\n'
            printf 'PrivateKey = %s\n' "${_awc_priv}"
            printf 'FwMark = %s\n' "${_awc_mark}"
            _awg_emit_kv_if_set "Jc" "${_awc_awg[jc]:-}"
            _awg_emit_kv_if_set "Jmin" "${_awc_awg[jmin]:-}"
            _awg_emit_kv_if_set "Jmax" "${_awc_awg[jmax]:-}"
            _awg_emit_kv_if_set "S1" "${_awc_awg[s1]:-}"
            _awg_emit_kv_if_set "S2" "${_awc_awg[s2]:-}"
            _awg_emit_kv_if_set "S3" "${_awc_awg[s3]:-}"
            _awg_emit_kv_if_set "S4" "${_awc_awg[s4]:-}"
            _awg_emit_kv_if_set "H1" "${_awc_awg[h1]:-}"
            _awg_emit_kv_if_set "H2" "${_awc_awg[h2]:-}"
            _awg_emit_kv_if_set "H3" "${_awc_awg[h3]:-}"
            _awg_emit_kv_if_set "H4" "${_awc_awg[h4]:-}"
            _awg_emit_kv_if_set "I1" "${_awc_awg[i1]:-}"
            _awg_emit_kv_if_set "I2" "${_awc_awg[i2]:-}"
            _awg_emit_kv_if_set "I3" "${_awc_awg[i3]:-}"
            _awg_emit_kv_if_set "I4" "${_awc_awg[i4]:-}"
            _awg_emit_kv_if_set "I5" "${_awc_awg[i5]:-}"
            printf '\n[Peer]\n'
            printf 'PublicKey = %s\n' "${_awc_peer}"
            printf 'PresharedKey = %s\n' "${_awc_psk}"
            printf 'Endpoint = %s:%s\n' "${_awc_ip}" "${_awc_port}"
            printf 'AllowedIPs = %s\n' "${_awc_allowed}"
            if ((10#${_awc_ka} > 0)); then
                printf 'PersistentKeepalive = %s\n' "${_awc_ka}"
            fi
        } >"${_awc_conf}"
    ) &
    wait "$!" || _awc_rc=$?
    return "${_awc_rc}"
}

apply_outer_wg_link() {
    local iface="${1:?missing iface}"
    local kind="${2:?missing kind}"
    local fwmark="${3:?missing fwmark}"
    local priv_key_file="${4:?missing priv key file}"
    local psk_file="${5:?missing psk file}"
    local peer_key="${6:?missing peer key}"
    local ep_ip="${7:?missing ep ip}"
    local ep_port="${8:?missing ep port}"
    local allowed_ips="${9:?missing allowed ips}"
    local awg_json="${10:-}"
    local keepalive
    keepalive="$(_wg_effective_ws_keepalive)"

    if [[ "${kind}" == "wireguard" ]]; then
        local wg_rc=0
        run_wg set "${iface}" \
            fwmark "${fwmark}" \
            private-key "${priv_key_file}" \
            peer "${peer_key}" \
            preshared-key "${psk_file}" \
            endpoint "${ep_ip}:${ep_port}" \
            allowed-ips "${allowed_ips}" \
            persistent-keepalive "${keepalive}" || wg_rc=$?
        ((wg_rc == 0)) && wg_transfer_state_clear "${iface}"
        return "${wg_rc}"
    fi

    # Validate & extract all fields BEFORE creating temp dir so early
    # errors never leak secret files when invoked inside $(...).
    local priv_key="" psk_val=""
    # shellcheck disable=SC2034
    local -A awg=()
    _awg_load_and_validate_params "${iface}" "${priv_key_file}" \
        "${psk_file}" "${awg_json}" priv_key psk_val awg || return 1

    local tmp_dir tmp_trap="" conf_f rc=0
    gcm_mktemp_dir tmp_dir tmp_trap || return 1
    conf_f="${tmp_dir}/${iface}.awg.conf"
    _awg_write_conf_file "${conf_f}" "${priv_key}" "${fwmark}" "${peer_key}" \
        "${psk_val}" "${ep_ip}" "${ep_port}" "${allowed_ips}" awg \
        "${keepalive}" || rc=$?
    if ((rc == 0)); then
        run_wg_kind amneziawg setconf "${iface}" "${conf_f}" || rc=$?
    fi
    ((rc == 0)) && wg_transfer_state_clear "${iface}"
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
    return "${rc}"
}

wg_compute_outer_mtu() {
    local _wco_ep_ip="${1:?missing endpoint ip}"
    local _wco_mark="${2:-${MARK_INET:-${GCM_FWMARK_INET_DEFAULT}}}"
    local _wco_extra="${3:-0}"
    local _wco_out="${4:-}"
    [[ "${_wco_extra}" =~ ^[0-9]+$ ]] || _wco_extra=0
    local _wco_key="${_wco_ep_ip}|${_wco_mark}"
    local _wco_wan_mtu=""
    if ((_GCM_HOST_LINK_MTU_LOADED == 1)) &&
        [[ -n "${_GCM_OUTER_WAN_MTU_CACHE[${_wco_key}]:-}" ]]; then
        _wco_wan_mtu="${_GCM_OUTER_WAN_MTU_CACHE[${_wco_key}]}"
    else
        local _wco_route_line=""
        _wco_wan_mtu=1500
        IFS= read -r _wco_route_line < <(
            run_ip route get "${_wco_ep_ip}" mark "${_wco_mark}" \
                2>/dev/null || true
        ) || true
        local _wco_mtu_re='(^|[[:space:]])mtu[[:space:]]+([0-9]+)'
        local _wco_dev_re='[[:space:]]dev[[:space:]]+([^[:space:]]+)'
        if [[ "${_wco_route_line}" =~ ${_wco_mtu_re} ]]; then
            _wco_wan_mtu="${BASH_REMATCH[2]}"
        elif [[ "${_wco_route_line}" =~ ${_wco_dev_re} ]]; then
            local _wco_dev="${BASH_REMATCH[1]}" _wco_found=""
            if ((_GCM_HOST_LINK_MTU_LOADED == 1)) &&
                [[ -n "${_GCM_HOST_LINK_MTU[${_wco_dev}]:-}" ]]; then
                _wco_found="${_GCM_HOST_LINK_MTU[${_wco_dev}]}"
            else
                wg_get_iface_mtu "${_wco_dev}" "" _wco_found
            fi
            [[ -n "${_wco_found}" ]] && _wco_wan_mtu="${_wco_found}"
        fi
        if ((_GCM_HOST_LINK_MTU_LOADED == 1)); then
            _GCM_OUTER_WAN_MTU_CACHE["${_wco_key}"]="${_wco_wan_mtu}"
        fi
    fi
    local _wco_mtu=$((_wco_wan_mtu - _GCM_WG_OVERHEAD - 10#${_wco_extra}))
    if ((10#${_wco_extra} == 0 && _wco_mtu < _GCM_MIN_MTU)); then
        _wco_mtu="${_GCM_MIN_MTU}"
    fi
    ((_wco_mtu >= 576)) ||
        die "Computed outer MTU ${_wco_mtu} (< 576) is unusable" \
            "(wan=${_wco_wan_mtu}, extra_overhead=${_wco_extra})."
    if [[ -n "${_wco_out}" ]]; then
        printf -v "${_wco_out}" '%d' "${_wco_mtu}"
    else
        printf '%d\n' "${_wco_mtu}"
    fi
}

wg_compute_direct_wan_mtu() {
    local route_line="" wan_mtu=1500
    IFS= read -r route_line < <(
        run_ip -4 route get 1.1.1.1 2>/dev/null || true
    ) || true
    local dev_re='[[:space:]]dev[[:space:]]+([^[:space:]]+)'
    if [[ "${route_line}" =~ (^|[[:space:]])mtu[[:space:]]+([0-9]+) ]]; then
        wan_mtu="${BASH_REMATCH[2]}"
    elif [[ "${route_line}" =~ ${dev_re} ]]; then
        local found_mtu=""
        wg_get_iface_mtu "${BASH_REMATCH[1]}" "" found_mtu
        [[ -n "${found_mtu}" ]] && wan_mtu="${found_mtu}"
    fi
    local mtu=$((wan_mtu - _GCM_WG_OVERHEAD))
    ((mtu >= 576)) ||
        die "Computed direct-WAN MTU ${mtu} (< 576) is unusable" \
            "(wan=${wan_mtu})."
    printf '%d\n' "${mtu}"
}

wg_compute_inner_mtu() {
    local outer_iface="${1:?missing outer iface}"
    local netns_name="${2:-}"
    local outer_mtu=""
    wg_get_iface_mtu "${outer_iface}" "${netns_name}" outer_mtu
    outer_mtu="${outer_mtu:-1420}"
    local mtu=$((outer_mtu - _GCM_WG_OVERHEAD))
    printf '%d\n' "${mtu}"
}

# Prepended with _GCM_JQ_VALIDATE_DEFS (lib/validate.sh) at invocation to share
# parse_subnet, valid_b64_key, parse_ipv4, ipv4_int, is_unicast, and valid_port
# predicates. Those predicates use Oniguruma \A/\z anchors (not ^/$) so
# embedded newlines cannot inject WireGuard config lines, and parse_subnet uses
# pow(2; 32 - $pref) with floor for CIDR math (IEEE-754 doubles are exact for
# 32-bit integers).
readonly _WG_JQ_RENDER_PEERS='
($subnet | parse_subnet) as $sub |
select($sub != null) |
objects | .peers | arrays | .[] | objects |
select(
    (.wg_p2p_pubkey | type) == "string" and
    (.assigned_ip | type) == "string"
) |
.wg_p2p_pubkey as $pub |
.assigned_ip as $aip_raw |
(if (.endpoint_ip | type) == "string" then .endpoint_ip else "" end)
    as $ep_ip |
.endpoint_port as $ep_port_val |
(if ($ep_port_val | type) == "string" or
    ($ep_port_val | type) == "number" then
    ($ep_port_val | tostring)
else "" end) as $ep_port_str |
select([$pub, $aip_raw, $ep_ip, $ep_port_str] |
    any(.[]; test("[|\\r\\n]")) | not) |
select($pub != $own_pub and ($pub | valid_b64_key)) |
($aip_raw | rtrimstr("/32")) as $aip_bare |
($aip_bare | parse_ipv4) as $aip_o |
select($aip_o != null and
    ((($aip_o | ipv4_int) / $sub.div | floor) == $sub.net)) |
($ep_ip | parse_ipv4) as $ep_o |
"\n[Peer]\nPublicKey = \($pub)\nAllowedIPs = \($aip_bare)/32" +
(if $ep_o != null and ($ep_o | is_unicast) and
    ($ep_port_val | valid_port) then
    (if ($ep_port_val | type) == "number" then
        ($ep_port_val | floor)
    else
        ($ep_port_val | sub("\\A0+"; "") | tonumber)
    end) as $ep_port_norm |
    "\nEndpoint = \($ep_ip):\($ep_port_norm)" +
    (if $keepalive > 0 then "\nPersistentKeepalive = \($keepalive)"
    else "" end)
else "" end)
'

wg_apply_peers() {
    local iface="${1:?missing wg iface}"
    local priv_key_file="${2:?missing priv key file}"
    local listen_port="${3:-0}"
    local peers_json_file="${4:-}"
    local fwmark="${5:-}"

    local own_pub cur_peers_raw cur_count=0
    own_pub="$(run_wg pubkey <"${priv_key_file}")"
    cur_peers_raw="$(run_wg show "${iface}" peers 2>/dev/null || true)"
    if [[ -n "${cur_peers_raw}" ]]; then
        local _p
        while IFS= read -r _p; do
            [[ -n "${_p}" ]] && cur_count=$((cur_count + 1))
        done <<<"${cur_peers_raw}"
    fi

    local norm_port="0" peers_hash="" fp
    if is_valid_port "${listen_port}"; then
        norm_port="${listen_port}"
    fi
    if [[ -n "${peers_json_file}" && -r "${peers_json_file}" ]]; then
        peers_hash="$(openssl dgst -sha256 -r "${peers_json_file}")"
        peers_hash="${peers_hash%% *}"
    fi
    local p2p_ka="${P2P_KEEPALIVE_SEC:-0}"
    fp="$(gcm_fp_hash "${iface}" "${own_pub}" "${norm_port}" \
        "${P2P_SUBNET:-}" "${peers_hash}" "${fwmark}" "${p2p_ka}")"
    if ((cur_count > 0)) && gcm_fp_matches "wg_peers" "${fp}"; then
        log_debug "wg_peers fingerprint unchanged; skipping wg syncconf."
        return 0
    fi

    local tmp_dir tmp_trap="" cfg_file priv_key
    gcm_mktemp_dir tmp_dir tmp_trap
    cfg_file="${tmp_dir}/${iface}.conf"
    priv_key="$(<"${priv_key_file}")"
    priv_key="${priv_key//[$'\n\r ']/}"
    (
        umask 077
        {
            printf '[Interface]\n'
            printf 'PrivateKey = %s\n' "${priv_key}"
            printf 'ListenPort = %s\n' "${norm_port}"
            if [[ -n "${fwmark}" ]]; then
                printf 'FwMark = %s\n' "${fwmark}"
            fi
        } >"${cfg_file}"
    )

    local target_has_peers=0
    if [[ -n "${peers_json_file}" && -r "${peers_json_file}" ]]; then
        # jq -r -e exits 0 only if at least one non-null/non-false peer block
        # is emitted; use that exit status to set target_has_peers so we run
        # wg syncconf when both current and target have peers, else setconf.
        if jq -r -e \
            --arg own_pub "${own_pub}" \
            --arg subnet "${P2P_SUBNET:-}" \
            --argjson keepalive "$((10#${p2p_ka}))" \
            "${_GCM_JQ_VALIDATE_DEFS}${_WG_JQ_RENDER_PEERS}" \
            "${peers_json_file}" >>"${cfg_file}" 2>/dev/null; then
            target_has_peers=1
        fi
    fi

    local apply_rc=0
    if ((cur_count == 0 || target_has_peers == 0)); then
        run_wg setconf "${iface}" "${cfg_file}" || apply_rc=$?
    else
        run_wg syncconf "${iface}" "${cfg_file}" || apply_rc=$?
    fi
    if ((apply_rc != 0)); then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return 1
    fi
    gcm_fp_write "wg_peers" "${fp}"
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}

_wg_show_field() {
    local field="$1"
    local iface="$2"
    local netns_name="${3:-}"
    local kind="${4:-}"
    if [[ -z "${kind}" ]]; then
        kind="$(wg_link_kind "${iface}" "${netns_name}")"
    fi
    if [[ -n "${netns_name}" ]]; then
        ns_wg_kind "${netns_name}" "${kind:-wireguard}" \
            show "${iface}" "${field}" 2>/dev/null || true
    else
        run_wg_kind "${kind:-wireguard}" \
            show "${iface}" "${field}" 2>/dev/null || true
    fi
}

wg_latest_handshakes() {
    _wg_show_field latest-handshakes "$1" "${2:-}" "${3:-}"
}

_monotonic_sec() {
    local _ms_out="${1:-}"
    local _ms_up _ms_rest
    IFS='.' read -r _ms_up _ms_rest </proc/uptime
    if [[ -n "${_ms_out}" ]]; then
        printf -v "${_ms_out}" '%s' "${_ms_up}"
    else
        printf '%s\n' "${_ms_up}"
    fi
}

wg_transfer_stats() {
    _wg_show_field transfer "$1" "${2:-}" "${3:-}"
}

_wg_transfer_state_path() {
    local iface="$1"
    local netns_name="${2:-}"
    local peer_pub="${3:-}"
    local run_dir="${4:-${GCM_RUN_DIR:-$(gcm_default_run_dir)}}"
    local safe_id="${iface}"
    [[ -n "${netns_name}" ]] && safe_id="${netns_name}_${iface}"
    if [[ -n "${peer_pub}" ]]; then
        local safe_pub="${peer_pub//[^A-Za-z0-9]/}"
        safe_id="${safe_id}_${safe_pub:0:16}"
    fi
    safe_id="${safe_id//[^A-Za-z0-9._-]/_}"
    printf '%s/wg_transfer_%s.state\n' "${run_dir}" "${safe_id}"
}

wg_transfer_state_clear() {
    local iface="${1:-}"
    local netns_name="${2:-}"
    local peer_pub="${3:-}"
    local run_dir="${4:-${GCM_RUN_DIR:-$(gcm_default_run_dir)}}"
    [[ -d "${run_dir}" ]] || return 0
    if [[ -n "${iface}" && -n "${peer_pub}" ]]; then
        local state_f=""
        state_f="$(_wg_transfer_state_path "${iface}" "${netns_name}" \
            "${peer_pub}" "${run_dir}")"
        force_remove "${state_f}"
        return 0
    fi
    local had_nullglob=0
    shopt -q nullglob && had_nullglob=1
    shopt -s nullglob
    local -a matches=()
    if [[ -z "${iface}" ]]; then
        matches=("${run_dir}"/wg_transfer_*.state)
    else
        local safe_id="${iface}"
        [[ -n "${netns_name}" ]] && safe_id="${netns_name}_${iface}"
        safe_id="${safe_id//[^A-Za-z0-9._-]/_}"
        matches=(
            "${run_dir}/wg_transfer_${safe_id}.state"
            "${run_dir}/wg_transfer_${safe_id}"_*.state
        )
    fi
    ((had_nullglob == 0)) && shopt -u nullglob
    if ((${#matches[@]} > 0)); then
        force_remove "${matches[@]}"
    fi
}

_wg_peer_tx_stalled() {
    local iface="$1"
    local netns_name="$2"
    local link_kind="$3"
    local target_pub="$4"
    local hs_ts="$5"
    local t_pub rx="" tx="" found=0
    while IFS=$'\t' read -r t_pub rx tx; do
        [[ "${t_pub}" == "${target_pub}" ]] || continue
        if [[ "${rx}" =~ ^[0-9]+$ && "${tx}" =~ ^[0-9]+$ ]]; then
            found=1
        fi
        break
    done < <(wg_transfer_stats "${iface}" "${netns_name}" "${link_kind}")
    # Fail closed if transfer counters cannot be read for this peer.
    ((found == 1)) || return 0

    local state_file prev_pub="" prev_ts="" prev_rx="" prev_tx=""
    state_file="$(_wg_transfer_state_path "${iface}" "${netns_name}" \
        "${target_pub}")"
    if [[ -r "${state_file}" ]]; then
        IFS=$'\t' read -r prev_pub prev_ts prev_rx prev_tx <"${state_file}" ||
            true
    fi
    # With WS_KEEPALIVE_SEC=0, treat an aged handshake as stalled only when
    # tx grows while rx stays frozen across checks for the same handshake.
    if [[ "${prev_pub}" == "${target_pub}" && "${prev_ts}" == "${hs_ts}" &&
        "${prev_rx}" =~ ^[0-9]+$ && "${prev_tx}" =~ ^[0-9]+$ ]]; then
        if ((10#${tx} > 10#${prev_tx} && 10#${rx} == 10#${prev_rx})); then
            return 0
        fi
    fi
    local payload write_err=""
    printf -v payload '%s\t%s\t%s\t%s\n' \
        "${target_pub}" "${hs_ts}" "${rx}" "${tx}"
    if ! write_err="$(
        write_file_atomic "${state_file}" "0600" "${payload}" 2>&1
    )"; then
        write_err="$(sanitize_log_value "${write_err}" 200)"
        log_warn "Failed to write transfer state ${state_file}:" \
            "${write_err}"
    fi
    return 1
}

wg_has_stale_handshake() {
    local stale_sec="${1:?missing stale sec}"
    local iface="${2:?missing iface}"
    local netns_name="${3:-}"
    local expected_peer="${4:-}"
    local link_kind="${5:-}"
    if ((10#${stale_sec} == 0)); then
        return 1
    fi
    local ws_ka
    ws_ka="$(_wg_effective_ws_keepalive)"
    [[ "${ws_ka}" =~ ^[0-9]+$ ]] || ws_ka=0
    local now
    printf -v now '%(%s)T' -1
    if gcm_is_android || ((EUID == 0)); then
        # Pre-warm parent-shell wg binary cache before the subshell below.
        local _wg_warm=""
        gcm_resolve_wg_bin "${link_kind:-wireguard}" _wg_warm || true
    fi
    local seen_peer=0
    local pub ts
    while IFS=$'\t' read -r pub ts; do
        [[ -n "${pub}" && -n "${ts}" ]] || continue
        [[ -z "${expected_peer}" || "${pub}" == "${expected_peer}" ]] ||
            continue
        [[ "${ts}" =~ ^[0-9]+$ ]] || continue
        seen_peer=1
        # Never completed a handshake: fail immediately regardless of keepalive.
        if ((ts == 0)); then
            return 0
        fi
        if ((now - ts >= stale_sec)); then
            if ((10#${ws_ka} == 0)); then
                # Gate aged handshakes on tx stall when keepalive is disabled;
                # age-only checks falsely tear down healthy idle/Doze tunnels.
                if _wg_peer_tx_stalled "${iface}" "${netns_name}" \
                    "${link_kind}" "${pub}" "${ts}"; then
                    return 0
                fi
            else
                return 0
            fi
        fi
    done < <(wg_latest_handshakes "${iface}" "${netns_name}" "${link_kind}")
    # Fail closed: treat missing peers or wg show errors as stale.
    if ((seen_peer == 0)); then
        return 0
    fi
    return 1
}

wg_wait_handshake() {
    local iface="${1:?missing iface}"
    local wait_sec="${2:-15}"
    local netns_name="${3:-}"
    local expected_peer="${4:-}"
    local link_kind="${5:-}"
    local now_sec
    _monotonic_sec now_sec
    local deadline=$((now_sec + wait_sec))
    while true; do
        if [[ -z "${link_kind}" ]]; then
            link_kind="$(wg_link_kind "${iface}" "${netns_name}")"
        fi
        if gcm_is_android || ((EUID == 0)); then
            # Pre-warm parent-shell wg binary cache before the subshell below.
            local _wg_warm=""
            gcm_resolve_wg_bin "${link_kind:-wireguard}" _wg_warm || true
        fi
        local pub ts
        while IFS=$'\t' read -r pub ts; do
            [[ -n "${pub}" && "${ts}" =~ ^[0-9]+$ ]] || continue
            [[ -z "${expected_peer}" || "${pub}" == "${expected_peer}" ]] ||
                continue
            if ((ts > 0)); then
                return 0
            fi
        done < <(wg_latest_handshakes "${iface}" "${netns_name}" \
            "${link_kind:-wireguard}")
        _monotonic_sec now_sec
        if ((now_sec >= deadline)); then
            return 1
        fi
        sleep 0.2
    done
}

wg_wait_handshake_or_die() {
    local iface="${1:?missing iface}"
    local wait_sec="${2:-15}"
    local netns_name="${3:-}"
    local expected_peer="${4:-}"
    local link_kind="${5:-}"
    local ctx="${6:-${iface} handshake}"
    if ! wg_wait_handshake "${iface}" "${wait_sec}" "${netns_name}" \
        "${expected_peer}" "${link_kind}"; then
        die "Timed out after ${wait_sec}s waiting for ${ctx};" \
            "check connectivity or HANDSHAKE_WAIT_SEC."
    fi
}
