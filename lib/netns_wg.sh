# shellcheck shell=bash
# Kernel WireGuard interfaces, ns_p2p isolation, MTU sizing, and reconciler.

[[ -n "${_GCM_NETNS_WG_LOADED:-}" ]] && return 0
readonly _GCM_NETNS_WG_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_self%/*}"
    unset _gcm_self
fi
# shellcheck source=../lib/routing_fw.sh
source "${GCM_LIB_DIR}/routing_fw.sh"
# shellcheck source=../lib/p2p_control.sh
source "${GCM_LIB_DIR}/p2p_control.sh"
# shellcheck source=../lib/apps_pf.sh
source "${GCM_LIB_DIR}/apps_pf.sh"

readonly GCM_P2P_NS="ns_p2p"
readonly GCM_IF_INET="ws-inet"
readonly GCM_IF_WSP2P="ws-p2p"
readonly GCM_IF_P2P="wg-p2p"
readonly GCM_RECONCILE_LOCK="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
readonly GCM_P2P_SYNC_LOCK="${GCM_P2P_SYNC_LOCK:-/run/gcm/p2p_sync.lock}"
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
    done < <(_run_ip -4 route show table main 2>/dev/null || true)
    return 0
}

declare -gA _GCM_HOST_LINK_MTU=()
declare -gA _GCM_OUTER_WAN_MTU_CACHE=()
_GCM_HOST_LINK_MTU_LOADED=0

_wg_host_links_snapshot() {
    _GCM_HOST_LINK_MTU=()
    _GCM_OUTER_WAN_MTU_CACHE=()
    _GCM_HOST_LINK_MTU_LOADED=1
    local _hl_raw="" _hl_line _hl_name
    local _hl_mtu_re='[[:space:]]mtu[[:space:]]+([0-9]+)'
    _hl_raw="$(_run_ip -o link show 2>/dev/null || true)"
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

_wg_host_links_clear() {
    _GCM_HOST_LINK_MTU=()
    _GCM_OUTER_WAN_MTU_CACHE=()
    _GCM_HOST_LINK_MTU_LOADED=0
}

_wg_get_iface_mtu() {
    local _gm_iface="$1"
    local _gm_ns="${2:-}"
    local _gm_out="${3:-}"
    local _gm_info="" _gm_mtu=""
    if [[ -n "${_gm_ns}" ]]; then
        _gm_info="$(_ns_ip "${_gm_ns}" link show dev "${_gm_iface}" \
            2>/dev/null || true)"
    else
        _gm_info="$(_run_ip link show dev "${_gm_iface}" 2>/dev/null || true)"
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

_wg_link_exists() {
    local iface="${1:?missing iface}"
    local ns="${2:-}"
    if [[ -n "${ns}" ]]; then
        _ns_ip "${ns}" link show dev "${iface}" >/dev/null 2>&1
    else
        _run_ip link show dev "${iface}" >/dev/null 2>&1
    fi
}

_wg_link_kind_mtu() {
    local _lkm_iface="${1:?missing iface}"
    local _lkm_ns="${2:-}"
    local _lkm_kind_out="${3:-}"
    local _lkm_mtu_out="${4:-}"
    local _lkm_raw="" _lkm_kind="" _lkm_mtu=""
    if [[ -n "${_lkm_ns}" ]]; then
        _lkm_raw="$(
            _ns_ip "${_lkm_ns}" -j -d link show dev "${_lkm_iface}" \
                2>/dev/null || true
        )"
    else
        _lkm_raw="$(
            _run_ip -j -d link show dev "${_lkm_iface}" 2>/dev/null || true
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

_wg_link_kind() {
    local _lk_kind=""
    _wg_link_kind_mtu "${1:?missing iface}" "${2:-}" _lk_kind
    [[ -n "${_lk_kind}" ]] && printf '%s\n' "${_lk_kind}"
    return 0
}

_wg_tool_for_kind() {
    local kind="${1:-wireguard}"
    if [[ "${kind}" == "amneziawg" ]]; then
        printf 'awg\n'
    else
        printf 'wg\n'
    fi
}

_run_wg_kind() {
    local kind="${1:?missing kind}"
    shift
    local tool
    tool="$(_wg_tool_for_kind "${kind}")"
    log_debug "${tool} $*"
    "${tool}" "$@"
}

_ns_wg_kind() {
    local ns="${1:?missing netns}"
    local kind="${2:?missing kind}"
    shift 2
    local tool
    tool="$(_wg_tool_for_kind "${kind}")"
    log_debug "netns(${ns}): ${tool} $*"
    nsenter --net="/run/netns/${ns}" -- "${tool}" "$@"
}

_awg_preflight() {
    command -v awg >/dev/null 2>&1 ||
        die "WS_PROTOCOL=amneziawg requires 'awg' (net-vpn/amneziawg-tools)."
    if [[ ! -d /sys/module/amneziawg ]]; then
        modprobe amneziawg 2>/dev/null || true
    fi
    if [[ ! -d /sys/module/amneziawg ]]; then
        local probe
        printf -v probe 'awg_%x' "${BASHPID}"
        if _run_ip link add "${probe}" type amneziawg 2>/dev/null; then
            _run_ip link del "${probe}" 2>/dev/null || true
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

_apply_outer_wg_link() {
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

    if [[ "${kind}" == "wireguard" ]]; then
        _run_wg set "${iface}" \
            fwmark "${fwmark}" \
            private-key "${priv_key_file}" \
            peer "${peer_key}" \
            preshared-key "${psk_file}" \
            endpoint "${ep_ip}:${ep_port}" \
            allowed-ips "${allowed_ips}" \
            persistent-keepalive 25
        return 0
    fi

    [[ -n "${awg_json}" && -r "${awg_json}" ]] ||
        die "Missing resolved AmneziaWG preset JSON for ${iface}."
    [[ -r "${priv_key_file}" && -r "${psk_file}" ]] ||
        die "Missing WireGuard key/psk files for ${iface}."

    # Validate & extract all fields BEFORE creating temp dir so early
    # errors never leak secret files when invoked inside $(...).
    local priv_key psk_val
    priv_key="$(<"${priv_key_file}")"
    priv_key="${priv_key//[$'\r\n ']/}"
    psk_val="$(<"${psk_file}")"
    psk_val="${psk_val//[$'\r\n ']/}"
    is_valid_b64_key "${priv_key}" || die "Invalid private key for ${iface}."
    is_valid_b64_key "${psk_val}" || die "Invalid preshared key for ${iface}."

    local jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4 i1 i2 i3 i4 i5
    local jq_fd="" jq_pid="" jq_rc=0 read_rc=0
    exec {jq_fd}< <(
        jq -j '
            [
                (.jc // 0),
                (.jmin // 0),
                (.jmax // 0),
                (.s1 // 0),
                (.s2 // 0),
                (.s3 // 0),
                (.s4 // 0),
                (.h1 // ""),
                (.h2 // ""),
                (.h3 // ""),
                (.h4 // ""),
                (.i1 // ""),
                (.i2 // ""),
                (.i3 // ""),
                (.i4 // ""),
                (.i5 // "")
            ] | map(
                tostring |
                if contains("\u0000") then
                    error("NUL byte in AWG field")
                else . end
            ) | .[] | . + "\u0000"
        ' "${awg_json}"
    )
    jq_pid=$!
    {
        IFS= read -r -d '' jc &&
            IFS= read -r -d '' jmin &&
            IFS= read -r -d '' jmax &&
            IFS= read -r -d '' s1 &&
            IFS= read -r -d '' s2 &&
            IFS= read -r -d '' s3 &&
            IFS= read -r -d '' s4 &&
            IFS= read -r -d '' h1 &&
            IFS= read -r -d '' h2 &&
            IFS= read -r -d '' h3 &&
            IFS= read -r -d '' h4 &&
            IFS= read -r -d '' i1 &&
            IFS= read -r -d '' i2 &&
            IFS= read -r -d '' i3 &&
            IFS= read -r -d '' i4 &&
            IFS= read -r -d '' i5
    } <&"${jq_fd}" || read_rc=$?
    exec {jq_fd}<&-
    wait "${jq_pid}" || jq_rc=$?
    if ((jq_rc != 0 || read_rc != 0)); then
        die "Failed to parse AmneziaWG preset JSON for ${iface}."
    fi

    local fk fv
    for fk in h1 h2 h3 h4 i1 i2 i3 i4 i5; do
        fv="${!fk}"
        if [[ -n "${fv}" ]] &&
            ! is_printable_single_line_ascii "${fv}" 4096; then
            die "Non-printable AmneziaWG field ${fk^^} for ${iface}."
        fi
    done

    local tmp_dir tmp_trap="" conf_f rc=0
    gcm_mktemp_dir tmp_dir tmp_trap
    conf_f="${tmp_dir}/${iface}.awg.conf"
    (
        gcm_init_traps
        umask 077
        {
            printf '[Interface]\n'
            printf 'PrivateKey = %s\n' "${priv_key}"
            printf 'FwMark = %s\n' "${fwmark}"
            _awg_emit_kv_if_set "Jc" "${jc}"
            _awg_emit_kv_if_set "Jmin" "${jmin}"
            _awg_emit_kv_if_set "Jmax" "${jmax}"
            _awg_emit_kv_if_set "S1" "${s1}"
            _awg_emit_kv_if_set "S2" "${s2}"
            _awg_emit_kv_if_set "S3" "${s3}"
            _awg_emit_kv_if_set "S4" "${s4}"
            _awg_emit_kv_if_set "H1" "${h1}"
            _awg_emit_kv_if_set "H2" "${h2}"
            _awg_emit_kv_if_set "H3" "${h3}"
            _awg_emit_kv_if_set "H4" "${h4}"
            _awg_emit_kv_if_set "I1" "${i1}"
            _awg_emit_kv_if_set "I2" "${i2}"
            _awg_emit_kv_if_set "I3" "${i3}"
            _awg_emit_kv_if_set "I4" "${i4}"
            _awg_emit_kv_if_set "I5" "${i5}"
            printf '\n[Peer]\n'
            printf 'PublicKey = %s\n' "${peer_key}"
            printf 'PresharedKey = %s\n' "${psk_val}"
            printf 'Endpoint = %s:%s\n' "${ep_ip}" "${ep_port}"
            printf 'AllowedIPs = %s\n' "${allowed_ips}"
            printf 'PersistentKeepalive = 25\n'
        } >"${conf_f}"
    ) &
    wait "$!" || rc=$?
    if ((rc == 0)); then
        _run_wg_kind amneziawg setconf "${iface}" "${conf_f}" || rc=$?
    fi
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
    return "${rc}"
}

wg_compute_outer_mtu() {
    local _wco_ep_ip="${1:?missing endpoint ip}"
    local _wco_mark="${2:-${MARK_INET:-0x51801}}"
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
            _run_ip route get "${_wco_ep_ip}" mark "${_wco_mark}" \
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
                _wg_get_iface_mtu "${_wco_dev}" "" _wco_found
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
        _run_ip -4 route get 1.1.1.1 2>/dev/null || true
    ) || true
    local dev_re='[[:space:]]dev[[:space:]]+([^[:space:]]+)'
    if [[ "${route_line}" =~ (^|[[:space:]])mtu[[:space:]]+([0-9]+) ]]; then
        wan_mtu="${BASH_REMATCH[2]}"
    elif [[ "${route_line}" =~ ${dev_re} ]]; then
        local found_mtu=""
        _wg_get_iface_mtu "${BASH_REMATCH[1]}" "" found_mtu
        [[ -n "${found_mtu}" ]] && wan_mtu="${found_mtu}"
    fi
    local mtu=$((wan_mtu - _GCM_WG_OVERHEAD))
    ((mtu >= 576)) ||
        die "Computed direct-WAN MTU ${mtu} (< 576) is unusable" \
            "(wan=${wan_mtu})."
    printf '%d\n' "${mtu}"
}

_ns_ip() {
    local ns="${1:?missing netns}"
    shift
    log_debug "netns(${ns}): ip $*"
    nsenter --net="/run/netns/${ns}" -- ip "$@"
}

_ns_wg() {
    local ns="${1:?missing netns}"
    shift
    log_debug "netns(${ns}): wg $*"
    nsenter --net="/run/netns/${ns}" -- wg "$@"
}

_run_wg() {
    log_debug "wg $*"
    wg "$@"
}

wg_compute_inner_mtu() {
    local outer_iface="${1:?missing outer iface}"
    local netns_name="${2:-}"
    local outer_mtu=""
    _wg_get_iface_mtu "${outer_iface}" "${netns_name}" outer_mtu
    outer_mtu="${outer_mtu:-1420}"
    local mtu=$((outer_mtu - _GCM_WG_OVERHEAD))
    printf '%d\n' "${mtu}"
}

wg_apply_peers() {
    local iface="${1:?missing wg iface}"
    local priv_key_file="${2:?missing priv key file}"
    local listen_port="${3:-0}"
    local peers_json_file="${4:-}"

    local own_pub cur_peers_raw cur_count=0
    own_pub="$(_run_wg pubkey <"${priv_key_file}")"
    cur_peers_raw="$(_run_wg show "${iface}" peers 2>/dev/null || true)"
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
    fp="$(_gcm_fp_hash "${iface}" "${own_pub}" "${norm_port}" \
        "${P2P_SUBNET:-}" "${peers_hash}")"
    if ((cur_count > 0)) && _gcm_fp_matches "wg_peers" "${fp}"; then
        log_debug "wg_peers fingerprint unchanged; skipping wg syncconf."
        return 0
    fi

    local tmp_dir tmp_trap="" cfg_file priv_key
    gcm_mktemp_dir tmp_dir tmp_trap
    cfg_file="${tmp_dir}/${iface}.conf"
    priv_key="$(<"${priv_key_file}")"
    priv_key="${priv_key//[$'\n\r ']/}"
    {
        printf '[Interface]\n'
        printf 'PrivateKey = %s\n' "${priv_key}"
        if is_valid_port "${listen_port}"; then
            printf 'ListenPort = %s\n' "${listen_port}"
        else
            printf 'ListenPort = 0\n'
        fi
    } >"${cfg_file}"

    local target_count=0
    if [[ -n "${peers_json_file}" && -r "${peers_json_file}" ]]; then
        local rows
        rows="$(
            jq -r '
                .peers[]? |
                [
                  (.wg_p2p_pubkey // ""),
                  (.assigned_ip // ""),
                  (.endpoint_ip // ""),
                  ((.endpoint_port // "") | tostring)
                ] |
                select(any(.[]; test("[|\\r\\n]")) | not) |
                join("|")
            ' "${peers_json_file}" 2>/dev/null || true
        )"
        local pub aip ep_ip ep_port
        while IFS='|' read -r pub aip ep_ip ep_port; do
            [[ -n "${pub}" ]] || continue
            [[ "${pub}" == "${own_pub}" ]] && continue
            is_valid_b64_key "${pub}" || continue
            [[ "${aip}" == */* ]] || aip="${aip}/32"
            local aip_addr="${aip%/*}" aip_pref="${aip#*/}"
            [[ "${aip_pref}" == "32" ]] || continue
            is_valid_ipv4 "${aip_addr}" || continue
            if ! _ipv4_cidrs_overlap "${P2P_SUBNET}" "${aip}"; then
                continue
            fi
            {
                printf '\n[Peer]\n'
                printf 'PublicKey = %s\n' "${pub}"
                printf 'AllowedIPs = %s\n' "${aip}"
                if is_valid_ipv4 "${ep_ip}" && is_valid_port "${ep_port}"; then
                    printf 'Endpoint = %s:%s\n' "${ep_ip}" "${ep_port}"
                    printf 'PersistentKeepalive = 25\n'
                fi
            } >>"${cfg_file}"
            target_count=$((target_count + 1))
        done <<<"${rows}"
    fi

    if ((cur_count == 0 || target_count == 0)); then
        _run_wg setconf "${iface}" "${cfg_file}"
    else
        _run_wg syncconf "${iface}" "${cfg_file}"
    fi
    _gcm_fp_write "wg_peers" "${fp}"
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
}

_wg_latest_handshakes() {
    local iface="$1"
    local netns_name="${2:-}"
    local kind="${3:-}"
    if [[ -z "${kind}" ]]; then
        kind="$(_wg_link_kind "${iface}" "${netns_name}")"
    fi
    if [[ -n "${netns_name}" ]]; then
        _ns_wg_kind "${netns_name}" "${kind:-wireguard}" \
            show "${iface}" latest-handshakes 2>/dev/null || true
    else
        _run_wg_kind "${kind:-wireguard}" \
            show "${iface}" latest-handshakes 2>/dev/null || true
    fi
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

wg_has_stale_handshake() {
    local stale_sec="${1:?missing stale sec}"
    local iface="${2:?missing iface}"
    local netns_name="${3:-}"
    local expected_peer="${4:-}"
    local link_kind="${5:-}"
    local now
    printf -v now '%(%s)T' -1
    local pub ts
    while IFS=$'\t' read -r pub ts; do
        [[ -n "${pub}" && -n "${ts}" ]] || continue
        [[ -z "${expected_peer}" || "${pub}" == "${expected_peer}" ]] ||
            continue
        [[ "${ts}" =~ ^[0-9]+$ ]] || continue
        if ((ts == 0 || now - ts >= stale_sec)); then
            return 0
        fi
    done < <(_wg_latest_handshakes "${iface}" "${netns_name}" "${link_kind}")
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
            link_kind="$(_wg_link_kind "${iface}" "${netns_name}")"
        fi
        local pub ts
        while IFS=$'\t' read -r pub ts; do
            [[ -n "${pub}" && "${ts}" =~ ^[0-9]+$ ]] || continue
            [[ -z "${expected_peer}" || "${pub}" == "${expected_peer}" ]] ||
                continue
            if ((ts > 0)); then
                return 0
            fi
        done < <(_wg_latest_handshakes "${iface}" "${netns_name}" \
            "${link_kind:-wireguard}")
        _monotonic_sec now_sec
        if ((now_sec >= deadline)); then
            return 1
        fi
        sleep 0.2
    done
}

_configure_ws_inet_dev() {
    local cfg_dir="$1"
    local node_json="$2"
    local init_json="$3"
    local awg_json="${4:-}"

    local ep_ip ep_port peer_key srv_v6 robert_dns psk_inet awg_s4=0
    local proto="${WS_PROTOCOL:-wireguard}"
    ep_ip="$(jq -r '.endpoint_ip // empty' "${node_json}")"
    ep_port="$(jq -r '.port // empty' "${node_json}")"
    peer_key="$(jq -r '.wg_pubkey // empty' "${node_json}")"
    srv_v6="$(jq -r '.srv_ipv6 // 0' "${node_json}")"
    robert_dns="$(jq -r '.data.config.DNS // "10.255.255.1"' "${init_json}")"
    robert_dns="${robert_dns%%,*}"
    [[ -n "${robert_dns}" ]] || robert_dns="10.255.255.1"
    if [[ "${proto}" == "amneziawg" && -n "${awg_json}" &&
        -r "${awg_json}" ]]; then
        awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
    fi

    is_valid_ipv4 "${ep_ip}" ||
        die "Invalid endpoint_ip from API: $(sanitize_log_value "${ep_ip}")"
    is_valid_port "${ep_port}" ||
        die "Invalid port from API: $(sanitize_log_value "${ep_port}")"
    is_valid_b64_key "${peer_key}" || die "Invalid wg_pubkey from API."
    [[ "${srv_v6}" =~ ^[01]$ ]] ||
        die "Invalid srv_ipv6 from API: $(sanitize_log_value "${srv_v6}")"
    if [[ "${robert_dns}" == *:* ]]; then
        local _u
        ipv6_expand_bytes "${robert_dns}" _u ||
            die "Invalid DNS IPv6 from API:" \
                "$(sanitize_log_value "${robert_dns}")"
    else
        is_valid_ipv4 "${robert_dns}" ||
            die "Invalid DNS IPv4 from API:" \
                "$(sanitize_log_value "${robert_dns}")"
    fi

    local psk_file="${cfg_dir}/wg_inet.psk"
    psk_inet="$(jq -r '.data.config.PresharedKey // empty' "${init_json}")"
    is_valid_b64_key "${psk_inet}" ||
        die "Invalid PresharedKey from WgConfigs/init."
    write_file_atomic "${psk_file}" "0600" "${psk_inet}"$'\n'

    local pub_inet cidr_v4 cidr_v6="" ip_v4 ip_v6=""
    pub_inet="$(<"${cfg_dir}/wg_inet.pub")"
    cidr_v4="$(jq -r '.data.config.HashedCIDR[0]' "${init_json}")"
    ip_v4="$(derive_hashed_ip "${pub_inet}" "${cidr_v4}")"

    local outer_mtu
    outer_mtu="$(wg_compute_outer_mtu "${ep_ip}" "${MARK_INET}" "${awg_s4}")"

    local allowed_ips="0.0.0.0/0" effective_v6=0
    if ((srv_v6 == 1 && outer_mtu < _GCM_MIN_MTU)); then
        log_warn "ws-inet outer MTU ${outer_mtu} < ${_GCM_MIN_MTU}" \
            "(AWG S4=${awg_s4}); disabling IPv6 on ws-inet (RFC 8200)."
    elif ((srv_v6 == 1)); then
        cidr_v6="$(jq -r '.data.config.HashedCIDRv6[0] // empty' \
            "${init_json}")"
        if [[ -n "${cidr_v6}" ]]; then
            ip_v6="$(derive_hashed_ip "${pub_inet}" "${cidr_v6}")"
            allowed_ips="0.0.0.0/0, ::/0"
            effective_v6=1
        fi
    fi

    if command -v sysctl >/dev/null 2>&1; then
        sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1 || true
    fi

    if _wg_link_exists "${GCM_IF_INET}"; then
        local cur_kind
        cur_kind="$(_wg_link_kind "${GCM_IF_INET}")"
        if [[ "${cur_kind}" != "${proto}" ]]; then
            _run_ip link del "${GCM_IF_INET}"
            _run_ip link add "${GCM_IF_INET}" type "${proto}"
        elif [[ "${proto}" == "wireguard" ]]; then
            local _old_peer
            while IFS= read -r _old_peer; do
                [[ -n "${_old_peer}" && "${_old_peer}" != "${peer_key}" ]] &&
                    _run_wg set "${GCM_IF_INET}" peer "${_old_peer}" \
                        remove || true
            done < <(_run_wg show "${GCM_IF_INET}" peers 2>/dev/null || true)
        fi
    else
        _run_ip link add "${GCM_IF_INET}" type "${proto}"
    fi
    _apply_outer_wg_link "${GCM_IF_INET}" "${proto}" "${MARK_INET}" \
        "${cfg_dir}/wg_inet.key" "${psk_file}" "${peer_key}" "${ep_ip}" \
        "${ep_port}" "${allowed_ips}" "${awg_json}"

    _run_ip -4 addr flush dev "${GCM_IF_INET}" 2>/dev/null || true
    _run_ip -6 addr flush dev "${GCM_IF_INET}" scope global \
        2>/dev/null || true
    _run_ip -4 addr add "${ip_v4}" dev "${GCM_IF_INET}"
    if [[ -n "${ip_v6}" ]]; then
        _run_ip -6 addr add "${ip_v6}" dev "${GCM_IF_INET}"
    fi
    _run_ip link set "${GCM_IF_INET}" mtu "${outer_mtu}" up

    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
        "${ep_ip}" "${ep_port}" "${peer_key}" "${effective_v6}" \
        "${robert_dns}" "${ip_v4}" "${ip_v6}" "${cidr_v4}" "${outer_mtu}"
}

_configure_ws_p2p_dev() {
    local p2p_cfg_dir="$1"
    local node_json="$2"
    local init_json="$3"
    local awg_json="${4:-}"

    local ep_ip ep_port peer_key psk_p2p awg_s4=0
    local proto="${WS_PROTOCOL:-wireguard}"
    ep_ip="$(jq -r '.endpoint_ip // empty' "${node_json}")"
    ep_port="$(jq -r '.port // empty' "${node_json}")"
    peer_key="$(jq -r '.wg_pubkey // empty' "${node_json}")"
    if [[ "${proto}" == "amneziawg" && -n "${awg_json}" &&
        -r "${awg_json}" ]]; then
        awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
    fi
    is_valid_ipv4 "${ep_ip}" ||
        die "Invalid P2P endpoint_ip: $(sanitize_log_value "${ep_ip}")"
    is_valid_port "${ep_port}" ||
        die "Invalid P2P port: $(sanitize_log_value "${ep_port}")"
    is_valid_b64_key "${peer_key}" || die "Invalid P2P wg_pubkey from API."

    local psk_file="${p2p_cfg_dir}/wg_inet.psk"
    psk_p2p="$(jq -r '.data.config.PresharedKey // empty' "${init_json}")"
    is_valid_b64_key "${psk_p2p}" ||
        die "Invalid P2P PresharedKey from WgConfigs/init."
    write_file_atomic "${psk_file}" "0600" "${psk_p2p}"$'\n'

    local pub_p2p cidr_v4 ip_v4 outer_mtu
    pub_p2p="$(<"${p2p_cfg_dir}/wg_inet.pub")"
    cidr_v4="$(jq -r '.data.config.HashedCIDR[0]' "${init_json}")"
    ip_v4="$(derive_hashed_ip "${pub_p2p}" "${cidr_v4}")"
    outer_mtu="$(wg_compute_outer_mtu "${ep_ip}" "${MARK_P2P}" "${awg_s4}")"

    create_directory /run/netns
    if ! nsenter --net="/run/netns/${GCM_P2P_NS}" -- true 2>/dev/null; then
        force_remove "/run/netns/${GCM_P2P_NS}"
        _run_ip netns add "${GCM_P2P_NS}"
    fi
    _ns_ip "${GCM_P2P_NS}" link set lo up

    _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip link add "${GCM_IF_WSP2P}" type "${proto}"
    _apply_outer_wg_link "${GCM_IF_WSP2P}" "${proto}" "${MARK_P2P}" \
        "${p2p_cfg_dir}/wg_inet.key" "${psk_file}" "${peer_key}" "${ep_ip}" \
        "${ep_port}" "0.0.0.0/0" "${awg_json}"
    _run_ip link set "${GCM_IF_WSP2P}" netns "${GCM_P2P_NS}"
    _ns_ip "${GCM_P2P_NS}" addr add "${ip_v4}" dev "${GCM_IF_WSP2P}"
    _ns_ip "${GCM_P2P_NS}" link set "${GCM_IF_WSP2P}" \
        mtu "${outer_mtu}" up
    _ns_ip "${GCM_P2P_NS}" route replace default dev "${GCM_IF_WSP2P}"

    printf '%s|%s|%s|%s|%s|%s\n' \
        "${ep_ip}" "${ep_port}" "${peer_key}" "${ip_v4}" "${cidr_v4}" \
        "${outer_mtu}"
}

_p2p_port_from_peers() {
    local peers_f="${1:-}"
    local p2p_port=""
    if [[ -n "${peers_f}" && -r "${peers_f}" ]]; then
        p2p_port="$(
            jq -r 'if (.p2p_port | type) == "number" then
                       (.p2p_port | floor | tostring)
                   else empty end' "${peers_f}" 2>/dev/null || true
        )"
    fi
    if is_valid_port "${p2p_port}"; then
        printf '%s\n' "${p2p_port}"
    else
        printf '0\n'
    fi
}

_p2p_detect_exit_ip() {
    local state_dir="$1"
    local budget="${GCM_P2P_PROBE_BUDGET_SEC:-20}"
    local max_attempts="${GCM_P2P_PROBE_MAX_ATTEMPTS:-3}"
    local per_conn="${GCM_P2P_PROBE_CONNECT_TIMEOUT:-5}"
    local per_max="${GCM_P2P_PROBE_MAX_TIME:-8}"
    [[ "${budget}" =~ ^[1-9][0-9]*$ ]] || budget=20
    [[ "${max_attempts}" =~ ^[1-9][0-9]*$ ]] || max_attempts=3
    [[ "${per_conn}" =~ ^[1-9][0-9]*$ ]] || per_conn=5
    [[ "${per_max}" =~ ^[1-9][0-9]*$ ]] || per_max=8

    local deadline=$((SECONDS + budget))
    if ((WS_P2P_ENABLED == 1)); then
        local host port resolved="" ip=""
        IFS='|' read -r host port < <(_api_host_and_port)
        if [[ -z "${WS_CURL_RESOLVE:-}" ]] && ! is_valid_ipv4 "${host}"; then
            resolved="$(fw_resolve_api_ips "${state_dir}")" || resolved=""
            local attempts=0 rem call_max call_conn
            while IFS= read -r ip; do
                [[ -n "${ip}" ]] || continue
                ((attempts < max_attempts)) || break
                rem=$((deadline - SECONDS))
                ((rem > 0)) || break
                call_max=$((per_max < rem ? per_max : rem))
                call_conn=$((per_conn < call_max ? per_conn : call_max))
                attempts=$((attempts + 1))
                if (
                    WS_NETNS="${GCM_P2P_NS}" \
                        WS_CURL_RESOLVE="${host}:${port}:${ip}" \
                        WS_CURL_CONNECT_TIMEOUT="${call_conn}" \
                        WS_CURL_MAX_TIME="${call_max}" \
                        ws_myip
                ); then
                    return 0
                fi
            done <<<"${resolved}"
            log_warn "ws_myip failed across resolved API IPs" \
                "in ${GCM_P2P_NS}."
            return 1
        fi
        local single_max=$((per_max < budget ? per_max : budget))
        local single_conn=$((per_conn < single_max ? per_conn : single_max))
        if ! (
            WS_NETNS="${GCM_P2P_NS}" \
                WS_CURL_CONNECT_TIMEOUT="${single_conn}" \
                WS_CURL_MAX_TIME="${single_max}" \
                ws_myip
        ); then
            log_warn "ws_myip failed in ${GCM_P2P_NS}."
            return 1
        fi
    elif ((WS_INET_ENABLED == 1)); then
        local single_max=$((per_max < budget ? per_max : budget))
        local single_conn=$((per_conn < single_max ? per_conn : single_max))
        if ! (
            WS_CURL_CONNECT_TIMEOUT="${single_conn}" \
                WS_CURL_MAX_TIME="${single_max}" \
                ws_myip
        ); then
            log_warn "ws_myip failed on host tunnel."
            return 1
        fi
    else
        return 1
    fi
}

_p2p_mark_refresh_pending() {
    local state_dir="$1"
    local refresh_marker="$2"
    if _wg_link_exists "${GCM_IF_P2P}"; then
        create_directory "${state_dir}"
        write_file_atomic "${refresh_marker}" "0600" "1"$'\n'
    else
        force_remove "${refresh_marker}"
    fi
}

_p2p_sync_endpoint() {
    local cfg_dir="$1"
    local state_dir="$2"
    local peers_f="${3:-}"
    local force_refresh="${4:-0}"

    ((GCM_DRY_RUN == 1)) && return 0
    _wg_link_exists "${GCM_IF_P2P}" || return 0
    [[ -r "${cfg_dir}/control.secret" && -r "${cfg_dir}/p2p.token" ]] ||
        return 0
    config_load_p2p "${cfg_dir}"
    [[ -n "${CONTROL_URL}" && -n "${P2P_DEVICE_ID}" ]] || return 0

    local rt_mode ep_cache="${state_dir}/p2p_endpoint"
    local refresh_marker="${state_dir}/p2p_endpoint.refresh"
    local effective_force=0
    if ((force_refresh == 1)) || [[ -e "${refresh_marker}" ]]; then
        effective_force=1
    fi
    rt_mode="$(gcm_runtime_mode)"

    if [[ "${rt_mode}" == "direct_wan" ]]; then
        local direct_port prev_ep="" resolved_ip=""
        direct_port="$(p2p_ensure_direct_port "${state_dir}")"
        if [[ -r "${ep_cache}" ]]; then
            IFS= read -r prev_ep <"${ep_cache}" || true
        fi
        if ((effective_force == 0)) &&
            [[ "${prev_ep}" == *":${direct_port}" ]]; then
            return 0
        fi
        if p2p_publish_endpoint "${cfg_dir}" "" "${direct_port}" "direct" \
            resolved_ip; then
            if ! _wg_link_exists "${GCM_IF_P2P}"; then
                force_remove "${refresh_marker}"
                return 0
            fi
            create_directory "${state_dir}"
            write_file_atomic "${ep_cache}" "0600" \
                "${resolved_ip}:${direct_port}"$'\n'
            force_remove "${refresh_marker}"
            return 0
        fi
        if ((effective_force == 1)); then
            _p2p_mark_refresh_pending "${state_dir}" "${refresh_marker}"
        fi
        return 1
    fi

    [[ -n "${peers_f}" && -r "${peers_f}" ]] || return 0
    local p2p_port
    p2p_port="$(_p2p_port_from_peers "${peers_f}")"
    if [[ "${p2p_port}" == "0" ]]; then
        force_remove "${ep_cache}" "${refresh_marker}"
        return 0
    fi

    local prev_ep=""
    if [[ -r "${ep_cache}" ]]; then
        IFS= read -r prev_ep <"${ep_cache}" || true
    fi
    if ((effective_force == 0)) && [[ "${prev_ep}" == *":${p2p_port}" ]]; then
        return 0
    fi

    local exit_ip=""
    exit_ip="$(_p2p_detect_exit_ip "${state_dir}")" || exit_ip=""
    if ! _p2p_is_valid_unicast_ipv4 "${exit_ip}"; then
        log_warn "Unable to detect P2P tunnel exit IP via Windscribe MyIp;" \
            "will retry."
        if ((effective_force == 1)); then
            _p2p_mark_refresh_pending "${state_dir}" "${refresh_marker}"
        fi
        return 1
    fi

    if ! _wg_link_exists "${GCM_IF_P2P}"; then
        force_remove "${refresh_marker}"
        return 0
    fi

    local desired="${exit_ip}:${p2p_port}"
    if ((effective_force == 0)) && [[ "${desired}" == "${prev_ep}" ]]; then
        force_remove "${refresh_marker}"
        return 0
    fi

    if p2p_publish_endpoint "${cfg_dir}" "${exit_ip}" "${p2p_port}" "epf"; then
        if ! _wg_link_exists "${GCM_IF_P2P}"; then
            force_remove "${refresh_marker}"
            return 0
        fi
        create_directory "${state_dir}"
        write_file_atomic "${ep_cache}" "0600" "${desired}"$'\n'
        force_remove "${refresh_marker}"
        return 0
    fi
    if ((effective_force == 1)); then
        _p2p_mark_refresh_pending "${state_dir}" "${refresh_marker}"
    fi
    return 1
}

_p2p_sync_endpoint_deferred() {
    local cfg_dir="$1"
    local state_dir="$2"
    local peers_f="${3:-}"
    local force_refresh="${4:-0}"

    ((GCM_DRY_RUN == 1)) && return 0

    local sync_lock="${GCM_P2P_SYNC_LOCK:-/run/gcm/p2p_sync.lock}"
    create_directory "${sync_lock%/*}"
    local sync_fd
    exec {sync_fd}>"${sync_lock}"
    if ((force_refresh == 0)); then
        if ! flock --nonblock "${sync_fd}"; then
            exec {sync_fd}>&-
            log_info "P2P endpoint sync already in progress; skipping."
            return 0
        fi
    else
        flock "${sync_fd}"
    fi

    local rc=0
    _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" \
        "${force_refresh}" || rc=$?
    flock -u "${sync_fd}" || true
    exec {sync_fd}>&-
    return "${rc}"
}

_reconcile_queue_p2p_sync() {
    local out_var="$1"
    local cfg_dir="$2"
    local state_dir="$3"
    local peers_f="${4:-}"
    local force_ep="${5:-0}"

    if [[ -n "${out_var}" ]]; then
        local -n _rqps_out="${out_var}"
        _rqps_out=("${cfg_dir}" "${state_dir}" "${peers_f}" "${force_ep}")
    else
        _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" \
            "${force_ep}" || true
    fi
}

_setup_wg_p2p_overlay() {
    local cfg_dir="$1"
    local state_dir="$2"
    local p2p_json="${3:-}"

    config_load_p2p "${cfg_dir}"
    [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}" || return 1

    local rt_mode inner_mtu listen_port
    rt_mode="$(gcm_runtime_mode)"
    if [[ "${rt_mode}" == "direct_wan" ]]; then
        inner_mtu="$(wg_compute_direct_wan_mtu)"
        listen_port="$(p2p_ensure_direct_port "${state_dir}")"
        if ! _wg_link_exists "${GCM_IF_P2P}"; then
            _run_ip link add "${GCM_IF_P2P}" type wireguard
        fi
    elif [[ "${rt_mode}" == "ws_p2p_only" || "${WS_P2P_ENABLED}" == "1" ]]; then
        inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_WSP2P}" "${GCM_P2P_NS}")"
        listen_port="$(_p2p_port_from_peers "${p2p_json}")"
        _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
        _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_P2P}" 2>/dev/null || true
        _ns_ip "${GCM_P2P_NS}" link add "${GCM_IF_P2P}" type wireguard
        _ns_ip "${GCM_P2P_NS}" link set "${GCM_IF_P2P}" netns "$$"
    else
        inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
        listen_port="$(_p2p_port_from_peers "${p2p_json}")"
        if ! _wg_link_exists "${GCM_IF_P2P}"; then
            _run_ip link add "${GCM_IF_P2P}" type wireguard
        fi
    fi

    _run_ip -4 addr flush dev "${GCM_IF_P2P}" 2>/dev/null || true
    _run_ip -4 addr add "${P2P_ASSIGNED_IP}/32" dev "${GCM_IF_P2P}"
    _run_ip link set "${GCM_IF_P2P}" mtu "${inner_mtu}" up

    wg_apply_peers "${GCM_IF_P2P}" "${cfg_dir}/wg_p2p.key" \
        "${listen_port}" "${p2p_json}"
    if compgen -G "${GCM_APPS_RUN_DIR:-/run/gcm/apps}/*.json" >/dev/null &&
        command -v sysctl >/dev/null 2>&1; then
        sysctl -w "net.ipv4.conf.${GCM_IF_P2P}.forwarding=1" >/dev/null \
            2>&1 || true
    fi
}

declare -gA _GCM_RECOVER_CTX=()

_recover_reset_ctx() {
    _GCM_RECOVER_CTX=(
        [active]=0
        [api_port]=443
        [has_v6]=0
        [has_wgp2p]=0
        [has_wsp2p]=0
        [prev_awg_conf]=""
        [prev_awg_json]=""
        [prev_dns]="10.255.255.1"
        [prev_ep]=""
        [prev_key]=""
        [prev_kind]=""
        [prev_mtu]=""
        [prev_port]=""
        [prev_psk]=""
        [prev_v4]=""
        [prev_v6]=""
        [prev_wgp2p]=""
        [set_resolve]=0
        [trap_handle]=""
    )
}
_recover_reset_ctx

_awg_summary_json() {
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

_recover_restore_ws_inet() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local key="${_GCM_RECOVER_CTX[prev_key]:-}"
    local ep="${_GCM_RECOVER_CTX[prev_ep]:-}"
    local port="${_GCM_RECOVER_CTX[prev_port]:-}"
    local v4="${_GCM_RECOVER_CTX[prev_v4]:-}"
    local v6="${_GCM_RECOVER_CTX[prev_v6]:-}"
    local mtu="${_GCM_RECOVER_CTX[prev_mtu]:-1420}"
    local psk="${_GCM_RECOVER_CTX[prev_psk]:-}"
    local prev_kind="${_GCM_RECOVER_CTX[prev_kind]:-wireguard}"
    local prev_awg_json="${_GCM_RECOVER_CTX[prev_awg_json]:-}"
    local prev_awg_conf="${_GCM_RECOVER_CTX[prev_awg_conf]:-}"
    local psk_file="${cfg_dir}/wg_inet.psk"

    [[ -n "${key}" && -n "${ep}" && -n "${port}" ]] || return 0
    if [[ -n "${psk}" ]]; then
        gcm_run_rollback_step "restore wg_inet.psk" \
            write_file_atomic "${psk_file}" "0600" "${psk}"$'\n'
    fi
    [[ -r "${cfg_dir}/wg_inet.key" && -r "${psk_file}" ]] || return 0
    local allowed="0.0.0.0/0"
    [[ -n "${v6}" ]] && allowed="0.0.0.0/0, ::/0"
    if _wg_link_exists "${GCM_IF_INET}"; then
        local live_kind
        live_kind="$(_wg_link_kind "${GCM_IF_INET}")"
        if [[ "${live_kind}" != "${prev_kind}" ]]; then
            gcm_run_rollback_step "delete mismatched ${GCM_IF_INET}" \
                _run_ip link del "${GCM_IF_INET}"
            gcm_run_rollback_step "create ${GCM_IF_INET} (${prev_kind})" \
                _run_ip link add "${GCM_IF_INET}" type "${prev_kind}"
        elif [[ "${prev_kind}" == "wireguard" ]]; then
            local _old_p
            while IFS= read -r _old_p; do
                if [[ -n "${_old_p}" && "${_old_p}" != "${key}" ]]; then
                    gcm_run_rollback_step \
                        "remove stale peer on ${GCM_IF_INET}" \
                        _run_wg set "${GCM_IF_INET}" peer "${_old_p}" remove
                fi
            done < <(_run_wg show "${GCM_IF_INET}" peers 2>/dev/null || true)
        fi
    else
        gcm_run_rollback_step "create ${GCM_IF_INET} (${prev_kind})" \
            _run_ip link add "${GCM_IF_INET}" type "${prev_kind}"
    fi
    if [[ "${prev_kind}" == "amneziawg" &&
        -n "${prev_awg_json}" && -r "${prev_awg_json}" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (amneziawg)" \
            _apply_outer_wg_link "${GCM_IF_INET}" amneziawg "${MARK_INET}" \
            "${cfg_dir}/wg_inet.key" "${psk_file}" "${key}" "${ep}" "${port}" \
            "${allowed}" "${prev_awg_json}"
    elif [[ "${prev_kind}" == "amneziawg" &&
        -n "${prev_awg_conf}" && -r "${prev_awg_conf}" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (awg setconf)" \
            _run_wg_kind amneziawg setconf "${GCM_IF_INET}" "${prev_awg_conf}"
    elif [[ "${prev_kind}" == "wireguard" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (wireguard)" \
            _apply_outer_wg_link "${GCM_IF_INET}" wireguard "${MARK_INET}" \
            "${cfg_dir}/wg_inet.key" "${psk_file}" "${key}" "${ep}" "${port}" \
            "${allowed}" ""
    else
        log_error "Cannot restore ws-inet (amneziawg):" \
            "no saved preset or showconf."
    fi
    gcm_run_rollback_step "flush IPv4 addresses on ${GCM_IF_INET}" \
        _run_ip -4 addr flush dev "${GCM_IF_INET}"
    gcm_run_rollback_step "flush IPv6 addresses on ${GCM_IF_INET}" \
        _run_ip -6 addr flush dev "${GCM_IF_INET}" scope global
    if [[ -n "${v4}" ]]; then
        gcm_run_rollback_step "restore IPv4 address on ${GCM_IF_INET}" \
            _run_ip -4 addr add "${v4}" dev "${GCM_IF_INET}"
    fi
    if [[ -n "${v6}" ]]; then
        gcm_run_rollback_step "restore IPv6 address on ${GCM_IF_INET}" \
            _run_ip -6 addr add "${v6}" dev "${GCM_IF_INET}"
    fi
    gcm_run_rollback_step "bring up ${GCM_IF_INET}" \
        _run_ip link set "${GCM_IF_INET}" mtu "${mtu}" up
}

_recover_cleanup() {
    if ((${_GCM_RECOVER_CTX[active]:-0} == 1)); then
        _GCM_RECOVER_CTX[active]=0
        if [[ -n "${_GCM_RECOVER_CTX[prev_v4]:-}" ]]; then
            _recover_restore_ws_inet
            local -a cached_api=()
            mapfile -t cached_api < <(
                fw_cached_api_ips "${GCM_STATE_DIR}"
            )
            gcm_run_rollback_step "restore firewall ruleset" \
                fw_apply_ruleset "${_GCM_RECOVER_CTX[prev_v4]:-}" \
                "${_GCM_RECOVER_CTX[prev_v6]:-}" \
                "${_GCM_RECOVER_CTX[prev_wgp2p]:-}" \
                "${_GCM_RECOVER_CTX[api_port]:-443}" "${cached_api[@]}"
            gcm_run_rollback_step "restore policy rules" \
                rules_install "${_GCM_RECOVER_CTX[has_wsp2p]:-0}" \
                "${_GCM_RECOVER_CTX[has_wgp2p]:-0}" \
                "${_GCM_RECOVER_CTX[has_v6]:-0}"
            local rec_peers=""
            rec_peers="$(find_peers_json || true)"
            gcm_run_rollback_step "restore DNS" \
                dns_apply "${GCM_IF_INET}" \
                "${_GCM_RECOVER_CTX[prev_dns]:-10.255.255.1}" \
                "${_GCM_RECOVER_CTX[has_v6]:-0}" "${rec_peers}"
        else
            gcm_run_rollback_step "teardown failed init state" \
                _teardown_system_impl
            if ((${GCM_DRY_RUN:-0} == 0)) && command -v systemctl >/dev/null \
                2>&1 && systemctl is-active --quiet \
                gcm-boot-killswitch.service 2>/dev/null; then
                gcm_run_rollback_step "re-arm boot kill-switch" \
                    fw_apply_boot_lock
            fi
        fi
    fi
    fw_flush_api_ips 2>/dev/null || true
    if ((${_GCM_RECOVER_CTX[set_resolve]:-0} == 1)); then
        unset WS_CURL_RESOLVE
    fi
    _recover_reset_ctx
}

_recover_begin() {
    local -n out_api_ips="$1"
    local state_dir="$2"
    local ws_inet_v4="${3:-}" ws_inet_v6="${4:-}" wg_p2p_v4="${5:-}"
    local prev_dns="${6:-10.255.255.1}"
    local has_wsp2p="${7:-0}" has_wgp2p="${8:-0}"
    local prev_awg_dir="${9:-}"
    local prev_ep="${10:-}" prev_port="${11:-}" prev_key="${12:-}"
    local prev_mtu="${13:-}" prev_psk="${14:-}"
    local host api_port
    IFS='|' read -r host api_port < <(_api_host_and_port)

    _recover_reset_ctx
    _GCM_RECOVER_CTX[prev_v4]="${ws_inet_v4}"
    _GCM_RECOVER_CTX[prev_v6]="${ws_inet_v6}"
    _GCM_RECOVER_CTX[prev_wgp2p]="${wg_p2p_v4}"
    _GCM_RECOVER_CTX[api_port]="${api_port}"
    _GCM_RECOVER_CTX[has_wsp2p]="${has_wsp2p}"
    _GCM_RECOVER_CTX[has_wgp2p]="${has_wgp2p}"
    _GCM_RECOVER_CTX[has_v6]=0
    [[ -n "${ws_inet_v6}" ]] && _GCM_RECOVER_CTX[has_v6]=1
    _GCM_RECOVER_CTX[prev_dns]="${prev_dns}"
    _GCM_RECOVER_CTX[prev_ep]="${prev_ep}"
    _GCM_RECOVER_CTX[prev_port]="${prev_port}"
    _GCM_RECOVER_CTX[prev_key]="${prev_key}"
    _GCM_RECOVER_CTX[prev_mtu]="${prev_mtu}"
    _GCM_RECOVER_CTX[prev_psk]="${prev_psk}"
    _GCM_RECOVER_CTX[prev_kind]="$(_wg_link_kind "${GCM_IF_INET}")"
    if [[ "${_GCM_RECOVER_CTX[prev_kind]}" == "amneziawg" &&
        -n "${prev_awg_dir}" ]]; then
        if [[ -r "${state_dir}/awg_active.json" ]]; then
            copy_file "${state_dir}/awg_active.json" \
                "${prev_awg_dir}/prev_awg.json"
            set_permissions 0600 "${prev_awg_dir}/prev_awg.json"
            _GCM_RECOVER_CTX[prev_awg_json]="${prev_awg_dir}/prev_awg.json"
        elif command -v awg >/dev/null 2>&1; then
            local awg_conf="${prev_awg_dir}/prev_awg.conf"
            if (
                umask 077
                awg showconf "${GCM_IF_INET}" >"${awg_conf}" 2>/dev/null
            ); then
                _GCM_RECOVER_CTX[prev_awg_conf]="${awg_conf}"
            fi
        fi
    fi
    _GCM_RECOVER_CTX[active]=1
    local rec_trap=""
    gcm_push_trap "_recover_cleanup" rec_trap
    _GCM_RECOVER_CTX[trap_handle]="${rec_trap}"

    out_api_ips=()
    mapfile -t out_api_ips < <(fw_cached_api_ips "${state_dir}")
    if ((${#out_api_ips[@]} == 0)); then
        if ! is_valid_ipv4 "${host}" && _run_nft list chain \
            "${GCM_NFT_TABLE}" dns_guard >/dev/null 2>&1; then
            fw_temp_allow_boot_dns
        fi
        mapfile -t out_api_ips < <(fw_resolve_api_ips "${state_dir}")
    fi
    ((${#out_api_ips[@]} > 0)) ||
        die "Unable to resolve Windscribe API endpoint (${host});" \
            "check DNS or cached tunnels.json."

    rules_suspend_catchall
    dns_revert "${GCM_IF_INET}"
    if [[ -z "${WS_CURL_RESOLVE:-}" ]] && ! is_valid_ipv4 "${host}"; then
        local ips_csv=""
        printf -v ips_csv '%s,' "${out_api_ips[@]}"
        export WS_CURL_RESOLVE="${host}:${api_port}:${ips_csv%,}"
        _GCM_RECOVER_CTX[set_resolve]=1
    fi
    fw_apply_ruleset "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${out_api_ips[@]}"
}

_recover_end() {
    local trap_h="${_GCM_RECOVER_CTX[trap_handle]:-}"
    _GCM_RECOVER_CTX[active]=0
    _recover_cleanup
    if [[ -n "${trap_h}" ]]; then
        gcm_disarm_trap "${trap_h}"
    fi
}

_build_ws_p2p_json() {
    local p_ep="$1" p_port="$2" p_key="$3" p_v4="$4" p_c4="$5" p_mtu="$6"
    local p_proto="${7:-wireguard}" p_s4="${8:-0}"
    jq --null-input \
        --arg p_c4 "${p_c4}" \
        --arg p_ep "${p_ep}" \
        --arg p_key "${p_key}" \
        --arg p_proto "${p_proto}" \
        --arg p_v4 "${p_v4}" \
        --argjson p_mtu "${p_mtu:-0}" \
        --argjson p_port "${p_port:-0}" \
        --argjson p_s4 "${p_s4:-0}" \
        '{
          endpoint_ip: $p_ep, port: $p_port, wg_pubkey: $p_key,
          ipv4: $p_v4, hashed_v4: $p_c4, mtu: $p_mtu,
          protocol: $p_proto, awg_s4: $p_s4
        }'
}

_refresh_ws_p2p_mtu() {
    local prev_json="${1:-}"
    local ep_wsp2p="${2:-}"
    local awg_s4="${3:-}"
    if (($# < 2)); then
        [[ -n "${prev_json}" ]] || return 0
        local info=""
        info="$(
            jq -r '[(.ws_p2p.endpoint_ip // ""),
                ((.ws_p2p.awg_s4 // .awg.s4 // 0) | tostring)] | join("|")' \
                <<<"${prev_json}" 2>/dev/null || true
        )"
        if [[ -n "${info}" ]]; then
            IFS='|' read -r ep_wsp2p awg_s4 <<<"${info}"
        fi
    fi
    [[ -n "${ep_wsp2p}" ]] || return 0
    [[ -n "${awg_s4}" ]] || awg_s4=0
    local wan_mtu_p2p cur_mtu_p2p=""
    wan_mtu_p2p="$(wg_compute_outer_mtu "${ep_wsp2p}" "${MARK_P2P}" \
        "${awg_s4}")"
    _wg_get_iface_mtu "${GCM_IF_WSP2P}" "${GCM_P2P_NS}" cur_mtu_p2p
    if [[ -n "${cur_mtu_p2p}" && "${cur_mtu_p2p}" != "${wan_mtu_p2p}" ]]; then
        _ns_ip "${GCM_P2P_NS}" link set "${GCM_IF_WSP2P}" mtu "${wan_mtu_p2p}"
    fi
}

_write_tunnels_state_json() {
    local state_dir="$1"
    local node_inet="$2"
    local i_ep="$3" i_port="$4" i_key="$5" i_v4="$6" i_v6="$7"
    local i_c4="$8" i_dns="$9" i_sv6="${10}" i_mtu="${11}"
    local ws_p2p_json="${12}"
    local awg_summary_json="${13:-null}"
    local cfg_hash="${14:-}"
    shift 14
    local -a api_ips=("$@")

    local api_json="[]"
    if ((${#api_ips[@]} > 0)); then
        api_json="$(
            printf '%s\n' "${api_ips[@]}" |
                jq --raw-input --slurp \
                    'split("\n") | map(select(length > 0))'
        )"
    fi
    [[ -n "${awg_summary_json}" ]] || awg_summary_json="null"
    local meta_json
    meta_json="$(
        jq --null-input \
            --arg cfg_hash "${cfg_hash}" \
            --arg i_c4 "${i_c4}" \
            --arg i_dns "${i_dns}" \
            --arg i_ep "${i_ep}" \
            --arg i_host "$(jq -r '.host' "${node_inet}")" \
            --arg i_key "${i_key}" \
            --arg i_v4 "${i_v4}" \
            --arg i_v6 "${i_v6}" \
            --arg proto "${WS_PROTOCOL:-wireguard}" \
            --arg rt_mode "$(gcm_runtime_mode)" \
            --argjson api_ips "${api_json}" \
            --argjson awg "${awg_summary_json}" \
            --argjson i_mtu "${i_mtu:-0}" \
            --argjson i_port "${i_port:-0}" \
            --argjson i_sv6 "${i_sv6:-0}" \
            --argjson ws_p2p "${ws_p2p_json}" \
            '{
              schema_version: 1,
              p2p_mode: $rt_mode,
              protocol: $proto,
              config_hash: $cfg_hash,
              awg: $awg,
              api_ips: $api_ips,
              ws_inet: {
                host: $i_host, endpoint_ip: $i_ep, port: $i_port,
                wg_pubkey: $i_key, ipv4: $i_v4, ipv6: $i_v6,
                hashed_v4: $i_c4, dns: $i_dns, srv_ipv6: $i_sv6, mtu: $i_mtu
              },
              ws_p2p: $ws_p2p
            }'
    )"
    tunnels_state_write "${state_dir}" "${meta_json}"
}

_init_ws_p2p_transport() {
    local cfg_dir="$1"
    local tmp_dir="$2"
    local _out_line="$3"
    local awg_json="${4:-}"
    local inv_dir="${5:-}"
    local pre_init_p2p="${6:-}"
    local p2p_cfg="${cfg_dir}/p2p"
    config_load_auth "${p2p_cfg}"
    [[ -n "${SESSION_AUTH_HASH}" && -r "${p2p_cfg}/wg_inet.key" ]] ||
        die "WS_P2P_ENABLED=1 requires P2P Windscribe auth;" \
            "run 'gcm p2p login'."
    local node_p2p="${tmp_dir}/node_p2p.json"
    local init_p2p="${tmp_dir}/init_p2p.json"
    local awg_pre_f="" awg_meta_f=""
    local need_awg=0
    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" &&
        (-z "${awg_json}" || ! -r "${awg_json}") ]]; then
        _awg_preflight
        need_awg=1
    fi
    if [[ -n "${inv_dir}" ]]; then
        if [[ -n "${pre_init_p2p}" && -r "${pre_init_p2p}" ]]; then
            init_p2p="${pre_init_p2p}"
        else
            ws_wg_init "${SESSION_AUTH_HASH}" \
                "$(<"${p2p_cfg}/wg_inet.pub")" "${DEVICE_ID_INET}" 0 \
                "${init_p2p}"
        fi
        ws_select_node "${SESSION_AUTH_HASH}" "${WS_P2P_LOCATION}" 1 \
            "${WS_IS_PREMIUM:-0}" "${WS_PORT}" "${node_p2p}" "${inv_dir}"
    else
        inv_dir="${tmp_dir}/inv_p2p"
        local awg_st=""
        if ((need_awg == 1)); then
            awg_st="${GCM_STATE_DIR}"
            awg_pre_f="${tmp_dir}/p2p_awg_presets.json"
            awg_meta_f="${tmp_dir}/p2p_awg_meta.txt"
        fi
        ws_prefetch_tunnel_api "${SESSION_AUTH_HASH}" "${inv_dir}" \
            "$(<"${p2p_cfg}/wg_inet.pub")" "${DEVICE_ID_INET}" \
            "${init_p2p}" "${awg_st}" "${awg_pre_f}" "${awg_meta_f}"
        ws_select_node "${SESSION_AUTH_HASH}" "${WS_P2P_LOCATION}" 1 \
            "${WS_IS_PREMIUM:-0}" "${WS_PORT}" "${node_p2p}" "${inv_dir}"
    fi
    if ((need_awg == 1)); then
        local p2p_hint
        p2p_hint="$(jq -r '.amneziawg_config_id // ""' "${node_p2p}")"
        awg_json="${tmp_dir}/next_awg.json"
        ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${GCM_STATE_DIR}" \
            "${WS_AWG_PRESET:-}" "${p2p_hint}" "${awg_json}" 1 \
            "${awg_pre_f}" "${awg_meta_f}"
    fi
    local line
    line="$(
        gcm_init_traps
        _configure_ws_p2p_dev "${p2p_cfg}" "${node_p2p}" "${init_p2p}" \
            "${awg_json}"
    )"
    printf -v "${_out_line}" '%s' "${line}"
}

_reconcile_p2p_only_cleanup() {
    _teardown_system_impl || true
}

_reconcile_init_p2p_only() {
    local cfg_dir="$1"
    local state_dir="$2"
    _gcm_fp_clear
    local rt_mode cfg_hash
    rt_mode="$(gcm_runtime_mode)"
    cfg_hash="$(config_awg_fingerprint)"

    local tmp_dir tmp_trap="" cleanup_trap=""
    local p_c4="" p_ep="" p_port="" p_key="" p_v4="" p_mtu=""
    local has_ws_p2p=0 has_wg_p2p=0 p2p_line="" awg_json="" awg_s4=0
    gcm_mktemp_dir tmp_dir tmp_trap
    _clear_gcm_rules 2>/dev/null || true
    gcm_push_trap "_reconcile_p2p_only_cleanup" cleanup_trap

    local peers_f=""
    peers_f="$(find_peers_json || true)"
    config_load_p2p "${cfg_dir}"

    if [[ "${rt_mode}" == "direct_wan" ]]; then
        dns_revert "${GCM_IF_INET}" || true
        _run_ip link del "${GCM_IF_INET}" 2>/dev/null || true
        _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        _run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        _run_ip netns del "${GCM_P2P_NS}" 2>/dev/null || true
        if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
            is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
            if wg_check_p2p_collision "${P2P_SUBNET}"; then
                _setup_wg_p2p_overlay "${cfg_dir}" "${state_dir}" "${peers_f}"
                has_wg_p2p=1
            else
                log_warn "Disabling wg-p2p (fail-closed) due to P2P_SUBNET" \
                    "collision."
                _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
            fi
        fi
        fw_teardown
        rules_install_p2p_only 0 "${has_wg_p2p}"
        local direct_meta
        direct_meta="$(
            jq --null-input \
                --arg cfg_hash "${cfg_hash}" \
                --arg proto "${WS_PROTOCOL:-wireguard}" \
                '{
                    schema_version: 1, p2p_mode: "direct_wan",
                    protocol: $proto, config_hash: $cfg_hash,
                    awg: null, api_ips: [], ws_inet: null, ws_p2p: null
                }'
        )"
        tunnels_state_write "${state_dir}" "${direct_meta}"
        if ((has_wg_p2p == 1)); then
            dns_apply "${GCM_IF_P2P}" "10.255.255.1" 0 "${peers_f}"
            _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1 ||
                true
        fi
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${cleanup_trap}"
        gcm_disarm_trap "${tmp_trap}"
        return 0
    fi

    ((WS_P2P_ENABLED == 1)) ||
        die "WS_P2P_ENABLED=1 or P2P_DIRECT_WAN=1 required when" \
            "WS_INET_ENABLED=0."
    dns_require_resolved
    has_ws_p2p=1

    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
        _awg_preflight
        awg_json="${tmp_dir}/next_awg.json"
    fi
    _init_ws_p2p_transport "${cfg_dir}" "${tmp_dir}" p2p_line "${awg_json}"
    IFS='|' read -r p_ep p_port p_key p_v4 p_c4 p_mtu <<<"${p2p_line}"
    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
    fi

    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if wg_check_p2p_collision "${P2P_SUBNET}" "${p_c4}"; then
            _setup_wg_p2p_overlay "${cfg_dir}" "${state_dir}" "${peers_f}"
            has_wg_p2p=1
        else
            log_warn "Disabling wg-p2p (fail-closed) due to P2P_SUBNET" \
                "collision."
            _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
        fi
    fi

    fw_teardown
    rules_install_p2p_only "${has_ws_p2p}" "${has_wg_p2p}"
    if ! wg_wait_handshake "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
        "${GCM_P2P_NS}" "${p_key}" "${WS_PROTOCOL:-wireguard}"; then
        die "Timed out waiting for ws-p2p handshake."
    fi
    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        write_file_atomic "${state_dir}/awg_active.json" "0600" <"${awg_json}"
    else
        force_remove "${state_dir}/awg_active.json"
    fi
    local ws_p2p_json awg_sum meta_json
    ws_p2p_json="$(_build_ws_p2p_json "${p_ep}" "${p_port}" "${p_key}" \
        "${p_v4}" "${p_c4}" "${p_mtu}" "${WS_PROTOCOL:-wireguard}" \
        "${awg_s4}")"
    awg_sum="$(_awg_summary_json "${awg_json}")"
    meta_json="$(
        jq --null-input \
            --arg cfg_hash "${cfg_hash}" \
            --arg proto "${WS_PROTOCOL:-wireguard}" \
            --argjson awg "${awg_sum}" \
            --argjson ws_p2p "${ws_p2p_json}" \
            '{
                schema_version: 1, p2p_mode: "ws_p2p_only",
                protocol: $proto, config_hash: $cfg_hash,
                awg: $awg, api_ips: [], ws_inet: null, ws_p2p: $ws_p2p
            }'
    )"
    tunnels_state_write "${state_dir}" "${meta_json}"
    if ((has_wg_p2p == 1)); then
        dns_apply "${GCM_IF_P2P}" "10.255.255.1" 0 "${peers_f}"
        _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1 || true
    fi
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${cleanup_trap}"
    gcm_disarm_trap "${tmp_trap}"
}

_reconcile_init_impl() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --init from ${cfg_dir}"
        return 0
    fi
    if ((WS_INET_ENABLED == 0)); then
        _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
        return 0
    fi
    _gcm_fp_clear

    dns_require_resolved
    config_load_auth "${cfg_dir}"
    [[ -n "${SESSION_AUTH_HASH}" ]] || die "Not logged in; run 'gcm login'."
    [[ -r "${cfg_dir}/wg_inet.key" ]] ||
        die "Missing ${cfg_dir}/wg_inet.key; run 'gcm login'."

    local tmp_dir tmp_trap="" api_port host
    gcm_mktemp_dir tmp_dir tmp_trap
    IFS='|' read -r host api_port < <(_api_host_and_port)

    local -a api_ips=()
    _recover_begin api_ips "${state_dir}" "" "" "" "10.255.255.1" 0 0 \
        "${tmp_dir}"

    local inv_dir="${tmp_dir}/inv"
    local node_inet="${tmp_dir}/node_inet.json"
    local init_inet="${tmp_dir}/init_inet.json"
    local init_p2p="" p2p_init_pid=""
    local awg_json="" awg_s4=0 cfg_hash awg_st="" awg_pre_f="" awg_meta_f=""
    cfg_hash="$(config_awg_fingerprint)"
    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
        _awg_preflight
        awg_st="${state_dir}"
        awg_pre_f="${tmp_dir}/awg_presets.json"
        awg_meta_f="${tmp_dir}/awg_meta.txt"
    fi
    if ((WS_P2P_ENABLED == 1)); then
        init_p2p="${tmp_dir}/init_p2p.json"
        (
            gcm_init_traps
            local p2p_cfg="${cfg_dir}/p2p"
            config_load_auth "${p2p_cfg}"
            [[ -n "${SESSION_AUTH_HASH}" && -r "${p2p_cfg}/wg_inet.key" ]] ||
                die "WS_P2P_ENABLED=1 requires P2P Windscribe auth;" \
                    "run 'gcm p2p login'."
            ws_wg_init "${SESSION_AUTH_HASH}" \
                "$(<"${p2p_cfg}/wg_inet.pub")" "${DEVICE_ID_INET}" 0 \
                "${init_p2p}"
        ) &
        p2p_init_pid=$!
    fi
    ws_prefetch_tunnel_api "${SESSION_AUTH_HASH}" "${inv_dir}" \
        "$(<"${cfg_dir}/wg_inet.pub")" "${DEVICE_ID_INET}" "${init_inet}" \
        "${awg_st}" "${awg_pre_f}" "${awg_meta_f}" "${p2p_init_pid}"
    ws_select_node "${SESSION_AUTH_HASH}" "${WS_LOCATION}" 0 \
        "${WS_IS_PREMIUM:-0}" "${WS_PORT}" "${node_inet}" "${inv_dir}"

    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
        local inet_hint
        inet_hint="$(jq -r '.amneziawg_config_id // ""' "${node_inet}")"
        awg_json="${tmp_dir}/next_awg.json"
        ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${state_dir}" \
            "${WS_AWG_PRESET:-}" "${inet_hint}" "${awg_json}" 1 \
            "${awg_pre_f}" "${awg_meta_f}"
        awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
    fi

    local i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu inet_line
    inet_line="$(
        gcm_init_traps
        _configure_ws_inet_dev "${cfg_dir}" "${node_inet}" \
            "${init_inet}" "${awg_json}"
    )"
    IFS='|' read -r i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu \
        <<<"${inet_line}"

    local has_ws_p2p=0 p_c4="" p_ep="" p_port="" p_key="" p_v4="" p_mtu=""
    local p2p_line=""
    if ((WS_P2P_ENABLED == 1)); then
        _init_ws_p2p_transport "${cfg_dir}" "${tmp_dir}" p2p_line \
            "${awg_json}" "${inv_dir}" "${init_p2p}"
        IFS='|' read -r p_ep p_port p_key p_v4 p_c4 p_mtu <<<"${p2p_line}"
        has_ws_p2p=1
    fi

    local has_wg_p2p=0 wg_p2p_ip="" peers_f=""
    peers_f="$(find_peers_json || true)"
    config_load_p2p "${cfg_dir}"
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if wg_check_p2p_collision "${P2P_SUBNET}" "${i_c4}" "${p_c4}"; then
            _setup_wg_p2p_overlay "${cfg_dir}" "${state_dir}" "${peers_f}"
            wg_p2p_ip="${P2P_ASSIGNED_IP}/32"
            has_wg_p2p=1
        else
            log_warn "Disabling wg-p2p (fail-closed) due to P2P_SUBNET" \
                "collision."
            _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
        fi
    fi

    local has_v6=0
    [[ -n "${i_v6}" ]] && has_v6=1

    fw_apply_ruleset "${i_v4}" "${i_v6}" "${wg_p2p_ip}" \
        "${api_port}" "${api_ips[@]}"
    rules_install "${has_ws_p2p}" "${has_wg_p2p}" "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${i_dns}" "${has_v6}" "${peers_f}"

    if ! wg_wait_handshake "${GCM_IF_INET}" "${HANDSHAKE_WAIT_SEC}" "" \
        "${i_key}" "${WS_PROTOCOL:-wireguard}"; then
        die "Timed out after ${HANDSHAKE_WAIT_SEC}s waiting for ws-inet" \
            "handshake; check connectivity or HANDSHAKE_WAIT_SEC."
    fi
    if ((has_ws_p2p == 1)); then
        if ! wg_wait_handshake "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
            "${GCM_P2P_NS}" "${p_key}" "${WS_PROTOCOL:-wireguard}"; then
            die "Timed out after ${HANDSHAKE_WAIT_SEC}s waiting for ws-p2p" \
                "handshake; check connectivity or HANDSHAKE_WAIT_SEC."
        fi
    fi
    _recover_end

    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        write_file_atomic "${state_dir}/awg_active.json" "0600" <"${awg_json}"
    else
        force_remove "${state_dir}/awg_active.json"
    fi
    local ws_p2p_json="null" awg_sum
    if ((has_ws_p2p == 1)); then
        ws_p2p_json="$(_build_ws_p2p_json "${p_ep}" "${p_port}" "${p_key}" \
            "${p_v4}" "${p_c4}" "${p_mtu}" "${WS_PROTOCOL:-wireguard}" \
            "${awg_s4}")"
    fi
    awg_sum="$(_awg_summary_json "${awg_json}")"
    _write_tunnels_state_json "${state_dir}" "${node_inet}" \
        "${i_ep}" "${i_port}" "${i_key}" "${i_v4}" "${i_v6}" "${i_c4}" \
        "${i_dns}" "${i_sv6}" "${i_mtu}" "${ws_p2p_json}" "${awg_sum}" \
        "${cfg_hash}" "${api_ips[@]}"
    if ((has_wg_p2p == 1)); then
        _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1 || true
    fi
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
}

_reconcile_inet_only_impl() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    ((WS_INET_ENABLED == 1)) ||
        die "WS_INET_ENABLED=0 (P2P-only mode); cannot switch ws-inet."
    if [[ -n "${GCM_SWITCH_LOCATION:-}" ]]; then
        WS_LOCATION="${GCM_SWITCH_LOCATION}"
    fi
    config_load_auth "${cfg_dir}"
    [[ -n "${SESSION_AUTH_HASH}" ]] || die "Not logged in; run 'gcm login'."

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would switch ws-inet in place"
        return 0
    fi

    local prev_json="" prev_v4="" prev_v6="" prev_dns="10.255.255.1"
    local prev_c4_p2p="" wg_p2p_v4=""
    local prev_ep="" prev_port="" prev_key="" prev_mtu="" prev_psk=""
    if [[ -r "${cfg_dir}/wg_inet.psk" ]]; then
        IFS= read -r prev_psk <"${cfg_dir}/wg_inet.psk" || true
    fi
    prev_json="$(tunnels_state_read "${state_dir}" || true)"
    if [[ -n "${prev_json}" ]]; then
        prev_v4="$(jq -r '.ws_inet.ipv4 // empty' <<<"${prev_json}")"
        prev_v6="$(jq -r '.ws_inet.ipv6 // empty' <<<"${prev_json}")"
        prev_dns="$(jq -r '.ws_inet.dns // "10.255.255.1"' <<<"${prev_json}")"
        prev_c4_p2p="$(jq -r '.ws_p2p.hashed_v4 // empty' <<<"${prev_json}")"
        prev_ep="$(jq -r '.ws_inet.endpoint_ip // empty' <<<"${prev_json}")"
        prev_port="$(jq -r '.ws_inet.port // empty' <<<"${prev_json}")"
        prev_key="$(jq -r '.ws_inet.wg_pubkey // empty' <<<"${prev_json}")"
        prev_mtu="$(jq -r '.ws_inet.mtu // empty' <<<"${prev_json}")"
    fi
    config_load_p2p "${cfg_dir}"
    [[ -n "${P2P_ASSIGNED_IP}" ]] && wg_p2p_v4="${P2P_ASSIGNED_IP}/32"

    local prev_wsp2p=0 prev_wgp2p=0
    if ((WS_P2P_ENABLED == 1)) && _ns_ip "${GCM_P2P_NS}" link show \
        dev "${GCM_IF_WSP2P}" >/dev/null 2>&1; then
        prev_wsp2p=1
    fi
    if _wg_link_exists "${GCM_IF_P2P}"; then
        prev_wgp2p=1
    fi

    local tmp_dir tmp_trap="" host api_port
    gcm_mktemp_dir tmp_dir tmp_trap
    IFS='|' read -r host api_port < <(_api_host_and_port)

    local -a api_ips=()
    _recover_begin api_ips "${state_dir}" "${prev_v4}" "${prev_v6}" \
        "${wg_p2p_v4}" "${prev_dns}" "${prev_wsp2p}" "${prev_wgp2p}" \
        "${tmp_dir}" "${prev_ep}" "${prev_port}" "${prev_key}" \
        "${prev_mtu}" "${prev_psk}"

    local inv_dir="${tmp_dir}/inv"
    local node_inet="${tmp_dir}/node_inet.json"
    local init_inet="${tmp_dir}/init_inet.json"
    local awg_json="" cfg_hash awg_st="" awg_pre_f="" awg_meta_f=""
    cfg_hash="$(config_awg_fingerprint)"
    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
        _awg_preflight
        awg_st="${state_dir}"
        awg_pre_f="${tmp_dir}/awg_presets.json"
        awg_meta_f="${tmp_dir}/awg_meta.txt"
    fi
    ws_prefetch_tunnel_api "${SESSION_AUTH_HASH}" "${inv_dir}" \
        "$(<"${cfg_dir}/wg_inet.pub")" "${DEVICE_ID_INET}" "${init_inet}" \
        "${awg_st}" "${awg_pre_f}" "${awg_meta_f}"
    ws_select_node "${SESSION_AUTH_HASH}" "${WS_LOCATION}" 0 \
        "${WS_IS_PREMIUM:-0}" "${WS_PORT}" "${node_inet}" "${inv_dir}"

    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
        local inet_hint
        inet_hint="$(jq -r '.amneziawg_config_id // ""' "${node_inet}")"
        awg_json="${tmp_dir}/next_awg.json"
        ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${state_dir}" \
            "${WS_AWG_PRESET:-}" "${inet_hint}" "${awg_json}" 1 \
            "${awg_pre_f}" "${awg_meta_f}"
    fi

    local i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu inet_line
    inet_line="$(
        gcm_init_traps
        _configure_ws_inet_dev "${cfg_dir}" "${node_inet}" \
            "${init_inet}" "${awg_json}"
    )"
    IFS='|' read -r i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu \
        <<<"${inet_line}"

    local has_ws_p2p="${prev_wsp2p}" has_wg_p2p=0 has_v6=0
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if ((WS_P2P_ENABLED == 0)); then
            if ! wg_check_p2p_collision "${P2P_SUBNET}" "${i_c4}"; then
                log_warn "Disabling wg-p2p (fail-closed) due to" \
                    "P2P_SUBNET collision."
                _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
                wg_p2p_v4=""
            elif _wg_link_exists "${GCM_IF_P2P}"; then
                local new_inner_mtu cur_p2p_mtu=""
                new_inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
                _wg_get_iface_mtu "${GCM_IF_P2P}" "" cur_p2p_mtu
                if [[ -n "${cur_p2p_mtu}" &&
                    "${cur_p2p_mtu}" != "${new_inner_mtu}" ]]; then
                    _run_ip link set "${GCM_IF_P2P}" mtu "${new_inner_mtu}"
                fi
                has_wg_p2p=1
            fi
        elif _wg_link_exists "${GCM_IF_P2P}"; then
            if wg_check_p2p_collision "${P2P_SUBNET}" "${i_c4}" \
                "${prev_c4_p2p}"; then
                has_wg_p2p=1
            else
                log_warn "Disabling wg-p2p (fail-closed) due to" \
                    "P2P_SUBNET collision."
                _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
                wg_p2p_v4=""
            fi
        fi
    fi
    [[ -n "${i_v6}" ]] && has_v6=1

    local peers_f=""
    peers_f="$(find_peers_json || true)"
    fw_apply_ruleset "${i_v4}" "${i_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${api_ips[@]}"
    rules_install "${has_ws_p2p}" "${has_wg_p2p}" "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${i_dns}" "${has_v6}" "${peers_f}"

    if ! wg_wait_handshake "${GCM_IF_INET}" "${HANDSHAKE_WAIT_SEC}" "" \
        "${i_key}" "${WS_PROTOCOL:-wireguard}"; then
        die "Timed out after ${HANDSHAKE_WAIT_SEC}s waiting for ws-inet" \
            "handshake during --inet-only; check connectivity or" \
            "HANDSHAKE_WAIT_SEC."
    fi
    _recover_end

    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        write_file_atomic "${state_dir}/awg_active.json" "0600" <"${awg_json}"
    else
        force_remove "${state_dir}/awg_active.json"
    fi
    local existing_p2p="null" awg_sum
    if [[ -n "${prev_json}" ]]; then
        existing_p2p="$(jq -c '.ws_p2p // null' <<<"${prev_json}")"
    fi
    awg_sum="$(_awg_summary_json "${awg_json}")"
    _write_tunnels_state_json "${state_dir}" "${node_inet}" \
        "${i_ep}" "${i_port}" "${i_key}" "${i_v4}" "${i_v6}" "${i_c4}" \
        "${i_dns}" "${i_sv6}" "${i_mtu}" "${existing_p2p}" "${awg_sum}" \
        "${cfg_hash}" "${api_ips[@]}"
    if ((has_wg_p2p == 1 && WS_P2P_ENABLED == 0)); then
        _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1 || true
    fi
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
}

_reconcile_delta_impl() {
    local restart_list_var="${1:-}"
    local p2p_sync_var="${2:-}"
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --delta"
        return 0
    fi

    local force_ep="${GCM_FORCE_REFRESH:-0}"
    local rt_mode want_proto want_hash
    rt_mode="$(gcm_runtime_mode)"
    want_proto="${WS_PROTOCOL:-wireguard}"
    want_hash="$(config_awg_fingerprint)"

    if [[ "${rt_mode}" == "direct_wan" ]]; then
        local prev_json="" prev_mode=""
        prev_json="$(tunnels_state_read "${state_dir}" || true)"
        [[ -n "${prev_json}" ]] &&
            prev_mode="$(jq -r '.p2p_mode // ""' <<<"${prev_json}")"
        if [[ "${prev_mode}" != "direct_wan" ]] ||
            _wg_link_exists "${GCM_IF_INET}" ||
            _wg_link_exists "${GCM_IF_WSP2P}" "${GCM_P2P_NS}"; then
            _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
            return 0
        fi
        config_load_p2p "${cfg_dir}"
        local peers_f=""
        peers_f="$(find_peers_json || true)"
        if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
            is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
            if ! _wg_link_exists "${GCM_IF_P2P}"; then
                _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
                return 0
            fi
            local listen_port inner_mtu cur_p2p_mtu=""
            listen_port="$(p2p_ensure_direct_port "${state_dir}")"
            wg_apply_peers "${GCM_IF_P2P}" "${cfg_dir}/wg_p2p.key" \
                "${listen_port}" "${peers_f}"
            inner_mtu="$(wg_compute_direct_wan_mtu)"
            _wg_get_iface_mtu "${GCM_IF_P2P}" "" cur_p2p_mtu
            if [[ -n "${cur_p2p_mtu}" &&
                "${cur_p2p_mtu}" != "${inner_mtu}" ]]; then
                _run_ip link set "${GCM_IF_P2P}" mtu "${inner_mtu}"
            fi
            dns_apply "${GCM_IF_P2P}" "10.255.255.1" 0 "${peers_f}"
            _reconcile_queue_p2p_sync "${p2p_sync_var}" "${cfg_dir}" \
                "${state_dir}" "${peers_f}" "${force_ep}"
        fi
        if declare -F _app_reconcile_active >/dev/null 2>&1; then
            _app_reconcile_active "${cfg_dir}" "${restart_list_var}"
        fi
        return 0
    fi

    if ((WS_INET_ENABLED == 0)); then
        local prev_json="" prev_hash="" ep_wsp2p="" wsp2p_s4=0 wsp2p_kind=""
        prev_json="$(tunnels_state_read "${state_dir}" || true)"
        if [[ -n "${prev_json}" ]]; then
            local prev_info=""
            prev_info="$(
                jq -r '[
                    (.config_hash // ""),
                    (.ws_p2p.endpoint_ip // ""),
                    ((.ws_p2p.awg_s4 // .awg.s4 // 0) | tostring)
                ] | join("|")' <<<"${prev_json}" 2>/dev/null || true
            )"
            if [[ -n "${prev_info}" ]]; then
                IFS='|' read -r prev_hash ep_wsp2p wsp2p_s4 <<<"${prev_info}"
                [[ -n "${wsp2p_s4}" ]] || wsp2p_s4=0
            fi
        fi
        wsp2p_kind="$(_wg_link_kind "${GCM_IF_WSP2P}" "${GCM_P2P_NS}")"
        if [[ -z "${wsp2p_kind}" || "${wsp2p_kind}" != "${want_proto}" ||
            (-n "${prev_hash}" && "${prev_hash}" != "${want_hash}") ||
            (-z "${prev_hash}" && "${want_proto}" == "amneziawg") ]] ||
            wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" \
                "${GCM_IF_WSP2P}" "${GCM_P2P_NS}" "" "${wsp2p_kind}"; then
            _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
            return 0
        fi
        _refresh_ws_p2p_mtu "${prev_json}" "${ep_wsp2p}" "${wsp2p_s4}"
        config_load_p2p "${cfg_dir}"
        local peers_f=""
        peers_f="$(find_peers_json || true)"
        if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
            is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
            if ! _wg_link_exists "${GCM_IF_P2P}"; then
                _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
                return 0
            else
                local listen_port inner_mtu cur_p2p_mtu=""
                listen_port="$(_p2p_port_from_peers "${peers_f}")"
                wg_apply_peers "${GCM_IF_P2P}" "${cfg_dir}/wg_p2p.key" \
                    "${listen_port}" "${peers_f}"
                inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_WSP2P}" \
                    "${GCM_P2P_NS}")"
                _wg_get_iface_mtu "${GCM_IF_P2P}" "" cur_p2p_mtu
                if [[ -n "${cur_p2p_mtu}" &&
                    "${cur_p2p_mtu}" != "${inner_mtu}" ]]; then
                    _run_ip link set "${GCM_IF_P2P}" mtu "${inner_mtu}"
                fi
            fi
            dns_apply "${GCM_IF_P2P}" "10.255.255.1" 0 "${peers_f}"
            _reconcile_queue_p2p_sync "${p2p_sync_var}" "${cfg_dir}" \
                "${state_dir}" "${peers_f}" "${force_ep}"
        fi
        if declare -F _app_reconcile_active >/dev/null 2>&1; then
            _app_reconcile_active "${cfg_dir}" "${restart_list_var}"
        fi
        return 0
    fi

    if ! _wg_link_exists "${GCM_IF_INET}"; then
        if [[ -n "${INVOCATION_ID:-}" ]] &&
            command -v systemctl >/dev/null 2>&1 &&
            systemctl is-failed --quiet gcm-tunnel.service 2>/dev/null; then
            systemctl start --no-block gcm-tunnel.service 2>/dev/null || true
            return 0
        fi
        _reconcile_init_impl
        return 0
    fi

    local prev_json="" prev_hash="" ep_inet="" prev_v6=""
    local cur_dns="10.255.255.1" awg_s4=0 ep_wsp2p="" wsp2p_s4=0
    local inet_kind="" wsp2p_kind=""
    prev_json="$(tunnels_state_read "${state_dir}" || true)"
    if [[ -n "${prev_json}" ]]; then
        local prev_info=""
        prev_info="$(
            jq -r '[
                (.config_hash // ""),
                (.ws_inet.endpoint_ip // ""),
                (.ws_inet.ipv6 // ""),
                (.ws_inet.dns // "10.255.255.1"),
                ((.awg.s4 // 0) | tostring),
                (.ws_p2p.endpoint_ip // ""),
                ((.ws_p2p.awg_s4 // .awg.s4 // 0) | tostring)
            ] | join("|")' <<<"${prev_json}" 2>/dev/null || true
        )"
        if [[ -n "${prev_info}" ]]; then
            IFS='|' read -r prev_hash ep_inet prev_v6 cur_dns awg_s4 \
                ep_wsp2p wsp2p_s4 <<<"${prev_info}"
            [[ -n "${awg_s4}" ]] || awg_s4=0
            [[ -n "${wsp2p_s4}" ]] || wsp2p_s4=0
        fi
    fi
    inet_kind="$(_wg_link_kind "${GCM_IF_INET}")"
    if [[ "${inet_kind}" != "${want_proto}" ||
        (-n "${prev_hash}" && "${prev_hash}" != "${want_hash}") ||
        (-z "${prev_hash}" && "${want_proto}" == "amneziawg") ]]; then
        log_info "Protocol/AWG config changed; re-initializing tunnels."
        _reconcile_init_impl
        return 0
    fi

    local stale_inet=0 stale_p2p=0
    if wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" "${GCM_IF_INET}" \
        "" "" "${inet_kind}"; then
        stale_inet=1
    fi
    if ((WS_P2P_ENABLED == 1)); then
        wsp2p_kind="$(_wg_link_kind "${GCM_IF_WSP2P}" "${GCM_P2P_NS}")"
        if [[ -z "${wsp2p_kind}" || "${wsp2p_kind}" != "${want_proto}" ]] ||
            wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" \
                "${GCM_IF_WSP2P}" "${GCM_P2P_NS}" "" "${wsp2p_kind}"; then
            stale_p2p=1
        fi
    fi

    if ((stale_p2p == 1)); then
        log_warn "ws-p2p missing, wrong kind, or stale;" \
            "re-initializing tunnels."
        _reconcile_init_impl
        return 0
    elif ((stale_inet == 1)); then
        log_warn "ws-inet handshake age exceeded ${HANDSHAKE_STALE_SEC}s;" \
            "recovering ws-inet."
        _reconcile_inet_only_impl
        return 0
    fi

    if [[ -n "${prev_json}" ]]; then
        local wan_mtu_inet cur_mtu_inet=""
        if [[ -n "${ep_inet}" ]]; then
            wan_mtu_inet="$(wg_compute_outer_mtu "${ep_inet}" "${MARK_INET}" \
                "${awg_s4}")"
            if [[ -n "${prev_v6}" ]] && ((wan_mtu_inet < _GCM_MIN_MTU)); then
                log_warn "ws-inet MTU ${wan_mtu_inet} < ${_GCM_MIN_MTU};" \
                    "re-initializing ws-inet without IPv6."
                _reconcile_inet_only_impl
                return 0
            fi
            _wg_get_iface_mtu "${GCM_IF_INET}" "" cur_mtu_inet
            if [[ -n "${cur_mtu_inet}" &&
                "${cur_mtu_inet}" != "${wan_mtu_inet}" ]]; then
                _run_ip link set "${GCM_IF_INET}" mtu "${wan_mtu_inet}"
            fi
        fi
        if ((WS_P2P_ENABLED == 1)); then
            _refresh_ws_p2p_mtu "${prev_json}" "${ep_wsp2p}" "${wsp2p_s4}"
        fi
    fi

    local peers_f="" has_v6=0
    peers_f="$(find_peers_json || true)"
    [[ -n "${prev_v6}" ]] && has_v6=1

    config_load_p2p "${cfg_dir}"
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if ! _wg_link_exists "${GCM_IF_P2P}"; then
            _reconcile_init_impl
            return 0
        fi
        local inner_mtu cur_p2p_mtu="" listen_port
        listen_port="$(_p2p_port_from_peers "${peers_f}")"
        wg_apply_peers "${GCM_IF_P2P}" "${cfg_dir}/wg_p2p.key" \
            "${listen_port}" "${peers_f}"
        if ((WS_P2P_ENABLED == 1)); then
            inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_WSP2P}" \
                "${GCM_P2P_NS}")"
        else
            inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
        fi
        _wg_get_iface_mtu "${GCM_IF_P2P}" "" cur_p2p_mtu
        if [[ -n "${cur_p2p_mtu}" && "${cur_p2p_mtu}" != "${inner_mtu}" ]]; then
            _run_ip link set "${GCM_IF_P2P}" mtu "${inner_mtu}"
        fi
        _reconcile_queue_p2p_sync "${p2p_sync_var}" "${cfg_dir}" \
            "${state_dir}" "${peers_f}" "${force_ep}"
    fi
    fw_sync_dns_guard "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${cur_dns}" "${has_v6}" "${peers_f}"
    if declare -F _app_reconcile_active >/dev/null 2>&1; then
        _app_reconcile_active "${cfg_dir}" "${restart_list_var}"
    fi
    if compgen -G "${GCM_APPS_RUN_DIR:-/run/gcm/apps}/*.json" >/dev/null &&
        declare -F _app_sync_root_nft >/dev/null 2>&1; then
        _app_sync_root_nft "${cfg_dir}"
    fi
}

_teardown_system_impl() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would tear down tunnels, ns_p2p, policy rules," \
            "and nftables."
        return 0
    fi
    dns_revert "${GCM_IF_INET}"
    dns_revert "${GCM_IF_P2P}"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop gcm-unbound.service 2>/dev/null || true
    fi
    force_remove "${GCM_UNBOUND_CONF}" "${GCM_STATE_DIR}/p2p_endpoint" \
        "${GCM_STATE_DIR}/p2p_endpoint.refresh"
    _gcm_fp_clear
    rules_teardown
    fw_teardown
    _run_ip link del "${GCM_IF_INET}" 2>/dev/null || true
    _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
    _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip netns del "${GCM_P2P_NS}" 2>/dev/null || true
    log_info "Tunnel, namespace, policy rules, firewall, and DNS removed."
}

gcm_cmd_reconcile() {
    local mode_boot_lock=0 mode_delta=0 mode_init=0 mode_inet_only=0
    cli_reset
    cli_set_help "Usage: gcm reconcile [options]"
    cli_define_flag "mode_boot_lock" "-b|--boot-lock" \
        "Install fail-closed early-boot kill-switch nftables ruleset" 0
    cli_define_flag "mode_delta" "-d|--delta" \
        "Run incremental handshake/MTU/peer reconciliation (default)" 0
    cli_define_flag "mode_inet_only" "-I|--inet-only" \
        "Reconcile ws-inet only while preserving ws-p2p/wg-p2p" 0
    cli_define_flag "mode_init" "-i|--init" \
        "Initialize tunnels, namespace, rules, firewall, and DNS" 0
    cli_parse "$@"
    if ((mode_boot_lock + mode_delta + mode_init + mode_inet_only > 1)); then
        die "Specify at most one of --boot-lock, --delta, --inet-only," \
            "or --init"
    fi
    local mode="delta"
    ((mode_boot_lock == 1)) && mode="boot_lock"
    ((mode_init == 1)) && mode="init"
    ((mode_inet_only == 1)) && mode="inet_only"
    ((GCM_DRY_RUN == 1)) || require_root
    if [[ "${mode}" == "boot_lock" ]]; then
        require_commands nft flock
        config_load "${GCM_CONFIG_DIR}"
        with_flock "${GCM_RECONCILE_LOCK}" fw_apply_boot_lock
        return 0
    fi
    require_commands curl jq openssl base64 wg ip nft nsenter flock awk
    case "${mode}" in
    init) with_flock "${GCM_RECONCILE_LOCK}" _reconcile_init_impl ;;
    delta)
        local -a _gcm_delta_restart_apps=()
        local -a _gcm_delta_p2p_sync=()
        with_flock "${GCM_RECONCILE_LOCK}" _reconcile_delta_impl \
            _gcm_delta_restart_apps _gcm_delta_p2p_sync
        if ((${#_gcm_delta_restart_apps[@]} > 0)) &&
            declare -F _app_restart_batch >/dev/null 2>&1; then
            _app_restart_batch "${_gcm_delta_restart_apps[@]}"
        fi
        if ((${#_gcm_delta_p2p_sync[@]} > 0)); then
            _p2p_sync_endpoint_deferred "${_gcm_delta_p2p_sync[@]}" || true
        fi
        ;;
    inet_only)
        with_flock "${GCM_RECONCILE_LOCK}" _reconcile_inet_only_impl
        ;;
    esac
}

gcm_cmd_switch() {
    local loc=""
    cli_reset
    cli_set_help "Usage: gcm switch [options]"
    cli_define_option "loc" "-l|--location" \
        "Target Windscribe host, IP, nick, city, IATA, or CC" 1
    cli_parse "$@"
    ((GCM_DRY_RUN == 1)) || require_root
    GCM_SWITCH_LOCATION="${loc}" gcm_cmd_reconcile --inet-only
}

gcm_cmd_connect() {
    local fg=0
    cli_reset
    cli_set_help "Usage: gcm connect [options]"
    cli_define_flag "fg" "-f|--foreground" \
        "Run tunnel reconciler in foreground instead of systemd" 0
    cli_parse "$@"
    ((GCM_DRY_RUN == 1)) || require_root
    if ((fg == 1)); then
        gcm_push_trap "gcm_cmd_disconnect --system"
        gcm_cmd_reconcile --init
        log_info "Foreground tunnel active; press Ctrl-C or send SIGTERM" \
            "to stop."
        while true; do
            sleep 45
            local rc=0
            (
                gcm_init_traps
                gcm_cmd_reconcile --delta
            ) &
            wait "$!" || rc=$?
            ((rc == 0)) || log_warn "Foreground delta failed; will retry."
        done
    else
        ((GCM_DRY_RUN == 1)) && {
            log_info "Dry-run: would enable and start gcm-tunnel.service"
            return 0
        }
        log_info "Starting gcm-tunnel.service (may take up to 240s)..."
        systemctl enable --now gcm-tunnel.service
        systemctl start gcm-reconcile.path gcm-reconcile-watchdog.timer \
            2>/dev/null || true
        if [[ -f "${GCM_CONFIG_DIR}/p2p.token" ]]; then
            systemctl start gcm-sync.service
        fi
    fi
}

gcm_cmd_disconnect() {
    local sys_mode=0
    cli_reset
    cli_set_help "Usage: gcm disconnect [options]"
    cli_define_flag "sys_mode" "-s|--system" \
        "Tear down interfaces, netns, policy rules, nftables, and DNS" 0
    cli_parse "$@"
    ((GCM_DRY_RUN == 1)) || require_root
    if ((sys_mode == 1)); then
        require_commands ip nft wg
        with_flock "${GCM_RECONCILE_LOCK}" _teardown_system_impl
    else
        ((GCM_DRY_RUN == 1)) && {
            log_info "Dry-run: would disable and stop gcm-tunnel.service"
            return 0
        }
        systemctl stop gcm-reconcile-watchdog.timer gcm-sync.service \
            2>/dev/null || true
        systemctl disable --now gcm-tunnel.service
        systemctl stop gcm-boot-killswitch.service 2>/dev/null || true
    fi
}
