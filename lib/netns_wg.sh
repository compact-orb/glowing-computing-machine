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
readonly GCM_RECONCILE_LOCK="/run/gcm/reconcile.lock"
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
    host_mask="$(ipv4_host_mask "${min_p}")"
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

wg_compute_outer_mtu() {
    local endpoint_ip="${1:?missing endpoint ip}"
    local mark="${2:-${MARK_INET:-0x51801}}"
    local route_line="" wan_mtu=1500
    IFS= read -r route_line < <(
        _run_ip route get "${endpoint_ip}" mark "${mark}" 2>/dev/null || true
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
    ((mtu < _GCM_MIN_MTU)) && mtu="${_GCM_MIN_MTU}"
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

    local tmp_dir cfg_file priv_key
    gcm_mktemp_dir tmp_dir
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
    force_remove "${tmp_dir}"
    gcm_pop_trap
}

_wg_latest_handshakes() {
    local iface="$1"
    local netns_name="${2:-}"
    if [[ -n "${netns_name}" ]]; then
        _ns_wg "${netns_name}" show "${iface}" latest-handshakes \
            2>/dev/null || true
    else
        _run_wg show "${iface}" latest-handshakes 2>/dev/null || true
    fi
}

_monotonic_sec() {
    local up _rest
    IFS='.' read -r up _rest </proc/uptime
    printf '%s\n' "${up}"
}

wg_has_stale_handshake() {
    local stale_sec="${1:?missing stale sec}"
    local iface="${2:?missing iface}"
    local netns_name="${3:-}"
    local expected_peer="${4:-}"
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
    done < <(_wg_latest_handshakes "${iface}" "${netns_name}")
    return 1
}

wg_wait_handshake() {
    local iface="${1:?missing iface}"
    local wait_sec="${2:-15}"
    local netns_name="${3:-}"
    local expected_peer="${4:-}"
    local now_sec
    now_sec="$(_monotonic_sec)"
    local deadline=$((now_sec + wait_sec))
    while true; do
        local pub ts
        while IFS=$'\t' read -r pub ts; do
            [[ -n "${pub}" && "${ts}" =~ ^[0-9]+$ ]] || continue
            [[ -z "${expected_peer}" || "${pub}" == "${expected_peer}" ]] ||
                continue
            if ((ts > 0)); then
                return 0
            fi
        done < <(_wg_latest_handshakes "${iface}" "${netns_name}")
        now_sec="$(_monotonic_sec)"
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

    local ep_ip ep_port peer_key srv_v6 robert_dns psk_inet
    ep_ip="$(jq -r '.endpoint_ip // empty' "${node_json}")"
    ep_port="$(jq -r '.port // empty' "${node_json}")"
    peer_key="$(jq -r '.wg_pubkey // empty' "${node_json}")"
    srv_v6="$(jq -r '.srv_ipv6 // 0' "${node_json}")"
    robert_dns="$(jq -r '.data.config.DNS // "10.255.255.1"' "${init_json}")"
    robert_dns="${robert_dns%%,*}"
    [[ -n "${robert_dns}" ]] || robert_dns="10.255.255.1"

    is_valid_ipv4 "${ep_ip}" || die "Invalid endpoint_ip from API: ${ep_ip}"
    is_valid_port "${ep_port}" || die "Invalid port from API: ${ep_port}"
    is_valid_b64_key "${peer_key}" || die "Invalid wg_pubkey from API."
    [[ "${srv_v6}" =~ ^[01]$ ]] || die "Invalid srv_ipv6 from API: ${srv_v6}"
    if [[ "${robert_dns}" == *:* ]]; then
        local _u
        ipv6_expand_bytes "${robert_dns}" _u ||
            die "Invalid DNS IPv6 from API: ${robert_dns}"
    else
        is_valid_ipv4 "${robert_dns}" ||
            die "Invalid DNS IPv4 from API: ${robert_dns}"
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

    local allowed_ips="0.0.0.0/0"
    if ((srv_v6 == 1)); then
        cidr_v6="$(jq -r '.data.config.HashedCIDRv6[0] // empty' \
            "${init_json}")"
        if [[ -n "${cidr_v6}" ]]; then
            ip_v6="$(derive_hashed_ip "${pub_inet}" "${cidr_v6}")"
            allowed_ips="0.0.0.0/0, ::/0"
        fi
    fi

    local outer_mtu
    outer_mtu="$(wg_compute_outer_mtu "${ep_ip}" "${MARK_INET}")"
    if command -v sysctl >/dev/null 2>&1; then
        sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1 || true
    fi

    if ! _run_ip link show dev "${GCM_IF_INET}" >/dev/null 2>&1; then
        _run_ip link add "${GCM_IF_INET}" type wireguard
    else
        local _old_peer
        while IFS= read -r _old_peer; do
            [[ -n "${_old_peer}" && "${_old_peer}" != "${peer_key}" ]] &&
                _run_wg set "${GCM_IF_INET}" peer "${_old_peer}" remove || true
        done < <(_run_wg show "${GCM_IF_INET}" peers 2>/dev/null || true)
    fi
    _run_wg set "${GCM_IF_INET}" \
        fwmark "${MARK_INET}" \
        private-key "${cfg_dir}/wg_inet.key" \
        peer "${peer_key}" \
        preshared-key "${psk_file}" \
        endpoint "${ep_ip}:${ep_port}" \
        allowed-ips "${allowed_ips}" \
        persistent-keepalive 25

    _run_ip -4 addr flush dev "${GCM_IF_INET}" 2>/dev/null || true
    _run_ip -6 addr flush dev "${GCM_IF_INET}" scope global \
        2>/dev/null || true
    _run_ip -4 addr add "${ip_v4}" dev "${GCM_IF_INET}"
    if [[ -n "${ip_v6}" ]]; then
        _run_ip -6 addr add "${ip_v6}" dev "${GCM_IF_INET}"
    fi
    _run_ip link set "${GCM_IF_INET}" mtu "${outer_mtu}" up

    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
        "${ep_ip}" "${ep_port}" "${peer_key}" "${srv_v6}" \
        "${robert_dns}" "${ip_v4}" "${ip_v6}" "${cidr_v4}" "${outer_mtu}"
}

_configure_ws_p2p_dev() {
    local p2p_cfg_dir="$1"
    local node_json="$2"
    local init_json="$3"

    local ep_ip ep_port peer_key psk_p2p
    ep_ip="$(jq -r '.endpoint_ip // empty' "${node_json}")"
    ep_port="$(jq -r '.port // empty' "${node_json}")"
    peer_key="$(jq -r '.wg_pubkey // empty' "${node_json}")"
    is_valid_ipv4 "${ep_ip}" || die "Invalid P2P endpoint_ip: ${ep_ip}"
    is_valid_port "${ep_port}" || die "Invalid P2P port: ${ep_port}"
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
    outer_mtu="$(wg_compute_outer_mtu "${ep_ip}" "${MARK_P2P}")"

    create_directory /run/netns
    if ! nsenter --net="/run/netns/${GCM_P2P_NS}" -- true 2>/dev/null; then
        force_remove "/run/netns/${GCM_P2P_NS}"
        _run_ip netns add "${GCM_P2P_NS}"
    fi
    _ns_ip "${GCM_P2P_NS}" link set lo up

    _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip link add "${GCM_IF_WSP2P}" type wireguard
    _run_wg set "${GCM_IF_WSP2P}" \
        fwmark "${MARK_P2P}" \
        private-key "${p2p_cfg_dir}/wg_inet.key" \
        peer "${peer_key}" \
        preshared-key "${psk_file}" \
        endpoint "${ep_ip}:${ep_port}" \
        allowed-ips "0.0.0.0/0" \
        persistent-keepalive 25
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
    if ((WS_P2P_ENABLED == 1)); then
        local host port resolved="" ip=""
        IFS='|' read -r host port < <(_api_host_and_port)
        if [[ -z "${WS_CURL_RESOLVE:-}" ]] && ! is_valid_ipv4 "${host}"; then
            resolved="$(fw_resolve_api_ips "${state_dir}")" || resolved=""
            while IFS= read -r ip; do
                [[ -n "${ip}" ]] || continue
                if (
                    WS_NETNS="${GCM_P2P_NS}" \
                        WS_CURL_RESOLVE="${host}:${port}:${ip}" ws_myip
                ); then
                    return 0
                fi
            done <<<"${resolved}"
            log_warn "ws_myip failed across resolved API IPs" \
                "in ${GCM_P2P_NS}."
            return 1
        fi
        if ! (WS_NETNS="${GCM_P2P_NS}" ws_myip); then
            log_warn "ws_myip failed in ${GCM_P2P_NS}."
            return 1
        fi
    elif ((WS_INET_ENABLED == 1)); then
        if ! (ws_myip); then
            log_warn "ws_myip failed on host tunnel."
            return 1
        fi
    else
        return 1
    fi
}

_p2p_sync_endpoint() {
    local cfg_dir="$1"
    local state_dir="$2"
    local peers_f="${3:-}"
    local force_refresh="${4:-0}"

    ((GCM_DRY_RUN == 1)) && return 0
    _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1 || return 0
    [[ -n "${peers_f}" && -r "${peers_f}" ]] || return 0
    [[ -r "${cfg_dir}/control.secret" && -r "${cfg_dir}/p2p.token" ]] ||
        return 0
    config_load_p2p "${cfg_dir}"
    [[ -n "${CONTROL_URL}" && -n "${P2P_DEVICE_ID}" ]] || return 0

    local p2p_port ep_cache="${state_dir}/p2p_endpoint"
    p2p_port="$(_p2p_port_from_peers "${peers_f}")"
    if [[ "${p2p_port}" == "0" ]]; then
        force_remove "${ep_cache}"
        return 0
    fi

    local prev_ep=""
    if ((force_refresh == 1)); then
        force_remove "${ep_cache}"
    elif [[ -r "${ep_cache}" ]]; then
        IFS= read -r prev_ep <"${ep_cache}" || true
    fi
    if ((force_refresh == 0)) && [[ "${prev_ep}" == *":${p2p_port}" ]]; then
        return 0
    fi

    local exit_ip=""
    exit_ip="$(_p2p_detect_exit_ip "${state_dir}")" || exit_ip=""
    if ! _p2p_is_valid_unicast_ipv4 "${exit_ip}"; then
        log_warn "Unable to detect P2P tunnel exit IP via Windscribe MyIp;" \
            "will retry."
        return 0
    fi

    local desired="${exit_ip}:${p2p_port}"
    [[ "${desired}" != "${prev_ep}" ]] || return 0

    if p2p_publish_endpoint "${cfg_dir}" "${exit_ip}" "${p2p_port}"; then
        create_directory "${state_dir}"
        write_file_atomic "${ep_cache}" "0600" "${desired}"$'\n'
    fi
}

_setup_wg_p2p_overlay() {
    local cfg_dir="$1"
    local p2p_json="${2:-}"

    config_load_p2p "${cfg_dir}"
    [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}" || return 1

    local inner_mtu
    if ((WS_P2P_ENABLED == 1)); then
        inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_WSP2P}" "${GCM_P2P_NS}")"
        _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
        _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_P2P}" 2>/dev/null || true
        _ns_ip "${GCM_P2P_NS}" link add "${GCM_IF_P2P}" type wireguard
        _ns_ip "${GCM_P2P_NS}" link set "${GCM_IF_P2P}" netns "$$"
    else
        inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
        if ! _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
            _run_ip link add "${GCM_IF_P2P}" type wireguard
        fi
    fi

    _run_ip -4 addr flush dev "${GCM_IF_P2P}" 2>/dev/null || true
    _run_ip -4 addr add "${P2P_ASSIGNED_IP}/32" dev "${GCM_IF_P2P}"
    _run_ip link set "${GCM_IF_P2P}" mtu "${inner_mtu}" up

    local listen_port
    listen_port="$(_p2p_port_from_peers "${p2p_json}")"
    wg_apply_peers "${GCM_IF_P2P}" "${cfg_dir}/wg_p2p.key" \
        "${listen_port}" "${p2p_json}"
    if compgen -G "${GCM_APPS_RUN_DIR:-/run/gcm/apps}/*.json" >/dev/null &&
        command -v sysctl >/dev/null 2>&1; then
        sysctl -w "net.ipv4.conf.${GCM_IF_P2P}.forwarding=1" >/dev/null \
            2>&1 || true
    fi
}

_GCM_RECOVER_SET_RESOLVE=0
_GCM_RECOVER_ACTIVE=0
_GCM_RECOVER_PREV_V4=""
_GCM_RECOVER_PREV_V6=""
_GCM_RECOVER_PREV_WGP2P=""
_GCM_RECOVER_API_PORT=443
_GCM_RECOVER_HAS_WSP2P=0
_GCM_RECOVER_HAS_WGP2P=0
_GCM_RECOVER_HAS_V6=0
_GCM_RECOVER_PREV_DNS="10.255.255.1"
_GCM_RECOVER_PREV_EP=""
_GCM_RECOVER_PREV_PORT=""
_GCM_RECOVER_PREV_KEY=""
_GCM_RECOVER_PREV_MTU=""
_GCM_RECOVER_PREV_PSK=""

_recover_restore_ws_inet() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local key="${_GCM_RECOVER_PREV_KEY}"
    local ep="${_GCM_RECOVER_PREV_EP}"
    local port="${_GCM_RECOVER_PREV_PORT}"
    local v4="${_GCM_RECOVER_PREV_V4}"
    local v6="${_GCM_RECOVER_PREV_V6}"
    local mtu="${_GCM_RECOVER_PREV_MTU:-1420}"
    local psk="${_GCM_RECOVER_PREV_PSK}"
    local psk_file="${cfg_dir}/wg_inet.psk"

    [[ -n "${key}" && -n "${ep}" && -n "${port}" ]] || return 0
    if [[ -n "${psk}" ]]; then
        write_file_atomic "${psk_file}" "0600" "${psk}"$'\n'
    fi
    [[ -r "${cfg_dir}/wg_inet.key" && -r "${psk_file}" ]] || return 0
    local allowed="0.0.0.0/0"
    [[ -n "${v6}" ]] && allowed="0.0.0.0/0, ::/0"
    local _old_p
    while IFS= read -r _old_p; do
        [[ -n "${_old_p}" && "${_old_p}" != "${key}" ]] &&
            _run_wg set "${GCM_IF_INET}" peer "${_old_p}" remove || true
    done < <(_run_wg show "${GCM_IF_INET}" peers 2>/dev/null || true)
    _run_wg set "${GCM_IF_INET}" \
        fwmark "${MARK_INET}" \
        private-key "${cfg_dir}/wg_inet.key" \
        peer "${key}" \
        preshared-key "${psk_file}" \
        endpoint "${ep}:${port}" \
        allowed-ips "${allowed}" \
        persistent-keepalive 25 2>/dev/null || true
    _run_ip -4 addr flush dev "${GCM_IF_INET}" 2>/dev/null || true
    _run_ip -6 addr flush dev "${GCM_IF_INET}" scope global \
        2>/dev/null || true
    [[ -n "${v4}" ]] &&
        _run_ip -4 addr add "${v4}" dev "${GCM_IF_INET}" 2>/dev/null || true
    [[ -n "${v6}" ]] &&
        _run_ip -6 addr add "${v6}" dev "${GCM_IF_INET}" 2>/dev/null || true
    _run_ip link set "${GCM_IF_INET}" mtu "${mtu}" up 2>/dev/null || true
}

_recover_cleanup() {
    if ((${_GCM_RECOVER_ACTIVE:-0} == 1)); then
        _GCM_RECOVER_ACTIVE=0
        if [[ -n "${_GCM_RECOVER_PREV_V4}" ]]; then
            _recover_restore_ws_inet
            local -a cached_api=()
            mapfile -t cached_api < <(
                fw_cached_api_ips "${GCM_STATE_DIR}"
            )
            fw_apply_ruleset "${_GCM_RECOVER_PREV_V4}" \
                "${_GCM_RECOVER_PREV_V6}" "${_GCM_RECOVER_PREV_WGP2P}" \
                "${_GCM_RECOVER_API_PORT}" "${cached_api[@]}" \
                2>/dev/null || true
            rules_install "${_GCM_RECOVER_HAS_WSP2P}" \
                "${_GCM_RECOVER_HAS_WGP2P}" "${_GCM_RECOVER_HAS_V6}" \
                2>/dev/null || true
            local rec_peers=""
            rec_peers="$(find_peers_json || true)"
            dns_apply "${GCM_IF_INET}" "${_GCM_RECOVER_PREV_DNS}" \
                "${_GCM_RECOVER_HAS_V6}" "${rec_peers}" 2>/dev/null || true
        else
            _teardown_system_impl || true
            if ((${GCM_DRY_RUN:-0} == 0)) && command -v systemctl >/dev/null \
                2>&1 && systemctl is-active --quiet \
                gcm-boot-killswitch.service 2>/dev/null; then
                fw_apply_boot_lock 2>/dev/null || true
            fi
        fi
    fi
    fw_flush_api_ips 2>/dev/null || true
    if ((${_GCM_RECOVER_SET_RESOLVE:-0} == 1)); then
        unset WS_CURL_RESOLVE
        _GCM_RECOVER_SET_RESOLVE=0
    fi
}

_recover_begin() {
    local -n out_api_ips="$1"
    local state_dir="$2"
    local ws_inet_v4="${3:-}" ws_inet_v6="${4:-}" wg_p2p_v4="${5:-}"
    local prev_dns="${6:-10.255.255.1}"
    local has_wsp2p="${7:-0}" has_wgp2p="${8:-0}"
    local host api_port
    IFS='|' read -r host api_port < <(_api_host_and_port)

    _GCM_RECOVER_PREV_V4="${ws_inet_v4}"
    _GCM_RECOVER_PREV_V6="${ws_inet_v6}"
    _GCM_RECOVER_PREV_WGP2P="${wg_p2p_v4}"
    _GCM_RECOVER_API_PORT="${api_port}"
    _GCM_RECOVER_HAS_WSP2P="${has_wsp2p}"
    _GCM_RECOVER_HAS_WGP2P="${has_wgp2p}"
    _GCM_RECOVER_HAS_V6=0
    [[ -n "${ws_inet_v6}" ]] && _GCM_RECOVER_HAS_V6=1
    _GCM_RECOVER_PREV_DNS="${prev_dns}"
    _GCM_RECOVER_ACTIVE=1
    gcm_push_trap "_recover_cleanup"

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
        _GCM_RECOVER_SET_RESOLVE=1
    fi
    fw_apply_ruleset "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${out_api_ips[@]}"
}

_recover_end() {
    _GCM_RECOVER_ACTIVE=0
    _recover_cleanup
    gcm_pop_trap
}

_build_ws_p2p_json() {
    local p_ep="$1" p_port="$2" p_key="$3" p_v4="$4" p_c4="$5" p_mtu="$6"
    jq --null-input \
        --arg p_c4 "${p_c4}" \
        --arg p_ep "${p_ep}" \
        --arg p_key "${p_key}" \
        --arg p_v4 "${p_v4}" \
        --argjson p_mtu "${p_mtu:-0}" \
        --argjson p_port "${p_port:-0}" \
        '{
          endpoint_ip: $p_ep, port: $p_port, wg_pubkey: $p_key,
          ipv4: $p_v4, hashed_v4: $p_c4, mtu: $p_mtu
        }'
}

_refresh_ws_p2p_mtu() {
    local prev_json="${1:-}"
    [[ -n "${prev_json}" ]] || return 0
    local ep_wsp2p wan_mtu_p2p cur_mtu_p2p=""
    ep_wsp2p="$(jq -r '.ws_p2p.endpoint_ip // empty' <<<"${prev_json}")"
    [[ -n "${ep_wsp2p}" ]] || return 0
    wan_mtu_p2p="$(wg_compute_outer_mtu "${ep_wsp2p}" "${MARK_P2P}")"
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
    shift 12
    local -a api_ips=("$@")

    local api_json="[]"
    if ((${#api_ips[@]} > 0)); then
        api_json="$(
            printf '%s\n' "${api_ips[@]}" |
                jq --raw-input --slurp \
                    'split("\n") | map(select(length > 0))'
        )"
    fi
    local meta_json
    meta_json="$(
        jq --null-input \
            --argjson api_ips "${api_json}" \
            --arg i_host "$(jq -r '.host' "${node_inet}")" \
            --arg i_ep "${i_ep}" \
            --argjson i_port "${i_port:-0}" \
            --arg i_key "${i_key}" \
            --arg i_v4 "${i_v4}" \
            --arg i_v6 "${i_v6}" \
            --arg i_c4 "${i_c4}" \
            --arg i_dns "${i_dns}" \
            --argjson i_sv6 "${i_sv6:-0}" \
            --argjson i_mtu "${i_mtu:-0}" \
            --argjson ws_p2p "${ws_p2p_json}" \
            '{
              schema_version: 1,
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
    local p2p_cfg="${cfg_dir}/p2p"
    config_load_auth "${p2p_cfg}"
    [[ -n "${SESSION_AUTH_HASH}" && -r "${p2p_cfg}/wg_inet.key" ]] ||
        die "WS_P2P_ENABLED=1 requires P2P Windscribe auth;" \
            "run 'gcm p2p login'."
    local node_p2p="${tmp_dir}/node_p2p.json"
    local init_p2p="${tmp_dir}/init_p2p.json"
    ws_select_node "${SESSION_AUTH_HASH}" "${WS_P2P_LOCATION}" 1 \
        "${WS_IS_PREMIUM:-0}" "${WS_PORT}" "${node_p2p}"
    ws_wg_init "${SESSION_AUTH_HASH}" \
        "$(<"${p2p_cfg}/wg_inet.pub")" "${DEVICE_ID_INET}" 0 \
        "${init_p2p}"
    local line
    line="$(_configure_ws_p2p_dev "${p2p_cfg}" "${node_p2p}" "${init_p2p}")"
    printf -v "${_out_line}" '%s' "${line}"
}

_reconcile_p2p_only_cleanup() {
    _teardown_system_impl || true
}

_reconcile_init_p2p_only() {
    local cfg_dir="$1"
    local state_dir="$2"

    ((WS_P2P_ENABLED == 1)) ||
        die "WS_P2P_ENABLED=1 is required when WS_INET_ENABLED=0."
    dns_require_resolved

    local tmp_dir p_c4="" p_ep="" p_port="" p_key="" p_v4="" p_mtu=""
    local has_ws_p2p=1 has_wg_p2p=0 p2p_line=""
    gcm_mktemp_dir tmp_dir
    _clear_gcm_rules 2>/dev/null || true
    gcm_push_trap "_reconcile_p2p_only_cleanup"

    _init_ws_p2p_transport "${cfg_dir}" "${tmp_dir}" p2p_line
    IFS='|' read -r p_ep p_port p_key p_v4 p_c4 p_mtu <<<"${p2p_line}"

    local peers_f=""
    peers_f="$(find_peers_json || true)"
    config_load_p2p "${cfg_dir}"
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if wg_check_p2p_collision "${P2P_SUBNET}" "${p_c4}"; then
            _setup_wg_p2p_overlay "${cfg_dir}" "${peers_f}"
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
        "${GCM_P2P_NS}" "${p_key}"; then
        die "Timed out waiting for ws-p2p handshake."
    fi
    local ws_p2p_json meta_json
    ws_p2p_json="$(_build_ws_p2p_json "${p_ep}" "${p_port}" "${p_key}" \
        "${p_v4}" "${p_c4}" "${p_mtu}")"
    meta_json="$(
        jq --null-input \
            --argjson ws_p2p "${ws_p2p_json}" \
            '{schema_version: 1, api_ips: [], ws_inet: null, ws_p2p: $ws_p2p}'
    )"
    tunnels_state_write "${state_dir}" "${meta_json}"
    if ((has_wg_p2p == 1)); then
        dns_apply "${GCM_IF_P2P}" "10.255.255.1" 0 "${peers_f}"
        _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1
    fi
    force_remove "${tmp_dir}"
    gcm_pop_trap
    gcm_pop_trap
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

    dns_require_resolved
    config_load_auth "${cfg_dir}"
    [[ -n "${SESSION_AUTH_HASH}" ]] || die "Not logged in; run 'gcm login'."
    [[ -r "${cfg_dir}/wg_inet.key" ]] ||
        die "Missing ${cfg_dir}/wg_inet.key; run 'gcm login'."

    _GCM_RECOVER_PREV_EP=""
    _GCM_RECOVER_PREV_PORT=""
    _GCM_RECOVER_PREV_KEY=""
    _GCM_RECOVER_PREV_MTU=""
    _GCM_RECOVER_PREV_PSK=""

    local tmp_dir api_port host
    gcm_mktemp_dir tmp_dir
    IFS='|' read -r host api_port < <(_api_host_and_port)

    local -a api_ips=()
    _recover_begin api_ips "${state_dir}" "" "" ""

    local node_inet="${tmp_dir}/node_inet.json"
    local init_inet="${tmp_dir}/init_inet.json"
    ws_select_node "${SESSION_AUTH_HASH}" "${WS_LOCATION}" 0 \
        "${WS_IS_PREMIUM:-0}" "${WS_PORT}" "${node_inet}"
    ws_wg_init "${SESSION_AUTH_HASH}" "$(<"${cfg_dir}/wg_inet.pub")" \
        "${DEVICE_ID_INET}" 0 "${init_inet}"

    local i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu inet_line
    inet_line="$(_configure_ws_inet_dev "${cfg_dir}" "${node_inet}" \
        "${init_inet}")"
    IFS='|' read -r i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu \
        <<<"${inet_line}"

    local has_ws_p2p=0 p_c4="" p_ep="" p_port="" p_key="" p_v4="" p_mtu=""
    local p2p_line=""
    if ((WS_P2P_ENABLED == 1)); then
        _init_ws_p2p_transport "${cfg_dir}" "${tmp_dir}" p2p_line
        IFS='|' read -r p_ep p_port p_key p_v4 p_c4 p_mtu <<<"${p2p_line}"
        has_ws_p2p=1
    fi

    local has_wg_p2p=0 wg_p2p_ip="" peers_f=""
    peers_f="$(find_peers_json || true)"
    config_load_p2p "${cfg_dir}"
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if wg_check_p2p_collision "${P2P_SUBNET}" "${i_c4}" "${p_c4}"; then
            _setup_wg_p2p_overlay "${cfg_dir}" "${peers_f}"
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
        "${i_key}"; then
        die "Timed out after ${HANDSHAKE_WAIT_SEC}s waiting for ws-inet" \
            "handshake; check connectivity or HANDSHAKE_WAIT_SEC."
    fi
    if ((has_ws_p2p == 1)); then
        if ! wg_wait_handshake "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
            "${GCM_P2P_NS}" "${p_key}"; then
            die "Timed out after ${HANDSHAKE_WAIT_SEC}s waiting for ws-p2p" \
                "handshake; check connectivity or HANDSHAKE_WAIT_SEC."
        fi
    fi
    _recover_end

    local ws_p2p_json="null"
    if ((has_ws_p2p == 1)); then
        ws_p2p_json="$(_build_ws_p2p_json "${p_ep}" "${p_port}" "${p_key}" \
            "${p_v4}" "${p_c4}" "${p_mtu}")"
    fi
    _write_tunnels_state_json "${state_dir}" "${node_inet}" \
        "${i_ep}" "${i_port}" "${i_key}" "${i_v4}" "${i_v6}" "${i_c4}" \
        "${i_dns}" "${i_sv6}" "${i_mtu}" "${ws_p2p_json}" "${api_ips[@]}"
    if ((has_wg_p2p == 1)); then
        _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1
    fi
    force_remove "${tmp_dir}"
    gcm_pop_trap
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
    _GCM_RECOVER_PREV_EP=""
    _GCM_RECOVER_PREV_PORT=""
    _GCM_RECOVER_PREV_KEY=""
    _GCM_RECOVER_PREV_MTU=""
    _GCM_RECOVER_PREV_PSK=""
    if [[ -r "${cfg_dir}/wg_inet.psk" ]]; then
        IFS= read -r _GCM_RECOVER_PREV_PSK <"${cfg_dir}/wg_inet.psk" || true
    fi
    prev_json="$(tunnels_state_read "${state_dir}" || true)"
    if [[ -n "${prev_json}" ]]; then
        prev_v4="$(jq -r '.ws_inet.ipv4 // empty' <<<"${prev_json}")"
        prev_v6="$(jq -r '.ws_inet.ipv6 // empty' <<<"${prev_json}")"
        prev_dns="$(jq -r '.ws_inet.dns // "10.255.255.1"' <<<"${prev_json}")"
        prev_c4_p2p="$(jq -r '.ws_p2p.hashed_v4 // empty' <<<"${prev_json}")"
        _GCM_RECOVER_PREV_EP="$(
            jq -r '.ws_inet.endpoint_ip // empty' <<<"${prev_json}"
        )"
        _GCM_RECOVER_PREV_PORT="$(
            jq -r '.ws_inet.port // empty' <<<"${prev_json}"
        )"
        _GCM_RECOVER_PREV_KEY="$(
            jq -r '.ws_inet.wg_pubkey // empty' <<<"${prev_json}"
        )"
        _GCM_RECOVER_PREV_MTU="$(
            jq -r '.ws_inet.mtu // empty' <<<"${prev_json}"
        )"
    fi
    config_load_p2p "${cfg_dir}"
    [[ -n "${P2P_ASSIGNED_IP}" ]] && wg_p2p_v4="${P2P_ASSIGNED_IP}/32"

    local prev_wsp2p=0 prev_wgp2p=0
    if ((WS_P2P_ENABLED == 1)) && _ns_ip "${GCM_P2P_NS}" link show \
        dev "${GCM_IF_WSP2P}" >/dev/null 2>&1; then
        prev_wsp2p=1
    fi
    if _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
        prev_wgp2p=1
    fi

    local tmp_dir host api_port
    gcm_mktemp_dir tmp_dir
    IFS='|' read -r host api_port < <(_api_host_and_port)

    local -a api_ips=()
    _recover_begin api_ips "${state_dir}" "${prev_v4}" "${prev_v6}" \
        "${wg_p2p_v4}" "${prev_dns}" "${prev_wsp2p}" "${prev_wgp2p}"

    local node_inet="${tmp_dir}/node_inet.json"
    local init_inet="${tmp_dir}/init_inet.json"
    ws_select_node "${SESSION_AUTH_HASH}" "${WS_LOCATION}" 0 \
        "${WS_IS_PREMIUM:-0}" "${WS_PORT}" "${node_inet}"
    ws_wg_init "${SESSION_AUTH_HASH}" "$(<"${cfg_dir}/wg_inet.pub")" \
        "${DEVICE_ID_INET}" 0 "${init_inet}"

    local i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu inet_line
    inet_line="$(_configure_ws_inet_dev "${cfg_dir}" "${node_inet}" \
        "${init_inet}")"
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
            elif _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
                local new_inner_mtu cur_p2p_mtu=""
                new_inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
                _wg_get_iface_mtu "${GCM_IF_P2P}" "" cur_p2p_mtu
                if [[ -n "${cur_p2p_mtu}" &&
                    "${cur_p2p_mtu}" != "${new_inner_mtu}" ]]; then
                    _run_ip link set "${GCM_IF_P2P}" mtu "${new_inner_mtu}"
                fi
                has_wg_p2p=1
            fi
        elif _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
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
        "${i_key}"; then
        die "Timed out after ${HANDSHAKE_WAIT_SEC}s waiting for ws-inet" \
            "handshake during --inet-only; check connectivity or" \
            "HANDSHAKE_WAIT_SEC."
    fi
    _recover_end

    local existing_p2p="null"
    if [[ -n "${prev_json}" ]]; then
        existing_p2p="$(jq -c '.ws_p2p // null' <<<"${prev_json}")"
    fi
    _write_tunnels_state_json "${state_dir}" "${node_inet}" \
        "${i_ep}" "${i_port}" "${i_key}" "${i_v4}" "${i_v6}" "${i_c4}" \
        "${i_dns}" "${i_sv6}" "${i_mtu}" "${existing_p2p}" "${api_ips[@]}"
    if ((has_wg_p2p == 1 && WS_P2P_ENABLED == 0)); then
        _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1
    fi
    force_remove "${tmp_dir}"
    gcm_pop_trap
}

_reconcile_delta_impl() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --delta"
        return 0
    fi

    local force_ep="${GCM_FORCE_REFRESH:-0}"
    if ((WS_INET_ENABLED == 0)); then
        if ((WS_P2P_ENABLED == 1)); then
            if ! _ns_ip "${GCM_P2P_NS}" link show \
                dev "${GCM_IF_WSP2P}" >/dev/null 2>&1 ||
                wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" \
                    "${GCM_IF_WSP2P}" "${GCM_P2P_NS}"; then
                _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
                return 0
            fi
            local prev_json=""
            prev_json="$(tunnels_state_read "${state_dir}" || true)"
            _refresh_ws_p2p_mtu "${prev_json}"
        fi
        config_load_p2p "${cfg_dir}"
        local peers_f=""
        peers_f="$(find_peers_json || true)"
        if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
            is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
            if ! _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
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
            _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" \
                "${force_ep}"
        fi
        if declare -F _app_reconcile_active >/dev/null 2>&1; then
            _app_reconcile_active "${cfg_dir}"
        fi
        return 0
    fi

    if ! _run_ip link show dev "${GCM_IF_INET}" >/dev/null 2>&1; then
        if [[ -n "${INVOCATION_ID:-}" ]] &&
            command -v systemctl >/dev/null 2>&1 &&
            systemctl is-failed --quiet gcm-tunnel.service 2>/dev/null; then
            systemctl start --no-block gcm-tunnel.service 2>/dev/null || true
            return 0
        fi
        _reconcile_init_impl
        return 0
    fi

    local stale_inet=0 stale_p2p=0
    if wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" "${GCM_IF_INET}"; then
        stale_inet=1
    fi
    if ((WS_P2P_ENABLED == 1)); then
        if ! _ns_ip "${GCM_P2P_NS}" link show \
            dev "${GCM_IF_WSP2P}" >/dev/null 2>&1 ||
            wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" \
                "${GCM_IF_WSP2P}" "${GCM_P2P_NS}"; then
            stale_p2p=1
        fi
    fi

    if ((stale_p2p == 1)); then
        log_warn "ws-p2p handshake age exceeded ${HANDSHAKE_STALE_SEC}s;" \
            "re-initializing tunnels."
        _reconcile_init_impl
        return 0
    elif ((stale_inet == 1)); then
        log_warn "ws-inet handshake age exceeded ${HANDSHAKE_STALE_SEC}s;" \
            "recovering ws-inet."
        _reconcile_inet_only_impl
        return 0
    fi

    local prev_json=""
    prev_json="$(tunnels_state_read "${state_dir}" || true)"
    if [[ -n "${prev_json}" ]]; then
        local ep_inet wan_mtu_inet cur_mtu_inet=""
        ep_inet="$(jq -r '.ws_inet.endpoint_ip // empty' <<<"${prev_json}")"
        if [[ -n "${ep_inet}" ]]; then
            wan_mtu_inet="$(wg_compute_outer_mtu "${ep_inet}" "${MARK_INET}")"
            _wg_get_iface_mtu "${GCM_IF_INET}" "" cur_mtu_inet
            if [[ -n "${cur_mtu_inet}" &&
                "${cur_mtu_inet}" != "${wan_mtu_inet}" ]]; then
                _run_ip link set "${GCM_IF_INET}" mtu "${wan_mtu_inet}"
            fi
        fi
        if ((WS_P2P_ENABLED == 1)); then
            _refresh_ws_p2p_mtu "${prev_json}"
        fi
    fi

    local peers_f="" cur_dns="10.255.255.1" has_v6=0
    peers_f="$(find_peers_json || true)"
    if [[ -n "${prev_json}" ]]; then
        cur_dns="$(jq -r '.ws_inet.dns // "10.255.255.1"' <<<"${prev_json}")"
        [[ -n "$(jq -r '.ws_inet.ipv6 // empty' <<<"${prev_json}")" ]] &&
            has_v6=1
    fi

    config_load_p2p "${cfg_dir}"
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if ! _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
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
        _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" \
            "${force_ep}"
    fi
    fw_sync_dns_guard "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${cur_dns}" "${has_v6}" "${peers_f}"
    if declare -F _app_reconcile_active >/dev/null 2>&1; then
        _app_reconcile_active "${cfg_dir}"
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
    force_remove "${GCM_UNBOUND_CONF}" "${GCM_STATE_DIR}/p2p_endpoint"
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
    delta) with_flock "${GCM_RECONCILE_LOCK}" _reconcile_delta_impl ;;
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
