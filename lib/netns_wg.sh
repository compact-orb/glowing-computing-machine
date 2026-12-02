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

readonly GCM_P2P_NS="ns_p2p"
readonly GCM_IF_INET="ws-inet"
readonly GCM_IF_WSP2P="ws-p2p"
readonly GCM_IF_P2P="wg-p2p"
readonly GCM_RECONCILE_LOCK="/run/gcm/reconcile.lock"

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
    local host_bits=$((32 - min_p))
    local host_mask
    if ((host_bits == 32)); then
        host_mask=4294967295
    else
        host_mask=$(((1 << host_bits) - 1))
    fi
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

wg_compute_outer_mtu() {
    local endpoint_ip="${1:?missing endpoint ip}"
    local mark="${2:-${MARK_INET:-0x51801}}"
    local route_line="" wan_mtu=1500
    IFS= read -r route_line < <(
        _run_ip route get "${endpoint_ip}" mark "${mark}" 2>/dev/null || true
    ) || true
    if [[ -z "${route_line}" ]]; then
        IFS= read -r route_line < <(
            _run_ip route get "${endpoint_ip}" 2>/dev/null || true
        ) || true
    fi
    local dev_re='[[:space:]]dev[[:space:]]+([^[:space:]]+)'
    if [[ "${route_line}" =~ (^|[[:space:]])mtu[[:space:]]+([0-9]+) ]]; then
        wan_mtu="${BASH_REMATCH[2]}"
    elif [[ "${route_line}" =~ ${dev_re} ]]; then
        local wan_dev="${BASH_REMATCH[1]}"
        if [[ -r "/sys/class/net/${wan_dev}/mtu" ]]; then
            wan_mtu="$(<"/sys/class/net/${wan_dev}/mtu")"
        else
            local link_info
            link_info="$(
                _run_ip link show dev "${wan_dev}" 2>/dev/null || true
            )"
            if [[ "${link_info}" =~ [[:space:]]mtu[[:space:]]+([0-9]+) ]]; then
                wan_mtu="${BASH_REMATCH[1]}"
            fi
        fi
    fi
    local mtu=$((wan_mtu - 80))
    ((mtu < 1280)) && mtu=1280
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
    local link_info="" outer_mtu=1420
    if [[ -n "${netns_name}" ]]; then
        link_info="$(
            _ns_ip "${netns_name}" link show dev "${outer_iface}" \
                2>/dev/null || true
        )"
    elif [[ -r "/sys/class/net/${outer_iface}/mtu" ]]; then
        outer_mtu="$(<"/sys/class/net/${outer_iface}/mtu")"
    else
        link_info="$(
            _run_ip link show dev "${outer_iface}" 2>/dev/null || true
        )"
    fi
    if [[ "${link_info}" =~ [[:space:]]mtu[[:space:]]+([0-9]+) ]]; then
        outer_mtu="${BASH_REMATCH[1]}"
    fi
    local mtu=$((outer_mtu - 80))
    ((mtu < 1280)) && mtu=1280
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
    tmp_dir="$(gcm_mktemp_dir)"
    cfg_file="${tmp_dir}/${iface}.conf"
    priv_key="$(<"${priv_key_file}")"
    priv_key="${priv_key//[$'\n\r ']/}"
    {
        printf '[Interface]\n'
        printf 'PrivateKey = %s\n' "${priv_key}"
        if is_valid_port "${listen_port}"; then
            printf 'ListenPort = %s\n' "${listen_port}"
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
                ] | join("|")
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

wg_has_stale_handshake() {
    local stale_sec="${1:?missing stale sec}"
    local iface="${2:?missing iface}"
    local netns_name="${3:-}"
    local now
    printf -v now '%(%s)T' -1
    local pub ts
    while IFS=$'\t' read -r pub ts; do
        [[ -n "${pub}" && -n "${ts}" ]] || continue
        [[ "${ts}" =~ ^[0-9]+$ ]] || continue
        if ((ts == 0)); then
            continue
        fi
        if ((now - ts >= stale_sec)); then
            return 0
        fi
    done < <(_wg_latest_handshakes "${iface}" "${netns_name}")
    return 1
}

wg_wait_handshake() {
    local iface="${1:?missing iface}"
    local wait_sec="${2:-15}"
    local now_sec
    printf -v now_sec '%(%s)T' -1
    local deadline=$((now_sec + wait_sec))
    while true; do
        local pub ts
        while IFS=$'\t' read -r pub ts; do
            [[ -n "${pub}" && "${ts}" =~ ^[0-9]+$ ]] || continue
            if ((ts > 0)); then
                return 0
            fi
        done < <(_wg_latest_handshakes "${iface}")
        printf -v now_sec '%(%s)T' -1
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
    ep_ip="$(jq -r '.endpoint_ip' "${node_json}")"
    ep_port="$(jq -r '.port' "${node_json}")"
    peer_key="$(jq -r '.wg_pubkey' "${node_json}")"
    srv_v6="$(jq -r '.srv_ipv6 // 0' "${node_json}")"
    robert_dns="$(jq -r '.data.config.DNS // "10.255.255.1"' "${init_json}")"
    robert_dns="${robert_dns%%,*}"
    [[ -n "${robert_dns}" ]] || robert_dns="10.255.255.1"

    local psk_file="${cfg_dir}/wg_inet.psk"
    psk_inet="$(jq -r '.data.config.PresharedKey' "${init_json}")"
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

    if ! _run_ip link show dev "${GCM_IF_INET}" >/dev/null 2>&1; then
        _run_ip link add "${GCM_IF_INET}" type wireguard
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
    local cfg_dir="$1"
    local node_json="$2"
    local init_json="$3"

    local ep_ip ep_port peer_key psk_p2p
    ep_ip="$(jq -r '.endpoint_ip' "${node_json}")"
    ep_port="$(jq -r '.port' "${node_json}")"
    peer_key="$(jq -r '.wg_pubkey' "${node_json}")"

    local psk_file="${cfg_dir}/wg_p2p_transport.psk"
    psk_p2p="$(jq -r '.data.config.PresharedKey' "${init_json}")"
    write_file_atomic "${psk_file}" "0600" "${psk_p2p}"$'\n'

    local pub_p2p cidr_v4 ip_v4 outer_mtu
    pub_p2p="$(<"${cfg_dir}/wg_p2p_transport.pub")"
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
        private-key "${cfg_dir}/wg_p2p_transport.key" \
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

    wg_apply_peers "${GCM_IF_P2P}" "${cfg_dir}/wg_p2p.key" \
        "${P2P_LISTEN_PORT:-0}" "${p2p_json}"
}

_find_peers_json() {
    if [[ -r /run/gcm-sync/peers.json ]]; then
        printf '/run/gcm-sync/peers.json\n'
    elif [[ -r /var/lib/gcm-sync/peers.json ]]; then
        printf '/var/lib/gcm-sync/peers.json\n'
    fi
}

_GCM_RECOVER_SET_RESOLVE=0

_recover_cleanup() {
    fw_flush_api_ips
    if ((${_GCM_RECOVER_SET_RESOLVE:-0} == 1)); then
        unset WS_CURL_RESOLVE
        _GCM_RECOVER_SET_RESOLVE=0
    fi
}

_recover_begin() {
    local -n out_api_ips="$1"
    local state_dir="$2"
    local ws_inet_v4="${3:-}" ws_inet_v6="${4:-}" wg_p2p_v4="${5:-}"
    local host api_port
    IFS='|' read -r host api_port < <(_api_host_and_port)
    out_api_ips=()
    mapfile -t out_api_ips < <(fw_resolve_api_ips "${state_dir}")
    ((${#out_api_ips[@]} > 0)) ||
        die "Unable to resolve Windscribe API endpoint (${host})"
    rules_suspend_catchall
    dns_revert "${GCM_IF_INET}"
    if [[ -z "${WS_CURL_RESOLVE:-}" ]] && ! is_valid_ipv4 "${host}"; then
        export WS_CURL_RESOLVE="${host}:${api_port}:${out_api_ips[0]}"
        _GCM_RECOVER_SET_RESOLVE=1
    fi
    gcm_push_trap "_recover_cleanup"
    fw_apply_ruleset "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${out_api_ips[@]}"
}

_recover_end() {
    _recover_cleanup
    gcm_pop_trap
}

_reconcile_init_impl() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    config_load_auth "${cfg_dir}"
    [[ -n "${SESSION_AUTH_HASH}" ]] || die "Not logged in; run gcm login"
    [[ -r "${cfg_dir}/wg_inet.key" ]] || die "Missing wg_inet.key; run login"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --init from ${cfg_dir}"
        return 0
    fi

    local tmp_dir api_port host
    tmp_dir="$(gcm_mktemp_dir)"
    IFS='|' read -r host api_port < <(_api_host_and_port)

    local -a api_ips=()
    _recover_begin api_ips "${state_dir}" "" "" ""

    local node_inet="${tmp_dir}/node_inet.json"
    local init_inet="${tmp_dir}/init_inet.json"
    ws_select_node "${SESSION_AUTH_HASH}" "${WS_LOCATION}" \
        "${WS_SERVER_OVERRIDE}" 0 "${WS_IS_PREMIUM:-0}" "${WS_PORT}" \
        "${node_inet}"
    ws_wg_init "${SESSION_AUTH_HASH}" "$(<"${cfg_dir}/wg_inet.pub")" \
        "${DEVICE_ID_INET}" 0 "${init_inet}"

    local i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu inet_line
    inet_line="$(_configure_ws_inet_dev "${cfg_dir}" "${node_inet}" \
        "${init_inet}")"
    IFS='|' read -r i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu \
        <<<"${inet_line}"

    local has_ws_p2p=0 p_c4="" p_ep="" p_port="" p_key="" p_v4="" p_mtu=""
    if ((WS_P2P_ENABLED == 1)); then
        [[ -r "${cfg_dir}/wg_p2p_transport.key" ]] ||
            die "Missing wg_p2p_transport.key; re-run gcm login"
        local node_p2p="${tmp_dir}/node_p2p.json"
        local init_p2p="${tmp_dir}/init_p2p.json"
        ws_select_node "${SESSION_AUTH_HASH}" "${WS_P2P_LOCATION}" "" 1 \
            "${WS_IS_PREMIUM:-0}" "${WS_PORT}" "${node_p2p}"
        ws_wg_init "${SESSION_AUTH_HASH}" \
            "$(<"${cfg_dir}/wg_p2p_transport.pub")" "${DEVICE_ID_P2P}" 0 \
            "${init_p2p}"
        local p2p_line
        p2p_line="$(_configure_ws_p2p_dev "${cfg_dir}" "${node_p2p}" \
            "${init_p2p}")"
        IFS='|' read -r p_ep p_port p_key p_v4 p_c4 p_mtu <<<"${p2p_line}"
        has_ws_p2p=1
    fi

    local has_wg_p2p=0 wg_p2p_ip=""
    config_load_p2p "${cfg_dir}"
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if wg_check_p2p_collision "${P2P_SUBNET}" "${i_c4}" "${p_c4}"; then
            local peers_f
            peers_f="$(_find_peers_json || true)"
            _setup_wg_p2p_overlay "${cfg_dir}" "${peers_f}"
            wg_p2p_ip="${P2P_ASSIGNED_IP}/32"
            has_wg_p2p=1
        else
            log_warn "Failing closed wg-p2p due to subnet collision."
            _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
        fi
    fi

    local has_v6=0
    [[ -n "${i_v6}" ]] && has_v6=1

    fw_apply_ruleset "${i_v4}" "${i_v6}" "${wg_p2p_ip}" \
        "${api_port}" "${api_ips[@]}"
    rules_install "${has_ws_p2p}" "${has_wg_p2p}" "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${i_dns}"

    if ! wg_wait_handshake "${GCM_IF_INET}" "${HANDSHAKE_WAIT_SEC}"; then
        die "Timed out (${HANDSHAKE_WAIT_SEC}s) waiting for ws-inet handshake"
    fi
    _recover_end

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
            --argjson has_p2p "${has_ws_p2p}" \
            --arg p_ep "${p_ep}" \
            --arg p_port "${p_port:-0}" \
            --arg p_key "${p_key}" \
            --arg p_v4 "${p_v4}" \
            --arg p_c4 "${p_c4}" \
            --arg p_mtu "${p_mtu:-0}" \
            '{
              schema_version: 1,
              api_ips: $api_ips,
              ws_inet: {
                host: $i_host, endpoint_ip: $i_ep, port: $i_port,
                wg_pubkey: $i_key, ipv4: $i_v4, ipv6: $i_v6,
                hashed_v4: $i_c4, dns: $i_dns, srv_ipv6: $i_sv6, mtu: $i_mtu
              },
              ws_p2p: (if $has_p2p == 1 then {
                endpoint_ip: $p_ep, port: ($p_port | tonumber),
                wg_pubkey: $p_key, ipv4: $p_v4, hashed_v4: $p_c4,
                mtu: ($p_mtu | tonumber)
              } else null end)
            }'
    )"
    tunnels_state_write "${state_dir}" "${meta_json}"
}

_reconcile_inet_only_impl() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    if [[ -n "${GCM_SWITCH_LOCATION:-}" || -n "${GCM_SWITCH_SERVER:-}" ]]; then
        [[ -n "${GCM_SWITCH_LOCATION:-}" ]] &&
            WS_LOCATION="${GCM_SWITCH_LOCATION}"
        WS_SERVER_OVERRIDE="${GCM_SWITCH_SERVER:-}"
    fi
    config_load_auth "${cfg_dir}"
    [[ -n "${SESSION_AUTH_HASH}" ]] || die "Not logged in; run gcm login"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would switch ws-inet in place"
        return 0
    fi

    local prev_json="" prev_v4="" prev_v6="" wg_p2p_v4=""
    prev_json="$(tunnels_state_read "${state_dir}" || true)"
    if [[ -n "${prev_json}" ]]; then
        prev_v4="$(jq -r '.ws_inet.ipv4 // empty' <<<"${prev_json}")"
        prev_v6="$(jq -r '.ws_inet.ipv6 // empty' <<<"${prev_json}")"
    fi
    config_load_p2p "${cfg_dir}"
    [[ -n "${P2P_ASSIGNED_IP}" ]] && wg_p2p_v4="${P2P_ASSIGNED_IP}/32"

    local tmp_dir host api_port
    tmp_dir="$(gcm_mktemp_dir)"
    IFS='|' read -r host api_port < <(_api_host_and_port)

    local -a api_ips=()
    _recover_begin api_ips "${state_dir}" "${prev_v4}" "${prev_v6}" \
        "${wg_p2p_v4}"

    local node_inet="${tmp_dir}/node_inet.json"
    local init_inet="${tmp_dir}/init_inet.json"
    ws_select_node "${SESSION_AUTH_HASH}" "${WS_LOCATION}" \
        "${WS_SERVER_OVERRIDE}" 0 "${WS_IS_PREMIUM:-0}" "${WS_PORT}" \
        "${node_inet}"
    ws_wg_init "${SESSION_AUTH_HASH}" "$(<"${cfg_dir}/wg_inet.pub")" \
        "${DEVICE_ID_INET}" 0 "${init_inet}"

    local i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu inet_line
    inet_line="$(_configure_ws_inet_dev "${cfg_dir}" "${node_inet}" \
        "${init_inet}")"
    IFS='|' read -r i_ep i_port i_key i_sv6 i_dns i_v4 i_v6 i_c4 i_mtu \
        <<<"${inet_line}"

    local has_ws_p2p=0 has_wg_p2p=0 has_v6=0
    if ((WS_P2P_ENABLED == 1)); then
        if _ns_ip "${GCM_P2P_NS}" link show \
            dev "${GCM_IF_WSP2P}" >/dev/null 2>&1; then
            has_ws_p2p=1
        fi
    fi
    if _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
        has_wg_p2p=1
    fi
    [[ -n "${i_v6}" ]] && has_v6=1

    fw_apply_ruleset "${i_v4}" "${i_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${api_ips[@]}"
    rules_install "${has_ws_p2p}" "${has_wg_p2p}" "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${i_dns}"

    if ! wg_wait_handshake "${GCM_IF_INET}" "${HANDSHAKE_WAIT_SEC}"; then
        die "Timed out waiting for ws-inet handshake on --inet-only"
    fi
    _recover_end

    local existing_p2p="null"
    if [[ -n "${prev_json}" ]]; then
        existing_p2p="$(jq -c '.ws_p2p // null' <<<"${prev_json}")"
    fi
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
            --argjson i_port "${i_port}" \
            --arg i_key "${i_key}" \
            --arg i_v4 "${i_v4}" \
            --arg i_v6 "${i_v6}" \
            --arg i_c4 "${i_c4}" \
            --arg i_dns "${i_dns}" \
            --argjson i_sv6 "${i_sv6}" \
            --argjson i_mtu "${i_mtu}" \
            --argjson ws_p2p "${existing_p2p}" \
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

_reconcile_delta_impl() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --delta"
        return 0
    fi

    if ! _run_ip link show dev "${GCM_IF_INET}" >/dev/null 2>&1; then
        _reconcile_init_impl
        return 0
    fi

    local stale_inet=0 stale_p2p=0
    if wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" "${GCM_IF_INET}"; then
        stale_inet=1
    fi
    if ((WS_P2P_ENABLED == 1)) && wg_has_stale_handshake \
        "${HANDSHAKE_STALE_SEC}" "${GCM_IF_WSP2P}" "${GCM_P2P_NS}"; then
        stale_p2p=1
    fi

    if ((stale_p2p == 1)); then
        log_warn \
            "ws-p2p handshake exceeded ${HANDSHAKE_STALE_SEC}s; re-initing"
        _reconcile_init_impl
        return 0
    elif ((stale_inet == 1)); then
        log_warn \
            "ws-inet handshake exceeded ${HANDSHAKE_STALE_SEC}s; recovering"
        _reconcile_inet_only_impl
        return 0
    fi

    local prev_json=""
    prev_json="$(tunnels_state_read "${state_dir}" || true)"
    if [[ -n "${prev_json}" ]]; then
        local ep_inet wan_mtu_inet cur_mtu_inet
        ep_inet="$(jq -r '.ws_inet.endpoint_ip // empty' <<<"${prev_json}")"
        if [[ -n "${ep_inet}" ]]; then
            wan_mtu_inet="$(wg_compute_outer_mtu "${ep_inet}")"
            cur_mtu_inet=""
            if [[ -r "/sys/class/net/${GCM_IF_INET}/mtu" ]]; then
                cur_mtu_inet="$(<"/sys/class/net/${GCM_IF_INET}/mtu")"
            fi
            if [[ -n "${cur_mtu_inet}" &&
                "${cur_mtu_inet}" != "${wan_mtu_inet}" ]]; then
                _run_ip link set "${GCM_IF_INET}" mtu "${wan_mtu_inet}"
            fi
        fi
    fi

    config_load_p2p "${cfg_dir}"
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}" &&
        _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
        local peers_f inner_mtu cur_p2p_mtu
        peers_f="$(_find_peers_json || true)"
        wg_apply_peers "${GCM_IF_P2P}" "${cfg_dir}/wg_p2p.key" \
            "${P2P_LISTEN_PORT:-0}" "${peers_f}"
        if ((WS_P2P_ENABLED == 1)); then
            inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_WSP2P}" \
                "${GCM_P2P_NS}")"
        else
            inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
        fi
        cur_p2p_mtu=""
        if [[ -r "/sys/class/net/${GCM_IF_P2P}/mtu" ]]; then
            cur_p2p_mtu="$(<"/sys/class/net/${GCM_IF_P2P}/mtu")"
        fi
        if [[ -n "${cur_p2p_mtu}" && "${cur_p2p_mtu}" != "${inner_mtu}" ]]; then
            _run_ip link set "${GCM_IF_P2P}" mtu "${inner_mtu}"
        fi
    fi
}

_teardown_system_impl() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would tear down tunnels, ns_p2p, rules, and nft"
        return 0
    fi
    dns_revert "${GCM_IF_INET}"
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
    local mode_delta=0 mode_init=0 mode_inet_only=0
    cli_reset
    cli_set_help "Usage: gcm reconcile [options]"
    cli_define_flag "mode_delta" "-d|--delta" \
        "Run incremental handshake/MTU/peer reconciliation (default)" 0
    cli_define_flag "mode_inet_only" "-I|--inet-only" \
        "Reconcile ws-inet only while preserving ws-p2p/wg-p2p" 0
    cli_define_flag "mode_init" "-i|--init" \
        "Initialize tunnels, namespace, rules, firewall, and DNS" 0
    cli_parse "$@"
    if ((mode_delta + mode_init + mode_inet_only > 1)); then
        die "Specify at most one of --delta, --inet-only, or --init"
    fi
    local mode="delta"
    ((mode_init == 1)) && mode="init"
    ((mode_inet_only == 1)) && mode="inet_only"
    ((GCM_DRY_RUN == 1)) || require_root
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
    local loc="" srv=""
    cli_reset
    cli_set_help "Usage: gcm switch [options]"
    cli_define_option "loc" "-l|--location" \
        "Target Windscribe location filter" 0 ""
    cli_define_option "srv" "-s|--server" \
        "Explicit Windscribe server hostname" 0 ""
    cli_parse "$@"
    ((GCM_DRY_RUN == 1)) || require_root
    [[ -n "${loc}" || -n "${srv}" ]] ||
        die "Specify --location or --server"
    GCM_SWITCH_LOCATION="${loc}" GCM_SWITCH_SERVER="${srv}" \
        gcm_cmd_reconcile --inet-only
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
        log_info "Foreground tunnel active; waiting for INT/TERM."
        while true; do
            sleep 45
            gcm_cmd_reconcile --delta || true
        done
    else
        ((GCM_DRY_RUN == 1)) && {
            log_info "Dry-run: would start gcm-tunnel.service"
            return 0
        }
        systemctl start gcm-tunnel.service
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
        "Tear down interfaces, netns, rules, nftables, and DNS" 0
    cli_parse "$@"
    ((GCM_DRY_RUN == 1)) || require_root
    if ((sys_mode == 1)); then
        require_commands ip nft wg
        with_flock "${GCM_RECONCILE_LOCK}" _teardown_system_impl
    else
        ((GCM_DRY_RUN == 1)) && {
            log_info "Dry-run: would stop gcm-tunnel.service"
            return 0
        }
        systemctl stop gcm-sync.service 2>/dev/null || true
        systemctl stop gcm-tunnel.service
    fi
}
