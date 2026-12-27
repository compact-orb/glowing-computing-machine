# shellcheck shell=bash
# P2P endpoint discovery, caching, and deferred sync.

[[ -n "${_GCM_P2P_ENDPOINT_LOADED:-}" ]] && return 0
readonly _GCM_P2P_ENDPOINT_LOADED=1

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
if [[ -z "${_GCM_WS_HTTP_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_http.sh
    source "${GCM_LIB_DIR}/ws_http.sh"
fi
if [[ -z "${_GCM_ROUTING_FW_LOADED:-}" ]]; then
    # shellcheck source=../lib/routing_fw.sh
    source "${GCM_LIB_DIR}/routing_fw.sh"
fi
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
fi
if [[ -z "${_GCM_P2P_API_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_api.sh
    source "${GCM_LIB_DIR}/p2p_api.sh"
fi

if [[ -z "${GCM_P2P_SYNC_LOCK:-}" ]]; then
    gcm_p2p_sync_lock_path GCM_P2P_SYNC_LOCK
fi
readonly GCM_P2P_SYNC_LOCK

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

    local p2p_ns=""
    gcm_p2p_netns p2p_ns
    if ((WS_P2P_ENABLED == 1)); then
        local host port resolved="" ip="" p2p_api_trap=""
        IFS='|' read -r host port < <(api_host_and_port)
        local trap_cmd="android_fw_sync_api_ips_p2p || true"
        if [[ -z "${WS_CURL_RESOLVE:-}" ]] && ! is_valid_ipv4 "${host}"; then
            resolved="$(fw_resolve_api_ips "${state_dir}")" || resolved=""
            local deadline=$((SECONDS + budget))
            local attempts=0 rem call_max call_conn
            while IFS= read -r ip; do
                [[ -n "${ip}" ]] || continue
                ((attempts < max_attempts)) || break
                rem=$((deadline - SECONDS))
                if ((rem <= 0)); then
                    ((attempts == 0)) || break
                    rem=1
                fi
                call_max=$((per_max < rem ? per_max : rem))
                call_conn=$((per_conn < call_max ? per_conn : call_max))
                attempts=$((attempts + 1))
                if [[ -n "${p2p_ns}" ]]; then
                    if (
                        WS_NETNS="${p2p_ns}" \
                            WS_CURL_RESOLVE="${host}:${port}:${ip}" \
                            WS_CURL_CONNECT_TIMEOUT="${call_conn}" \
                            WS_CURL_MAX_TIME="${call_max}" \
                            ws_myip
                    ); then
                        return 0
                    fi
                else
                    if gcm_is_android && ((WS_INET_ENABLED == 1)); then
                        if [[ -z "${_GCM_ANDROID_FW_LOADED:-}" ]]; then
                            # shellcheck source=../lib/android_fw.sh
                            source "${GCM_LIB_DIR}/android_fw.sh"
                        fi
                        if [[ -z "${p2p_api_trap}" ]]; then
                            gcm_push_trap "${trap_cmd}" p2p_api_trap
                        fi
                        android_fw_sync_api_ips_p2p "${ip}"
                    fi
                    if (
                        WS_CURL_INTERFACE="${GCM_IF_WSP2P}" \
                            WS_CURL_RESOLVE="${host}:${port}:${ip}" \
                            WS_CURL_CONNECT_TIMEOUT="${call_conn}" \
                            WS_CURL_MAX_TIME="${call_max}" \
                            ws_myip
                    ); then
                        if [[ -n "${p2p_api_trap}" ]]; then
                            android_fw_sync_api_ips_p2p || true
                            gcm_disarm_trap "${p2p_api_trap}"
                        fi
                        return 0
                    fi
                fi
            done <<<"${resolved}"
            if [[ -n "${p2p_api_trap}" ]]; then
                android_fw_sync_api_ips_p2p || true
                gcm_disarm_trap "${p2p_api_trap}"
            fi
            log_warn "ws_myip failed across resolved API IPs" \
                "in ${p2p_ns:-${GCM_IF_WSP2P}}."
            return 1
        fi
        local single_max=$((per_max < budget ? per_max : budget))
        local single_conn=$((per_conn < single_max ? per_conn : single_max))
        if [[ -n "${p2p_ns}" ]]; then
            if ! (
                WS_NETNS="${p2p_ns}" \
                    WS_CURL_CONNECT_TIMEOUT="${single_conn}" \
                    WS_CURL_MAX_TIME="${single_max}" \
                    ws_myip
            ); then
                log_warn "ws_myip failed in ${p2p_ns}."
                return 1
            fi
        else
            local -a probe_ips=()
            if [[ -n "${WS_CURL_RESOLVE:-}" ]]; then
                local _res_tail="${WS_CURL_RESOLVE##*:}"
                IFS=',' read -r -a probe_ips <<<"${_res_tail}"
            elif is_valid_ipv4 "${host}"; then
                probe_ips=("${host}")
            fi
            if gcm_is_android && ((WS_INET_ENABLED == 1)); then
                if [[ -z "${_GCM_ANDROID_FW_LOADED:-}" ]]; then
                    # shellcheck source=../lib/android_fw.sh
                    source "${GCM_LIB_DIR}/android_fw.sh"
                fi
                gcm_push_trap "${trap_cmd}" p2p_api_trap
                android_fw_sync_api_ips_p2p "${probe_ips[@]}"
            fi
            local probe_rc=0
            (
                WS_CURL_INTERFACE="${GCM_IF_WSP2P}" \
                    WS_CURL_CONNECT_TIMEOUT="${single_conn}" \
                    WS_CURL_MAX_TIME="${single_max}" \
                    ws_myip
            ) || probe_rc=$?
            if [[ -n "${p2p_api_trap}" ]]; then
                android_fw_sync_api_ips_p2p || true
                gcm_disarm_trap "${p2p_api_trap}"
            fi
            if ((probe_rc != 0)); then
                log_warn "ws_myip failed on ${GCM_IF_WSP2P}."
                return 1
            fi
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

p2p_mark_refresh_pending() {
    local state_dir="$1"
    local refresh_marker="$2"
    if wg_link_exists "${GCM_IF_P2P}"; then
        create_directory "${state_dir}" || return 1
        write_file_atomic "${refresh_marker}" "0600" "1"$'\n'
    else
        force_remove "${refresh_marker}"
    fi
}

_p2p_resolve_epf_exit_ip() {
    local _rei_state_dir="$1"
    local _rei_ep_port="$2"
    local _rei_prev_ep="$3"
    local _rei_force="$4"
    local _rei_marker="$5"
    local _rei_out_var="$6"

    local _rei_ip=""
    _rei_ip="$(_p2p_detect_exit_ip "${_rei_state_dir}")" || _rei_ip=""
    if ! p2p_is_valid_unicast_ipv4 "${_rei_ip}"; then
        log_warn "Unable to detect P2P tunnel exit IP via Windscribe" \
            "MyIp; will retry."
        if ((_rei_force == 1)); then
            p2p_mark_refresh_pending "${_rei_state_dir}" "${_rei_marker}"
        fi
        return 1
    fi
    if ! wg_link_exists "${GCM_IF_P2P}"; then
        force_remove "${_rei_marker}"
        return 2
    fi
    if ((_rei_force == 0)) &&
        [[ "${_rei_ip}:${_rei_ep_port}" == "${_rei_prev_ep}" ]]; then
        force_remove "${_rei_marker}"
        return 2
    fi
    printf -v "${_rei_out_var}" '%s' "${_rei_ip}"
}

_p2p_sync_endpoint() {
    local cfg_dir="$1"
    local state_dir="$2"
    local peers_f="${3:-}"
    local force_refresh="${4:-0}"

    ((GCM_DRY_RUN == 1)) && return 0
    wg_link_exists "${GCM_IF_P2P}" || return 0
    [[ -r "${cfg_dir}/control.secret" && -r "${cfg_dir}/p2p.token" ]] ||
        return 0
    config_load_p2p "${cfg_dir}" || return 1
    [[ -n "${CONTROL_URL}" && -n "${P2P_DEVICE_ID}" ]] || return 0

    local rt_mode ep_cache="${state_dir}/p2p_endpoint"
    local refresh_marker="${state_dir}/p2p_endpoint.refresh"
    local effective_force=0
    if ((force_refresh == 1)) || [[ -e "${refresh_marker}" ]]; then
        effective_force=1
    fi
    rt_mode="$(gcm_runtime_mode)" || return 1

    local ep_mode="epf" ep_port=""
    if [[ "${rt_mode}" == "direct_wan" ]]; then
        ep_mode="direct"
        ep_port="$(p2p_ensure_direct_port "${state_dir}")" || return 1
    else
        [[ -n "${peers_f}" && -r "${peers_f}" ]] || return 0
        ep_port="$(_p2p_port_from_peers "${peers_f}")" || return 1
        if [[ "${ep_port}" == "0" ]]; then
            force_remove "${ep_cache}" "${refresh_marker}"
            return 0
        fi
    fi

    local prev_ep=""
    if [[ -r "${ep_cache}" ]]; then
        IFS= read -r prev_ep <"${ep_cache}" || true
    fi
    if ((effective_force == 0)) && [[ "${prev_ep}" == *":${ep_port}" ]]; then
        return 0
    fi

    local exit_ip="" published_ip=""
    if [[ "${ep_mode}" == "epf" ]]; then
        local epf_rc=0
        _p2p_resolve_epf_exit_ip "${state_dir}" "${ep_port}" "${prev_ep}" \
            "${effective_force}" "${refresh_marker}" exit_ip || epf_rc=$?
        ((epf_rc == 2)) && return 0
        ((epf_rc == 0)) || return 1
        published_ip="${exit_ip}"
    fi

    local pub_rc=0
    if [[ "${ep_mode}" == "direct" ]]; then
        p2p_publish_endpoint "${cfg_dir}" "" "${ep_port}" "direct" \
            published_ip || pub_rc=$?
    else
        p2p_publish_endpoint "${cfg_dir}" "${exit_ip}" "${ep_port}" "epf" ||
            pub_rc=$?
    fi
    if ((pub_rc == 0)); then
        if ! wg_link_exists "${GCM_IF_P2P}"; then
            force_remove "${refresh_marker}"
            return 0
        fi
        create_directory "${state_dir}" || return 1
        write_file_atomic "${ep_cache}" "0600" \
            "${published_ip}:${ep_port}"$'\n' || return 1
        force_remove "${refresh_marker}"
        return 0
    fi
    if ((effective_force == 1)); then
        p2p_mark_refresh_pending "${state_dir}" "${refresh_marker}"
    fi
    return 1
}

p2p_sync_endpoint_deferred() {
    local cfg_dir="$1"
    local state_dir="$2"
    local peers_f="${3:-}"
    local force_refresh="${4:-0}"

    ((GCM_DRY_RUN == 1)) && return 0

    local sync_lock=""
    gcm_p2p_sync_lock_path sync_lock
    if ((force_refresh == 0)); then
        with_flock --busy-msg \
            "P2P endpoint sync already in progress; skipping." \
            --nonblock "${sync_lock}" _p2p_sync_endpoint \
            "${cfg_dir}" "${state_dir}" "${peers_f}" "${force_refresh}"
    else
        with_flock "${sync_lock}" _p2p_sync_endpoint \
            "${cfg_dir}" "${state_dir}" "${peers_f}" "${force_refresh}"
    fi
}

reconcile_queue_p2p_sync() {
    local out_var="$1"
    local cfg_dir="$2"
    local state_dir="$3"
    local peers_f="${4:-}"
    local force_ep="${5:-0}"

    if [[ -n "${out_var}" ]]; then
        local -n _rqps_out="${out_var}"
        _rqps_out=("${cfg_dir}" "${state_dir}" "${peers_f}" "${force_ep}")
    else
        p2p_sync_endpoint_deferred "${cfg_dir}" "${state_dir}" \
            "${peers_f}" "${force_ep}" || true
    fi
}

# Check P2P_SUBNET collision and delete wg-p2p fail-closed on overlap.
reconcile_check_p2p_collision() {
    local p2p_subnet="${1:?missing p2p subnet}"
    shift || true
    if wg_check_p2p_collision "${p2p_subnet}" "$@"; then
        return 0
    fi
    log_warn "Disabling wg-p2p (fail-closed) due to P2P_SUBNET collision."
    run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
    return 1
}

# Reconcile wg-p2p IPv4, peers, inner MTU, split-DNS (P2P-only), and sync.
# Sets out_needs_reinit=1 when wg-p2p is configured but missing.
# Sets optional out_ip_changed=1 when wg-p2p IPv4 address is updated in place.
reconcile_delta_sync_wg_p2p() {
    local _rdp_mode="${1:?missing mode}"
    local _rdp_cfg="${2:?missing cfg dir}"
    local _rdp_state="${3:?missing state dir}"
    local _rdp_peers="${4:-}"
    local _rdp_sync_var="${5:-}"
    local _rdp_force_ep="${6:-0}"
    local -n _rdp_reinit="${7:?missing reinit outvar}"
    local _rdp_ip_changed_var="${8:-}"

    _rdp_reinit=0
    if [[ -n "${_rdp_ip_changed_var}" ]]; then
        printf -v "${_rdp_ip_changed_var}" '%s' "0"
    fi
    [[ -r "${_rdp_cfg}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}" || return 0
    if ! wg_link_exists "${GCM_IF_P2P}"; then
        _rdp_reinit=1
        return 0
    fi

    local _rdp_want_ip="${P2P_ASSIGNED_IP}/32"
    local _rdp_addr_out="" _rdp_line="" _rdp_cur_ips=""
    local _rdp_fam="" _rdp_addr=""
    _rdp_addr_out="$(
        run_ip -o -4 addr show dev "${GCM_IF_P2P}" 2>/dev/null || true
    )"
    while IFS= read -r _rdp_line; do
        [[ -n "${_rdp_line}" ]] || continue
        _rdp_fam=""
        _rdp_addr=""
        IFS=$' \t' read -r _ _ _rdp_fam _rdp_addr _ <<<"${_rdp_line}"
        if [[ "${_rdp_fam}" == "inet" && -n "${_rdp_addr}" ]]; then
            _rdp_cur_ips+="${_rdp_cur_ips:+$'\n'}${_rdp_addr}"
        fi
    done <<<"${_rdp_addr_out}"
    if [[ "${_rdp_cur_ips}" != "${_rdp_want_ip}" ]]; then
        run_ip -4 addr flush dev "${GCM_IF_P2P}" 2>/dev/null || true
        run_ip -4 addr add "${_rdp_want_ip}" dev "${GCM_IF_P2P}" || return 1
        run_ip link set "${GCM_IF_P2P}" up || return 1
        run_ip -4 route replace "${P2P_SUBNET}" dev "${GCM_IF_P2P}" \
            table "${TABLE_P2P}" || return 1
        _rdp_force_ep=1
        if [[ -n "${_rdp_ip_changed_var}" ]]; then
            printf -v "${_rdp_ip_changed_var}" '%s' "1"
        fi
    fi

    local _rdp_port _rdp_inner_mtu _rdp_cur_mtu="" _rdp_p2p_ns=""
    gcm_p2p_netns _rdp_p2p_ns
    if [[ "${_rdp_mode}" == "direct_wan" ]]; then
        _rdp_port="$(p2p_ensure_direct_port "${_rdp_state}")"
        _rdp_inner_mtu="$(wg_compute_direct_wan_mtu)"
    else
        _rdp_port="$(_p2p_port_from_peers "${_rdp_peers}")"
        if [[ "${_rdp_mode}" == "ws_p2p_only" ]] ||
            ((${WS_P2P_ENABLED:-0} == 1)); then
            _rdp_inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_WSP2P}" \
                "${_rdp_p2p_ns}")"
        else
            _rdp_inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
        fi
    fi

    local _rdp_fwmark="0"
    if [[ -z "${_rdp_p2p_ns}" ]] &&
        [[ "${_rdp_mode}" == "ws_p2p_only" ||
            "${WS_P2P_ENABLED:-0}" == "1" ]]; then
        _rdp_fwmark="${GCM_ANDROID_MARK_WGP2P_UL}"
    fi
    wg_apply_peers "${GCM_IF_P2P}" "${_rdp_cfg}/wg_p2p.key" \
        "${_rdp_port}" "${_rdp_peers}" "${_rdp_fwmark}"
    wg_get_iface_mtu "${GCM_IF_P2P}" "" _rdp_cur_mtu
    if [[ -n "${_rdp_cur_mtu}" &&
        "${_rdp_cur_mtu}" != "${_rdp_inner_mtu}" ]]; then
        run_ip link set "${GCM_IF_P2P}" mtu "${_rdp_inner_mtu}"
    fi
    if [[ "${_rdp_mode}" == "direct_wan" ||
        "${_rdp_mode}" == "ws_p2p_only" ]]; then
        dns_apply "${GCM_IF_P2P}" "${GCM_ROBERT_DNS_DEFAULT}" 0 "${_rdp_peers}"
    fi
    reconcile_queue_p2p_sync "${_rdp_sync_var}" "${_rdp_cfg}" \
        "${_rdp_state}" "${_rdp_peers}" "${_rdp_force_ep}"
}

setup_wg_p2p_overlay() {
    local cfg_dir="$1"
    local state_dir="$2"
    local p2p_json="${3:-}"

    config_load_p2p "${cfg_dir}"
    [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}" || return 1

    local rt_mode inner_mtu listen_port p2p_ns=""
    rt_mode="$(gcm_runtime_mode)"
    gcm_p2p_netns p2p_ns
    if [[ "${rt_mode}" == "direct_wan" ]]; then
        inner_mtu="$(wg_compute_direct_wan_mtu)"
        listen_port="$(p2p_ensure_direct_port "${state_dir}")"
        if ! wg_link_exists "${GCM_IF_P2P}"; then
            run_ip link add "${GCM_IF_P2P}" type wireguard
        fi
    elif [[ "${rt_mode}" == "ws_p2p_only" || "${WS_P2P_ENABLED}" == "1" ]]; then
        inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_WSP2P}" "${p2p_ns}")"
        listen_port="$(_p2p_port_from_peers "${p2p_json}")"
        if [[ -n "${p2p_ns}" ]]; then
            # Create wg-p2p inside p2p_ns and move it to $$ (root netns) so
            # its outer encrypted UDP socket stays anchored in p2p_ns.
            run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
            ns_ip "${p2p_ns}" link del "${GCM_IF_P2P}" 2>/dev/null || true
            ns_ip "${p2p_ns}" link add "${GCM_IF_P2P}" type wireguard
            ns_ip "${p2p_ns}" link set "${GCM_IF_P2P}" netns "$$"
        else
            if ! wg_link_exists "${GCM_IF_P2P}"; then
                run_ip link add "${GCM_IF_P2P}" type wireguard
            fi
        fi
    else
        inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
        listen_port="$(_p2p_port_from_peers "${p2p_json}")"
        if ! wg_link_exists "${GCM_IF_P2P}"; then
            run_ip link add "${GCM_IF_P2P}" type wireguard
        fi
    fi

    run_ip -4 addr flush dev "${GCM_IF_P2P}" 2>/dev/null || true
    run_ip -4 addr add "${P2P_ASSIGNED_IP}/32" dev "${GCM_IF_P2P}"
    run_ip link set "${GCM_IF_P2P}" mtu "${inner_mtu}" up

    local wg_p2p_fwmark="0"
    if [[ -z "${p2p_ns}" ]] &&
        [[ "${rt_mode}" == "ws_p2p_only" || "${WS_P2P_ENABLED}" == "1" ]]; then
        wg_p2p_fwmark="${GCM_ANDROID_MARK_WGP2P_UL}"
    fi
    wg_apply_peers "${GCM_IF_P2P}" "${cfg_dir}/wg_p2p.key" \
        "${listen_port}" "${p2p_json}" "${wg_p2p_fwmark}"
    local apps_run_dir=""
    gcm_apps_run_dir_path apps_run_dir
    if compgen -G "${apps_run_dir}/*.json" >/dev/null; then
        wg_sysctl_set "net.ipv4.conf.${GCM_IF_P2P}.forwarding" 1
    fi
}
