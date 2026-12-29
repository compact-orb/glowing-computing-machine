# shellcheck shell=bash
# Tunnel initialization and ws-inet location switch orchestration.

[[ -n "${_GCM_RECONCILE_INIT_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILE_INIT_LOADED=1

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
if [[ -z "${_GCM_RECONCILE_TEARDOWN_LOADED:-}" ]]; then
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${GCM_LIB_DIR}/reconcile_teardown.sh"
fi
if [[ -z "${_GCM_WS_PROVISION_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_provision.sh
    source "${GCM_LIB_DIR}/ws_provision.sh"
fi
if [[ -z "${_GCM_WG_RECOVER_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_recover.sh
    source "${GCM_LIB_DIR}/wg_recover.sh"
fi
if [[ -z "${_GCM_P2P_ENDPOINT_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_endpoint.sh
    source "${GCM_LIB_DIR}/p2p_endpoint.sh"
fi
if [[ -z "${_GCM_RECONCILE_STATE_LOADED:-}" ]]; then
    # shellcheck source=../lib/reconcile_state.sh
    source "${GCM_LIB_DIR}/reconcile_state.sh"
fi

_GCM_RECONCILE_P2P_INIT_PID=""

_reconcile_p2p_init_cleanup() {
    [[ -n "${_GCM_RECONCILE_P2P_INIT_PID}" ]] || return 0
    local _rpic_pid="${_GCM_RECONCILE_P2P_INIT_PID}"
    _GCM_RECONCILE_P2P_INIT_PID=""
    gcm_terminate_pids "${_rpic_pid}"
}

# Fetch and configure ws-inet device using shared ws_provision helpers.
_reconcile_provision_ws_inet() {
    local _rpwi_dev_var="${1:?missing inet_dev outvar}"
    local _rpwi_awg_var="${2:?missing awg_json outvar}"
    local _rpwi_cfg="${3:?missing cfg}" _rpwi_state="${4:?missing state}"
    local _rpwi_tmp="${5:?missing tmp_dir}" _rpwi_extra_pid="${7:-}"
    local -n _rpwi_auth="${6:?missing inet_auth map}"
    local -n _rpwi_awg_out="${_rpwi_awg_var}"

    local _rpwi_node="${_rpwi_tmp}/node_inet.json"
    local _rpwi_init="${_rpwi_tmp}/init_inet.json"
    local -A _rpwi_req=(
        [awg_json]="" [device_id]="${_rpwi_auth[DEVICE_ID_INET]}"
        [extra_wait_pid]="${_rpwi_extra_pid}" [init_out]="${_rpwi_init}"
        [inv_dir]="${_rpwi_tmp}/inv" [is_premium]="${_rpwi_auth[WS_IS_PREMIUM]}"
        [location]="${WS_LOCATION}" [node_out]="${_rpwi_node}"
        [pub_key]="$(<"${_rpwi_cfg}/wg_inet.pub")" [require_p2p]=0 [reuse_inv]=0
        [session_hash]="${_rpwi_auth[SESSION_AUTH_HASH]}"
        [state_dir]="${_rpwi_state}" [tmp_dir]="${_rpwi_tmp}"
        [ws_port]="${WS_PORT}"
    )
    ws_provision_fetch_tunnel _rpwi_req
    _rpwi_awg_out="${_rpwi_req[awg_json]}"
    configure_ws_inet_dev "${_rpwi_dev_var}" "${_rpwi_cfg}" "${_rpwi_node}" \
        "${_rpwi_init}" "${_rpwi_awg_out}"
}

# Apply firewall, routing, DNS, handshake wait, state persistence, and P2P sync.
_reconcile_activate_ws_inet() {
    local -n _rawi_req="${1:?missing act_req map}"
    local _rawi_dev_var="${2:?missing inet_dev map}"
    local -n _rawi_dev="${_rawi_dev_var}"
    local -n _rawi_ips="${3:?missing api_ips array}"

    local _rawi_has_v6=0 _rawi_inet_json=""
    [[ -n "${_rawi_dev[ip_v6]}" ]] && _rawi_has_v6=1

    fw_apply_ruleset "${_rawi_dev[ip_v4]}" "${_rawi_dev[ip_v6]}" \
        "${_rawi_req[wg_p2p_ip]:-}" "${_rawi_req[api_port]}" "${_rawi_ips[@]}"
    rules_install "${_rawi_req[has_wg_p2p]}" "${_rawi_has_v6}"
    dns_apply "${GCM_IF_INET}" "${_rawi_dev[dns]}" "${_rawi_has_v6}" \
        "${_rawi_req[peers_f]:-}"

    wg_wait_handshake_or_die "${GCM_IF_INET}" "${HANDSHAKE_WAIT_SEC}" "" \
        "${_rawi_dev[peer_key]}" "${WS_PROTOCOL:-wireguard}" \
        "${_rawi_req[hs_label]}"
    if [[ -n "${_rawi_req[ws_p2p_peer_key]:-}" ]]; then
        local _rawi_p2p_ns=""
        gcm_p2p_netns _rawi_p2p_ns
        wg_wait_handshake_or_die "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
            "${_rawi_p2p_ns}" "${_rawi_req[ws_p2p_peer_key]}" \
            "${WS_PROTOCOL:-wireguard}" "${GCM_IF_WSP2P} handshake"
    fi
    recover_end

    _rawi_inet_json="$(build_ws_inet_json "${_rawi_req[node_inet]}" \
        "${_rawi_dev_var}")"
    reconcile_persist_state "${_rawi_req[state_dir]}" "$(gcm_runtime_mode)" \
        "${_rawi_req[cfg_hash]}" "${_rawi_req[awg_json]:-}" \
        "${_rawi_inet_json}" "${_rawi_req[ws_p2p_json]:-null}" \
        "${_rawi_ips[@]}"
    if ((${_rawi_req["sync_p2p"]:-0} == 1)); then
        p2p_mark_refresh_pending "${_rawi_req["state_dir"]}" \
            "${_rawi_req["state_dir"]}/p2p_endpoint.refresh"
        reconcile_queue_p2p_sync "${_rawi_req["p2p_sync_var"]:-}" \
            "${_rawi_req["cfg_dir"]}" "${_rawi_req["state_dir"]}" \
            "${_rawi_req["peers_f"]:-}" 1
    fi
}

_reconcile_p2p_only_cleanup() { teardown_system_impl || true; }

reconcile_init_p2p_only() {
    local cfg_dir="$1" state_dir="$2" p2p_sync_var="${3:-}"
    gcm_fp_clear "${_GCM_RECONCILE_FP_DOMAINS[@]}"
    local rt_mode cfg_hash
    rt_mode="$(gcm_runtime_mode)"
    cfg_hash="$(config_awg_fingerprint)"

    local tmp_dir tmp_trap="" cleanup_trap="" peers_f=""
    local has_ws_p2p=0 has_wg_p2p=0 awg_json="" awg_s4=0 ws_p2p_json="null"
    local -A p2p_dev=()
    gcm_mktemp_dir tmp_dir tmp_trap
    clear_gcm_rules 2>/dev/null || true
    gcm_push_trap "_reconcile_p2p_only_cleanup" cleanup_trap
    peers_f="$(find_peers_json || true)"
    config_load_p2p "${cfg_dir}"

    if [[ "${rt_mode}" == "direct_wan" ]]; then
        reconcile_teardown_ws_links 1
        if gcm_is_android; then
            if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
                # shellcheck source=../lib/android_net.sh
                source "${GCM_LIB_DIR}/android_net.sh"
            fi
            if [[ -z "${_GCM_ANDROID_DNS_LOADED:-}" ]]; then
                # shellcheck source=../lib/android_dns.sh
                source "${GCM_LIB_DIR}/android_dns.sh"
            fi
            android_dns_restore_phys || true
            android_net_destroy_vpn
        fi
        fw_teardown
    else
        ((WS_P2P_ENABLED == 1)) ||
            die "WS_P2P_ENABLED=1 or P2P_DIRECT_WAN=1 required when" \
                "WS_INET_ENABLED=0."
        if gcm_is_android; then
            if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
                # shellcheck source=../lib/android_net.sh
                source "${GCM_LIB_DIR}/android_net.sh"
            fi
            if [[ -z "${_GCM_ANDROID_DNS_LOADED:-}" ]]; then
                # shellcheck source=../lib/android_dns.sh
                source "${GCM_LIB_DIR}/android_dns.sh"
            fi
            android_dns_restore_phys || true
            android_net_destroy_vpn
            reconcile_teardown_ws_inet 0
        else
            reconcile_teardown_ws_inet 1
        fi
        fw_teardown
        dns_require_resolved
        has_ws_p2p=1
        if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
            awg_preflight
            awg_json="${tmp_dir}/next_awg.json"
        fi
        init_ws_p2p_transport p2p_dev "${cfg_dir}" "${tmp_dir}" "${awg_json}"
        awg_json="${p2p_dev[awg_json]:-${awg_json}}"
        if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
            awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
        fi
    fi

    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if reconcile_check_p2p_collision "${P2P_SUBNET}" \
            "${p2p_dev[cidr_v4]:-}"; then
            setup_wg_p2p_overlay "${cfg_dir}" "${state_dir}" "${peers_f}"
            has_wg_p2p=1
        fi
    fi

    rules_install_p2p_only "${has_ws_p2p}" "${has_wg_p2p}"
    if ((has_ws_p2p == 1)); then
        local p2p_ns=""
        gcm_p2p_netns p2p_ns
        wg_wait_handshake_or_die "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
            "${p2p_ns}" "${p2p_dev[peer_key]}" \
            "${WS_PROTOCOL:-wireguard}" "${GCM_IF_WSP2P} handshake"
        ws_p2p_json="$(build_ws_p2p_json p2p_dev \
            "${WS_PROTOCOL:-wireguard}" "${awg_s4}")"
    fi
    reconcile_persist_state "${state_dir}" "${rt_mode}" "${cfg_hash}" \
        "${awg_json}" "null" "${ws_p2p_json}"
    if ((has_wg_p2p == 1)); then
        dns_apply "${GCM_IF_P2P}" "${GCM_ROBERT_DNS_DEFAULT}" 0 "${peers_f}"
        p2p_mark_refresh_pending "${state_dir}" \
            "${state_dir}/p2p_endpoint.refresh"
        reconcile_queue_p2p_sync "${p2p_sync_var}" "${cfg_dir}" \
            "${state_dir}" "${peers_f}" 1
    elif [[ "${rt_mode}" != "direct_wan" ]]; then
        dns_revert "${GCM_IF_INET}" || true
    fi
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
    gcm_disarm_trap "${cleanup_trap}"
}

_reconcile_start_p2p_init_bg() {
    local _rsp_cfg="${1:?missing cfg_dir}" _rsp_tmp="${2:?missing tmp_dir}"
    local _rsp_init_var="${3:?missing init out var}"
    local _rsp_pid_var="${4:?missing pid out var}"
    local _rsp_trap_var="${5:?missing trap out var}"

    local _rsp_init="${_rsp_tmp}/init_p2p.json"
    _GCM_RECONCILE_P2P_INIT_PID=""
    gcm_push_trap "_reconcile_p2p_init_cleanup" "${_rsp_trap_var}"
    (
        gcm_init_traps
        local p2p_cfg="${_rsp_cfg}/p2p"
        local -A p2p_auth=()
        config_load_auth "${p2p_cfg}" p2p_auth
        [[ -n "${p2p_auth[SESSION_AUTH_HASH]}" &&
            -r "${p2p_cfg}/wg_inet.key" ]] ||
            die "WS_P2P_ENABLED=1 requires P2P Windscribe auth;" \
                "run 'gcm p2p login'."
        ws_wg_init "${p2p_auth[SESSION_AUTH_HASH]}" \
            "$(<"${p2p_cfg}/wg_inet.pub")" "${p2p_auth[DEVICE_ID_INET]}" \
            0 "${_rsp_init}" "gcm p2p login"
    ) &
    local _rsp_pid=$!
    _GCM_RECONCILE_P2P_INIT_PID="${_rsp_pid}"
    printf -v "${_rsp_init_var}" '%s' "${_rsp_init}"
    printf -v "${_rsp_pid_var}" '%s' "${_rsp_pid}"
}

_reconcile_init_p2p_layers() {
    local -n _ripl_out="${1:?missing out map}"
    local _ripl_cfg="${2:?missing cfg_dir}" _ripl_state="${3:?missing state}"
    local _ripl_tmp="${4:?missing tmp_dir}" _ripl_awg="${5:-}"
    local _ripl_s4="${6:-0}" _ripl_init="${7:-}" _ripl_inet_cidr="${8:-}"

    local _ripl_ws_json="null" _ripl_ws_key=""
    local -A _ripl_p2p_dev=()
    if ((WS_P2P_ENABLED == 1)); then
        init_ws_p2p_transport _ripl_p2p_dev "${_ripl_cfg}" "${_ripl_tmp}" \
            "${_ripl_awg}" "${_ripl_tmp}/inv" "${_ripl_init}"
        _ripl_ws_key="${_ripl_p2p_dev[peer_key]}"
        _ripl_ws_json="$(build_ws_p2p_json _ripl_p2p_dev \
            "${WS_PROTOCOL:-wireguard}" "${_ripl_s4}")"
    else
        reconcile_teardown_ws_p2p
    fi

    local _ripl_has_wg=0 _ripl_wg_ip="" _ripl_peers_f=""
    _ripl_peers_f="$(find_peers_json || true)"
    config_load_p2p "${_ripl_cfg}"
    if [[ -r "${_ripl_cfg}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if reconcile_check_p2p_collision "${P2P_SUBNET}" \
            "${_ripl_inet_cidr}" "${_ripl_p2p_dev[cidr_v4]:-}"; then
            setup_wg_p2p_overlay "${_ripl_cfg}" "${_ripl_state}" \
                "${_ripl_peers_f}"
            _ripl_wg_ip="${P2P_ASSIGNED_IP}/32"
            _ripl_has_wg=1
        fi
    fi

    _ripl_out=(
        ["has_wg_p2p"]="${_ripl_has_wg}"
        ["peers_f"]="${_ripl_peers_f}"
        ["wg_p2p_ip"]="${_ripl_wg_ip}"
        ["ws_p2p_json"]="${_ripl_ws_json}"
        ["ws_p2p_peer_key"]="${_ripl_ws_key}"
    )
}

reconcile_init_impl() {
    local p2p_sync_var="${1:-}"
    local cfg_dir="${GCM_CONFIG_DIR}" state_dir="${GCM_STATE_DIR}"
    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --init from ${cfg_dir}"
        return 0
    fi
    if ((WS_INET_ENABLED == 0)); then
        reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" "${p2p_sync_var}"
        return 0
    fi
    gcm_fp_clear "${_GCM_RECONCILE_FP_DOMAINS[@]}"

    dns_require_resolved
    local -A inet_auth=()
    config_load_auth "${cfg_dir}" inet_auth
    [[ -n "${inet_auth[SESSION_AUTH_HASH]}" ]] ||
        die "Not logged in; run 'gcm login'."
    [[ -r "${cfg_dir}/wg_inet.key" ]] ||
        die "Missing ${cfg_dir}/wg_inet.key; run 'gcm login'."

    local tmp_dir tmp_trap="" api_port
    gcm_mktemp_dir tmp_dir tmp_trap
    IFS='|' read -r _ api_port < <(api_host_and_port)

    # shellcheck disable=SC2034
    local -a api_ips=()
    # shellcheck disable=SC2034
    local -A rec_req=(
        [has_wgp2p]=0 [prev_awg_dir]="${tmp_dir}"
        [prev_dns]="${GCM_ROBERT_DNS_DEFAULT}"
    )
    recover_begin api_ips "${state_dir}" rec_req

    local init_p2p="" p2p_init_pid="" p2p_init_trap=""
    local awg_json="" awg_s4=0 cfg_hash
    cfg_hash="$(config_awg_fingerprint)"
    [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]] && awg_preflight
    if ((WS_P2P_ENABLED == 1)); then
        _reconcile_start_p2p_init_bg "${cfg_dir}" "${tmp_dir}" \
            init_p2p p2p_init_pid p2p_init_trap
    fi

    local -A inet_dev=()
    _reconcile_provision_ws_inet inet_dev awg_json "${cfg_dir}" "${state_dir}" \
        "${tmp_dir}" inet_auth "${p2p_init_pid}"
    if [[ -n "${p2p_init_trap}" ]]; then
        _GCM_RECONCILE_P2P_INIT_PID=""
        gcm_disarm_trap "${p2p_init_trap}"
    fi
    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
    fi

    local -A p2p_layers=()
    _reconcile_init_p2p_layers p2p_layers "${cfg_dir}" "${state_dir}" \
        "${tmp_dir}" "${awg_json}" "${awg_s4}" "${init_p2p}" \
        "${inet_dev[cidr_v4]}"

    # shellcheck disable=SC2034
    local -A act_req=(
        [api_port]="${api_port}" [awg_json]="${awg_json}"
        [cfg_dir]="${cfg_dir}" [cfg_hash]="${cfg_hash}"
        [has_wg_p2p]="${p2p_layers[has_wg_p2p]}"
        [hs_label]="${GCM_IF_INET} handshake"
        [node_inet]="${tmp_dir}/node_inet.json"
        ["p2p_sync_var"]="${p2p_sync_var}" [peers_f]="${p2p_layers[peers_f]}"
        [state_dir]="${state_dir}" [sync_p2p]="${p2p_layers[has_wg_p2p]}"
        [wg_p2p_ip]="${p2p_layers[wg_p2p_ip]}"
        [ws_p2p_json]="${p2p_layers[ws_p2p_json]}"
        [ws_p2p_peer_key]="${p2p_layers[ws_p2p_peer_key]}"
    )
    _reconcile_activate_ws_inet act_req inet_dev api_ips
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}

_reconcile_preserve_p2p_on_switch() {
    local _rpp_has_var="${1:?missing has_wg_p2p outvar}"
    local _rpp_v4_var="${2:?missing wg_p2p_v4 outvar}"
    local _rpp_cfg="${3:?missing cfg_dir}"
    local _rpp_inet_cidr="${4:?missing inet_cidr}"
    local _rpp_p2p_cidr="${5:-}"
    local -n _rpp_has_out="${_rpp_has_var}"
    local -n _rpp_v4_out="${_rpp_v4_var}"

    _rpp_has_out=0
    if [[ ! -r "${_rpp_cfg}/wg_p2p.key" ]] ||
        ! is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        return 0
    fi
    if ((WS_P2P_ENABLED == 0)); then
        if ! reconcile_check_p2p_collision "${P2P_SUBNET}" \
            "${_rpp_inet_cidr}"; then
            _rpp_v4_out=""
        elif wg_link_exists "${GCM_IF_P2P}"; then
            local _rpp_new_mtu="" _rpp_cur_mtu=""
            _rpp_new_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
            wg_get_iface_mtu "${GCM_IF_P2P}" "" _rpp_cur_mtu
            if [[ -n "${_rpp_cur_mtu}" &&
                "${_rpp_cur_mtu}" != "${_rpp_new_mtu}" ]]; then
                run_ip link set "${GCM_IF_P2P}" mtu "${_rpp_new_mtu}"
            fi
            _rpp_has_out=1
        fi
    elif wg_link_exists "${GCM_IF_P2P}"; then
        if reconcile_check_p2p_collision "${P2P_SUBNET}" \
            "${_rpp_inet_cidr}" "${_rpp_p2p_cidr}"; then
            _rpp_has_out=1
        else
            _rpp_v4_out=""
        fi
    fi
}

reconcile_inet_only_impl() {
    local p2p_sync_var="${1:-}"
    local cfg_dir="${GCM_CONFIG_DIR}" state_dir="${GCM_STATE_DIR}"
    config_load "${cfg_dir}"
    if ((WS_INET_ENABLED != 1)); then
        die "WS_INET_ENABLED=0 ($(gcm_runtime_mode) mode);" \
            "cannot switch ws-inet."
    fi
    if [[ -n "${GCM_SWITCH_LOCATION:-}" ]]; then
        WS_LOCATION="${GCM_SWITCH_LOCATION}"
    fi
    local -A inet_auth=()
    config_load_auth "${cfg_dir}" inet_auth
    [[ -n "${inet_auth[SESSION_AUTH_HASH]}" ]] ||
        die "Not logged in; run 'gcm login'."
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would switch ws-inet in place"
        return 0
    fi

    local prev_psk="" wg_p2p_v4="" prev_wgp2p=0
    if [[ -r "${cfg_dir}/wg_inet.psk" ]]; then
        IFS= read -r prev_psk <"${cfg_dir}/wg_inet.psk" || true
    fi
    local -A prev_state=()
    reconcile_state_load prev_state "${state_dir}" || true
    config_load_p2p "${cfg_dir}"
    [[ -n "${P2P_ASSIGNED_IP}" ]] && wg_p2p_v4="${P2P_ASSIGNED_IP}/32"
    wg_link_exists "${GCM_IF_P2P}" && prev_wgp2p=1

    local tmp_dir tmp_trap="" api_port
    gcm_mktemp_dir tmp_dir tmp_trap
    IFS='|' read -r _ api_port < <(api_host_and_port)

    # shellcheck disable=SC2034
    local -a api_ips=()
    # shellcheck disable=SC2034
    local -A rec_req=(
        [has_wgp2p]="${prev_wgp2p}" [prev_awg_dir]="${tmp_dir}"
        [prev_dns]="${prev_state[ws_inet_dns]:-${GCM_ROBERT_DNS_DEFAULT}}"
        [prev_ep]="${prev_state[ws_inet_endpoint_ip]:-}"
        [prev_key]="${prev_state[ws_inet_wg_pubkey]:-}"
        [prev_mtu]="${prev_state[ws_inet_mtu]:-}"
        [prev_port]="${prev_state[ws_inet_port]:-}" [prev_psk]="${prev_psk}"
        [prev_v4]="${prev_state[ws_inet_ipv4]:-}"
        [prev_v6]="${prev_state[ws_inet_ipv6]:-}" [prev_wgp2p]="${wg_p2p_v4}"
    )
    recover_begin api_ips "${state_dir}" rec_req

    local awg_json="" cfg_hash
    cfg_hash="$(config_awg_fingerprint)"
    local -A inet_dev=()
    _reconcile_provision_ws_inet inet_dev awg_json "${cfg_dir}" "${state_dir}" \
        "${tmp_dir}" inet_auth

    local has_wg_p2p=0
    _reconcile_preserve_p2p_on_switch has_wg_p2p wg_p2p_v4 "${cfg_dir}" \
        "${inet_dev[cidr_v4]}" "${prev_state[ws_p2p_hashed_v4]:-}"

    local peers_f="" sync_p2p=0
    peers_f="$(find_peers_json || true)"
    ((has_wg_p2p == 1 && WS_P2P_ENABLED == 0)) && sync_p2p=1
    # shellcheck disable=SC2034
    local -A act_req=(
        [api_port]="${api_port}" [awg_json]="${awg_json}"
        [cfg_dir]="${cfg_dir}" [cfg_hash]="${cfg_hash}"
        [has_wg_p2p]="${has_wg_p2p}"
        [hs_label]="${GCM_IF_INET} handshake during --inet-only"
        [node_inet]="${tmp_dir}/node_inet.json"
        ["p2p_sync_var"]="${p2p_sync_var}" [peers_f]="${peers_f}"
        [state_dir]="${state_dir}" [sync_p2p]="${sync_p2p}"
        [wg_p2p_ip]="${wg_p2p_v4}"
        [ws_p2p_json]="${prev_state[ws_p2p_json]:-null}" [ws_p2p_peer_key]=""
    )
    _reconcile_activate_ws_inet act_req inet_dev api_ips
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}
