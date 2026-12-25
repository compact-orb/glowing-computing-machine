# shellcheck shell=bash
# Tunnel reconcilers and CLI lifecycle commands.

[[ -n "${_GCM_RECONCILER_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILER_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="${BASH_SOURCE[0]}"
    if [[ "${_gcm_self}" == /*/* && ! -L "${_gcm_self}" &&
        "${_gcm_self}" != */../* && "${_gcm_self}" != */.. &&
        "${_gcm_self}" != */./* && "${_gcm_self}" != */. &&
        ! -L "${_gcm_self%/*}" ]]; then
        GCM_LIB_DIR="${_gcm_self%/*}"
    else
        _gcm_self="$(realpath "${_gcm_self}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
    fi
    unset _gcm_self
fi
if [[ -z "${_GCM_ROUTING_FW_LOADED:-}" ]]; then
    # shellcheck source=../lib/routing_fw.sh
    source "${GCM_LIB_DIR}/routing_fw.sh"
fi
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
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

if [[ -z "${GCM_RECONCILE_LOCK:-}" ]]; then
    gcm_reconcile_lock_path GCM_RECONCILE_LOCK
fi
readonly GCM_RECONCILE_LOCK
readonly -a _GCM_RECONCILE_FP_DOMAINS=(
    wg_peers dns_guard wg_raw_pre dns_apply apps_nft
)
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
    _configure_ws_inet_dev "${_rpwi_dev_var}" "${_rpwi_cfg}" "${_rpwi_node}" \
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
        wg_wait_handshake_or_die "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
            "${GCM_P2P_NS}" "${_rawi_req[ws_p2p_peer_key]}" \
            "${WS_PROTOCOL:-wireguard}" "${GCM_IF_WSP2P} handshake"
    fi
    _recover_end

    _rawi_inet_json="$(_build_ws_inet_json "${_rawi_req[node_inet]}" \
        "${_rawi_dev_var}")"
    _reconcile_persist_state "${_rawi_req[state_dir]}" "$(gcm_runtime_mode)" \
        "${_rawi_req[cfg_hash]}" "${_rawi_req[awg_json]:-}" \
        "${_rawi_inet_json}" "${_rawi_req[ws_p2p_json]:-null}" \
        "${_rawi_ips[@]}"
    if ((${_rawi_req["sync_p2p"]:-0} == 1)); then
        _p2p_mark_refresh_pending "${_rawi_req["state_dir"]}" \
            "${_rawi_req["state_dir"]}/p2p_endpoint.refresh"
        _reconcile_queue_p2p_sync "${_rawi_req["p2p_sync_var"]:-}" \
            "${_rawi_req["cfg_dir"]}" "${_rawi_req["state_dir"]}" \
            "${_rawi_req["peers_f"]:-}" 1
    fi
}

_reconcile_p2p_only_cleanup() { _teardown_system_impl || true; }

_reconcile_init_p2p_only() {
    local cfg_dir="$1" state_dir="$2" p2p_sync_var="${3:-}"
    _gcm_fp_clear "${_GCM_RECONCILE_FP_DOMAINS[@]}"
    local rt_mode cfg_hash
    rt_mode="$(gcm_runtime_mode)"
    cfg_hash="$(config_awg_fingerprint)"

    local tmp_dir tmp_trap="" cleanup_trap="" peers_f=""
    local has_ws_p2p=0 has_wg_p2p=0 awg_json="" awg_s4=0 ws_p2p_json="null"
    local -A p2p_dev=()
    gcm_mktemp_dir tmp_dir tmp_trap
    _clear_gcm_rules 2>/dev/null || true
    gcm_push_trap "_reconcile_p2p_only_cleanup" cleanup_trap
    peers_f="$(find_peers_json || true)"
    config_load_p2p "${cfg_dir}"

    if [[ "${rt_mode}" == "direct_wan" ]]; then
        dns_revert "${GCM_IF_INET}" || true
        _run_ip link del "${GCM_IF_INET}" 2>/dev/null || true
        _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        _run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        _run_ip netns del "${GCM_P2P_NS}" 2>/dev/null || true
    else
        ((WS_P2P_ENABLED == 1)) ||
            die "WS_P2P_ENABLED=1 or P2P_DIRECT_WAN=1 required when" \
                "WS_INET_ENABLED=0."
        dns_require_resolved
        has_ws_p2p=1
        if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
            _awg_preflight
            awg_json="${tmp_dir}/next_awg.json"
        fi
        _init_ws_p2p_transport p2p_dev "${cfg_dir}" "${tmp_dir}" "${awg_json}"
        awg_json="${p2p_dev[awg_json]:-${awg_json}}"
        if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
            awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
        fi
    fi

    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if _reconcile_check_p2p_collision "${P2P_SUBNET}" \
            "${p2p_dev[cidr_v4]:-}"; then
            _setup_wg_p2p_overlay "${cfg_dir}" "${state_dir}" "${peers_f}"
            has_wg_p2p=1
        fi
    fi

    fw_teardown
    rules_install_p2p_only "${has_ws_p2p}" "${has_wg_p2p}"
    if ((has_ws_p2p == 1)); then
        wg_wait_handshake_or_die "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
            "${GCM_P2P_NS}" "${p2p_dev[peer_key]}" \
            "${WS_PROTOCOL:-wireguard}" "${GCM_IF_WSP2P} handshake"
        ws_p2p_json="$(_build_ws_p2p_json p2p_dev \
            "${WS_PROTOCOL:-wireguard}" "${awg_s4}")"
    fi
    _reconcile_persist_state "${state_dir}" "${rt_mode}" "${cfg_hash}" \
        "${awg_json}" "null" "${ws_p2p_json}"
    if ((has_wg_p2p == 1)); then
        dns_apply "${GCM_IF_P2P}" "${GCM_ROBERT_DNS_DEFAULT}" 0 "${peers_f}"
        _p2p_mark_refresh_pending "${state_dir}" \
            "${state_dir}/p2p_endpoint.refresh"
        _reconcile_queue_p2p_sync "${p2p_sync_var}" "${cfg_dir}" \
            "${state_dir}" "${peers_f}" 1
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
        _init_ws_p2p_transport _ripl_p2p_dev "${_ripl_cfg}" "${_ripl_tmp}" \
            "${_ripl_awg}" "${_ripl_tmp}/inv" "${_ripl_init}"
        _ripl_ws_key="${_ripl_p2p_dev[peer_key]}"
        _ripl_ws_json="$(_build_ws_p2p_json _ripl_p2p_dev \
            "${WS_PROTOCOL:-wireguard}" "${_ripl_s4}")"
    fi

    local _ripl_has_wg=0 _ripl_wg_ip="" _ripl_peers_f=""
    _ripl_peers_f="$(find_peers_json || true)"
    config_load_p2p "${_ripl_cfg}"
    if [[ -r "${_ripl_cfg}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if _reconcile_check_p2p_collision "${P2P_SUBNET}" \
            "${_ripl_inet_cidr}" "${_ripl_p2p_dev[cidr_v4]:-}"; then
            _setup_wg_p2p_overlay "${_ripl_cfg}" "${_ripl_state}" \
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

_reconcile_init_impl() {
    local p2p_sync_var="${1:-}"
    local cfg_dir="${GCM_CONFIG_DIR}" state_dir="${GCM_STATE_DIR}"
    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --init from ${cfg_dir}"
        return 0
    fi
    if ((WS_INET_ENABLED == 0)); then
        _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" "${p2p_sync_var}"
        return 0
    fi
    _gcm_fp_clear "${_GCM_RECONCILE_FP_DOMAINS[@]}"

    dns_require_resolved
    local -A inet_auth=()
    config_load_auth "${cfg_dir}" inet_auth
    [[ -n "${inet_auth[SESSION_AUTH_HASH]}" ]] ||
        die "Not logged in; run 'gcm login'."
    [[ -r "${cfg_dir}/wg_inet.key" ]] ||
        die "Missing ${cfg_dir}/wg_inet.key; run 'gcm login'."

    local tmp_dir tmp_trap="" api_port
    gcm_mktemp_dir tmp_dir tmp_trap
    IFS='|' read -r _ api_port < <(_api_host_and_port)

    # shellcheck disable=SC2034
    local -a api_ips=()
    # shellcheck disable=SC2034
    local -A rec_req=(
        [has_wgp2p]=0 [prev_awg_dir]="${tmp_dir}"
        [prev_dns]="${GCM_ROBERT_DNS_DEFAULT}"
    )
    _recover_begin api_ips "${state_dir}" rec_req

    local init_p2p="" p2p_init_pid="" p2p_init_trap=""
    local awg_json="" awg_s4=0 cfg_hash
    cfg_hash="$(config_awg_fingerprint)"
    [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]] && _awg_preflight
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

_reconcile_inet_only_impl() {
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
    _reconcile_state_load prev_state "${state_dir}" || true
    config_load_p2p "${cfg_dir}"
    [[ -n "${P2P_ASSIGNED_IP}" ]] && wg_p2p_v4="${P2P_ASSIGNED_IP}/32"
    _wg_link_exists "${GCM_IF_P2P}" && prev_wgp2p=1

    local tmp_dir tmp_trap="" api_port
    gcm_mktemp_dir tmp_dir tmp_trap
    IFS='|' read -r _ api_port < <(_api_host_and_port)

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
    _recover_begin api_ips "${state_dir}" rec_req

    local awg_json="" cfg_hash
    cfg_hash="$(config_awg_fingerprint)"
    local -A inet_dev=()
    _reconcile_provision_ws_inet inet_dev awg_json "${cfg_dir}" "${state_dir}" \
        "${tmp_dir}" inet_auth

    local has_wg_p2p=0
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if ((WS_P2P_ENABLED == 0)); then
            if ! _reconcile_check_p2p_collision "${P2P_SUBNET}" \
                "${inet_dev[cidr_v4]}"; then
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
            if _reconcile_check_p2p_collision "${P2P_SUBNET}" \
                "${inet_dev[cidr_v4]}" "${prev_state[ws_p2p_hashed_v4]:-}"; then
                has_wg_p2p=1
            else
                wg_p2p_v4=""
            fi
        fi
    fi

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

_reconcile_delta_apps_locked() {
    local mode="$1" cfg_dir="$2" restart_list_var="${3:-}"
    if declare -F _app_reconcile_active >/dev/null 2>&1; then
        _app_reconcile_active "${restart_list_var}"
    fi
    if [[ "${mode}" == "full_tunnel" ]] &&
        declare -F _app_sync_root_nft >/dev/null 2>&1; then
        local apps_fp="" apps_run_dir=""
        apps_fp="$(_gcm_fp_path apps_nft)"
        gcm_apps_run_dir_path apps_run_dir
        if compgen -G "${apps_run_dir}/*.json" >/dev/null ||
            [[ -e "${apps_fp}" ]]; then
            _app_sync_root_nft "${cfg_dir}"
        fi
    fi
}

_reconcile_delta_p2p_and_apps() {
    local mode="${1:?missing mode}" cfg_dir="${2:?missing cfg dir}"
    local state_dir="${3:?missing state dir}" restart_list_var="${4:-}"
    local p2p_sync_var="${5:-}" force_ep="${6:-0}" has_v6="${7:-0}"
    local cur_dns="${8:-${GCM_ROBERT_DNS_DEFAULT}}"
    local ws_inet_v4="${9:-}" ws_inet_v6="${10:-}"

    local peers_f="" p2p_reinit=0 p2p_ip_changed=0
    peers_f="$(find_peers_json || true)"
    config_load_p2p "${cfg_dir}"
    _reconcile_delta_sync_wg_p2p "${mode}" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" "${p2p_sync_var}" "${force_ep}" p2p_reinit \
        p2p_ip_changed
    if ((p2p_reinit == 1)) ||
        { [[ "${mode}" == "full_tunnel" ]] && ((p2p_ip_changed == 1)) &&
            [[ -z "${ws_inet_v4}" ]]; }; then
        if [[ "${mode}" == "full_tunnel" ]]; then
            _reconcile_init_impl "${p2p_sync_var}"
        else
            _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" \
                "${p2p_sync_var}"
        fi
        return 0
    fi
    if [[ "${mode}" == "full_tunnel" ]]; then
        fw_sync_dns_guard "${has_v6}"
        if [[ -n "${ws_inet_v4}" ]]; then
            local wg_p2p_v4=""
            if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
                is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
                wg_p2p_v4="${P2P_ASSIGNED_IP}/32"
            fi
            fw_sync_wg_raw_pre "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}"
        fi
        dns_apply "${GCM_IF_INET}" "${cur_dns}" "${has_v6}" "${peers_f}"
    fi
    if declare -F _app_reconcile_active >/dev/null 2>&1 ||
        { [[ "${mode}" == "full_tunnel" ]] &&
            declare -F _app_sync_root_nft >/dev/null 2>&1; }; then
        local apps_lock=""
        gcm_apps_lock_path apps_lock
        with_flock "${apps_lock}" \
            _reconcile_delta_apps_locked \
            "${mode}" "${cfg_dir}" "${restart_list_var}"
    fi
}

_reconcile_protocol_drifted() {
    local cur_kind="${1:-}" want_proto="${2:?missing want_proto}"
    local prev_hash="${3:-}" want_hash="${4:?missing want_hash}"
    [[ -z "${cur_kind}" || "${cur_kind}" != "${want_proto}" ||
        (-n "${prev_hash}" && "${prev_hash}" != "${want_hash}") ||
        (-z "${prev_hash}" && "${want_proto}" == "amneziawg") ]]
}

_reconcile_delta_direct_wan() {
    local cfg_dir="$1" state_dir="$2" restart_var="$3" sync_var="$4"
    local force_ep="$5"
    local -A prev_state=()
    _reconcile_state_load prev_state "${state_dir}" || true
    if [[ "${prev_state[p2p_mode]:-}" != "direct_wan" ]] ||
        _wg_link_exists "${GCM_IF_INET}" ||
        _wg_link_exists "${GCM_IF_WSP2P}" "${GCM_P2P_NS}"; then
        _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" "${sync_var}"
        return 0
    fi
    _reconcile_delta_p2p_and_apps "direct_wan" "${cfg_dir}" "${state_dir}" \
        "${restart_var}" "${sync_var}" "${force_ep}"
}

_reconcile_delta_ws_p2p_only() {
    local cfg_dir="$1" state_dir="$2" want_proto="$3" want_hash="$4"
    local restart_var="$5" sync_var="$6" force_ep="$7"
    local -A prev_state=()
    _reconcile_state_load prev_state "${state_dir}" || true
    local wsp2p_kind=""
    wsp2p_kind="$(_wg_link_kind "${GCM_IF_WSP2P}" "${GCM_P2P_NS}")"
    if _reconcile_protocol_drifted "${wsp2p_kind}" "${want_proto}" \
        "${prev_state[config_hash]:-}" "${want_hash}" ||
        wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" \
            "${GCM_IF_WSP2P}" "${GCM_P2P_NS}" "" "${wsp2p_kind}"; then
        _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" "${sync_var}"
        return 0
    fi
    _refresh_ws_p2p_mtu "" "${prev_state[ws_p2p_endpoint_ip]:-}" \
        "${prev_state[ws_p2p_awg_s4]:-0}"
    _reconcile_delta_p2p_and_apps "ws_p2p_only" "${cfg_dir}" "${state_dir}" \
        "${restart_var}" "${sync_var}" "${force_ep}"
}

_reconcile_delta_full_tunnel() {
    local cfg_dir="$1" state_dir="$2" want_proto="$3" want_hash="$4"
    local restart_var="$5" sync_var="$6" force_ep="$7"

    if ! _wg_link_exists "${GCM_IF_INET}"; then
        _reconcile_init_impl "${sync_var}"
        return 0
    fi

    local -A prev_state=()
    local has_prev=0 inet_kind="" wsp2p_kind=""
    _reconcile_state_load prev_state "${state_dir}" && has_prev=1 || true
    inet_kind="$(_wg_link_kind "${GCM_IF_INET}")"
    if _reconcile_protocol_drifted "${inet_kind}" "${want_proto}" \
        "${prev_state[config_hash]:-}" "${want_hash}"; then
        log_info "Protocol/AWG config changed; re-initializing tunnels."
        _reconcile_init_impl "${sync_var}"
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
        _reconcile_init_impl "${sync_var}"
        return 0
    elif ((stale_inet == 1)); then
        log_warn "ws-inet handshake age exceeded ${HANDSHAKE_STALE_SEC}s;" \
            "recovering ws-inet."
        _reconcile_inet_only_impl "${sync_var}"
        return 0
    fi

    local ep_inet="${prev_state[ws_inet_endpoint_ip]:-}"
    local prev_v6="${prev_state[ws_inet_ipv6]:-}" has_v6=0
    if ((has_prev == 1)); then
        local wan_mtu_inet cur_mtu_inet=""
        if [[ -n "${ep_inet}" ]]; then
            wan_mtu_inet="$(wg_compute_outer_mtu "${ep_inet}" "${MARK_INET}" \
                "${prev_state[awg_s4]:-0}")"
            if [[ -n "${prev_v6}" ]] && ((wan_mtu_inet < _GCM_MIN_MTU)); then
                log_warn "ws-inet MTU ${wan_mtu_inet} < ${_GCM_MIN_MTU};" \
                    "re-initializing ws-inet without IPv6."
                _reconcile_inet_only_impl "${sync_var}"
                return 0
            fi
            _wg_get_iface_mtu "${GCM_IF_INET}" "" cur_mtu_inet
            if [[ -n "${cur_mtu_inet}" &&
                "${cur_mtu_inet}" != "${wan_mtu_inet}" ]]; then
                _run_ip link set "${GCM_IF_INET}" mtu "${wan_mtu_inet}"
            fi
        fi
        if ((WS_P2P_ENABLED == 1)); then
            _refresh_ws_p2p_mtu "" "${prev_state[ws_p2p_endpoint_ip]:-}" \
                "${prev_state[ws_p2p_awg_s4]:-0}"
        fi
    fi

    [[ -n "${prev_v6}" ]] && has_v6=1
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "${restart_var}" "${sync_var}" "${force_ep}" "${has_v6}" \
        "${prev_state[ws_inet_dns]:-${GCM_ROBERT_DNS_DEFAULT}}" \
        "${prev_state[ws_inet_ipv4]:-}" "${prev_v6}"
}

_reconcile_delta_impl() {
    local restart_list_var="${1:-}" p2p_sync_var="${2:-}"
    local cfg_dir="${GCM_CONFIG_DIR}" state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --delta"
        return 0
    fi

    if [[ -n "${INVOCATION_ID:-}" ]] &&
        command -v systemctl >/dev/null 2>&1; then
        local tunnel_state=""
        tunnel_state="$(
            systemctl show --property=ActiveState --value \
                gcm-tunnel.service 2>/dev/null || true
        )"
        case "${tunnel_state}" in
        active) ;;
        failed)
            systemctl start --no-block gcm-tunnel.service ||
                log_warn "Failed to queue gcm-tunnel.service recovery;" \
                    "check 'systemctl status gcm-tunnel.service'."
            return 0
            ;;
        *)
            log_info "Skipping delta reconcile: gcm-tunnel.service is" \
                "${tunnel_state:-unknown}."
            return 0
            ;;
        esac
    fi

    local force_ep="${GCM_FORCE_REFRESH:-0}" rt_mode want_proto want_hash
    rt_mode="$(gcm_runtime_mode)"
    want_proto="${WS_PROTOCOL:-wireguard}"
    want_hash="$(config_awg_fingerprint)"

    case "${rt_mode}" in
    direct_wan)
        _reconcile_delta_direct_wan "${cfg_dir}" "${state_dir}" \
            "${restart_list_var}" "${p2p_sync_var}" "${force_ep}"
        ;;
    ws_p2p_only)
        _reconcile_delta_ws_p2p_only "${cfg_dir}" "${state_dir}" \
            "${want_proto}" "${want_hash}" "${restart_list_var}" \
            "${p2p_sync_var}" "${force_ep}"
        ;;
    *)
        _reconcile_delta_full_tunnel "${cfg_dir}" "${state_dir}" \
            "${want_proto}" "${want_hash}" "${restart_list_var}" \
            "${p2p_sync_var}" "${force_ep}"
        ;;
    esac
}

_teardown_system_impl() {
    config_load "${GCM_CONFIG_DIR}" || return 1
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would tear down tunnels, ns_p2p, policy rules," \
            "and nftables."
        return 0
    fi
    local failed=0
    dns_revert "${GCM_IF_INET}" || failed=1
    dns_revert "${GCM_IF_P2P}" || failed=1
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop gcm-unbound.service 2>/dev/null || true
    fi
    force_remove "${GCM_UNBOUND_CONF}" "${GCM_STATE_DIR}/p2p_endpoint" \
        "${GCM_STATE_DIR}/p2p_endpoint.refresh" || failed=1
    _gcm_fp_clear "${_GCM_RECONCILE_FP_DOMAINS[@]}" || failed=1
    rules_teardown || failed=1
    fw_teardown || failed=1
    _run_ip link del "${GCM_IF_INET}" 2>/dev/null || true
    _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
    _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip netns del "${GCM_P2P_NS}" 2>/dev/null || true
    ((failed == 0)) || return 1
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
    local -a _gcm_p2p_sync=()
    case "${mode}" in
    init)
        with_flock "${GCM_RECONCILE_LOCK}" _reconcile_init_impl _gcm_p2p_sync
        ;;
    delta)
        local -a _gcm_delta_restart_apps=()
        with_flock "${GCM_RECONCILE_LOCK}" _reconcile_delta_impl \
            _gcm_delta_restart_apps _gcm_p2p_sync
        if ((${#_gcm_delta_restart_apps[@]} > 0)) &&
            declare -F _app_restart_batch >/dev/null 2>&1; then
            _app_restart_batch "${_gcm_delta_restart_apps[@]}"
        fi
        ;;
    inet_only)
        with_flock "${GCM_RECONCILE_LOCK}" _reconcile_inet_only_impl \
            _gcm_p2p_sync
        ;;
    esac
    if ((${#_gcm_p2p_sync[@]} > 0)); then
        _p2p_sync_endpoint_deferred "${_gcm_p2p_sync[@]}" || true
    fi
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
            gcm_interruptible_sleep 45
            local rc=0 delta_pid="" delta_trap=""
            # Run delta in a backgrounded subshell and wait on delta_pid so
            # Bash preserves set -e inside it; gcm_init_traps resets inherited
            # parent traps while the parent LIFO trap reaps delta_pid on exit.
            (
                gcm_init_traps
                gcm_cmd_reconcile --delta
            ) &
            delta_pid="$!"
            [[ "${delta_pid}" =~ ^[0-9]+$ ]] ||
                die "Invalid delta PID '${delta_pid}'."
            gcm_push_trap "gcm_terminate_pids ${delta_pid}" delta_trap
            wait "${delta_pid}" || rc=$?
            if ((rc != 0)); then
                gcm_terminate_pids "${delta_pid}"
            fi
            gcm_disarm_trap "${delta_trap}"
            ((rc == 0)) || log_warn "Foreground delta failed; will retry."
        done
    else
        ((GCM_DRY_RUN == 1)) && {
            log_info "Dry-run: would enable and start gcm-tunnel.service"
            return 0
        }
        log_info "Starting gcm-tunnel.service (may take up to 240s)..."
        systemctl enable --now gcm-tunnel.service
        systemctl start gcm-reconcile.path gcm-reconcile-watchdog.timer ||
            log_warn "Failed to start gcm-reconcile.path or" \
                "gcm-reconcile-watchdog.timer; check" \
                "'systemctl status gcm-reconcile.path" \
                "gcm-reconcile-watchdog.timer'."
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
        systemctl stop gcm-reconcile-watchdog.timer gcm-watchdog.service \
            gcm-resume.service gcm-sync.service 2>/dev/null || true
        systemctl disable --now gcm-tunnel.service
        systemctl stop gcm-boot-killswitch.service 2>/dev/null || true
    fi
}
