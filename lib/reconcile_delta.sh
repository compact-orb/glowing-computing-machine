# shellcheck shell=bash
# Incremental delta reconciliation for tunnels, P2P peers, and active apps.

[[ -n "${_GCM_RECONCILE_DELTA_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILE_DELTA_LOADED=1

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
if [[ -z "${_GCM_RECONCILE_INIT_LOADED:-}" ]]; then
    # shellcheck source=../lib/reconcile_init.sh
    source "${GCM_LIB_DIR}/reconcile_init.sh"
fi

_reconcile_delta_apps_locked() {
    local mode="$1" cfg_dir="$2" restart_list_var="${3:-}"
    if declare -F app_reconcile_active >/dev/null 2>&1; then
        app_reconcile_active "${restart_list_var}"
    fi
    if [[ "${mode}" == "full_tunnel" ]] &&
        declare -F app_sync_root_nft >/dev/null 2>&1; then
        local apps_fp="" apps_run_dir=""
        apps_fp="$(gcm_fp_path apps_nft)"
        gcm_apps_run_dir_path apps_run_dir
        if compgen -G "${apps_run_dir}/*.json" >/dev/null ||
            [[ -e "${apps_fp}" ]]; then
            app_sync_root_nft "${cfg_dir}"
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
    reconcile_delta_sync_wg_p2p "${mode}" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" "${p2p_sync_var}" "${force_ep}" p2p_reinit \
        p2p_ip_changed
    if ((p2p_reinit == 1)) ||
        { [[ "${mode}" == "full_tunnel" ]] && ((p2p_ip_changed == 1)) &&
            [[ -z "${ws_inet_v4}" ]]; }; then
        if [[ "${mode}" == "full_tunnel" ]]; then
            reconcile_init_impl "${p2p_sync_var}"
        else
            reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" \
                "${p2p_sync_var}"
        fi
        return 0
    fi
    if [[ "${mode}" == "full_tunnel" ]]; then
        fw_sync_dns_guard "${has_v6}"
        local has_wg_p2p=0 wg_p2p_v4=""
        if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
            is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
            has_wg_p2p=1
            wg_p2p_v4="${P2P_ASSIGNED_IP}/32"
        fi
        if gcm_is_android; then
            if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
                # shellcheck source=../lib/android_net.sh
                source "${GCM_LIB_DIR}/android_net.sh"
            fi
            if [[ -z "${_GCM_ANDROID_FW_LOADED:-}" ]]; then
                # shellcheck source=../lib/android_fw.sh
                source "${GCM_LIB_DIR}/android_fw.sh"
            fi
            local snap_rc=0
            android_net_snapshot_begin
            android_rules_sync "${has_wg_p2p}" "${has_v6}" || snap_rc=$?
            if ((snap_rc == 0)); then
                android_fw_sync_ims 1 || snap_rc=$?
            fi
            if ((snap_rc == 0)) && [[ -n "${ws_inet_v4}" ]]; then
                fw_sync_wg_raw_pre "${ws_inet_v4}" "${ws_inet_v6}" \
                    "${wg_p2p_v4}" 1 || snap_rc=$?
            fi
            if ((snap_rc == 0)); then
                dns_apply "${GCM_IF_INET}" "${cur_dns}" "${has_v6}" \
                    "${peers_f}" || snap_rc=$?
            fi
            android_net_snapshot_end
            ((snap_rc == 0)) || return "${snap_rc}"
        else
            if [[ -n "${ws_inet_v4}" ]]; then
                fw_sync_wg_raw_pre "${ws_inet_v4}" "${ws_inet_v6}" \
                    "${wg_p2p_v4}" 1
            fi
            dns_apply "${GCM_IF_INET}" "${cur_dns}" "${has_v6}" "${peers_f}"
        fi
    elif gcm_is_android && [[ "${mode}" == "ws_p2p_only" ]]; then
        local has_wg_p2p=0
        if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
            is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
            has_wg_p2p=1
        fi
        if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
            # shellcheck source=../lib/android_net.sh
            source "${GCM_LIB_DIR}/android_net.sh"
        fi
        android_rules_sync_p2p_only "${WS_P2P_ENABLED:-1}" "${has_wg_p2p}"
    fi
    if declare -F app_reconcile_active >/dev/null 2>&1 ||
        { [[ "${mode}" == "full_tunnel" ]] &&
            declare -F app_sync_root_nft >/dev/null 2>&1; }; then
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

_reconcile_host_mode_drifted() {
    local want_mode="${1:?missing want_mode}"
    local prev_mode="${2:-}"
    if [[ -n "${prev_mode}" && "${prev_mode}" != "${want_mode}" ]]; then
        # Preserve compatibility with older tunnels.json storing "full_tunnel"
        # without ":ws_inet"/":ws_p2p"; defer to live link checks below.
        if ! [[ "${prev_mode}" == "full_tunnel" &&
            "${want_mode}" == full_tunnel:* ]]; then
            return 0
        fi
    fi
    local p2p_ns=""
    gcm_p2p_netns p2p_ns
    case "${want_mode}" in
    direct_wan)
        [[ "${prev_mode}" == "direct_wan" ]] || return 0
        wg_link_exists "${GCM_IF_INET}" && return 0
        wg_link_exists "${GCM_IF_WSP2P}" "${p2p_ns}" && return 0
        ;;
    ws_p2p_only)
        wg_link_exists "${GCM_IF_INET}" && return 0
        wg_link_exists "${GCM_IF_WSP2P}" "${p2p_ns}" || return 0
        ;;
    full_tunnel:ws_inet)
        wg_link_exists "${GCM_IF_INET}" || return 0
        wg_link_exists "${GCM_IF_WSP2P}" "${p2p_ns}" && return 0
        ;;
    full_tunnel:ws_p2p)
        wg_link_exists "${GCM_IF_INET}" || return 0
        wg_link_exists "${GCM_IF_WSP2P}" "${p2p_ns}" || return 0
        ;;
    *)
        return 0
        ;;
    esac
    return 1
}

_reconcile_delta_direct_wan() {
    local cfg_dir="$1" state_dir="$2" restart_var="$3" sync_var="$4"
    local force_ep="$5"
    local -A prev_state=()
    reconcile_state_load prev_state "${state_dir}" || true
    if _reconcile_host_mode_drifted "direct_wan" \
        "${prev_state[host_mode]:-${prev_state[p2p_mode]:-}}"; then
        reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" "${sync_var}"
        return 0
    fi
    _reconcile_delta_p2p_and_apps "direct_wan" "${cfg_dir}" "${state_dir}" \
        "${restart_var}" "${sync_var}" "${force_ep}"
}

_reconcile_delta_ws_p2p_only() {
    local cfg_dir="$1" state_dir="$2" want_proto="$3" want_hash="$4"
    local restart_var="$5" sync_var="$6" force_ep="$7"
    local -A prev_state=()
    reconcile_state_load prev_state "${state_dir}" || true
    if _reconcile_host_mode_drifted "ws_p2p_only" \
        "${prev_state[host_mode]:-${prev_state[p2p_mode]:-}}"; then
        reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" "${sync_var}"
        return 0
    fi
    local wsp2p_kind="" p2p_ns=""
    gcm_p2p_netns p2p_ns
    wsp2p_kind="$(wg_link_kind "${GCM_IF_WSP2P}" "${p2p_ns}")"
    if _reconcile_protocol_drifted "${wsp2p_kind}" "${want_proto}" \
        "${prev_state[config_hash]:-}" "${want_hash}" ||
        wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" \
            "${GCM_IF_WSP2P}" "${p2p_ns}" "" "${wsp2p_kind}"; then
        reconcile_init_p2p_only "${cfg_dir}" "${state_dir}" "${sync_var}"
        return 0
    fi
    refresh_ws_p2p_mtu "" "${prev_state[ws_p2p_endpoint_ip]:-}" \
        "${prev_state[ws_p2p_awg_s4]:-0}"
    _reconcile_delta_p2p_and_apps "ws_p2p_only" "${cfg_dir}" "${state_dir}" \
        "${restart_var}" "${sync_var}" "${force_ep}"
}

_reconcile_delta_full_tunnel() {
    local cfg_dir="$1" state_dir="$2" want_proto="$3" want_hash="$4"
    local restart_var="$5" sync_var="$6" force_ep="$7"

    local -A prev_state=()
    local has_prev=0 inet_kind="" wsp2p_kind="" want_mode=""
    reconcile_state_load prev_state "${state_dir}" && has_prev=1 || true
    want_mode="$(reconcile_host_mode "full_tunnel")"
    if _reconcile_host_mode_drifted "${want_mode}" \
        "${prev_state[host_mode]:-${prev_state[p2p_mode]:-}}"; then
        reconcile_init_impl "${sync_var}"
        return 0
    fi
    inet_kind="$(wg_link_kind "${GCM_IF_INET}")"
    if _reconcile_protocol_drifted "${inet_kind}" "${want_proto}" \
        "${prev_state[config_hash]:-}" "${want_hash}"; then
        log_info "Protocol/AWG config changed; re-initializing tunnels."
        reconcile_init_impl "${sync_var}"
        return 0
    fi

    local stale_inet=0 stale_p2p=0 p2p_ns=""
    if wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" "${GCM_IF_INET}" \
        "" "" "${inet_kind}"; then
        stale_inet=1
    fi
    gcm_p2p_netns p2p_ns
    if ((WS_P2P_ENABLED == 1)); then
        wsp2p_kind="$(wg_link_kind "${GCM_IF_WSP2P}" "${p2p_ns}")"
        if [[ -z "${wsp2p_kind}" || "${wsp2p_kind}" != "${want_proto}" ]] ||
            wg_has_stale_handshake "${HANDSHAKE_STALE_SEC}" \
                "${GCM_IF_WSP2P}" "${p2p_ns}" "" "${wsp2p_kind}"; then
            stale_p2p=1
        fi
    elif wg_link_exists "${GCM_IF_WSP2P}" "${p2p_ns}"; then
        stale_p2p=1
    fi

    if ((stale_p2p == 1)); then
        log_warn "ws-p2p missing, wrong kind, or stale;" \
            "re-initializing tunnels."
        reconcile_init_impl "${sync_var}"
        return 0
    elif ((stale_inet == 1)); then
        log_warn "ws-inet handshake age exceeded ${HANDSHAKE_STALE_SEC}s;" \
            "recovering ws-inet."
        reconcile_inet_only_impl "${sync_var}"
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
                reconcile_inet_only_impl "${sync_var}"
                return 0
            fi
            wg_get_iface_mtu "${GCM_IF_INET}" "" cur_mtu_inet
            if [[ -n "${cur_mtu_inet}" &&
                "${cur_mtu_inet}" != "${wan_mtu_inet}" ]]; then
                run_ip link set "${GCM_IF_INET}" mtu "${wan_mtu_inet}"
            fi
        fi
        if ((WS_P2P_ENABLED == 1)); then
            refresh_ws_p2p_mtu "" "${prev_state[ws_p2p_endpoint_ip]:-}" \
                "${prev_state[ws_p2p_awg_s4]:-0}"
        fi
    fi

    [[ -n "${prev_v6}" ]] && has_v6=1
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "${restart_var}" "${sync_var}" "${force_ep}" "${has_v6}" \
        "${prev_state[ws_inet_dns]:-${GCM_ROBERT_DNS_DEFAULT}}" \
        "${prev_state[ws_inet_ipv4]:-}" "${prev_v6}"
}

reconcile_delta_impl() {
    local restart_list_var="${1:-}" p2p_sync_var="${2:-}"
    local cfg_dir="${GCM_CONFIG_DIR}" state_dir="${GCM_STATE_DIR}"

    config_load "${cfg_dir}"
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would reconcile --delta"
        return 0
    fi

    if ! gcm_is_android && [[ -n "${INVOCATION_ID:-}" ]] &&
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
