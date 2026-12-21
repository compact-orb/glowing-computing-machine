# shellcheck shell=bash
# Tunnel reconcilers, P2P overlay/endpoint sync, and CLI lifecycle commands.

[[ -n "${_GCM_RECONCILER_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILER_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_rec_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_rec_self%/*}"
    unset _gcm_rec_self
fi
# shellcheck source=../lib/wg_link.sh
source "${GCM_LIB_DIR}/wg_link.sh"
# shellcheck source=../lib/ws_provision.sh
source "${GCM_LIB_DIR}/ws_provision.sh"
# shellcheck source=../lib/wg_recover.sh
source "${GCM_LIB_DIR}/wg_recover.sh"
# shellcheck source=../lib/p2p_control.sh
source "${GCM_LIB_DIR}/p2p_control.sh"

readonly GCM_RECONCILE_LOCK="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
readonly GCM_P2P_SYNC_LOCK="${GCM_P2P_SYNC_LOCK:-/run/gcm/p2p_sync.lock}"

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

# Check P2P_SUBNET collision and delete wg-p2p fail-closed on overlap.
_reconcile_check_p2p_collision() {
    local p2p_subnet="${1:?missing p2p subnet}"
    shift || true
    if wg_check_p2p_collision "${p2p_subnet}" "$@"; then
        return 0
    fi
    log_warn "Disabling wg-p2p (fail-closed) due to P2P_SUBNET collision."
    _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
    return 1
}

# Reconcile wg-p2p peers, inner MTU, split-DNS (P2P-only), and deferred sync.
# Sets out_needs_reinit=1 when wg-p2p is configured but missing.
_reconcile_delta_sync_wg_p2p() {
    local _rdp_mode="${1:?missing mode}"
    local _rdp_cfg="${2:?missing cfg dir}"
    local _rdp_state="${3:?missing state dir}"
    local _rdp_peers="${4:-}"
    local _rdp_sync_var="${5:-}"
    local _rdp_force_ep="${6:-0}"
    local -n _rdp_reinit="${7:?missing reinit outvar}"

    _rdp_reinit=0
    [[ -r "${_rdp_cfg}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}" || return 0
    if ! _wg_link_exists "${GCM_IF_P2P}"; then
        _rdp_reinit=1
        return 0
    fi

    local _rdp_port _rdp_inner_mtu _rdp_cur_mtu=""
    if [[ "${_rdp_mode}" == "direct_wan" ]]; then
        _rdp_port="$(p2p_ensure_direct_port "${_rdp_state}")"
        _rdp_inner_mtu="$(wg_compute_direct_wan_mtu)"
    else
        _rdp_port="$(_p2p_port_from_peers "${_rdp_peers}")"
        if [[ "${_rdp_mode}" == "ws_p2p_only" ]] ||
            ((${WS_P2P_ENABLED:-0} == 1)); then
            _rdp_inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_WSP2P}" \
                "${GCM_P2P_NS}")"
        else
            _rdp_inner_mtu="$(wg_compute_inner_mtu "${GCM_IF_INET}")"
        fi
    fi

    wg_apply_peers "${GCM_IF_P2P}" "${_rdp_cfg}/wg_p2p.key" \
        "${_rdp_port}" "${_rdp_peers}"
    _wg_get_iface_mtu "${GCM_IF_P2P}" "" _rdp_cur_mtu
    if [[ -n "${_rdp_cur_mtu}" &&
        "${_rdp_cur_mtu}" != "${_rdp_inner_mtu}" ]]; then
        _run_ip link set "${GCM_IF_P2P}" mtu "${_rdp_inner_mtu}"
    fi
    if [[ "${_rdp_mode}" == "direct_wan" ||
        "${_rdp_mode}" == "ws_p2p_only" ]]; then
        dns_apply "${GCM_IF_P2P}" "10.255.255.1" 0 "${_rdp_peers}"
    fi
    _reconcile_queue_p2p_sync "${_rdp_sync_var}" "${_rdp_cfg}" \
        "${_rdp_state}" "${_rdp_peers}" "${_rdp_force_ep}"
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
        # Create wg-p2p inside GCM_P2P_NS and move it to $$ (root netns) so its
        # outer encrypted UDP socket stays anchored in GCM_P2P_NS.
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

_build_ws_p2p_json() {
    local -n _bwp_dev="$1"
    local _bwp_proto="${2:-wireguard}"
    local _bwp_s4="${3:-0}"
    jq --null-input \
        --arg p_c4 "${_bwp_dev[cidr_v4]}" \
        --arg p_ep "${_bwp_dev[ep_ip]}" \
        --arg p_key "${_bwp_dev[peer_key]}" \
        --arg p_proto "${_bwp_proto}" \
        --arg p_v4 "${_bwp_dev[ip_v4]}" \
        --argjson p_mtu "${_bwp_dev[outer_mtu]:-0}" \
        --argjson p_port "${_bwp_dev[ep_port]:-0}" \
        --argjson p_s4 "${_bwp_s4:-0}" \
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
    local _wts_state="$1"
    local _wts_node="$2"
    local -n _wts_dev="$3"
    local -n _wts_meta="$4"
    local -n _wts_api_ips="$5"

    local _wts_api_json="[]"
    if ((${#_wts_api_ips[@]} > 0)); then
        _wts_api_json="$(
            printf '%s\n' "${_wts_api_ips[@]}" |
                jq --raw-input --slurp \
                    'split("\n") | map(select(length > 0))'
        )"
    fi
    local _wts_awg="${_wts_meta[awg_summary_json]:-null}"
    [[ -n "${_wts_awg}" ]] || _wts_awg="null"
    local _wts_json
    _wts_json="$(
        jq --null-input \
            --arg cfg_hash "${_wts_meta[cfg_hash]:-}" \
            --arg i_c4 "${_wts_dev[cidr_v4]}" \
            --arg i_dns "${_wts_dev[dns]}" \
            --arg i_ep "${_wts_dev[ep_ip]}" \
            --arg i_host "$(jq -r '.host' "${_wts_node}")" \
            --arg i_key "${_wts_dev[peer_key]}" \
            --arg i_v4 "${_wts_dev[ip_v4]}" \
            --arg i_v6 "${_wts_dev[ip_v6]}" \
            --arg proto "${WS_PROTOCOL:-wireguard}" \
            --arg rt_mode "$(gcm_runtime_mode)" \
            --argjson api_ips "${_wts_api_json}" \
            --argjson awg "${_wts_awg}" \
            --argjson i_mtu "${_wts_dev[outer_mtu]:-0}" \
            --argjson i_port "${_wts_dev[ep_port]:-0}" \
            --argjson i_sv6 "${_wts_dev[effective_v6]:-0}" \
            --argjson ws_p2p "${_wts_meta[ws_p2p_json]:-null}" \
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
    tunnels_state_write "${_wts_state}" "${_wts_json}"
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
    local has_ws_p2p=0 has_wg_p2p=0 awg_json="" awg_s4=0
    local -A p2p_dev=()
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
            if _reconcile_check_p2p_collision "${P2P_SUBNET}"; then
                _setup_wg_p2p_overlay "${cfg_dir}" "${state_dir}" "${peers_f}"
                has_wg_p2p=1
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
    _init_ws_p2p_transport p2p_dev "${cfg_dir}" "${tmp_dir}" "${awg_json}"
    awg_json="${p2p_dev[awg_json]:-${awg_json}}"
    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
    fi

    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if _reconcile_check_p2p_collision "${P2P_SUBNET}" \
            "${p2p_dev[cidr_v4]}"; then
            _setup_wg_p2p_overlay "${cfg_dir}" "${state_dir}" "${peers_f}"
            has_wg_p2p=1
        fi
    fi

    fw_teardown
    rules_install_p2p_only "${has_ws_p2p}" "${has_wg_p2p}"
    wg_wait_handshake_or_die "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
        "${GCM_P2P_NS}" "${p2p_dev[peer_key]}" "${WS_PROTOCOL:-wireguard}" \
        "${GCM_IF_WSP2P} handshake"
    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        write_file_atomic "${state_dir}/awg_active.json" "0600" <"${awg_json}"
    else
        force_remove "${state_dir}/awg_active.json"
    fi
    local ws_p2p_json awg_sum meta_json
    ws_p2p_json="$(_build_ws_p2p_json p2p_dev "${WS_PROTOCOL:-wireguard}" \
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
    local -A inet_auth=()
    config_load_auth "${cfg_dir}" inet_auth
    [[ -n "${inet_auth[SESSION_AUTH_HASH]}" ]] ||
        die "Not logged in; run 'gcm login'."
    [[ -r "${cfg_dir}/wg_inet.key" ]] ||
        die "Missing ${cfg_dir}/wg_inet.key; run 'gcm login'."

    local tmp_dir tmp_trap="" api_port host
    gcm_mktemp_dir tmp_dir tmp_trap
    IFS='|' read -r host api_port < <(_api_host_and_port)

    local -a api_ips=()
    local -A rec_req=(
        [has_wgp2p]=0
        [prev_awg_dir]="${tmp_dir}"
        [prev_dns]="10.255.255.1"
    )
    _recover_begin api_ips "${state_dir}" rec_req

    local inv_dir="${tmp_dir}/inv"
    local node_inet="${tmp_dir}/node_inet.json"
    local init_inet="${tmp_dir}/init_inet.json"
    local init_p2p="" p2p_init_pid=""
    local awg_json="" awg_s4=0 cfg_hash
    cfg_hash="$(config_awg_fingerprint)"
    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
        _awg_preflight
    fi
    if ((WS_P2P_ENABLED == 1)); then
        init_p2p="${tmp_dir}/init_p2p.json"
        (
            gcm_init_traps
            local p2p_cfg="${cfg_dir}/p2p"
            local -A p2p_auth=()
            config_load_auth "${p2p_cfg}" p2p_auth
            [[ -n "${p2p_auth[SESSION_AUTH_HASH]}" &&
                -r "${p2p_cfg}/wg_inet.key" ]] ||
                die "WS_P2P_ENABLED=1 requires P2P Windscribe auth;" \
                    "run 'gcm p2p login'."
            ws_wg_init "${p2p_auth[SESSION_AUTH_HASH]}" \
                "$(<"${p2p_cfg}/wg_inet.pub")" "${p2p_auth[DEVICE_ID_INET]}" \
                0 "${init_p2p}" "gcm p2p login"
        ) &
        p2p_init_pid=$!
    fi
    local -A fetch_req=(
        [awg_json]=""
        [device_id]="${inet_auth[DEVICE_ID_INET]}"
        [extra_wait_pid]="${p2p_init_pid}"
        [init_out]="${init_inet}"
        [inv_dir]="${inv_dir}"
        [is_premium]="${inet_auth[WS_IS_PREMIUM]}"
        [location]="${WS_LOCATION}"
        [node_out]="${node_inet}"
        [pub_key]="$(<"${cfg_dir}/wg_inet.pub")"
        [require_p2p]=0
        [reuse_inv]=0
        [session_hash]="${inet_auth[SESSION_AUTH_HASH]}"
        [state_dir]="${state_dir}"
        [tmp_dir]="${tmp_dir}"
        [ws_port]="${WS_PORT}"
    )
    ws_provision_fetch_tunnel fetch_req
    awg_json="${fetch_req[awg_json]}"
    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        awg_s4="$(jq -r '.s4 // 0' "${awg_json}")"
    fi

    local -A inet_dev=()
    _configure_ws_inet_dev inet_dev "${cfg_dir}" "${node_inet}" \
        "${init_inet}" "${awg_json}"

    local has_ws_p2p=0
    local -A p2p_dev=()
    if ((WS_P2P_ENABLED == 1)); then
        _init_ws_p2p_transport p2p_dev "${cfg_dir}" "${tmp_dir}" \
            "${awg_json}" "${inv_dir}" "${init_p2p}"
        has_ws_p2p=1
    fi

    local has_wg_p2p=0 wg_p2p_ip="" peers_f=""
    peers_f="$(find_peers_json || true)"
    config_load_p2p "${cfg_dir}"
    if [[ -r "${cfg_dir}/wg_p2p.key" ]] &&
        is_valid_ipv4 "${P2P_ASSIGNED_IP}"; then
        if _reconcile_check_p2p_collision "${P2P_SUBNET}" \
            "${inet_dev[cidr_v4]}" "${p2p_dev[cidr_v4]:-}"; then
            _setup_wg_p2p_overlay "${cfg_dir}" "${state_dir}" "${peers_f}"
            wg_p2p_ip="${P2P_ASSIGNED_IP}/32"
            has_wg_p2p=1
        fi
    fi

    local has_v6=0
    [[ -n "${inet_dev[ip_v6]}" ]] && has_v6=1

    fw_apply_ruleset "${inet_dev[ip_v4]}" "${inet_dev[ip_v6]}" \
        "${wg_p2p_ip}" "${api_port}" "${api_ips[@]}"
    rules_install "${has_wg_p2p}" "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${inet_dev[dns]}" "${has_v6}" "${peers_f}"

    wg_wait_handshake_or_die "${GCM_IF_INET}" "${HANDSHAKE_WAIT_SEC}" "" \
        "${inet_dev[peer_key]}" "${WS_PROTOCOL:-wireguard}" \
        "${GCM_IF_INET} handshake"
    if ((has_ws_p2p == 1)); then
        wg_wait_handshake_or_die "${GCM_IF_WSP2P}" "${HANDSHAKE_WAIT_SEC}" \
            "${GCM_P2P_NS}" "${p2p_dev[peer_key]}" \
            "${WS_PROTOCOL:-wireguard}" "${GCM_IF_WSP2P} handshake"
    fi
    _recover_end

    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        write_file_atomic "${state_dir}/awg_active.json" "0600" <"${awg_json}"
    else
        force_remove "${state_dir}/awg_active.json"
    fi
    local ws_p2p_json="null" awg_sum
    if ((has_ws_p2p == 1)); then
        ws_p2p_json="$(_build_ws_p2p_json p2p_dev "${WS_PROTOCOL:-wireguard}" \
            "${awg_s4}")"
    fi
    awg_sum="$(_awg_summary_json "${awg_json}")"
    local -A state_meta=(
        [awg_summary_json]="${awg_sum}"
        [cfg_hash]="${cfg_hash}"
        [ws_p2p_json]="${ws_p2p_json}"
    )
    _write_tunnels_state_json "${state_dir}" "${node_inet}" inet_dev \
        state_meta api_ips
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

    local prev_wgp2p=0
    if _wg_link_exists "${GCM_IF_P2P}"; then
        prev_wgp2p=1
    fi

    local tmp_dir tmp_trap="" host api_port
    gcm_mktemp_dir tmp_dir tmp_trap
    IFS='|' read -r host api_port < <(_api_host_and_port)

    local -a api_ips=()
    # shellcheck disable=SC2034
    local -A rec_req=(
        [has_wgp2p]="${prev_wgp2p}"
        [prev_awg_dir]="${tmp_dir}"
        [prev_dns]="${prev_dns}"
        [prev_ep]="${prev_ep}"
        [prev_key]="${prev_key}"
        [prev_mtu]="${prev_mtu}"
        [prev_port]="${prev_port}"
        [prev_psk]="${prev_psk}"
        [prev_v4]="${prev_v4}"
        [prev_v6]="${prev_v6}"
        [prev_wgp2p]="${wg_p2p_v4}"
    )
    _recover_begin api_ips "${state_dir}" rec_req

    local inv_dir="${tmp_dir}/inv"
    local node_inet="${tmp_dir}/node_inet.json"
    local init_inet="${tmp_dir}/init_inet.json"
    local awg_json="" cfg_hash
    cfg_hash="$(config_awg_fingerprint)"
    local -A fetch_req=(
        [awg_json]=""
        [device_id]="${inet_auth[DEVICE_ID_INET]}"
        [init_out]="${init_inet}"
        [inv_dir]="${inv_dir}"
        [is_premium]="${inet_auth[WS_IS_PREMIUM]}"
        [location]="${WS_LOCATION}"
        [node_out]="${node_inet}"
        [pub_key]="$(<"${cfg_dir}/wg_inet.pub")"
        [require_p2p]=0
        [reuse_inv]=0
        [session_hash]="${inet_auth[SESSION_AUTH_HASH]}"
        [state_dir]="${state_dir}"
        [tmp_dir]="${tmp_dir}"
        [ws_port]="${WS_PORT}"
    )
    ws_provision_fetch_tunnel fetch_req
    awg_json="${fetch_req[awg_json]}"

    local -A inet_dev=()
    _configure_ws_inet_dev inet_dev "${cfg_dir}" "${node_inet}" \
        "${init_inet}" "${awg_json}"

    local has_wg_p2p=0 has_v6=0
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
                "${inet_dev[cidr_v4]}" "${prev_c4_p2p}"; then
                has_wg_p2p=1
            else
                wg_p2p_v4=""
            fi
        fi
    fi
    [[ -n "${inet_dev[ip_v6]}" ]] && has_v6=1

    local peers_f=""
    peers_f="$(find_peers_json || true)"
    fw_apply_ruleset "${inet_dev[ip_v4]}" "${inet_dev[ip_v6]}" "${wg_p2p_v4}" \
        "${api_port}" "${api_ips[@]}"
    rules_install "${has_wg_p2p}" "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${inet_dev[dns]}" "${has_v6}" "${peers_f}"

    wg_wait_handshake_or_die "${GCM_IF_INET}" "${HANDSHAKE_WAIT_SEC}" "" \
        "${inet_dev[peer_key]}" "${WS_PROTOCOL:-wireguard}" \
        "${GCM_IF_INET} handshake during --inet-only"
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
    # shellcheck disable=SC2034
    local -A state_meta=(
        [awg_summary_json]="${awg_sum}"
        [cfg_hash]="${cfg_hash}"
        [ws_p2p_json]="${existing_p2p}"
    )
    _write_tunnels_state_json "${state_dir}" "${node_inet}" inet_dev \
        state_meta api_ips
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
        local peers_f="" p2p_reinit=0
        peers_f="$(find_peers_json || true)"
        _reconcile_delta_sync_wg_p2p "direct_wan" "${cfg_dir}" "${state_dir}" \
            "${peers_f}" "${p2p_sync_var}" "${force_ep}" p2p_reinit
        if ((p2p_reinit == 1)); then
            _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
            return 0
        fi
        if declare -F _app_reconcile_active >/dev/null 2>&1; then
            _app_reconcile_active "${restart_list_var}"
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
        local peers_f="" p2p_reinit=0
        peers_f="$(find_peers_json || true)"
        _reconcile_delta_sync_wg_p2p "ws_p2p_only" "${cfg_dir}" "${state_dir}" \
            "${peers_f}" "${p2p_sync_var}" "${force_ep}" p2p_reinit
        if ((p2p_reinit == 1)); then
            _reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
            return 0
        fi
        if declare -F _app_reconcile_active >/dev/null 2>&1; then
            _app_reconcile_active "${restart_list_var}"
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

    local peers_f="" has_v6=0 p2p_reinit=0
    peers_f="$(find_peers_json || true)"
    [[ -n "${prev_v6}" ]] && has_v6=1

    config_load_p2p "${cfg_dir}"
    _reconcile_delta_sync_wg_p2p "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "${peers_f}" "${p2p_sync_var}" "${force_ep}" p2p_reinit
    if ((p2p_reinit == 1)); then
        _reconcile_init_impl
        return 0
    fi
    fw_sync_dns_guard "${has_v6}"
    dns_apply "${GCM_IF_INET}" "${cur_dns}" "${has_v6}" "${peers_f}"
    if declare -F _app_reconcile_active >/dev/null 2>&1; then
        _app_reconcile_active "${restart_list_var}"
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
