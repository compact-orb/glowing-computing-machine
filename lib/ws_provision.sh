# shellcheck shell=bash
# Shared Windscribe tunnel provisioning pipeline and outer device setup.

[[ -n "${_GCM_WS_PROVISION_LOADED:-}" ]] && return 0
readonly _GCM_WS_PROVISION_LOADED=1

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
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
fi
if [[ -z "${_GCM_WINDSCRIBE_API_LOADED:-}" ]]; then
    # shellcheck source=../lib/windscribe_api.sh
    source "${GCM_LIB_DIR}/windscribe_api.sh"
fi

# Fetch Windscribe inventory/init/node and resolve AmneziaWG preset (if needed).
# Args:
#   1: req_assoc_var (nameref to associative array of request params;
#      updated with [awg_json] when AmneziaWG preset is resolved)
# Request keys:
#   session_hash, pub_key, device_id, location, require_p2p, ws_port,
#   state_dir, tmp_dir, node_out, init_out, awg_json, inv_dir,
#   reuse_inv, pre_init, extra_wait_pid, login_cmd,
#   protocol, is_premium, awg_preset
ws_provision_fetch_tunnel() {
    local -n _wpf_req="${1:?missing request assoc var}"
    local _wpf_session="${_wpf_req[session_hash]:?missing session hash}"
    local _wpf_pub="${_wpf_req[pub_key]:?missing pubkey}"
    local _wpf_dev_id="${_wpf_req[device_id]:-}"
    local _wpf_loc="${_wpf_req[location]:-}"
    local _wpf_req_p2p="${_wpf_req[require_p2p]:-0}"
    local _wpf_port="${_wpf_req[ws_port]:-}"
    local _wpf_state_dir="${_wpf_req[state_dir]:?missing state dir}"
    local _wpf_tmp_dir="${_wpf_req[tmp_dir]:?missing tmp dir}"
    local _wpf_node_out="${_wpf_req[node_out]:?missing node out}"
    local _wpf_init_out="${_wpf_req[init_out]:?missing init out}"
    local _wpf_awg_path="${_wpf_req[awg_json]:-}"
    local _wpf_inv_dir="${_wpf_req[inv_dir]:-${_wpf_tmp_dir}/inv}"
    local _wpf_reuse_inv="${_wpf_req[reuse_inv]:-0}"
    local _wpf_pre_init="${_wpf_req[pre_init]:-}"
    local _wpf_extra_pid="${_wpf_req[extra_wait_pid]:-}"
    local _wpf_login_cmd="${_wpf_req[login_cmd]:-gcm login}"

    local _wpf_proto="${_wpf_req[protocol]:-${WS_PROTOCOL:-wireguard}}"
    local _wpf_premium="${_wpf_req[is_premium]:-${WS_IS_PREMIUM:-0}}"
    local _wpf_preset="${_wpf_req[awg_preset]:-${WS_AWG_PRESET:-}}"
    local _wpf_need_awg=0 _wpf_awg_st="" _wpf_awg_pre="" _wpf_awg_meta=""
    if [[ "${_wpf_proto}" == "amneziawg" &&
        (-z "${_wpf_awg_path}" || ! -r "${_wpf_awg_path}") ]]; then
        awg_preflight
        _wpf_need_awg=1
        [[ -n "${_wpf_awg_path}" ]] ||
            _wpf_awg_path="${_wpf_tmp_dir}/next_awg.json"
    fi

    if ((_wpf_reuse_inv == 1)); then
        if [[ -n "${_wpf_pre_init}" && -r "${_wpf_pre_init}" ]]; then
            if [[ "${_wpf_pre_init}" != "${_wpf_init_out}" ]]; then
                copy_file "${_wpf_pre_init}" "${_wpf_init_out}"
            fi
        else
            ws_wg_init "${_wpf_session}" "${_wpf_pub}" "${_wpf_dev_id}" 0 \
                "${_wpf_init_out}" "${_wpf_login_cmd}"
        fi
        ws_select_node "${_wpf_session}" "${_wpf_loc}" "${_wpf_req_p2p}" \
            "${_wpf_premium}" "${_wpf_port}" "${_wpf_node_out}" \
            "${_wpf_inv_dir}" "${_wpf_login_cmd}"
    else
        if ((_wpf_need_awg == 1)); then
            _wpf_awg_st="${_wpf_state_dir}"
            _wpf_awg_pre="${_wpf_tmp_dir}/awg_presets.json"
            _wpf_awg_meta="${_wpf_tmp_dir}/awg_meta.txt"
        fi
        ws_prefetch_tunnel_api "${_wpf_session}" "${_wpf_inv_dir}" \
            "${_wpf_pub}" "${_wpf_dev_id}" "${_wpf_init_out}" \
            "${_wpf_awg_st}" "${_wpf_awg_pre}" "${_wpf_awg_meta}" \
            "${_wpf_extra_pid}" "${_wpf_login_cmd}"
        ws_select_node "${_wpf_session}" "${_wpf_loc}" "${_wpf_req_p2p}" \
            "${_wpf_premium}" "${_wpf_port}" "${_wpf_node_out}" \
            "${_wpf_inv_dir}" "${_wpf_login_cmd}"
    fi

    if ((_wpf_need_awg == 1)); then
        local _wpf_hint
        _wpf_hint="$(jq -r '.amneziawg_config_id // ""' "${_wpf_node_out}")"
        ws_resolve_awg_preset "${_wpf_session}" "${_wpf_state_dir}" \
            "${_wpf_preset}" "${_wpf_hint}" "${_wpf_awg_path}" 1 \
            "${_wpf_awg_pre}" "${_wpf_awg_meta}"
    fi

    _wpf_req[awg_json]="${_wpf_awg_path}"
}

_ws_provision_die_field() {
    local ctx="$1" field="$2" raw_val="${3:-}" has_val="${4:-0}"
    local safe_val=""
    if ((has_val == 1)); then
        safe_val="$(sanitize_log_value "${raw_val}")"
    fi
    case "${ctx}" in
    inet)
        if ((has_val == 1)); then
            die "Invalid ${field} from API: ${safe_val}"
        elif [[ "${field}" == "PresharedKey" ]]; then
            die "Invalid PresharedKey from WgConfigs/init."
        else
            die "Invalid ${field} from API."
        fi
        ;;
    p2p)
        if ((has_val == 1)); then
            die "Invalid P2P ${field}: ${safe_val}"
        elif [[ "${field}" == "PresharedKey" ]]; then
            die "Invalid P2P PresharedKey from WgConfigs/init."
        else
            die "Invalid P2P ${field} from API."
        fi
        ;;
    *)
        if ((has_val == 1)); then
            die "Invalid ${field} for ${ctx}: ${safe_val}"
        else
            die "Invalid ${field} for ${ctx}."
        fi
        ;;
    esac
}

_ws_provision_parse_node() {
    local _wpn_out_name="${1:?missing node map var}"
    local -n _wpn_kv="${_wpn_out_name}"
    local _wpn_node="${2:?missing node json}"
    local _wpn_allow_v6="${3:-0}"
    local _wpn_ctx="${4:-inet}"

    jq_read_kv_map "${_wpn_out_name}" '{
        ep: (.endpoint_ip // ""),
        port: (.port // ""),
        key: (.wg_pubkey // ""),
        srv_v6: (.srv_ipv6 // 0)
    }' "${_wpn_node}" ||
        _ws_provision_die_field "${_wpn_ctx}" "node JSON" "" 0

    local _wpn_ep="${_wpn_kv["ep"]:-}"
    local _wpn_port="${_wpn_kv["port"]:-}"
    local _wpn_key="${_wpn_kv["key"]:-}"
    is_valid_ipv4 "${_wpn_ep}" ||
        _ws_provision_die_field "${_wpn_ctx}" "endpoint_ip" "${_wpn_ep}" 1
    is_valid_port "${_wpn_port}" ||
        _ws_provision_die_field "${_wpn_ctx}" "port" "${_wpn_port}" 1
    is_valid_b64_key "${_wpn_key}" ||
        _ws_provision_die_field "${_wpn_ctx}" "wg_pubkey" "" 0

    if ((_wpn_allow_v6 == 1)); then
        local _wpn_srv_v6="${_wpn_kv["srv_v6"]:-0}"
        [[ "${_wpn_srv_v6}" =~ ^[01]$ ]] ||
            _ws_provision_die_field "${_wpn_ctx}" "srv_ipv6" "${_wpn_srv_v6}" 1
        _wpn_kv["srv_v6"]="${_wpn_srv_v6}"
    else
        _wpn_kv["srv_v6"]=0
    fi
}

_ws_provision_validate_dns() {
    local _wpd_out="${1:?missing dns out var}"
    local _wpd_raw="${2:-}"
    local _wpd_mode="${3:-none}"
    local _wpd_ctx="${4:-inet}"

    if [[ "${_wpd_mode}" == "none" ]]; then
        printf -v "${_wpd_out}" '%s' ""
        return 0
    fi
    local _wpd_dns="${_wpd_raw:-${GCM_ROBERT_DNS_DEFAULT}}"
    _wpd_dns="${_wpd_dns%%,*}"
    [[ -n "${_wpd_dns}" ]] || _wpd_dns="${GCM_ROBERT_DNS_DEFAULT}"
    if [[ "${_wpd_mode}" == "any" && "${_wpd_dns}" == *:* ]]; then
        local _wpd_u
        ipv6_expand_bytes "${_wpd_dns}" _wpd_u ||
            _ws_provision_die_field "${_wpd_ctx}" "DNS IPv6" "${_wpd_dns}" 1
    elif [[ "${_wpd_mode}" == "any" ]]; then
        is_valid_ipv4 "${_wpd_dns}" ||
            _ws_provision_die_field "${_wpd_ctx}" "DNS IPv4" "${_wpd_dns}" 1
    else
        is_valid_ipv4 "${_wpd_dns}" ||
            _ws_provision_die_field "${_wpd_ctx}" "DNS" "${_wpd_dns}" 1
    fi
    printf -v "${_wpd_out}" '%s' "${_wpd_dns}"
}

_ws_provision_resolve_ipv6() {
    local _wp6_ip_var="${1:?missing ip_v6 out var}"
    local _wp6_allowed_var="${2:?missing allowed_ips out var}"
    local _wp6_eff_var="${3:?missing effective_v6 out var}"
    local _wp6_allow="${4:-0}" _wp6_srv="${5:-0}" _wp6_mtu="${6:-0}"
    local _wp6_s4="${7:-0}" _wp6_pub="${8:-}" _wp6_cidr="${9:-}"

    printf -v "${_wp6_ip_var}" '%s' ""
    printf -v "${_wp6_allowed_var}" '%s' "0.0.0.0/0"
    printf -v "${_wp6_eff_var}" '%s' "0"
    ((_wp6_allow == 1 && _wp6_srv == 1)) || return 0

    if ((_wp6_mtu < _GCM_MIN_MTU)); then
        log_warn "ws-inet outer MTU ${_wp6_mtu} < ${_GCM_MIN_MTU}" \
            "(AWG S4=${_wp6_s4}); disabling IPv6 on ws-inet (RFC 8200)."
        return 0
    fi
    if [[ -n "${_wp6_cidr}" ]]; then
        local _wp6_ip
        _wp6_ip="$(derive_hashed_ip "${_wp6_pub}" "${_wp6_cidr}")"
        printf -v "${_wp6_ip_var}" '%s' "${_wp6_ip}"
        printf -v "${_wp6_allowed_var}" '%s' "0.0.0.0/0, ::/0"
        printf -v "${_wp6_eff_var}" '%s' "1"
    fi
}

# Parse and validate Windscribe node/init/AWG JSON, derive hashed IPs and MTU.
# Args:
#   1: out_assoc_var 2: node_json 3: init_json 4: pub_key
#   5: fwmark        6: awg_json  7: allow_v6  8: dns_mode (any|ipv4|none)
#   9: err_ctx (inet|p2p|"app '<name>'")
ws_provision_parse_tunnel() {
    local -n _wsp_out="${1:?missing out assoc var}"
    local _wsp_node="${2:?missing node json}"
    local _wsp_init="${3:?missing init json}"
    local _wsp_pub="${4:-}"
    local _wsp_mark="${5:-${GCM_FWMARK_INET_DEFAULT}}"
    local _wsp_awg="${6:-}"
    local _wsp_allow_v6="${7:-0}"
    local _wsp_dns_mode="${8:-none}"
    local _wsp_ctx="${9:-inet}"

    local _wsp_proto="${WS_PROTOCOL:-wireguard}"
    local _wsp_dns="" _wsp_psk _wsp_cidr_v4 _wsp_ip_v4 _wsp_ip_v6="" _wsp_s4=0
    local _wsp_mtu _wsp_allowed="0.0.0.0/0" _wsp_eff_v6=0

    local -A _wsp_node_kv=()
    _ws_provision_parse_node _wsp_node_kv "${_wsp_node}" \
        "${_wsp_allow_v6}" "${_wsp_ctx}"
    if [[ "${_wsp_proto}" == "amneziawg" && -n "${_wsp_awg}" &&
        -r "${_wsp_awg}" ]]; then
        _wsp_s4="$(jq -r '.s4 // 0' "${_wsp_awg}")"
    fi

    local -A _wsp_init_kv=()
    jq_read_kv_map _wsp_init_kv '{
        dns: (.data.config.DNS // ""),
        psk: (.data.config.PresharedKey // ""),
        cidr_v4: (.data.config.HashedCIDR[0] // ""),
        cidr_v6: (.data.config.HashedCIDRv6[0] // "")
    }' "${_wsp_init}" ||
        _ws_provision_die_field "${_wsp_ctx}" "WgConfigs/init JSON" "" 0

    _ws_provision_validate_dns _wsp_dns "${_wsp_init_kv[dns]:-}" \
        "${_wsp_dns_mode}" "${_wsp_ctx}"

    _wsp_psk="${_wsp_init_kv[psk]:-}"
    is_valid_b64_key "${_wsp_psk}" ||
        _ws_provision_die_field "${_wsp_ctx}" "PresharedKey" "" 0

    [[ -n "${_wsp_pub}" ]] || die "Missing WireGuard public key."
    _wsp_cidr_v4="${_wsp_init_kv[cidr_v4]:-}"
    _wsp_ip_v4="$(derive_hashed_ip "${_wsp_pub}" "${_wsp_cidr_v4}")"
    _wsp_mtu="$(wg_compute_outer_mtu "${_wsp_node_kv[ep]}" \
        "${_wsp_mark}" "${_wsp_s4}")"

    _ws_provision_resolve_ipv6 _wsp_ip_v6 _wsp_allowed _wsp_eff_v6 \
        "${_wsp_allow_v6}" "${_wsp_node_kv[srv_v6]}" "${_wsp_mtu}" \
        "${_wsp_s4}" "${_wsp_pub}" "${_wsp_init_kv[cidr_v6]:-}"

    _wsp_out=(
        ["ep_ip"]="${_wsp_node_kv[ep]}"
        ["ep_port"]="${_wsp_node_kv[port]}"
        ["peer_key"]="${_wsp_node_kv[key]}"
        ["psk"]="${_wsp_psk}"
        ["dns"]="${_wsp_dns}"
        ["cidr_v4"]="${_wsp_cidr_v4}"
        ["ip_v4"]="${_wsp_ip_v4}"
        ["ip_v6"]="${_wsp_ip_v6}"
        ["effective_v6"]="${_wsp_eff_v6}"
        ["awg_s4"]="${_wsp_s4}"
        ["outer_mtu"]="${_wsp_mtu}"
        ["allowed_ips"]="${_wsp_allowed}"
    )
}

configure_ws_inet_dev() {
    local _cwi_out_name="${1:?missing out assoc var}"
    local -n _cwi_out="${_cwi_out_name}"
    local _cwi_cfg="$2"
    local _cwi_node="$3"
    local _cwi_init="$4"
    local _cwi_awg="${5:-}"

    local _cwi_proto="${WS_PROTOCOL:-wireguard}"
    local _cwi_pub=""
    [[ -r "${_cwi_cfg}/wg_inet.pub" ]] &&
        _cwi_pub="$(<"${_cwi_cfg}/wg_inet.pub")"

    ws_provision_parse_tunnel "${_cwi_out_name}" "${_cwi_node}" \
        "${_cwi_init}" "${_cwi_pub}" "${MARK_INET}" "${_cwi_awg}" \
        1 "any" "inet"

    local _cwi_psk_file="${_cwi_cfg}/wg_inet.psk"
    write_file_atomic "${_cwi_psk_file}" "0600" "${_cwi_out[psk]}"$'\n'

    wg_sysctl_set net.ipv4.conf.all.src_valid_mark 1

    if wg_link_exists "${GCM_IF_INET}"; then
        local _cwi_cur_kind
        _cwi_cur_kind="$(wg_link_kind "${GCM_IF_INET}")"
        if [[ "${_cwi_cur_kind}" != "${_cwi_proto}" ]]; then
            run_ip link del "${GCM_IF_INET}"
            run_ip link add "${GCM_IF_INET}" type "${_cwi_proto}"
        elif [[ "${_cwi_proto}" == "wireguard" ]]; then
            local _cwi_old_peer
            while IFS= read -r _cwi_old_peer; do
                [[ -n "${_cwi_old_peer}" &&
                    "${_cwi_old_peer}" != "${_cwi_out[peer_key]}" ]] &&
                    run_wg set "${GCM_IF_INET}" peer "${_cwi_old_peer}" \
                        remove || true
            done < <(run_wg show "${GCM_IF_INET}" peers 2>/dev/null || true)
        fi
    else
        run_ip link add "${GCM_IF_INET}" type "${_cwi_proto}"
    fi
    apply_outer_wg_link "${GCM_IF_INET}" "${_cwi_proto}" "${MARK_INET}" \
        "${_cwi_cfg}/wg_inet.key" "${_cwi_psk_file}" "${_cwi_out[peer_key]}" \
        "${_cwi_out[ep_ip]}" "${_cwi_out[ep_port]}" \
        "${_cwi_out[allowed_ips]}" "${_cwi_awg}"

    run_ip -4 addr flush dev "${GCM_IF_INET}" 2>/dev/null || true
    run_ip -6 addr flush dev "${GCM_IF_INET}" scope global \
        2>/dev/null || true
    run_ip -4 addr add "${_cwi_out[ip_v4]}" dev "${GCM_IF_INET}"
    if [[ -n "${_cwi_out[ip_v6]}" ]]; then
        run_ip -6 addr add "${_cwi_out[ip_v6]}" dev "${GCM_IF_INET}"
    fi
    run_ip link set "${GCM_IF_INET}" mtu "${_cwi_out[outer_mtu]}" up
}

_configure_ws_p2p_dev() {
    local _cwp_out_name="${1:?missing out assoc var}"
    local -n _cwp_out="${_cwp_out_name}"
    local _cwp_cfg="$2"
    local _cwp_node="$3"
    local _cwp_init="$4"
    local _cwp_awg="${5:-}"

    local _cwp_proto="${WS_PROTOCOL:-wireguard}"
    local _cwp_pub=""
    [[ -r "${_cwp_cfg}/wg_inet.pub" ]] &&
        _cwp_pub="$(<"${_cwp_cfg}/wg_inet.pub")"

    ws_provision_parse_tunnel "${_cwp_out_name}" "${_cwp_node}" \
        "${_cwp_init}" "${_cwp_pub}" "${MARK_P2P}" "${_cwp_awg}" \
        0 "none" "p2p"

    local _cwp_psk_file="${_cwp_cfg}/wg_inet.psk"
    write_file_atomic "${_cwp_psk_file}" "0600" "${_cwp_out[psk]}"$'\n'

    local _cwp_p2p_ns="" _cwp_netns_dir=""
    gcm_p2p_netns _cwp_p2p_ns
    _cwp_netns_dir="$(gcm_netns_run_dir)"

    if [[ -n "${_cwp_p2p_ns}" ]]; then
        create_directory "${_cwp_netns_dir}"
        if ! nsenter --net="${_cwp_netns_dir}/${_cwp_p2p_ns}" -- true \
            2>/dev/null; then
            force_remove "${_cwp_netns_dir}/${_cwp_p2p_ns}"
            run_ip netns add "${_cwp_p2p_ns}"
        fi
        ns_ip "${_cwp_p2p_ns}" link set lo up

        ns_ip "${_cwp_p2p_ns}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        wg_transfer_state_clear "${GCM_IF_WSP2P}" "${_cwp_p2p_ns}" || true
        run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        run_ip link add "${GCM_IF_WSP2P}" type "${_cwp_proto}"
        apply_outer_wg_link "${GCM_IF_WSP2P}" "${_cwp_proto}" "${MARK_P2P}" \
            "${_cwp_cfg}/wg_inet.key" "${_cwp_psk_file}" \
            "${_cwp_out[peer_key]}" "${_cwp_out[ep_ip]}" \
            "${_cwp_out[ep_port]}" "0.0.0.0/0" "${_cwp_awg}"
        run_ip link set "${GCM_IF_WSP2P}" netns "${_cwp_p2p_ns}"
        ns_ip "${_cwp_p2p_ns}" addr add "${_cwp_out[ip_v4]}" \
            dev "${GCM_IF_WSP2P}"
        ns_ip "${_cwp_p2p_ns}" link set "${GCM_IF_WSP2P}" \
            mtu "${_cwp_out[outer_mtu]}" up
        ns_ip "${_cwp_p2p_ns}" route replace default dev "${GCM_IF_WSP2P}"
    else
        run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        run_ip link add "${GCM_IF_WSP2P}" type "${_cwp_proto}"
        apply_outer_wg_link "${GCM_IF_WSP2P}" "${_cwp_proto}" "${MARK_P2P}" \
            "${_cwp_cfg}/wg_inet.key" "${_cwp_psk_file}" \
            "${_cwp_out[peer_key]}" "${_cwp_out[ep_ip]}" \
            "${_cwp_out[ep_port]}" "0.0.0.0/0" "${_cwp_awg}"
        run_ip -4 addr add "${_cwp_out[ip_v4]}" dev "${GCM_IF_WSP2P}"
        run_ip link set "${GCM_IF_WSP2P}" mtu "${_cwp_out[outer_mtu]}" up
        run_ip -4 route replace default dev "${GCM_IF_WSP2P}" \
            table "${GCM_TABLE_WSP2P}"
    fi
}

init_ws_p2p_transport() {
    local _iwp_out_name="${1:?missing out assoc var}"
    local -n _iwp_out="${_iwp_out_name}"
    local _iwp_cfg_dir="$2"
    local _iwp_tmp_dir="$3"
    local _iwp_awg_json="${4:-}"
    local _iwp_inv_dir="${5:-}"
    local _iwp_pre_init="${6:-}"
    local _iwp_p2p_cfg="${_iwp_cfg_dir}/p2p"

    local -A _iwp_auth=()
    config_load_auth "${_iwp_p2p_cfg}" _iwp_auth
    [[ -n "${_iwp_auth[SESSION_AUTH_HASH]}" &&
        -r "${_iwp_p2p_cfg}/wg_inet.key" ]] ||
        die "WS_P2P_ENABLED=1 requires P2P Windscribe auth;" \
            "run 'gcm p2p login'."

    local _iwp_node="${_iwp_tmp_dir}/node_p2p.json"
    local _iwp_init="${_iwp_tmp_dir}/init_p2p.json"
    local _iwp_reuse=0
    if [[ -n "${_iwp_inv_dir}" ]]; then
        _iwp_reuse=1
    else
        _iwp_inv_dir="${_iwp_tmp_dir}/inv_p2p"
    fi

    local -A _iwp_req=(
        [awg_json]="${_iwp_awg_json}"
        [device_id]="${_iwp_auth[DEVICE_ID_INET]}"
        [init_out]="${_iwp_init}"
        [inv_dir]="${_iwp_inv_dir}"
        [is_premium]="${_iwp_auth[WS_IS_PREMIUM]}"
        [location]="${WS_P2P_LOCATION}"
        [login_cmd]="gcm p2p login"
        [node_out]="${_iwp_node}"
        [pre_init]="${_iwp_pre_init}"
        [pub_key]="$(<"${_iwp_p2p_cfg}/wg_inet.pub")"
        [require_p2p]=1
        [reuse_inv]="${_iwp_reuse}"
        [session_hash]="${_iwp_auth[SESSION_AUTH_HASH]}"
        [state_dir]="${GCM_STATE_DIR}"
        [tmp_dir]="${_iwp_tmp_dir}"
        [ws_port]="${WS_PORT}"
    )
    ws_provision_fetch_tunnel _iwp_req
    _configure_ws_p2p_dev "${_iwp_out_name}" "${_iwp_p2p_cfg}" \
        "${_iwp_node}" "${_iwp_init}" "${_iwp_req[awg_json]}"
    _iwp_out[awg_json]="${_iwp_req[awg_json]}"
}
