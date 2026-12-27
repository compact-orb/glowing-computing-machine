# shellcheck shell=bash
# Tunnel state JSON serialization and NUL-delimited state loading.

[[ -n "${_GCM_RECONCILE_STATE_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILE_STATE_LOADED=1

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
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
fi

build_ws_p2p_json() {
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

build_ws_inet_json() {
    local _bwi_node="$1"
    local -n _bwi_dev="$2"
    jq --null-input \
        --arg i_c4 "${_bwi_dev[cidr_v4]}" \
        --arg i_dns "${_bwi_dev[dns]}" \
        --arg i_ep "${_bwi_dev[ep_ip]}" \
        --arg i_host "$(jq -r '.host' "${_bwi_node}")" \
        --arg i_key "${_bwi_dev[peer_key]}" \
        --arg i_v4 "${_bwi_dev[ip_v4]}" \
        --arg i_v6 "${_bwi_dev[ip_v6]}" \
        --argjson i_mtu "${_bwi_dev[outer_mtu]:-0}" \
        --argjson i_port "${_bwi_dev[ep_port]:-0}" \
        --argjson i_sv6 "${_bwi_dev[effective_v6]:-0}" \
        '{
          host: $i_host, endpoint_ip: $i_ep, port: $i_port,
          wg_pubkey: $i_key, ipv4: $i_v4, ipv6: $i_v6,
          hashed_v4: $i_c4, dns: $i_dns, srv_ipv6: $i_sv6, mtu: $i_mtu
        }'
}

reconcile_persist_state() {
    local state_dir="$1"
    local rt_mode="$2"
    local cfg_hash="$3"
    local awg_json="${4:-}"
    local ws_inet_json="${5:-null}"
    local ws_p2p_json="${6:-null}"
    shift 6 || true
    local -a api_ips=("$@")

    if [[ -n "${awg_json}" && -r "${awg_json}" ]]; then
        write_file_atomic "${state_dir}/awg_active.json" "0600" <"${awg_json}"
    else
        force_remove "${state_dir}/awg_active.json"
    fi

    local awg_sum="null"
    if [[ -n "${awg_json}" ]]; then
        awg_sum="$(awg_summary_json "${awg_json}")"
    fi
    [[ -n "${awg_sum}" ]] || awg_sum="null"
    [[ -n "${ws_inet_json}" ]] || ws_inet_json="null"
    [[ -n "${ws_p2p_json}" ]] || ws_p2p_json="null"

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
            --arg cfg_hash "${cfg_hash}" \
            --arg proto "${WS_PROTOCOL:-wireguard}" \
            --arg rt_mode "${rt_mode}" \
            --argjson api_ips "${api_json}" \
            --argjson awg "${awg_sum}" \
            --argjson ws_inet "${ws_inet_json}" \
            --argjson ws_p2p "${ws_p2p_json}" \
            '{
              schema_version: 1,
              p2p_mode: $rt_mode,
              protocol: $proto,
              config_hash: $cfg_hash,
              awg: $awg,
              api_ips: $api_ips,
              ws_inet: $ws_inet,
              ws_p2p: $ws_p2p
            }'
    )"
    tunnels_state_write "${state_dir}" "${meta_json}"
}

_reconcile_state_parse_json() {
    local _rsp_out_name="${1:?missing out map}"
    local _rsp_json="${2:-}"
    local -n _rsp_out="${_rsp_out_name}"
    _rsp_out=()
    [[ -n "${_rsp_json}" ]] || return 1

    local _rsp_filter='{
        p2p_mode: (.p2p_mode // ""),
        config_hash: (.config_hash // ""),
        awg_s4: (.awg.s4 // 0),
        ws_inet_ipv4: (.ws_inet.ipv4 // ""),
        ws_inet_ipv6: (.ws_inet.ipv6 // ""),
        ws_inet_dns: (.ws_inet.dns // ""),
        ws_inet_endpoint_ip: (.ws_inet.endpoint_ip // ""),
        ws_inet_port: (.ws_inet.port // ""),
        ws_inet_wg_pubkey: (.ws_inet.wg_pubkey // ""),
        ws_inet_mtu: (.ws_inet.mtu // ""),
        ws_p2p_endpoint_ip: (.ws_p2p.endpoint_ip // ""),
        ws_p2p_hashed_v4: (.ws_p2p.hashed_v4 // ""),
        ws_p2p_awg_s4: (.ws_p2p.awg_s4 // .awg.s4 // 0),
        ws_p2p_json: ((.ws_p2p // null) | tojson)
    }'
    jq_read_kv_map "${_rsp_out_name}" "${_rsp_filter}" \
        <<<"${_rsp_json}" 2>/dev/null || return 1
    if [[ -z "${_rsp_out[ws_inet_dns]:-}" ]]; then
        _rsp_out[ws_inet_dns]="${GCM_ROBERT_DNS_DEFAULT}"
    fi
}

reconcile_state_load() {
    local _rsl_out="${1:?missing out map}"
    local _rsl_state_dir="${2:?missing state dir}"
    local _rsl_json=""
    _rsl_json="$(tunnels_state_read "${_rsl_state_dir}" || true)"
    _reconcile_state_parse_json "${_rsl_out}" "${_rsl_json}"
}

refresh_ws_p2p_mtu() {
    local prev_json="${1:-}"
    local ep_wsp2p="${2:-}"
    local awg_s4="${3:-}"
    if (($# < 2)); then
        [[ -n "${prev_json}" ]] || return 0
        local -A _rwpm_state=()
        if _reconcile_state_parse_json _rwpm_state "${prev_json}"; then
            ep_wsp2p="${_rwpm_state[ws_p2p_endpoint_ip]:-}"
            awg_s4="${_rwpm_state[ws_p2p_awg_s4]:-0}"
        fi
    fi
    [[ -n "${ep_wsp2p}" ]] || return 0
    [[ -n "${awg_s4}" ]] || awg_s4=0
    local wan_mtu_p2p cur_mtu_p2p="" p2p_ns=""
    gcm_p2p_netns p2p_ns
    wan_mtu_p2p="$(wg_compute_outer_mtu "${ep_wsp2p}" "${MARK_P2P}" \
        "${awg_s4}")"
    wg_get_iface_mtu "${GCM_IF_WSP2P}" "${p2p_ns}" cur_mtu_p2p
    if [[ -n "${cur_mtu_p2p}" && "${cur_mtu_p2p}" != "${wan_mtu_p2p}" ]]; then
        if [[ -n "${p2p_ns}" ]]; then
            ns_ip "${p2p_ns}" link set "${GCM_IF_WSP2P}" mtu "${wan_mtu_p2p}"
        else
            run_ip link set "${GCM_IF_WSP2P}" mtu "${wan_mtu_p2p}"
        fi
    fi
}
