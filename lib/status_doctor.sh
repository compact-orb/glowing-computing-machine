# shellcheck shell=bash
# Redacted telemetry and system health verification (status and doctor).

[[ -n "${_GCM_STATUS_DOCTOR_LOADED:-}" ]] && return 0
readonly _GCM_STATUS_DOCTOR_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_self%/*}"
    unset _gcm_self
fi
# shellcheck source=../lib/netns_wg.sh
source "${GCM_LIB_DIR}/netns_wg.sh"

_wg_iface_json() {
    local iface="$1"
    local netns_name="${2:-}"
    local link_up=0 mtu=0 hs_json="[]"

    local link_info=""
    if [[ -n "${netns_name}" ]]; then
        link_info="$(
            _ns_ip "${netns_name}" link show dev "${iface}" \
                2>/dev/null || true
        )"
        if [[ -n "${link_info}" ]]; then
            link_up=1
            if [[ "${link_info}" =~ [[:space:]]mtu[[:space:]]+([0-9]+) ]]; then
                mtu="${BASH_REMATCH[1]}"
            fi
        fi
    elif [[ -d "/sys/class/net/${iface}" ]]; then
        link_up=1
        if [[ -r "/sys/class/net/${iface}/mtu" ]]; then
            mtu="$(<"/sys/class/net/${iface}/mtu")"
        fi
    fi

    if ((link_up == 1)) && command -v wg >/dev/null 2>&1; then
        local now
        printf -v now '%(%s)T' -1
        local hs_lines
        hs_lines="$(_wg_latest_handshakes "${iface}" "${netns_name}")"
        hs_json="$(
            printf '%s\n' "${hs_lines}" |
                jq --argjson now "${now}" --raw-input --slurp '
                    split("\n") | map(select(length > 0)) | map(
                        split("\t") | {
                            pubkey_prefix: ((.[0] // "")[0:8]),
                            last_handshake_epoch: ((.[1] // "0") | tonumber),
                            age_sec: (
                                if ((.[1] // "0") | tonumber) == 0 then null
                                else ($now - ((.[1] // "0") | tonumber)) end
                            )
                        }
                    )
                '
        )"
    fi

    jq --null-input \
        --arg iface "${iface}" \
        --argjson up "${link_up}" \
        --argjson mtu "${mtu:-0}" \
        --argjson peers "${hs_json}" \
        '{ interface: $iface, up: ($up == 1), mtu: $mtu, peers: $peers }'
}

_collect_status_json() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"
    config_load "${cfg_dir}"

    local inet_j p2p_tr_j wg_p2p_j sync_j fw_j dns_j
    inet_j="$(_wg_iface_json "${GCM_IF_INET}")"
    if ((WS_P2P_ENABLED == 1)); then
        p2p_tr_j="$(_wg_iface_json "${GCM_IF_WSP2P}" "${GCM_P2P_NS}")"
    else
        p2p_tr_j="null"
    fi
    wg_p2p_j="$(_wg_iface_json "${GCM_IF_P2P}")"

    if [[ -r /run/gcm-sync/state.json ]]; then
        sync_j="$(</run/gcm-sync/state.json)"
    else
        sync_j='{"schema_version":1,"status":"inactive","revision":0}'
    fi

    local nft_present=0 api_count=0 dns_drops=0
    if command -v nft >/dev/null 2>&1 &&
        _run_nft list table "${GCM_NFT_TABLE}" >/dev/null 2>&1; then
        nft_present=1
        local nft_json
        nft_json="$(_run_nft -j list table "${GCM_NFT_TABLE}" 2>/dev/null ||
            printf '{}')"
        api_count="$(
            jq '[.nftables[]?.set? | select(.name=="api_ips") |
                 (.elem // []) | length] | .[0] // 0' <<<"${nft_json}" \
                2>/dev/null || printf '0'
        )"
        dns_drops="$(
            jq '[.nftables[]?.rule? | select(.chain=="output") |
                 select(any(.expr[]?; has("drop"))) |
                 .expr[]?.counter?.packets // 0] |
                 add // 0' <<<"${nft_json}" 2>/dev/null || printf '0'
        )"
    fi

    local rule_count=0 _r_line
    local _rule_re='^(50|100|101|200|300|301|500|501|600):'
    while IFS= read -r _r_line; do
        [[ "${_r_line}" =~ ${_rule_re} ]] &&
            rule_count=$((rule_count + 1))
    done < <(_run_ip rule list 2>/dev/null || true)

    fw_j="$(
        jq --null-input \
            --argjson active "${nft_present}" \
            --argjson api_cnt "${api_count}" \
            --argjson drops "${dns_drops}" \
            --argjson rules "${rule_count}" \
            '{
              table_present: ($active == 1),
              api_ips_count: $api_cnt,
              output_drop_packets: $drops,
              gcm_rule_count: $rules
            }'
    )"

    local stub_ok=0 res_status="" rc_path="/etc/resolv.conf"
    if [[ -r "${rc_path}" && "$(<"${rc_path}")" == *"127.0.0.53"* ]]; then
        stub_ok=1
    fi
    if command -v resolvectl >/dev/null 2>&1; then
        local _res_line
        while IFS= read -r _res_line; do
            if [[ "${_res_line}" == *"DNS Servers:"* ]]; then
                res_status="${_res_line}"
                break
            fi
        done < <(_run_resolvectl status "${GCM_IF_INET}" 2>/dev/null || true)
    fi
    dns_j="$(
        jq --null-input \
            --argjson stub "${stub_ok}" \
            --arg res "${res_status}" \
            --arg mode "${DNS_MODE}" \
            '{
              mode: $mode,
              resolv_conf_stub_127_0_0_53: ($stub == 1),
              ws_inet_dns: $res
            }'
    )"

    local meta_j="null"
    if [[ -r "${state_dir}/tunnels.json" ]]; then
        meta_j="$(<"${state_dir}/tunnels.json")"
    fi

    jq --null-input \
        --argjson inet "${inet_j}" \
        --argjson ws_p2p "${p2p_tr_j}" \
        --argjson wg_p2p "${wg_p2p_j}" \
        --argjson sync "${sync_j}" \
        --argjson fw "${fw_j}" \
        --argjson dns "${dns_j}" \
        --argjson meta "${meta_j}" \
        '{
          schema_version: 1,
          ws_inet: ($inet + {host: ($meta.ws_inet.host // null)}),
          ws_p2p: $ws_p2p,
          wg_p2p: $wg_p2p,
          sync: $sync,
          firewall: $fw,
          dns: $dns
        }'
}

_print_status_human() {
    local payload="$1"
    jq -r '
        "ws-inet: up=\(.ws_inet.up) mtu=\(.ws_inet.mtu)" +
            " host=\(.ws_inet.host // "-")",
        "ws-p2p:  \(.ws_p2p // "disabled")",
        "wg-p2p:  up=\(.wg_p2p.up) mtu=\(.wg_p2p.mtu)" +
            " peers=\(.wg_p2p.peers | length)",
        "fw:      table=\(.firewall.table_present)" +
            " rules=\(.firewall.gcm_rule_count)" +
            " api_ips=\(.firewall.api_ips_count)",
        "dns:     mode=\(.dns.mode)" +
            " stub_127.0.0.53=\(.dns.resolv_conf_stub_127_0_0_53)",
        "sync:    status=\(.sync.status) rev=\(.sync.revision)"
    ' <<<"${payload}"
}

gcm_cmd_status() {
    local as_json=0
    cli_reset
    cli_set_help "Usage: gcm status [options]"
    cli_define_flag "as_json" "-j|--json" \
        "Emit machine-readable JSON telemetry" 0
    cli_parse "$@"
    require_commands jq ip
    local payload
    payload="$(_collect_status_json)"
    if ((as_json == 1)); then
        printf '%s\n' "${payload}"
        return 0
    fi
    _print_status_human "${payload}"
}

gcm_cmd_doctor() {
    cli_reset
    cli_set_help "Usage: gcm doctor [options]"
    cli_parse "$@"
    require_commands jq ip
    local payload rc=0
    payload="$(_collect_status_json)"

    local inet_up fw_ok api_cnt rule_cnt stub_ok
    inet_up="$(jq -r '.ws_inet.up' <<<"${payload}")"
    fw_ok="$(jq -r '.firewall.table_present' <<<"${payload}")"
    api_cnt="$(jq -r '.firewall.api_ips_count' <<<"${payload}")"
    rule_cnt="$(jq -r '.firewall.gcm_rule_count' <<<"${payload}")"
    stub_ok="$(jq -r '.dns.resolv_conf_stub_127_0_0_53' <<<"${payload}")"

    [[ "${inet_up}" == "true" ]] || {
        log_error "ws-inet is down"
        rc=1
    }
    [[ "${fw_ok}" == "true" ]] || {
        log_error "nft inet gcm absent"
        rc=1
    }
    ((api_cnt == 0)) || {
        log_error "api_ips bootstrap set is non-empty (${api_cnt})"
        rc=1
    }
    ((rule_cnt >= 4)) || {
        log_error "Missing gcm ip rules (${rule_cnt})"
        rc=1
    }
    if [[ "${stub_ok}" != "true" ]]; then
        log_warn "/etc/resolv.conf does not reference 127.0.0.53 stub"
    fi
    _print_status_human "${payload}"
    return "${rc}"
}
