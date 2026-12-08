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
    else
        link_info="$(_run_ip link show dev "${iface}" 2>/dev/null || true)"
    fi
    if [[ -n "${link_info}" ]]; then
        link_up=1
        if [[ "${link_info}" =~ [[:space:]]mtu[[:space:]]+([0-9]+) ]]; then
            mtu="${BASH_REMATCH[1]}"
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

    local sync_def='{"schema_version":1,"status":"inactive","revision":0}'
    sync_j="${sync_def}"
    if [[ -r /run/gcm-sync/state.json ]]; then
        local raw_sync
        raw_sync="$(</run/gcm-sync/state.json)"
        if printf '%s' "${raw_sync}" | jq --exit-status . >/dev/null 2>&1; then
            sync_j="${raw_sync}"
        fi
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
            jq '[.nftables[]?.rule? |
                 select(.chain=="output" or .chain=="dns_guard") |
                 select(any(.expr[]?; has("drop"))) |
                 .expr[]?.counter?.packets // 0] |
                 add // 0' <<<"${nft_json}" 2>/dev/null || printf '0'
        )"
    fi

    local rule_count=0 has_pref600=0 _r_line _rule_re
    local IFS='|'
    _rule_re="^(${GCM_RULE_PREFS[*]}):"
    while IFS= read -r _r_line; do
        [[ "${_r_line}" =~ ${_rule_re} ]] &&
            rule_count=$((rule_count + 1))
        [[ "${_r_line}" == 600:* ]] && has_pref600=1
    done < <(_run_ip rule list 2>/dev/null || true)

    fw_j="$(
        jq --null-input \
            --argjson active "${nft_present}" \
            --argjson api_cnt "${api_count}" \
            --argjson drops "${dns_drops}" \
            --argjson rules "${rule_count}" \
            --argjson p600 "${has_pref600}" \
            '{
              table_present: ($active == 1),
              api_ips_count: $api_cnt,
              output_drop_packets: $drops,
              gcm_rule_count: $rules,
              has_pref600: ($p600 == 1)
            }'
    )"

    local stub_ok=0 res_status="" rc_path="/etc/resolv.conf"
    if [[ -r "${rc_path}" && "$(<"${rc_path}")" == *"127.0.0.53"* ]]; then
        stub_ok=1
    fi
    if command -v resolvectl >/dev/null 2>&1; then
        local _res_line _dns_if="${GCM_IF_INET}"
        ((WS_INET_ENABLED == 0)) && _dns_if="${GCM_IF_P2P}"
        while IFS= read -r _res_line; do
            if [[ "${_res_line}" == *"DNS Servers:"* ]]; then
                res_status="${_res_line}"
                break
            fi
        done < <(resolvectl status "${_dns_if}" 2>/dev/null || true)
    fi
    local peers_f="" dns_mode="" _dns_dom="" _dns_ups=""
    peers_f="$(find_peers_json || true)"
    _dns_effective_policy "${peers_f}" dns_mode _dns_dom _dns_ups
    dns_j="$(
        jq --null-input \
            --argjson stub "${stub_ok}" \
            --arg res "${res_status}" \
            --arg mode "${dns_mode}" \
            '{
              mode: $mode,
              resolv_conf_stub_127_0_0_53: ($stub == 1),
              ws_inet_dns: $res
            }'
    )"

    local meta_j="null"
    if [[ -r "${state_dir}/tunnels.json" ]]; then
        local raw_meta
        raw_meta="$(<"${state_dir}/tunnels.json")"
        if printf '%s' "${raw_meta}" | jq --exit-status . >/dev/null 2>&1; then
            meta_j="${raw_meta}"
        fi
    fi

    jq --null-input \
        --argjson inet_en "${WS_INET_ENABLED:-1}" \
        --argjson inet "${inet_j}" \
        --argjson ws_p2p "${p2p_tr_j}" \
        --argjson wg_p2p "${wg_p2p_j}" \
        --argjson sync "${sync_j}" \
        --argjson fw "${fw_j}" \
        --argjson dns "${dns_j}" \
        --argjson meta "${meta_j}" \
        '{
          schema_version: 1,
          ws_inet_enabled: ($inet_en == 1),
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
        "ws-inet: " + (if .ws_inet_enabled then
            "up=\(.ws_inet.up) mtu=\(.ws_inet.mtu) host=\(.ws_inet.host // "-")"
            else "disabled (p2p-only)" end),
        "ws-p2p:  " + (if .ws_p2p then
            "up=\(.ws_p2p.up) mtu=\(.ws_p2p.mtu)"
            else "disabled" end),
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
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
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
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands jq ip
    local payload rc=0
    payload="$(_collect_status_json)"

    local inet_en inet_up wsp2p_up wgp2p_up fw_ok api_cnt rule_cnt p600
    local stub_ok ws_dns
    inet_en="$(jq -r '.ws_inet_enabled' <<<"${payload}")"
    inet_up="$(jq -r '.ws_inet.up' <<<"${payload}")"
    wsp2p_up="$(jq -r '.ws_p2p.up // false' <<<"${payload}")"
    wgp2p_up="$(jq -r '.wg_p2p.up' <<<"${payload}")"
    fw_ok="$(jq -r '.firewall.table_present' <<<"${payload}")"
    api_cnt="$(jq -r '.firewall.api_ips_count' <<<"${payload}")"
    rule_cnt="$(jq -r '.firewall.gcm_rule_count' <<<"${payload}")"
    p600="$(jq -r '.firewall.has_pref600' <<<"${payload}")"
    stub_ok="$(jq -r '.dns.resolv_conf_stub_127_0_0_53' <<<"${payload}")"
    ws_dns="$(jq -r '.dns.ws_inet_dns' <<<"${payload}")"

    if [[ "${inet_en}" == "true" ]]; then
        [[ "${inet_up}" == "true" ]] || {
            log_error "ws-inet is down; run 'gcm connect' or" \
                "'gcm reconcile --init'."
            rc=1
        }
        [[ "${fw_ok}" == "true" ]] || {
            log_error "nftables table 'inet gcm' is absent;" \
                "run 'gcm reconcile --init'."
            rc=1
        }
        ((api_cnt == 0)) || {
            log_error "nftables api_ips bootstrap set is non-empty" \
                "(${api_cnt}); run 'gcm reconcile --init' to flush."
            rc=1
        }
        ((rule_cnt >= 4)) || {
            log_error "Missing gcm policy routing rules (${rule_cnt});" \
                "run 'gcm reconcile --init'."
            rc=1
        }
        [[ "${p600}" == "true" ]] || {
            log_error "Catch-all policy rule pref 600 is absent;" \
                "run 'gcm reconcile --init'."
            rc=1
        }
    else
        [[ "${wgp2p_up}" == "true" ]] || {
            log_error "wg-p2p is down in P2P-only mode; run" \
                "'gcm reconcile --init'."
            rc=1
        }
        if ((${WS_P2P_ENABLED:-0} == 1)) && [[ "${wsp2p_up}" != "true" ]]; then
            log_error "ws-p2p is down while WS_P2P_ENABLED=1; run" \
                "'gcm reconcile --init'."
            rc=1
        fi
        ((rule_cnt >= 2)) || {
            log_error "Missing P2P policy routing rules (${rule_cnt});" \
                "run 'gcm reconcile --init'."
            rc=1
        }
    fi
    if ((${GCM_SKIP_RESOLVECTL:-0} == 0)) &&
        command -v resolvectl >/dev/null 2>&1; then
        [[ -n "${ws_dns}" ]] || {
            log_error "Active gcm interface has no DNS server configured in" \
                "systemd-resolved; run 'gcm reconcile --init'."
            rc=1
        }
    fi
    if [[ "${stub_ok}" != "true" ]]; then
        if ((${GCM_SKIP_RESOLVECTL:-0} == 0)) &&
            command -v systemctl >/dev/null 2>&1 &&
            systemctl is-active --quiet systemd-resolved 2>/dev/null; then
            log_error "/etc/resolv.conf does not use 127.0.0.53 stub while" \
                "systemd-resolved is active."
            rc=1
        else
            log_warn "/etc/resolv.conf does not reference systemd-resolved" \
                "stub 127.0.0.53; check systemd-resolved."
        fi
    fi
    _print_status_human "${payload}"
    return "${rc}"
}
