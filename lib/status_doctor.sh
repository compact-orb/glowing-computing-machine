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
    local link_up=0 mtu=0 kind="" listen_port=0 hs_json="[]"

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
        kind="$(_wg_link_kind "${iface}" "${netns_name}")"
    fi

    local tool
    tool="$(_wg_tool_for_kind "${kind:-wireguard}")"
    if ((link_up == 1)) && command -v "${tool}" >/dev/null 2>&1; then
        local now dump_lines=""
        printf -v now '%(%s)T' -1
        if [[ -n "${netns_name}" ]]; then
            dump_lines="$(_ns_wg_kind "${netns_name}" "${kind:-wireguard}" \
                show "${iface}" dump 2>/dev/null || true)"
        else
            dump_lines="$(_run_wg_kind "${kind:-wireguard}" \
                show "${iface}" dump 2>/dev/null || true)"
        fi
        if [[ -n "${dump_lines}" ]]; then
            listen_port="$(
                printf '%s\n' "${dump_lines}" |
                    awk -F '\t' 'NR==1 { print ($3 ~ /^[0-9]+$/ ? $3 : 0) }'
            )"
            hs_json="$(
                printf '%s\n' "${dump_lines}" |
                    jq --argjson now "${now}" --raw-input --slurp '
                        split("\n") | .[1:] | map(select(length > 0)) | map(
                            split("\t") | {
                                pubkey_prefix: ((.[0] // "")[0:8]),
                                last_handshake_epoch:
                                    ((.[4] // "0") | tonumber? // 0),
                                age_sec: (
                                    if ((.[4] // "0") | tonumber? // 0) == 0
                                    then null
                                    else ($now -
                                        ((.[4] // "0") | tonumber? // 0)) end
                                ),
                                rx_bytes: ((.[5] // "0") | tonumber? // 0),
                                tx_bytes: ((.[6] // "0") | tonumber? // 0)
                            }
                        )
                    '
            )"
        fi
    fi

    jq --null-input \
        --arg iface "${iface}" \
        --arg kind "${kind}" \
        --argjson up "${link_up}" \
        --argjson mtu "${mtu:-0}" \
        --argjson lport "${listen_port:-0}" \
        --argjson peers "${hs_json}" \
        '{
            interface: $iface, up: ($up == 1), kind: $kind,
            mtu: $mtu, listen_port: $lport, peers: $peers
        }'
}

_collect_status_json() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"
    config_load "${cfg_dir}"

    local inet_j p2p_tr_j wg_p2p_j sync_j fw_j dns_j
    inet_j="$(_wg_iface_json "${GCM_IF_INET}")"
    if ((WS_P2P_ENABLED == 1)) ||
        _wg_link_exists "${GCM_IF_WSP2P}" "${GCM_P2P_NS}"; then
        p2p_tr_j="$(_wg_iface_json "${GCM_IF_WSP2P}" "${GCM_P2P_NS}")"
    else
        p2p_tr_j="null"
    fi
    wg_p2p_j="$(_wg_iface_json "${GCM_IF_P2P}")"

    local sync_def='{"schema_version":1,"status":"inactive","revision":0}'
    sync_j="${sync_def}"
    local sync_state_f="${GCM_SYNC_RUN_DIR:-/run/gcm-sync}/state.json"
    if [[ -r "${sync_state_f}" ]]; then
        local raw_sync
        raw_sync="$(<"${sync_state_f}")"
        if printf '%s' "${raw_sync}" | jq --exit-status . >/dev/null 2>&1; then
            sync_j="${raw_sync}"
        fi
    fi

    local nft_present=0 api_count=0 dns_drops=0
    if command -v nft >/dev/null 2>&1 &&
        _run_nft list table "${GCM_NFT_TABLE}" >/dev/null 2>&1; then
        nft_present=1
        local nft_json _api_cnt="" _dns_drops="" _nft_ok=0 _nft_rc=0
        nft_json="$(_run_nft -j list table "${GCM_NFT_TABLE}" 2>/dev/null ||
            printf '{}')"
        if {
            IFS= read -r -d '' _api_cnt &&
                IFS= read -r -d '' _dns_drops
        } < <(
            jq -rj '
                [
                    ([.nftables[]?.set? | select(.name=="api_ips") |
                      (.elem // []) | length] | .[0] // 0),
                    ([.nftables[]?.rule? |
                      select(.chain=="output" or .chain=="dns_guard") |
                      select(any(.expr[]?; has("drop"))) |
                      .expr[]?.counter?.packets // 0] | add // 0)
                ] | map(tostring) | join("\u0000") + "\u0000"
            ' <<<"${nft_json}" 2>/dev/null
        ); then
            _nft_ok=1
        fi
        wait "$!" || _nft_rc=$?
        if ((_nft_ok == 1 && _nft_rc == 0)); then
            api_count="${_api_cnt:-0}"
            dns_drops="${_dns_drops:-0}"
        fi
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

    local stub_ok=0 res_status=""
    local rc_path="${GCM_RESOLV_CONF:-/etc/resolv.conf}"
    local stub_re='^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.53\b'
    if [[ -r "${rc_path}" ]] && grep -Eq "${stub_re}" "${rc_path}"; then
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

    local rt_mode mod_loaded=0 mod_ver="" direct_j="null"
    rt_mode="$(gcm_runtime_mode)"
    local mod_dir="${GCM_SYS_MODULE_DIR:-/sys/module}/amneziawg"
    [[ -d "${mod_dir}" ]] && mod_loaded=1
    if command -v modinfo >/dev/null 2>&1; then
        mod_ver="$(modinfo -F version amneziawg 2>/dev/null || true)"
    fi
    if [[ "${rt_mode}" == "direct_wan" ]]; then
        local d_port=0 d_ep=""
        if [[ -r "${state_dir}/p2p_port" ]]; then
            IFS= read -r d_port <"${state_dir}/p2p_port" || true
            d_port="${d_port//[$'\r\n\t ']/}"
            if [[ "${d_port}" =~ ^[0-9]+$ ]]; then
                d_port="$((10#${d_port}))"
            else
                d_port=0
            fi
        fi
        if [[ -r "${state_dir}/p2p_endpoint" ]]; then
            IFS= read -r d_ep <"${state_dir}/p2p_endpoint" || true
        fi
        direct_j="$(
            jq --null-input \
                --arg ep "${d_ep}" \
                --argjson port "${d_port:-0}" \
                '{
                    listen_port: $port,
                    endpoint: (if $ep == "" then null else $ep end)
                }'
        )"
    fi

    jq --null-input \
        --arg p2p_mode "${rt_mode}" \
        --arg ws_proto "${WS_PROTOCOL:-wireguard}" \
        --arg mod_ver "${mod_ver}" \
        --argjson mod_loaded "${mod_loaded}" \
        --argjson inet_en "${WS_INET_ENABLED:-1}" \
        --argjson inet "${inet_j}" \
        --argjson ws_p2p "${p2p_tr_j}" \
        --argjson wg_p2p "${wg_p2p_j}" \
        --argjson direct "${direct_j}" \
        --argjson sync "${sync_j}" \
        --argjson fw "${fw_j}" \
        --argjson dns "${dns_j}" \
        --argjson meta "${meta_j}" \
        '{
          schema_version: 1,
          p2p_mode: $p2p_mode,
          ws_protocol: $ws_proto,
          ws_inet_enabled: ($inet_en == 1),
          ws_inet: ($inet + {host: ($meta.ws_inet.host // null)}),
          ws_p2p: $ws_p2p,
          wg_p2p: $wg_p2p,
          direct_wan: $direct,
          awg: {
            module_loaded: ($mod_loaded == 1),
            module_version: (if $mod_ver == "" then null else $mod_ver end),
            active: ($meta.awg // null)
          },
          sync: $sync,
          firewall: $fw,
          dns: $dns
        }'
}

_print_status_human() {
    local payload="$1"
    jq -r '
        "mode:    \(.p2p_mode) proto=\(.ws_protocol)" +
            (if .ws_protocol == "amneziawg" then
                " (mod=\(.awg.module_loaded)" +
                " preset=\(.awg.active.title // "-")" +
                " src=\(.awg.active.source // "-"))"
             else "" end),
        "ws-inet: " + (if .ws_inet_enabled then
            "up=\(.ws_inet.up) kind=\(.ws_inet.kind // "-")" +
            " mtu=\(.ws_inet.mtu) host=\(.ws_inet.host // "-")"
            else "disabled (\(.p2p_mode))" end),
        "ws-p2p:  " + (if .ws_p2p then
            "up=\(.ws_p2p.up) kind=\(.ws_p2p.kind // "-") mtu=\(.ws_p2p.mtu)"
            else "disabled" end),
        "wg-p2p:  up=\(.wg_p2p.up) mtu=\(.wg_p2p.mtu)" +
            " port=\(.wg_p2p.listen_port)" +
            " peers=\(.wg_p2p.peers | length)",
        (if .direct_wan then
            "direct:  port=\(.direct_wan.listen_port)" +
            " ep=\(.direct_wan.endpoint // "-")"
         else empty end),
        "fw:      table=\(.firewall.table_present)" +
            " rules=\(.firewall.gcm_rule_count)" +
            " api_ips=\(.firewall.api_ips_count)",
        "dns:     mode=\(.dns.mode)" +
            " stub_127.0.0.53=\(.dns.resolv_conf_stub_127_0_0_53)",
        "sync:    status=\(.sync.status) rev=\(.sync.revision)" +
            " http=\(.sync.http_code // 0) req=\(.sync.request_id // "-")"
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

    local inet_en="" inet_up="" wsp2p_up="" wgp2p_up="" fw_ok="" api_cnt=0
    local rule_cnt=0 p600="" stub_ok="" ws_dns="" p2p_mode="" ws_proto=""
    local inet_kind="" wsp2p_kind="" awg_mod="" sync_st="" sync_hc=0
    local d_port=0 d_ep="" live_port=0
    local jq_ok=0 jq_rc=0
    if {
        IFS= read -r -d '' p2p_mode &&
            IFS= read -r -d '' ws_proto &&
            IFS= read -r -d '' inet_en &&
            IFS= read -r -d '' inet_up &&
            IFS= read -r -d '' inet_kind &&
            IFS= read -r -d '' wsp2p_up &&
            IFS= read -r -d '' wsp2p_kind &&
            IFS= read -r -d '' wgp2p_up &&
            IFS= read -r -d '' awg_mod &&
            IFS= read -r -d '' fw_ok &&
            IFS= read -r -d '' api_cnt &&
            IFS= read -r -d '' rule_cnt &&
            IFS= read -r -d '' p600 &&
            IFS= read -r -d '' stub_ok &&
            IFS= read -r -d '' ws_dns &&
            IFS= read -r -d '' sync_st &&
            IFS= read -r -d '' sync_hc &&
            IFS= read -r -d '' d_port &&
            IFS= read -r -d '' d_ep &&
            IFS= read -r -d '' live_port
    } < <(
        jq -rj '
            [
                .p2p_mode,
                .ws_protocol,
                .ws_inet_enabled,
                .ws_inet.up,
                (.ws_inet.kind // ""),
                (.ws_p2p.up // false),
                (.ws_p2p.kind // ""),
                .wg_p2p.up,
                .awg.module_loaded,
                .firewall.table_present,
                .firewall.api_ips_count,
                .firewall.gcm_rule_count,
                .firewall.has_pref600,
                .dns.resolv_conf_stub_127_0_0_53,
                .dns.ws_inet_dns,
                (.sync.status // ""),
                (.sync.http_code // 0),
                (.direct_wan.listen_port // 0),
                (.direct_wan.endpoint // ""),
                (.wg_p2p.listen_port // 0)
            ] | map(tostring) | join("\u0000") + "\u0000"
        ' <<<"${payload}"
    ); then
        jq_ok=1
    fi
    wait "$!" || jq_rc=$?
    if ((jq_ok == 0 || jq_rc != 0)); then
        log_error "Failed to parse status JSON payload."
        return 1
    fi

    if [[ "${ws_proto}" == "amneziawg" && "${p2p_mode}" != "direct_wan" ]]; then
        [[ "${awg_mod}" == "true" ]] || {
            log_error "WS_PROTOCOL=amneziawg but amneziawg kernel module" \
                "is not loaded."
            rc=1
        }
        command -v awg >/dev/null 2>&1 || {
            log_error "WS_PROTOCOL=amneziawg but 'awg' CLI is missing."
            rc=1
        }
    fi

    if [[ "${inet_en}" == "true" ]]; then
        [[ "${inet_up}" == "true" ]] || {
            log_error "ws-inet is down; run 'gcm connect' or" \
                "'gcm reconcile --init'."
            rc=1
        }
        if [[ "${ws_proto}" == "amneziawg" && "${inet_up}" == "true" &&
            "${inet_kind}" != "amneziawg" ]]; then
            log_error "ws-inet link kind is '${inet_kind}', expected amneziawg."
            rc=1
        fi
        if [[ "${ws_proto}" == "amneziawg" && "${wsp2p_up}" == "true" &&
            "${wsp2p_kind}" != "amneziawg" ]]; then
            log_error "ws-p2p link kind is '${wsp2p_kind}', expected amneziawg."
            rc=1
        fi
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
            log_error "wg-p2p is down in ${p2p_mode} mode; run" \
                "'gcm reconcile --init'."
            rc=1
        }
        if [[ "${p2p_mode}" == "direct_wan" ]]; then
            [[ "${inet_up}" == "false" ]] || {
                log_error "ws-inet should not exist in direct_wan mode."
                rc=1
            }
            [[ "${wsp2p_up}" == "false" ]] || {
                log_error "ws-p2p should not exist in direct_wan mode."
                rc=1
            }
            ((d_port >= 1024 && d_port <= 65535)) || {
                log_error "Invalid direct-WAN listen port (${d_port})."
                rc=1
            }
            if [[ "${wgp2p_up}" == "true" ]]; then
                ((live_port == d_port)) || {
                    log_error "wg-p2p listen_port (${live_port}) != p2p_port" \
                        "(${d_port})."
                    rc=1
                }
            fi
            [[ -n "${d_ep}" ]] ||
                log_warn "Direct-WAN endpoint cache is empty; run" \
                    "'gcm p2p refresh-endpoint'."
        elif [[ "${p2p_mode}" == "ws_p2p_only" ]]; then
            [[ "${wsp2p_up}" == "true" ]] || {
                log_error "ws-p2p is down while WS_P2P_ENABLED=1; run" \
                    "'gcm reconcile --init'."
                rc=1
            }
            if [[ "${ws_proto}" == "amneziawg" && "${wsp2p_up}" == "true" &&
                "${wsp2p_kind}" != "amneziawg" ]]; then
                log_error "ws-p2p link kind is '${wsp2p_kind}'," \
                    "expected amneziawg."
                rc=1
            fi
        fi
        ((rule_cnt >= 2)) || {
            log_error "Missing P2P policy routing rules (${rule_cnt});" \
                "run 'gcm reconcile --init'."
            rc=1
        }
    fi
    if [[ "${sync_st}" == "auth_error" ]]; then
        log_error "gcm-sync reports auth_error (HTTP ${sync_hc});" \
            "device token rejected or removed."
        rc=1
    elif [[ "${sync_st}" == "backoff" ]]; then
        log_warn "gcm-sync is in backoff (HTTP ${sync_hc})."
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
