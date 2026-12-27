# shellcheck shell=bash
# Redacted telemetry and system health verification (status and doctor).

[[ -n "${_GCM_STATUS_DOCTOR_LOADED:-}" ]] && return 0
readonly _GCM_STATUS_DOCTOR_LOADED=1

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
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi
if [[ -z "${_GCM_UNBOUND_DNS_LOADED:-}" ]]; then
    # shellcheck source=../lib/unbound_dns.sh
    source "${GCM_LIB_DIR}/unbound_dns.sh"
fi
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
fi

_wg_iface_json() {
    local iface="$1"
    local netns_name="${2:-}"
    local link_up=0 mtu=0 kind="" listen_port=0 hs_json="[]"

    local link_info=""
    if [[ -n "${netns_name}" ]]; then
        link_info="$(
            ns_ip "${netns_name}" link show dev "${iface}" \
                2>/dev/null || true
        )"
    else
        link_info="$(run_ip link show dev "${iface}" 2>/dev/null || true)"
    fi
    if [[ -n "${link_info}" ]]; then
        link_up=1
        if [[ "${link_info}" =~ [[:space:]]mtu[[:space:]]+([0-9]+) ]]; then
            mtu="${BASH_REMATCH[1]}"
        fi
        kind="$(wg_link_kind "${iface}" "${netns_name}")"
    fi

    local tool has_tool=0
    tool="$(wg_tool_for_kind "${kind:-wireguard}")"
    if gcm_is_android; then
        gcm_find_wg_bin "${tool}" >/dev/null 2>&1 && has_tool=1
    elif command -v "${tool}" >/dev/null 2>&1; then
        has_tool=1
    fi
    if ((link_up == 1 && has_tool == 1)); then
        local now dump_lines=""
        printf -v now '%(%s)T' -1
        if [[ -n "${netns_name}" ]]; then
            dump_lines="$(ns_wg_kind "${netns_name}" "${kind:-wireguard}" \
                show "${iface}" dump 2>/dev/null || true)"
        else
            dump_lines="$(run_wg_kind "${kind:-wireguard}" \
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

_status_collect_sync_json() {
    local sync_def='{"schema_version":1,"status":"inactive","revision":0}'
    local def_sync_run
    def_sync_run="$(gcm_default_sync_run_dir)"
    local sync_state_f="${GCM_SYNC_RUN_DIR:-${def_sync_run}}/state.json"
    if [[ -r "${sync_state_f}" ]]; then
        local raw_sync
        raw_sync="$(<"${sync_state_f}")"
        if printf '%s' "${raw_sync}" | jq --exit-status . >/dev/null 2>&1; then
            printf '%s\n' "${raw_sync}"
            return 0
        fi
    fi
    printf '%s\n' "${sync_def}"
}

_status_collect_fw_json() {
    local nft_present=0 api_count=0 dns_drops=0
    local rule_count=0 has_pref600=0 _r_line _rule_re
    if gcm_is_android; then
        if command -v iptables >/dev/null 2>&1 &&
            iptables -w -t filter -L gcm_output -n >/dev/null 2>&1; then
            nft_present=1
            api_count="$(
                iptables -w -t filter -S gcm_api_ips 2>/dev/null |
                    awk '/^-A gcm_api_ips / { c++ } END { print c + 0 }'
            )"
            dns_drops="$(
                {
                    iptables -w -t filter -L gcm_output -n -v -x 2>/dev/null ||
                        true
                    iptables -w -t filter -L gcm_dns_guard -n -v -x \
                        2>/dev/null || true
                } | awk '$3 == "DROP" && $1 ~ /^[0-9]+$/ { s += $1 }
                    END { print s + 0 }'
            )"
        fi
        if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
            # shellcheck source=../lib/android_net.sh
            source "${GCM_LIB_DIR}/android_net.sh"
        fi
        _rule_re='^(100|101|200|300|301|490|491|500|501):'
        local _vpn_re=""
        _vpn_re="$(android_net_vpn_rule_regex)"
        while IFS= read -r _r_line; do
            [[ "${_r_line}" =~ ${_rule_re} ]] &&
                rule_count=$((rule_count + 1))
            [[ "${_r_line}" =~ ${_vpn_re} ]] && has_pref600=1
        done < <(run_ip rule list 2>/dev/null || true)
    else
        if command -v nft >/dev/null 2>&1 &&
            run_nft list table "${GCM_NFT_TABLE}" >/dev/null 2>&1; then
            nft_present=1
            local nft_json _api_cnt="" _dns_drops="" _nft_ok=0 _nft_rc=0
            nft_json="$(run_nft -j list table "${GCM_NFT_TABLE}" \
                2>/dev/null || printf '{}')"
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

        local IFS='|'
        _rule_re="^(${GCM_RULE_PREFS[*]}):"
        while IFS= read -r _r_line; do
            [[ "${_r_line}" =~ ${_rule_re} ]] &&
                rule_count=$((rule_count + 1))
            [[ "${_r_line}" == 600:* ]] && has_pref600=1
        done < <(run_ip rule list 2>/dev/null || true)
    fi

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
}

_status_collect_dns_json() {
    local stub_ok=0 res_status=""
    local peers_f="" dns_mode="" _dns_dom="" _dns_ups=""
    peers_f="$(find_peers_json || true)"
    dns_effective_policy "${peers_f}" dns_mode _dns_dom _dns_ups
    if gcm_is_android; then
        local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
        local nid_f="${run_dir}/android_netid" nid=""
        if [[ -r "${nid_f}" ]]; then
            IFS= read -r nid <"${nid_f}" || true
            nid="${nid//[$'\r\n\t ']/}"
        fi
        if [[ "${nid}" =~ ^[0-9]+$ ]]; then
            local ds_raw="" ds_out="" ds_re=""
            if command -v dumpsys >/dev/null 2>&1; then
                ds_raw="$(dumpsys dnsresolver 2>/dev/null || true)"
            fi
            if [[ "${ds_raw}" == *[Nn]et[Ii]d* ]]; then
                ds_re="^[[:space:]]*([Nn]et[Ii]d[:=][[:space:]]*)${nid}"
                ds_re+="([^0-9]|$)"
                ds_out="$(
                    awk -v n="${ds_re}" '
                        $0 ~ n { f=1; cnt=0 }
                        f { print; cnt++; if (/^$/ || cnt > 60) exit }
                    ' <<<"${ds_raw}" || true
                )"
                if [[ -n "${ds_out}" ]]; then
                    stub_ok=1
                    res_status="netId=${nid} (dnsresolver)"
                else
                    res_status="stale_netid=${nid}"
                fi
            else
                if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
                    # shellcheck source=../lib/android_net.sh
                    source "${GCM_LIB_DIR}/android_net.sh"
                fi
                if android_net_vpn_is_live "${nid}"; then
                    stub_ok=1
                    res_status="netId=${nid}"
                else
                    res_status="stale_netid=${nid}"
                fi
            fi
        fi
        local ub_pid_f="${GCM_UNBOUND_PIDFILE:-${run_dir}/unbound.pid}"
        local ub_pid=""
        if gcm_pidfile_matches "${ub_pid_f}" "unbound" ub_pid; then
            res_status="${res_status:+${res_status} }unbound=${ub_pid}"
        fi
    else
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
    fi
    jq --null-input \
        --argjson stub "${stub_ok}" \
        --arg res "${res_status}" \
        --arg mode "${dns_mode}" \
        '{
          mode: $mode,
          resolv_conf_stub_127_0_0_53: ($stub == 1),
          ws_inet_dns: $res
        }'
}

_status_collect_meta_json() {
    local state_dir="$1"
    if [[ -r "${state_dir}/tunnels.json" ]]; then
        local raw_meta
        raw_meta="$(<"${state_dir}/tunnels.json")"
        if printf '%s' "${raw_meta}" | jq --exit-status . >/dev/null 2>&1; then
            printf '%s\n' "${raw_meta}"
            return 0
        fi
    fi
    printf 'null\n'
}

_status_collect_direct_wan_json() {
    local state_dir="$1" rt_mode="$2"
    if [[ "${rt_mode}" != "direct_wan" ]]; then
        printf 'null\n'
        return 0
    fi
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
    jq --null-input \
        --arg ep "${d_ep}" \
        --argjson port "${d_port:-0}" \
        '{
            listen_port: $port,
            endpoint: (if $ep == "" then null else $ep end)
        }'
}

_status_collect_awg_mod_info() {
    local _sam_loaded_out="$1" _sam_ver_out="$2"
    local _sam_loaded=0 _sam_ver=""
    local _sam_dir="${GCM_SYS_MODULE_DIR:-/sys/module}/amneziawg"
    if [[ -d "${_sam_dir}" ]]; then
        _sam_loaded=1
    elif gcm_is_android && gcm_android_probe_wg_kernel amneziawg; then
        _sam_loaded=1
    fi
    if command -v modinfo >/dev/null 2>&1; then
        _sam_ver="$(modinfo -F version amneziawg 2>/dev/null || true)"
    fi
    printf -v "${_sam_loaded_out}" '%d' "${_sam_loaded}"
    printf -v "${_sam_ver_out}" '%s' "${_sam_ver}"
}

_collect_status_json() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local state_dir="${GCM_STATE_DIR}"
    config_load "${cfg_dir}"

    local inet_j p2p_tr_j wg_p2p_j sync_j fw_j dns_j meta_j direct_j
    local p2p_ns=""
    gcm_p2p_netns p2p_ns
    inet_j="$(_wg_iface_json "${GCM_IF_INET}")"
    if ((WS_P2P_ENABLED == 1)) ||
        wg_link_exists "${GCM_IF_WSP2P}" "${p2p_ns}"; then
        p2p_tr_j="$(_wg_iface_json "${GCM_IF_WSP2P}" "${p2p_ns}")"
    else
        p2p_tr_j="null"
    fi
    wg_p2p_j="$(_wg_iface_json "${GCM_IF_P2P}")"

    sync_j="$(_status_collect_sync_json)"
    fw_j="$(_status_collect_fw_json)"
    dns_j="$(_status_collect_dns_json)"
    meta_j="$(_status_collect_meta_json "${state_dir}")"

    local rt_mode mod_loaded=0 mod_ver=""
    rt_mode="$(gcm_runtime_mode)"
    _status_collect_awg_mod_info mod_loaded mod_ver
    direct_j="$(_status_collect_direct_wan_json "${state_dir}" "${rt_mode}")"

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
    local is_android=0
    gcm_is_android && is_android=1
    jq -r --arg is_android "${is_android}" '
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
            (if $is_android == "1" then
                " android_dns=\(
                    if (.dns.ws_inet_dns // "") != "" then
                        .dns.ws_inet_dns
                    else "inactive" end
                )"
             elif ((.dns.ws_inet_dns // "") |
                   startswith("netId=") or startswith("stale_netid=")) then
                " android_dns=\(.dns.ws_inet_dns)"
             else
                " stub_127.0.0.53=\(.dns.resolv_conf_stub_127_0_0_53)"
             end),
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

_doctor_check_awg_kind() {
    local iface="$1" proto="$2" is_up="$3" kind="$4"
    if [[ "${proto}" == "amneziawg" && "${is_up}" == "true" &&
        "${kind}" != "amneziawg" ]]; then
        log_error "${iface} link kind is '${kind}', expected amneziawg."
        return 1
    fi
    return 0
}

_doctor_check_awg_runtime() {
    local -n _doc_st="${1:?missing status map}"
    local rc=0
    if [[ "${_doc_st[ws_protocol]}" == "amneziawg" &&
        "${_doc_st[p2p_mode]}" != "direct_wan" ]]; then
        [[ "${_doc_st[awg_module_loaded]}" == "true" ]] || {
            log_error "WS_PROTOCOL=amneziawg but amneziawg kernel module" \
                "is not loaded."
            rc=1
        }
        local has_awg=0
        if gcm_is_android; then
            gcm_find_wg_bin awg >/dev/null 2>&1 && has_awg=1
        elif command -v awg >/dev/null 2>&1; then
            has_awg=1
        fi
        ((has_awg == 1)) || {
            log_error "WS_PROTOCOL=amneziawg but 'awg' CLI is missing."
            rc=1
        }
    fi
    return "${rc}"
}

_doctor_check_full_tunnel() {
    local -n _doc_st="${1:?missing status map}"
    local rc=0
    [[ "${_doc_st[ws_inet_up]}" == "true" ]] || {
        log_error "ws-inet is down; run 'gcm connect' or" \
            "'gcm reconcile --init'."
        rc=1
    }
    _doctor_check_awg_kind "${GCM_IF_INET}" "${_doc_st[ws_protocol]}" \
        "${_doc_st[ws_inet_up]}" "${_doc_st[ws_inet_kind]}" || rc=1
    _doctor_check_awg_kind "${GCM_IF_WSP2P}" "${_doc_st[ws_protocol]}" \
        "${_doc_st[ws_p2p_up]}" "${_doc_st[ws_p2p_kind]}" || rc=1
    if gcm_is_android; then
        [[ "${_doc_st[fw_table_present]}" == "true" ]] || {
            log_error "iptables gcm_output chain is absent;" \
                "run 'gcm reconcile --init'."
            rc=1
        }
        ((${_doc_st[fw_api_ips_count]:-0} == 0)) || {
            log_error "iptables gcm_api_ips chain is non-empty" \
                "(${_doc_st[fw_api_ips_count]}); run 'gcm reconcile --init'" \
                "to flush."
            rc=1
        }
        ((${_doc_st[fw_rule_count]:-0} >= 2)) || {
            log_error "Missing gcm policy routing rules" \
                "(${_doc_st[fw_rule_count]}); run 'gcm reconcile --init'."
            rc=1
        }
        [[ "${_doc_st[fw_has_pref600]}" == "true" ]] || {
            log_error "Android ndc VPN rule is absent;" \
                "run 'gcm reconcile --init'."
            rc=1
        }
    else
        [[ "${_doc_st[fw_table_present]}" == "true" ]] || {
            log_error "nftables table 'inet gcm' is absent;" \
                "run 'gcm reconcile --init'."
            rc=1
        }
        ((${_doc_st[fw_api_ips_count]:-0} == 0)) || {
            log_error "nftables api_ips bootstrap set is non-empty" \
                "(${_doc_st[fw_api_ips_count]}); run 'gcm reconcile --init'" \
                "to flush."
            rc=1
        }
        ((${_doc_st[fw_rule_count]:-0} >= 4)) || {
            log_error "Missing gcm policy routing rules" \
                "(${_doc_st[fw_rule_count]}); run 'gcm reconcile --init'."
            rc=1
        }
        [[ "${_doc_st[fw_has_pref600]}" == "true" ]] || {
            log_error "Catch-all policy rule pref 600 is absent;" \
                "run 'gcm reconcile --init'."
            rc=1
        }
    fi
    return "${rc}"
}

_doctor_check_p2p_only() {
    local -n _doc_st="${1:?missing status map}"
    local rc=0
    [[ "${_doc_st[wg_p2p_up]}" == "true" ]] || {
        log_error "wg-p2p is down in ${_doc_st[p2p_mode]} mode; run" \
            "'gcm reconcile --init'."
        rc=1
    }
    if [[ "${_doc_st[p2p_mode]}" == "direct_wan" ]]; then
        [[ "${_doc_st[ws_inet_up]}" == "false" ]] || {
            log_error "ws-inet should not exist in direct_wan mode."
            rc=1
        }
        [[ "${_doc_st[ws_p2p_up]}" == "false" ]] || {
            log_error "ws-p2p should not exist in direct_wan mode."
            rc=1
        }
        local d_port="${_doc_st[direct_port]:-0}"
        ((d_port >= 1024 && d_port <= 65535)) || {
            log_error "Invalid direct-WAN listen port (${d_port})."
            rc=1
        }
        if [[ "${_doc_st[wg_p2p_up]}" == "true" ]]; then
            local live_port="${_doc_st[wg_p2p_port]:-0}"
            ((live_port == d_port)) || {
                log_error "wg-p2p listen_port (${live_port}) != p2p_port" \
                    "(${d_port})."
                rc=1
            }
        fi
        [[ -n "${_doc_st[direct_endpoint]}" ]] ||
            log_warn "Direct-WAN endpoint cache is empty; run" \
                "'gcm p2p refresh-endpoint'."
    elif [[ "${_doc_st[p2p_mode]}" == "ws_p2p_only" ]]; then
        [[ "${_doc_st[ws_p2p_up]}" == "true" ]] || {
            log_error "ws-p2p is down while WS_P2P_ENABLED=1; run" \
                "'gcm reconcile --init'."
            rc=1
        }
        _doctor_check_awg_kind "${GCM_IF_WSP2P}" "${_doc_st[ws_protocol]}" \
            "${_doc_st[ws_p2p_up]}" "${_doc_st[ws_p2p_kind]}" || rc=1
    fi
    ((${_doc_st[fw_rule_count]:-0} >= 2)) || {
        log_error "Missing P2P policy routing rules" \
            "(${_doc_st[fw_rule_count]}); run 'gcm reconcile --init'."
        rc=1
    }
    return "${rc}"
}

_doctor_check_sync_and_dns() {
    local -n _doc_st="${1:?missing status map}"
    local rc=0
    if [[ "${_doc_st[sync_status]}" == "auth_error" ]]; then
        log_error "gcm-sync reports auth_error" \
            "(HTTP ${_doc_st[sync_http_code]});" \
            "device token rejected or removed."
        rc=1
    elif [[ "${_doc_st[sync_status]}" == "backoff" ]]; then
        log_warn "gcm-sync is in backoff (HTTP ${_doc_st[sync_http_code]})."
    fi
    if gcm_is_android; then
        local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
        local cfg_dir="${GCM_CONFIG_DIR:-$(gcm_default_config_dir)}"
        if [[ -e "${cfg_dir}/enabled" ]]; then
            if ! gcm_pidfile_matches "${run_dir}/supervisor.pid" "gcm"; then
                log_warn "gcm supervisor is not running while enabled=1."
            fi
        fi
        if [[ -r "${cfg_dir}/p2p.token" &&
            "${_doc_st[sync_status]}" != "auth_error" ]]; then
            if ! gcm_pidfile_matches "${run_dir}/sync.pid" "p2p sync"; then
                log_warn "gcm p2p sync daemon is not running."
            fi
        fi
        if [[ "${_doc_st[ws_inet_enabled]}" == "true" ||
            "${_doc_st[wg_p2p_up]}" == "true" ]]; then
            local ub_pid_f="${GCM_UNBOUND_PIDFILE:-${run_dir}/unbound.pid}"
            if ! gcm_pidfile_matches "${ub_pid_f}" "unbound"; then
                log_error "unbound is not running;" \
                    "run 'gcm reconcile --init'."
                rc=1
            fi
            if [[ "${_doc_st[dns_stub_ok]}" != "true" ||
                -z "${_doc_st[dns_ws_inet]}" ||
                "${_doc_st[dns_ws_inet]}" == stale_netid=* ]]; then
                log_error "No active Android netId/DNS configuration;" \
                    "run 'gcm reconcile --init'."
                rc=1
            fi
        fi
        return "${rc}"
    fi
    if ((${GCM_SKIP_RESOLVECTL:-0} == 0)) &&
        command -v resolvectl >/dev/null 2>&1; then
        [[ -n "${_doc_st[dns_ws_inet]}" ]] || {
            log_error "Active gcm interface has no DNS server configured in" \
                "systemd-resolved; run 'gcm reconcile --init'."
            rc=1
        }
    fi
    if [[ "${_doc_st[dns_stub_ok]}" != "true" ]]; then
        local rc_path="${GCM_RESOLV_CONF:-/etc/resolv.conf}"
        if ((${GCM_SKIP_RESOLVECTL:-0} == 0)) &&
            command -v systemctl >/dev/null 2>&1 &&
            systemctl is-active --quiet systemd-resolved 2>/dev/null; then
            log_error "${rc_path} does not use 127.0.0.53 stub while" \
                "systemd-resolved is active."
            rc=1
        else
            log_warn "${rc_path} does not reference systemd-resolved" \
                "stub 127.0.0.53; check systemd-resolved."
        fi
    fi
    return "${rc}"
}

gcm_cmd_doctor() {
    cli_reset
    cli_set_help "Usage: gcm doctor [options]"
    cli_parse "$@"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands jq ip
    local payload rc=0
    payload="$(_collect_status_json)"

    local -A st=()
    local doc_filter
    doc_filter='{
        p2p_mode: .p2p_mode,
        ws_protocol: .ws_protocol,
        ws_inet_enabled: .ws_inet_enabled,
        ws_inet_up: .ws_inet.up,
        ws_inet_kind: (.ws_inet.kind // ""),
        ws_p2p_up: (.ws_p2p.up // false),
        ws_p2p_kind: (.ws_p2p.kind // ""),
        wg_p2p_up: .wg_p2p.up,
        awg_module_loaded: .awg.module_loaded,
        fw_table_present: .firewall.table_present,
        fw_api_ips_count: .firewall.api_ips_count,
        fw_rule_count: .firewall.gcm_rule_count,
        fw_has_pref600: .firewall.has_pref600,
        dns_stub_ok: .dns.resolv_conf_stub_127_0_0_53,
        dns_ws_inet: .dns.ws_inet_dns,
        sync_status: (.sync.status // ""),
        sync_http_code: (.sync.http_code // 0),
        direct_port: (.direct_wan.listen_port // 0),
        direct_endpoint: (.direct_wan.endpoint // ""),
        wg_p2p_port: (.wg_p2p.listen_port // 0)
    }'
    if ! jq_read_kv_map st "${doc_filter}" <<<"${payload}"; then
        log_error "Failed to parse status JSON payload."
        return 1
    fi

    _doctor_check_awg_runtime st || rc=1
    if [[ "${st[ws_inet_enabled]}" == "true" ]]; then
        _doctor_check_full_tunnel st || rc=1
    else
        _doctor_check_p2p_only st || rc=1
    fi
    _doctor_check_sync_and_dns st || rc=1

    _print_status_human "${payload}"
    return "${rc}"
}
