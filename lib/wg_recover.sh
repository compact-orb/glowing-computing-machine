# shellcheck shell=bash
# API recovery state and rollback hooks for ws-inet initialization/switching.

[[ -n "${_GCM_WG_RECOVER_LOADED:-}" ]] && return 0
readonly _GCM_WG_RECOVER_LOADED=1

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
if [[ -z "${_GCM_ROUTING_FW_LOADED:-}" ]]; then
    # shellcheck source=../lib/routing_fw.sh
    source "${GCM_LIB_DIR}/routing_fw.sh"
fi
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
fi

declare -gA _GCM_RECOVER_CTX=()

_recover_reset_ctx() {
    _GCM_RECOVER_CTX=(
        [active]=0
        [api_port]=443
        [has_v6]=0
        [has_wgp2p]=0
        [prev_awg_conf]=""
        [prev_awg_json]=""
        [prev_dns]="${GCM_ROBERT_DNS_DEFAULT}"
        [prev_ep]=""
        [prev_key]=""
        [prev_kind]=""
        [prev_mtu]=""
        [prev_port]=""
        [prev_psk]=""
        [prev_v4]=""
        [prev_v6]=""
        [prev_wgp2p]=""
        [set_resolve]=0
        [trap_handle]=""
    )
}
_recover_reset_ctx

_recover_restore_ws_inet() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local key="${_GCM_RECOVER_CTX[prev_key]:-}"
    local ep="${_GCM_RECOVER_CTX[prev_ep]:-}"
    local port="${_GCM_RECOVER_CTX[prev_port]:-}"
    local v4="${_GCM_RECOVER_CTX[prev_v4]:-}"
    local v6="${_GCM_RECOVER_CTX[prev_v6]:-}"
    local mtu="${_GCM_RECOVER_CTX[prev_mtu]:-1420}"
    local psk="${_GCM_RECOVER_CTX[prev_psk]:-}"
    local prev_kind="${_GCM_RECOVER_CTX[prev_kind]:-wireguard}"
    local prev_awg_json="${_GCM_RECOVER_CTX[prev_awg_json]:-}"
    local prev_awg_conf="${_GCM_RECOVER_CTX[prev_awg_conf]:-}"
    local psk_file="${cfg_dir}/wg_inet.psk"

    [[ -n "${key}" && -n "${ep}" && -n "${port}" ]] || return 0
    if [[ -n "${psk}" ]]; then
        gcm_run_rollback_step "restore wg_inet.psk" \
            write_file_atomic "${psk_file}" "0600" "${psk}"$'\n'
    fi
    [[ -r "${cfg_dir}/wg_inet.key" && -r "${psk_file}" ]] || return 0
    local allowed="0.0.0.0/0"
    [[ -n "${v6}" ]] && allowed="0.0.0.0/0, ::/0"
    if wg_link_exists "${GCM_IF_INET}"; then
        local live_kind
        live_kind="$(wg_link_kind "${GCM_IF_INET}")"
        if [[ "${live_kind}" != "${prev_kind}" ]]; then
            gcm_run_rollback_step "delete mismatched ${GCM_IF_INET}" \
                run_ip link del "${GCM_IF_INET}"
            gcm_run_rollback_step "create ${GCM_IF_INET} (${prev_kind})" \
                run_ip link add "${GCM_IF_INET}" type "${prev_kind}"
        elif [[ "${prev_kind}" == "wireguard" ]]; then
            local _old_p
            while IFS= read -r _old_p; do
                if [[ -n "${_old_p}" && "${_old_p}" != "${key}" ]]; then
                    gcm_run_rollback_step \
                        "remove stale peer on ${GCM_IF_INET}" \
                        run_wg set "${GCM_IF_INET}" peer "${_old_p}" remove
                    wg_transfer_state_clear "${GCM_IF_INET}" "" "${_old_p}" ||
                        true
                fi
            done < <(run_wg show "${GCM_IF_INET}" peers 2>/dev/null || true)
        fi
    else
        gcm_run_rollback_step "create ${GCM_IF_INET} (${prev_kind})" \
            run_ip link add "${GCM_IF_INET}" type "${prev_kind}"
    fi
    if [[ "${prev_kind}" == "amneziawg" &&
        -n "${prev_awg_json}" && -r "${prev_awg_json}" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (amneziawg)" \
            apply_outer_wg_link "${GCM_IF_INET}" amneziawg "${MARK_INET}" \
            "${cfg_dir}/wg_inet.key" "${psk_file}" "${key}" "${ep}" "${port}" \
            "${allowed}" "${prev_awg_json}"
    elif [[ "${prev_kind}" == "amneziawg" &&
        -n "${prev_awg_conf}" && -r "${prev_awg_conf}" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (awg setconf)" \
            run_wg_kind amneziawg setconf "${GCM_IF_INET}" "${prev_awg_conf}"
        wg_transfer_state_clear "${GCM_IF_INET}" || true
    elif [[ "${prev_kind}" == "wireguard" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (wireguard)" \
            apply_outer_wg_link "${GCM_IF_INET}" wireguard "${MARK_INET}" \
            "${cfg_dir}/wg_inet.key" "${psk_file}" "${key}" "${ep}" "${port}" \
            "${allowed}" ""
    else
        log_error "Cannot restore ws-inet (amneziawg):" \
            "no saved preset or showconf."
    fi
    gcm_run_rollback_step "flush IPv4 addresses on ${GCM_IF_INET}" \
        run_ip -4 addr flush dev "${GCM_IF_INET}"
    gcm_run_rollback_step "flush IPv6 addresses on ${GCM_IF_INET}" \
        run_ip -6 addr flush dev "${GCM_IF_INET}" scope global
    if [[ -n "${v4}" ]]; then
        gcm_run_rollback_step "restore IPv4 address on ${GCM_IF_INET}" \
            run_ip -4 addr add "${v4}" dev "${GCM_IF_INET}"
    fi
    if [[ -n "${v6}" ]]; then
        gcm_run_rollback_step "restore IPv6 address on ${GCM_IF_INET}" \
            run_ip -6 addr add "${v6}" dev "${GCM_IF_INET}"
    fi
    gcm_run_rollback_step "bring up ${GCM_IF_INET}" \
        run_ip link set "${GCM_IF_INET}" mtu "${mtu}" up
}

_recover_cleanup() {
    if ((${_GCM_RECOVER_CTX[active]:-0} == 1)); then
        _GCM_RECOVER_CTX[active]=0
        if [[ -n "${_GCM_RECOVER_CTX[prev_v4]:-}" ]]; then
            _recover_restore_ws_inet
            local -a cached_api=()
            mapfile -t cached_api < <(
                fw_cached_api_ips "${GCM_STATE_DIR}"
            )
            gcm_run_rollback_step "restore firewall ruleset" \
                fw_apply_ruleset "${_GCM_RECOVER_CTX[prev_v4]:-}" \
                "${_GCM_RECOVER_CTX[prev_v6]:-}" \
                "${_GCM_RECOVER_CTX[prev_wgp2p]:-}" \
                "${_GCM_RECOVER_CTX[api_port]:-443}" "${cached_api[@]}"
            gcm_run_rollback_step "restore policy rules" \
                rules_install "${_GCM_RECOVER_CTX[has_wgp2p]:-0}" \
                "${_GCM_RECOVER_CTX[has_v6]:-0}"
            local rec_peers=""
            rec_peers="$(find_peers_json || true)"
            gcm_run_rollback_step "restore DNS" \
                dns_apply "${GCM_IF_INET}" \
                "${_GCM_RECOVER_CTX[prev_dns]:-${GCM_ROBERT_DNS_DEFAULT}}" \
                "${_GCM_RECOVER_CTX[has_v6]:-0}" "${rec_peers}"
        else
            if declare -F teardown_system_impl >/dev/null 2>&1; then
                gcm_run_rollback_step "teardown failed init state" \
                    teardown_system_impl
            fi
            if ((${GCM_DRY_RUN:-0} == 0)); then
                if gcm_is_android; then
                    local _rc_bk=""
                    if [[ -r "${GCM_CONFIG_DIR}/boot_killswitch" ]]; then
                        IFS= read -r _rc_bk \
                            <"${GCM_CONFIG_DIR}/boot_killswitch" || true
                        trim_ws "${_rc_bk}" _rc_bk
                    fi
                    if [[ "${_rc_bk}" == "1" ]]; then
                        gcm_run_rollback_step "re-arm boot kill-switch" \
                            fw_apply_boot_lock
                    fi
                elif command -v systemctl >/dev/null 2>&1 &&
                    systemctl is-active --quiet \
                        gcm-boot-killswitch.service 2>/dev/null; then
                    gcm_run_rollback_step "re-arm boot kill-switch" \
                        fw_apply_boot_lock
                fi
            fi
        fi
    fi
    fw_flush_api_ips 2>/dev/null || true
    if ((${_GCM_RECOVER_CTX[set_resolve]:-0} == 1)); then
        unset WS_CURL_RESOLVE
    fi
    _recover_reset_ctx
}

_recover_snapshot_awg() {
    local state_dir="${1:?missing state dir}"
    local awg_dir="${2:-}"
    [[ "${_GCM_RECOVER_CTX[prev_kind]}" == "amneziawg" &&
        -n "${awg_dir}" ]] || return 0
    if [[ -r "${state_dir}/awg_active.json" ]]; then
        copy_file "${state_dir}/awg_active.json" "${awg_dir}/prev_awg.json"
        set_permissions 0600 "${awg_dir}/prev_awg.json"
        _GCM_RECOVER_CTX[prev_awg_json]="${awg_dir}/prev_awg.json"
    elif { gcm_is_android && gcm_find_wg_bin awg >/dev/null 2>&1; } ||
        command -v awg >/dev/null 2>&1; then
        local awg_conf="${awg_dir}/prev_awg.conf"
        if (
            umask 077
            run_wg_kind amneziawg showconf "${GCM_IF_INET}" \
                >"${awg_conf}" 2>/dev/null
        ); then
            _GCM_RECOVER_CTX[prev_awg_conf]="${awg_conf}"
        fi
    fi
}

_recover_resolve_api_ips() {
    local -n _rrai_ips="${1:?missing api_ips outvar}"
    local _rrai_state_dir="${2:?missing state dir}"
    local _rrai_host="${3:?missing api host}"
    local _rrai_suspended_var="${4:?missing suspended outvar}"

    _rrai_ips=()
    printf -v "${_rrai_suspended_var}" '%d' 0
    mapfile -t _rrai_ips < <(fw_cached_api_ips "${_rrai_state_dir}")
    if ((${#_rrai_ips[@]} == 0)); then
        if gcm_is_android; then
            rules_suspend_catchall
            dns_revert "${GCM_IF_INET}"
            printf -v "${_rrai_suspended_var}" '%d' 1
            if ! is_valid_ipv4 "${_rrai_host}"; then
                fw_temp_allow_boot_dns
            fi
        elif ! is_valid_ipv4 "${_rrai_host}" && run_nft list chain \
            "${GCM_NFT_TABLE}" dns_guard >/dev/null 2>&1; then
            fw_temp_allow_boot_dns
        fi
        mapfile -t _rrai_ips < <(fw_resolve_api_ips "${_rrai_state_dir}")
    fi
    ((${#_rrai_ips[@]} > 0)) ||
        die "Unable to resolve Windscribe API endpoint (${_rrai_host});" \
            "check DNS or cached tunnels.json."
}

recover_begin() {
    local _rb_ips_var="${1:?missing api_ips outvar}"
    local -n _rb_api_ips="${_rb_ips_var}"
    local _rb_state_dir="${2:?missing state dir}"
    local _rb_req_name="${3:-}"
    local _rb_v4="" _rb_v6="" _rb_wgp2p=""
    local _rb_dns="${GCM_ROBERT_DNS_DEFAULT}"
    local _rb_has_wgp2p=0 _rb_awg_dir="" _rb_ep="" _rb_port=""
    local _rb_key="" _rb_mtu="" _rb_psk=""
    if [[ -n "${_rb_req_name}" ]]; then
        local -n _rb_req="${_rb_req_name}"
        _rb_v4="${_rb_req[prev_v4]:-}"
        _rb_v6="${_rb_req[prev_v6]:-}"
        _rb_wgp2p="${_rb_req[prev_wgp2p]:-}"
        _rb_dns="${_rb_req[prev_dns]:-${GCM_ROBERT_DNS_DEFAULT}}"
        _rb_has_wgp2p="${_rb_req[has_wgp2p]:-0}"
        _rb_awg_dir="${_rb_req[prev_awg_dir]:-}"
        _rb_ep="${_rb_req[prev_ep]:-}"
        _rb_port="${_rb_req[prev_port]:-}"
        _rb_key="${_rb_req[prev_key]:-}"
        _rb_mtu="${_rb_req[prev_mtu]:-}"
        _rb_psk="${_rb_req[prev_psk]:-}"
    fi
    local _rb_host _rb_api_port
    IFS='|' read -r _rb_host _rb_api_port < <(api_host_and_port)

    _recover_reset_ctx
    _GCM_RECOVER_CTX[prev_v4]="${_rb_v4}"
    _GCM_RECOVER_CTX[prev_v6]="${_rb_v6}"
    _GCM_RECOVER_CTX[prev_wgp2p]="${_rb_wgp2p}"
    _GCM_RECOVER_CTX[api_port]="${_rb_api_port}"
    _GCM_RECOVER_CTX[has_wgp2p]="${_rb_has_wgp2p}"
    _GCM_RECOVER_CTX[has_v6]=0
    [[ -n "${_rb_v6}" ]] && _GCM_RECOVER_CTX[has_v6]=1
    _GCM_RECOVER_CTX[prev_dns]="${_rb_dns}"
    _GCM_RECOVER_CTX[prev_ep]="${_rb_ep}"
    _GCM_RECOVER_CTX[prev_port]="${_rb_port}"
    _GCM_RECOVER_CTX[prev_key]="${_rb_key}"
    _GCM_RECOVER_CTX[prev_mtu]="${_rb_mtu}"
    _GCM_RECOVER_CTX[prev_psk]="${_rb_psk}"
    _GCM_RECOVER_CTX[prev_kind]="$(wg_link_kind "${GCM_IF_INET}")"
    _recover_snapshot_awg "${_rb_state_dir}" "${_rb_awg_dir}"
    _GCM_RECOVER_CTX[active]=1
    local _rb_trap=""
    gcm_push_trap "_recover_cleanup" _rb_trap
    _GCM_RECOVER_CTX[trap_handle]="${_rb_trap}"

    local _rb_suspended=0
    _recover_resolve_api_ips "${_rb_ips_var}" "${_rb_state_dir}" \
        "${_rb_host}" _rb_suspended
    if ((_rb_suspended == 0)); then
        rules_suspend_catchall
        dns_revert "${GCM_IF_INET}"
    fi
    if [[ -z "${WS_CURL_RESOLVE:-}" ]] && ! is_valid_ipv4 "${_rb_host}"; then
        local _rb_ips_csv=""
        printf -v _rb_ips_csv '%s,' "${_rb_api_ips[@]}"
        export WS_CURL_RESOLVE="${_rb_host}:${_rb_api_port}:${_rb_ips_csv%,}"
        _GCM_RECOVER_CTX[set_resolve]=1
    fi
    fw_apply_ruleset "${_rb_v4}" "${_rb_v6}" "${_rb_wgp2p}" \
        "${_rb_api_port}" "${_rb_api_ips[@]}"
}

recover_end() {
    local trap_h="${_GCM_RECOVER_CTX[trap_handle]:-}"
    _GCM_RECOVER_CTX[active]=0
    _recover_cleanup
    if [[ -n "${trap_h}" ]]; then
        gcm_disarm_trap "${trap_h}"
    fi
}
