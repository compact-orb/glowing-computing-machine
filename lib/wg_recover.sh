# shellcheck shell=bash
# API recovery state and rollback hooks for ws-inet initialization/switching.

[[ -n "${_GCM_WG_RECOVER_LOADED:-}" ]] && return 0
readonly _GCM_WG_RECOVER_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_wgr_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_wgr_self%/*}"
    unset _gcm_wgr_self
fi
# shellcheck source=../lib/wg_link.sh
source "${GCM_LIB_DIR}/wg_link.sh"

declare -gA _GCM_RECOVER_CTX=()

_recover_reset_ctx() {
    _GCM_RECOVER_CTX=(
        [active]=0
        [api_port]=443
        [has_v6]=0
        [has_wgp2p]=0
        [prev_awg_conf]=""
        [prev_awg_json]=""
        [prev_dns]="10.255.255.1"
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
    if _wg_link_exists "${GCM_IF_INET}"; then
        local live_kind
        live_kind="$(_wg_link_kind "${GCM_IF_INET}")"
        if [[ "${live_kind}" != "${prev_kind}" ]]; then
            gcm_run_rollback_step "delete mismatched ${GCM_IF_INET}" \
                _run_ip link del "${GCM_IF_INET}"
            gcm_run_rollback_step "create ${GCM_IF_INET} (${prev_kind})" \
                _run_ip link add "${GCM_IF_INET}" type "${prev_kind}"
        elif [[ "${prev_kind}" == "wireguard" ]]; then
            local _old_p
            while IFS= read -r _old_p; do
                if [[ -n "${_old_p}" && "${_old_p}" != "${key}" ]]; then
                    gcm_run_rollback_step \
                        "remove stale peer on ${GCM_IF_INET}" \
                        _run_wg set "${GCM_IF_INET}" peer "${_old_p}" remove
                fi
            done < <(_run_wg show "${GCM_IF_INET}" peers 2>/dev/null || true)
        fi
    else
        gcm_run_rollback_step "create ${GCM_IF_INET} (${prev_kind})" \
            _run_ip link add "${GCM_IF_INET}" type "${prev_kind}"
    fi
    if [[ "${prev_kind}" == "amneziawg" &&
        -n "${prev_awg_json}" && -r "${prev_awg_json}" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (amneziawg)" \
            _apply_outer_wg_link "${GCM_IF_INET}" amneziawg "${MARK_INET}" \
            "${cfg_dir}/wg_inet.key" "${psk_file}" "${key}" "${ep}" "${port}" \
            "${allowed}" "${prev_awg_json}"
    elif [[ "${prev_kind}" == "amneziawg" &&
        -n "${prev_awg_conf}" && -r "${prev_awg_conf}" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (awg setconf)" \
            _run_wg_kind amneziawg setconf "${GCM_IF_INET}" "${prev_awg_conf}"
    elif [[ "${prev_kind}" == "wireguard" ]]; then
        gcm_run_rollback_step "restore ${GCM_IF_INET} (wireguard)" \
            _apply_outer_wg_link "${GCM_IF_INET}" wireguard "${MARK_INET}" \
            "${cfg_dir}/wg_inet.key" "${psk_file}" "${key}" "${ep}" "${port}" \
            "${allowed}" ""
    else
        log_error "Cannot restore ws-inet (amneziawg):" \
            "no saved preset or showconf."
    fi
    gcm_run_rollback_step "flush IPv4 addresses on ${GCM_IF_INET}" \
        _run_ip -4 addr flush dev "${GCM_IF_INET}"
    gcm_run_rollback_step "flush IPv6 addresses on ${GCM_IF_INET}" \
        _run_ip -6 addr flush dev "${GCM_IF_INET}" scope global
    if [[ -n "${v4}" ]]; then
        gcm_run_rollback_step "restore IPv4 address on ${GCM_IF_INET}" \
            _run_ip -4 addr add "${v4}" dev "${GCM_IF_INET}"
    fi
    if [[ -n "${v6}" ]]; then
        gcm_run_rollback_step "restore IPv6 address on ${GCM_IF_INET}" \
            _run_ip -6 addr add "${v6}" dev "${GCM_IF_INET}"
    fi
    gcm_run_rollback_step "bring up ${GCM_IF_INET}" \
        _run_ip link set "${GCM_IF_INET}" mtu "${mtu}" up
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
                "${_GCM_RECOVER_CTX[prev_dns]:-10.255.255.1}" \
                "${_GCM_RECOVER_CTX[has_v6]:-0}" "${rec_peers}"
        else
            if declare -F _teardown_system_impl >/dev/null 2>&1; then
                gcm_run_rollback_step "teardown failed init state" \
                    _teardown_system_impl
            fi
            if ((${GCM_DRY_RUN:-0} == 0)) && command -v systemctl >/dev/null \
                2>&1 && systemctl is-active --quiet \
                gcm-boot-killswitch.service 2>/dev/null; then
                gcm_run_rollback_step "re-arm boot kill-switch" \
                    fw_apply_boot_lock
            fi
        fi
    fi
    fw_flush_api_ips 2>/dev/null || true
    if ((${_GCM_RECOVER_CTX[set_resolve]:-0} == 1)); then
        unset WS_CURL_RESOLVE
    fi
    _recover_reset_ctx
}

_recover_begin() {
    local -n out_api_ips="$1"
    local state_dir="$2"
    local ws_inet_v4="${3:-}" ws_inet_v6="${4:-}" wg_p2p_v4="${5:-}"
    local prev_dns="${6:-10.255.255.1}"
    local has_wgp2p="${7:-0}"
    local prev_awg_dir="${8:-}"
    local prev_ep="${9:-}" prev_port="${10:-}" prev_key="${11:-}"
    local prev_mtu="${12:-}" prev_psk="${13:-}"
    local host api_port
    IFS='|' read -r host api_port < <(_api_host_and_port)

    _recover_reset_ctx
    _GCM_RECOVER_CTX[prev_v4]="${ws_inet_v4}"
    _GCM_RECOVER_CTX[prev_v6]="${ws_inet_v6}"
    _GCM_RECOVER_CTX[prev_wgp2p]="${wg_p2p_v4}"
    _GCM_RECOVER_CTX[api_port]="${api_port}"
    _GCM_RECOVER_CTX[has_wgp2p]="${has_wgp2p}"
    _GCM_RECOVER_CTX[has_v6]=0
    [[ -n "${ws_inet_v6}" ]] && _GCM_RECOVER_CTX[has_v6]=1
    _GCM_RECOVER_CTX[prev_dns]="${prev_dns}"
    _GCM_RECOVER_CTX[prev_ep]="${prev_ep}"
    _GCM_RECOVER_CTX[prev_port]="${prev_port}"
    _GCM_RECOVER_CTX[prev_key]="${prev_key}"
    _GCM_RECOVER_CTX[prev_mtu]="${prev_mtu}"
    _GCM_RECOVER_CTX[prev_psk]="${prev_psk}"
    _GCM_RECOVER_CTX[prev_kind]="$(_wg_link_kind "${GCM_IF_INET}")"
    if [[ "${_GCM_RECOVER_CTX[prev_kind]}" == "amneziawg" &&
        -n "${prev_awg_dir}" ]]; then
        if [[ -r "${state_dir}/awg_active.json" ]]; then
            copy_file "${state_dir}/awg_active.json" \
                "${prev_awg_dir}/prev_awg.json"
            set_permissions 0600 "${prev_awg_dir}/prev_awg.json"
            _GCM_RECOVER_CTX[prev_awg_json]="${prev_awg_dir}/prev_awg.json"
        elif command -v awg >/dev/null 2>&1; then
            local awg_conf="${prev_awg_dir}/prev_awg.conf"
            if (
                umask 077
                awg showconf "${GCM_IF_INET}" >"${awg_conf}" 2>/dev/null
            ); then
                _GCM_RECOVER_CTX[prev_awg_conf]="${awg_conf}"
            fi
        fi
    fi
    _GCM_RECOVER_CTX[active]=1
    local rec_trap=""
    gcm_push_trap "_recover_cleanup" rec_trap
    _GCM_RECOVER_CTX[trap_handle]="${rec_trap}"

    out_api_ips=()
    mapfile -t out_api_ips < <(fw_cached_api_ips "${state_dir}")
    if ((${#out_api_ips[@]} == 0)); then
        if ! is_valid_ipv4 "${host}" && _run_nft list chain \
            "${GCM_NFT_TABLE}" dns_guard >/dev/null 2>&1; then
            fw_temp_allow_boot_dns
        fi
        mapfile -t out_api_ips < <(fw_resolve_api_ips "${state_dir}")
    fi
    ((${#out_api_ips[@]} > 0)) ||
        die "Unable to resolve Windscribe API endpoint (${host});" \
            "check DNS or cached tunnels.json."

    rules_suspend_catchall
    dns_revert "${GCM_IF_INET}"
    if [[ -z "${WS_CURL_RESOLVE:-}" ]] && ! is_valid_ipv4 "${host}"; then
        local ips_csv=""
        printf -v ips_csv '%s,' "${out_api_ips[@]}"
        export WS_CURL_RESOLVE="${host}:${api_port}:${ips_csv%,}"
        _GCM_RECOVER_CTX[set_resolve]=1
    fi
    fw_apply_ruleset "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${out_api_ips[@]}"
}

_recover_end() {
    local trap_h="${_GCM_RECOVER_CTX[trap_handle]:-}"
    _GCM_RECOVER_CTX[active]=0
    _recover_cleanup
    if [[ -n "${trap_h}" ]]; then
        gcm_disarm_trap "${trap_h}"
    fi
}
