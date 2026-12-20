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

_GCM_RECOVER_SET_RESOLVE=0
_GCM_RECOVER_ACTIVE=0
_GCM_RECOVER_PREV_V4=""
_GCM_RECOVER_PREV_V6=""
_GCM_RECOVER_PREV_WGP2P=""
_GCM_RECOVER_API_PORT=443
_GCM_RECOVER_HAS_WSP2P=0
_GCM_RECOVER_HAS_WGP2P=0
_GCM_RECOVER_HAS_V6=0
_GCM_RECOVER_PREV_DNS="10.255.255.1"
_GCM_RECOVER_PREV_EP=""
_GCM_RECOVER_PREV_PORT=""
_GCM_RECOVER_PREV_KEY=""
_GCM_RECOVER_PREV_MTU=""
_GCM_RECOVER_PREV_PSK=""
_GCM_RECOVER_PREV_KIND=""
_GCM_RECOVER_PREV_AWG_JSON=""
_GCM_RECOVER_PREV_AWG_CONF=""

_recover_reset_prev_state() {
    _GCM_RECOVER_PREV_EP=""
    _GCM_RECOVER_PREV_PORT=""
    _GCM_RECOVER_PREV_KEY=""
    _GCM_RECOVER_PREV_MTU=""
    _GCM_RECOVER_PREV_PSK=""
    _GCM_RECOVER_PREV_KIND=""
    _GCM_RECOVER_PREV_AWG_JSON=""
    _GCM_RECOVER_PREV_AWG_CONF=""
}

_recover_capture_prev_ws_inet() {
    local cfg_dir="${1:?missing cfg dir}"
    local prev_json="${2:-}"
    _recover_reset_prev_state
    if [[ -r "${cfg_dir}/wg_inet.psk" ]]; then
        IFS= read -r _GCM_RECOVER_PREV_PSK <"${cfg_dir}/wg_inet.psk" || true
    fi
    if [[ -n "${prev_json}" ]]; then
        _GCM_RECOVER_PREV_EP="$(
            jq -r '.ws_inet.endpoint_ip // empty' <<<"${prev_json}"
        )"
        _GCM_RECOVER_PREV_PORT="$(
            jq -r '.ws_inet.port // empty' <<<"${prev_json}"
        )"
        _GCM_RECOVER_PREV_KEY="$(
            jq -r '.ws_inet.wg_pubkey // empty' <<<"${prev_json}"
        )"
        _GCM_RECOVER_PREV_MTU="$(
            jq -r '.ws_inet.mtu // empty' <<<"${prev_json}"
        )"
    fi
}

_recover_restore_ws_inet() {
    local cfg_dir="${GCM_CONFIG_DIR}"
    local key="${_GCM_RECOVER_PREV_KEY}"
    local ep="${_GCM_RECOVER_PREV_EP}"
    local port="${_GCM_RECOVER_PREV_PORT}"
    local v4="${_GCM_RECOVER_PREV_V4}"
    local v6="${_GCM_RECOVER_PREV_V6}"
    local mtu="${_GCM_RECOVER_PREV_MTU:-1420}"
    local psk="${_GCM_RECOVER_PREV_PSK}"
    local prev_kind="${_GCM_RECOVER_PREV_KIND:-wireguard}"
    local psk_file="${cfg_dir}/wg_inet.psk"

    [[ -n "${key}" && -n "${ep}" && -n "${port}" ]] || return 0
    if [[ -n "${psk}" ]]; then
        write_file_atomic "${psk_file}" "0600" "${psk}"$'\n'
    fi
    [[ -r "${cfg_dir}/wg_inet.key" && -r "${psk_file}" ]] || return 0
    local allowed="0.0.0.0/0"
    [[ -n "${v6}" ]] && allowed="0.0.0.0/0, ::/0"
    if _wg_link_exists "${GCM_IF_INET}"; then
        local live_kind
        live_kind="$(_wg_link_kind "${GCM_IF_INET}")"
        if [[ "${live_kind}" != "${prev_kind}" ]]; then
            _run_ip link del "${GCM_IF_INET}" 2>/dev/null || true
            _run_ip link add "${GCM_IF_INET}" type "${prev_kind}" \
                2>/dev/null || true
        elif [[ "${prev_kind}" == "wireguard" ]]; then
            local _old_p
            while IFS= read -r _old_p; do
                [[ -n "${_old_p}" && "${_old_p}" != "${key}" ]] &&
                    _run_wg set "${GCM_IF_INET}" peer "${_old_p}" \
                        remove || true
            done < <(_run_wg show "${GCM_IF_INET}" peers 2>/dev/null || true)
        fi
    else
        _run_ip link add "${GCM_IF_INET}" type "${prev_kind}" \
            2>/dev/null || true
    fi
    if [[ "${prev_kind}" == "amneziawg" &&
        -n "${_GCM_RECOVER_PREV_AWG_JSON}" &&
        -r "${_GCM_RECOVER_PREV_AWG_JSON}" ]]; then
        _apply_outer_wg_link "${GCM_IF_INET}" amneziawg "${MARK_INET}" \
            "${cfg_dir}/wg_inet.key" "${psk_file}" "${key}" "${ep}" "${port}" \
            "${allowed}" "${_GCM_RECOVER_PREV_AWG_JSON}" 2>/dev/null || true
    elif [[ "${prev_kind}" == "amneziawg" &&
        -n "${_GCM_RECOVER_PREV_AWG_CONF}" &&
        -r "${_GCM_RECOVER_PREV_AWG_CONF}" ]]; then
        _run_wg_kind amneziawg setconf "${GCM_IF_INET}" \
            "${_GCM_RECOVER_PREV_AWG_CONF}" 2>/dev/null || true
    elif [[ "${prev_kind}" == "wireguard" ]]; then
        _apply_outer_wg_link "${GCM_IF_INET}" wireguard "${MARK_INET}" \
            "${cfg_dir}/wg_inet.key" "${psk_file}" "${key}" "${ep}" "${port}" \
            "${allowed}" "" 2>/dev/null || true
    else
        log_error "Cannot restore ws-inet (amneziawg):" \
            "no saved preset or showconf."
    fi
    _run_ip -4 addr flush dev "${GCM_IF_INET}" 2>/dev/null || true
    _run_ip -6 addr flush dev "${GCM_IF_INET}" scope global \
        2>/dev/null || true
    [[ -n "${v4}" ]] &&
        _run_ip -4 addr add "${v4}" dev "${GCM_IF_INET}" 2>/dev/null || true
    [[ -n "${v6}" ]] &&
        _run_ip -6 addr add "${v6}" dev "${GCM_IF_INET}" 2>/dev/null || true
    _run_ip link set "${GCM_IF_INET}" mtu "${mtu}" up 2>/dev/null || true
}

_recover_cleanup() {
    if ((${_GCM_RECOVER_ACTIVE:-0} == 1)); then
        _GCM_RECOVER_ACTIVE=0
        if [[ -n "${_GCM_RECOVER_PREV_V4}" ]]; then
            _recover_restore_ws_inet
            local -a cached_api=()
            mapfile -t cached_api < <(
                fw_cached_api_ips "${GCM_STATE_DIR}"
            )
            fw_apply_ruleset "${_GCM_RECOVER_PREV_V4}" \
                "${_GCM_RECOVER_PREV_V6}" "${_GCM_RECOVER_PREV_WGP2P}" \
                "${_GCM_RECOVER_API_PORT}" "${cached_api[@]}" \
                2>/dev/null || true
            rules_install "${_GCM_RECOVER_HAS_WSP2P}" \
                "${_GCM_RECOVER_HAS_WGP2P}" "${_GCM_RECOVER_HAS_V6}" \
                2>/dev/null || true
            local rec_peers=""
            rec_peers="$(find_peers_json || true)"
            dns_apply "${GCM_IF_INET}" "${_GCM_RECOVER_PREV_DNS}" \
                "${_GCM_RECOVER_HAS_V6}" "${rec_peers}" 2>/dev/null || true
        else
            if declare -F _teardown_system_impl >/dev/null 2>&1; then
                _teardown_system_impl || true
            fi
            if ((${GCM_DRY_RUN:-0} == 0)) && command -v systemctl >/dev/null \
                2>&1 && systemctl is-active --quiet \
                gcm-boot-killswitch.service 2>/dev/null; then
                fw_apply_boot_lock 2>/dev/null || true
            fi
        fi
    fi
    fw_flush_api_ips 2>/dev/null || true
    if ((${_GCM_RECOVER_SET_RESOLVE:-0} == 1)); then
        unset WS_CURL_RESOLVE
        _GCM_RECOVER_SET_RESOLVE=0
    fi
}

_recover_begin() {
    local -n out_api_ips="$1"
    local state_dir="$2"
    local ws_inet_v4="${3:-}" ws_inet_v6="${4:-}" wg_p2p_v4="${5:-}"
    local prev_dns="${6:-10.255.255.1}"
    local has_wsp2p="${7:-0}" has_wgp2p="${8:-0}"
    local prev_awg_dir="${9:-}"
    local host api_port
    IFS='|' read -r host api_port < <(_api_host_and_port)

    _GCM_RECOVER_PREV_V4="${ws_inet_v4}"
    _GCM_RECOVER_PREV_V6="${ws_inet_v6}"
    _GCM_RECOVER_PREV_WGP2P="${wg_p2p_v4}"
    _GCM_RECOVER_API_PORT="${api_port}"
    _GCM_RECOVER_HAS_WSP2P="${has_wsp2p}"
    _GCM_RECOVER_HAS_WGP2P="${has_wgp2p}"
    _GCM_RECOVER_HAS_V6=0
    [[ -n "${ws_inet_v6}" ]] && _GCM_RECOVER_HAS_V6=1
    _GCM_RECOVER_PREV_DNS="${prev_dns}"
    _GCM_RECOVER_PREV_KIND="$(_wg_link_kind "${GCM_IF_INET}")"
    _GCM_RECOVER_PREV_AWG_JSON=""
    _GCM_RECOVER_PREV_AWG_CONF=""
    if [[ "${_GCM_RECOVER_PREV_KIND}" == "amneziawg" &&
        -n "${prev_awg_dir}" ]]; then
        if [[ -r "${state_dir}/awg_active.json" ]]; then
            copy_file "${state_dir}/awg_active.json" \
                "${prev_awg_dir}/prev_awg.json"
            set_permissions 0600 "${prev_awg_dir}/prev_awg.json"
            _GCM_RECOVER_PREV_AWG_JSON="${prev_awg_dir}/prev_awg.json"
        elif command -v awg >/dev/null 2>&1; then
            (
                umask 077
                awg showconf "${GCM_IF_INET}" \
                    >"${prev_awg_dir}/prev_awg.conf" 2>/dev/null
            ) && _GCM_RECOVER_PREV_AWG_CONF="${prev_awg_dir}/prev_awg.conf" ||
                true
        fi
    fi
    _GCM_RECOVER_ACTIVE=1
    gcm_push_trap "_recover_cleanup"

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
        _GCM_RECOVER_SET_RESOLVE=1
    fi
    fw_apply_ruleset "${ws_inet_v4}" "${ws_inet_v6}" "${wg_p2p_v4}" \
        "${api_port}" "${out_api_ips[@]}"
}

_recover_end() {
    _GCM_RECOVER_ACTIVE=0
    _recover_cleanup
    gcm_pop_trap
}
