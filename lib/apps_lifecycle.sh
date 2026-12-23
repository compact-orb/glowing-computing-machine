# shellcheck shell=bash
# Per-app auth, namespace provisioning, teardown, and rollback cleanup.

[[ -n "${_GCM_APPS_LIFECYCLE_LOADED:-}" ]] && return 0
readonly _GCM_APPS_LIFECYCLE_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="${BASH_SOURCE[0]}"
    if [[ "${_gcm_self}" == /*/* && ! -L "${_gcm_self}" &&
        "${_gcm_self}" != */../* && "${_gcm_self}" != */.. &&
        "${_gcm_self}" != */./* && "${_gcm_self}" != */. &&
        ! -L "${_gcm_self%/*}" ]]; then
        GCM_LIB_DIR="${_gcm_self%/*}"
    else
        _gcm_self="$(realpath "${_gcm_self}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
    fi
    unset _gcm_self
fi
if [[ -z "${_GCM_WS_PROVISION_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_provision.sh
    source "${GCM_LIB_DIR}/ws_provision.sh"
fi
if [[ -z "${_GCM_APPS_NFT_LOADED:-}" ]]; then
    # shellcheck source=../lib/apps_nft.sh
    source "${GCM_LIB_DIR}/apps_nft.sh"
fi

_app_login() {
    local name="${1:-}" force_init=0 username=""
    shift || true
    if [[ "${name}" == -h || "${name}" == --help || "${name}" == help ]]; then
        printf '%s %s\n' \
            'Usage: gcm app login <name>' \
            '[-f|--force-init] [-u|--username <user>]'
        return 0
    fi
    _app_validate_name "${name}"
    cli_reset
    cli_set_help "Usage: gcm app login <name> [options]"
    cli_define_flag "force_init" "-f|--force-init" \
        "Force replacement of existing Windscribe WireGuard slot" 0
    cli_define_option "username" "-u|--username" \
        "Windscribe account username" 0 ""
    cli_parse "$@"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq nsenter openssl base64 wg
    local app_dir="${GCM_CONFIG_DIR:-/etc/gcm}/apps.d/${name}"
    local app_state="${GCM_STATE_DIR:-/var/lib/gcm}/apps/${name}"
    if ((${GCM_DRY_RUN:-0} == 0)); then
        create_directory "${app_dir}" "${app_state}"
        set_permissions 0700 "${app_dir}" "${app_state}"
    fi
    local app_lock="${GCM_APPS_RUN_DIR}/${name}.lock" apps_lock=""
    gcm_apps_lock_path apps_lock
    ws_login_interactive "${app_dir}" "${app_state}" "${username}" \
        "${force_init}" "${app_lock}" "${apps_lock}"
}

_app_logout_impl() {
    local name="$1" purge_keys="$2" tok_out="${3:-}"
    if [[ -e "${GCM_APPS_RUN_DIR}/${name}.json" ]] ||
        [[ -e "${GCM_APPS_RUN_DIR}/${name}.pending" ]] ||
        _ns_exists "ns_app_${name}"; then
        die "App '${name}' is still active; run 'gcm app down ${name}' first."
    fi
    local captured_tok=""
    _ws_logout_local_cleanup "${GCM_CONFIG_DIR:-/etc/gcm}/apps.d/${name}" \
        "${purge_keys}" captured_tok
    if [[ -n "${tok_out}" ]]; then
        printf -v "${tok_out}" '%s' "${captured_tok}"
    fi
}

_app_logout_locked() {
    local name="$1" purge_keys="$2" tok_out="${3:-}"
    _app_reclaim_stale_pending "${name}"
    _app_logout_impl "${name}" "${purge_keys}" "${tok_out}"
}

_app_logout() {
    local name="${1:-}" purge_keys=0
    shift || true
    if [[ "${name}" == -h || "${name}" == --help || "${name}" == help ]]; then
        printf 'Usage: gcm app logout <name> [-p|--purge-keys]\n'
        return 0
    fi
    _app_validate_name "${name}"
    cli_reset
    cli_set_help "Usage: gcm app logout <name> [options]"
    cli_define_flag "purge_keys" "-p|--purge-keys" \
        "Remove app WireGuard keys in addition to auth.env" 0
    cli_parse "$@"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would logout app '${name}'" \
            "(purge_keys=${purge_keys})."
        return 0
    fi
    require_commands curl jq nsenter
    local app_dir="${GCM_CONFIG_DIR:-/etc/gcm}/apps.d/${name}"
    local app_lock="${GCM_APPS_RUN_DIR}/${name}.lock"
    local session_hash="" rec_lock="" apps_lock=""
    gcm_reconcile_lock_path rec_lock
    gcm_apps_lock_path apps_lock
    # Clear local credentials under per-app and global locks first so locks
    # are never held across Windscribe HTTPS revocation I/O.
    with_flock "${app_lock}" \
        with_flock "${rec_lock}" \
        with_flock "${GCM_STATE_DIR:-/var/lib/gcm}/state.lock" \
        with_flock "${apps_lock}" \
        _app_logout_locked "${name}" "${purge_keys}" session_hash
    _ws_logout_revoke_remote "${session_hash}"
    log_info "Windscribe session cleared from ${app_dir}."
}

declare -gA _GCM_APP_UP_CTX=()
_app_up_reset_ctx() {
    _GCM_APP_UP_CTX=([cfg_dir]="" [committed]=0 [name]="" [ns]=""
        [pending]="" [restart]=0 [slot]="" [token]="")
}
_app_up_reset_ctx

_app_pending_token_matches() {
    local pending_file="${1:-}" expected_token="${2:-}"
    [[ -n "${pending_file}" && -n "${expected_token}" &&
        -r "${pending_file}" ]] || return 1
    local cur_token=""
    cur_token="$(jq -r '.token // empty' "${pending_file}" 2>/dev/null || true)"
    [[ -n "${cur_token}" && "${cur_token}" == "${expected_token}" ]]
}

_app_teardown_ns() {
    local name="${1:-}" ns="${2:-}" vp_if="${3:-}"
    local tmp_if="${4:-}" pending="${5:-}" keep_json="${6:-0}"
    [[ -n "${tmp_if}" ]] && _run_ip link del "${tmp_if}" 2>/dev/null || true
    [[ -n "${vp_if}" ]] && _run_ip link del "${vp_if}" 2>/dev/null || true
    [[ -n "${ns}" ]] && _run_ip netns del "${ns}" 2>/dev/null || true
    ((keep_json == 0)) && [[ -n "${name}" && -n "${ns}" ]] &&
        force_remove "${GCM_APPS_RUN_DIR}/${name}.json"
    [[ -n "${name}" ]] && force_remove "${GCM_APPS_RUN_DIR}/${name}.resolv.conf"
    [[ -n "${ns}" ]] && force_remove "${GCM_NETNS_ETC_DIR:-/etc/netns}/${ns}"
    if [[ -n "${pending}" ]]; then
        local apps_lock=""
        gcm_apps_lock_path apps_lock
        with_flock "${apps_lock}" force_remove "${pending}" || true
    fi
}

_app_reclaim_stale_pending() {
    local name="$1" fallback_slot="${2:-}"
    local app_lock="${GCM_APPS_RUN_DIR}/${name}.lock" apps_lock=""
    gcm_apps_lock_path apps_lock
    if ! gcm_lock_is_held "${app_lock}" ||
        ! gcm_lock_is_held "${apps_lock}"; then
        die "Internal error: _app_reclaim_stale_pending requires" \
            "${app_lock} and ${apps_lock}."
    fi
    local pending_file="${GCM_APPS_RUN_DIR}/${name}.pending"
    [[ -e "${pending_file}" ]] || return 0
    local st_file="${GCM_APPS_RUN_DIR}/${name}.json"
    local ns="ns_app_${name}" vp_if="" tmp_if=""
    [[ -r "${pending_file}" ]] &&
        vp_if="$(jq -r '.vp_if // empty' "${pending_file}" 2>/dev/null || true)"
    [[ -z "${vp_if}" && -r "${st_file}" ]] &&
        vp_if="$(jq -r '.vp_if // empty' "${st_file}" 2>/dev/null || true)"
    [[ -z "${vp_if}" && -n "${fallback_slot}" ]] &&
        vp_if="${GCM_APP_IF_PREFIX}${fallback_slot}"
    [[ "${vp_if}" == "${GCM_APP_IF_PREFIX}"* ]] &&
        tmp_if="app_tmp_${vp_if#"${GCM_APP_IF_PREFIX}"}"
    if [[ -e "${st_file}" ]]; then
        log_warn "Reclaiming stale pending marker for active app '${name}'."
        [[ -n "${tmp_if}" ]] && _run_ip link del "${tmp_if}" 2>/dev/null || true
        force_remove "${pending_file}"
        return 0
    fi
    log_warn "Reclaiming stale pending marker and residual state for" \
        "app '${name}'."
    _app_teardown_ns "${name}" "${ns}" "${vp_if}" "${tmp_if}" "" 1
    force_remove "${pending_file}"
}

_app_up_cleanup_restart() {
    local name="$1" ns="$2" slot="$3" vp_if="$4" pending="$5" cfg_dir="$6"
    local token="$7" owns_pending=0
    if _app_pending_token_matches "${pending}" "${token}"; then
        owns_pending=1
    fi
    if ((owns_pending == 0)); then
        # When both .json and .pending are gone, a racing `gcm app down`
        # cleared them rather than a newer `gcm app up` taking over .pending,
        # so still tear down any residual namespace and links.
        if [[ -n "${name}" && ! -e "${GCM_APPS_RUN_DIR}/${name}.json" &&
            (-z "${pending}" || ! -e "${pending}") ]]; then
            local tmp_if=""
            [[ -n "${slot}" ]] && tmp_if="app_tmp_${slot}"
            _app_teardown_ns "${name}" "${ns}" "${vp_if}" "${tmp_if}" "" 1
            [[ -n "${cfg_dir}" ]] && _app_sync_root_nft "${cfg_dir}" || true
        fi
        return 0
    fi
    [[ -n "${slot}" ]] && _run_ip link del "app_tmp_${slot}" 2>/dev/null || true
    if [[ -n "${name}" && -r "${GCM_APPS_RUN_DIR}/${name}.json" ]]; then
        [[ -n "${ns}" ]] && _ns_ip "${ns}" link del ws-pf 2>/dev/null || true
        [[ -n "${pending}" ]] && force_remove "${pending}"
        return 0
    fi
    _app_teardown_ns "${name}" "${ns}" "${vp_if}" "" "" 1
    [[ -n "${pending}" ]] && force_remove "${pending}"
    [[ -n "${cfg_dir}" ]] && _app_sync_root_nft "${cfg_dir}" || true
}

_app_up_cleanup_initial() {
    local name="$1" ns="$2" slot="$3" vp_if="$4" pending="$5" cfg_dir="$6"
    local token="$7" removed=0 owns_pending=0
    if [[ -n "${token}" ]]; then
        _app_pending_token_matches "${pending}" "${token}" && owns_pending=1
    elif [[ -n "${pending}" && -r "${pending}" ]]; then
        # Treat a tokenless .pending file as owned by this invocation so
        # legacy or untagged markers are still cleaned up on failure.
        local cur_tok=""
        cur_tok="$(jq -r '.token // empty' "${pending}" 2>/dev/null || true)"
        [[ -z "${cur_tok}" ]] && owns_pending=1
    fi
    if ((owns_pending == 0)); then
        # If both .json and .pending are absent, a racing `gcm app down`
        # removed them rather than a newer `gcm app up` taking over .pending,
        # so tear down any residual namespace and links we already created.
        if [[ -n "${name}" && ! -e "${GCM_APPS_RUN_DIR}/${name}.json" &&
            (-z "${pending}" || ! -e "${pending}") ]]; then
            local tmp_if=""
            [[ -n "${slot}" ]] && tmp_if="app_tmp_${slot}"
            _app_teardown_ns "${name}" "${ns}" "${vp_if}" "${tmp_if}" "" 1
            [[ -n "${cfg_dir}" ]] && _app_sync_root_nft "${cfg_dir}" || true
        fi
        return 0
    fi
    local tmp_if=""
    [[ -n "${slot}" ]] && tmp_if="app_tmp_${slot}"
    _app_teardown_ns "${name}" "${ns}" "${vp_if}" "${tmp_if}" "" 1
    if [[ -n "${ns}" && -n "${name}" &&
        -e "${GCM_APPS_RUN_DIR}/${name}.json" ]]; then
        removed=1
        force_remove "${GCM_APPS_RUN_DIR}/${name}.json"
    fi
    [[ -n "${pending}" ]] && force_remove "${pending}"
    ((removed == 1)) && [[ -n "${cfg_dir}" ]] &&
        _app_sync_root_nft "${cfg_dir}" || true
}

_app_up_cleanup() {
    if ((${_GCM_APP_UP_CTX[committed]:-0} == 0)); then
        local -n _auc=_GCM_APP_UP_CTX
        local slot="${_auc[slot]:-}" ns="${_auc[ns]:-}" name="${_auc[name]:-}"
        local pending="${_auc[pending]:-}" cfg="${_auc[cfg_dir]:-}"
        local token="${_auc[token]:-}" vp_if="" lock=""
        gcm_apps_lock_path lock
        if [[ -n "${slot}" ]]; then
            vp_if="${GCM_APP_IF_PREFIX}${slot}"
        fi
        if [[ -n "${pending}" || (-n "${ns}" && -n "${name}") ]]; then
            if ((${_auc[restart]:-0} == 1)); then
                with_flock "${lock}" _app_up_cleanup_restart \
                    "${name}" "${ns}" "${slot}" "${vp_if}" "${pending}" \
                    "${cfg}" "${token}" || true
            else
                with_flock "${lock}" _app_up_cleanup_initial \
                    "${name}" "${ns}" "${slot}" "${vp_if}" "${pending}" \
                    "${cfg}" "${token}" || true
            fi
        fi
    fi
    _app_up_reset_ctx
}

_app_up_finish_traps() {
    gcm_cleanup_tmp "$1" "$2"
    gcm_disarm_trap "$3"
    _app_up_reset_ctx
}

_app_up_reserve() {
    local cfg_dir="$1" name="$2" ns="$3" slot="$4" vp_if="$5"
    local ports_csv="$6" pending_file="$7" is_restart="$8" out_aborted="$9"
    local token="${10:?missing pending token}"
    local app_dir="${11:?missing app dir}"
    local expected_hash="${12:?missing session hash}"
    local expected_pub="${13:?missing wg pubkey}"
    if ((is_restart == 1)) &&
        [[ ! -r "${GCM_APPS_RUN_DIR}/${name}.json" ]]; then
        printf -v "${out_aborted}" '1'
        return 0
    fi
    local -A cur_auth=()
    config_load_auth "${app_dir}" cur_auth
    local cur_pub=""
    if [[ -r "${app_dir}/wg_inet.pub" ]]; then
        cur_pub="$(<"${app_dir}/wg_inet.pub")"
    fi
    if [[ -z "${cur_auth["SESSION_AUTH_HASH"]:-}" ||
        "${cur_auth["SESSION_AUTH_HASH"]}" != "${expected_hash}" ||
        ! -r "${app_dir}/wg_inet.key" ||
        -z "${cur_pub}" || "${cur_pub}" != "${expected_pub}" ]]; then
        die "App '${name}' credentials changed or removed during startup;" \
            "retry 'gcm app up ${name}'."
    fi
    _app_check_unique_slot "${cfg_dir}" "${name}" "${slot}" "${ports_csv}"
    create_directory "${GCM_APPS_RUN_DIR}"
    local pending_json
    pending_json="$(jq --null-input --arg name "${name}" \
        --arg vp_if "${vp_if}" --arg ports "${ports_csv}" \
        --arg token "${token}" \
        '{name: $name, vp_if: $vp_if, ports: $ports, token: $token}')"
    write_file_atomic "${pending_file}" "0644" "${pending_json}"$'\n'
    _GCM_APP_UP_CTX=([cfg_dir]="${cfg_dir}" [committed]=0 [name]="${name}"
        [ns]="${ns}" [pending]="${pending_file}" [restart]="${is_restart}"
        [slot]="${slot}" [token]="${token}")
}

_app_up_configure_net() {
    local -n _an="${1:?missing net config map}" _ap="${2:?missing prov map}"
    local ns="${_an[ns]}" slot="${_an[slot]}" vp_if="${_an[vp_if]}"
    local allow_p2p="${_an[allow_p2p]}" proto="${_an[proto]}"
    local app_dir="${_an[app_dir]}" host_ip="${_an[host_ip]}" vp_mtu=""
    local ns_run="${GCM_NETNS_RUN_DIR:-/run/netns}"
    local ns_etc="${GCM_NETNS_ETC_DIR:-/etc/netns}"
    [[ -r "${app_dir}/wg_inet.key" ]] ||
        die "App '${_an["name"]}' missing WireGuard key" \
            "${app_dir}/wg_inet.key."
    write_file_atomic "${app_dir}/wg_inet.psk" "0600" "${_ap[psk]}"$'\n'
    create_directory "${ns_run}" "${GCM_APPS_RUN_DIR}" "${ns_etc}/${ns}"
    if ! _ns_exists "${ns}"; then
        force_remove "${ns_run}/${ns}"
        _run_ip netns add "${ns}"
    fi
    _ns_ip "${ns}" link set lo up
    _ns_ip "${ns}" link del ws-pf 2>/dev/null || true
    _run_ip link del "app_tmp_${slot}" 2>/dev/null || true
    _run_ip link add "app_tmp_${slot}" type "${proto}"
    _apply_outer_wg_link "app_tmp_${slot}" "${proto}" "${_an[app_mark]}" \
        "${app_dir}/wg_inet.key" "${app_dir}/wg_inet.psk" "${_ap[peer_key]}" \
        "${_ap[ep_ip]}" "${_ap[ep_port]}" "0.0.0.0/0" "${_an[awg_json]}"
    _run_ip link set "app_tmp_${slot}" netns "${ns}" name ws-pf
    _ns_ip "${ns}" addr add "${_ap[ip_v4]}" dev ws-pf
    _ns_ip "${ns}" link set ws-pf mtu "${_ap[outer_mtu]}" up
    _ns_ip "${ns}" route replace default dev ws-pf
    # Fail-closed fallback: drop traffic if ws-pf goes down or loses its route.
    _ns_ip "${ns}" route replace blackhole default metric 10000
    if _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
        _wg_get_iface_mtu "${GCM_IF_P2P}" "" vp_mtu
        ((allow_p2p == 1)) && _run_sysctl -w \
            "net.ipv4.conf.${GCM_IF_P2P}.forwarding=1" >/dev/null
    fi
    local -a vp_up_args=(up)
    [[ -n "${vp_mtu}" ]] && vp_up_args=(mtu "${vp_mtu}" up)
    _run_ip link del "${vp_if}" 2>/dev/null || true
    _run_ip link add "${vp_if}" type veth peer name vp-host netns "${ns}"
    _run_ip addr add "${host_ip}/30" dev "${vp_if}"
    _run_ip link set "${vp_if}" "${vp_up_args[@]}"
    _run_sysctl -w "net.ipv4.conf.${vp_if}.forwarding=1" >/dev/null
    # Allow host loopback (127.0.0.1) DNAT traffic to traverse vp_<slot>.
    _run_sysctl -w "net.ipv4.conf.${vp_if}.route_localnet=1" >/dev/null
    _ns_ip "${ns}" addr add "${_an[app_ip]}/30" dev vp-host
    _ns_ip "${ns}" link set vp-host "${vp_up_args[@]}"
    ((allow_p2p == 1)) && _ns_ip "${ns}" route replace "${P2P_SUBNET}" \
        via "${host_ip}" dev vp-host
    local resolv_body="nameserver ${_ap[dns]}"$'\n'
    write_file_atomic "${ns_etc}/${ns}/resolv.conf" "0644" "${resolv_body}"
    write_file_atomic "${GCM_APPS_RUN_DIR}/${_an[name]}.resolv.conf" \
        "0644" "${resolv_body}"
    _app_apply_ns_nft "${ns}" "${allow_p2p}" "${host_ip}" \
        "${_an[ports_csv]}" "${_ap[ip_v4]}"
    wg_wait_handshake_or_die ws-pf "${HANDSHAKE_WAIT_SEC}" "${ns}" \
        "${_ap[peer_key]}" "${proto}" "ws-pf handshake for app '${_an[name]}'"
}

_app_up_commit() {
    local cfg_dir="$1" name="$2" ns="$3" slot="$4" vp_if="$5"
    local pending_file="$6" state_json="$7" is_restart="$8"
    local token="$9" out_aborted="${10}"
    local owns_pending=0
    if _app_pending_token_matches "${pending_file}" "${token}"; then
        owns_pending=1
    fi
    # Abort if `gcm app down` removed the pending marker (or state file during
    # restart) while apps.lock was released, so startup/restart does not revive
    # a stopped app.
    local should_abort=0
    if ((owns_pending == 0)); then
        should_abort=1
    elif ((is_restart == 1)) &&
        [[ ! -r "${GCM_APPS_RUN_DIR}/${name}.json" ]]; then
        should_abort=1
    fi
    if ((should_abort == 1)); then
        printf -v "${out_aborted}" '1'
        local rm_pending=""
        ((owns_pending == 1)) && rm_pending="${pending_file}"
        if [[ ! -r "${GCM_APPS_RUN_DIR}/${name}.json" &&
            (! -e "${pending_file}" || "${owns_pending}" -eq 1) ]]; then
            _app_teardown_ns "${name}" "${ns}" "${vp_if}" "app_tmp_${slot}" \
                "${rm_pending}" 1
        elif [[ -n "${rm_pending}" ]]; then
            force_remove "${rm_pending}"
        fi
    else
        write_file_atomic "${GCM_APPS_RUN_DIR}/${name}.json" "0644" \
            "${state_json}"$'\n'
        force_remove "${pending_file}"
    fi
    _GCM_APP_UP_CTX[pending]=""
    _GCM_APP_UP_CTX[token]=""
    _app_sync_root_nft "${cfg_dir}"
    _GCM_APP_UP_CTX[committed]=1
}

_app_up_locked() {
    local name="$1" is_restart="${2:-0}"
    require_commands curl jq openssl base64 wg ip nft nsenter sysctl
    local cfg_dir="${GCM_CONFIG_DIR:-/etc/gcm}"
    local app_dir="${cfg_dir}/apps.d/${name}"
    config_load "${cfg_dir}"
    local -A app_cfg=() app_auth=() prov=()
    config_load_app "${cfg_dir}/apps.d/${name}.conf" app_cfg
    local allow_p2p="${app_cfg[APP_ALLOW_P2P]}" slot="${app_cfg[APP_SLOT]}"
    local ports_csv="${app_cfg[APP_LOCAL_PORTS]}" apps_lock=""
    gcm_apps_lock_path apps_lock
    if ((${GCM_DRY_RUN:-0} == 0)) &&
        [[ -e "${GCM_APPS_RUN_DIR}/${name}.pending" ]]; then
        with_flock "${apps_lock}" _app_reclaim_stale_pending "${name}" "${slot}"
    fi
    _app_check_unique_slot "${cfg_dir}" "${name}" "${slot}" "${ports_csv}"
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would start ns_app_${name} (slot=${slot})"
        return 0
    fi
    config_load_auth "${app_dir}" app_auth
    [[ -n "${app_auth[SESSION_AUTH_HASH]}" && -r "${app_dir}/wg_inet.key" ]] ||
        die "App '${name}' not logged in; run 'gcm app login ${name}'."
    local ns="ns_app_${name}"
    local pending_file="${GCM_APPS_RUN_DIR}/${name}.pending"
    local app_trap="" tmp_dir tmp_trap="" proto="${WS_PROTOCOL:-wireguard}"
    local cfg_hash app_mark host_ip app_ip app_pub=""
    _app_up_reset_ctx
    gcm_push_trap "_app_up_cleanup" app_trap
    gcm_mktemp_dir tmp_dir tmp_trap
    cfg_hash="$(config_awg_fingerprint)"
    _app_fwmark "${slot}" app_mark
    _app_slot_ips "${slot}" host_ip app_ip
    app_pub="$(<"${app_dir}/wg_inet.pub")"
    local -A fetch_req=([awg_json]="" [device_id]="${app_auth[DEVICE_ID_INET]}"
        [init_out]="${tmp_dir}/init.json" [inv_dir]="${tmp_dir}/inv"
        [is_premium]="${app_auth[WS_IS_PREMIUM]}"
        [location]="${app_cfg[WS_LOCATION]}" [login_cmd]="gcm app login ${name}"
        [node_out]="${tmp_dir}/node.json" [pub_key]="${app_pub}" [require_p2p]=1
        [reuse_inv]=0 [session_hash]="${app_auth[SESSION_AUTH_HASH]}"
        [state_dir]="${GCM_STATE_DIR:-/var/lib/gcm}" [tmp_dir]="${tmp_dir}"
        [ws_port]="${app_cfg[WS_PORT]}")
    ws_provision_fetch_tunnel fetch_req
    ws_provision_parse_tunnel prov "${tmp_dir}/node.json" \
        "${tmp_dir}/init.json" "${app_pub}" "${app_mark}" \
        "${fetch_req[awg_json]}" 0 "ipv4" "app '${name}'"
    local vp_if="${GCM_APP_IF_PREFIX}${slot}" start_aborted=0 pending_token=""
    generate_uuid pending_token
    with_flock "${apps_lock}" _app_up_reserve "${cfg_dir}" "${name}" "${ns}" \
        "${slot}" "${vp_if}" "${ports_csv}" "${pending_file}" "${is_restart}" \
        start_aborted "${pending_token}" "${app_dir}" \
        "${app_auth["SESSION_AUTH_HASH"]}" "${app_pub}"
    if ((start_aborted == 1)); then
        _app_up_finish_traps "${tmp_dir}" "${tmp_trap}" "${app_trap}"
        log_info "App '${name}' stopped during restart; aborting restart."
        return 0
    fi
    # shellcheck disable=SC2034
    local -A net_cfg=([allow_p2p]="${allow_p2p}" [app_dir]="${app_dir}"
        [app_ip]="${app_ip}" [app_mark]="${app_mark}" [host_ip]="${host_ip}"
        [awg_json]="${fetch_req[awg_json]}" [name]="${name}" [ns]="${ns}"
        [ports_csv]="${ports_csv}" [proto]="${proto}" [slot]="${slot}"
        [vp_if]="${vp_if}")
    _app_up_configure_net net_cfg prov
    local state_json
    state_json="$(jq --null-input --arg name "${name}" --arg ns "${ns}" \
        --arg vp_if "${vp_if}" --arg host_ip "${host_ip}" \
        --arg app_ip "${app_ip}" --arg allow_p2p "${allow_p2p}" \
        --arg cfg_hash "${cfg_hash}" --arg ports "${ports_csv}" \
        --arg proto "${proto}" --arg ws_v4 "${prov[ip_v4]}" \
        --arg ep "${prov[ep_ip]}:${prov[ep_port]}" \
        --argjson awg_s4 "${prov[awg_s4]:-0}" \
        '{name:$name,ns:$ns,vp_if:$vp_if,host_ip:$host_ip,app_ip:$app_ip,
          allow_p2p:$allow_p2p,ports:$ports,ws_v4:$ws_v4,endpoint:$ep,
          protocol:$proto,awg_s4:$awg_s4,config_hash:$cfg_hash}')"
    with_flock "${apps_lock}" _app_up_commit "${cfg_dir}" "${name}" "${ns}" \
        "${slot}" "${vp_if}" "${pending_file}" "${state_json}" "${is_restart}" \
        "${pending_token}" start_aborted
    _app_up_finish_traps "${tmp_dir}" "${tmp_trap}" "${app_trap}"
    # Bail out if _app_up_commit saw `gcm app down` stop the app while
    # apps.lock was released, preventing startup/restart from reviving it.
    if ((start_aborted == 1)); then
        if ((is_restart == 1)); then
            log_info "App '${name}' stopped during restart; cleaned up."
        else
            log_info "App '${name}' stopped during startup; cleaned up."
        fi
        return 0
    fi
    log_info "Started app '${name}' (ns=${ns}, veth=${app_ip}," \
        "ws-pf=${prov[ip_v4]})."
}

_app_up() {
    local name="$1" is_restart="${2:-0}"
    _app_validate_name "${name}"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    local app_lock="${GCM_APPS_RUN_DIR}/${name}.lock"
    with_flock "${app_lock}" _app_up_locked "${name}" "${is_restart}"
}

_app_down() {
    local name="$1"
    _app_validate_name "${name}"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands ip nft
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would stop app namespace ns_app_${name}"
        return 0
    fi
    local ns="ns_app_${name}" st_file="${GCM_APPS_RUN_DIR}/${name}.json"
    local pending_file="${GCM_APPS_RUN_DIR}/${name}.pending"
    local vp_if="" tmp_if=""
    [[ -r "${st_file}" ]] &&
        vp_if="$(jq -r '.vp_if // empty' "${st_file}" 2>/dev/null || true)"
    [[ -z "${vp_if}" && -r "${pending_file}" ]] &&
        vp_if="$(jq -r '.vp_if // empty' "${pending_file}" 2>/dev/null || true)"
    [[ "${vp_if}" == vp_* ]] && tmp_if="app_tmp_${vp_if#vp_}"
    _app_teardown_ns "${name}" "${ns}" "${vp_if}" "${tmp_if}" \
        "${pending_file}"
    _app_sync_root_nft "${GCM_CONFIG_DIR:-/etc/gcm}"
    log_info "Stopped app namespace ns_app_${name}."
}
