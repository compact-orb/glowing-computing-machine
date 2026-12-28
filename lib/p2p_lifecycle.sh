# shellcheck shell=bash
# P2P enrollment, port rotation, endpoint refresh, and host teardown.

[[ -n "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]] && return 0
readonly _GCM_P2P_LIFECYCLE_LOADED=1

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
if [[ -z "${_GCM_P2P_PROTO_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_proto.sh
    source "${GCM_LIB_DIR}/p2p_proto.sh"
fi
if [[ -z "${_GCM_P2P_API_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_api.sh
    source "${GCM_LIB_DIR}/p2p_api.sh"
fi
if [[ -z "${_GCM_WS_AUTH_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_auth.sh
    source "${GCM_LIB_DIR}/ws_auth.sh"
fi
if [[ -z "${_GCM_ROUTING_FW_LOADED:-}" ]]; then
    # shellcheck source=../lib/routing_fw.sh
    source "${GCM_LIB_DIR}/routing_fw.sh"
fi
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
fi
if [[ -z "${_GCM_P2P_ENDPOINT_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_endpoint.sh
    source "${GCM_LIB_DIR}/p2p_endpoint.sh"
fi

_p2p_write_env() {
    local cfg_dir="${1:?missing config dir}"
    local content
    printf -v content '%s\n%s\n%s\n' \
        "CONTROL_URL=${CONTROL_URL}" \
        "P2P_ASSIGNED_IP=${P2P_ASSIGNED_IP}" \
        "P2P_DEVICE_ID=${P2P_DEVICE_ID}"
    write_file_atomic "${cfg_dir}/p2p.env" "0640" "${content}"
}

_p2p_sync_apps_root_nft() {
    gcm_is_android && return 0
    local cfg_dir="$1"
    local use_lock="${2:-0}"
    local apps_run_dir=""
    gcm_apps_run_dir_path apps_run_dir
    compgen -G "${apps_run_dir}/*.json" >/dev/null ||
        return 0
    if [[ -z "${_GCM_APPS_NFT_LOADED:-}" ]] &&
        ! declare -F app_sync_root_nft >/dev/null 2>&1; then
        # shellcheck source=../lib/apps_nft.sh
        source "${GCM_LIB_DIR}/apps_nft.sh"
    fi
    if ((use_lock == 1)); then
        local apps_lock=""
        gcm_apps_lock_path apps_lock
        with_flock "${apps_lock}" \
            app_sync_root_nft "${cfg_dir}"
    else
        app_sync_root_nft "${cfg_dir}"
    fi
}

_p2p_register_commit() {
    local cfg_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local stage_dir="${3:?missing stage dir}"
    local control_url="${4:?missing control url}"
    local device_id="${5:?missing device id}"
    local assigned_ip="${6:?missing assigned ip}"
    local bearer_tok="${7:?missing bearer token}"
    local filtered_snap="${8:?missing snapshot json}"
    local rev="${9:?missing revision}"

    commit_wg_keypair "${cfg_dir}/wg_p2p.key" "${cfg_dir}/wg_p2p.pub" \
        "${stage_dir}" "0600"
    write_secret_file "${cfg_dir}/p2p.token" "0600" "${bearer_tok}"

    CONTROL_URL="${control_url}"
    P2P_ASSIGNED_IP="${assigned_ip}"
    P2P_DEVICE_ID="${device_id}"
    _p2p_write_env "${cfg_dir}"

    force_remove "${state_dir}/p2p_endpoint"
    p2p_mark_refresh_pending "${state_dir}" \
        "${state_dir}/p2p_endpoint.refresh"
    if gcm_is_android; then
        local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
        gcm_stop_pidfile "${run_dir}/sync.pid" "p2p sync"
    elif command -v systemctl >/dev/null 2>&1 &&
        systemctl is-active --quiet gcm-sync.service 2>/dev/null; then
        systemctl stop gcm-sync.service ||
            log_warn "Failed to stop gcm-sync.service before seeding peers."
    fi
    p2p_seed_sync_dirs "${filtered_snap}" "${rev}"
}

_p2p_register_validate() {
    local _rv_cfg_dir="${1:?missing config dir}"
    local _rv_url="${2:?missing control url}"
    local _rv_did="${3:-}"
    local _rv_out_var="${4:?missing device id outvar}"

    [[ "${_rv_url}" =~ ^https?://[^[:space:]\"\\]+$ ]] ||
        die "Invalid --control-url '${_rv_url}'; expected" \
            "http:// or https:// URL."

    config_load "${_rv_cfg_dir}"
    config_load_p2p "${_rv_cfg_dir}"

    if [[ -z "${_rv_did}" ]]; then
        sanitize_host_label _rv_did
    fi
    p2p_is_valid_device_id "${_rv_did}" ||
        die "Invalid --device-id '${_rv_did}'; use 1..63 lowercase" \
            "[a-z0-9-], starting and ending with [a-z0-9]."

    if ((WS_INET_ENABLED == 1)) &&
        [[ "${GCM_P2P_REQUIRE_INET:-1}" == "1" ]] &&
        ((${GCM_DRY_RUN:-0} == 0)); then
        if ! ip link show dev "${GCM_IF_INET}" >/dev/null 2>&1; then
            die "ws-inet is not active; run 'gcm connect' first."
        fi
    fi
    printf -v "${_rv_out_var}" '%s' "${_rv_did}"
}

_p2p_register_post_sync() {
    local cfg_dir="${1:?missing config dir}"
    if gcm_is_android; then
        p2p_notify_android_supervisor
        return 0
    fi
    if command -v systemctl >/dev/null 2>&1 &&
        systemctl is-active --quiet gcm-tunnel.service 2>/dev/null; then
        systemctl restart gcm-sync.service ||
            log_warn "Failed to restart gcm-sync.service;" \
                "check 'systemctl status gcm-sync.service'."
        systemctl start --no-block gcm-reconcile.service ||
            log_warn "Failed to queue gcm-reconcile.service;" \
                "check 'systemctl status gcm-reconcile.service'."
    fi
    _p2p_sync_apps_root_nft "${cfg_dir}" 1
}

p2p_register_device() {
    local cfg_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local control_url="${3:?missing control url}"
    local device_id="${4:-}"

    control_url="${control_url%/}"
    _p2p_register_validate "${cfg_dir}" "${control_url}" "${device_id}" \
        device_id

    local bootstrap_secret control_secret
    p2p_read_secret_file "${cfg_dir}/bootstrap.secret" bootstrap_secret
    p2p_read_secret_file "${cfg_dir}/control.secret" control_secret

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would register ${device_id} at" \
            "${control_url}/v1/register"
        return 0
    fi

    local stage_dir="" stage_trap=""
    gcm_mktemp_dir stage_dir stage_trap

    local key_file="${cfg_dir}/wg_p2p.key"
    local pub_file="${cfg_dir}/wg_p2p.pub"
    local wg_pub=""
    stage_wg_keypair "${key_file}" "${pub_file}" "${stage_dir}" "0600" wg_pub
    wg_pub="${wg_pub//[$'\r\n ']/}"
    is_valid_b64_key "${wg_pub}" ||
        die "Invalid WireGuard public key in '${pub_file}'."

    local ep_mode="epf"
    # shellcheck disable=SC2034
    local GCM_CURL_FORCE_IPV4=0
    if [[ "$(gcm_runtime_mode)" == "direct_wan" ]]; then
        ep_mode="direct"
        # shellcheck disable=SC2034
        GCM_CURL_FORCE_IPV4=1
    fi

    local payload
    payload="$(p2p_build_register_payload "${device_id}" "${wg_pub}" \
        "${ep_mode}")"

    local -A post_res=()
    p2p_post_json post_res "${control_url}/v1/register" \
        "${control_secret}" "${bootstrap_secret}" "${payload}" ||
        die "POST ${control_url}/v1/register failed;" \
            "check connectivity and URL."

    local http_code="${post_res["http_code"]}"
    local srv_req_id="${post_res["req_id"]}"
    if [[ "${http_code}" != "200" ]]; then
        die "Registration failed (HTTP ${http_code}, id=${srv_req_id}):" \
            "${post_res["err_detail"]}"
    fi

    local -A reg_data=()
    p2p_register_parse_response "${post_res["body"]}" "${wg_pub}" reg_data

    local rec_lock="" sync_lock=""
    gcm_reconcile_lock_path rec_lock
    gcm_p2p_sync_lock_path sync_lock
    ws_run_with_locks "${rec_lock}" "${state_dir}/state.lock" \
        "${sync_lock}" -- _p2p_register_commit \
        "${cfg_dir}" "${state_dir}" "${stage_dir}" "${control_url}" \
        "${device_id}" "${reg_data["assigned_ip"]}" \
        "${reg_data["bearer_token"]}" "${reg_data["filtered_snap"]}" \
        "${reg_data["revision"]}"

    gcm_cleanup_tmp "${stage_dir}" "${stage_trap}"
    _p2p_register_post_sync "${cfg_dir}"

    log_info "Registered ${device_id} (${reg_data["assigned_ip"]}," \
        "rev=${reg_data["revision"]}, req=${srv_req_id})"
}

_p2p_usage() {
    printf '%s\n' \
        'Usage: gcm p2p <action> [options]' \
        '' \
        'Actions:' \
        '  login             Authenticate Windscribe account for ws-p2p' \
        '  logout            Revoke ws-p2p Windscribe session' \
        '  refresh-endpoint  Force re-publish P2P endpoint to control server' \
        '  register          Enroll wg-p2p key and get bearer token' \
        '  rotate-port       Rotate direct-WAN P2P UDP port and re-publish' \
        '  sync              Stream /v1/events SSE snapshots to peers.json' \
        '  unregister        Unregister device from P2P mesh and clean state'
}

_p2p_cmd_login() {
    ws_cmd_login "Usage: gcm p2p login [options]" \
        "Force replacement of existing P2P WireGuard key slot" \
        "${GCM_CONFIG_DIR}/p2p" "${GCM_STATE_DIR}/p2p" "${GCM_STATE_DIR}" \
        "private_dirs" "$@"
}

_p2p_cmd_logout() {
    ws_cmd_logout "Usage: gcm p2p logout [options]" \
        "Remove P2P WireGuard keys in addition to auth.env" \
        "${GCM_CONFIG_DIR}/p2p" "${GCM_STATE_DIR}" "$@"
}

_p2p_cmd_register() {
    local control_url="" device_id=""
    cli_reset
    cli_set_help "Usage: gcm p2p register [options]" \
        "Reads ${GCM_CONFIG_DIR:-/etc/gcm}/{bootstrap,control}.secret (0600)."
    cli_define_option "control_url" "-u|--control-url" \
        "Control-plane base URL" 1
    cli_define_option "device_id" "-d|--device-id" \
        "Unique P2P device ID / DNS label (defaults to local hostname)" 0 ""
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    if gcm_is_android; then
        require_commands curl jq openssl ip flock
        if ((${GCM_DRY_RUN:-0} == 0)); then
            gcm_find_wg_bin wg >/dev/null ||
                die "Missing required command: wg (reinstall the gcm module" \
                    "or provide a root-owned wg binary)."
        fi
    else
        require_commands curl jq openssl wg ip flock
    fi
    p2p_register_device "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${control_url}" "${device_id}"
}

_p2p_unregister_local_teardown() {
    local cfg_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local def_sync_state def_sync_run
    def_sync_state="$(gcm_default_sync_state_dir)"
    def_sync_run="$(gcm_default_sync_run_dir)"
    local sync_state_dir="${GCM_SYNC_STATE_DIR:-${def_sync_state}}"
    local sync_run_dir="${GCM_SYNC_RUN_DIR:-${def_sync_run}}"

    if gcm_is_android; then
        local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
        gcm_stop_pidfile "${run_dir}/sync.pid" "p2p sync"
    elif command -v systemctl >/dev/null 2>&1; then
        systemctl stop gcm-sync.service 2>/dev/null || true
    fi
    if wg_link_exists "${GCM_IF_P2P}"; then
        run_ip link delete dev "${GCM_IF_P2P}" || true
    fi
    run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true

    local -a cleaned=(
        "${cfg_dir}/p2p.env"
        "${cfg_dir}/p2p.token"
        "${cfg_dir}/wg_p2p.key"
        "${cfg_dir}/wg_p2p.pub"
        "${state_dir}/p2p_endpoint"
        "${state_dir}/p2p_endpoint.refresh"
        "${state_dir}/p2p_port"
        "${state_dir}/p2p_sync_meta.json"
        "${sync_state_dir}/peers.json"
        "${sync_state_dir}/last_event_id"
        "${sync_run_dir}/peers.json"
        "${sync_run_dir}/state.json"
    )
    force_remove "${cleaned[@]}"

    if wg_link_exists "${GCM_IF_INET}"; then
        local tjson="" has_v6=0 i_dns="" i_v4="" i_v6=""
        local api_port="443"
        if tjson="$(tunnels_state_read "${state_dir}" 2>/dev/null)"; then
            i_v4="$(jq -r '.ws_inet.ipv4 // empty' <<<"${tjson}")"
            i_v6="$(jq -r '.ws_inet.ipv6 // empty' <<<"${tjson}")"
            [[ -n "${i_v6}" ]] && has_v6=1
            i_dns="$(jq -r '.ws_inet.dns // empty' <<<"${tjson}")"
        fi
        rules_install 0 "${has_v6}"
        if [[ -n "${i_v4}" ]]; then
            local _api_host=""
            IFS='|' read -r _api_host api_port < <(api_host_and_port)
            # Intentionally omit trailing api_ips args so @api_ips flushes on
            # teardown rather than keeping stale control-plane allowlist IPs.
            fw_apply_ruleset "${i_v4}" "${i_v6}" "" "${api_port}"
        elif [[ -n "${i_dns}" ]]; then
            fw_sync_dns_guard "${has_v6}"
            log_warn "Run 'gcm reconcile' to drop stale wg-p2p firewall rules."
        fi
        if [[ -n "${i_dns}" ]]; then
            dns_apply "${GCM_IF_INET}" "${i_dns}" "${has_v6}" ""
        fi
    else
        del_rules_for_prefs 100 101
        dns_revert "${GCM_IF_P2P}" || true
        if gcm_is_android; then
            if [[ -z "${_GCM_ANDROID_DNS_LOADED:-}" ]]; then
                # shellcheck source=../lib/android_dns.sh
                source "${GCM_LIB_DIR}/android_dns.sh"
            fi
            android_unbound_stop
        elif command -v systemctl >/dev/null 2>&1; then
            systemctl stop gcm-unbound.service 2>/dev/null || true
        fi
        local unbound_conf=""
        gcm_unbound_conf_path unbound_conf
        force_remove "${unbound_conf}"
    fi
    _p2p_sync_apps_root_nft "${cfg_dir}" 0
    local IFS=' '
    log_info "Cleaned local P2P state: ${cleaned[*]}"
}

_p2p_unregister_snapshot() {
    local cfg_dir="${1:?missing config dir}"
    local -n _pus_out="${2:?missing snapshot assoc var}"
    _pus_out=()

    config_load "${cfg_dir}"
    config_load_p2p "${cfg_dir}"
    local dev_label="${P2P_DEVICE_ID:-<device_id>}"
    if [[ -z "${CONTROL_URL}" || ! -r "${cfg_dir}/p2p.token" ]]; then
        die "Missing CONTROL_URL or p2p.token;" \
            "re-run with '--local-only' for offline cleanup."
    fi
    local ctrl_sec="" bearer_tok=""
    p2p_read_secret_file "${cfg_dir}/control.secret" ctrl_sec
    p2p_read_secret_file "${cfg_dir}/p2p.token" bearer_tok

    _pus_out["control_url"]="${CONTROL_URL}"
    _pus_out["dev_label"]="${dev_label}"
    _pus_out["ctrl_sec"]="${ctrl_sec}"
    _pus_out["bearer_tok"]="${bearer_tok}"
    _pus_out["runtime_mode"]="$(gcm_runtime_mode)"
}

_p2p_unregister_local_phase() {
    local cfg_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local expected_tok="${3:-}"

    config_load "${cfg_dir}"
    config_load_p2p "${cfg_dir}"
    if [[ -n "${expected_tok}" ]]; then
        if [[ -e "${cfg_dir}/p2p.token" ]]; then
            local current_tok=""
            if [[ -r "${cfg_dir}/p2p.token" ]]; then
                current_tok="$(<"${cfg_dir}/p2p.token")"
                while [[ "${current_tok}" == *$'\r' ||
                    "${current_tok}" == *$'\n' ]]; do
                    current_tok="${current_tok%?}"
                done
            fi
            # Abort local teardown if a concurrent `gcm p2p register` replaced
            # p2p.token while remote revocation ran unlocked.
            if [[ "${current_tok}" != "${expected_tok}" ]]; then
                die "P2P token changed during unregister (concurrent" \
                    "registration); aborting local teardown."
            fi
        fi
    else
        local dev_label="${P2P_DEVICE_ID:-<device_id>}"
        log_warn "Local-only unregister: remove '${dev_label}' on the" \
            "control server via 'sudo -u gcm-control gcm-control --db" \
            "/var/lib/gcm-control/control.db --remove ${dev_label}'."
    fi
    _p2p_unregister_local_teardown "${cfg_dir}" "${state_dir}"
}

_p2p_unregister_impl() {
    local cfg_dir="$1"
    local state_dir="$2"
    local local_only="$3"
    local rec_lock="${4:-}"
    local st_lock="${5:-}"
    local apps_lock="${6:-}"
    local sync_lock="${7:-}"

    # Three-phase unregister protocol:
    # 1. Snapshot credentials under state.lock -> p2p_sync.lock.
    # 2. Run remote POST /v1/unregister unlocked so global locks are never
    #    held across control-plane HTTPS I/O.
    # 3. Acquire reconcile.lock -> state.lock -> apps.lock -> p2p_sync.lock
    #    for token-checked local teardown.
    local expected_tok=""
    if ((local_only == 0)); then
        local -A snap=()
        local -a snap_locks=()
        [[ -n "${st_lock}" ]] && snap_locks+=("${st_lock}")
        [[ -n "${sync_lock}" ]] && snap_locks+=("${sync_lock}")
        ws_run_with_locks "${snap_locks[@]}" -- \
            _p2p_unregister_snapshot "${cfg_dir}" snap
        p2p_unregister_remote "${snap["control_url"]}" \
            "${snap["dev_label"]}" "${snap["ctrl_sec"]}" \
            "${snap["bearer_tok"]}" "${snap["runtime_mode"]}"
        expected_tok="${snap["bearer_tok"]}"
    fi

    local -a teardown_locks=()
    [[ -n "${rec_lock}" ]] && teardown_locks+=("${rec_lock}")
    [[ -n "${st_lock}" ]] && teardown_locks+=("${st_lock}")
    [[ -n "${apps_lock}" ]] && teardown_locks+=("${apps_lock}")
    [[ -n "${sync_lock}" ]] && teardown_locks+=("${sync_lock}")
    ws_run_with_locks "${teardown_locks[@]}" -- \
        _p2p_unregister_local_phase "${cfg_dir}" "${state_dir}" \
        "${expected_tok}"
}

_p2p_cmd_unregister() {
    local local_only=0
    cli_reset
    cli_set_help "Usage: gcm p2p unregister [options]"
    cli_define_flag "local_only" "--local-only" \
        "Skip server POST /v1/unregister and clean local state only" 0
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would unregister P2P device" \
            "(local_only=${local_only})."
        return 0
    fi
    if gcm_is_android; then
        require_commands curl jq ip iptables ip6tables iptables-restore \
            ip6tables-restore openssl flock
    else
        require_commands curl jq ip nft openssl flock
    fi
    local rec_lock="" apps_lock="" sync_lock=""
    gcm_reconcile_lock_path rec_lock
    gcm_apps_lock_path apps_lock
    gcm_p2p_sync_lock_path sync_lock
    _p2p_unregister_impl "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${local_only}" "${rec_lock}" "${GCM_STATE_DIR}/state.lock" \
        "${apps_lock}" "${sync_lock}"
}

_p2p_rotate_port_local() {
    local cfg_dir="$1"
    local state_dir="$2"
    local -n _prpl_out="${3:?missing result map}"
    config_load "${cfg_dir}"
    ((P2P_DIRECT_WAN == 1)) ||
        die "'gcm p2p rotate-port' requires P2P_DIRECT_WAN=1."
    local old_port=0
    if [[ -r "${state_dir}/p2p_port" ]]; then
        IFS= read -r old_port <"${state_dir}/p2p_port" || true
        old_port="${old_port//[$'\r\n\t ']/}"
        is_valid_port "${old_port}" || old_port=0
    fi
    local new_port
    new_port="$(p2p_pick_random_port "${old_port}")"
    local p2p_up=0
    if wg_link_exists "${GCM_IF_P2P}"; then
        run_wg set "${GCM_IF_P2P}" listen-port "${new_port}"
        p2p_up=1
    fi
    write_file_atomic "${state_dir}/p2p_port" "0600" "${new_port}"$'\n'
    force_remove "${state_dir}/p2p_endpoint"
    if ((p2p_up == 1)); then
        p2p_mark_refresh_pending "${state_dir}" \
            "${state_dir}/p2p_endpoint.refresh"
    fi
    _prpl_out=(
        ["new_port"]="${new_port}"
        ["old_port"]="${old_port}"
        ["p2p_up"]="${p2p_up}"
    )
}

_p2p_cmd_rotate_port() {
    cli_reset
    cli_set_help "Usage: gcm p2p rotate-port"
    cli_parse "$@"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would rotate direct-WAN P2P UDP port."
        return 0
    fi
    if gcm_is_android; then
        require_commands curl jq openssl ip flock
        gcm_find_wg_bin wg >/dev/null ||
            die "Missing required command: wg (reinstall the gcm module" \
                "or provide a root-owned wg binary)."
    else
        require_commands curl jq openssl wg ip flock
    fi
    local rec_lock=""
    gcm_reconcile_lock_path rec_lock
    local -A rot_res=()
    with_flock "${rec_lock}" \
        with_flock "${GCM_STATE_DIR}/state.lock" \
        _p2p_rotate_port_local "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" rot_res
    local old_port="${rot_res["old_port"]}"
    local new_port="${rot_res["new_port"]}"
    if ((rot_res["p2p_up"] == 0)); then
        log_info "Rotated direct-WAN P2P UDP port: ${old_port} -> ${new_port}" \
            "(publish deferred until ${GCM_IF_P2P} is up)."
        return 0
    fi
    local peers_f=""
    peers_f="$(find_peers_json || true)"
    if ! p2p_sync_endpoint_deferred "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${peers_f}" 1; then
        die "Rotated port ${old_port} -> ${new_port}, but endpoint publish" \
            "failed; run 'gcm p2p refresh-endpoint' to retry."
    fi
    log_info "Rotated direct-WAN P2P UDP port: ${old_port} -> ${new_port}"
}

_p2p_refresh_endpoint_impl() {
    local cfg_dir="$1"
    local state_dir="$2"
    config_load "${cfg_dir}"
    wg_link_exists "${GCM_IF_P2P}" ||
        die "${GCM_IF_P2P} is not up; cannot refresh endpoint."
    local peers_f=""
    peers_f="$(find_peers_json || true)"
    p2p_sync_endpoint_deferred "${cfg_dir}" "${state_dir}" "${peers_f}" 1
}

_p2p_cmd_refresh_endpoint() {
    cli_reset
    cli_set_help "Usage: gcm p2p refresh-endpoint"
    cli_parse "$@"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would refresh and publish P2P endpoint."
        return 0
    fi
    if gcm_is_android; then
        require_commands curl jq ip iptables ip6tables iptables-restore \
            ip6tables-restore openssl flock
    else
        require_commands curl jq ip nft openssl flock
    fi
    _p2p_refresh_endpoint_impl "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}"
}

gcm_cmd_p2p() {
    if (($# == 0)); then
        _p2p_usage >&2
        return 2
    fi
    local action="$1"
    shift
    case "${action}" in
    login) _p2p_cmd_login "$@" ;;
    logout) _p2p_cmd_logout "$@" ;;
    refresh-endpoint) _p2p_cmd_refresh_endpoint "$@" ;;
    register) _p2p_cmd_register "$@" ;;
    rotate-port) _p2p_cmd_rotate_port "$@" ;;
    sync)
        if [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]; then
            # shellcheck source=../lib/p2p_sync.sh
            source "${GCM_LIB_DIR}/p2p_sync.sh"
        fi
        p2p_cmd_sync "$@"
        ;;
    unregister) _p2p_cmd_unregister "$@" ;;
    -h | --help | help) _p2p_usage ;;
    *) die "Unknown p2p action '${action}'. Run 'gcm p2p --help'." ;;
    esac
}
