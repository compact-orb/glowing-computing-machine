# shellcheck shell=bash
# Per-app Windscribe Port-Forward namespaces (ns_app_<name>) and root NAT.

[[ -n "${_GCM_APPS_PF_LOADED:-}" ]] && return 0
readonly _GCM_APPS_PF_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_apps_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_apps_self%/*}"
    unset _gcm_apps_self
fi
# shellcheck source=../lib/wg_link.sh
source "${GCM_LIB_DIR}/wg_link.sh"
# shellcheck source=../lib/ws_provision.sh
source "${GCM_LIB_DIR}/ws_provision.sh"

readonly GCM_APPS_RUN_DIR="${GCM_APPS_RUN_DIR:-/run/gcm/apps}"
readonly GCM_APPS_NFT_TABLE="inet gcm_apps"

_run_sysctl() {
    log_debug "sysctl $*"
    sysctl "$@"
}

_ns_nft() {
    local ns="${1:?missing netns}"
    shift
    log_debug "netns(${ns}): nft $*"
    nsenter --net="${GCM_NETNS_RUN_DIR:-/run/netns}/${ns}" -- nft "$@"
}

_ns_exists() {
    local ns="${1:?missing netns}"
    nsenter --net="${GCM_NETNS_RUN_DIR:-/run/netns}/${ns}" -- true 2>/dev/null
}

_app_validate_name() {
    local name="${1:-}"
    [[ "${name}" =~ ^[a-z0-9]([a-z0-9_-]{0,30}[a-z0-9])?$ ]] ||
        die "Invalid app name '${name}'; use 1..32 lowercase [a-z0-9_-]."
}

_app_slot_ips() {
    local slot="$1"
    local out_host="${2:?missing out_host}"
    local out_app="${3:?missing out_app}"
    local oct4=$((10#${slot} * 4))
    printf -v "${out_host}" "${GCM_APP_SUBNET_PREFIX}.%d" $((oct4 + 1))
    printf -v "${out_app}" "${GCM_APP_SUBNET_PREFIX}.%d" $((oct4 + 2))
}

_app_fwmark() {
    local slot="$1"
    local out_mark="${2:?missing out_mark}"
    printf -v "${out_mark}" '0x%x' $((0x51810 + 10#${slot}))
}

_app_load_run_records() {
    local -n _alrr_out="${1:?missing out array}"
    local _alrr_filter="${2:?missing jq filter}"
    shift 2
    _alrr_out=()
    (($# > 0)) || return 0

    local _alrr_batch="" _alrr_rec="" _alrr_f=""
    if _alrr_batch="$(jq -r "${_alrr_filter}" "$@" 2>/dev/null)"; then
        if [[ -n "${_alrr_batch}" ]]; then
            mapfile -t _alrr_out <<<"${_alrr_batch}"
        fi
    else
        for _alrr_f in "$@"; do
            if _alrr_rec="$(jq -r "${_alrr_filter}" "${_alrr_f}" \
                2>/dev/null)" && [[ -n "${_alrr_rec}" ]]; then
                mapfile -t -O "${#_alrr_out[@]}" _alrr_out <<<"${_alrr_rec}"
            fi
        done
    fi
}

_app_check_collision_entry() {
    local src="$1" app_n="$2" target_name="$3" target_slot="$4"
    local prev_slot="$5" prev_ports="$6"
    local -n _used_map="$7"

    [[ "${app_n}" == "${target_name}" ]] && return 0
    if [[ -n "${prev_slot}" ]] &&
        ((10#${prev_slot} == 10#${target_slot})); then
        die "Duplicate APP_SLOT=${target_slot} in ${src}"
    fi
    if [[ -n "${prev_ports}" ]]; then
        local -a plist=()
        local p
        IFS=',' read -r -a plist <<<"${prev_ports}"
        for p in "${plist[@]}"; do
            if [[ -n "${_used_map[${p}]:-}" ]]; then
                die "Duplicate APP_LOCAL_PORTS=${p} in ${src}"
            fi
        done
    fi
}

_app_check_unique_slot() {
    local cfg_dir="$1"
    local target_name="$2"
    local target_slot="$3"
    local target_ports="$4"
    local -A used_ports=()
    local p
    if [[ -n "${target_ports}" ]]; then
        local -a tlist=()
        IFS=',' read -r -a tlist <<<"${target_ports}"
        for p in "${tlist[@]}"; do
            # shellcheck disable=SC2034
            [[ -n "${p}" ]] && used_ports["${p}"]=1
        done
    fi

    local f app_n prev_info prev_slot prev_ports
    local -A prev_app=()
    for f in "${cfg_dir}/apps.d/"*.conf; do
        [[ -e "${f}" ]] || continue
        app_n="${f##*/}"
        app_n="${app_n%.conf}"
        config_load_app "${f}" prev_app >/dev/null
        prev_slot="${prev_app[APP_SLOT]:-}"
        prev_ports="${prev_app[APP_LOCAL_PORTS]:-}"
        _app_check_collision_entry "${f}" "${app_n}" "${target_name}" \
            "${target_slot}" "${prev_slot}" "${prev_ports}" used_ports
    done

    if [[ -d "${GCM_APPS_RUN_DIR}" ]]; then
        local -a run_files=()
        for f in "${GCM_APPS_RUN_DIR}/"*.json \
            "${GCM_APPS_RUN_DIR}/"*.pending; do
            [[ -r "${f}" ]] && run_files+=("${f}")
        done
        if ((${#run_files[@]} > 0)); then
            local jq_filter
            jq_filter='[input_filename, (.name // ""),'
            jq_filter+=' (.vp_if // ""), (.ports // "")] | join("|")'
            local -a run_records=()
            _app_load_run_records run_records "${jq_filter}" "${run_files[@]}"
            local src vp_if
            for prev_info in "${run_records[@]}"; do
                IFS='|' read -r src app_n vp_if prev_ports <<<"${prev_info}"
                prev_slot="${vp_if#"${GCM_APP_IF_PREFIX}"}"
                _app_check_collision_entry "${src}" "${app_n}" \
                    "${target_name}" "${target_slot}" "${prev_slot}" \
                    "${prev_ports}" used_ports
            done
        fi
    fi
}

_app_sync_root_nft() {
    local cfg_dir="${1:?missing cfg_dir}"
    config_load "${cfg_dir}"
    config_load_p2p "${cfg_dir}"
    local p2p_self="${P2P_ASSIGNED_IP:-}"

    local -a state_files=()
    local f
    if [[ -d "${GCM_APPS_RUN_DIR}" ]]; then
        for f in "${GCM_APPS_RUN_DIR}/"*.json; do
            [[ -r "${f}" ]] && state_files+=("${f}")
        done
    fi

    if ((${#state_files[@]} == 0)); then
        if _run_nft list table "${GCM_APPS_NFT_TABLE}" >/dev/null 2>&1; then
            _run_nft delete table "${GCM_APPS_NFT_TABLE}"
        fi
        _gcm_fp_clear apps_nft
        return 0
    fi
    if ((${#state_files[@]} > 1)); then
        mapfile -t state_files < <(
            printf '%s\n' "${state_files[@]}" | LC_ALL=C sort
        )
    fi

    local app_hashes fp
    app_hashes="$(openssl dgst -sha256 -r "${state_files[@]}")"
    fp="$(_gcm_fp_hash "${p2p_self}" "${P2P_SUBNET}" "${app_hashes}")"
    if _gcm_fp_matches "apps_nft" "${fp}" &&
        _run_nft list table "${GCM_APPS_NFT_TABLE}" >/dev/null 2>&1; then
        log_debug "App nftables fingerprint unchanged; skipping flush."
        return 0
    fi

    local batch=""
    batch+="add table ${GCM_APPS_NFT_TABLE}"$'\n'
    batch+="add chain ${GCM_APPS_NFT_TABLE} forward"
    batch+=" { type filter hook forward priority -12; policy accept; }"$'\n'
    batch+="flush chain ${GCM_APPS_NFT_TABLE} forward"$'\n'
    batch+="add chain ${GCM_APPS_NFT_TABLE} nat_pre"
    batch+=" { type nat hook prerouting priority -100; }"$'\n'
    batch+="flush chain ${GCM_APPS_NFT_TABLE} nat_pre"$'\n'
    batch+="add chain ${GCM_APPS_NFT_TABLE} nat_out"
    batch+=" { type nat hook output priority -100; }"$'\n'
    batch+="flush chain ${GCM_APPS_NFT_TABLE} nat_out"$'\n'
    batch+="add chain ${GCM_APPS_NFT_TABLE} nat_post"
    batch+=" { type nat hook postrouting priority 100; }"$'\n'
    batch+="flush chain ${GCM_APPS_NFT_TABLE} nat_post"$'\n'

    local jq_filter
    jq_filter='[(.vp_if // ""), (.app_ip // ""),'
    jq_filter+=' ((.allow_p2p // "") | tostring), (.ports // "")] |'
    jq_filter+=' if any(.[]; test("[|\\r\\n]")) then'
    jq_filter+=' error("delimiter") else join("|") end'
    local batch_out=""
    batch_out="$(jq -r "${jq_filter}" "${state_files[@]}")" || return 1
    local -a app_records=()
    if [[ -n "${batch_out}" ]]; then
        mapfile -t app_records <<<"${batch_out}"
    fi

    local app_info
    for app_info in "${app_records[@]}"; do
        local vp_if app_ip allow_p2p ports_csv
        IFS='|' read -r vp_if app_ip allow_p2p ports_csv <<<"${app_info}"

        if [[ "${allow_p2p}" == "1" ]]; then
            batch+="add rule ${GCM_APPS_NFT_TABLE} forward"
            batch+=" iifname \"${vp_if}\" oifname \"wg-p2p\""
            batch+=" ip saddr ${app_ip} ip daddr ${P2P_SUBNET}"
            batch+=" counter accept"$'\n'
            batch+="add rule ${GCM_APPS_NFT_TABLE} forward"
            batch+=" iifname \"wg-p2p\" oifname \"${vp_if}\""
            batch+=" ip saddr ${P2P_SUBNET} ip daddr ${app_ip}"
            batch+=" counter accept"$'\n'
            if is_valid_ipv4 "${p2p_self}"; then
                batch+="add rule ${GCM_APPS_NFT_TABLE} nat_post"
                batch+=" iifname \"${vp_if}\" oifname \"wg-p2p\""
                batch+=" ip saddr ${app_ip} ip daddr ${P2P_SUBNET}"
                batch+=" snat ip to ${p2p_self}"$'\n'
            fi
        fi
        batch+="add rule ${GCM_APPS_NFT_TABLE} forward"
        batch+=" iifname \"${vp_if}\" counter drop"$'\n'
        batch+="add rule ${GCM_APPS_NFT_TABLE} forward"
        batch+=" oifname \"${vp_if}\" counter drop"$'\n'

        if [[ -n "${ports_csv}" ]]; then
            local -a plist=()
            IFS=',' read -r -a plist <<<"${ports_csv}"
            local port
            for port in "${plist[@]}"; do
                [[ -n "${port}" ]] || continue
                batch+="add rule ${GCM_APPS_NFT_TABLE} nat_out"
                batch+=" ip daddr 127.0.0.1 tcp dport ${port}"
                batch+=" dnat ip to ${app_ip}:${port}"$'\n'
                if [[ "${allow_p2p}" == "1" ]] &&
                    is_valid_ipv4 "${p2p_self}"; then
                    batch+="add rule ${GCM_APPS_NFT_TABLE} nat_pre"
                    batch+=" iifname \"wg-p2p\" ip daddr ${p2p_self}"
                    batch+=" tcp dport ${port}"
                    batch+=" dnat ip to ${app_ip}:${port}"$'\n'
                    batch+="add rule ${GCM_APPS_NFT_TABLE} nat_out"
                    batch+=" ip daddr ${p2p_self} tcp dport ${port}"
                    batch+=" dnat ip to ${app_ip}:${port}"$'\n'
                fi
            done
            batch+="add rule ${GCM_APPS_NFT_TABLE} nat_post"
            batch+=" oifname \"${vp_if}\" ip saddr != ${P2P_SUBNET}"
            batch+=" ip daddr ${app_ip} masquerade"$'\n'
        fi
    done

    _run_nft -f - <<<"${batch}"
    _gcm_fp_write "apps_nft" "${fp}"
}

_app_apply_ns_nft() {
    local ns="$1"
    local allow_p2p="$2"
    local host_ip="$3"
    local ports_csv="$4"
    local ws_v4="$5"

    local batch=""
    batch+="add table inet gcm_app"$'\n'
    batch+="add chain inet gcm_app wg_raw_pre"
    batch+=" { type filter hook prerouting priority -300; }"$'\n'
    batch+="flush chain inet gcm_app wg_raw_pre"$'\n'
    batch+="add chain inet gcm_app input"
    batch+=" { type filter hook input priority -10; policy drop; }"$'\n'
    batch+="flush chain inet gcm_app input"$'\n'
    batch+="add chain inet gcm_app output"
    batch+=" { type filter hook output priority -10; policy drop; }"$'\n'
    batch+="flush chain inet gcm_app output"$'\n'
    batch+="add chain inet gcm_app forward"
    batch+=" { type filter hook forward priority -10; policy drop; }"$'\n'
    batch+="flush chain inet gcm_app forward"$'\n'

    # Mitigate CVE-2019-14899 spoofing: drop non-local packets targeting ws_v4
    # that arrive on any interface other than ws-pf.
    batch+="add rule inet gcm_app wg_raw_pre iifname != \"ws-pf\""
    batch+=" ip daddr ${ws_v4} fib saddr type != local counter drop"$'\n'

    batch+="add rule inet gcm_app input iifname \"lo\" counter accept"$'\n'
    batch+="add rule inet gcm_app input ct state established,related"
    batch+=" counter accept"$'\n'
    batch+="add rule inet gcm_app input iifname \"ws-pf\" counter accept"$'\n'
    if ((allow_p2p == 1)); then
        batch+="add rule inet gcm_app input iifname \"vp-host\""
        batch+=" ip saddr ${P2P_SUBNET} counter accept"$'\n'
    fi
    if [[ -n "${ports_csv}" ]]; then
        batch+="add rule inet gcm_app input iifname \"vp-host\""
        batch+=" ip saddr ${host_ip} tcp dport { ${ports_csv} }"
        batch+=" counter accept"$'\n'
    fi

    batch+="add rule inet gcm_app output tcp flags syn"
    batch+=" tcp option maxseg size set rt mtu"$'\n'
    batch+="add rule inet gcm_app output oifname \"lo\" counter accept"$'\n'
    batch+="add rule inet gcm_app output oifname \"ws-pf\" counter accept"$'\n'
    if ((allow_p2p == 1)); then
        batch+="add rule inet gcm_app output oifname \"vp-host\""
        batch+=" ip daddr ${P2P_SUBNET} counter accept"$'\n'
    fi
    batch+="add rule inet gcm_app output oifname \"vp-host\""
    batch+=" ct state established,related counter accept"$'\n'

    _ns_nft "${ns}" -f - <<<"${batch}"
}

_app_login() {
    local name="${1:-}"
    shift || true
    if [[ "${name}" == "-h" || "${name}" == "--help" ||
        "${name}" == "help" ]]; then
        printf 'Usage: gcm app login <name> [options]\n'
        return 0
    fi
    _app_validate_name "${name}"

    local force_init=0 username=""
    cli_reset
    cli_set_help "Usage: gcm app login <name> [options]"
    cli_define_flag "force_init" "-f|--force-init" \
        "Force replacement of existing Windscribe WireGuard slot" 0
    cli_define_option "username" "-u|--username" \
        "Windscribe account username" 0 ""
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq nsenter openssl base64 wg

    local cfg_dir="${GCM_CONFIG_DIR:-/etc/gcm}"
    local st_dir="${GCM_STATE_DIR:-/var/lib/gcm}"
    local app_dir="${cfg_dir}/apps.d/${name}"
    local app_state="${st_dir}/apps/${name}"
    if ((${GCM_DRY_RUN:-0} == 0)); then
        create_directory "${app_dir}" "${app_state}"
        set_permissions 0700 "${app_dir}" "${app_state}"
    fi

    ws_login_interactive "${app_dir}" "${app_state}" \
        "${username}" "${force_init}" \
        "${GCM_APPS_LOCK:-/run/gcm/apps.lock}"
}

_app_logout_impl() {
    local name="$1"
    local purge_keys="$2"
    local cfg_dir="${GCM_CONFIG_DIR:-/etc/gcm}"
    local app_dir="${cfg_dir}/apps.d/${name}"
    local ns="ns_app_${name}"
    if [[ -e "${GCM_APPS_RUN_DIR}/${name}.json" ]] ||
        [[ -e "${GCM_APPS_RUN_DIR}/${name}.pending" ]] ||
        _ns_exists "${ns}"; then
        die "App '${name}' is still active; run 'gcm app down ${name}' first."
    fi
    ws_logout_session "${app_dir}" "${purge_keys}"
}

_app_logout() {
    local name="${1:-}"
    shift || true
    if [[ "${name}" == "-h" || "${name}" == "--help" ||
        "${name}" == "help" ]]; then
        printf 'Usage: gcm app logout <name> [-p|--purge-keys]\n'
        return 0
    fi
    _app_validate_name "${name}"

    local purge_keys=0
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
    local rec_lock="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
    local st_lock="${GCM_STATE_DIR:-/var/lib/gcm}/state.lock"
    with_flock "${rec_lock}" \
        with_flock "${st_lock}" \
        with_flock "${GCM_APPS_LOCK:-/run/gcm/apps.lock}" \
        _app_logout_impl "${name}" "${purge_keys}"
}

declare -gA _GCM_APP_UP_CTX=()
declare -a _GCM_APP_RESTART_PIDS=()

_app_up_reset_ctx() {
    _GCM_APP_UP_CTX=(
        [cfg_dir]=""
        [committed]=0
        [name]=""
        [ns]=""
        [pending]=""
        [restart]=0
        [slot]=""
    )
}
_app_up_reset_ctx

_app_restart_batch_cleanup() {
    ((${#_GCM_APP_RESTART_PIDS[@]} > 0)) || return 0
    local p
    for p in "${_GCM_APP_RESTART_PIDS[@]}"; do
        kill -TERM "${p}" 2>/dev/null || true
    done
    for p in "${_GCM_APP_RESTART_PIDS[@]}"; do
        wait "${p}" 2>/dev/null || true
    done
    _GCM_APP_RESTART_PIDS=()
}

_app_teardown_ns() {
    local name="${1:-}"
    local ns="${2:-}"
    local vp_if="${3:-}"
    local tmp_if="${4:-}"
    local pending_file="${5:-}"
    local keep_json="${6:-0}"

    [[ -n "${tmp_if}" ]] && _run_ip link del "${tmp_if}" 2>/dev/null || true
    [[ -n "${vp_if}" ]] && _run_ip link del "${vp_if}" 2>/dev/null || true
    if [[ -n "${ns}" ]]; then
        _run_ip netns del "${ns}" 2>/dev/null || true
    fi
    local ns_etc="${GCM_NETNS_ETC_DIR:-/etc/netns}"
    if ((keep_json == 0)) && [[ -n "${name}" && -n "${ns}" ]]; then
        force_remove "${GCM_APPS_RUN_DIR}/${name}.json"
    fi
    if [[ -n "${name}" ]]; then
        force_remove "${GCM_APPS_RUN_DIR}/${name}.resolv.conf"
    fi
    if [[ -n "${ns}" ]]; then
        force_remove "${ns_etc}/${ns}"
    fi
    if [[ -n "${pending_file}" ]]; then
        with_flock "${GCM_APPS_LOCK:-/run/gcm/apps.lock}" \
            force_remove "${pending_file}"
    fi
}

_app_up_cleanup_restart() {
    local name="$1" ns="$2" vp_if="$3" pending="$4" cfg_dir="$5"
    if [[ -n "${name}" && -r "${GCM_APPS_RUN_DIR}/${name}.json" ]]; then
        if [[ -n "${ns}" ]]; then
            _ns_ip "${ns}" link del ws-pf 2>/dev/null || true
        fi
        if [[ -n "${pending}" ]]; then
            force_remove "${pending}"
        fi
        return 0
    fi
    _app_teardown_ns "${name}" "${ns}" "${vp_if}" "" "" 1
    if [[ -n "${pending}" ]]; then
        force_remove "${pending}"
    fi
    if [[ -n "${cfg_dir}" ]]; then
        _app_sync_root_nft "${cfg_dir}" || true
    fi
}

_app_up_cleanup_initial() {
    local name="$1" ns="$2" pending="$3" cfg_dir="$4"
    local removed_state=0
    if [[ -n "${ns}" && -n "${name}" &&
        -e "${GCM_APPS_RUN_DIR}/${name}.json" ]]; then
        removed_state=1
        force_remove "${GCM_APPS_RUN_DIR}/${name}.json"
    fi
    if [[ -n "${pending}" ]]; then
        force_remove "${pending}"
    fi
    if ((removed_state == 1)) && [[ -n "${cfg_dir}" ]]; then
        _app_sync_root_nft "${cfg_dir}" || true
    fi
}

_app_up_cleanup() {
    if ((${_GCM_APP_UP_CTX[committed]:-0} == 0)); then
        local slot="${_GCM_APP_UP_CTX[slot]:-}"
        local ns="${_GCM_APP_UP_CTX[ns]:-}"
        local name="${_GCM_APP_UP_CTX[name]:-}"
        local pending="${_GCM_APP_UP_CTX[pending]:-}"
        local restart="${_GCM_APP_UP_CTX[restart]:-0}"
        local cfg_dir="${_GCM_APP_UP_CTX[cfg_dir]:-}"
        local apps_lock="${GCM_APPS_LOCK:-/run/gcm/apps.lock}"
        local vp_if="" tmp_if=""
        if [[ -n "${slot}" ]]; then
            vp_if="${GCM_APP_IF_PREFIX}${slot}"
            tmp_if="app_tmp_${slot}"
            _run_ip link del "${tmp_if}" 2>/dev/null || true
        fi
        if ((restart == 1)); then
            with_flock "${apps_lock}" _app_up_cleanup_restart \
                "${name}" "${ns}" "${vp_if}" "${pending}" "${cfg_dir}" || true
        else
            _app_teardown_ns "${name}" "${ns}" "${vp_if}" "" "" 1
            if [[ -n "${pending}" || (-n "${ns}" && -n "${name}") ]]; then
                with_flock "${apps_lock}" _app_up_cleanup_initial \
                    "${name}" "${ns}" "${pending}" "${cfg_dir}" || true
            fi
        fi
    fi
    _app_up_reset_ctx
}

_app_up_finish_traps() {
    local tmp_dir="$1" tmp_trap="$2" app_trap="$3"
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
    gcm_disarm_trap "${app_trap}"
    _app_up_reset_ctx
}

_app_up_reserve() {
    local cfg_dir="$1" name="$2" ns="$3" slot="$4" vp_if="$5"
    local ports_csv="$6" pending_file="$7" out_aborted="$8"

    if ((${_GCM_APP_RESTART:-0} == 1)) &&
        [[ ! -r "${GCM_APPS_RUN_DIR}/${name}.json" ]]; then
        printf -v "${out_aborted}" '1'
        return 0
    fi
    _app_check_unique_slot "${cfg_dir}" "${name}" "${slot}" "${ports_csv}"
    create_directory "${GCM_APPS_RUN_DIR}"
    local pending_json
    pending_json="$(
        jq --null-input \
            --arg name "${name}" \
            --arg vp_if "${vp_if}" \
            --arg ports "${ports_csv}" \
            '{name: $name, vp_if: $vp_if, ports: $ports}'
    )"
    write_file_atomic "${pending_file}" "0644" "${pending_json}"$'\n'
    _GCM_APP_UP_CTX[pending]="${pending_file}"
    _GCM_APP_UP_CTX[name]="${name}"
    _GCM_APP_UP_CTX[ns]="${ns}"
    _GCM_APP_UP_CTX[slot]="${slot}"
    _GCM_APP_UP_CTX[restart]="${_GCM_APP_RESTART:-0}"
    _GCM_APP_UP_CTX[cfg_dir]="${cfg_dir}"
}

_app_up_configure_net() {
    local name="$1" ns="$2" app_dir="$3" slot="$4" vp_if="$5"
    local proto="$6" app_mark="$7" host_ip="$8" app_ip="$9"
    local allow_p2p="${10}" ports_csv="${11}" awg_json="${12}"
    local -n _aun_prov="${13}"

    local ep_ip="${_aun_prov[ep_ip]}" ep_port="${_aun_prov[ep_port]}"
    local peer_key="${_aun_prov[peer_key]}" psk_val="${_aun_prov[psk]}"
    local ws_dns="${_aun_prov[dns]}" ws_v4="${_aun_prov[ip_v4]}"
    local outer_mtu="${_aun_prov[outer_mtu]}"

    write_file_atomic "${app_dir}/wg_inet.psk" "0600" "${psk_val}"$'\n'

    local ns_run="${GCM_NETNS_RUN_DIR:-/run/netns}"
    local ns_etc="${GCM_NETNS_ETC_DIR:-/etc/netns}"
    create_directory "${ns_run}" "${GCM_APPS_RUN_DIR}" "${ns_etc}/${ns}"
    if ! _ns_exists "${ns}"; then
        force_remove "${ns_run}/${ns}"
        _run_ip netns add "${ns}"
    fi
    _ns_ip "${ns}" link set lo up

    _ns_ip "${ns}" link del ws-pf 2>/dev/null || true
    _run_ip link del "app_tmp_${slot}" 2>/dev/null || true
    _run_ip link add "app_tmp_${slot}" type "${proto}"
    _apply_outer_wg_link "app_tmp_${slot}" "${proto}" "${app_mark}" \
        "${app_dir}/wg_inet.key" "${app_dir}/wg_inet.psk" "${peer_key}" \
        "${ep_ip}" "${ep_port}" "0.0.0.0/0" "${awg_json}"
    _run_ip link set "app_tmp_${slot}" netns "${ns}" name ws-pf
    _ns_ip "${ns}" addr add "${ws_v4}" dev ws-pf
    _ns_ip "${ns}" link set ws-pf mtu "${outer_mtu}" up
    _ns_ip "${ns}" route replace default dev ws-pf
    # Fail-closed fallback: drop traffic if ws-pf goes down or loses its route.
    _ns_ip "${ns}" route replace blackhole default metric 10000

    local vp_mtu=""
    if _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
        _wg_get_iface_mtu "${GCM_IF_P2P}" "" vp_mtu
    fi
    _run_ip link del "${vp_if}" 2>/dev/null || true
    _run_ip link add "${vp_if}" type veth peer name vp-host netns "${ns}"
    _run_ip addr add "${host_ip}/30" dev "${vp_if}"
    if [[ -n "${vp_mtu}" ]]; then
        _run_ip link set "${vp_if}" mtu "${vp_mtu}" up
    else
        _run_ip link set "${vp_if}" up
    fi
    _run_sysctl -w "net.ipv4.conf.${vp_if}.forwarding=1" >/dev/null
    # Allow host loopback (127.0.0.1) DNAT traffic to traverse vp_<slot>.
    _run_sysctl -w "net.ipv4.conf.${vp_if}.route_localnet=1" >/dev/null
    if ((allow_p2p == 1)) &&
        _run_ip link show dev "${GCM_IF_P2P}" >/dev/null 2>&1; then
        _run_sysctl -w "net.ipv4.conf.${GCM_IF_P2P}.forwarding=1" >/dev/null
    fi

    _ns_ip "${ns}" addr add "${app_ip}/30" dev vp-host
    if [[ -n "${vp_mtu}" ]]; then
        _ns_ip "${ns}" link set vp-host mtu "${vp_mtu}" up
    else
        _ns_ip "${ns}" link set vp-host up
    fi
    if ((allow_p2p == 1)); then
        _ns_ip "${ns}" route replace "${P2P_SUBNET}" via "${host_ip}" \
            dev vp-host
    fi

    local resolv_body="nameserver ${ws_dns}"$'\n'
    write_file_atomic "${ns_etc}/${ns}/resolv.conf" "0644" "${resolv_body}"
    write_file_atomic "${GCM_APPS_RUN_DIR}/${name}.resolv.conf" "0644" \
        "${resolv_body}"

    _app_apply_ns_nft "${ns}" "${allow_p2p}" "${host_ip}" \
        "${ports_csv}" "${ws_v4}"

    wg_wait_handshake_or_die ws-pf "${HANDSHAKE_WAIT_SEC}" "${ns}" \
        "${peer_key}" "${proto}" "ws-pf handshake for app '${name}'"
}

_app_up_commit() {
    local cfg_dir="$1" name="$2" ns="$3" slot="$4" vp_if="$5"
    local pending_file="$6" state_json="$7" out_aborted="$8"

    # Abort a watchdog restart if `gcm app down` removed the state file while
    # apps.lock was released, so the restart does not revive a stopped app.
    if ((${_GCM_APP_RESTART:-0} == 1)) &&
        [[ ! -r "${GCM_APPS_RUN_DIR}/${name}.json" ]]; then
        printf -v "${out_aborted}" '1'
        _app_teardown_ns "${name}" "${ns}" "${vp_if}" "app_tmp_${slot}" \
            "${pending_file}"
        _GCM_APP_UP_CTX[pending]=""
        _app_sync_root_nft "${cfg_dir}"
        _GCM_APP_UP_CTX[committed]=1
        return 0
    fi
    write_file_atomic "${GCM_APPS_RUN_DIR}/${name}.json" "0644" \
        "${state_json}"$'\n'
    force_remove "${pending_file}"
    _GCM_APP_UP_CTX[pending]=""
    _app_sync_root_nft "${cfg_dir}"
    _GCM_APP_UP_CTX[committed]=1
}

_app_up() {
    local name="$1"
    _app_validate_name "${name}"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq openssl base64 wg ip nft nsenter sysctl

    local cfg_dir="${GCM_CONFIG_DIR:-/etc/gcm}"
    local app_conf="${cfg_dir}/apps.d/${name}.conf"
    local app_dir="${cfg_dir}/apps.d/${name}"

    config_load "${cfg_dir}"
    local -A app_cfg=()
    config_load_app "${app_conf}" app_cfg
    _app_check_unique_slot "${cfg_dir}" "${name}" "${app_cfg[APP_SLOT]}" \
        "${app_cfg[APP_LOCAL_PORTS]}"

    local app_loc="${app_cfg[WS_LOCATION]}" app_port="${app_cfg[WS_PORT]}"
    local allow_p2p="${app_cfg[APP_ALLOW_P2P]}" slot="${app_cfg[APP_SLOT]}"
    local ports_csv="${app_cfg[APP_LOCAL_PORTS]}"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would start ns_app_${name} (slot=${slot})"
        return 0
    fi

    local -A app_auth=()
    config_load_auth "${app_dir}" app_auth
    [[ -n "${app_auth[SESSION_AUTH_HASH]}" &&
        -r "${app_dir}/wg_inet.key" ]] ||
        die "App '${name}' not logged in; run 'gcm app login ${name}'."

    local ns="ns_app_${name}"
    local apps_lock="${GCM_APPS_LOCK:-/run/gcm/apps.lock}"
    local pending_file="${GCM_APPS_RUN_DIR}/${name}.pending"
    local app_trap="" tmp_dir tmp_trap=""
    _app_up_reset_ctx
    gcm_push_trap "_app_up_cleanup" app_trap

    gcm_mktemp_dir tmp_dir tmp_trap
    local inv_dir="${tmp_dir}/inv"
    local node_f="${tmp_dir}/node.json"
    local init_f="${tmp_dir}/init.json"
    local awg_json="" proto="${WS_PROTOCOL:-wireguard}" cfg_hash
    cfg_hash="$(config_awg_fingerprint)"

    local app_mark host_ip app_ip
    _app_fwmark "${slot}" app_mark
    _app_slot_ips "${slot}" host_ip app_ip

    local app_pub=""
    app_pub="$(<"${app_dir}/wg_inet.pub")"
    local -A fetch_req=(
        [awg_json]=""
        [device_id]="${app_auth[DEVICE_ID_INET]}"
        [init_out]="${init_f}"
        [inv_dir]="${inv_dir}"
        [is_premium]="${app_auth[WS_IS_PREMIUM]}"
        [location]="${app_loc}"
        [login_cmd]="gcm app login ${name}"
        [node_out]="${node_f}"
        [pub_key]="${app_pub}"
        [require_p2p]=1
        [reuse_inv]=0
        [session_hash]="${app_auth[SESSION_AUTH_HASH]}"
        [state_dir]="${GCM_STATE_DIR:-/var/lib/gcm}"
        [tmp_dir]="${tmp_dir}"
        [ws_port]="${app_port}"
    )
    ws_provision_fetch_tunnel fetch_req
    awg_json="${fetch_req[awg_json]}"

    local -A prov=()
    ws_provision_parse_tunnel prov "${node_f}" "${init_f}" "${app_pub}" \
        "${app_mark}" "${awg_json}" 0 "ipv4" "app '${name}'"
    local ep_ip="${prov[ep_ip]}" ep_port="${prov[ep_port]}"
    local ws_v4="${prov[ip_v4]}" awg_s4="${prov[awg_s4]}"

    local vp_if="${GCM_APP_IF_PREFIX}${slot}"
    local restart_aborted=0
    with_flock "${apps_lock}" _app_up_reserve "${cfg_dir}" "${name}" \
        "${ns}" "${slot}" "${vp_if}" "${ports_csv}" "${pending_file}" \
        restart_aborted
    if ((restart_aborted == 1)); then
        _app_up_finish_traps "${tmp_dir}" "${tmp_trap}" "${app_trap}"
        log_info "App '${name}' stopped during restart; aborting restart."
        return 0
    fi

    _app_up_configure_net "${name}" "${ns}" "${app_dir}" "${slot}" \
        "${vp_if}" "${proto}" "${app_mark}" "${host_ip}" "${app_ip}" \
        "${allow_p2p}" "${ports_csv}" "${awg_json}" prov

    local state_json
    state_json="$(
        jq --null-input \
            --arg name "${name}" \
            --arg ns "${ns}" \
            --arg vp_if "${vp_if}" \
            --arg host_ip "${host_ip}" \
            --arg app_ip "${app_ip}" \
            --arg allow_p2p "${allow_p2p}" \
            --arg cfg_hash "${cfg_hash}" \
            --arg ports "${ports_csv}" \
            --arg proto "${proto}" \
            --arg ws_v4 "${ws_v4}" \
            --arg ep "${ep_ip}:${ep_port}" \
            --argjson awg_s4 "${awg_s4:-0}" \
            '{
                name: $name, ns: $ns, vp_if: $vp_if, host_ip: $host_ip,
                app_ip: $app_ip, allow_p2p: $allow_p2p, ports: $ports,
                ws_v4: $ws_v4, endpoint: $ep, protocol: $proto,
                awg_s4: $awg_s4, config_hash: $cfg_hash
            }'
    )"
    with_flock "${apps_lock}" _app_up_commit "${cfg_dir}" "${name}" \
        "${ns}" "${slot}" "${vp_if}" "${pending_file}" "${state_json}" \
        restart_aborted
    # Bail out if _app_up_commit saw `gcm app down` stop the app while
    # apps.lock was released, preventing a watchdog restart from reviving it.
    if ((restart_aborted == 1)); then
        _app_up_finish_traps "${tmp_dir}" "${tmp_trap}" "${app_trap}"
        log_info "App '${name}' stopped during restart; cleaned up."
        return 0
    fi

    _app_up_finish_traps "${tmp_dir}" "${tmp_trap}" "${app_trap}"
    log_info "Started app '${name}' (ns=${ns}, veth=${app_ip}, ws-pf=${ws_v4})."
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

    local ns="ns_app_${name}"
    local st_file="${GCM_APPS_RUN_DIR}/${name}.json"
    local vp_if="" tmp_if=""
    if [[ -r "${st_file}" ]]; then
        vp_if="$(jq -r '.vp_if // empty' "${st_file}" 2>/dev/null || true)"
    fi
    if [[ "${vp_if}" == vp_* ]]; then
        tmp_if="app_tmp_${vp_if#vp_}"
    fi

    _app_teardown_ns "${name}" "${ns}" "${vp_if}" "${tmp_if}" \
        "${GCM_APPS_RUN_DIR}/${name}.pending"
    _app_sync_root_nft "${GCM_CONFIG_DIR:-/etc/gcm}"
    log_info "Stopped app namespace ns_app_${name}."
}

_app_restart_one() {
    local name="$1"
    local st_file="${GCM_APPS_RUN_DIR}/${name}.json"
    local pending_file="${GCM_APPS_RUN_DIR}/${name}.pending"
    local apps_lock="${GCM_APPS_LOCK:-/run/gcm/apps.lock}"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        [[ -r "${st_file}" ]] || return 0
        _GCM_APP_RESTART=1 _app_up "${name}"
        return 0
    fi

    create_directory "${GCM_APPS_RUN_DIR}"
    local restart_lock="${GCM_APPS_RUN_DIR}/${name}.restart.lock"
    local restart_fd
    exec {restart_fd}>"${restart_lock}"
    if ! flock --nonblock "${restart_fd}"; then
        exec {restart_fd}>&-
        log_info "App '${name}' restart already in progress; skipping."
        return 0
    fi

    local should_restart=1
    _app_restart_check_state() {
        if [[ ! -r "${st_file}" ]]; then
            should_restart=0
            log_info "App '${name}' state removed; skipping restart."
        elif [[ -e "${pending_file}" ]]; then
            should_restart=0
            log_info "App '${name}' start already pending; skipping restart."
        fi
    }
    with_flock "${apps_lock}" _app_restart_check_state
    if ((should_restart == 0)); then
        flock -u "${restart_fd}" || true
        exec {restart_fd}>&-
        return 0
    fi

    _GCM_APP_RESTART=1 _app_up "${name}"
    flock -u "${restart_fd}" || true
    exec {restart_fd}>&-
}

_app_restart_batch() {
    (($# > 0)) || return 0
    local max_jobs="${GCM_APP_RESTART_CONCURRENCY:-4}"
    if [[ ! "${max_jobs}" =~ ^[1-9][0-9]*$ ]]; then
        max_jobs=4
    fi
    local -A pid_to_app=()
    local -A seen_apps=()
    local -a active_pids=()
    local batch_trap=""
    _GCM_APP_RESTART_PIDS=()
    gcm_push_trap "_app_restart_batch_cleanup" batch_trap

    _app_restart_reap_one() {
        local done_pid="" rc=0
        wait -n -p done_pid "${active_pids[@]}" || rc=$?
        if [[ -z "${done_pid}" ]]; then
            active_pids=()
            _GCM_APP_RESTART_PIDS=()
            return 0
        fi
        local app_n="${pid_to_app[${done_pid}]:-}"
        unset "pid_to_app[${done_pid}]"
        local -a next_pids=()
        local p
        for p in "${active_pids[@]}"; do
            [[ "${p}" == "${done_pid}" ]] || next_pids+=("${p}")
        done
        active_pids=("${next_pids[@]}")
        _GCM_APP_RESTART_PIDS=("${active_pids[@]}")
        if ((rc != 0)) && [[ -n "${app_n}" ]]; then
            log_warn "Failed to restart app '${app_n}' (rc=${rc})."
        fi
    }

    local name
    for name in "$@"; do
        [[ -n "${seen_apps[${name}]:-}" ]] && continue
        seen_apps["${name}"]=1
        while ((${#active_pids[@]} >= max_jobs)); do
            _app_restart_reap_one
        done
        (
            gcm_init_traps
            _app_restart_one "${name}"
        ) &
        local wpid="$!"
        pid_to_app["${wpid}"]="${name}"
        active_pids+=("${wpid}")
        _GCM_APP_RESTART_PIDS=("${active_pids[@]}")
    done

    while ((${#active_pids[@]} > 0)); do
        _app_restart_reap_one
    done

    _GCM_APP_RESTART_PIDS=()
    gcm_disarm_trap "${batch_trap}"
}

_app_reconcile_active() {
    local out_var="${1:-}"
    [[ -d "${GCM_APPS_RUN_DIR}" ]] || return 0
    compgen -G "${GCM_APPS_RUN_DIR}/*.json" >/dev/null || return 0
    local -a app_files=()
    local f
    for f in "${GCM_APPS_RUN_DIR}/"*.json; do
        [[ -r "${f}" ]] && app_files+=("${f}")
    done
    ((${#app_files[@]} > 0)) || return 0

    local jq_filter
    jq_filter='[(.name // ""), (.ns // ""), (.vp_if // ""),'
    jq_filter+=' (.allow_p2p // "0"), (.endpoint // ""),'
    jq_filter+=' ((.awg_s4 // 0) | tostring), (.config_hash // "")]'
    jq_filter+=' | join("|")'
    local -a app_records=()
    _app_load_run_records app_records "${jq_filter}" "${app_files[@]}"
    ((${#app_records[@]} > 0)) || return 0

    local p2p_mtu="" want_proto="${WS_PROTOCOL:-wireguard}" want_hash=""
    want_hash="$(config_awg_fingerprint)"
    _wg_host_links_snapshot
    p2p_mtu="${_GCM_HOST_LINK_MTU[${GCM_IF_P2P}]:-}"
    local p2p_fwd_checked=0
    local -a to_restart=()
    local info
    for info in "${app_records[@]}"; do
        local name ns vp_if allow_p2p ep ep_ip slot app_mark
        local awg_s4=0 prev_hash="" live_kind="" cur_mtu=""
        IFS='|' read -r name ns vp_if allow_p2p ep awg_s4 prev_hash \
            <<<"${info}"
        [[ -n "${name}" && -n "${ns}" && -n "${vp_if}" ]] || continue
        slot="${vp_if#"${GCM_APP_IF_PREFIX}"}"
        if ((p2p_fwd_checked == 0)) && [[ "${allow_p2p}" == "1" ]] &&
            [[ -n "${p2p_mtu}" ]]; then
            p2p_fwd_checked=1
            local proc_sys="${GCM_PROC_SYS_DIR:-/proc/sys}"
            local fwd_proc="${proc_sys}/net/ipv4/conf/${GCM_IF_P2P}/forwarding"
            local fwd_val=""
            [[ -r "${fwd_proc}" ]] && fwd_val="$(<"${fwd_proc}")"
            if [[ "${fwd_val}" != "1" ]]; then
                _run_sysctl -w "net.ipv4.conf.${GCM_IF_P2P}.forwarding=1" \
                    >/dev/null 2>&1 || true
            fi
        fi
        _wg_link_kind_mtu ws-pf "${ns}" live_kind cur_mtu
        if [[ -z "${live_kind}" || "${live_kind}" != "${want_proto}" ||
            (-n "${prev_hash}" && "${prev_hash}" != "${want_hash}") ]] ||
            wg_has_stale_handshake "${HANDSHAKE_STALE_SEC:-180}" \
                ws-pf "${ns}" "" "${live_kind}"; then
            log_warn "App '${name}' ws-pf missing, changed, or stale;" \
                "restarting."
            to_restart+=("${name}")
            continue
        fi
        ep_ip="${ep%:*}"
        if is_valid_ipv4 "${ep_ip}" && [[ "${slot}" =~ ^[0-9]+$ ]]; then
            _app_fwmark "${slot}" app_mark
            local wan_mtu=""
            wg_compute_outer_mtu "${ep_ip}" "${app_mark}" "${awg_s4}" wan_mtu
            if [[ -n "${cur_mtu}" && "${cur_mtu}" != "${wan_mtu}" ]]; then
                _ns_ip "${ns}" link set ws-pf mtu "${wan_mtu}"
            fi
        fi
        if [[ -n "${p2p_mtu}" ]]; then
            local cur_vp="${_GCM_HOST_LINK_MTU[${vp_if}]:-}"
            if [[ -n "${cur_vp}" && "${cur_vp}" != "${p2p_mtu}" ]]; then
                _run_ip link set "${vp_if}" mtu "${p2p_mtu}" 2>/dev/null || true
                _ns_ip "${ns}" link set vp-host mtu "${p2p_mtu}" \
                    2>/dev/null || true
            fi
        fi
    done
    _wg_host_links_clear
    if [[ -n "${out_var}" ]]; then
        if ((${#to_restart[@]} > 0)); then
            local -n _ara_out="${out_var}"
            _ara_out+=("${to_restart[@]}")
        fi
    elif ((${#to_restart[@]} > 0)); then
        _app_restart_batch "${to_restart[@]}"
    fi
}

_app_status() {
    local -a state_files=()
    local f
    if [[ -d "${GCM_APPS_RUN_DIR}" ]]; then
        for f in "${GCM_APPS_RUN_DIR}/"*.json; do
            [[ -r "${f}" ]] && state_files+=("${f}")
        done
    fi
    if ((${#state_files[@]} == 0)); then
        printf 'No active app namespaces.\n'
        return 0
    fi
    if ((${#state_files[@]} > 1)); then
        mapfile -t state_files < <(
            printf '%s\n' "${state_files[@]}" | LC_ALL=C sort
        )
    fi

    local jq_ns_filter
    jq_ns_filter='[input_filename, ((.ns // "") | tostring)] |'
    jq_ns_filter+=' if any(.[]; test("[|\\r\\n]")) then'
    jq_ns_filter+=' error("delimiter") else join("|") end'

    local -a ns_records=()
    _app_load_run_records ns_records "${jq_ns_filter}" "${state_files[@]}"
    if ((${#ns_records[@]} == 0)); then
        printf 'No active app namespaces.\n'
        return 0
    fi

    local now_s
    printf -v now_s '%(%s)T' -1

    local -a valid_files=()
    local -a meta_args=()
    local prev_src="" rec
    for rec in "${ns_records[@]}"; do
        local src="" ns="" kind="" mtu="" hs_age="null" hs_ts=""
        local mtu_json="null"
        IFS='|' read -r src ns <<<"${rec}"
        if [[ "${src}" != "${prev_src}" ]]; then
            valid_files+=("${src}")
            prev_src="${src}"
        fi
        if [[ -n "${ns}" ]]; then
            _wg_link_kind_mtu ws-pf "${ns}" kind mtu
            IFS=$'\t' read -r _ hs_ts \
                < <(_wg_latest_handshakes ws-pf "${ns}" "${kind}") || true
            if [[ "${hs_ts}" =~ ^[0-9]+$ ]] && ((10#${hs_ts} > 0)); then
                hs_age="$((now_s - 10#${hs_ts}))"
            fi
        fi
        if [[ "${mtu}" =~ ^[0-9]+$ ]] && ((10#${mtu} > 0)); then
            mtu_json="$((10#${mtu}))"
        fi
        meta_args+=("${kind}" "${mtu_json}" "${hs_age}")
    done

    local meta_json
    meta_json="$(
        jq --null-input \
            '[range(0; $ARGS.positional | length; 3) | {
                kind: $ARGS.positional[.],
                mtu: ($ARGS.positional[. + 1] | fromjson),
                latest_handshake_age_sec: ($ARGS.positional[. + 2] | fromjson)
            }]' --args "${meta_args[@]}"
    )"

    jq -c -n \
        --argjson meta "${meta_json}" \
        'foreach inputs as $doc (-1; . + 1; $doc + $meta[.])' \
        "${valid_files[@]}"
}

_app_usage() {
    printf '%s\n' \
        'Usage: gcm app <action> [args]' \
        '' \
        'Actions:' \
        '  down <name>             Tear down isolated app namespace' \
        '  login <name> [opts]     Authenticate dedicated Windscribe slot' \
        '  logout <name> [opts]    Revoke app Windscribe session' \
        '  status                  List active app namespaces' \
        '  up <name>               Start isolated app namespace and NAT rules'
}

gcm_cmd_app() {
    if (($# == 0)); then
        _app_usage >&2
        return 2
    fi
    local action="$1"
    shift
    case "${action}" in
    down)
        if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ||
            "${1:-}" == "help" ]]; then
            printf 'Usage: gcm app down <name>\n'
            return 0
        fi
        (($# == 1)) || die "Usage: gcm app down <name>"
        with_flock "${GCM_APPS_LOCK:-/run/gcm/apps.lock}" _app_down "$1"
        ;;
    login)
        (($# >= 1)) || die "Usage: gcm app login <name> [options]"
        _app_login "$@"
        ;;
    logout)
        (($# >= 1)) || die "Usage: gcm app logout <name> [-p|--purge-keys]"
        _app_logout "$@"
        ;;
    status)
        if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ||
            "${1:-}" == "help" ]]; then
            printf 'Usage: gcm app status\n'
            return 0
        fi
        (($# == 0)) || die "Usage: gcm app status"
        _app_status
        ;;
    up)
        if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ||
            "${1:-}" == "help" ]]; then
            printf 'Usage: gcm app up <name>\n'
            return 0
        fi
        (($# == 1)) || die "Usage: gcm app up <name>"
        _app_up "$1"
        ;;
    -h | --help | help) _app_usage ;;
    *) die "Unknown app action '${action}'. Run 'gcm app --help'." ;;
    esac
}
