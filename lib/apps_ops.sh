# shellcheck shell=bash
# Per-app parallel restarts, delta reconciliation, status telemetry, and CLI.

[[ -n "${_GCM_APPS_OPS_LOADED:-}" ]] && return 0
readonly _GCM_APPS_OPS_LOADED=1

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
if [[ -z "${_GCM_APPS_LIFECYCLE_LOADED:-}" ]]; then
    # shellcheck source=../lib/apps_lifecycle.sh
    source "${GCM_LIB_DIR}/apps_lifecycle.sh"
fi

declare -a _GCM_APP_RESTART_PIDS=()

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

_app_restart_check_state() {
    local name="$1" st_file="$2" pending_file="$3" out_var="$4"
    if [[ ! -r "${st_file}" ]]; then
        printf -v "${out_var}" '0'
        log_info "App '${name}' state removed; skipping restart."
    elif [[ -e "${pending_file}" ]]; then
        printf -v "${out_var}" '0'
        log_info "App '${name}' start already pending; skipping restart."
    fi
}

_app_restart_one() {
    local name="$1"
    local st_file="${GCM_APPS_RUN_DIR}/${name}.json"
    local pending_file="${GCM_APPS_RUN_DIR}/${name}.pending"
    local apps_lock="${GCM_APPS_LOCK:-/run/gcm/apps.lock}"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        [[ -r "${st_file}" ]] || return 0
        _app_up "${name}" 1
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
    with_flock "${apps_lock}" _app_restart_check_state \
        "${name}" "${st_file}" "${pending_file}" should_restart
    if ((should_restart == 0)); then
        flock -u "${restart_fd}" || true
        exec {restart_fd}>&-
        return 0
    fi

    _app_up "${name}" 1
    flock -u "${restart_fd}" || true
    exec {restart_fd}>&-
}

_app_restart_reap_pid() {
    local -n _arp_pids="${1:?missing pids array}"
    local -n _arp_map="${2:?missing pid map}"
    local done_pid="${3:?missing pid}"
    local rc=0
    wait "${done_pid}" || rc=$?
    local app_n="${_arp_map[${done_pid}]:-}"
    unset "_arp_map[${done_pid}]"
    local -a next_pids=()
    local p
    for p in "${_arp_pids[@]}"; do
        [[ "${p}" == "${done_pid}" ]] || next_pids+=("${p}")
    done
    _arp_pids=("${next_pids[@]}")
    _GCM_APP_RESTART_PIDS=("${_arp_pids[@]}")
    if ((rc != 0)) && [[ -n "${app_n}" ]]; then
        log_warn "Failed to restart app '${app_n}' (rc=${rc})."
    fi
}

_app_restart_reap_one() {
    local -n _arr_pids="${1:?missing pids array}"
    local _arr_map_name="${2:?missing pid map}"
    local done_pid=""
    if ((${#_arr_pids[@]} == 0)); then
        _GCM_APP_RESTART_PIDS=()
        return 0
    fi
    if ((${#_arr_pids[@]} == 1)) || [[ ! -r /proc/self/stat ]]; then
        done_pid="${_arr_pids[0]}"
    else
        local p st rest p_state p_ppid
        while [[ -z "${done_pid}" ]]; do
            for p in "${_arr_pids[@]}"; do
                st=""
                if ! IFS= read -r st 2>/dev/null <"/proc/${p}/stat"; then
                    done_pid="${p}"
                    break
                fi
                rest="${st##*) }"
                p_state=""
                p_ppid=""
                IFS=' ' read -r p_state p_ppid _ <<<"${rest}" || true
                if [[ "${p_state}" == [ZXx] ||
                    "${p_ppid}" != "${BASHPID}" ]]; then
                    done_pid="${p}"
                    break
                fi
            done
            [[ -n "${done_pid}" ]] || sleep 0.05
        done
    fi
    _app_restart_reap_pid "$1" "${_arr_map_name}" "${done_pid}"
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

    local name
    for name in "$@"; do
        [[ -n "${seen_apps[${name}]:-}" ]] && continue
        seen_apps["${name}"]=1
        while ((${#active_pids[@]} >= max_jobs)); do
            _app_restart_reap_one active_pids pid_to_app
        done
        (
            gcm_init_traps
            _app_restart_one "${name}"
        ) &
        local wpid="$!"
        # shellcheck disable=SC2034
        pid_to_app["${wpid}"]="${name}"
        active_pids+=("${wpid}")
        _GCM_APP_RESTART_PIDS=("${active_pids[@]}")
    done

    while ((${#active_pids[@]} > 0)); do
        _app_restart_reap_pid active_pids pid_to_app "${active_pids[0]}"
    done

    _GCM_APP_RESTART_PIDS=()
    gcm_disarm_trap "${batch_trap}"
}

_app_reconcile_active() {
    local out_var="${1:-}"
    local -a app_files=()
    _app_list_state_files app_files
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
    _app_list_state_files state_files
    if ((${#state_files[@]} == 0)); then
        printf 'No active app namespaces.\n'
        return 0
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
        (($# >= 1)) || die \
            "Usage: gcm app login <name>" \
            "[-f|--force-init] [-u|--username <user>]"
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
