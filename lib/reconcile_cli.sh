# shellcheck shell=bash
# Lazy CLI lifecycle entrypoints for reconcile, switch, connect, and disconnect.

[[ -n "${_GCM_RECONCILE_CLI_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILE_CLI_LOADED=1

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
if [[ -z "${_GCM_COMMON_LOADED:-}" ]]; then
    # shellcheck source=../lib/common.sh
    source "${GCM_LIB_DIR}/common.sh"
fi
if [[ -z "${_GCM_CONFIG_LOADED:-}" ]]; then
    # shellcheck source=../lib/config.sh
    source "${GCM_LIB_DIR}/config.sh"
fi

_reconcile_cli_load_submodule() {
    local submod="${1:?missing submodule}"
    local guard="_GCM_${submod^^}_LOADED"
    [[ -z "${!guard:-}" ]] || return 0
    # shellcheck source=/dev/null
    source "${GCM_LIB_DIR}/${submod}.sh"
}

_reconcile_cli_maybe_load_apps() {
    [[ -z "${_GCM_APPS_PF_LOADED:-}" ]] || return 0
    if declare -F _app_reconcile_active >/dev/null 2>&1 ||
        declare -F _app_sync_root_nft >/dev/null 2>&1 ||
        declare -F _app_restart_batch >/dev/null 2>&1; then
        return 0
    fi
    local apps_run_dir="" apps_fp=""
    gcm_apps_run_dir_path apps_run_dir
    apps_fp="$(_gcm_fp_path apps_nft)"
    if compgen -G "${apps_run_dir}/*.json" >/dev/null ||
        [[ -e "${apps_fp}" ]]; then
        _reconcile_cli_load_submodule "apps_pf"
    fi
}

gcm_cmd_reconcile() {
    local mode_boot_lock=0 mode_delta=0 mode_init=0 mode_inet_only=0
    cli_reset
    cli_set_help "Usage: gcm reconcile [options]"
    cli_define_flag "mode_boot_lock" "-b|--boot-lock" \
        "Install fail-closed early-boot kill-switch nftables ruleset" 0
    cli_define_flag "mode_delta" "-d|--delta" \
        "Run incremental handshake/MTU/peer reconciliation (default)" 0
    cli_define_flag "mode_inet_only" "-I|--inet-only" \
        "Reconcile ws-inet only while preserving ws-p2p/wg-p2p" 0
    cli_define_flag "mode_init" "-i|--init" \
        "Initialize tunnels, namespace, rules, firewall, and DNS" 0
    cli_parse "$@"
    if ((mode_boot_lock + mode_delta + mode_init + mode_inet_only > 1)); then
        die "Specify at most one of --boot-lock, --delta, --inet-only," \
            "or --init"
    fi
    local mode="delta"
    ((mode_boot_lock == 1)) && mode="boot_lock"
    ((mode_init == 1)) && mode="init"
    ((mode_inet_only == 1)) && mode="inet_only"
    ((GCM_DRY_RUN == 1)) || require_root
    if [[ "${mode}" == "boot_lock" ]]; then
        require_commands nft flock
        _reconcile_cli_load_submodule "reconcile_teardown"
        config_load "${GCM_CONFIG_DIR}"
        with_flock "${GCM_RECONCILE_LOCK}" fw_apply_boot_lock
        return 0
    fi
    require_commands curl jq openssl base64 wg ip nft nsenter flock awk
    local -a _gcm_p2p_sync=()
    case "${mode}" in
    init)
        _reconcile_cli_load_submodule "reconcile_init"
        with_flock "${GCM_RECONCILE_LOCK}" _reconcile_init_impl _gcm_p2p_sync
        ;;
    delta)
        _reconcile_cli_load_submodule "reconcile_delta"
        _reconcile_cli_maybe_load_apps
        local -a _gcm_delta_restart_apps=()
        with_flock "${GCM_RECONCILE_LOCK}" _reconcile_delta_impl \
            _gcm_delta_restart_apps _gcm_p2p_sync
        if ((${#_gcm_delta_restart_apps[@]} > 0)) &&
            declare -F _app_restart_batch >/dev/null 2>&1; then
            _app_restart_batch "${_gcm_delta_restart_apps[@]}"
        fi
        ;;
    inet_only)
        _reconcile_cli_load_submodule "reconcile_init"
        with_flock "${GCM_RECONCILE_LOCK}" _reconcile_inet_only_impl \
            _gcm_p2p_sync
        ;;
    esac
    if ((${#_gcm_p2p_sync[@]} > 0)); then
        _p2p_sync_endpoint_deferred "${_gcm_p2p_sync[@]}" || true
    fi
}

gcm_cmd_switch() {
    local loc=""
    cli_reset
    cli_set_help "Usage: gcm switch [options]"
    cli_define_option "loc" "-l|--location" \
        "Target Windscribe host, IP, nick, city, IATA, or CC" 1
    cli_parse "$@"
    ((GCM_DRY_RUN == 1)) || require_root
    GCM_SWITCH_LOCATION="${loc}" gcm_cmd_reconcile --inet-only
}

gcm_cmd_connect() {
    local fg=0
    cli_reset
    cli_set_help "Usage: gcm connect [options]"
    cli_define_flag "fg" "-f|--foreground" \
        "Run tunnel reconciler in foreground instead of systemd" 0
    cli_parse "$@"
    ((GCM_DRY_RUN == 1)) || require_root
    if ((fg == 1)); then
        _reconcile_cli_load_submodule "reconcile_delta"
        gcm_push_trap "gcm_cmd_disconnect --system"
        gcm_cmd_reconcile --init
        log_info "Foreground tunnel active; press Ctrl-C or send SIGTERM" \
            "to stop."
        while true; do
            gcm_interruptible_sleep 45
            local rc=0 delta_pid="" delta_trap=""
            # Run delta in a backgrounded subshell and wait on delta_pid so
            # Bash preserves set -e inside it; gcm_init_traps resets inherited
            # parent traps while the parent LIFO trap reaps delta_pid on exit.
            (
                gcm_init_traps
                gcm_cmd_reconcile --delta
            ) &
            delta_pid="$!"
            [[ "${delta_pid}" =~ ^[0-9]+$ ]] ||
                die "Invalid delta PID '${delta_pid}'."
            gcm_push_trap "gcm_terminate_pids ${delta_pid}" delta_trap
            wait "${delta_pid}" || rc=$?
            if ((rc != 0)); then
                gcm_terminate_pids "${delta_pid}"
            fi
            gcm_disarm_trap "${delta_trap}"
            ((rc == 0)) || log_warn "Foreground delta failed; will retry."
        done
    else
        ((GCM_DRY_RUN == 1)) && {
            log_info "Dry-run: would enable and start gcm-tunnel.service"
            return 0
        }
        log_info "Starting gcm-tunnel.service (may take up to 240s)..."
        systemctl enable --now gcm-tunnel.service
        systemctl start gcm-reconcile.path gcm-reconcile-watchdog.timer ||
            log_warn "Failed to start gcm-reconcile.path or" \
                "gcm-reconcile-watchdog.timer; check" \
                "'systemctl status gcm-reconcile.path" \
                "gcm-reconcile-watchdog.timer'."
        if [[ -f "${GCM_CONFIG_DIR}/p2p.token" ]]; then
            systemctl start gcm-sync.service
        fi
    fi
}

gcm_cmd_disconnect() {
    local sys_mode=0
    cli_reset
    cli_set_help "Usage: gcm disconnect [options]"
    cli_define_flag "sys_mode" "-s|--system" \
        "Tear down interfaces, netns, policy rules, nftables, and DNS" 0
    cli_parse "$@"
    ((GCM_DRY_RUN == 1)) || require_root
    if ((sys_mode == 1)); then
        require_commands ip nft wg
        _reconcile_cli_load_submodule "reconcile_teardown"
        with_flock "${GCM_RECONCILE_LOCK}" _teardown_system_impl
    else
        ((GCM_DRY_RUN == 1)) && {
            log_info "Dry-run: would disable and stop gcm-tunnel.service"
            return 0
        }
        systemctl stop gcm-reconcile-watchdog.timer gcm-watchdog.service \
            gcm-resume.service gcm-sync.service 2>/dev/null || true
        systemctl disable --now gcm-tunnel.service
        systemctl stop gcm-boot-killswitch.service 2>/dev/null || true
    fi
}
