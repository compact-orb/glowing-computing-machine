#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

mode="${1:?mode required}"
repo="${REPO_ROOT:?REPO_ROOT required}"

case "${mode}" in
direct)
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"
    gcm_init_traps
    gcm_push_trap 'printf '\''first\n'\'' >> "${MARKER_FILE}"'
    gcm_push_trap 'printf '\''second\n'\'' >> "${MARKER_FILE}"'
    gcm_interruptible_sleep 30
    ;;
backoff)
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"
    # shellcheck source=../../lib/config.sh
    source "${repo}/lib/config.sh"
    # shellcheck source=../../lib/p2p_sync.sh
    source "${repo}/lib/p2p_sync.sh"
    gcm_init_traps
    gcm_push_trap 'printf '\''first\n'\'' >> "${MARKER_FILE}"'
    gcm_push_trap 'printf '\''second\n'\'' >> "${MARKER_FILE}"'
    _p2p_backoff_sleep 30
    ;;
usr1)
    export GCM_STRICT_TRAPS=1
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"
    gcm_init_traps
    usr1_seen=0
    trap 'usr1_seen=1' USR1
    rc=0
    gcm_interruptible_sleep 30 || rc=$?
    printf 'rc=%d usr1=%d traps=%d\n' \
        "${rc}" "${usr1_seen}" "${#_GCM_TRAP_CMDS[@]}" >"${OUT_FILE}"
    ;;
fg_delta_sig)
    export GCM_STRICT_TRAPS=1
    export GCM_DRY_RUN=0
    # shellcheck source=../../lib/reconciler.sh
    source "${repo}/lib/reconciler.sh"
    gcm_init_traps
    _orig_isleep="$(declare -f gcm_interruptible_sleep)"
    eval "_real_${_orig_isleep}"
    gcm_interruptible_sleep() {
        [[ "${1:-}" == "45" ]] && return 0
        _real_gcm_interruptible_sleep "$@"
    }
    require_root() { :; }
    require_commands() { :; }
    reconcile_init_impl() {
        printf 'init\n' >>"${EVENT_LOG}"
    }
    reconcile_delta_impl() {
        local -n _r="$1" _p="$2"
        # shellcheck disable=SC2034
        _r=("app1")
        # shellcheck disable=SC2034
        _p=("198.51.100.1")
        gcm_push_trap 'printf '\''delta_cleanup\n'\'' >>"${EVENT_LOG}"'
        printf 'delta_enter\n' >>"${EVENT_LOG}"
        printf '%s\n' "${BASHPID}" >"${DELTA_PID_FILE}.tmp"
        mv -f "${DELTA_PID_FILE}.tmp" "${DELTA_PID_FILE}"
        gcm_interruptible_sleep 30
    }
    app_restart_batch() {
        printf 'app_restart_batch\n' >>"${EVENT_LOG}"
    }
    p2p_sync_endpoint_deferred() {
        printf 'p2p_sync_endpoint_deferred\n' >>"${EVENT_LOG}"
    }
    teardown_system_impl() {
        printf 'teardown_start\n' >>"${EVENT_LOG}"
    }
    gcm_cmd_connect --foreground
    ;;
fg_delta_balance)
    export GCM_STRICT_TRAPS=1
    export GCM_DRY_RUN=0
    # shellcheck source=../../lib/reconciler.sh
    source "${repo}/lib/reconciler.sh"
    gcm_init_traps
    _orig_isleep="$(declare -f gcm_interruptible_sleep)"
    eval "_real_${_orig_isleep}"
    iter=0
    usr1_seen=0
    trap 'usr1_seen=1' USR1
    gcm_interruptible_sleep() {
        if [[ "${1:-}" == "45" ]]; then
            iter=$((iter + 1))
            if ((iter == 4)); then
                printf 'iter=%d traps=%d usr1=%d\n' \
                    "${iter}" "${#_GCM_TRAP_CMDS[@]}" "${usr1_seen}" \
                    >>"${TRAP_LOG}"
                exit 0
            fi
            printf 'iter=%d traps=%d\n' \
                "${iter}" "${#_GCM_TRAP_CMDS[@]}" >>"${TRAP_LOG}"
            return 0
        fi
        _real_gcm_interruptible_sleep "$@"
    }
    require_root() { :; }
    require_commands() { :; }
    reconcile_init_impl() { :; }
    reconcile_delta_impl() {
        case "${iter}" in
        1) return 0 ;;
        2) return 1 ;;
        3)
            printf '%s\n' "${BASHPID}" >"${DELTA_PID_FILE}.tmp"
            mv -f "${DELTA_PID_FILE}.tmp" "${DELTA_PID_FILE}"
            gcm_interruptible_sleep 30
            ;;
        esac
    }
    teardown_system_impl() { :; }
    gcm_cmd_connect --foreground
    ;;
fg_delta_ext)
    export GCM_STRICT_TRAPS=1
    export GCM_DRY_RUN=0
    # shellcheck source=../../lib/reconciler.sh
    source "${repo}/lib/reconciler.sh"
    gcm_init_traps
    gcm_interruptible_sleep() {
        [[ "${1:-}" == "45" ]] && return 0
        return 0
    }
    require_root() { :; }
    require_commands() { :; }
    reconcile_init_impl() {
        printf 'init\n' >>"${EVENT_LOG}"
    }
    reconcile_delta_impl() {
        # shellcheck disable=SC2178
        local -n _r="$1" _p="$2"
        # shellcheck disable=SC2034
        _r=("app1")
        # shellcheck disable=SC2034
        _p=("198.51.100.1")
        gcm_push_trap 'printf '\''delta_cleanup\n'\'' >>"${EVENT_LOG}"'
        printf 'delta_enter\n' >>"${EVENT_LOG}"
        printf '%s\n' "${BASHPID}" >"${DELTA_PID_FILE}.tmp"
        mv -f "${DELTA_PID_FILE}.tmp" "${DELTA_PID_FILE}"
        sleep 30
    }
    app_restart_batch() {
        printf 'app_restart_batch\n' >>"${EVENT_LOG}"
    }
    p2p_sync_endpoint_deferred() {
        printf 'p2p_sync_endpoint_deferred\n' >>"${EVENT_LOG}"
    }
    teardown_system_impl() {
        printf 'teardown_start\n' >>"${EVENT_LOG}"
    }
    gcm_cmd_connect --foreground
    ;;
*)
    printf 'Unknown interruptible_sleep_worker mode: %s\n' "${mode}" >&2
    exit 2
    ;;
esac
