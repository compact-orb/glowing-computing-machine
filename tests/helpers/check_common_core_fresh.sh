#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

mode="${1:?mode required}"
repo="${2:?repo required}"

case "${mode}" in
resolvers)
    unset GCM_RUN_DIR GCM_APPS_LOCK GCM_RECONCILE_LOCK GCM_P2P_SYNC_LOCK \
        GCM_APPS_RUN_DIR GCM_UNBOUND_CONF
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"

    p=""
    gcm_apps_lock_path p
    [[ "${p}" == "/run/gcm/apps.lock" ]]
    gcm_reconcile_lock_path p
    [[ "${p}" == "/run/gcm/reconcile.lock" ]]
    gcm_p2p_sync_lock_path p
    [[ "${p}" == "/run/gcm/p2p_sync.lock" ]]
    gcm_apps_run_dir_path p
    [[ "${p}" == "/run/gcm/apps" ]]
    gcm_unbound_conf_path p
    [[ "${p}" == "/run/gcm/unbound.conf" ]]

    # Dynamic GCM_RUN_DIR update after sourcing lib/common.sh.
    export GCM_RUN_DIR="/tmp/gcm_custom_run"
    gcm_apps_lock_path p
    [[ "${p}" == "/tmp/gcm_custom_run/apps.lock" ]]
    gcm_reconcile_lock_path p
    [[ "${p}" == "/tmp/gcm_custom_run/reconcile.lock" ]]
    gcm_p2p_sync_lock_path p
    [[ "${p}" == "/tmp/gcm_custom_run/p2p_sync.lock" ]]
    gcm_apps_run_dir_path p
    [[ "${p}" == "/tmp/gcm_custom_run/apps" ]]
    gcm_unbound_conf_path p
    [[ "${p}" == "/tmp/gcm_custom_run/unbound.conf" ]]
    [[ "$(gcm_apps_lock_path)" == "/tmp/gcm_custom_run/apps.lock" ]]

    # Empty GCM_RUN_DIR falls back safely to /run/gcm.
    export GCM_RUN_DIR=""
    gcm_apps_lock_path p
    [[ "${p}" == "/run/gcm/apps.lock" ]]

    # Explicit overrides take precedence over GCM_RUN_DIR.
    export GCM_RUN_DIR="/tmp/gcm_custom_run"
    export GCM_APPS_LOCK="/tmp/ov/a.lock"
    export GCM_RECONCILE_LOCK="/tmp/ov/r.lock"
    export GCM_P2P_SYNC_LOCK="/tmp/ov/s.lock"
    export GCM_APPS_RUN_DIR="/tmp/ov/apps"
    export GCM_UNBOUND_CONF="/tmp/ov/u.conf"
    gcm_apps_lock_path p
    [[ "${p}" == "/tmp/ov/a.lock" ]]
    gcm_reconcile_lock_path p
    [[ "${p}" == "/tmp/ov/r.lock" ]]
    gcm_p2p_sync_lock_path p
    [[ "${p}" == "/tmp/ov/s.lock" ]]
    gcm_apps_run_dir_path p
    [[ "${p}" == "/tmp/ov/apps" ]]
    gcm_unbound_conf_path p
    [[ "${p}" == "/tmp/ov/u.conf" ]]
    ;;
fn_source)
    dir_f="${3:?dir_f required}"
    _fn_load_and_mktemp() {
        # shellcheck source=../../lib/common.sh
        source "${repo}/lib/common.sh"
        gcm_init_traps
        local d=""
        gcm_mktemp_dir d
        printf '%s\n' "${d}" >"${dir_f}"
    }
    _fn_load_and_mktemp
    declare -p _GCM_TRAP_ORDER >/dev/null
    ((${#_GCM_TRAP_ORDER[@]} > 0))
    created="$(<"${dir_f}")"
    [[ -d "${created}" ]]
    ;;
*)
    printf 'Unknown check_common_core_fresh mode: %s\n' "${mode}" >&2
    exit 2
    ;;
esac
