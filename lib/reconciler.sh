# shellcheck shell=bash
# Compatibility facade loading reconciler teardown, init, delta, and CLI
# modules.

[[ -n "${_GCM_RECONCILER_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILER_LOADED=1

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
if [[ -z "${_GCM_RECONCILE_TEARDOWN_LOADED:-}" ]]; then
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${GCM_LIB_DIR}/reconcile_teardown.sh"
fi
if [[ -z "${_GCM_RECONCILE_INIT_LOADED:-}" ]]; then
    # shellcheck source=../lib/reconcile_init.sh
    source "${GCM_LIB_DIR}/reconcile_init.sh"
fi
if [[ -z "${_GCM_RECONCILE_DELTA_LOADED:-}" ]]; then
    # shellcheck source=../lib/reconcile_delta.sh
    source "${GCM_LIB_DIR}/reconcile_delta.sh"
fi
if [[ -z "${_GCM_RECONCILE_CLI_LOADED:-}" ]]; then
    # shellcheck source=../lib/reconcile_cli.sh
    source "${GCM_LIB_DIR}/reconcile_cli.sh"
fi
