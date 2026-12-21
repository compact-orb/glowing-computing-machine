# shellcheck shell=bash
# Shared network command wrappers and per-app interface/subnet constants.

[[ -n "${_GCM_NET_EXEC_LOADED:-}" ]] && return 0
readonly _GCM_NET_EXEC_LOADED=1

# shellcheck disable=SC2034
readonly GCM_APP_IF_PREFIX="vp_"
# shellcheck disable=SC2034
readonly GCM_APP_SUBNET="169.254.240.0/22"
# shellcheck disable=SC2034
readonly GCM_APP_SUBNET_PREFIX="169.254.240"

_run_ip() {
    log_debug "ip $*"
    ip "$@"
}

_run_nft() {
    log_debug "nft $*"
    nft "$@"
}
