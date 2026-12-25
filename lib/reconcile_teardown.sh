# shellcheck shell=bash
# System tunnel, namespace, policy-routing, firewall, and DNS teardown.

[[ -n "${_GCM_RECONCILE_TEARDOWN_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILE_TEARDOWN_LOADED=1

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
if [[ -z "${_GCM_ROUTING_FW_LOADED:-}" ]]; then
    # shellcheck source=../lib/routing_fw.sh
    source "${GCM_LIB_DIR}/routing_fw.sh"
fi
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
fi

if [[ -z "${GCM_RECONCILE_LOCK:-}" ]]; then
    gcm_reconcile_lock_path GCM_RECONCILE_LOCK
fi
readonly GCM_RECONCILE_LOCK
readonly -a _GCM_RECONCILE_FP_DOMAINS=(
    wg_peers dns_guard wg_raw_pre dns_apply apps_nft
)

_reconcile_teardown_ws_links() {
    local revert_dns="${1:-0}"
    if ((revert_dns == 1)); then
        dns_revert "${GCM_IF_INET}" || true
    fi
    _run_ip link del "${GCM_IF_INET}" 2>/dev/null || true
    _ns_ip "${GCM_P2P_NS}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
    _run_ip netns del "${GCM_P2P_NS}" 2>/dev/null || true
}

_teardown_system_impl() {
    config_load "${GCM_CONFIG_DIR}" || return 1
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would tear down tunnels, ns_p2p, policy rules," \
            "and nftables."
        return 0
    fi
    local failed=0
    dns_revert "${GCM_IF_INET}" || failed=1
    dns_revert "${GCM_IF_P2P}" || failed=1
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop gcm-unbound.service 2>/dev/null || true
    fi
    force_remove "${GCM_UNBOUND_CONF}" "${GCM_STATE_DIR}/p2p_endpoint" \
        "${GCM_STATE_DIR}/p2p_endpoint.refresh" || failed=1
    _gcm_fp_clear "${_GCM_RECONCILE_FP_DOMAINS[@]}" || failed=1
    rules_teardown || failed=1
    fw_teardown || failed=1
    _run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
    _reconcile_teardown_ws_links 0
    ((failed == 0)) || return 1
    log_info "Tunnel, namespace, policy rules, firewall, and DNS removed."
}
