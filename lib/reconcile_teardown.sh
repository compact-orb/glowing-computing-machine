# shellcheck shell=bash
# System tunnel, namespace, policy-routing, firewall, and DNS teardown.

[[ -n "${_GCM_RECONCILE_TEARDOWN_LOADED:-}" ]] && return 0
readonly _GCM_RECONCILE_TEARDOWN_LOADED=1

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
    wg_peers dns_guard wg_raw_pre ims_fw dns_apply apps_nft android_rules
)

reconcile_teardown_ws_inet() {
    local revert_dns="${1:-0}"
    if ((revert_dns == 1)); then
        dns_revert "${GCM_IF_INET}" || true
    fi
    run_ip link del "${GCM_IF_INET}" 2>/dev/null || true
    wg_transfer_state_clear "${GCM_IF_INET}" || true
}

reconcile_teardown_ws_p2p() {
    local p2p_ns=""
    gcm_p2p_netns p2p_ns
    if [[ -n "${p2p_ns}" ]]; then
        ns_ip "${p2p_ns}" link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        run_ip netns del "${p2p_ns}" 2>/dev/null || true
        # Clear transfer state in both ${p2p_ns} and root netns to cover
        # normal netns mode as well as pre-move or fallback root state.
        wg_transfer_state_clear "${GCM_IF_WSP2P}" "${p2p_ns}" || true
        wg_transfer_state_clear "${GCM_IF_WSP2P}" || true
    else
        run_ip link del "${GCM_IF_WSP2P}" 2>/dev/null || true
        wg_transfer_state_clear "${GCM_IF_WSP2P}" || true
    fi
}

reconcile_teardown_ws_links() {
    local revert_dns="${1:-0}"
    reconcile_teardown_ws_inet "${revert_dns}"
    reconcile_teardown_ws_p2p
}

teardown_system_impl() {
    config_load "${GCM_CONFIG_DIR}" || return 1
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would tear down tunnels, ns_p2p, policy rules," \
            "and nftables."
        return 0
    fi
    local failed=0
    if gcm_is_android; then
        if [[ -z "${_GCM_ANDROID_DNS_LOADED:-}" ]]; then
            # shellcheck source=../lib/android_dns.sh
            source "${GCM_LIB_DIR}/android_dns.sh"
        fi
        android_dns_revert || failed=1
        force_remove "${GCM_UNBOUND_CONF}" "${GCM_STATE_DIR}/p2p_endpoint" \
            "${GCM_STATE_DIR}/p2p_endpoint.refresh" || failed=1
        gcm_fp_clear "${_GCM_RECONCILE_FP_DOMAINS[@]}" || failed=1
        rules_teardown 1 || failed=1
    else
        dns_revert "${GCM_IF_INET}" || failed=1
        dns_revert "${GCM_IF_P2P}" || failed=1
        if command -v systemctl >/dev/null 2>&1; then
            systemctl stop gcm-unbound.service 2>/dev/null || true
        fi
        force_remove "${GCM_UNBOUND_CONF}" "${GCM_STATE_DIR}/p2p_endpoint" \
            "${GCM_STATE_DIR}/p2p_endpoint.refresh" || failed=1
        gcm_fp_clear "${_GCM_RECONCILE_FP_DOMAINS[@]}" || failed=1
        rules_teardown || failed=1
    fi
    fw_teardown || failed=1
    run_ip link del "${GCM_IF_P2P}" 2>/dev/null || true
    reconcile_teardown_ws_links 0
    wg_transfer_state_clear || failed=1
    if gcm_is_android; then
        if [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]; then
            # shellcheck source=../lib/android_net.sh
            source "${GCM_LIB_DIR}/android_net.sh"
        fi
        android_net_captive_portal_restore || failed=1
    fi
    ((failed == 0)) || return 1
    log_info "Tunnel, namespace, policy rules, firewall, and DNS removed."
}
