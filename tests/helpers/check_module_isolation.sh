#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

mode="${1:?mode required}"
repo="${2:?repo required}"

case "${mode}" in
apps_nft)
    # shellcheck source=../../lib/apps_nft.sh
    source "${repo}/lib/apps_nft.sh"
    [[ "${_GCM_APPS_STATE_LOADED:-}" == "1" ]] || exit 31
    [[ "${_GCM_APPS_NFT_LOADED:-}" == "1" ]] || exit 32
    [[ -z "${_GCM_WS_PROVISION_LOADED:-}" ]] || exit 33
    [[ -z "${_GCM_WG_RECOVER_LOADED:-}" ]] || exit 34
    [[ -z "${_GCM_APPS_LIFECYCLE_LOADED:-}" ]] || exit 35
    [[ -z "${_GCM_APPS_OPS_LOADED:-}" ]] || exit 36
    [[ -z "${_GCM_APPS_PF_LOADED:-}" ]] || exit 37
    ;;
ws_cidr)
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"
    # shellcheck source=../../lib/ws_cidr.sh
    source "${repo}/lib/ws_cidr.sh"
    declare -F derive_hashed_ip >/dev/null
    ! declare -F ws_http_call >/dev/null
    ! declare -F ws_select_node >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
    ! declare -F ws_login_interactive >/dev/null
    ;;
ws_inventory)
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"
    # shellcheck source=../../lib/ws_inventory.sh
    source "${repo}/lib/ws_inventory.sh"
    declare -F ws_select_node >/dev/null
    declare -F ws_list_locations >/dev/null
    declare -F ws_http_call >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
    ! declare -F ws_login_interactive >/dev/null
    ;;
ws_auth)
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"
    # shellcheck source=../../lib/ws_auth.sh
    source "${repo}/lib/ws_auth.sh"
    declare -F ws_login_interactive >/dev/null
    declare -F ws_logout_session >/dev/null
    ! declare -F ws_select_node >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
    ;;
validate)
    # shellcheck source=../../lib/validate.sh
    source "${repo}/lib/validate.sh"
    is_valid_cidr "198.19.240.0/24"
    is_valid_cidr "2001:db8::/32"
    [[ -z "${_GCM_COMMON_LOADED:-}" ]]
    [[ -z "${_GCM_COMMON_CORE_LOADED:-}" ]]
    [[ -z "${_GCM_CLI_LOADED:-}" ]]
    [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
    [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
    [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ;;
curl_helpers)
    # shellcheck source=../../lib/curl_helpers.sh
    source "${repo}/lib/curl_helpers.sh"
    declare -F curl_tls_args >/dev/null
    [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
    [[ -z "${_GCM_COMMON_LOADED:-}" ]]
    [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
    [[ -z "${_GCM_CLI_LOADED:-}" ]]
    [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
    [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ;;
fp_cache)
    # shellcheck source=../../lib/fp_cache.sh
    source "${repo}/lib/fp_cache.sh"
    declare -F gcm_fp_clear >/dev/null
    [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
    [[ -z "${_GCM_COMMON_LOADED:-}" ]]
    [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
    [[ -z "${_GCM_CLI_LOADED:-}" ]]
    [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
    [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ;;
cli)
    # shellcheck source=../../lib/cli.sh
    source "${repo}/lib/cli.sh"
    declare -F cli_parse >/dev/null
    [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
    [[ -z "${_GCM_COMMON_LOADED:-}" ]]
    [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
    [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
    [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
    [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ;;
wg_keys)
    # shellcheck source=../../lib/wg_keys.sh
    source "${repo}/lib/wg_keys.sh"
    declare -F stage_wg_keypair >/dev/null
    [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
    [[ -z "${_GCM_COMMON_LOADED:-}" ]]
    [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
    [[ -z "${_GCM_CLI_LOADED:-}" ]]
    [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
    [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
    ;;
p2p_proto)
    # shellcheck source=../../lib/p2p_proto.sh
    source "${repo}/lib/p2p_proto.sh"
    for fn in p2p_read_secret_file p2p_parse_http_code p2p_parse_req_id \
        p2p_validate_and_filter_snapshot p2p_seed_sync_dirs; do
        declare -F "${fn}" >/dev/null
    done
    [[ -n "${_P2P_JQ_VALIDATE_SNAPSHOT:-}" ]]
    [[ "${_GCM_P2P_PROTO_LOADED:-}" == "1" ]]
    [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]
    [[ -z "${_GCM_P2P_API_LOADED:-}" ]]
    [[ -z "${_GCM_P2P_ENDPOINT_LOADED:-}" ]]
    [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    [[ -z "${_GCM_WINDSCRIBE_API_LOADED:-}" ]]
    [[ -z "${_GCM_NETNS_WG_LOADED:-}" ]]
    ;;
p2p_sync)
    # shellcheck source=../../lib/p2p_sync.sh
    source "${repo}/lib/p2p_sync.sh"
    declare -F p2p_sync_loop >/dev/null
    declare -F p2p_cmd_sync >/dev/null
    declare -F p2p_read_secret_file >/dev/null
    [[ "${_GCM_P2P_SYNC_LOADED:-}" == "1" ]]
    [[ "${_GCM_P2P_PROTO_LOADED:-}" == "1" ]]
    [[ -z "${_GCM_WINDSCRIBE_API_LOADED:-}" ]]
    [[ -z "${_GCM_P2P_API_LOADED:-}" ]]
    [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    [[ -z "${_GCM_NETNS_WG_LOADED:-}" ]]
    ;;
p2p_api)
    # shellcheck source=../../lib/p2p_api.sh
    source "${repo}/lib/p2p_api.sh"
    for fn in p2p_is_valid_unicast_ipv4 p2p_ensure_direct_port \
        p2p_post_json p2p_publish_endpoint; do
        declare -F "${fn}" >/dev/null
    done
    [[ "${_GCM_P2P_API_LOADED:-}" == "1" ]]
    [[ "${_GCM_P2P_PROTO_LOADED:-}" == "1" ]]
    [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]
    [[ -z "${_GCM_P2P_ENDPOINT_LOADED:-}" ]]
    [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]
    [[ -z "${_GCM_WINDSCRIBE_API_LOADED:-}" ]]
    [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    ;;
p2p_endpoint)
    # shellcheck source=../../lib/p2p_endpoint.sh
    source "${repo}/lib/p2p_endpoint.sh"
    for fn in _p2p_sync_endpoint p2p_ensure_direct_port \
        p2p_is_valid_unicast_ipv4 p2p_publish_endpoint; do
        declare -F "${fn}" >/dev/null
    done
    [[ "${_GCM_P2P_ENDPOINT_LOADED:-}" == "1" ]]
    [[ "${_GCM_P2P_API_LOADED:-}" == "1" ]]
    [[ "${_GCM_P2P_PROTO_LOADED:-}" == "1" ]]
    [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]
    [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    ;;
p2p_lifecycle)
    # shellcheck source=../../lib/p2p_lifecycle.sh
    source "${repo}/lib/p2p_lifecycle.sh"
    [[ "${_GCM_P2P_LIFECYCLE_LOADED:-}" == "1" ]]
    [[ "${_GCM_P2P_PROTO_LOADED:-}" == "1" ]]
    [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]
    GCM_DRY_RUN=1 gcm_cmd_p2p sync >/dev/null 2>&1
    [[ "${_GCM_P2P_SYNC_LOADED:-}" == "1" ]]
    declare -F p2p_cmd_sync >/dev/null
    ;;
lib_dir_leaf)
    # shellcheck source=../../lib/lib_dir.sh
    source "${repo}/lib/lib_dir.sh"
    [[ "${_GCM_LIB_DIR_LOADED:-}" == "1" ]]
    [[ -z "${_GCM_COMMON_CORE_LOADED:-}" ]]
    [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]
    printf '%s' "${GCM_LIB_DIR}"
    ;;
ws_guard)
    # shellcheck source=../../lib/windscribe_api.sh
    source "${repo}/lib/windscribe_api.sh"
    [[ "${_GCM_WINDSCRIBE_API_LOADED:-}" == "1" ]]
    [[ -z "${_GCM_WS_API_LOADED:-}" ]]
    printf 'ok'
    ;;
android_fw_rules)
    # shellcheck source=../../lib/android_fw_rules.sh
    source "${repo}/lib/android_fw_rules.sh"
    [[ "${_GCM_ANDROID_FW_RULES_LOADED:-}" == "1" ]]
    [[ -z "${_GCM_ANDROID_FW_LOADED:-}" ]]
    [[ -z "${_GCM_ANDROID_NET_LOADED:-}" ]]
    [[ -z "${_GCM_ANDROID_NET_DISCOVER_LOADED:-}" ]]
    [[ -z "${_GCM_UNBOUND_DNS_LOADED:-}" ]]
    _afw_emit_mangle v4 "100.64.0.2/32" "" "" 1 >/dev/null
    _afw_emit_dns_guard_v4 dot 0 0 "1.1.1.1" >/dev/null
    _afw_emit_dns_guard_v6 dot 0 >/dev/null
    android_fw_emit_boot_dns_guard
    android_fw_emit_boot_dns_output_rule tcp 853
    ;;
*)
    printf 'Unknown check_module_isolation mode: %s\n' "${mode}" >&2
    exit 2
    ;;
esac
