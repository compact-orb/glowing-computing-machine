#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools awk jq

test_init_sandbox

# 10) Regression: lazy module dispatch and isolated P2P module sourcing.
(
    gcm_init_traps
    lazy_dir=""
    gcm_mktemp_dir lazy_dir

    sync_sources="$(
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run p2p sync 2>&1 >/dev/null |
            awk '/^\++ source / { print $3 }'
    )"
    expected_sync_sources="$(
        printf '%s\n' \
            "${REPO_ROOT}/lib/common.sh" \
            "${REPO_ROOT}/lib/common_core.sh" \
            "${REPO_ROOT}/lib/validate.sh" \
            "${REPO_ROOT}/lib/cli.sh" \
            "${REPO_ROOT}/lib/curl_helpers.sh" \
            "${REPO_ROOT}/lib/fp_cache.sh" \
            "${REPO_ROOT}/lib/wg_keys.sh" \
            "${REPO_ROOT}/lib/config.sh" \
            "${REPO_ROOT}/lib/p2p_sync.sh"
    )"
    _assert_eq "${expected_sync_sources}" "${sync_sources}" \
        "gcm p2p sync loads only common facade, config, and p2p_sync"

    help_sources="$(
        bash -x "${REPO_ROOT}/bin/gcm" help 2>&1 >/dev/null |
            awk '/^\++ source / { print $3 }'
    )"
    expected_help_sources="$(
        printf '%s\n' \
            "${REPO_ROOT}/lib/common.sh" \
            "${REPO_ROOT}/lib/common_core.sh" \
            "${REPO_ROOT}/lib/validate.sh" \
            "${REPO_ROOT}/lib/cli.sh" \
            "${REPO_ROOT}/lib/curl_helpers.sh" \
            "${REPO_ROOT}/lib/fp_cache.sh" \
            "${REPO_ROOT}/lib/wg_keys.sh" \
            "${REPO_ROOT}/lib/config.sh"
    )"
    _assert_eq "${expected_help_sources}" "${help_sources}" \
        "gcm help does not eagerly load windscribe_api"

    # Isolated sourcing of lib/validate.sh requires no common_core or common.
    bash -euo pipefail -c '
        source "$1/lib/validate.sh"
        is_valid_cidr "198.19.240.0/24"
        is_valid_cidr "2001:db8::/32"
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_CLI_LOADED:-}" ]]
        [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
        [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
        [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of curl_helpers, fp_cache, cli, and wg_keys loads
    # common_core without pulling in unrelated common sub-modules.
    bash -euo pipefail -c '
        source "$1/lib/curl_helpers.sh"
        declare -F curl_tls_args >/dev/null
        [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
        [[ -z "${_GCM_CLI_LOADED:-}" ]]
        [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
        [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    bash -euo pipefail -c '
        source "$1/lib/fp_cache.sh"
        declare -F _gcm_fp_clear >/dev/null
        [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
        [[ -z "${_GCM_CLI_LOADED:-}" ]]
        [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
        [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    bash -euo pipefail -c '
        source "$1/lib/cli.sh"
        declare -F cli_parse >/dev/null
        [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
        [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
        [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
        [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    bash -euo pipefail -c '
        source "$1/lib/wg_keys.sh"
        declare -F stage_wg_keypair >/dev/null
        [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
        [[ -z "${_GCM_CLI_LOADED:-}" ]]
        [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
        [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_sync.sh requires only common and config.
    bash -euo pipefail -c '
        source "$1/lib/p2p_sync.sh"
        declare -F p2p_sync_loop >/dev/null
        declare -F _p2p_cmd_sync >/dev/null
        [[ -z "${_GCM_WS_API_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_API_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
        [[ -z "${_GCM_NETNS_WG_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_api.sh loads only common, config, p2p_sync.
    bash -euo pipefail -c '
        source "$1/lib/p2p_api.sh"
        for fn in _p2p_is_valid_unicast_ipv4 p2p_ensure_direct_port \
            _p2p_post_json p2p_publish_endpoint; do
            declare -F "${fn}" >/dev/null
        done
        [[ "${_GCM_P2P_API_LOADED:-}" == "1" ]]
        [[ "${_GCM_P2P_SYNC_LOADED:-}" == "1" ]]
        [[ -z "${_GCM_P2P_ENDPOINT_LOADED:-}" ]]
        [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]
        [[ -z "${_GCM_WS_API_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_endpoint.sh loads p2p_api without lifecycle.
    bash -euo pipefail -c '
        source "$1/lib/p2p_endpoint.sh"
        for fn in _p2p_sync_endpoint p2p_ensure_direct_port \
            _p2p_is_valid_unicast_ipv4 p2p_publish_endpoint; do
            declare -F "${fn}" >/dev/null
        done
        [[ "${_GCM_P2P_ENDPOINT_LOADED:-}" == "1" ]]
        [[ "${_GCM_P2P_API_LOADED:-}" == "1" ]]
        [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_lifecycle.sh loads host dependencies
    # explicitly and runs _p2p_unregister_impl without netns_wg.sh.
    iso_cfg="${lazy_dir}/cfg"
    iso_st="${lazy_dir}/st"
    iso_sync_st="${lazy_dir}/sync-st"
    iso_sync_run="${lazy_dir}/sync-run"
    create_directory "${iso_cfg}" "${iso_st}" "${iso_sync_st}" "${iso_sync_run}"
    printf 'P2P_SUBNET=198.19.240.0/24\nWS_P2P_ENABLED=0\n' \
        >"${iso_cfg}/config.env"
    printf 'P2P_DEVICE_ID=iso-dev\n' >"${iso_cfg}/p2p.env"
    env \
        "GCM_SYNC_STATE_DIR=${iso_sync_st}" \
        "GCM_SYNC_RUN_DIR=${iso_sync_run}" \
        "GCM_UNBOUND_CONF=${lazy_dir}/unbound.conf" \
        "GCM_APPS_RUN_DIR=${lazy_dir}/apps" \
        bash -euo pipefail -c '
        source "$1/lib/p2p_lifecycle.sh"
        for fn in _wg_link_exists _run_ip rules_install fw_apply_ruleset \
            _api_host_and_port fw_sync_dns_guard dns_apply \
            _del_rules_for_prefs dns_revert; do
            declare -F "${fn}" >/dev/null
        done
        _wg_link_exists() { return 1; }
        _run_ip() { return 0; }
        _del_rules_for_prefs() { return 0; }
        dns_revert() { return 0; }
        systemctl() { return 1; }
        _p2p_unregister_impl "$2" "$3" 1 >/dev/null 2>&1
        [[ ! -e "$2/p2p.env" ]]
    ' _ "${REPO_ROOT}" "${iso_cfg}" "${iso_st}"
)

printf 'All test_p2p_lazy_dispatch.sh tests passed.\n'
