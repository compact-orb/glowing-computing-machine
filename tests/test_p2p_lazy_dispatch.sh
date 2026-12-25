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
            "${REPO_ROOT}/lib/net_exec.sh" \
            "${REPO_ROOT}/lib/p2p_sync.sh" \
            "${REPO_ROOT}/lib/p2p_proto.sh"
    )"
    _assert_eq "${expected_sync_sources}" "${sync_sources}" \
        "gcm p2p sync loads only common, config, net_exec, p2p_sync, p2p_proto"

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
            "${REPO_ROOT}/lib/config.sh" \
            "${REPO_ROOT}/lib/net_exec.sh"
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
        declare -F gcm_fp_clear >/dev/null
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

    # Isolated sourcing of lib/p2p_proto.sh requires only common and config.
    bash -euo pipefail -c '
        source "$1/lib/p2p_proto.sh"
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
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_sync.sh loads p2p_proto without API/daemon
    # callers.
    bash -euo pipefail -c '
        source "$1/lib/p2p_sync.sh"
        declare -F p2p_sync_loop >/dev/null
        declare -F p2p_cmd_sync >/dev/null
        declare -F p2p_read_secret_file >/dev/null
        [[ "${_GCM_P2P_SYNC_LOADED:-}" == "1" ]]
        [[ "${_GCM_P2P_PROTO_LOADED:-}" == "1" ]]
        [[ -z "${_GCM_WINDSCRIBE_API_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_API_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
        [[ -z "${_GCM_NETNS_WG_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_api.sh loads common, config, p2p_proto.
    bash -euo pipefail -c '
        source "$1/lib/p2p_api.sh"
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
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_endpoint.sh loads p2p_api without lifecycle
    # or p2p_sync.
    bash -euo pipefail -c '
        source "$1/lib/p2p_endpoint.sh"
        for fn in _p2p_sync_endpoint p2p_ensure_direct_port \
            p2p_is_valid_unicast_ipv4 p2p_publish_endpoint; do
            declare -F "${fn}" >/dev/null
        done
        [[ "${_GCM_P2P_ENDPOINT_LOADED:-}" == "1" ]]
        [[ "${_GCM_P2P_API_LOADED:-}" == "1" ]]
        [[ "${_GCM_P2P_PROTO_LOADED:-}" == "1" ]]
        [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_lifecycle.sh skips p2p_sync until
    # gcm_cmd_p2p sync is invoked.
    bash -euo pipefail -c '
        source "$1/lib/p2p_lifecycle.sh"
        [[ "${_GCM_P2P_LIFECYCLE_LOADED:-}" == "1" ]]
        [[ "${_GCM_P2P_PROTO_LOADED:-}" == "1" ]]
        [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]
        GCM_DRY_RUN=1 gcm_cmd_p2p sync >/dev/null 2>&1
        [[ "${_GCM_P2P_SYNC_LOADED:-}" == "1" ]]
        declare -F p2p_cmd_sync >/dev/null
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
        for fn in wg_link_exists run_ip rules_install fw_apply_ruleset \
            api_host_and_port fw_sync_dns_guard dns_apply \
            del_rules_for_prefs dns_revert; do
            declare -F "${fn}" >/dev/null
        done
        wg_link_exists() { return 1; }
        run_ip() { return 0; }
        del_rules_for_prefs() { return 0; }
        dns_revert() { return 0; }
        systemctl() { return 1; }
        _p2p_unregister_impl "$2" "$3" 1 >/dev/null 2>&1
        [[ ! -e "$2/p2p.env" ]]
    ' _ "${REPO_ROOT}" "${iso_cfg}" "${iso_st}"

    # Active ws-inet teardown must rebuild the ruleset with zero api_ips
    # arguments (flushing @api_ips) whether cached api_ips are populated or
    # empty, and fall back to fw_sync_dns_guard when ws_inet.ipv4 is absent.
    _run_active_unregister_case() {
        local case_name="$1"
        local tjson="$2"
        local expected_calls="$3"
        local expected_warn="${4:-}"
        local case_dir="${lazy_dir}/${case_name}"
        local case_cfg="${case_dir}/cfg"
        local case_st="${case_dir}/st"
        local case_sync_st="${case_dir}/sync-st"
        local case_sync_run="${case_dir}/sync-run"
        local case_log="${case_dir}/calls.log"
        local case_err="${case_dir}/stderr.log"

        create_directory "${case_cfg}" "${case_st}" "${case_sync_st}" \
            "${case_sync_run}"
        printf 'P2P_SUBNET=198.19.240.0/24\nWS_P2P_ENABLED=0\n' \
            >"${case_cfg}/config.env"
        printf 'P2P_DEVICE_ID=iso-dev\n' >"${case_cfg}/p2p.env"
        printf '%s\n' "${tjson}" >"${case_st}/tunnels.json"
        : >"${case_log}"

        env \
            "GCM_SYNC_STATE_DIR=${case_sync_st}" \
            "GCM_SYNC_RUN_DIR=${case_sync_run}" \
            "GCM_UNBOUND_CONF=${case_dir}/unbound.conf" \
            "GCM_APPS_RUN_DIR=${case_dir}/apps" \
            bash -euo pipefail -c '
            source "$1/lib/p2p_lifecycle.sh"
            log_file="$4"
            wg_link_exists() { [[ "$1" == "ws-inet" ]]; }
            run_ip() { return 0; }
            systemctl() { return 1; }
            api_host_and_port() { printf "%s\n" "api.example.test|8443"; }
            rules_install() {
                printf "rules_install|%s|%s\n" "$1" "$2" >>"${log_file}"
            }
            fw_apply_ruleset() {
                local IFS="|"
                printf "fw_apply_ruleset|%d|%s\n" "$#" "$*" >>"${log_file}"
            }
            fw_sync_dns_guard() {
                printf "fw_sync_dns_guard|%s\n" "$1" >>"${log_file}"
            }
            dns_apply() {
                printf "dns_apply|%s|%s|%s|%s\n" "$1" "$2" "$3" "$4" \
                    >>"${log_file}"
            }
            _p2p_unregister_impl "$2" "$3" 1
            [[ ! -e "$2/p2p.env" ]]
        ' _ "${REPO_ROOT}" "${case_cfg}" "${case_st}" "${case_log}" \
            >/dev/null 2>"${case_err}"

        local actual_calls=""
        actual_calls="$(<"${case_log}")"
        _assert_eq "${expected_calls}" "${actual_calls}" \
            "active ws-inet unregister (${case_name})"
        if [[ -n "${expected_warn}" ]]; then
            local actual_err=""
            actual_err="$(<"${case_err}")"
            _assert_contains "${actual_err}" "${expected_warn}" \
                "active ws-inet unregister warning (${case_name})"
        fi
    }

    tjson_populated='{"schema_version":1,"ws_inet":{"ipv4":"100.64.0.2/32",'
    tjson_populated+='"ipv6":"fd00::2/128","dns":"10.255.255.1"},'
    tjson_populated+='"api_ips":["198.51.100.10","203.0.113.20"]}'

    tjson_empty='{"schema_version":1,"ws_inet":{"ipv4":"100.64.0.2/32",'
    tjson_empty+='"ipv6":"","dns":"10.255.255.1"},"api_ips":[]}'

    tjson_missing_v4='{"schema_version":1,"ws_inet":{"ipv4":"","ipv6":"",'
    tjson_missing_v4+='"dns":"10.255.255.1"},"api_ips":["198.51.100.10"]}'

    _run_active_unregister_case \
        "active-populated-api-ips" \
        "${tjson_populated}" \
        "$(printf '%s\n' \
            'rules_install|0|1' \
            'fw_apply_ruleset|4|100.64.0.2/32|fd00::2/128||8443' \
            'dns_apply|ws-inet|10.255.255.1|1|')"

    _run_active_unregister_case \
        "active-empty-api-ips" \
        "${tjson_empty}" \
        "$(printf '%s\n' \
            'rules_install|0|0' \
            'fw_apply_ruleset|4|100.64.0.2/32|||8443' \
            'dns_apply|ws-inet|10.255.255.1|0|')"

    _run_active_unregister_case \
        "active-missing-ipv4-fallback" \
        "${tjson_missing_v4}" \
        "$(printf '%s\n' \
            'rules_install|0|0' \
            'fw_sync_dns_guard|0' \
            'dns_apply|ws-inet|10.255.255.1|0|')" \
        "Run 'gcm reconcile' to drop stale wg-p2p firewall rules."
)

printf 'All test_p2p_lazy_dispatch.sh tests passed.\n'
