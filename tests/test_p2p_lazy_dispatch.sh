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
        GCM_PLATFORM=linux bash -x "${REPO_ROOT}/bin/gcm" --dry-run p2p sync \
            2>&1 >/dev/null |
            awk '/^\++ source / { print $3 }'
    )"
    expected_sync_sources="$(
        printf '%s\n' \
            "${REPO_ROOT}/lib/common.sh" \
            "${REPO_ROOT}/lib/common_core.sh" \
            "${REPO_ROOT}/lib/platform.sh" \
            "${REPO_ROOT}/lib/validate.sh" \
            "${REPO_ROOT}/lib/cli.sh" \
            "${REPO_ROOT}/lib/curl_helpers.sh" \
            "${REPO_ROOT}/lib/fp_cache.sh" \
            "${REPO_ROOT}/lib/wg_keys.sh" \
            "${REPO_ROOT}/lib/net_exec.sh" \
            "${REPO_ROOT}/lib/config.sh" \
            "${REPO_ROOT}/lib/p2p_sync.sh" \
            "${REPO_ROOT}/lib/p2p_proto.sh"
    )"
    _assert_eq "${expected_sync_sources}" "${sync_sources}" \
        "gcm p2p sync loads only common, config, net_exec, p2p_sync, p2p_proto"

    help_sources="$(
        GCM_PLATFORM=linux bash -x "${REPO_ROOT}/bin/gcm" help \
            2>&1 >/dev/null |
            awk '/^\++ source / { print $3 }'
    )"
    expected_help_sources="$(
        printf '%s\n' \
            "${REPO_ROOT}/lib/common.sh" \
            "${REPO_ROOT}/lib/common_core.sh" \
            "${REPO_ROOT}/lib/platform.sh" \
            "${REPO_ROOT}/lib/validate.sh" \
            "${REPO_ROOT}/lib/cli.sh" \
            "${REPO_ROOT}/lib/curl_helpers.sh" \
            "${REPO_ROOT}/lib/fp_cache.sh" \
            "${REPO_ROOT}/lib/wg_keys.sh" \
            "${REPO_ROOT}/lib/net_exec.sh" \
            "${REPO_ROOT}/lib/config.sh"
    )"
    _assert_eq "${expected_help_sources}" "${help_sources}" \
        "gcm help does not eagerly load windscribe_api"
    for and_mod in android_net_discover.sh android_net.sh \
        android_fw_rules.sh android_fw.sh android_dns_phys.sh \
        android_dns.sh android_supervisor_sync.sh android_supervisor.sh; do
        _assert_not_contains "${sync_sources}" "${and_mod}" \
            "gcm p2p sync skips ${and_mod} on linux"
        _assert_not_contains "${help_sources}" "${and_mod}" \
            "gcm help skips ${and_mod} on linux"
    done

    # Isolated sourcing of lib/validate.sh, common sub-modules, and P2P modules.
    for mod in validate curl_helpers fp_cache cli wg_keys p2p_proto \
        p2p_sync p2p_api p2p_endpoint p2p_lifecycle; do
        bash "${REPO_ROOT}/tests/helpers/check_module_isolation.sh" \
            "${mod}" "${REPO_ROOT}"
    done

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
    (
        export GCM_SYNC_STATE_DIR="${iso_sync_st}"
        export GCM_SYNC_RUN_DIR="${iso_sync_run}"
        export GCM_UNBOUND_CONF="${lazy_dir}/unbound.conf"
        export GCM_APPS_RUN_DIR="${lazy_dir}/apps"
        # shellcheck source=../lib/p2p_lifecycle.sh
        source "${REPO_ROOT}/lib/p2p_lifecycle.sh"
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
        _p2p_unregister_impl "${iso_cfg}" "${iso_st}" 1 >/dev/null 2>&1
        [[ ! -e "${iso_cfg}/p2p.env" ]]
    )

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

        (
            export GCM_SYNC_STATE_DIR="${case_sync_st}"
            export GCM_SYNC_RUN_DIR="${case_sync_run}"
            export GCM_UNBOUND_CONF="${case_dir}/unbound.conf"
            export GCM_APPS_RUN_DIR="${case_dir}/apps"
            # shellcheck source=../lib/p2p_lifecycle.sh
            source "${REPO_ROOT}/lib/p2p_lifecycle.sh"
            wg_link_exists() { [[ "$1" == "ws-inet" ]]; }
            run_ip() { return 0; }
            systemctl() { return 1; }
            api_host_and_port() { printf '%s\n' 'api.example.test|8443'; }
            rules_install() {
                printf 'rules_install|%s|%s\n' "$1" "$2" >>"${case_log}"
            }
            fw_apply_ruleset() {
                local IFS='|'
                printf 'fw_apply_ruleset|%d|%s\n' "$#" "$*" >>"${case_log}"
            }
            fw_sync_dns_guard() {
                printf 'fw_sync_dns_guard|%s\n' "$1" >>"${case_log}"
            }
            dns_apply() {
                printf 'dns_apply|%s|%s|%s|%s\n' "$1" "$2" "$3" "$4" \
                    >>"${case_log}"
            }
            _p2p_unregister_impl "${case_cfg}" "${case_st}" 1
            [[ ! -e "${case_cfg}/p2p.env" ]]
        ) >/dev/null 2>"${case_err}"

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
