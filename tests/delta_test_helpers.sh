# shellcheck shell=bash
# Shared mock harness for delta reconcile shell test suites.

[[ -n "${_GCM_DELTA_TEST_HELPERS_LOADED:-}" ]] && return 0
readonly _GCM_DELTA_TEST_HELPERS_LOADED=1

# shellcheck disable=SC2154
delta_test_init() {
    # shellcheck source=./test_stubs.sh
    source "${REPO_ROOT}/tests/test_stubs.sh"

    test_require_tools jq openssl python3

    REAL_JQ="$(command -v jq)"
    REAL_REALPATH="$(command -v realpath)"
    REAL_CMP="$(command -v cmp)"
    REAL_AWK="$(command -v awk)"

    test_init_sandbox

    apps_dir="${run_dir}/apps"
    # shellcheck disable=SC2034
    state_mock="${mock_state}"
    create_directory "${apps_dir}"

    export GCM_APPS_RUN_DIR="${apps_dir}"
    export GCM_RECONCILE_LOCK="${run_dir}/reconcile.lock"
    export GCM_APPS_LOCK="${run_dir}/apps.lock"
    export GCM_P2P_SYNC_LOCK="${run_dir}/p2p_sync.lock"
    export GCM_UNBOUND_CONF="${run_dir}/unbound.conf"
    export GCM_UPLINK_LINKS_FILE="${run_dir}/uplink_dns_links"
    export REAL_JQ REAL_REALPATH REAL_CMP REAL_AWK

    stub_wg
    stub_nft reconcile
    stub_noop_log resolvectl sysctl sync
    stub_systemctl unbound
    stub_ss --no-log
    stub_unbound_checkconf --no-log
    stub_passthrough_log cmp "${REAL_CMP}"
    stub_passthrough_log awk "${REAL_AWK}"

    stub_write ip <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-o" && "${2:-}" == "-4" && "${3:-}" == "addr" &&
    "${4:-}" == "show" && "${5:-}" == "dev" ]]; then
    dev="${6:-}"
    if [[ "${dev}" == "wg-p2p" && -f "${MOCK_STATE_DIR}/link_wg_p2p" ]]; then
        p2p_ip="198.19.240.1/32"
        if [[ -f "${MOCK_STATE_DIR}/wg_p2p_ipv4" ]]; then
            p2p_ip="$(<"${MOCK_STATE_DIR}/wg_p2p_ipv4")"
        fi
        if [[ -n "${p2p_ip}" ]]; then
            printf '3: wg-p2p    inet %s scope global wg-p2p\\\n' "${p2p_ip}"
        fi
    fi
    exit 0
fi
if [[ "${1:-}" == "-o" && "${2:-}" == "link" && "${3:-}" == "show" ]]; then
    printf 'ip_o_link_show %s\n' "${4:-all}" >>"${MOCK_CALL_LOG}"
    printf '1: lo: <LOOPBACK,UP> mtu 65536\n'
    if [[ -f "${MOCK_STATE_DIR}/link_ws_inet" ]]; then
        printf '2: ws-inet: <POINTOPOINT,UP> mtu 1420\n'
    fi
    if [[ -f "${MOCK_STATE_DIR}/link_wg_p2p" ]]; then
        printf '3: wg-p2p: <POINTOPOINT,UP> mtu 1340\n'
    fi
    printf '4: vp_1@if101: <BROADCAST,UP> mtu 1340\n'
    printf '5: vp_2@if102: <BROADCAST,UP> mtu 1340\n'
    printf '6: vp_3@if103: <BROADCAST,UP> mtu 1340\n'
    printf '7: vp_4@if104: <BROADCAST,UP> mtu 1340\n'
    if [[ -f "${MOCK_STATE_DIR}/uplinks" ]]; then
        idx=10
        while IFS= read -r u; do
            [[ -n "${u}" ]] || continue
            printf '%d: %s: <BROADCAST,UP> mtu 1500\n' "${idx}" "${u}"
            idx=$((idx + 1))
        done <"${MOCK_STATE_DIR}/uplinks"
    fi
    exit 0
fi
if [[ "${1:-}" == "-j" && "${2:-}" == "-d" && "${3:-}" == "link" ]]; then
    printf 'ip_link_kind %s\n' "${6:-}" >>"${MOCK_CALL_LOG}"
    if [[ -f "${MOCK_STATE_DIR}/ip_kind_fail_left" ]]; then
        rem="$(<"${MOCK_STATE_DIR}/ip_kind_fail_left")"
        if ((rem > 0)); then
            printf '%s\n' "$((rem - 1))" >"${MOCK_STATE_DIR}/ip_kind_fail_left"
            exit 1
        fi
    fi
    printf '[{"mtu":1420,"linkinfo":{"info_kind":"wireguard"}}]\n'
    exit 0
fi
if [[ "${1:-}" == "link" && "${2:-}" == "show" && "${3:-}" == "dev" ]]; then
    dev="${4:-}"
    printf 'ip_link_show_dev %s\n' "${dev}" >>"${MOCK_CALL_LOG}"
    case "${dev}" in
    ws-inet)
        [[ -f "${MOCK_STATE_DIR}/link_ws_inet" ]] || exit 1
        printf '2: ws-inet: <UP> mtu 1420\n'
        ;;
    wg-p2p)
        [[ -f "${MOCK_STATE_DIR}/link_wg_p2p" ]] || exit 1
        printf '3: wg-p2p: <UP> mtu 1340\n'
        ;;
    vp_*)
        printf '4: %s: <UP> mtu 1340\n' "${dev}"
        ;;
    ws-pf)
        printf '5: ws-pf: <UP> mtu 1420\n'
        ;;
    ws-p2p)
        [[ -f "${MOCK_STATE_DIR}/link_ws_p2p" ]] || exit 1
        printf '6: ws-p2p: <UP> mtu 1420\n'
        ;;
    eth0)
        printf '10: eth0: <UP> mtu 1500\n'
        ;;
    *)
        exit 1
        ;;
    esac
    exit 0
fi
if [[ "${1:-}" == "route" && "${2:-}" == "get" ]]; then
    printf 'ip_route_get %s %s\n' "${3:-}" "${5:-}" >>"${MOCK_CALL_LOG}"
    printf '%s dev eth0 src 192.0.2.2 uid 0\n' "${3:-1.2.3.4}"
    exit 0
fi
if [[ "${1:-}" == "-4" && "${2:-}" == "route" && "${3:-}" == "get" ]]; then
    printf '1.2.3.4 dev eth0 src 192.0.2.2 uid 0\n'
    exit 0
fi
if [[ "${1:-}" == "-4" && "${2:-}" == "route" && "${3:-}" == "show" ]]; then
    printf 'default via 192.0.2.1 dev eth0\n'
    exit 0
fi
if [[ "${1:-}" == "link" && "${2:-}" == "show" ]]; then
    printf '10: eth0: <UP> mtu 1500\n'
    exit 0
fi
if [[ "${1:-}" == "netns" && "${2:-}" == "exec" ]]; then
    shift 3
    exec "$@"
fi
if [[ "$*" == *"rule del"* ]]; then
    exit 1
fi
printf 'ip %s\n' "$*" >>"${MOCK_CALL_LOG}"
EOF

    stub_write nsenter <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
while (($# > 0)); do
    if [[ "$1" == "--" ]]; then
        shift
        break
    fi
    shift
done
exec "$@"
EOF

    stub_write jq <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
is_app_call=0
for arg in "$@"; do
    if [[ "${arg}" == "${GCM_APPS_RUN_DIR}/"*.json ||
        "${arg}" == "${GCM_APPS_RUN_DIR}/"*.pending ]]; then
        printf 'jq_app %s\n' "${arg##*/}" >>"${MOCK_CALL_LOG}"
        is_app_call=1
    elif [[ "${arg}" == *"/peers.json" ]]; then
        printf 'jq_peers\n' >>"${MOCK_CALL_LOG}"
    fi
done
if ((is_app_call == 1)); then
    printf 'jq_app_exec\n' >>"${MOCK_CALL_LOG}"
else
    for arg in "$@"; do
        if [[ "${arg}" == *".config_hash"* || "${arg}" == *".ws_inet."* ||
            "${arg}" == *".ws_p2p."* ]]; then
            printf 'jq_prev_json\n' >>"${MOCK_CALL_LOG}"
            break
        fi
    done
fi
exec "${REAL_JQ}" "$@"
EOF

    export PATH="${stub_bin}:${PATH}"

    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"
}

_assert_gt() {
    local threshold="$1" actual="$2" label="$3"
    if ! ((actual > threshold)); then
        printf 'FAIL [%s]: expected > %s, actual=%s\n' \
            "${label}" "${threshold}" "${actual}" >&2
        exit 1
    fi
}

_count_calls() {
    local pattern="$1"
    # shellcheck disable=SC2154
    local log_file="${call_log}"
    if [[ ! -f "${log_file}" ]]; then
        printf '0\n'
        return 0
    fi
    grep -cE "${pattern}" "${log_file}" || true
}
