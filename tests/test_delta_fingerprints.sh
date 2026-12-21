#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self

missing_tools=()
for cmd in jq openssl python3; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        missing_tools+=("${cmd}")
    fi
done
if ((${#missing_tools[@]} > 0)); then
    printf 'SKIP: test_delta_fingerprints.sh requires: %s\n' \
        "${missing_tools[*]}" >&2
    exit 77
fi

REAL_JQ="$(command -v jq)"
REAL_REALPATH="$(command -v realpath)"
REAL_CMP="$(command -v cmp)"
REAL_AWK="$(command -v awk)"

# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
gcm_init_traps

tmp_dir=""
gcm_mktemp_dir tmp_dir

stub_bin="${tmp_dir}/bin"
cfg_dir="${tmp_dir}/etc-gcm"
state_dir="${tmp_dir}/var-gcm"
run_dir="${tmp_dir}/run-gcm"
apps_dir="${run_dir}/apps"
call_log="${tmp_dir}/calls.log"
state_mock="${tmp_dir}/mock-state"
create_directory "${stub_bin}" "${cfg_dir}" "${state_dir}" \
    "${run_dir}" "${apps_dir}" "${state_mock}"

export GCM_CONFIG_DIR="${cfg_dir}"
export GCM_STATE_DIR="${state_dir}"
export GCM_RUN_DIR="${run_dir}"
export GCM_APPS_RUN_DIR="${apps_dir}"
export GCM_RECONCILE_LOCK="${run_dir}/reconcile.lock"
export GCM_APPS_LOCK="${run_dir}/apps.lock"
export GCM_UNBOUND_CONF="${run_dir}/unbound.conf"
export GCM_UPLINK_LINKS_FILE="${run_dir}/uplink_dns_links"
export GCM_DRY_RUN=0
export GCM_FORCE_REFRESH=0
export MOCK_CALL_LOG="${call_log}"
export MOCK_STATE_DIR="${state_mock}"
export REAL_JQ REAL_REALPATH REAL_CMP REAL_AWK

cat >"${stub_bin}/wg" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'wg %s\n' "$*" >>"${MOCK_CALL_LOG}"
case "${1:-}" in
pubkey)
    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
    ;;
show)
    case "${3:-}" in
    peers)
        if [[ -f "${MOCK_STATE_DIR}/wg_peers_live" ]]; then
            cat "${MOCK_STATE_DIR}/wg_peers_live"
        fi
        ;;
    latest-handshakes)
        if [[ -f "${MOCK_STATE_DIR}/wg_hs_seq" ]]; then
            idx=0
            if [[ -f "${MOCK_STATE_DIR}/wg_hs_idx" ]]; then
                idx="$(<"${MOCK_STATE_DIR}/wg_hs_idx")"
            fi
            idx=$((idx + 1))
            printf '%s\n' "${idx}" >"${MOCK_STATE_DIR}/wg_hs_idx"
            line="$(sed -n "${idx}p" "${MOCK_STATE_DIR}/wg_hs_seq")"
            if [[ -n "${line}" ]]; then
                printf '%b\n' "${line}"
            fi
        else
            now="$(date +%s)"
            printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t%s\n' \
                "$((now - 5))"
        fi
        ;;
    esac
    ;;
setconf | syncconf)
    printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' \
        >"${MOCK_STATE_DIR}/wg_peers_live"
    ;;
esac
EOF

cat >"${stub_bin}/nft" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
    tbl="${3:-}"
    if [[ "${tbl}" == "inet gcm" ]]; then
        [[ -f "${MOCK_STATE_DIR}/nft_gcm" ]]
        exit $?
    elif [[ "${tbl}" == "inet gcm_apps" ]]; then
        [[ -f "${MOCK_STATE_DIR}/nft_gcm_apps" ]]
        exit $?
    fi
    exit 1
elif [[ "${1:-}" == "delete" && "${2:-}" == "table" ]]; then
    tbl="${3:-}"
    printf 'nft delete %s\n' "${tbl}" >>"${MOCK_CALL_LOG}"
    [[ "${tbl}" == "inet gcm" ]] && rm -f "${MOCK_STATE_DIR}/nft_gcm"
    [[ "${tbl}" == "inet gcm_apps" ]] &&
        rm -f "${MOCK_STATE_DIR}/nft_gcm_apps"
    exit 0
elif [[ "${1:-}" == "-f" && "${2:-}" == "-" ]]; then
    body="$(cat)"
    if [[ "${body}" == *"flush chain inet gcm dns_guard"* ]]; then
        printf 'nft_dns_guard_flush\n' >>"${MOCK_CALL_LOG}"
        : >"${MOCK_STATE_DIR}/nft_gcm"
    elif [[ "${body}" == *"inet gcm_apps"* ]]; then
        printf 'nft_apps_flush\n' >>"${MOCK_CALL_LOG}"
        printf '%s\n' "${body}" >"${MOCK_STATE_DIR}/nft_apps_last"
        : >"${MOCK_STATE_DIR}/nft_gcm_apps"
    else
        printf 'nft_other\n' >>"${MOCK_CALL_LOG}"
    fi
    exit 0
fi
printf 'nft %s\n' "$*" >>"${MOCK_CALL_LOG}"
EOF

cat >"${stub_bin}/resolvectl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'resolvectl %s\n' "$*" >>"${MOCK_CALL_LOG}"
EOF

cat >"${stub_bin}/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "is-active" ]]; then
    [[ -f "${MOCK_STATE_DIR}/unbound_active" ]]
    exit $?
fi
if [[ "${1:-}" == "show" && "${2:-}" == "--property=InvocationID" &&
    "${3:-}" == "--value" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/resolved_invocation_fail" ]]; then
        exit 1
    fi
    if [[ -f "${MOCK_STATE_DIR}/resolved_invocation_id" ]]; then
        cat "${MOCK_STATE_DIR}/resolved_invocation_id"
    else
        printf 'inv-default-1\n'
    fi
    exit 0
fi
printf 'systemctl %s\n' "$*" >>"${MOCK_CALL_LOG}"
if [[ "${1:-}" == "start" || "${1:-}" == "reload-or-restart" ]]; then
    : >"${MOCK_STATE_DIR}/unbound_active"
elif [[ "${1:-}" == "stop" ]]; then
    rm -f "${MOCK_STATE_DIR}/unbound_active"
fi
EOF

cat >"${stub_bin}/ip" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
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

cat >"${stub_bin}/nsenter" <<'EOF'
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

cat >"${stub_bin}/ss" <<'EOF'
#!/usr/bin/env bash
printf 'UNCONN 0 0 127.0.53.1:53 0.0.0.0:*\n'
EOF

cat >"${stub_bin}/sysctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'sysctl %s\n' "$*" >>"${MOCK_CALL_LOG}"
exit 0
EOF

cat >"${stub_bin}/cmp" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'cmp %s\n' "$*" >>"${MOCK_CALL_LOG}"
exec "${REAL_CMP}" "$@"
EOF

cat >"${stub_bin}/awk" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'awk %s\n' "$*" >>"${MOCK_CALL_LOG}"
exec "${REAL_AWK}" "$@"
EOF

cat >"${stub_bin}/unbound-checkconf" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

cat >"${stub_bin}/sync" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'sync %s\n' "$*" >>"${MOCK_CALL_LOG}"
EOF

cat >"${stub_bin}/jq" <<'EOF'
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

chmod 0755 "${stub_bin}/"*
export PATH="${stub_bin}:${PATH}"

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/netns_wg.sh
source "${REPO_ROOT}/lib/netns_wg.sh"

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%s actual=%s\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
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
    if [[ ! -f "${call_log}" ]]; then
        printf '0\n'
        return 0
    fi
    grep -cE "${pattern}" "${call_log}" || true
}

_reset_log() {
    : >"${call_log}"
}

# === Test 1: write_file_atomic skips sync under /run, keeps sync elsewhere ===
_reset_log
persist_f="${tmp_dir}/var/lib/gcm-sync/peers.json"
write_file_atomic "${persist_f}" "0600" '{"rev":1}'$'\n'
_assert_eq 1 "$(_count_calls '^sync ')" "sync called for persistent path"

_reset_log
fake_run_dir="${tmp_dir}/fake-run/gcm"
create_directory "${fake_run_dir}"
realpath() {
    if [[ "${1:-}" == "${fake_run_dir}" ]]; then
        printf '/run/gcm\n'
        return 0
    fi
    "${REAL_REALPATH}" "$@"
}
write_file_atomic "${fake_run_dir}/uplink_dns_links" "0644" $'eth0\n'
unset -f realpath
_assert_eq 0 "$(_count_calls '^sync ')" "sync skipped for /run tmpfs path"
_assert_eq "eth0" "$(<"${fake_run_dir}/uplink_dns_links")" \
    "uplink_dns_links content written"

# === Setup full-tunnel delta reconcile fixture ===
cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
EOF

cat >"${cfg_dir}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.19.240.1
P2P_DEVICE_ID=host-a
EOF

printf 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\n' \
    >"${cfg_dir}/wg_p2p.key"
chmod 0600 "${cfg_dir}/wg_p2p.key"

config_load "${cfg_dir}"
cfg_hash="$(config_awg_fingerprint)"

cat >"${state_dir}/tunnels.json" <<EOF
{
    "schema_version": 1,
    "p2p_mode": "ws_inet",
    "protocol": "wireguard",
    "config_hash": "${cfg_hash}",
    "awg": null,
    "api_ips": ["198.51.100.1"],
    "ws_inet": {
        "endpoint_ip": "198.51.100.10",
        "dns": "10.255.255.1",
        "ipv6": ""
    },
    "ws_p2p": null
}
EOF

peers_file="${tmp_dir}/peers.json"
_write_peers_json() {
    local ep_ip="$1"
    local upstreams_json="$2"
    cat >"${peers_file}" <<EOF
{
    "revision": 1,
    "p2p_port": 51820,
    "dns": {
        "domain": "gcm.internal",
        "upstreams": ${upstreams_json}
    },
    "peers": [
        {
            "device_id": "peer-b",
            "wg_p2p_pubkey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            "assigned_ip": "198.19.240.2",
            "endpoint_ip": "${ep_ip}",
            "endpoint_port": 51820
        }
    ]
}
EOF
}
_write_peers_json "203.0.113.2" '["1.1.1.1@853#cloudflare-dns.com"]'

_write_app_json() {
    local ports="$1"
    cat >"${apps_dir}/app1.json" <<EOF
{
    "name": "app1",
    "ns": "ns_app_app1",
    "vp_if": "vp_1",
    "host_ip": "169.254.240.5",
    "app_ip": "169.254.240.6",
    "allow_p2p": 1,
    "ports": "${ports}",
    "endpoint": "198.51.100.20:443",
    "awg_s4": 0,
    "config_hash": "${cfg_hash}"
}
EOF
}
_write_app_json "8080"

find_peers_json() {
    printf '%s\n' "${peers_file}"
}

_p2p_sync_endpoint() {
    return 0
}

: >"${state_mock}/link_ws_inet"
: >"${state_mock}/link_wg_p2p"
: >"${state_mock}/nft_gcm"
: >"${state_mock}/nft_gcm_apps"
: >"${state_mock}/unbound_active"
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' \
    >"${state_mock}/wg_peers_live"
printf 'eth0\n' >"${state_mock}/uplinks"

# === Test 2: First delta run applies all 4; second idle run skips all 4 ===
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^wg syncconf ')" "run1 wg syncconf"
_assert_eq 1 "$(_count_calls '^nft_dns_guard_flush$')" "run1 dns_guard nft"
_assert_gt 0 "$(_count_calls '^resolvectl ')" "run1 resolvectl"
_assert_eq 1 "$(_count_calls '^nft_apps_flush$')" "run1 apps nft"
# _app_reconcile_active reads app1.json once, _app_sync_root_nft once (total 2)
_assert_eq 2 "$(_count_calls '^jq_app app1\.json$')" \
    "run1 single jq call per app in _app_sync_root_nft"

_reset_log
_reconcile_delta_impl
_assert_eq 0 "$(_count_calls '^wg (syncconf|setconf) ')" "run2 idle wg skip"
_assert_eq 0 "$(_count_calls '^nft_dns_guard_flush$')" "run2 idle dns_guard"
_assert_eq 0 "$(_count_calls '^resolvectl ')" "run2 idle resolvectl skip"
_assert_eq 0 "$(_count_calls '^nft_apps_flush$')" "run2 idle apps nft skip"

# === Test 3: Selective invalidation ===
# 3a: Peer endpoint change -> only wg syncconf
_write_peers_json "203.0.113.99" '["1.1.1.1@853#cloudflare-dns.com"]'
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^wg syncconf ')" "peer change wg syncconf"
_assert_eq 0 "$(_count_calls '^nft_dns_guard_flush$')" \
    "peer change skips dns_guard"
_assert_eq 0 "$(_count_calls '^resolvectl ')" "peer change skips resolvectl"
_assert_eq 0 "$(_count_calls '^nft_apps_flush$')" "peer change skips apps nft"

# 3b: DNS upstreams change -> dns_guard + resolvectl (+ wg since peers.json
# changed), apps skipped
_write_peers_json "203.0.113.99" '["9.9.9.9@853#dns.quad9.net"]'
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^nft_dns_guard_flush$')" \
    "dns upstream change updates dns_guard"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "dns upstream change updates resolvectl"
_assert_eq 0 "$(_count_calls '^nft_apps_flush$')" \
    "dns upstream change skips apps nft"

# 3c: Active uplinks change -> only resolvectl
printf 'eth0\nwlan0\n' >"${state_mock}/uplinks"
_reset_log
_reconcile_delta_impl
_assert_eq 0 "$(_count_calls '^wg (syncconf|setconf) ')" \
    "uplink change skips wg"
_assert_eq 0 "$(_count_calls '^nft_dns_guard_flush$')" \
    "uplink change skips dns_guard"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "uplink change updates resolvectl"
_assert_eq 0 "$(_count_calls '^nft_apps_flush$')" \
    "uplink change skips apps nft"

# 3d: App JSON change -> only apps nft
_write_app_json "8080,8443"
_reset_log
_reconcile_delta_impl
_assert_eq 0 "$(_count_calls '^wg (syncconf|setconf) ')" "app change skips wg"
_assert_eq 0 "$(_count_calls '^nft_dns_guard_flush$')" \
    "app change skips dns_guard"
_assert_eq 0 "$(_count_calls '^resolvectl ')" "app change skips resolvectl"
_assert_eq 1 "$(_count_calls '^nft_apps_flush$')" "app change updates apps nft"

# === Test 4: Live-state drift detection ===
# 4a: Missing inet gcm_apps table
rm -f "${state_mock}/nft_gcm_apps"
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^nft_apps_flush$')" "missing apps table rebuilt"

# 4b: Inactive gcm-unbound.service
rm -f "${state_mock}/unbound_active"
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^systemctl start gcm-unbound\.service$')" \
    "inactive unbound restarted"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "inactive unbound reapplies resolvectl"

# 4c: Zero live WG peers
rm -f "${state_mock}/wg_peers_live"
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^wg setconf ')" "zero live peers reapplies wg"

# === Test 5: GCM_FORCE_REFRESH=1 bypasses all fingerprint caches ===
_reset_log
GCM_FORCE_REFRESH=1 _reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^wg syncconf ')" "force refresh wg"
_assert_eq 1 "$(_count_calls '^nft_dns_guard_flush$')" \
    "force refresh dns_guard"
_assert_gt 0 "$(_count_calls '^resolvectl ')" "force refresh resolvectl"
_assert_eq 1 "$(_count_calls '^nft_apps_flush$')" "force refresh apps nft"

# === Test 6: Teardown clears all cached fingerprints ===
for fp_name in wg_peers dns_guard dns_apply apps_nft; do
    if [[ ! -f "${run_dir}/fp_${fp_name}" ]]; then
        printf 'FAIL: expected %s/fp_%s to exist before teardown\n' \
            "${run_dir}" "${fp_name}" >&2
        exit 1
    fi
done
_teardown_system_impl >/dev/null
for fp_name in wg_peers dns_guard dns_apply apps_nft; do
    if [[ -e "${run_dir}/fp_${fp_name}" ]]; then
        printf 'FAIL: expected %s/fp_%s cleared on teardown\n' \
            "${run_dir}" "${fp_name}" >&2
        exit 1
    fi
done

# Restore mock state for mode tests and benchmark.
: >"${state_mock}/link_ws_inet"
: >"${state_mock}/link_wg_p2p"
: >"${state_mock}/link_ws_p2p"
: >"${state_mock}/nft_gcm"
: >"${state_mock}/nft_gcm_apps"
: >"${state_mock}/unbound_active"
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' \
    >"${state_mock}/wg_peers_live"

# === Test 7: P2P-only and direct_wan modes gate idle ticks ===
cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=0
WS_P2P_ENABLED=1
EOF
config_load "${cfg_dir}"
cfg_hash="$(config_awg_fingerprint)"
cat >"${state_dir}/tunnels.json" <<EOF
{
    "schema_version": 1,
    "p2p_mode": "ws_p2p_only",
    "protocol": "wireguard",
    "config_hash": "${cfg_hash}",
    "awg": null,
    "api_ips": [],
    "ws_inet": null,
    "ws_p2p": {"endpoint_ip": "198.51.100.11"}
}
EOF
_write_app_json "8080"
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^wg syncconf ')" "p2p_only run1 wg"
_assert_gt 0 "$(_count_calls '^resolvectl ')" "p2p_only run1 resolvectl"

_reset_log
_reconcile_delta_impl
_assert_eq 0 "$(_count_calls '^wg (syncconf|setconf) ')" "p2p_only run2 skip wg"
_assert_eq 0 "$(_count_calls '^resolvectl ')" "p2p_only run2 skip resolvectl"

cat >"${cfg_dir}/config.env" <<'EOF'
P2P_DIRECT_WAN=1
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
EOF
rm -f "${state_mock}/link_ws_inet" "${state_mock}/link_ws_p2p"
printf '51821\n' >"${state_dir}/p2p_port"
chmod 0600 "${state_dir}/p2p_port"
config_load "${cfg_dir}"
cfg_hash="$(config_awg_fingerprint)"
cat >"${state_dir}/tunnels.json" <<EOF
{
    "schema_version": 1,
    "p2p_mode": "direct_wan",
    "protocol": "wireguard",
    "config_hash": "${cfg_hash}",
    "awg": null,
    "api_ips": [],
    "ws_inet": null,
    "ws_p2p": null
}
EOF
_write_app_json "8080"
_gcm_fp_clear
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^wg syncconf ')" "direct_wan run1 wg"
_assert_gt 0 "$(_count_calls '^resolvectl ')" "direct_wan run1 resolvectl"

_reset_log
_reconcile_delta_impl
_assert_eq 0 "$(_count_calls '^wg (syncconf|setconf) ')" \
    "direct_wan run2 skip wg"
_assert_eq 0 "$(_count_calls '^resolvectl ')" \
    "direct_wan run2 skip resolvectl"

# === Test 8: Before-vs-after benchmark (uncached vs cached idle ticks) ===
cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
EOF
: >"${state_mock}/link_ws_inet"
config_load "${cfg_dir}"
cfg_hash="$(config_awg_fingerprint)"
cat >"${state_dir}/tunnels.json" <<EOF
{
    "schema_version": 1,
    "p2p_mode": "ws_inet",
    "protocol": "wireguard",
    "config_hash": "${cfg_hash}",
    "awg": null,
    "api_ips": ["198.51.100.1"],
    "ws_inet": {
        "endpoint_ip": "198.51.100.10",
        "dns": "10.255.255.1",
        "ipv6": ""
    },
    "ws_p2p": null
}
EOF
_write_app_json "8080"
_reconcile_delta_impl

iters=5
_reset_log
t0="$(python3 -c 'import time; print(int(time.monotonic() * 1000))')"
for ((i = 0; i < iters; i++)); do
    GCM_FORCE_REFRESH=1 _reconcile_delta_impl
done
t1="$(python3 -c 'import time; print(int(time.monotonic() * 1000))')"
uncached_ms=$((t1 - t0))
uncached_calls="$(wc -l <"${call_log}")"

_reset_log
t2="$(python3 -c 'import time; print(int(time.monotonic() * 1000))')"
for ((i = 0; i < iters; i++)); do
    _reconcile_delta_impl
done
t3="$(python3 -c 'import time; print(int(time.monotonic() * 1000))')"
cached_ms=$((t3 - t2))
cached_calls="$(wc -l <"${call_log}")"

printf 'BENCH (%d ticks): uncached=%dms (%d calls) cached=%dms (%d calls)\n' \
    "${iters}" "${uncached_ms}" "${uncached_calls}" \
    "${cached_ms}" "${cached_calls}"
_assert_gt "${cached_calls}" "${uncached_calls}" \
    "cached ticks invoke fewer subprocesses"

# === Test 9: Probe consolidation, single prev_json jq, and sysctl gating ===
proc_sys_mock="${tmp_dir}/proc-sys"
create_directory "${proc_sys_mock}/net/ipv4/conf/wg-p2p"
printf '1\n' >"${proc_sys_mock}/net/ipv4/conf/wg-p2p/forwarding"
export GCM_PROC_SYS_DIR="${proc_sys_mock}"

cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=1
WS_P2P_ENABLED=1
EOF
: >"${state_mock}/link_ws_inet"
: >"${state_mock}/link_ws_p2p"
: >"${state_mock}/link_wg_p2p"
config_load "${cfg_dir}"
cfg_hash="$(config_awg_fingerprint)"
cat >"${state_dir}/tunnels.json" <<EOF
{
    "schema_version": 1,
    "p2p_mode": "ws_p2p",
    "protocol": "wireguard",
    "config_hash": "${cfg_hash}",
    "awg": null,
    "api_ips": ["198.51.100.1"],
    "ws_inet": {
        "endpoint_ip": "198.51.100.10",
        "dns": "10.255.255.1",
        "ipv6": ""
    },
    "ws_p2p": {
        "endpoint_ip": "198.51.100.11",
        "awg_s4": 0
    }
}
EOF
_write_app_json "8080"
cat >"${apps_dir}/app2.json" <<EOF
{
    "name": "app2",
    "ns": "ns_app_app2",
    "vp_if": "vp_2",
    "host_ip": "169.254.240.9",
    "app_ip": "169.254.240.10",
    "allow_p2p": 1,
    "ports": "9090",
    "endpoint": "198.51.100.21:443",
    "awg_s4": 0,
    "config_hash": "${cfg_hash}"
}
EOF
_reconcile_delta_impl
_reset_log
_reconcile_delta_impl
_assert_eq 1 "$(_count_calls '^jq_prev_json$')" \
    "single jq parse on prev_json"
_assert_eq 4 "$(_count_calls '^ip_link_kind ')" \
    "single _wg_link_kind probe per interface (ws-inet, ws-p2p, 2 apps)"
_assert_eq 0 "$(_count_calls '^sysctl ')" \
    "zero sysctl calls when wg-p2p forwarding is already 1"
_assert_eq 0 "$(_count_calls '^awk ')" \
    "zero awk calls in pure-Bash _dns_active_uplinks"

printf '0\n' >"${proc_sys_mock}/net/ipv4/conf/wg-p2p/forwarding"
_reset_log
_app_reconcile_active
_assert_eq 1 "$(_count_calls '^sysctl ')" \
    "single sysctl call per tick across multiple apps when forwarding is 0"
printf '1\n' >"${proc_sys_mock}/net/ipv4/conf/wg-p2p/forwarding"
rm -f "${apps_dir}/app2.json"

# === Test 10: Early unbound_dns_apply gate & invalidation matrix ===
python3 - "${peers_file}" <<'PY'
import json
import sys

peers = [
    {
        "device_id": f"peer-{i:03d}",
        "wg_p2p_pubkey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        "assigned_ip": f"198.19.240.{(i % 200) + 2}",
        "endpoint_ip": "203.0.113.2",
        "endpoint_port": 51820,
    }
    for i in range(200)
]
doc = {
    "revision": 10,
    "p2p_port": 51820,
    "dns": {
        "domain": "gcm.internal",
        "upstreams": ["1.1.1.1@853#cloudflare-dns.com"],
    },
    "peers": peers,
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(doc, fh)
PY

_gcm_fp_clear dns_apply
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_gt 0 "$(_count_calls '^jq_peers$')" \
    "cold unbound_dns_apply parses peers.json"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "cold unbound_dns_apply applies resolvectl"

_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_eq 0 "$(_count_calls '^jq_peers$')" \
    "no-op unbound_dns_apply skips _dns_effective_policy and render"
_assert_eq 0 "$(_count_calls '^cmp ')" \
    "no-op unbound_dns_apply skips cmp"
_assert_eq 0 "$(_count_calls '^resolvectl ')" \
    "no-op unbound_dns_apply skips resolvectl"

# 10a: Modifying p2p.env invalidates early gate
cat >"${cfg_dir}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.19.240.9
P2P_DEVICE_ID=host-a
EOF
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_gt 0 "$(_count_calls '^jq_peers$')" \
    "p2p.env change invalidates early DNS gate"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "p2p.env change reapplies resolvectl"

# 10b: Modifying GCM_UNBOUND_CONF on disk invalidates early gate
printf '# tampered\n' >>"${GCM_UNBOUND_CONF}"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_gt 0 "$(_count_calls '^cmp ')" \
    "GCM_UNBOUND_CONF change invalidates early DNS gate"
_assert_gt 0 "$(_count_calls '^systemctl reload-or-restart ')" \
    "GCM_UNBOUND_CONF change reloads unbound"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "GCM_UNBOUND_CONF change reapplies resolvectl"

# 10c: Stopping gcm-unbound.service invalidates early gate
rm -f "${state_mock}/unbound_active"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_eq 1 "$(_count_calls '^systemctl start gcm-unbound\.service$')" \
    "stopped unbound invalidates early DNS gate"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "stopped unbound reapplies resolvectl"

# 10d: Changing active uplinks invalidates early gate
printf 'eth0\nwlan0\nenp3s0\n' >"${state_mock}/uplinks"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "uplink change invalidates early DNS gate"

# 10e: systemd-resolved InvocationID change reapplies resolvectl without reload
printf 'inv-restarted-2\n' >"${state_mock}/resolved_invocation_id"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "resolved InvocationID change reapplies resolvectl"
_assert_eq 0 "$(_count_calls '^systemctl (start|reload-or-restart) ')" \
    "resolved InvocationID change skips unbound reload"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_eq 0 "$(_count_calls '^resolvectl ')" \
    "unchanged resolved InvocationID re-hits fast-path"

# 10f: Empty or failed InvocationID bypasses both fingerprint skips
: >"${state_mock}/resolved_invocation_id"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "empty InvocationID reapplies resolvectl on first tick"
_assert_eq 0 "$(_count_calls '^systemctl (start|reload-or-restart) ')" \
    "empty InvocationID skips unbound reload"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "empty InvocationID bypasses cache on repeated ticks"
: >"${state_mock}/resolved_invocation_fail"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_file}"
_assert_gt 0 "$(_count_calls '^resolvectl ')" \
    "failed systemctl show bypasses cache and reapplies resolvectl"
rm -f "${state_mock}/resolved_invocation_id" \
    "${state_mock}/resolved_invocation_fail"

# === Test 11: Backward-compatible legacy function signatures ===
_reset_log
_wg_latest_handshakes "ws-inet" >/dev/null
_assert_eq 1 "$(_count_calls '^ip_link_kind ws-inet$')" \
    "legacy _wg_latest_handshakes probes link kind when omitted"
_reset_log
wg_has_stale_handshake 180 "ws-inet" && exit 1 || true
_assert_eq 1 "$(_count_calls '^ip_link_kind ws-inet$')" \
    "legacy wg_has_stale_handshake probes link kind when omitted"
_reset_log
prev_sample="$(<"${state_dir}/tunnels.json")"
_refresh_ws_p2p_mtu "${prev_sample}"
_assert_eq 1 "$(_count_calls '^jq_prev_json$')" \
    "legacy 1-arg _refresh_ws_p2p_mtu parses prev_json in one jq call"

# === Test 12: _monotonic_sec outvar & wg_wait_handshake link kind hoisting ===
mono_stdout="$(_monotonic_sec)"
mono_outvar=""
_monotonic_sec mono_outvar
if ! [[ "${mono_stdout}" =~ ^[0-9]+$ && "${mono_outvar}" =~ ^[0-9]+$ ]]; then
    printf 'FAIL: _monotonic_sec returned non-integer (%s / %s)\n' \
        "${mono_stdout}" "${mono_outvar}" >&2
    exit 1
fi
if ((mono_outvar < mono_stdout || mono_outvar > mono_stdout + 2)); then
    printf 'FAIL: _monotonic_sec outvar (%s) diverged from stdout (%s)\n' \
        "${mono_outvar}" "${mono_stdout}" >&2
    exit 1
fi

# 12a: Explicit link_kind -> 0 ip_link_kind probes across 3 ticks + peer filter
(
    sleep() { :; }
    peer_ok="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    peer_other="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
    cat >"${state_mock}/wg_hs_seq" <<EOF
${peer_other}\\t1700000001
${peer_ok}\\t0
${peer_ok}\\t1700000005
EOF
    rm -f "${state_mock}/wg_hs_idx"
    _reset_log
    wg_wait_handshake "ws-inet" 5 "" "${peer_ok}" "wireguard"
    _assert_eq 0 "$(_count_calls '^ip_link_kind ws-inet$')" \
        "explicit link_kind skips _wg_link_kind probes"
    _assert_eq 3 "$(_count_calls '^wg show ws-inet latest-handshakes$')" \
        "peer filter ignores unrelated peer until expected_peer handshakes"
)

# 12b: Omitted link_kind -> exactly 1 ip_link_kind probe across 3 ticks
(
    sleep() { :; }
    peer_ok="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    cat >"${state_mock}/wg_hs_seq" <<EOF
${peer_ok}\\t0
${peer_ok}\\t0
${peer_ok}\\t1700000010
EOF
    rm -f "${state_mock}/wg_hs_idx"
    _reset_log
    wg_wait_handshake "ws-inet" 5 "" "${peer_ok}"
    _assert_eq 1 "$(_count_calls '^ip_link_kind ws-inet$')" \
        "omitted link_kind probes _wg_link_kind once across 3 ticks"
    _assert_eq 3 "$(_count_calls '^wg show ws-inet latest-handshakes$')" \
        "omitted link_kind polls wg 3 times until handshake"
)

# 12c: Transient _wg_link_kind failure on tick 1 -> probes until non-empty
(
    sleep() { :; }
    peer_ok="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    cat >"${state_mock}/wg_hs_seq" <<EOF
${peer_ok}\\t0
${peer_ok}\\t0
${peer_ok}\\t0
${peer_ok}\\t1700000020
EOF
    rm -f "${state_mock}/wg_hs_idx"
    printf '1\n' >"${state_mock}/ip_kind_fail_left"
    _reset_log
    wg_wait_handshake "ws-inet" 5 "" "${peer_ok}"
    _assert_eq 2 "$(_count_calls '^ip_link_kind ws-inet$')" \
        "transient empty link_kind retries once then caches for ticks 3-4"
    _assert_eq 4 "$(_count_calls '^wg show ws-inet latest-handshakes$')" \
        "transient empty link_kind polls wg 4 times"
)
rm -f "${state_mock}/ip_kind_fail_left"

# 12d: Timeout returns 1 when deadline is reached without handshake
(
    sleep() { :; }
    _mock_now=100
    _monotonic_sec() {
        local _m_out="${1:-}"
        _mock_now=$((_mock_now + 1))
        if [[ -n "${_m_out}" ]]; then
            printf -v "${_m_out}" '%s' "${_mock_now}"
        else
            printf '%s\n' "${_mock_now}"
        fi
    }
    peer_ok="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    cat >"${state_mock}/wg_hs_seq" <<EOF
${peer_ok}\\t0
${peer_ok}\\t0
${peer_ok}\\t0
EOF
    rm -f "${state_mock}/wg_hs_idx"
    _reset_log
    rc=0
    wg_wait_handshake "ws-inet" 2 "" "${peer_ok}" "wireguard" || rc=$?
    _assert_eq 1 "${rc}" "wg_wait_handshake returns 1 on timeout"
    _assert_eq 0 "$(_count_calls '^ip_link_kind ws-inet$')" \
        "timeout with explicit link_kind makes 0 link kind probes"
    _assert_eq 2 "$(_count_calls '^wg show ws-inet latest-handshakes$')" \
        "timeout stops once deadline is reached"
)
rm -f "${state_mock}/wg_hs_seq" "${state_mock}/wg_hs_idx"

# === Test 13: Batched _app_reconcile_active & outer MTU caching ===
for slot in 2 3 4; do
    cat >"${apps_dir}/app${slot}.json" <<EOF
{
    "name": "app${slot}",
    "ns": "ns_app_app${slot}",
    "vp_if": "vp_${slot}",
    "host_ip": "169.254.240.$((slot * 4 + 1))",
    "app_ip": "169.254.240.$((slot * 4 + 2))",
    "allow_p2p": 1,
    "ports": "$((8000 + slot))",
    "endpoint": "198.51.100.$((20 + slot)):443",
    "awg_s4": 0,
    "config_hash": "${cfg_hash}"
}
EOF
done

_reset_log
_app_reconcile_active
_assert_eq 1 "$(_count_calls '^jq_app_exec$')" \
    "multi-app reconcile parses all *.json in one jq invocation"
_assert_eq 1 "$(_count_calls '^ip_o_link_show all$')" \
    "multi-app reconcile snapshots host links once"
_assert_eq 4 "$(_count_calls '^ip_link_kind ws-pf$')" \
    "multi-app reconcile probes ws-pf kind+mtu once per app"
_assert_eq 0 "$(_count_calls '^ip_link_show_dev ')" \
    "multi-app reconcile avoids per-app link show dev queries"

# Malformed JSON falls back to per-file jq without aborting valid apps
printf '{malformed json\n' >"${apps_dir}/zz_broken.json"
_reset_log
_app_reconcile_active
_assert_eq 4 "$(_count_calls '^ip_link_kind ws-pf$')" \
    "malformed app json does not abort valid app reconciliation"
rm -f "${apps_dir}/zz_broken.json"

# === Test 14: Batched _app_sync_root_nft & _app_check_unique_slot ===
_gcm_fp_clear apps_nft
_reset_log
_app_sync_root_nft "${cfg_dir}"
_assert_eq 1 "$(_count_calls '^jq_app_exec$')" \
    "multi-app _app_sync_root_nft parses all 4 *.json in one jq call"
_assert_eq 1 "$(_count_calls '^nft_apps_flush$')" \
    "multi-app _app_sync_root_nft applies nft batch once"

# Verify byte-for-byte nft -f - batch parity across all 4 apps in LC_ALL=C order
expected_nft="${tmp_dir}/expected_apps_nft"
{
    printf 'add table inet gcm_apps\n'
    printf 'add chain inet gcm_apps forward'
    printf ' { type filter hook forward priority -12; policy accept; }\n'
    printf 'flush chain inet gcm_apps forward\n'
    printf 'add chain inet gcm_apps nat_pre'
    printf ' { type nat hook prerouting priority -100; }\n'
    printf 'flush chain inet gcm_apps nat_pre\n'
    printf 'add chain inet gcm_apps nat_out'
    printf ' { type nat hook output priority -100; }\n'
    printf 'flush chain inet gcm_apps nat_out\n'
    printf 'add chain inet gcm_apps nat_post'
    printf ' { type nat hook postrouting priority 100; }\n'
    printf 'flush chain inet gcm_apps nat_post\n'
    for slot in 1 2 3 4; do
        a_ip="169.254.240.$((slot * 4 + 2))"
        if ((slot == 1)); then
            port="8080"
        else
            port="$((8000 + slot))"
        fi
        printf 'add rule inet gcm_apps forward iifname "vp_%d"' "${slot}"
        printf ' oifname "wg-p2p" ip saddr %s ip daddr 198.19.240.0/24' \
            "${a_ip}"
        printf ' counter accept\n'
        printf 'add rule inet gcm_apps forward iifname "wg-p2p"'
        printf ' oifname "vp_%d" ip saddr 198.19.240.0/24 ip daddr %s' \
            "${slot}" "${a_ip}"
        printf ' counter accept\n'
        printf 'add rule inet gcm_apps nat_post iifname "vp_%d"' "${slot}"
        printf ' oifname "wg-p2p" ip saddr %s ip daddr 198.19.240.0/24' \
            "${a_ip}"
        printf ' snat ip to 198.19.240.9\n'
        printf 'add rule inet gcm_apps forward iifname "vp_%d"' "${slot}"
        printf ' counter drop\n'
        printf 'add rule inet gcm_apps forward oifname "vp_%d"' "${slot}"
        printf ' counter drop\n'
        printf 'add rule inet gcm_apps nat_out ip daddr 127.0.0.1'
        printf ' tcp dport %s dnat ip to %s:%s\n' "${port}" "${a_ip}" "${port}"
        printf 'add rule inet gcm_apps nat_pre iifname "wg-p2p"'
        printf ' ip daddr 198.19.240.9 tcp dport %s' "${port}"
        printf ' dnat ip to %s:%s\n' "${a_ip}" "${port}"
        printf 'add rule inet gcm_apps nat_out ip daddr 198.19.240.9'
        printf ' tcp dport %s dnat ip to %s:%s\n' "${port}" "${a_ip}" "${port}"
        printf 'add rule inet gcm_apps nat_post oifname "vp_%d"' "${slot}"
        printf ' ip saddr != 198.19.240.0/24 ip daddr %s masquerade\n' \
            "${a_ip}"
    done
} >"${expected_nft}"
"${REAL_CMP}" -s "${expected_nft}" "${state_mock}/nft_apps_last" || {
    printf 'FAIL [nft batch parity]: output differed\n' >&2
    diff -u "${expected_nft}" "${state_mock}/nft_apps_last" >&2 || true
    exit 1
}

# _app_check_unique_slot parses all 4 runtime files in 1 jq call
_reset_log
_app_check_unique_slot "${cfg_dir}" "app5" 5 "8005"
_assert_eq 1 "$(_count_calls '^jq_app_exec$')" \
    "multi-app _app_check_unique_slot parses 4 runtime files in one jq call"

# _app_sync_root_nft fails fast on delimiter injection without calling nft
printf '{"vp_if":"vp_9|bad","app_ip":"169.254.240.38","allow_p2p":1}\n' \
    >"${apps_dir}/zz_delim.json"
_gcm_fp_clear apps_nft
_reset_log
delim_rc=0
(_app_sync_root_nft "${cfg_dir}") >/dev/null 2>&1 &
wait "$!" || delim_rc=$?
_assert_gt 0 "${delim_rc}" \
    "_app_sync_root_nft exits non-zero on delimiter injection"
_assert_eq 0 "$(_count_calls '^nft_apps_flush$')" \
    "_app_sync_root_nft aborts before nft -f - on delimiter error"
rm -f "${apps_dir}/zz_delim.json" "${apps_dir}/app2.json" \
    "${apps_dir}/app3.json" "${apps_dir}/app4.json"

# wg_compute_outer_mtu reuses host MTU map and memoizes (endpoint, mark)
_reset_log
_wg_host_links_snapshot
m1="" m2=""
wg_compute_outer_mtu "198.51.100.20" "0x51811" 0 m1
wg_compute_outer_mtu "198.51.100.20" "0x51811" 15 m2
_wg_host_links_clear
_assert_eq "1420" "${m1}" "cached outer MTU with extra_overhead=0"
_assert_eq "1405" "${m2}" "cached outer MTU applies extra_overhead=15"
_assert_eq 1 "$(_count_calls '^ip_route_get 198\.51\.100\.20 0x51811$')" \
    "repeated (endpoint, mark) route lookup memoized within tick"
_assert_eq 0 "$(_count_calls '^ip_link_show_dev eth0$')" \
    "wg_compute_outer_mtu skips _wg_get_iface_mtu when WAN in host map"

_reset_log
m3="$(wg_compute_outer_mtu "198.51.100.20" "0x51811" 0)"
_assert_eq "1420" "${m3}" "legacy 3-arg stdout wg_compute_outer_mtu"
_assert_eq 1 "$(_count_calls '^ip_link_show_dev eth0$')" \
    "uncached wg_compute_outer_mtu queries WAN device live"

# === Test 15: Batched _app_status ===
(
    saved_app1="${tmp_dir}/saved_app1.json"
    mv "${apps_dir}/app1.json" "${saved_app1}"

    # Empty directory emits message without invoking jq
    _reset_log
    empty_out="$(_app_status)"
    _assert_eq "No active app namespaces." "${empty_out}" \
        "empty _app_status reports no active app namespaces"
    _assert_eq 0 "$(_count_calls '^jq_app_exec$')" \
        "empty _app_status invokes zero jq processes"

    # Populate 4 state files to verify LC_ALL=C order, empty .ns, null fields,
    # and JSON escaping of special characters in kind.
    cat >"${apps_dir}/app_b.json" <<'EOF'
{"name":"app_b","ns":"ns_app_b","vp_if":"vp_4","ports":"8004"}
EOF
    cat >"${apps_dir}/app_2.json" <<'EOF'
{"name":"app_2","ns":"ns_app_2","vp_if":"vp_2","ports":"8002"}
EOF
    cat >"${apps_dir}/app_a.json" <<'EOF'
{"name":"app_a","vp_if":"vp_3","ports":"8003"}
EOF
    cat >"${apps_dir}/app_10.json" <<'EOF'
{"name":"app_10","ns":"ns_app_10","vp_if":"vp_1","ports":"8001"}
EOF

    probe_count_file="${tmp_dir}/status_probe_count"
    _wg_link_kind_mtu() {
        local _dev="$1" ns="$2" _kvar="$3" _mvar="$4"
        printf '1\n' >>"${probe_count_file}"
        case "${ns}" in
        ns_app_10)
            printf -v "${_kvar}" '%s' "amneziawg"
            printf -v "${_mvar}" '%s' "1380"
            ;;
        ns_app_2)
            printf -v "${_kvar}" '%s' "wireguard"
            printf -v "${_mvar}" '%s' "1420"
            ;;
        ns_app_b)
            printf -v "${_kvar}" '%s' 'wg"test\x'
            printf -v "${_mvar}" '%s' ""
            ;;
        esac
    }
    _wg_latest_handshakes() {
        local _dev="$1" ns="$2"
        case "${ns}" in
        ns_app_10) printf 'peer10\t%s\n' "$((base_now - 42))" ;;
        ns_app_2) printf 'peer2\t0\n' ;;
        ns_app_b) printf 'peerb\t%s\n' "$((base_now - 7))" ;;
        esac
    }

    status_out="${tmp_dir}/status_actual.jsonl"
    status_exp="${tmp_dir}/status_expected.jsonl"
    for _ in 1 2 3; do
        : >"${probe_count_file}"
        _reset_log
        printf -v base_now '%(%s)T' -1
        _app_status >"${status_out}"
        printf -v after_now '%(%s)T' -1
        [[ "${base_now}" == "${after_now}" ]] && break
    done

    _assert_eq 2 "$(_count_calls '^jq_app_exec$')" \
        "multi-app _app_status runs exactly 2 jq processes"
    probe_cnt="$(wc -l <"${probe_count_file}")"
    _assert_eq 3 "${probe_cnt}" \
        "_app_status skips live probes when .ns is missing"

    {
        printf '%s%s\n' \
            '{"name":"app_10","ns":"ns_app_10","vp_if":"vp_1","ports":"8001",' \
            '"kind":"amneziawg","mtu":1380,"latest_handshake_age_sec":42}'
        printf '%s%s\n' \
            '{"name":"app_2","ns":"ns_app_2","vp_if":"vp_2","ports":"8002",' \
            '"kind":"wireguard","mtu":1420,"latest_handshake_age_sec":null}'
        printf '%s%s\n' \
            '{"name":"app_a","vp_if":"vp_3","ports":"8003",' \
            '"kind":"","mtu":null,"latest_handshake_age_sec":null}'
        printf '%s%s\n' \
            '{"name":"app_b","ns":"ns_app_b","vp_if":"vp_4","ports":"8004",' \
            '"kind":"wg\"test\\x","mtu":null,"latest_handshake_age_sec":7}'
    } >"${status_exp}"
    "${REAL_CMP}" -s "${status_exp}" "${status_out}" || {
        printf 'FAIL [_app_status JSONL parity]: output differed\n' >&2
        diff -u "${status_exp}" "${status_out}" >&2 || true
        exit 1
    }

    # Malformed JSON falls back to per-file jq without breaking alignment
    printf '{malformed json\n' >"${apps_dir}/app_5_broken.json"
    for _ in 1 2 3; do
        _reset_log
        printf -v base_now '%(%s)T' -1
        _app_status >"${status_out}"
        printf -v after_now '%(%s)T' -1
        [[ "${base_now}" == "${after_now}" ]] && break
    done
    "${REAL_CMP}" -s "${status_exp}" "${status_out}" || {
        printf 'FAIL [_app_status malformed fallback]: output differed\n' >&2
        diff -u "${status_exp}" "${status_out}" >&2 || true
        exit 1
    }

    rm -f "${apps_dir}/app_10.json" "${apps_dir}/app_2.json" \
        "${apps_dir}/app_5_broken.json" "${apps_dir}/app_a.json" \
        "${apps_dir}/app_b.json" "${probe_count_file}" "${status_out}" \
        "${status_exp}"
    mv "${saved_app1}" "${apps_dir}/app1.json"
)

printf 'PASS: delta reconcile fingerprint gating and benchmark verified.\n'
