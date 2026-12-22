#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools jq openssl python3

REAL_JQ="$(command -v jq)"
REAL_REALPATH="$(command -v realpath)"
REAL_CMP="$(command -v cmp)"
REAL_AWK="$(command -v awk)"

tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
mock_state="" call_log=""
test_init_sandbox

apps_dir="${run_dir}/apps"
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
_gcm_fp_clear wg_peers dns_guard dns_apply apps_nft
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

printf 'PASS: delta reconcile fingerprint gating and benchmark verified.\n'
