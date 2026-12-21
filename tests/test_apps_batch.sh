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

tmp_dir="" stub_bin="" cfg_dir="" run_dir=""
mock_state="" call_log=""
test_init_sandbox

apps_dir="${run_dir}/apps"
state_mock="${mock_state}"
create_directory "${apps_dir}"

export GCM_APPS_RUN_DIR="${apps_dir}"
export GCM_RECONCILE_LOCK="${run_dir}/reconcile.lock"
export GCM_APPS_LOCK="${run_dir}/apps.lock"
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

cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
EOF
cat >"${cfg_dir}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.19.240.9
P2P_DEVICE_ID=host-a
EOF
config_load "${cfg_dir}"
cfg_hash="$(config_awg_fingerprint)"
cat >"${apps_dir}/app1.json" <<EOF
{
    "name": "app1",
    "ns": "ns_app_app1",
    "vp_if": "vp_1",
    "host_ip": "169.254.240.5",
    "app_ip": "169.254.240.6",
    "allow_p2p": 1,
    "ports": "8080",
    "endpoint": "198.51.100.20:443",
    "awg_s4": 0,
    "config_hash": "${cfg_hash}"
}
EOF
proc_sys_mock="${tmp_dir}/proc-sys"
create_directory "${proc_sys_mock}/net/ipv4/conf/wg-p2p"
printf '1\n' >"${proc_sys_mock}/net/ipv4/conf/wg-p2p/forwarding"
export GCM_PROC_SYS_DIR="${proc_sys_mock}"
: >"${state_mock}/link_ws_inet"
: >"${state_mock}/link_wg_p2p"
: >"${state_mock}/nft_gcm"
: >"${state_mock}/nft_gcm_apps"
printf 'eth0\n' >"${state_mock}/uplinks"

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

printf 'PASS: batched _app_* unit tests verified.\n'
