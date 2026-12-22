#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./delta_test_helpers.sh
source "${REPO_ROOT}/tests/delta_test_helpers.sh"

tmp_dir="" cfg_dir="" state_dir="" state_mock="" GCM_UNBOUND_CONF=""
delta_test_init

cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
EOF
cat >"${cfg_dir}/p2p.env" <<'EOF'
P2P_ASSIGNED_IP=198.19.240.1
P2P_DEVICE_ID=host-a
EOF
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
: >"${state_mock}/link_ws_inet"
: >"${state_mock}/link_wg_p2p"
: >"${state_mock}/unbound_active"
printf 'eth0\n' >"${state_mock}/uplinks"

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

printf 'PASS: unbound_dns_apply gate and wg_wait_handshake tests verified.\n'
