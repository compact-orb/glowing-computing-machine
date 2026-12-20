#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self

# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
gcm_init_traps

real_jq="$(command -v jq || true)"
if [[ -z "${real_jq}" ]]; then
    printf 'SKIP: test_status_doctor_jq.sh requires: jq\n' >&2
    exit 77
fi

tmp_dir=""
gcm_mktemp_dir tmp_dir

stub_bin="${tmp_dir}/bin"
jq_log="${tmp_dir}/jq_calls.log"
create_directory "${stub_bin}"

export REAL_JQ="${real_jq}"
export MOCK_JQ_LOG="${jq_log}"
export GCM_DRY_RUN=1
export GCM_SKIP_RESOLVECTL=0
export GCM_CONFIG_DIR="${tmp_dir}/cfg"
export GCM_STATE_DIR="${tmp_dir}/state"
create_directory "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}"

cat >"${stub_bin}/jq" <<'EOF'
#!/usr/bin/env bash
printf 'jq\n' >>"${MOCK_JQ_LOG}"
exec "${REAL_JQ}" "$@"
EOF

cat >"${stub_bin}/ip" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

cat >"${stub_bin}/nft" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

cat >"${stub_bin}/resolvectl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

cat >"${stub_bin}/awg" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

chmod 0755 "${stub_bin}/jq" "${stub_bin}/ip" "${stub_bin}/nft" \
    "${stub_bin}/resolvectl" "${stub_bin}/awg"
export PATH="${stub_bin}:${PATH}"

# shellcheck source=../lib/status_doctor.sh
source "${REPO_ROOT}/lib/status_doctor.sh"

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%s actual=%s\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

_assert_contains() {
    local haystack="$1" needle="$2" label="$3"
    if [[ "${haystack}" != *"${needle}"* ]]; then
        printf 'FAIL [%s]: missing substring %q\n' \
            "${label}" "${needle}" >&2
        exit 1
    fi
}

_reset_jq_count() {
    : >"${jq_log}"
}

_jq_count() {
    if [[ ! -f "${jq_log}" ]]; then
        printf '0\n'
        return 0
    fi
    wc -l <"${jq_log}" | tr -d ' '
}

MOCK_PAYLOAD=""
_collect_status_json_stub() {
    printf '%s\n' "${MOCK_PAYLOAD}"
}

# Save original _collect_status_json before overriding for doctor tests.
eval "$(declare -f _collect_status_json |
    sed '1s/^_collect_status_json/_orig_collect_status_json/')"
_collect_status_json() {
    _collect_status_json_stub
}

_run_doctor() {
    local out_f="${tmp_dir}/doc.out"
    local err_f="${tmp_dir}/doc.err"
    DOC_RC=0
    _reset_jq_count
    gcm_cmd_doctor >"${out_f}" 2>"${err_f}" || DOC_RC=$?
    DOC_OUT="$(<"${out_f}")"
    DOC_ERR="$(<"${err_f}")"
}

# === Test 1: Standard full_tunnel healthy mode ===
MOCK_PAYLOAD='{
  "schema_version": 1,
  "p2p_mode": "full_tunnel",
  "ws_protocol": "wireguard",
  "ws_inet_enabled": true,
  "ws_inet": {"interface": "ws-inet", "up": true, "kind": "wireguard",
    "mtu": 1420, "listen_port": 51820, "peers": [],
    "host": "us-east.windscribe.com"},
  "ws_p2p": {"interface": "ws-p2p", "up": true, "kind": "wireguard",
    "mtu": 1420, "listen_port": 51821, "peers": []},
  "wg_p2p": {"interface": "wg-p2p", "up": true, "kind": "wireguard",
    "mtu": 1340, "listen_port": 51822, "peers": []},
  "direct_wan": null,
  "awg": {"module_loaded": false, "module_version": null, "active": null},
  "sync": {"schema_version": 1, "status": "ok", "revision": 5,
    "http_code": 200, "request_id": "req-1"},
  "firewall": {"table_present": true, "api_ips_count": 0,
    "output_drop_packets": 3, "gcm_rule_count": 9, "has_pref600": true},
  "dns": {"mode": "dot", "resolv_conf_stub_127_0_0_53": true,
    "ws_inet_dns": "DNS Servers: 127.0.0.53"}
}'
_run_doctor
_assert_eq 0 "${DOC_RC}" "standard mode rc"
_assert_eq 2 "$(_jq_count)" "standard mode jq count (extract + human)"
_assert_contains "${DOC_OUT}" "mode:    full_tunnel proto=wireguard" \
    "standard mode human header"
_assert_contains "${DOC_OUT}" "ws-inet: up=true kind=wireguard mtu=1420" \
    "standard mode ws-inet line"

# === Test 2: AmneziaWG mode (healthy and mismatched link kind) ===
MOCK_PAYLOAD='{
  "schema_version": 1,
  "p2p_mode": "full_tunnel",
  "ws_protocol": "amneziawg",
  "ws_inet_enabled": true,
  "ws_inet": {"interface": "ws-inet", "up": true, "kind": "amneziawg",
    "mtu": 1360, "listen_port": 51820, "peers": [],
    "host": "nl-ams.windscribe.com"},
  "ws_p2p": {"interface": "ws-p2p", "up": true, "kind": "amneziawg",
    "mtu": 1360, "listen_port": 51821, "peers": []},
  "wg_p2p": {"interface": "wg-p2p", "up": true, "kind": "wireguard",
    "mtu": 1280, "listen_port": 51822, "peers": []},
  "direct_wan": null,
  "awg": {"module_loaded": true, "module_version": "1.0.0",
    "active": {"title": "Preset A", "source": "api"}},
  "sync": {"schema_version": 1, "status": "ok", "revision": 7,
    "http_code": 200, "request_id": "req-awg"},
  "firewall": {"table_present": true, "api_ips_count": 0,
    "output_drop_packets": 0, "gcm_rule_count": 9, "has_pref600": true},
  "dns": {"mode": "dot", "resolv_conf_stub_127_0_0_53": true,
    "ws_inet_dns": "DNS Servers: 127.0.0.53"}
}'
_run_doctor
_assert_eq 0 "${DOC_RC}" "amneziawg healthy rc"
_assert_eq 2 "$(_jq_count)" "amneziawg healthy jq count"
_assert_contains "${DOC_OUT}" "proto=amneziawg (mod=true preset=Preset A" \
    "amneziawg human summary"

MOCK_PAYLOAD="${MOCK_PAYLOAD/\"module_loaded\": true/\"module_loaded\": false}"
MOCK_PAYLOAD="${MOCK_PAYLOAD/\"kind\": \"amneziawg\"/\"kind\": \"wireguard\"}"
_run_doctor
_assert_eq 1 "${DOC_RC}" "amneziawg unhealthy rc"
_assert_eq 2 "$(_jq_count)" "amneziawg unhealthy jq count"
_assert_contains "${DOC_ERR}" "amneziawg kernel module is not loaded." \
    "amneziawg missing module error"
_assert_contains "${DOC_ERR}" \
    "ws-inet link kind is 'wireguard', expected amneziawg." \
    "amneziawg wrong kind error"

# === Test 3: direct_wan mode (healthy and port mismatch + empty endpoint) ===
MOCK_PAYLOAD='{
  "schema_version": 1,
  "p2p_mode": "direct_wan",
  "ws_protocol": "wireguard",
  "ws_inet_enabled": false,
  "ws_inet": {"interface": "ws-inet", "up": false, "kind": "",
    "mtu": 0, "listen_port": 0, "peers": [], "host": null},
  "ws_p2p": null,
  "wg_p2p": {"interface": "wg-p2p", "up": true, "kind": "wireguard",
    "mtu": 1420, "listen_port": 44321, "peers": []},
  "direct_wan": {"listen_port": 44321, "endpoint": "203.0.113.10:44321"},
  "awg": {"module_loaded": false, "module_version": null, "active": null},
  "sync": {"schema_version": 1, "status": "ok", "revision": 5,
    "http_code": 200, "request_id": "req-dw"},
  "firewall": {"table_present": false, "api_ips_count": 0,
    "output_drop_packets": 0, "gcm_rule_count": 2, "has_pref600": false},
  "dns": {"mode": "split", "resolv_conf_stub_127_0_0_53": true,
    "ws_inet_dns": "DNS Servers: 127.0.0.53"}
}'
_run_doctor
_assert_eq 0 "${DOC_RC}" "direct_wan healthy rc"
_assert_eq 2 "$(_jq_count)" "direct_wan healthy jq count (no extra spawns)"
_assert_contains "${DOC_OUT}" "direct:  port=44321 ep=203.0.113.10:44321" \
    "direct_wan human line"

MOCK_PAYLOAD='{
  "schema_version": 1,
  "p2p_mode": "direct_wan",
  "ws_protocol": "wireguard",
  "ws_inet_enabled": false,
  "ws_inet": {"interface": "ws-inet", "up": false, "kind": "",
    "mtu": 0, "listen_port": 0, "peers": [], "host": null},
  "ws_p2p": null,
  "wg_p2p": {"interface": "wg-p2p", "up": true, "kind": "wireguard",
    "mtu": 1420, "listen_port": 40000, "peers": []},
  "direct_wan": {"listen_port": 44321, "endpoint": null},
  "awg": {"module_loaded": false, "module_version": null, "active": null},
  "sync": {"schema_version": 1, "status": "ok", "revision": 5,
    "http_code": 200, "request_id": "req-dw2"},
  "firewall": {"table_present": false, "api_ips_count": 0,
    "output_drop_packets": 0, "gcm_rule_count": 2, "has_pref600": false},
  "dns": {"mode": "split", "resolv_conf_stub_127_0_0_53": true,
    "ws_inet_dns": "DNS Servers: 127.0.0.53"}
}'
_run_doctor
_assert_eq 1 "${DOC_RC}" "direct_wan port mismatch rc"
_assert_eq 2 "$(_jq_count)" "direct_wan mismatch jq count"
_assert_contains "${DOC_ERR}" \
    "wg-p2p listen_port (40000) != p2p_port (44321)." \
    "direct_wan port mismatch error"
_assert_contains "${DOC_ERR}" "Direct-WAN endpoint cache is empty;" \
    "direct_wan empty endpoint warning"

# === Test 4: Multiline ws_inet_dns preserves field alignment ===
MOCK_PAYLOAD='{
  "schema_version": 1,
  "p2p_mode": "direct_wan",
  "ws_protocol": "wireguard",
  "ws_inet_enabled": false,
  "ws_inet": {"interface": "ws-inet", "up": false, "kind": "",
    "mtu": 0, "listen_port": 0, "peers": [], "host": null},
  "ws_p2p": null,
  "wg_p2p": {"interface": "wg-p2p", "up": true, "kind": "wireguard",
    "mtu": 1420, "listen_port": 44321, "peers": []},
  "direct_wan": {"listen_port": 44321, "endpoint": "203.0.113.10:44321"},
  "awg": {"module_loaded": false, "module_version": null, "active": null},
  "sync": {"schema_version": 1, "status": "auth_error", "revision": 5,
    "http_code": 401, "request_id": "req-ml"},
  "firewall": {"table_present": false, "api_ips_count": 0,
    "output_drop_packets": 0, "gcm_rule_count": 2, "has_pref600": false},
  "dns": {"mode": "split", "resolv_conf_stub_127_0_0_53": true,
    "ws_inet_dns": "  DNS Servers: 127.0.0.53\n  10.255.255.1\n  10.255.255.2"}
}'
_run_doctor
_assert_eq 1 "${DOC_RC}" "multiline ws_inet_dns rc (auth_error)"
_assert_eq 2 "$(_jq_count)" "multiline ws_inet_dns jq count"
_assert_contains "${DOC_ERR}" "gcm-sync reports auth_error (HTTP 401);" \
    "multiline ws_inet_dns keeps sync fields intact"
if [[ "${DOC_ERR}" == *"Invalid direct-WAN listen port"* ]]; then
    printf 'FAIL [multiline ws_inet_dns]: shifted direct_wan port\n' >&2
    exit 1
fi
if [[ "${DOC_ERR}" == *"no DNS server configured"* ]]; then
    printf 'FAIL [multiline ws_inet_dns]: lost ws_inet_dns value\n' >&2
    exit 1
fi

# === Test 5: Malformed and empty payload fail cleanly ===
MOCK_PAYLOAD='{not valid json'
_run_doctor
_assert_eq 1 "${DOC_RC}" "malformed payload rc"
_assert_eq 1 "$(_jq_count)" "malformed payload jq count (stops before human)"
_assert_contains "${DOC_ERR}" "Failed to parse status JSON payload." \
    "malformed payload logs error"
_assert_eq "" "${DOC_OUT}" "malformed payload emits no human output"

MOCK_PAYLOAD=''
_run_doctor
_assert_eq 1 "${DOC_RC}" "empty payload rc"
_assert_eq 1 "$(_jq_count)" "empty payload jq count"
_assert_contains "${DOC_ERR}" "Failed to parse status JSON payload." \
    "empty payload logs error"
_assert_eq "" "${DOC_OUT}" "empty payload emits no human output"

# === Test 6: _collect_status_json nft_json single-pass and fallback ===
MOCK_NFT_JSON=""
# shellcheck disable=SC2034
config_load() {
    WS_P2P_ENABLED=0
    WS_INET_ENABLED=1
    WS_PROTOCOL="wireguard"
}
_wg_iface_json() {
    printf '{"interface":"%s","up":true,"kind":"wireguard",' "$1"
    printf '"mtu":1420,"listen_port":51820,"peers":[]}'
}
_wg_link_exists() { return 1; }
_run_nft() {
    if [[ "${1:-}" == "-j" ]]; then
        printf '%s\n' "${MOCK_NFT_JSON}"
    fi
    return 0
}
_run_ip() {
    printf '50: from all lookup 51801\n'
    printf '600: from all lookup 51801\n'
}
find_peers_json() { return 1; }
_dns_effective_policy() { printf -v "$2" '%s' "dot"; }
gcm_runtime_mode() { printf 'full_tunnel\n'; }

MOCK_NFT_JSON='{
  "nftables": [
    {"set": {"name": "api_ips", "elem": ["198.51.100.1", "198.51.100.2"]}},
    {"rule": {"chain": "output",
      "expr": [{"counter": {"packets": 7, "bytes": 420}}, {"drop": null}]}},
    {"rule": {"chain": "dns_guard",
      "expr": [{"counter": {"packets": 4, "bytes": 240}}, {"drop": null}]}},
    {"rule": {"chain": "input",
      "expr": [{"counter": {"packets": 99, "bytes": 1000}}, {"drop": null}]}}
  ]
}'
_fw_pair() {
    "${real_jq}" -r '
        "\(.firewall.api_ips_count) \(.firewall.output_drop_packets)"
    ' <<<"$1"
}

_reset_jq_count
status_valid="$(_orig_collect_status_json)"
# Expected jq spawns: 1 nft_json + 1 fw_j + 1 dns_j + 1 final assembly = 4
_assert_eq 4 "$(_jq_count)" "collect_status_json valid nft_json jq count"
_assert_eq "2 11" "$(_fw_pair "${status_valid}")" \
    "valid nft_json extracts api_ips_count and output_drop_packets"

MOCK_NFT_JSON='{corrupt nft json'
_reset_jq_count
status_bad="$(_orig_collect_status_json)"
_assert_eq 4 "$(_jq_count)" "collect_status_json malformed nft_json jq count"
_assert_eq "0 0" "$(_fw_pair "${status_bad}")" \
    "malformed nft_json falls back to 0 0"

MOCK_NFT_JSON=''
_reset_jq_count
status_empty="$(_orig_collect_status_json)"
_assert_eq 4 "$(_jq_count)" "collect_status_json empty nft_json jq count"
_assert_eq "0 0" "$(_fw_pair "${status_empty}")" \
    "empty nft_json falls back to 0 0"

printf 'PASS: status_doctor.sh jq consolidation tests verified.\n'
