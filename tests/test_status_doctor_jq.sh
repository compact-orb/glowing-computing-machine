#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools jq

real_jq="$(command -v jq)"

tmp_dir="" stub_bin=""
test_init_sandbox

jq_log="${tmp_dir}/jq_calls.log"
export MOCK_JQ_LOG="${jq_log}"
export GCM_DRY_RUN=1
export GCM_SKIP_RESOLVECTL=0

stub_passthrough_log jq "${real_jq}" MOCK_JQ_LOG name
stub_noop ip nft resolvectl awg
export PATH="${stub_bin}:${PATH}"

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/status_doctor.sh
source "${REPO_ROOT}/lib/status_doctor.sh"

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
wg_link_exists() { return 1; }
run_nft() {
    if [[ "${1:-}" == "-j" ]]; then
        printf '%s\n' "${MOCK_NFT_JSON}"
    fi
    return 0
}
run_ip() {
    printf '50: from all lookup 51801\n'
    printf '600: from all lookup 51801\n'
}
# Save original find_peers_json and dns_effective_policy before Test 6 stubs.
eval "$(declare -f find_peers_json |
    sed '1s/^find_peers_json/_orig_find_peers_json/')"
eval "$(declare -f dns_effective_policy |
    sed '1s/^dns_effective_policy/_orig_dns_effective_policy/')"
find_peers_json() { return 1; }
dns_effective_policy() { printf -v "$2" '%s' "dot"; }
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

# === Test 7: _collect_status_json host-path fixtures without root ===
sync_run="${tmp_dir}/sync-run"
sync_state="${tmp_dir}/sync-state"
sys_mod="${tmp_dir}/sys-module"
resolv_f="${tmp_dir}/resolv.conf"
create_directory "${sync_run}" "${sync_state}" "${sys_mod}/amneziawg"

export GCM_SYNC_RUN_DIR="${sync_run}"
export GCM_SYNC_STATE_DIR="${sync_state}"
export GCM_RESOLV_CONF="${resolv_f}"
export GCM_SYS_MODULE_DIR="${sys_mod}"

# Restore real find_peers_json and dns_effective_policy for fixture tests.
find_peers_json() { _orig_find_peers_json "$@"; }
dns_effective_policy() { _orig_dns_effective_policy "$@"; }

cat >"${sync_run}/state.json" <<'EOF'
{"schema_version":1,"status":"ok","revision":42,"http_code":200}
EOF
cat >"${sync_state}/peers.json" <<'EOF'
{"dns":{"domain":"mesh.example","upstreams":["1.1.1.1@853#cloudflare-dns.com"]}}
EOF
printf 'nameserver 127.0.0.53\n' >"${resolv_f}"
cat >"${GCM_STATE_DIR}/tunnels.json" <<'EOF'
{"ws_inet":{"host":"de-fra.windscribe.com"}}
EOF

status_fix="$(_orig_collect_status_json)"
_assert_eq "ok" "$("${real_jq}" -r '.sync.status' <<<"${status_fix}")" \
    "fixture sync state status"
_assert_eq "42" "$("${real_jq}" -r '.sync.revision' <<<"${status_fix}")" \
    "fixture sync state revision"
_assert_eq "true" \
    "$("${real_jq}" -r '.dns.resolv_conf_stub_127_0_0_53' <<<"${status_fix}")" \
    "fixture resolv.conf stub true"
_assert_eq "dot" "$("${real_jq}" -r '.dns.mode' <<<"${status_fix}")" \
    "fixture dns mode from GCM_SYNC_STATE_DIR peers.json"
_assert_eq "true" \
    "$("${real_jq}" -r '.awg.module_loaded' <<<"${status_fix}")" \
    "fixture awg module_loaded true"
_assert_eq "de-fra.windscribe.com" \
    "$("${real_jq}" -r '.ws_inet.host' <<<"${status_fix}")" \
    "fixture tunnels.json ws_inet host"

# Malformed sync state, non-stub resolv.conf, missing module dir, direct_wan
printf '{bad json' >"${sync_run}/state.json"
printf 'nameserver 9.9.9.9\n' >"${resolv_f}"
rm -rf "${sys_mod}/amneziawg"
printf '{}\n' >"${sync_run}/peers.json"
printf '51900\n' >"${GCM_STATE_DIR}/p2p_port"
printf '203.0.113.5:51900\n' >"${GCM_STATE_DIR}/p2p_endpoint"
gcm_runtime_mode() { printf 'direct_wan\n'; }

status_fb="$(_orig_collect_status_json)"
_assert_eq "inactive" "$("${real_jq}" -r '.sync.status' <<<"${status_fb}")" \
    "malformed sync state falls back to inactive"
_assert_eq "false" \
    "$("${real_jq}" -r '.dns.resolv_conf_stub_127_0_0_53' <<<"${status_fb}")" \
    "non-stub resolv.conf sets stub false"
_assert_eq "robert" "$("${real_jq}" -r '.dns.mode' <<<"${status_fb}")" \
    "GCM_SYNC_RUN_DIR peers.json overrides state dir"
_assert_eq "false" \
    "$("${real_jq}" -r '.awg.module_loaded' <<<"${status_fb}")" \
    "missing module dir sets module_loaded false"
_assert_eq "51900" \
    "$("${real_jq}" -r '.direct_wan.listen_port' <<<"${status_fb}")" \
    "direct_wan reads p2p_port fixture"
_assert_eq "203.0.113.5:51900" \
    "$("${real_jq}" -r '.direct_wan.endpoint' <<<"${status_fb}")" \
    "direct_wan reads p2p_endpoint fixture"

# === Test 8: Direct stage helper unit tests (zero jq spawns) ===
_reset_jq_count
# shellcheck disable=SC2034
declare -A st_ok=(
    [p2p_mode]="full_tunnel"
    [ws_protocol]="amneziawg"
    [ws_inet_enabled]="true"
    [ws_inet_up]="true"
    [ws_inet_kind]="amneziawg"
    [ws_p2p_up]="true"
    [ws_p2p_kind]="amneziawg"
    [wg_p2p_up]="true"
    [awg_module_loaded]="true"
    [fw_table_present]="true"
    [fw_api_ips_count]="0"
    [fw_rule_count]="9"
    [fw_has_pref600]="true"
    [dns_stub_ok]="true"
    [dns_ws_inet]="DNS Servers: 127.0.0.53"
    [sync_status]="ok"
    [sync_http_code]="200"
    [direct_port]="0"
    [direct_endpoint]=""
    [wg_p2p_port]="51822"
)
_doctor_check_awg_runtime st_ok
_doctor_check_full_tunnel st_ok
_doctor_check_sync_and_dns st_ok
_assert_eq 0 "$(_jq_count)" "direct doctor helpers spawn zero jq"

st_bad_awg_rc=0
st_ok[awg_module_loaded]="false"
st_bad_awg_err="$(_doctor_check_awg_runtime st_ok 2>&1)" || st_bad_awg_rc=$?
_assert_eq 1 "${st_bad_awg_rc}" "awg runtime fails when module unloaded"
_assert_contains "${st_bad_awg_err}" "amneziawg kernel module is not loaded." \
    "awg runtime logs unloaded module"
st_ok[awg_module_loaded]="true"

st_bad_ft_rc=0
st_ok[fw_has_pref600]="false"
st_bad_ft_err="$(_doctor_check_full_tunnel st_ok 2>&1)" || st_bad_ft_rc=$?
_assert_eq 1 "${st_bad_ft_rc}" "full tunnel fails without pref 600"
_assert_contains "${st_bad_ft_err}" \
    "Catch-all policy rule pref 600 is absent;" \
    "full tunnel logs missing pref 600"

# shellcheck disable=SC2034
declare -A st_p2p=(
    [p2p_mode]="ws_p2p_only"
    [ws_protocol]="amneziawg"
    [ws_inet_up]="false"
    [ws_p2p_up]="true"
    [ws_p2p_kind]="wireguard"
    [wg_p2p_up]="true"
    [fw_rule_count]="2"
    [direct_port]="0"
    [direct_endpoint]=""
    [wg_p2p_port]="0"
)
st_bad_p2p_rc=0
st_bad_p2p_err="$(_doctor_check_p2p_only st_p2p 2>&1)" || st_bad_p2p_rc=$?
_assert_eq 1 "${st_bad_p2p_rc}" "ws_p2p_only fails on wrong ws-p2p awg kind"
_assert_contains "${st_bad_p2p_err}" \
    "ws-p2p link kind is 'wireguard', expected amneziawg." \
    "ws_p2p_only reports wrong kind"

st_sync_rc=0
st_ok[sync_status]="backoff"
# shellcheck disable=SC2034
st_ok[sync_http_code]="503"
st_sync_err="$(_doctor_check_sync_and_dns st_ok 2>&1)" || st_sync_rc=$?
_assert_eq 0 "${st_sync_rc}" "backoff status warns without failing"
_assert_contains "${st_sync_err}" "gcm-sync is in backoff (HTTP 503)." \
    "sync helper logs backoff warning"

st_ok[sync_status]="ok"
# shellcheck disable=SC2034
st_ok[dns_stub_ok]="false"
custom_rc="${tmp_dir}/custom-resolv.conf"
dns_custom_err="$(
    GCM_RESOLV_CONF="${custom_rc}" GCM_SKIP_RESOLVECTL=1 \
        _doctor_check_sync_and_dns st_ok 2>&1
)"
_assert_contains "${dns_custom_err}" \
    "${custom_rc} does not reference systemd-resolved" \
    "doctor DNS warn uses GCM_RESOLV_CONF override"
dns_default_err="$(
    unset GCM_RESOLV_CONF
    GCM_SKIP_RESOLVECTL=1 _doctor_check_sync_and_dns st_ok 2>&1
)"
_assert_contains "${dns_default_err}" \
    "/etc/resolv.conf does not reference systemd-resolved" \
    "doctor DNS warn falls back to /etc/resolv.conf"
dns_active_rc=0
dns_active_err="$(
    systemctl() { return 0; }
    GCM_RESOLV_CONF="${custom_rc}" GCM_SKIP_RESOLVECTL=0 \
        _doctor_check_sync_and_dns st_ok 2>&1
)" || dns_active_rc=$?
_assert_eq 1 "${dns_active_rc}" \
    "doctor DNS error returns 1 when resolved active"
_assert_contains "${dns_active_err}" \
    "${custom_rc} does not use 127.0.0.53 stub while" \
    "doctor DNS error uses GCM_RESOLV_CONF override"

# === Test 9: Android sync.pid warning gated on P2P_SYNC_MODE=sse ===
(
    export GCM_PLATFORM="android"
    and_cfg="${tmp_dir}/and_doc_cfg"
    and_run="${tmp_dir}/and_doc_run"
    create_directory "${and_cfg}" "${and_run}"
    export GCM_CONFIG_DIR="${and_cfg}"
    export GCM_RUN_DIR="${and_run}"
    printf 'tok-android\n' >"${and_cfg}/p2p.token"
    rm -f "${and_run}/sync.pid"

    # _collect_status_json exposes .sync.mode (poll default on Android, sse
    # when configured).
    # shellcheck disable=SC2034
    config_load() {
        WS_P2P_ENABLED=0
        WS_INET_ENABLED=1
        WS_PROTOCOL="wireguard"
        P2P_SYNC_MODE=""
    }
    and_status_def="$(_orig_collect_status_json)"
    _assert_eq "poll" \
        "$("${real_jq}" -r '.sync.mode' <<<"${and_status_def}")" \
        "android _collect_status_json defaults sync.mode=poll when empty"
    # shellcheck disable=SC2034
    config_load() {
        WS_P2P_ENABLED=0
        WS_INET_ENABLED=1
        WS_PROTOCOL="wireguard"
        P2P_SYNC_MODE="poll"
    }
    and_status_poll="$(_orig_collect_status_json)"
    _assert_eq "poll" \
        "$("${real_jq}" -r '.sync.mode' <<<"${and_status_poll}")" \
        "android _collect_status_json exposes sync.mode=poll"
    # shellcheck disable=SC2034
    config_load() {
        WS_P2P_ENABLED=0
        WS_INET_ENABLED=1
        WS_PROTOCOL="wireguard"
        P2P_SYNC_MODE="sse"
    }
    and_status_sse="$(_orig_collect_status_json)"
    _assert_eq "sse" \
        "$("${real_jq}" -r '.sync.mode' <<<"${and_status_sse}")" \
        "android _collect_status_json exposes sync.mode=sse"

    # Linux always reports sync.mode=sse even when P2P_SYNC_MODE=poll.
    (
        export GCM_PLATFORM="linux"
        # shellcheck disable=SC2034
        config_load() {
            WS_P2P_ENABLED=0
            WS_INET_ENABLED=1
            WS_PROTOCOL="wireguard"
            P2P_SYNC_MODE="poll"
        }
        lin_status="$(_orig_collect_status_json)"
        _assert_eq "sse" \
            "$("${real_jq}" -r '.sync.mode' <<<"${lin_status}")" \
            "linux _collect_status_json forces sync.mode=sse"
    )

    # Direct _doctor_check_sync_and_dns tests: poll (explicit or omitted)
    # does NOT warn about missing sync.pid; sse DOES warn.
    # shellcheck disable=SC2034
    declare -A st_and=(
        [ws_inet_enabled]="false"
        [wg_p2p_up]="false"
        [sync_status]="ok"
        [sync_http_code]="200"
        [sync_mode]="poll"
    )
    poll_err="$(_doctor_check_sync_and_dns st_and 2>&1)"
    _assert_not_contains "${poll_err}" "gcm p2p sync daemon is not running." \
        "android doctor poll mode does not warn on missing sync.pid"

    unset 'st_and[sync_mode]'
    unset P2P_SYNC_MODE
    omit_err="$(_doctor_check_sync_and_dns st_and 2>&1)"
    _assert_not_contains "${omit_err}" "gcm p2p sync daemon is not running." \
        "android doctor defaults to poll when sync_mode omitted"

    # shellcheck disable=SC2034
    st_and[sync_mode]="sse"
    sse_err="$(_doctor_check_sync_and_dns st_and 2>&1)"
    _assert_contains "${sse_err}" "gcm p2p sync daemon is not running." \
        "android doctor sse mode warns on missing sync.pid"
)

printf 'PASS: status_doctor.sh jq consolidation tests verified.\n'
