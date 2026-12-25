#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools jq openssl

tmp_dir="" stub_bin="" cfg_dir="" run_dir="" mock_state="" call_log=""
test_init_sandbox

sync_run="${tmp_dir}/run-sync"
sync_state="${tmp_dir}/state-sync"
create_directory "${sync_run}" "${sync_state}"

export GCM_UNBOUND_CONF="${run_dir}/unbound.conf"
export GCM_UPLINK_LINKS_FILE="${run_dir}/uplink_dns_links"
export GCM_SKIP_RESOLVECTL=0

stub_systemctl
stub_noop_log resolvectl
stub_ss
stub_unbound_checkconf

stub_write ip <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-o" && "${2:-}" == "link" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/ip_links" ]]; then
        cat "${MOCK_STATE_DIR}/ip_links"
    fi
fi
exit 0
EOF

export PATH="${stub_bin}:${PATH}"

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/unbound_dns.sh
source "${REPO_ROOT}/lib/unbound_dns.sh"

# === Test 1: find_peers_json honors GCM_SYNC_RUN_DIR / GCM_SYNC_STATE_DIR ===
GCM_SYNC_RUN_DIR="${sync_run}" GCM_SYNC_STATE_DIR="${sync_state}"
export GCM_SYNC_RUN_DIR GCM_SYNC_STATE_DIR
_assert_eq "" "$(find_peers_json)" "find_peers_json empty dirs"

printf '{}\n' >"${sync_state}/peers.json"
_assert_eq "${sync_state}/peers.json" "$(find_peers_json)" \
    "find_peers_json falls back to GCM_SYNC_STATE_DIR"

printf '{}\n' >"${sync_run}/peers.json"
_assert_eq "${sync_run}/peers.json" "$(find_peers_json)" \
    "find_peers_json prefers GCM_SYNC_RUN_DIR"

# === Test 2: _dns_effective_policy ===
mode="" dom="" ups=""
_dns_effective_policy "" mode dom ups
_assert_eq "robert" "${mode}" "policy default mode"
_assert_eq "gcm.internal" "${dom}" "policy default domain"
_assert_eq "" "${ups}" "policy default upstreams"

peers_dot="${tmp_dir}/peers_dot.json"
cat >"${peers_dot}" <<'EOF'
{
  "dns": {
    "domain": "mesh.example",
    "upstreams": [
      "1.1.1.1@853#cloudflare-dns.com",
      "[2606:4700:4700::1111]@853#cloudflare-dns.com"
    ]
  },
  "peers": [
    {"device_id": "node-b", "assigned_ip": "198.18.0.2"},
    {"device_id": "bad host", "assigned_ip": "198.18.0.3"},
    {"device_id": "node-c", "assigned_ip": "not-an-ip"}
  ]
}
EOF
_dns_effective_policy "${peers_dot}" mode dom ups
_assert_eq "dot" "${mode}" "policy dot mode"
_assert_eq "mesh.example" "${dom}" "policy custom domain"
_assert_contains "${ups}" "1.1.1.1@853#cloudflare-dns.com" "policy upstreams"

peers_bad_dom="${tmp_dir}/peers_bad_dom.json"
printf '{"dns":{"domain":"bad..domain"}}\n' >"${peers_bad_dom}"
rc=0
(
    _dns_effective_policy "${peers_bad_dom}" mode dom ups
) 2>/dev/null || rc=$?
_assert_eq 1 "${rc}" "policy rejects invalid domain"

peers_bad_ups="${tmp_dir}/peers_bad_ups.json"
printf '{"dns":{"upstreams":["not_an_ip@853"]}}\n' >"${peers_bad_ups}"
rc=0
(
    _dns_effective_policy "${peers_bad_ups}" mode dom ups
) 2>/dev/null || rc=$?
_assert_eq 1 "${rc}" "policy rejects invalid upstreams"

peers_osc_dom="${tmp_dir}/peers_osc_dom.json"
printf '{"dns":{"domain":"\\u001b]0;gcm-title\\u0007"}}\n' >"${peers_osc_dom}"
dns_err_f="${tmp_dir}/dns_san_err.txt"
rc=0
(
    _dns_effective_policy "${peers_osc_dom}" mode dom ups
) 2>"${dns_err_f}" || rc=$?
_assert_eq 1 "${rc}" "policy rejects OSC domain"
dns_err_txt="$(<"${dns_err_f}")"
_assert_contains "${dns_err_txt}" "Invalid .dns.domain '<redacted>'" \
    "policy sanitizes OSC-only domain"
_assert_not_contains "${dns_err_txt}" $'\x1b' \
    "policy strips ESC from OSC domain"
_assert_not_contains "${dns_err_txt}" $'\x07' \
    "policy strips BEL from OSC domain"

peers_csi_dom="${tmp_dir}/peers_csi_dom.json"
printf '{"dns":{"domain":"\\u001b[31mbad\\tdom\\u001b[0m"}}\n' \
    >"${peers_csi_dom}"
rc=0
(
    _dns_effective_policy "${peers_csi_dom}" mode dom ups
) 2>"${dns_err_f}" || rc=$?
_assert_eq 1 "${rc}" "policy rejects CSI domain"
dns_err_txt="$(<"${dns_err_f}")"
_assert_contains "${dns_err_txt}" "Invalid .dns.domain 'bad dom'" \
    "policy sanitizes CSI and tab in domain"
_assert_not_contains "${dns_err_txt}" $'\x1b' \
    "policy strips ESC from CSI domain"

peers_osc_ups="${tmp_dir}/peers_osc_ups.json"
printf '{"dns":{"upstreams":["\\u001b]0;gcm-title\\u0007"]}}\n' \
    >"${peers_osc_ups}"
rc=0
(
    _dns_effective_policy "${peers_osc_ups}" mode dom ups
) 2>"${dns_err_f}" || rc=$?
_assert_eq 1 "${rc}" "policy rejects OSC upstreams"
dns_err_txt="$(<"${dns_err_f}")"
_assert_contains "${dns_err_txt}" "Invalid .dns.upstreams '<redacted>'" \
    "policy sanitizes OSC-only upstreams"
_assert_not_contains "${dns_err_txt}" $'\x1b' \
    "policy strips ESC from OSC upstreams"
_assert_not_contains "${dns_err_txt}" $'\x07' \
    "policy strips BEL from OSC upstreams"

peers_csi_ups="${tmp_dir}/peers_csi_ups.json"
printf '{"dns":{"upstreams":["\\u001b[31mbad\\r\\tups\\u001b[0m"]}}\n' \
    >"${peers_csi_ups}"
rc=0
(
    _dns_effective_policy "${peers_csi_ups}" mode dom ups
) 2>"${dns_err_f}" || rc=$?
_assert_eq 1 "${rc}" "policy rejects CSI upstreams"
dns_err_txt="$(<"${dns_err_f}")"
_assert_contains "${dns_err_txt}" "Invalid .dns.upstreams 'bad ups'" \
    "policy sanitizes CSI and control chars in upstreams"
_assert_not_contains "${dns_err_txt}" $'\x1b' \
    "policy strips ESC from CSI upstreams"

# === Test 3: dns_upstream_ips ===
declare -a u_v4=() u_v6=()
dns_upstream_ips u_v4 u_v6 ""
_assert_eq 0 "${#u_v4[@]}" "upstream_ips robert v4 empty"
_assert_eq 0 "${#u_v6[@]}" "upstream_ips robert v6 empty"

dns_upstream_ips u_v4 u_v6 "${peers_dot}"
_assert_eq 1 "${#u_v4[@]}" "upstream_ips dot v4 count"
_assert_eq "1.1.1.1" "${u_v4[0]}" "upstream_ips dot v4 value"
_assert_eq 1 "${#u_v6[@]}" "upstream_ips dot v6 count"
_assert_eq "2606:4700:4700::1111" "${u_v6[0]}" "upstream_ips dot v6 value"

# === Test 4: _unbound_render_conf ===
cat >"${cfg_dir}/p2p.env" <<'EOF'
P2P_DEVICE_ID=node-a
P2P_ASSIGNED_IP=198.18.0.1
EOF

WS_INET_ENABLED=1
conf_rob="$(
    _unbound_render_conf "robert" "gcm.internal" "" 0 "10.255.255.1" \
        "${cfg_dir}" "${peers_dot}"
)"
_assert_contains "${conf_rob}" 'do-ip6: no' "render robert do-ip6 no"
_assert_contains "${conf_rob}" \
    'local-data: "node-a.gcm.internal. 60 IN A 198.18.0.1"' \
    "render self local-data"
_assert_contains "${conf_rob}" \
    'local-data: "node-b.gcm.internal. 60 IN A 198.18.0.2"' \
    "render peer local-data"
_assert_not_contains "${conf_rob}" 'node-c' "render skips invalid peer ip"
_assert_contains "${conf_rob}" 'forward-tls-upstream: no' \
    "render robert plain forward"
_assert_contains "${conf_rob}" 'forward-addr: 10.255.255.1@53' \
    "render robert addr"

conf_dot_v4="$(
    _unbound_render_conf "dot" "mesh.example" \
        "1.1.1.1@853#cf,[2606:4700:4700::1111]@853#cf" \
        0 "10.255.255.1" "${cfg_dir}" ""
)"
_assert_contains "${conf_dot_v4}" 'forward-tls-upstream: yes' \
    "render dot tls yes"
_assert_contains "${conf_dot_v4}" 'forward-addr: 1.1.1.1@853#cf' \
    "render dot keeps v4"
_assert_not_contains "${conf_dot_v4}" '2606:4700:4700::1111' \
    "render dot drops v6 when has_v6=0"

conf_dot_v6only="$(
    _unbound_render_conf "dot" "mesh.example" \
        "[2606:4700:4700::1111]@853#cf" 0 "10.255.255.1" "${cfg_dir}" ""
)"
_assert_contains "${conf_dot_v6only}" 'forward-tls-upstream: no' \
    "render dot v6-only falls back to robert when has_v6=0"

conf_dot_both="$(
    _unbound_render_conf "dot" "mesh.example" \
        "1.1.1.1@853#cf,[2606:4700:4700::1111]@853#cf" \
        1 "10.255.255.1" "${cfg_dir}" ""
)"
_assert_contains "${conf_dot_both}" 'do-ip6: yes' "render dot do-ip6 yes"
_assert_contains "${conf_dot_both}" \
    'forward-addr: [2606:4700:4700::1111]@853#cf' \
    "render dot includes v6 when has_v6=1"

bad_mix_ups="[1.1.1.1@853#cf,1.1.1.1]@853#cf,[2606:4700:4700::1111@853#cf,"
bad_mix_ups+="2606:4700:4700::1111]@853#cf,[1.1.1.1]@853#cf,"
bad_mix_ups+="1.1.1.1@853#foo.local,1.1.1.1@853#cloudflare-dns.com,"
bad_mix_ups+="2606:4700:4700::1111@853#cloudflare-dns.com"
declare -a parse_v4=() parse_v6=() parse_specs=()
_dns_parse_upstreams "${bad_mix_ups}" 1 parse_v4 parse_v6 parse_specs
_assert_eq 1 "${#parse_v4[@]}" "parse_upstreams keeps only valid v4"
_assert_eq "1.1.1.1" "${parse_v4[0]}" "parse_upstreams valid v4 value"
_assert_eq 1 "${#parse_v6[@]}" "parse_upstreams keeps only valid v6"
_assert_eq "2606:4700:4700::1111" "${parse_v6[0]}" \
    "parse_upstreams valid bare v6 value"
_assert_eq 2 "${#parse_specs[@]}" "parse_upstreams skips invalid specs"

conf_bad_mix="$(
    _unbound_render_conf "dot" "mesh.example" "${bad_mix_ups}" 1 \
        "10.255.255.1" "${cfg_dir}" ""
)"
_assert_contains "${conf_bad_mix}" \
    'forward-addr: 1.1.1.1@853#cloudflare-dns.com' \
    "render skips malformed upstreams and keeps valid v4"
_assert_contains "${conf_bad_mix}" \
    'forward-addr: 2606:4700:4700::1111@853#cloudflare-dns.com' \
    "render keeps valid bare v6"
_assert_not_contains "${conf_bad_mix}" 'forward-addr: [' \
    "render never emits unmatched or bracketed-ipv4 forward-addr"
_assert_not_contains "${conf_bad_mix}" '1.1.1.1]' \
    "render never emits trailing-bracket ipv4 forward-addr"
_assert_not_contains "${conf_bad_mix}" 'foo.local' \
    "render skips .local upstream"

conf_all_bad="$(
    _unbound_render_conf "dot" "mesh.example" \
        "[1.1.1.1@853#cf,[2606:4700:4700::1111@853#cf,[1.1.1.1]@853#cf" \
        1 "10.255.255.1" "${cfg_dir}" ""
)"
_assert_contains "${conf_all_bad}" 'forward-tls-upstream: no' \
    "render falls back to robert when all upstreams are malformed"
_assert_not_contains "${conf_all_bad}" '[' \
    "render all-malformed emits no brackets"

WS_INET_ENABLED=0
conf_p2p="$(
    _unbound_render_conf "robert" "gcm.internal" "" 0 "10.255.255.1" \
        "${cfg_dir}" ""
)"
_assert_not_contains "${conf_p2p}" 'forward-zone:' \
    "render p2p-only omits root forward-zone"
# shellcheck disable=SC2034
WS_INET_ENABLED=1

# Edge cases for single-pass jq peer validation in _unbound_render_conf
label63="a1234567890123456789012345678901234567890123456789012345678901b"
label64="${label63}c"
empty_cfg_dir="${tmp_dir}/empty-cfg"
create_directory "${empty_cfg_dir}"

peers_edge="${tmp_dir}/peers_edge.json"
cat >"${peers_edge}" <<EOF
{
  "peers": [
    {"device_id": "a", "assigned_ip": "0.0.0.0"},
    {"device_id": "0", "assigned_ip": "255.255.255.255"},
    {"device_id": "${label63}", "assigned_ip": "10.0.0.1"},
    {"device_id": "${label64}", "assigned_ip": "10.0.0.2"},
    {"device_id": "Upper-Case", "assigned_ip": "10.0.0.3"},
    {"device_id": "-leading", "assigned_ip": "10.0.0.4"},
    {"device_id": "trailing-", "assigned_ip": "10.0.0.5"},
    {"device_id": "bad space", "assigned_ip": "10.0.0.6"},
    {"device_id": "bad\\nline", "assigned_ip": "10.0.0.7"},
    {"device_id": "bad\\rcarriage", "assigned_ip": "10.0.0.8"},
    {"device_id": "bad|pipe", "assigned_ip": "10.0.0.9"},
    {"device_id": "dup-node", "assigned_ip": "198.18.0.10"},
    {"device_id": "dup-node", "assigned_ip": "198.18.0.10"},
    {"device_id": "lead-zero-1", "assigned_ip": "10.01.0.1"},
    {"device_id": "lead-zero-2", "assigned_ip": "00.0.0.1"},
    {"device_id": "overflow-1", "assigned_ip": "256.0.0.1"},
    {"device_id": "overflow-2", "assigned_ip": "10.0.0.999"},
    {"device_id": "short-ip", "assigned_ip": "10.0.1"},
    {"device_id": "long-ip", "assigned_ip": "10.0.1.2.3"},
    {"device_id": "nl-ip", "assigned_ip": "10.0.0.11\\n"},
    {"device_id": 12345, "assigned_ip": "10.0.0.12"},
    {"device_id": null, "assigned_ip": "10.0.0.13"},
    {"device_id": ["arr"], "assigned_ip": "10.0.0.14"},
    {"device_id": "num-ip", "assigned_ip": 167772161},
    {"device_id": "null-ip", "assigned_ip": null},
    {"device_id": "obj-ip", "assigned_ip": {"ip": "10.0.0.15"}},
    null,
    42,
    "not-an-object",
    ["not-an-object"],
    {"device_id": "after-bad", "assigned_ip": "198.18.0.99"}
  ]
}
EOF

conf_edge="$(
    _unbound_render_conf "robert" "gcm.internal" "" 0 "10.255.255.1" \
        "${empty_cfg_dir}" "${peers_edge}"
)"
edge_records="$(grep '^[[:space:]]*local-data:' <<<"${conf_edge}")"
expected_edge_records="$(
    printf '%s\n' \
        '    local-data: "a.gcm.internal. 60 IN A 0.0.0.0"' \
        '    local-data: "0.gcm.internal. 60 IN A 255.255.255.255"' \
        "    local-data: \"${label63}.gcm.internal. 60 IN A 10.0.0.1\"" \
        '    local-data: "dup-node.gcm.internal. 60 IN A 198.18.0.10"' \
        '    local-data: "dup-node.gcm.internal. 60 IN A 198.18.0.10"' \
        '    local-data: "after-bad.gcm.internal. 60 IN A 198.18.0.99"'
)"
_assert_eq "${expected_edge_records}" "${edge_records}" \
    "render edge-case validation, order, and duplicate preservation"

# Missing, empty, non-array .peers, non-object root, and malformed JSON
for bad_case in '{}' '{"peers":[]}' '{"peers":null}' '{"peers":"bad"}' \
    '[]' '{broken'; do
    bad_f="${tmp_dir}/peers_bad_struct.json"
    printf '%s\n' "${bad_case}" >"${bad_f}"
    conf_bad="$(
        _unbound_render_conf "robert" "gcm.internal" "" 0 "10.255.255.1" \
            "${empty_cfg_dir}" "${bad_f}"
    )"
    _assert_not_contains "${conf_bad}" 'local-data:' \
        "render emits no local-data for ${bad_case}"
done

# Regression: _unbound_render_conf must not call bash validators for peers.json
bash_val_calls="${tmp_dir}/bash_val_calls"
: >"${bash_val_calls}"
conf_no_bash_val="$(
    is_valid_hostname_label() {
        printf 'host:%s\n' "$1" >>"${bash_val_calls}"
        return 1
    }
    is_valid_ipv4() {
        printf 'ip:%s\n' "$1" >>"${bash_val_calls}"
        return 1
    }
    _unbound_render_conf "robert" "gcm.internal" "" 0 "10.255.255.1" \
        "${empty_cfg_dir}" "${peers_dot}"
)"
_assert_eq "" "$(<"${bash_val_calls}")" \
    "render peers does not call bash is_valid_hostname_label or is_valid_ipv4"
_assert_contains "${conf_no_bash_val}" \
    'local-data: "node-b.gcm.internal. 60 IN A 198.18.0.2"' \
    "render peers still emits valid peer without bash validators"

# === Test 5: dns_require_resolved ===
resolv_f="${tmp_dir}/resolv.conf"
export GCM_RESOLV_CONF="${resolv_f}"
printf 'nameserver 127.0.0.53\n' >"${resolv_f}"

# Dry-run and skip bypasses succeed even if service inactive
rm -f "${mock_state}/active_systemd-resolved.service"
GCM_DRY_RUN=1 dns_require_resolved
GCM_SKIP_RESOLVECTL=1 dns_require_resolved

# Inactive service fails
rc=0
(dns_require_resolved) 2>/dev/null || rc=$?
_assert_eq 1 "${rc}" "dns_require_resolved fails when inactive"

# Active service + stub resolv.conf succeeds
: >"${mock_state}/active_systemd-resolved.service"
dns_require_resolved

# Active service + non-stub resolv.conf fails
printf 'nameserver 8.8.8.8\n' >"${resolv_f}"
rc=0
(dns_require_resolved) 2>/dev/null || rc=$?
_assert_eq 1 "${rc}" "dns_require_resolved fails on non-stub resolv.conf"

# === Test 6: _unbound_wait_listen ===
export GCM_UNBOUND_WAIT_TRIES=3
export GCM_UNBOUND_WAIT_INTERVAL=0

rm -f "${mock_state}/ss_count"
printf 'match\n' >"${mock_state}/ss_mode"
_unbound_wait_listen
_assert_eq "1" "$(<"${mock_state}/ss_count")" "wait_listen immediate match"

rm -f "${mock_state}/ss_count"
printf 'retry2\n' >"${mock_state}/ss_mode"
_unbound_wait_listen
_assert_eq "2" "$(<"${mock_state}/ss_count")" "wait_listen matches on retry 2"

rm -f "${mock_state}/ss_count"
printf 'never\n' >"${mock_state}/ss_mode"
rc=0
_unbound_wait_listen || rc=$?
_assert_eq 1 "${rc}" "wait_listen returns 1 on timeout"
_assert_eq "3" "$(<"${mock_state}/ss_count")" "wait_listen respects max tries"

# === Test 7: _dns_active_uplinks ===
cat >"${mock_state}/ip_links" <<'EOF'
1: lo: <LOOPBACK,UP> mtu 65536
2: wlan0: <BROADCAST,UP> mtu 1500
3: eth0@if9: <BROADCAST,UP> mtu 1500
4: ws-inet: <POINTOPOINT,UP> mtu 1420
5: ws-p2p: <POINTOPOINT,UP> mtu 1420
6: wg-p2p: <POINTOPOINT,UP> mtu 1340
7: vp_1@if12: <BROADCAST,UP> mtu 1340
8: enp3s0: <BROADCAST,UP> mtu 1500
EOF
uplinks_out="$(_dns_active_uplinks)"
_assert_eq $'enp3s0\neth0\nwlan0' "${uplinks_out}" \
    "_dns_active_uplinks filters managed links and sorts"

# === Test 8: _dns_set_uplinks_default_route ===
_reset_log
_dns_set_uplinks_default_route "no"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "resolvectl default-route enp3s0 no" \
    "uplinks no disables enp3s0"
_assert_contains "${log_body}" "resolvectl default-route eth0 no" \
    "uplinks no disables eth0"
_assert_contains "${log_body}" "resolvectl default-route wlan0 no" \
    "uplinks no disables wlan0"
_assert_eq $'enp3s0\neth0\nwlan0' "$(<"${GCM_UPLINK_LINKS_FILE}")" \
    "uplinks file records disabled interfaces"

_reset_log
_dns_set_uplinks_default_route "yes"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "resolvectl default-route enp3s0 yes" \
    "uplinks yes re-enables enp3s0"
_assert_contains "${log_body}" "resolvectl default-route wlan0 yes" \
    "uplinks yes re-enables wlan0"
if [[ -e "${GCM_UPLINK_LINKS_FILE}" ]]; then
    printf 'FAIL: uplink links file not removed after restore\n' >&2
    exit 1
fi

# === Test 9: unbound_dns_apply ===
# Dry-run skips all commands
_reset_log
GCM_DRY_RUN=1 unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}"
_assert_eq "" "$(<"${call_log}")" "apply dry-run runs no commands"

# Skip resolvectl writes conf but does not call systemctl/resolvectl
_reset_log
rm -f "${GCM_UNBOUND_CONF}"
GCM_SKIP_RESOLVECTL=1 unbound_dns_apply "ws-inet" "10.255.255.1" 0 ""
if [[ ! -r "${GCM_UNBOUND_CONF}" ]]; then
    printf 'FAIL: apply skip-resolvectl did not write unbound.conf\n' >&2
    exit 1
fi
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "unbound-checkconf" \
    "apply runs unbound-checkconf"
_assert_not_contains "${log_body}" "resolvectl" \
    "apply skip-resolvectl skips resolvectl"

# Initial full apply on ws-inet starts gcm-unbound and configures resolvectl
_reset_log
rm -f "${GCM_UNBOUND_CONF}" "${mock_state}/active_gcm-unbound.service"
printf 'match\n' >"${mock_state}/ss_mode"
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "systemctl start gcm-unbound.service" \
    "apply starts inactive gcm-unbound"
_assert_contains "${log_body}" "resolvectl dns ws-inet 127.0.53.1" \
    "apply sets resolvectl dns"
_assert_contains "${log_body}" "resolvectl domain ws-inet ~. mesh.example" \
    "apply sets ws-inet domain"
_assert_contains "${log_body}" "resolvectl default-route ws-inet yes" \
    "apply enables ws-inet default-route"
_assert_contains "${log_body}" "resolvectl dnssec ws-inet no" \
    "apply disables dnssec"
_assert_contains "${log_body}" "resolvectl dnsovertls ws-inet no" \
    "apply disables dnsovertls"

# Second identical apply hits fingerprint fast-path and skips commands
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}"
log_body="$(<"${call_log}")"
_assert_not_contains "${log_body}" "systemctl start" \
    "apply fingerprint skips start"
_assert_not_contains "${log_body}" "systemctl reload-or-restart" \
    "apply fingerprint skips reload"
_assert_not_contains "${log_body}" "resolvectl" \
    "apply fingerprint skips resolvectl"

# systemd-resolved restart (new InvocationID) reapplies resolvectl without
# reloading gcm-unbound.service
printf 'inv-restarted-2\n' >"${mock_state}/resolved_invocation_id"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}"
log_body="$(<"${call_log}")"
_assert_not_contains "${log_body}" "systemctl start" \
    "resolved restart skips unbound start"
_assert_not_contains "${log_body}" "systemctl reload-or-restart" \
    "resolved restart skips unbound reload"
_assert_contains "${log_body}" "resolvectl dns ws-inet 127.0.53.1" \
    "resolved restart reapplies resolvectl dns"
_assert_contains "${log_body}" "resolvectl default-route ws-inet yes" \
    "resolved restart reapplies resolvectl default-route"

# Subsequent identical apply with the new InvocationID hits fast-path again
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}"
log_body="$(<"${call_log}")"
_assert_not_contains "${log_body}" "resolvectl" \
    "stable new InvocationID skips resolvectl"

# Empty InvocationID bypasses both fingerprint skips on repeated calls
: >"${mock_state}/resolved_invocation_id"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}"
log_body="$(<"${call_log}")"
_assert_not_contains "${log_body}" "systemctl reload-or-restart" \
    "empty InvocationID skips unbound reload"
_assert_contains "${log_body}" "resolvectl dns ws-inet 127.0.53.1" \
    "empty InvocationID reapplies resolvectl on first call"
_reset_log
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "resolvectl dns ws-inet 127.0.53.1" \
    "empty InvocationID bypasses cache on second call"
rm -f "${mock_state}/resolved_invocation_id"

# Config change while active reloads gcm-unbound, falls back to restart, and
# fails without touching resolvectl or fingerprint if listen still times out
_gcm_fp_clear dns_apply
fp_file="$(_gcm_fp_path "dns_apply")"
_reset_log
rm -f "${mock_state}/restarted_gcm-unbound.service"
printf 'never\n' >"${mock_state}/ss_mode"
err_file="${tmp_dir}/unbound_err.txt"
rc=0
unbound_dns_apply "wg-p2p" "10.255.255.1" 0 "" 2>"${err_file}" >/dev/null ||
    rc=$?
err_out="$(<"${err_file}")"
log_body="$(<"${call_log}")"
_assert_eq 1 "${rc}" "apply returns 1 when listen times out after restart"
_assert_contains "${log_body}" \
    "systemctl reload-or-restart gcm-unbound.service" \
    "apply reloads active gcm-unbound on change"
_assert_contains "${log_body}" "systemctl restart gcm-unbound.service" \
    "apply falls back to restart on reload listen timeout"
_assert_contains "${err_out}" "gcm-unbound.service failed to bind" \
    "apply logs error on final listen timeout"
_assert_not_contains "${log_body}" "resolvectl" \
    "apply skips resolvectl on listen timeout"
if [[ -e "${fp_file}" ]]; then
    printf 'FAIL: apply wrote dns_apply fingerprint on listen timeout\n' >&2
    exit 1
fi

# Retry with active service and unchanged config (no cached fingerprint)
# verifies listen readiness, falls back to restart, and fails if still unbound
_reset_log
rm -f "${mock_state}/restarted_gcm-unbound.service"
printf 'never\n' >"${mock_state}/ss_mode"
rc=0
unbound_dns_apply "wg-p2p" "10.255.255.1" 0 "" 2>"${err_file}" >/dev/null ||
    rc=$?
log_body="$(<"${call_log}")"
_assert_eq 1 "${rc}" "retry with unchanged config fails when still unbound"
_assert_not_contains "${log_body}" \
    "systemctl reload-or-restart gcm-unbound.service" \
    "retry with unchanged config skips reload"
_assert_contains "${log_body}" "systemctl restart gcm-unbound.service" \
    "retry with unchanged config falls back to restart"
_assert_not_contains "${log_body}" "resolvectl" \
    "retry with unchanged config skips resolvectl when unbound"
if [[ -e "${fp_file}" ]]; then
    printf 'FAIL: unchanged-config retry wrote fingerprint when unbound\n' >&2
    exit 1
fi

# Retry with active service and unchanged config succeeds after restart binds
_reset_log
rm -f "${mock_state}/restarted_gcm-unbound.service"
printf 'after_restart\n' >"${mock_state}/ss_mode"
unbound_dns_apply "wg-p2p" "10.255.255.1" 0 "" 2>"${err_file}" >/dev/null
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "systemctl restart gcm-unbound.service" \
    "unchanged-config retry restarts unbound when not listening"
_assert_contains "${log_body}" "resolvectl domain wg-p2p ~gcm.internal" \
    "unchanged-config retry applies resolvectl after restart binds"
if [[ ! -r "${fp_file}" ]]; then
    printf 'FAIL: unchanged-config retry did not write fingerprint\n' >&2
    exit 1
fi

# Config change while active recovers when reload times out but restart binds
_gcm_fp_clear dns_apply
_reset_log
rm -f "${mock_state}/restarted_gcm-unbound.service"
printf 'after_restart\n' >"${mock_state}/ss_mode"
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}" \
    2>"${err_file}" >/dev/null
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" \
    "systemctl reload-or-restart gcm-unbound.service" \
    "reload fallback test attempts reload-or-restart first"
_assert_contains "${log_body}" "systemctl restart gcm-unbound.service" \
    "reload fallback test restarts gcm-unbound after reload timeout"
_assert_contains "${log_body}" "resolvectl dns ws-inet 127.0.53.1" \
    "reload fallback test applies resolvectl after restart binds"
if [[ ! -r "${fp_file}" ]]; then
    printf 'FAIL: reload fallback did not write dns_apply fingerprint\n' >&2
    exit 1
fi

# Inactive service start bind timeout fails without restart or resolvectl
_gcm_fp_clear dns_apply
rm -f "${mock_state}/active_gcm-unbound.service" \
    "${mock_state}/restarted_gcm-unbound.service"
_reset_log
printf 'never\n' >"${mock_state}/ss_mode"
rc=0
unbound_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}" \
    2>"${err_file}" >/dev/null || rc=$?
log_body="$(<"${call_log}")"
_assert_eq 1 "${rc}" "inactive start bind timeout returns 1"
_assert_contains "${log_body}" "systemctl start gcm-unbound.service" \
    "inactive start runs systemctl start"
_assert_not_contains "${log_body}" "systemctl restart gcm-unbound.service" \
    "inactive start timeout does not redundantly restart"
_assert_not_contains "${log_body}" "resolvectl" \
    "inactive start timeout skips resolvectl"
if [[ -e "${fp_file}" ]]; then
    printf 'FAIL: inactive start timeout wrote dns_apply fingerprint\n' >&2
    exit 1
fi

# Healthy bind on wg-p2p configures split-DNS domain and disables default-route
_gcm_fp_clear dns_apply
_reset_log
printf 'match\n' >"${mock_state}/ss_mode"
unbound_dns_apply "wg-p2p" "10.255.255.1" 0 ""
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "resolvectl dns wg-p2p 127.0.53.1" \
    "healthy wg-p2p apply sets resolvectl dns"
_assert_contains "${log_body}" "resolvectl domain wg-p2p ~gcm.internal" \
    "apply sets split-DNS domain on wg-p2p"
_assert_contains "${log_body}" "resolvectl default-route wg-p2p no" \
    "apply disables default-route on wg-p2p"
if [[ ! -r "${fp_file}" ]]; then
    printf 'FAIL: healthy wg-p2p apply did not write fingerprint\n' >&2
    exit 1
fi

# === Test 10: unbound_dns_revert ===
# Dry-run and skip do nothing
_reset_log
GCM_DRY_RUN=1 unbound_dns_revert "ws-inet"
GCM_SKIP_RESOLVECTL=1 unbound_dns_revert "ws-inet"
_assert_eq "" "$(<"${call_log}")" "revert dry-run/skip no-op"

# wg-p2p revert does not touch uplink links file
printf 'eth0\n' >"${GCM_UPLINK_LINKS_FILE}"
_reset_log
unbound_dns_revert "wg-p2p"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "resolvectl revert wg-p2p" \
    "revert calls resolvectl revert on wg-p2p"
if [[ ! -f "${GCM_UPLINK_LINKS_FILE}" ]]; then
    printf 'FAIL: wg-p2p revert should not remove uplink links file\n' >&2
    exit 1
fi

# ws-inet revert restores uplinks and clears dns_apply fingerprint
_gcm_fp_write "dns_apply" "dummy:fp"
_reset_log
unbound_dns_revert "ws-inet"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "resolvectl revert ws-inet" \
    "revert calls resolvectl revert on ws-inet"
_assert_contains "${log_body}" "resolvectl default-route eth0 yes" \
    "revert restores uplinks on ws-inet"
fp_file="$(_gcm_fp_path "dns_apply")"
if [[ -e "${fp_file}" ]]; then
    printf 'FAIL: revert did not clear dns_apply fingerprint\n' >&2
    exit 1
fi

# === Test 11: Stage helpers (_unbound_compute_input_fp/sync/resolvectl) ===
rm -f "${GCM_UNBOUND_CONF}"
fp_a="$(_unbound_compute_input_fp "ws-inet" "10.255.255.1" 0 \
    "${GCM_CONFIG_DIR}" "${peers_dot}" "eth0" "inv-1")"
fp_b="$(_unbound_compute_input_fp "ws-inet" "10.255.255.1" 0 \
    "${GCM_CONFIG_DIR}" "${peers_dot}" "eth0" "inv-1")"
_assert_eq "${fp_a}" "${fp_b}" "input fingerprint is deterministic"

fp_c="$(_unbound_compute_input_fp "ws-inet" "10.255.255.1" 0 \
    "${GCM_CONFIG_DIR}" "${peers_dot}" "eth0" "inv-2")"
if [[ "${fp_a}" == "${fp_c}" ]]; then
    printf 'FAIL: input fingerprint did not change on resolved_id change\n' >&2
    exit 1
fi

fp_ovr="$(_unbound_compute_input_fp "ws-inet" "10.255.255.1" 0 \
    "${GCM_CONFIG_DIR}" "${peers_dot}" "eth0" "inv-1" "server:\n")"
if [[ "${fp_a}" == "${fp_ovr}" ]]; then
    printf 'FAIL: input fingerprint ignored explicit conf_body override\n' >&2
    exit 1
fi

_reset_log
sync_changed=0
_unbound_sync_conf_file "server:" sync_changed
_assert_eq "1" "${sync_changed}" "sync_conf_file marks new file changed"
_assert_contains "$(<"${call_log}")" "unbound-checkconf" \
    "sync_conf_file validates via unbound-checkconf"

_reset_log
_unbound_sync_conf_file "server:" sync_changed
_assert_eq "0" "${sync_changed}" "sync_conf_file marks identical file unchanged"
_assert_not_contains "$(<"${call_log}")" "unbound-checkconf" \
    "sync_conf_file skips unbound-checkconf when unchanged"

_reset_log
_unbound_apply_resolvectl "wg-p2p" "mesh.example"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "resolvectl domain wg-p2p ~mesh.example" \
    "apply_resolvectl configures split-DNS on wg-p2p"
_assert_contains "${log_body}" "resolvectl default-route wg-p2p no" \
    "apply_resolvectl disables default-route on wg-p2p"

printf 'PASS: unbound_dns.sh and find_peers_json unit tests verified.\n'
