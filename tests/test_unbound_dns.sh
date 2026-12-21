#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self

missing_tools=()
for cmd in jq openssl; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        missing_tools+=("${cmd}")
    fi
done
if ((${#missing_tools[@]} > 0)); then
    printf 'SKIP: test_unbound_dns.sh requires: %s\n' \
        "${missing_tools[*]}" >&2
    exit 77
fi

# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
gcm_init_traps

tmp_dir=""
gcm_mktemp_dir tmp_dir

stub_bin="${tmp_dir}/bin"
cfg_dir="${tmp_dir}/etc-gcm"
run_dir="${tmp_dir}/run-gcm"
sync_run="${tmp_dir}/run-sync"
sync_state="${tmp_dir}/state-sync"
mock_state="${tmp_dir}/mock-state"
call_log="${tmp_dir}/calls.log"
create_directory "${stub_bin}" "${cfg_dir}" "${run_dir}" \
    "${sync_run}" "${sync_state}" "${mock_state}"

export GCM_CONFIG_DIR="${cfg_dir}"
export GCM_RUN_DIR="${run_dir}"
export GCM_UNBOUND_CONF="${run_dir}/unbound.conf"
export GCM_UPLINK_LINKS_FILE="${run_dir}/uplink_dns_links"
export GCM_DRY_RUN=0
export GCM_SKIP_RESOLVECTL=0
export GCM_FORCE_REFRESH=0
export MOCK_CALL_LOG="${call_log}"
export MOCK_STATE_DIR="${mock_state}"

cat >"${stub_bin}/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'systemctl %s\n' "$*" >>"${MOCK_CALL_LOG}"
case "${1:-}" in
is-active)
    unit="${3:-${2:-}}"
    [[ -f "${MOCK_STATE_DIR}/active_${unit}" ]]
    exit $?
    ;;
show)
    if [[ "${2:-}" == "--property=InvocationID" &&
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
    ;;
start | reload-or-restart)
    unit="${2:-}"
    : >"${MOCK_STATE_DIR}/active_${unit}"
    exit 0
    ;;
esac
exit 0
EOF

cat >"${stub_bin}/resolvectl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'resolvectl %s\n' "$*" >>"${MOCK_CALL_LOG}"
exit 0
EOF

cat >"${stub_bin}/ss" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
count=0
if [[ -f "${MOCK_STATE_DIR}/ss_count" ]]; then
    count="$(<"${MOCK_STATE_DIR}/ss_count")"
fi
count=$((count + 1))
printf '%s\n' "${count}" >"${MOCK_STATE_DIR}/ss_count"
printf 'ss %d\n' "${count}" >>"${MOCK_CALL_LOG}"
mode="match"
if [[ -f "${MOCK_STATE_DIR}/ss_mode" ]]; then
    mode="$(<"${MOCK_STATE_DIR}/ss_mode")"
fi
case "${mode}" in
match)
    printf 'UNCONN 0 0 127.0.53.1:53 0.0.0.0:*\n'
    ;;
retry2)
    if ((count >= 2)); then
        printf 'UNCONN 0 0 127.0.53.1:53 0.0.0.0:*\n'
    fi
    ;;
never)
    printf 'UNCONN 0 0 127.0.0.53:53 0.0.0.0:*\n'
    ;;
esac
exit 0
EOF

cat >"${stub_bin}/ip" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-o" && "${2:-}" == "link" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/ip_links" ]]; then
        cat "${MOCK_STATE_DIR}/ip_links"
    fi
fi
exit 0
EOF

cat >"${stub_bin}/unbound-checkconf" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'unbound-checkconf %s\n' "$*" >>"${MOCK_CALL_LOG}"
if [[ -f "${MOCK_STATE_DIR}/checkconf_fail" ]]; then
    exit 1
fi
exit 0
EOF

chmod 0755 "${stub_bin}/systemctl" "${stub_bin}/resolvectl" \
    "${stub_bin}/ss" "${stub_bin}/ip" "${stub_bin}/unbound-checkconf"
export PATH="${stub_bin}:${PATH}"

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/unbound_dns.sh
source "${REPO_ROOT}/lib/unbound_dns.sh"

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%q actual=%q\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

_assert_contains() {
    local haystack="$1" needle="$2" label="$3"
    if [[ "${haystack}" != *"${needle}"* ]]; then
        printf 'FAIL [%s]: missing %q\n' "${label}" "${needle}" >&2
        exit 1
    fi
}

_assert_not_contains() {
    local haystack="$1" needle="$2" label="$3"
    if [[ "${haystack}" == *"${needle}"* ]]; then
        printf 'FAIL [%s]: unexpected %q\n' "${label}" "${needle}" >&2
        exit 1
    fi
}

_reset_log() {
    : >"${call_log}"
}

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

WS_INET_ENABLED=0
conf_p2p="$(
    _unbound_render_conf "robert" "gcm.internal" "" 0 "10.255.255.1" \
        "${cfg_dir}" ""
)"
_assert_not_contains "${conf_p2p}" 'forward-zone:' \
    "render p2p-only omits root forward-zone"
# shellcheck disable=SC2034
WS_INET_ENABLED=1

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

# Config change while active reloads gcm-unbound and warns if listen times out
_reset_log
printf 'never\n' >"${mock_state}/ss_mode"
warn_err="$(
    unbound_dns_apply "wg-p2p" "10.255.255.1" 0 "" 2>&1 >/dev/null
)"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" \
    "systemctl reload-or-restart gcm-unbound.service" \
    "apply reloads active gcm-unbound on change"
_assert_contains "${warn_err}" "gcm-unbound.service did not bind" \
    "apply logs warning on listen timeout"
_assert_contains "${log_body}" "resolvectl domain wg-p2p ~gcm.internal" \
    "apply sets split-DNS domain on wg-p2p"
_assert_contains "${log_body}" "resolvectl default-route wg-p2p no" \
    "apply disables default-route on wg-p2p"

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

printf 'PASS: unbound_dns.sh and find_peers_json unit tests verified.\n'
