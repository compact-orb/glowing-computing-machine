#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./android_net_test_helpers.sh
source "$(
    dirname "$(realpath "${BASH_SOURCE[0]}")"
)/android_net_test_helpers.sh"

tmp_dir="" mock_state="" cfg_dir="" run_dir="" call_log=""
android_test_init_sandbox

# === 1. 3-mode Android DNS matrix + Unbound SIGHUP -> TERM fallback ===
(
    export GCM_DRY_RUN=0
    mod_ca="${tmp_dir}/mod_ca"
    create_directory "${mod_ca}/etc/ssl/certs"
    printf 'CERT\n' >"${mod_ca}/etc/ssl/certs/ca-certificates.crt"
    export GCM_MOD_DIR="${mod_ca}"
    export P2P_SUBNET="198.19.240.0/24"

    cat >"${mock_state}/ip_rules_4" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF

    # Mode 1: WS_INET_ENABLED=1, no P2P -> Unbound 127.0.53.1 -> Robert :53.
    export WS_INET_ENABLED=1
    rm -f "${cfg_dir}/wg_p2p.key" "${cfg_dir}/p2p.env" \
        "${GCM_SYNC_RUN_DIR}/peers.json" \
        "${mock_state}/dumpsys_dns" "${mock_state}/dumpsys_conn" \
        "${mock_state}/getprop_net_dns"*
    _reset_log
    apply_out="$(android_dns_apply "ws-inet" "10.255.255.1" 0 "")"
    _assert_eq "" "${apply_out}" \
        "android_dns_apply emits zero stdout with IPv6 physical DNS"
    nid="$(<"${run_dir}/android_netid")"
    calls="$(<"${call_log}")"
    conf1="$(<"${GCM_UNBOUND_CONF}")"
    _assert_contains "${calls}" "unbound-checkconf" \
        "Mode 1 validates unbound.conf"
    _assert_contains "${calls}" "unbound -c ${GCM_UNBOUND_CONF}" \
        "Mode 1 starts local unbound even without P2P"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set ${nid} 127.0.53.1 gcm.internal" \
        "Mode 1 points IDnsResolver to 127.0.53.1 with domain"
    _assert_contains "${conf1}" 'local-zone: "gcm.internal." static' \
        "Mode 1 serves gcm.internal static local-zone"
    _assert_contains "${conf1}" "forward-tls-upstream: no" \
        "Mode 1 forwards plain DNS to Robert"
    _assert_contains "${conf1}" "forward-addr: 10.255.255.1@53" \
        "Mode 1 forwards root zone to Robert 10.255.255.1@53"
    pid0="$(<"${GCM_UNBOUND_PIDFILE}")"
    kill -0 "${pid0}" 2>/dev/null || die "Mode 1 unbound not running"

    # Mode 2: WS_INET_ENABLED=1 + P2P -> unbound 127.0.53.1 + DoT + domain.
    printf 'P2P_DEVICE_ID=phone-a\nP2P_ASSIGNED_IP=198.19.240.5\n' \
        >"${cfg_dir}/p2p.env"
    printf 'key\n' >"${cfg_dir}/wg_p2p.key"
    peers_p2p="${tmp_dir}/peers_p2p.json"
    cat >"${peers_p2p}" <<'EOF'
{
  "revision": 1,
  "dns": {
    "domain": "mesh.example",
    "upstreams": ["1.1.1.1@853#cloudflare-dns.com"]
  },
  "peers": [
    {
      "device_id": "node-b",
      "assigned_ip": "198.19.240.6",
      "endpoint_ip": "198.51.100.1"
    }
  ]
}
EOF
    _reset_log
    android_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_p2p}"
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "unbound-checkconf" \
        "Mode 2 validates unbound.conf"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set ${nid} 127.0.53.1 mesh.example" \
        "Mode 2 configures Unbound + search domain"
    pid1="$(<"${GCM_UNBOUND_PIDFILE}")"
    kill -0 "${pid1}" 2>/dev/null || die "Mode 2 unbound not running"

    # render_fp guard: unrelated peer endpoint_ip / revision churn skips
    # dns-set and unbound reload/listen probes.
    cat >"${peers_p2p}" <<'EOF'
{
  "revision": 2,
  "dns": {
    "domain": "mesh.example",
    "upstreams": ["1.1.1.1@853#cloudflare-dns.com"]
  },
  "peers": [
    {
      "device_id": "node-b",
      "assigned_ip": "198.19.240.6",
      "endpoint_ip": "198.51.100.99"
    }
  ]
}
EOF
    _reset_log
    android_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_p2p}"
    calls="$(<"${call_log}")"
    _assert_not_contains "${calls}" "gcm-android-helper dns-set" \
        "render_fp guard skips dns-set on unrelated peer churn"
    _assert_not_contains "${calls}" "unbound-checkconf" \
        "render_fp guard skips unbound-checkconf on unchanged render"

    # GCM_FORCE_REFRESH=1 bypasses render_fp guard and runs dns-set.
    _reset_log
    GCM_FORCE_REFRESH=1 android_dns_apply "ws-inet" "10.255.255.1" 0 \
        "${peers_p2p}"
    _assert_contains "$(<"${call_log}")" "gcm-android-helper dns-set" \
        "GCM_FORCE_REFRESH=1 bypasses render_fp guard"

    # Legacy single-hash fp_dns_apply upgrades cleanly on input miss.
    printf 'legacy-single-hash\n' >"$(gcm_fp_path dns_apply)"
    _reset_log
    android_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_p2p}"
    _assert_contains "$(<"${call_log}")" "gcm-android-helper dns-set" \
        "legacy single-hash fp_dns_apply applies and upgrades"
    _assert_contains "$(<"$(gcm_fp_path dns_apply)")" ":" \
        "upgraded fp_dns_apply stores input_fp:render_fp"

    # Failed SIGHUP triggers TERM + restart fallback with new PID.
    : >"${mock_state}/unbound_hup_fail"
    cat >"${peers_p2p}" <<'EOF'
{
  "dns": {
    "domain": "mesh2.example",
    "upstreams": ["9.9.9.9@853#dns.quad9.net"]
  },
  "peers": []
}
EOF
    android_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_p2p}"
    pid2="$(<"${GCM_UNBOUND_PIDFILE}")"
    [[ "${pid2}" != "${pid1}" ]] ||
        die "Failed SIGHUP did not restart unbound with new PID"
    rm -f "${mock_state}/unbound_hup_fail"

    # Mode 3a: WS_INET_ENABLED=0 without DoT -> physical DNS via dumpsys.
    export WS_INET_ENABLED=0
    rm -f "${mock_state}/phys_v6_default"
    cat >"${mock_state}/ip_rules_6" <<'EOF'
31000: from all lookup rmnet_data0
EOF
    android_net_destroy_vpn
    printf 'Active default network: 101\n' >"${mock_state}/dumpsys_conn"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 100
  dnsServers=[192.168.1.1]

NetId: 101
  DNS servers: # IP (total, successes, errors, timeouts, internal, RTT, last)
    1: 127.0.53.1 (1, 1, 0, 0, 0, 1ms, 0s)
    2: 127.0.0.1 (0, 0, 0, 0, 0, 0ms, 0s)
    3: 0.0.0.0 <no data>
    4: 10.255.255.1 <no data>
    5: 10.0.2.3 (5, 5, 0, 0, 0, 12ms, 3s)
    6: 8.8.8.8 (2, 2, 0, 0, 0, 18ms, 5s)
    7: ::1 <no data>
    8: :: <no data>
    9: fe80::1 <no data>
    10: ::ffff:7f00:1 <no data>
    11: 2001:4860:4860::8888 (1, 1, 0, 0, 0, 20ms, 1s)
    12: [2606:4700:4700::1111] <no data>
    13: bad_host_entry <no data>
  Domains: lan
  TLS servers:
    1.0.0.1 (Validated)
EOF
    _reset_log
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    nid3="$(<"${run_dir}/android_netid")"
    calls="$(<"${call_log}")"
    conf3="$(<"${GCM_UNBOUND_CONF}")"
    _assert_contains "${calls}" \
        "ndc network route add ${nid3} wg-p2p 198.19.240.0/24" \
        "Mode 3a adds P2P_SUBNET route on wg-p2p"
    _assert_not_contains "${calls}" "0.0.0.0/0" \
        "Mode 3a omits 0.0.0.0/0 default route"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set ${nid3} 127.0.53.1 gcm.internal" \
        "Mode 3a points IDnsResolver to 127.0.53.1"
    _assert_contains "${calls}" "dumpsys connectivity" \
        "Mode 3a calls dumpsys connectivity when 2+ physical netIds exist"
    _assert_contains "${conf3}" "do-ip6: no" \
        "Mode 3a IPv4-only sets do-ip6: no"
    _assert_contains "${conf3}" "forward-tls-upstream: no" \
        "Mode 3a emits plain physical DNS forward-zone"
    _assert_contains "${conf3}" "forward-addr: 10.0.2.3@53" \
        "Mode 3a forwards to active default netId DNS 10.0.2.3"
    _assert_contains "${conf3}" "forward-addr: 8.8.8.8@53" \
        "Mode 3a forwards to active default netId DNS 8.8.8.8"
    _assert_not_contains "${conf3}" "192.168.1.1" \
        "Mode 3a prefers active default netId 101 over netId 100"
    _assert_not_contains "${conf3}" "2001:4860:4860::8888" \
        "Mode 3a drops IPv6 DNS when eff_v6=0"
    _assert_not_contains "${conf3}" "forward-addr: 127." \
        "Mode 3a filters loopback DNS"
    _assert_not_contains "${conf3}" "0.0.0.0" \
        "Mode 3a filters unspecified IPv4"
    _assert_not_contains "${conf3}" "10.255.255.1" \
        "Mode 3a filters Robert subnet"
    _assert_not_contains "${conf3}" "1.0.0.1" \
        "Mode 3a does not parse TLS servers section as plain DNS"
    _assert_not_contains "${conf3}" "bad_host_entry" \
        "Mode 3a filters invalid entries"

    # Own netId skipped; single physical netId skips connectivity dump.
    printf 'Active default network: %s\n' "${nid3}" \
        >"${mock_state}/dumpsys_conn"
    {
        printf 'NetId: %s\n  dnsServers=[203.0.113.99]\n\n' "${nid3}"
        printf 'NetId: 101\n  dnsServers=[/10.0.2.3, 8.8.8.8, '
        printf '2001:4860:4860::8888, [2606:4700:4700::1111]] '
        printf 'domains=[lan]\n\n'
        printf 'Event log:\nNetId: 102\n  dnsServers=[198.51.100.55]\n'
    } >"${mock_state}/dumpsys_dns"
    : >"${mock_state}/phys_v6_default"
    _reset_log
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    calls_v6="$(<"${call_log}")"
    conf3_v6="$(<"${GCM_UNBOUND_CONF}")"
    _assert_not_contains "${calls_v6}" "dumpsys connectivity" \
        "Mode 3a single physical netId skips dumpsys connectivity"
    _assert_contains "${conf3_v6}" "do-ip6: yes" \
        "Mode 3a IPv6 sets do-ip6: yes"
    _assert_contains "${conf3_v6}" "forward-addr: 10.0.2.3@53" \
        "Mode 3a strips Java InetAddress leading /"
    _assert_contains "${conf3_v6}" "forward-addr: 2001:4860:4860::8888@53" \
        "Mode 3a IPv6 emits bare IPv6 forward-addr"
    _assert_contains "${conf3_v6}" "forward-addr: 2606:4700:4700::1111@53" \
        "Mode 3a IPv6 strips brackets with trailing domains field"
    _assert_not_contains "${conf3_v6}" "203.0.113.99" \
        "Mode 3a skips own cur_nid even with non-loopback IP"
    _assert_not_contains "${conf3_v6}" "198.51.100.55" \
        "Mode 3a stops parsing at Event log: section"

    # Unchanged physical DNS hits fingerprint cache.
    _reset_log
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    _assert_not_contains "$(<"${call_log}")" "unbound-checkconf" \
        "Mode 3a unchanged physical DNS hits fingerprint cache"

    # Inline bracketless DNS servers
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 100
  DNS servers: 192.168.1.5, 192.168.1.6
EOF
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    conf3_inl="$(<"${GCM_UNBOUND_CONF}")"
    _assert_contains "${conf3_inl}" "forward-addr: 192.168.1.5@53" \
        "Mode 3a parses inline bracketless DNS servers (first)"
    _assert_contains "${conf3_inl}" "forward-addr: 192.168.1.6@53" \
        "Mode 3a parses inline bracketless DNS servers (second)"

    # Streaming dumpsys with >128KB trailing DNS event log (SIGPIPE under -eo)
    : >"${mock_state}/dumpsys_dns_big"
    declare -a big_dns=()
    android_dns_discover_phys "" 0 big_dns
    _assert_eq $'10.0.2.3\n8.8.8.8' "${big_dns[*]}" \
        "streaming dumpsys exits early on DNS event log without SIGPIPE fail"
    rm -f "${mock_state}/dumpsys_dns_big"

    # Non-zero dumpsys dnsresolver exit falls back cleanly to getprop
    : >"${mock_state}/dumpsys_dns_fail"
    printf '9.9.9.9\n' >"${mock_state}/getprop_net_dns1"
    declare -a fail_dns=()
    android_dns_discover_phys "" 0 fail_dns
    _assert_eq "9.9.9.9" "${fail_dns[*]}" \
        "non-zero dumpsys dnsresolver falls back to getprop net.dns*"
    rm -f "${mock_state}/dumpsys_dns_fail" "${mock_state}/getprop_net_dns"*

    # Mode 3b: unparseable dumpsys falls through to getprop net.dns*
    rm -f "${mock_state}/dumpsys_conn" "${mock_state}/phys_v6_default"
    printf 'Service dnsresolver not found\n' >"${mock_state}/dumpsys_dns"
    printf '127.0.53.1\n' >"${mock_state}/getprop_net_dns1"
    printf '10.255.255.1\n' >"${mock_state}/getprop_net_dns2"
    printf '1.1.1.1\nserver:\n' >"${mock_state}/getprop_net_dns3"
    printf '9.9.9.9\n' >"${mock_state}/getprop_net_dns4"
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    conf3_gp="$(<"${GCM_UNBOUND_CONF}")"
    _assert_contains "${conf3_gp}" "forward-addr: 9.9.9.9@53" \
        "Mode 3b falls through unparseable dumpsys to valid getprop net.dns4"
    _assert_not_contains "${conf3_gp}" "1.1.1.1" \
        "Mode 3b rejects newline-injected getprop entry"
    _assert_not_contains "${conf3_gp}" "10.255.255.1" \
        "Mode 3b filters Robert subnet in getprop"
    rm -f "${mock_state}/dumpsys_dns"

    # Mode 3c: Empty dumpsys and getprop falls back to iterator mode.
    rm -f "${mock_state}/getprop_net_dns"*
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    conf3_it="$(<"${GCM_UNBOUND_CONF}")"
    _assert_not_contains "${conf3_it}" "forward-zone:" \
        "Mode 3c omits forward-zone when no physical DNS found (iterator)"

    # Mode 3d: P2P-only with DoT prefers DoT; v6-only DoT under eff_v6=0
    # falls back to physical IPv4 DNS.
    printf 'NetId: 100\n  dnsServers=[192.168.1.1]\n' \
        >"${mock_state}/dumpsys_dns"
    _reset_log
    android_dns_apply "wg-p2p" "10.255.255.1" 0 "${peers_p2p}"
    conf3_dot="$(<"${GCM_UNBOUND_CONF}")"
    _assert_not_contains "$(<"${call_log}")" "dumpsys " \
        "Mode 3d P2P-only with usable DoT makes zero dumpsys calls"
    _assert_contains "${conf3_dot}" "forward-tls-upstream: yes" \
        "Mode 3d prefers DoT in P2P-only mode"
    _assert_contains "${conf3_dot}" "forward-addr: 9.9.9.9@853#dns.quad9.net" \
        "Mode 3d emits configured DoT upstream"

    peers_v6dot="${tmp_dir}/peers_v6dot.json"
    cat >"${peers_v6dot}" <<'EOF'
{
  "dns": {
    "domain": "mesh.example",
    "upstreams": ["[2606:4700:4700::1111]@853#cloudflare-dns.com"]
  },
  "peers": []
}
EOF
    android_dns_apply "wg-p2p" "10.255.255.1" 0 "${peers_v6dot}"
    conf3_fb="$(<"${GCM_UNBOUND_CONF}")"
    _assert_contains "${conf3_fb}" "forward-tls-upstream: no" \
        "Mode 3d v6-only DoT with eff_v6=0 falls back to physical DNS"
    _assert_contains "${conf3_fb}" "forward-addr: 192.168.1.1@53" \
        "Mode 3d v6-only DoT fallback uses discovered physical IPv4 DNS"
    rm -f "${mock_state}/dumpsys_dns"

    android_dns_revert "wg-p2p"
    [[ ! -e "${GCM_UNBOUND_PIDFILE}" ]] ||
        die "android_dns_revert left unbound.pid"
)

# === 2. Rollback on failure, non-fatal missing CA, android_resolve_api_ips ===
(
    export GCM_DRY_RUN=0
    export WS_INET_ENABLED=1
    export P2P_SUBNET="198.19.240.0/24"
    cat >"${mock_state}/ip_rules_4" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF

    # Missing DoT CA bundle logs error and returns 1 without terminating shell.
    peers_dot="${tmp_dir}/peers_ca_fail.json"
    cat >"${peers_dot}" <<'EOF'
{
  "dns": {
    "domain": "mesh.example",
    "upstreams": ["1.1.1.1@853#cloudflare-dns.com"]
  },
  "peers": []
}
EOF
    rc=0
    GCM_CA_BUNDLE="${tmp_dir}/missing-ca.crt" \
        GCM_MOD_DIR="${tmp_dir}/empty-mod" \
        android_dns_apply "ws-inet" "10.255.255.1" 0 "${peers_dot}" \
        2>/dev/null || rc=$?
    _assert_eq "1" "${rc}" \
        "missing DoT CA bundle returns 1 instead of hard-exiting"

    # Cold-start failure in android_dns_set destroys VPN and stops newly
    # launched Unbound.
    android_dns_revert "ws-inet"
    : >"${mock_state}/dns_set_fail"
    _reset_log
    if android_dns_apply "ws-inet" "10.255.255.1" 0 "" 2>/dev/null; then
        die "cold-start android_dns_apply should fail when dns-set fails"
    fi
    _assert_contains "$(<"${call_log}")" "ndc network destroy " \
        "cold-start dns-set failure destroys created VPN netId"
    if android_unbound_is_running; then
        die "cold-start dns-set failure left newly started Unbound running"
    fi
    rm -f "${mock_state}/dns_set_fail"

    # Cold-start failure in android_net_add_routes_and_users destroys VPN and
    # stops newly launched Unbound.
    : >"${mock_state}/ndc_users_fail"
    _reset_log
    if android_dns_apply "ws-inet" "10.255.255.1" 0 "" 2>/dev/null; then
        die "cold-start android_dns_apply should fail when users add fails"
    fi
    _assert_contains "$(<"${call_log}")" "ndc network destroy " \
        "cold-start users add failure destroys created VPN netId"
    if android_unbound_is_running; then
        die "cold-start users add failure left newly started Unbound running"
    fi
    rm -f "${mock_state}/ndc_users_fail"

    # Cold-start failure in android_net_create_vpn stops newly launched Unbound.
    : >"${mock_state}/ndc_create_fail"
    if android_dns_apply "ws-inet" "10.255.255.1" 0 "" 2>/dev/null; then
        die "cold-start android_dns_apply should fail when create_vpn fails"
    fi
    if android_unbound_is_running; then
        die "cold-start create_vpn failure left newly started Unbound running"
    fi
    rm -f "${mock_state}/ndc_create_fail"

    # Live path android_dns_set failure clears fp_dns_apply and preserves
    # already-running Unbound.
    android_dns_apply "ws-inet" "10.255.255.1" 0 ""
    fp_dns="$(gcm_fp_path dns_apply)"
    [[ -e "${fp_dns}" ]] || die "expected fp_dns_apply after successful apply"
    : >"${mock_state}/dns_set_fail"
    if GCM_FORCE_REFRESH=1 android_dns_apply "ws-inet" "10.255.255.1" 0 "" \
        2>/dev/null; then
        die "live android_dns_apply should fail when dns-set fails"
    fi
    [[ ! -e "${fp_dns}" ]] ||
        die "live dns-set failure left stale fp_dns_apply"
    android_unbound_is_running ||
        die "live dns-set failure stopped pre-existing Unbound"
    rm -f "${mock_state}/dns_set_fail"
    android_dns_revert "ws-inet"

    # android_resolve_api_ips filters non-IPv4, strips whitespace, deduplicates
    cat >"${mock_state}/resolved_ips" <<'EOF'
  198.51.100.10
2001:db8::1
not-an-ip
198.51.100.10
203.0.113.42
EOF
    resolved="$(android_resolve_api_ips "api.windscribe.com")"
    _assert_eq $'198.51.100.10\n203.0.113.42' "${resolved}" \
        "android_resolve_api_ips filters IPv4 and deduplicates"
    rm -f "${mock_state}/resolved_ips"
)

# === 3. Full-Tunnel physical internet netId DNS override & restore ===
(
    export GCM_DRY_RUN=0
    export WS_INET_ENABLED=1
    export P2P_SUBNET="198.19.240.0/24"
    phys_f="${run_dir}/android_phys_dns"
    rm -f "${cfg_dir}/wg_p2p.key" "${cfg_dir}/p2p.env" "${phys_f}"
    cat >"${mock_state}/ip_rules_4" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF

    # Real-world Samsung OneUI topology:
    # - 240 (rmnet6): IMS (restricted, no INTERNET/NOT_RESTRICTED) -> untouched
    # - 249 (wlan0): INTERNET&NOT_RESTRICTED&NOT_VPN -> overridden & saved
    # - 253 (rmnet0): INTERNET&NOT_RESTRICTED&NOT_VPN -> overridden & saved
    # - 255 (tun0): another VPN (no NOT_VPN) -> untouched
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{240} lp{{InterfaceName: rmnet6}}'
        printf ' nc{[ Transports: CELLULAR Capabilities:'
        printf ' IMS&NOT_METERED&TRUSTED&NOT_VPN&VALIDATED ]}}\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}'
        printf ' nc{[ Transports: WIFI Capabilities:'
        printf ' NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]}}\n'
        printf '  NetworkAgentInfo{network{253} lp{{InterfaceName: rmnet0}}'
        printf ' nc{[ Transports: CELLULAR Capabilities:'
        printf ' SUPL&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]}}\n'
        printf '  NetworkAgentInfo{network{255} lp{{InterfaceName: tun0}}'
        printf ' nc{[ Transports: VPN Capabilities:'
        printf ' INTERNET&NOT_RESTRICTED&TRUSTED ]}}\n'
        printf 'Status for known UIDs:\n'
        printf '  NetworkAgentInfo{network{299} lp{{InterfaceName: bogus}}'
        printf ' nc{[ Transports: WIFI Capabilities:'
        printf ' INTERNET&NOT_RESTRICTED&NOT_VPN ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 240
  DNS servers: # IP
    10.12.193.5 <no data>
  Interface names: [rmnet6]
  No search domains defined

NetId: 249
  DNS servers: # IP (total, successes)
    172.64.36.1 (64, 64, 0, 0, 0, 81ms, 12s)
    172.64.36.2 <no data>
    2001:4860:4860::8888 <no data>
  Interface names: [wlan0]
  search domains: bbrouter

NetId: 253
  DNS servers: # IP
    180.191.13.206 (3, 3, 0, 0, 0, 629ms, 1034s)
    180.191.13.204 <no data>
  Interface names: [rmnet0]
  No search domains defined

NetId: 255
  DNS servers: # IP
    8.8.8.8 <no data>
  No search domains defined

PrivateDnsLog:
NetId: 299
  DNS servers: # IP
    9.9.9.9 <no data>
EOF

    _reset_log
    apply_out="$(android_dns_apply "ws-inet" "10.255.255.1" 0 "")"
    _assert_eq "" "${apply_out}" \
        "android_dns_apply emits zero stdout with IPv6 physical DNS"
    nid="$(<"${run_dir}/android_netid")"
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set ${nid} 127.0.53.1 gcm.internal" \
        "Full-Tunnel sets VPN netId DNS"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "Full-Tunnel overrides wlan0 netId 249 to 127.0.53.1"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set 253 127.0.53.1 gcm.internal" \
        "Full-Tunnel overrides rmnet0 netId 253 to 127.0.53.1"
    _assert_not_contains "${calls}" "dns-set 240 " \
        "IMS netId 240 is never overridden"
    _assert_not_contains "${calls}" "dns-set 255 " \
        "non-NOT_VPN netId 255 is never overridden"
    _assert_not_contains "${calls}" "dns-set 299 " \
        "entries after Status for known UIDs/PrivateDnsLog are ignored"
    [[ -f "${phys_f}" ]] || die "android_phys_dns state file missing"
    _assert_eq "600" "$(_mode_of "${phys_f}")" \
        "android_phys_dns mode is 0600"
    saved_txt="$(<"${phys_f}")"
    srv249="172.64.36.1,172.64.36.2,2001:4860:4860::8888"
    _assert_contains "${saved_txt}" $'249\t'"${srv249}"$'\tbbrouter' \
        "saved 249 original v4+v6 servers and search domain"
    _assert_contains "${saved_txt}" $'253\t180.191.13.206,180.191.13.204\t' \
        "saved 253 original servers with empty search domain"

    # Delta tick when 249 and 253 already point to 127.0.53.1 + gcm.internal:
    # zero dns-set calls and saved original DNS preserved.
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (10, 10)
  search domains: gcm.internal

NetId: 253
  DNS servers: # IP
    127.0.53.1 (2, 2)
  search domains: gcm.internal
EOF
    _reset_log
    android_dns_apply "ws-inet" "10.255.255.1" 0 ""
    calls="$(<"${call_log}")"
    _assert_not_contains "${calls}" "gcm-android-helper dns-set" \
        "unchanged physical overrides skip redundant dns-set calls"
    _assert_not_contains "${calls}" "unbound-checkconf" \
        "unchanged input_fp skips Unbound reload"
    _assert_contains "$(<"${phys_f}")" \
        $'249\t'"${srv249}"$'\tbbrouter' \
        "unchanged delta preserves original saved DNS"

    # Roaming / DHCP refresh on unchanged Unbound input_fp:
    # 253 vanished (pruned), 249 DHCP refreshed, new Wi-Fi 260 appeared.
    {
        printf 'Active default network: 260\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}'
        printf ' nc{[ Transports: WIFI Capabilities:'
        printf ' INTERNET&NOT_RESTRICTED&NOT_VPN ]}}\n'
        printf '  NetworkAgentInfo{network{260} lp{{InterfaceName: wlan1}}'
        printf ' nc{[ Transports: WIFI Capabilities:'
        printf ' INTERNET&NOT_RESTRICTED&NOT_VPN ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    172.64.36.9 <no data>
  search domains: bbrouter

NetId: 260
  DNS servers: # IP
    192.168.50.1 <no data>
  No search domains defined
EOF
    _reset_log
    android_dns_apply "ws-inet" "10.255.255.1" 0 ""
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "delta re-overrides DHCP-refreshed netId 249"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set 260 127.0.53.1 gcm.internal" \
        "delta overrides newly roamed netId 260"
    _assert_not_contains "${calls}" "unbound-checkconf" \
        "physical override healing does not reload Unbound"
    saved_txt="$(<"${phys_f}")"
    _assert_not_contains "${saved_txt}" $'253\t' \
        "dead netId 253 pruned from saved physical DNS"
    _assert_contains "${saved_txt}" $'249\t172.64.36.9\tbbrouter' \
        "DHCP-refreshed 249 updated saved original DNS"
    _assert_contains "${saved_txt}" $'260\t192.168.50.1\t' \
        "newly roamed 260 saved original DNS"

    # Restore: 249 still 127.0.53.1 -> restored; 260 vanished -> NOT called;
    # plus test skipping a netId already replaced by ConnectivityService.
    printf '261\t10.1.1.1\tcorp.lan\n' >>"${phys_f}"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (10, 10)
  search domains: gcm.internal

NetId: 261
  DNS servers: # IP
    10.2.2.2 <no data>
  search domains: fresh.lan
EOF
    _reset_log
    android_dns_revert "ws-inet"
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" \
        "gcm-android-helper dns-set 249 172.64.36.9 bbrouter" \
        "revert restores live netId 249 original DNS and search domain"
    _assert_not_contains "${calls}" "dns-set 260 " \
        "revert never calls dns-set on gone netId 260"
    _assert_not_contains "${calls}" "dns-set 261 " \
        "revert skips netId 261 whose DNS was already replaced"
    [[ ! -e "${phys_f}" ]] || die "revert left android_phys_dns behind"

    # Failed restore retains entry in android_phys_dns for retry.
    printf '249\t172.64.36.1\tbbrouter\n' >"${phys_f}"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)
EOF
    : >"${mock_state}/dns_set_fail"
    android_dns_restore_phys 2>/dev/null
    [[ -f "${phys_f}" ]] ||
        die "failed restore deleted android_phys_dns prematurely"
    rm -f "${mock_state}/dns_set_fail"
    _reset_log
    android_dns_restore_phys
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 172.64.36.1 bbrouter" \
        "retry restore succeeds for retained entry"
    [[ ! -e "${phys_f}" ]] ||
        die "successful retry left android_phys_dns behind"

    # Failed override rolls back newly added entry instead of leaving stale
    # state in android_phys_dns.
    rm -f "${phys_f}"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    172.64.36.1 <no data>
  search domains: bbrouter
EOF
    : >"${mock_state}/dns_set_fail"
    android_dns_override_phys "99999" "gcm.internal" 2>/dev/null
    rm -f "${mock_state}/dns_set_fail"
    [[ ! -e "${phys_f}" ]] ||
        die "failed physical DNS override left stale android_phys_dns"

    # Failed override with had_prev==1 rolls back to previous saved entry.
    printf '249\t172.64.36.1\tbbrouter\n' >"${phys_f}"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    192.168.50.1 <no data>
  search domains: new.lan
EOF
    : >"${mock_state}/dns_set_fail"
    android_dns_override_phys "99999" "gcm.internal" 2>/dev/null
    rm -f "${mock_state}/dns_set_fail"
    [[ -f "${phys_f}" ]] ||
        die "had_prev==1 rollback deleted android_phys_dns"
    _assert_eq $'249\t172.64.36.1\tbbrouter' "$(<"${phys_f}")" \
        "had_prev==1 failed override restores prior saved servers and domain"

    # Mixed CSV filtering strips GCM_UNBOUND_ADDR while preserving others.
    filtered_csv=""
    _adns_filter_non_unbound_csv \
        "127.0.53.1,8.8.8.8,127.0.53.1,1.1.1.1" filtered_csv
    _assert_eq "8.8.8.8,1.1.1.1" "${filtered_csv}" \
        "_adns_filter_non_unbound_csv strips unbound addr from mixed CSV"
    _adns_filter_non_unbound_csv "127.0.53.1" filtered_csv
    _assert_eq "" "${filtered_csv}" \
        "_adns_filter_non_unbound_csv returns empty for unbound-only CSV"

    # Bracketed Domains: [...] lines strip brackets before saving.
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: 172.64.36.1
  Domains: [corp.lan, home.lan]

NetId: 260
  DNS servers: 192.168.50.1
  Domains=[alpha.lan, beta.lan]
EOF
    # shellcheck disable=SC2034
    declare -A br_live=() br_srvs=() br_doms=()
    br_have=0
    android_dns_read_resolver_state br_live br_srvs br_doms br_have
    _assert_eq "1" "${br_have}" \
        "bracketed Domains: [...] sets have_ds=1"
    _assert_eq "corp.lan,home.lan" "${br_doms[249]:-}" \
        "Domains: [...] parses bracketed domain list cleanly"
    _assert_eq "alpha.lan,beta.lan" "${br_doms[260]:-}" \
        "Domains=[...] parses bracketed domain list cleanly"

    # Partial multi-netId restore retains only failed netId for retry.
    printf '249\t172.64.36.1\tbbrouter\n260\t192.168.50.1\t\n' >"${phys_f}"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)

NetId: 260
  DNS servers: # IP
    127.0.53.1 (1, 1)
EOF
    (
        android_dns_set() {
            printf 'partial-dns-set %s %s %s\n' "$1" "$2" "${3:-}" \
                >>"${call_log}"
            [[ "$1" != "260" ]]
        }
        _reset_log
        android_dns_restore_phys 2>/dev/null
    )
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "partial-dns-set 249 172.64.36.1 bbrouter" \
        "partial restore applies succeeding netId 249"
    _assert_contains "${calls}" "partial-dns-set 260 192.168.50.1 " \
        "partial restore attempts failing netId 260"
    _assert_eq $'260\t192.168.50.1\t' "$(<"${phys_f}")" \
        "partial restore retains only failing netId 260 in android_phys_dns"

    # dumpsys-unavailable fallback still restores saved physical DNS entries.
    printf '249\t172.64.36.1\tbbrouter\n' >"${phys_f}"
    : >"${mock_state}/dumpsys_dns_fail"
    _reset_log
    android_dns_restore_phys
    rm -f "${mock_state}/dumpsys_dns_fail"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 172.64.36.1 bbrouter" \
        "dumpsys-unavailable fallback still restores saved netId 249"
    [[ ! -e "${phys_f}" ]] ||
        die "dumpsys-unavailable restore left android_phys_dns behind"

    # Saved file without trailing newline is still restored cleanly.
    printf '249\t172.64.36.1\tbbrouter' >"${phys_f}"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)
EOF
    _reset_log
    android_dns_restore_phys
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 172.64.36.1 bbrouter" \
        "restore handles android_phys_dns lacking trailing newline"
    [[ ! -e "${phys_f}" ]] ||
        die "restore of no-newline file left android_phys_dns behind"

    # Full-Tunnel -> P2P-only restores physical DNS before P2P DNS discovery.
    printf '249\t172.64.36.1\tbbrouter\n' >"${phys_f}"
    export WS_INET_ENABLED=0
    _reset_log
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 172.64.36.1 bbrouter" \
        "P2P-only android_dns_apply restores leftover physical DNS override"
    [[ ! -e "${phys_f}" ]] ||
        die "P2P-only android_dns_apply left android_phys_dns behind"

    # Private DNS mode STRICT/OPPORTUNISTIC on already-overridden netId forces
    # dns-set re-override to clear TLS fields; restore warns only when global
    # private_dns_mode=hostname.
    export WS_INET_ENABLED=1
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)
  search domains: gcm.internal
  Private DNS mode: STRICT
EOF
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "STRICT Private DNS on overridden netId triggers dns-set to clear TLS"

    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)
  search domains: gcm.internal
  Private DNS mode: strict
EOF
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "lowercase strict Private DNS triggers dns-set to clear TLS"

    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)
  search domains: gcm.internal
  Private DNS mode: OPPORTUNISTIC
EOF
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "OPPORTUNISTIC Private DNS drift triggers dns-set to clear TLS"

    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)
  search domains: gcm.internal
  Private DNS mode: opportunistic
EOF
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "lowercase opportunistic Private DNS triggers dns-set to clear TLS"

    pdns_bin="${tmp_dir}/pdns_bin"
    create_directory "${pdns_bin}"
    cat >"${pdns_bin}/settings" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "get" && "${2:-}" == "global" &&
    "${3:-}" == "private_dns_mode" ]]; then
    cat "${MOCK_STATE_DIR}/pdns_mode_val"
fi
EOF
    chmod 0755 "${pdns_bin}/settings"
    (
        export PATH="${pdns_bin}:${PATH}"
        printf 'hostname\n' >"${mock_state}/pdns_mode_val"
        printf '249\t172.64.36.1\tbbrouter\n' >"${phys_f}"
        pdns_err="${tmp_dir}/pdns_restore.err"
        android_dns_restore_phys 2>"${pdns_err}"
        _assert_contains "$(<"${pdns_err}")" \
            "Strict Private DNS TLS settings" \
            "restore warns when private_dns_mode=hostname"

        printf 'opportunistic\n' >"${mock_state}/pdns_mode_val"
        printf '249\t172.64.36.1\tbbrouter\n' >"${phys_f}"
        : >"${pdns_err}"
        android_dns_restore_phys 2>"${pdns_err}"
        _assert_not_contains "$(<"${pdns_err}")" "Strict Private DNS" \
            "restore does not warn when private_dns_mode=opportunistic"
    )

    # Rogue Wi-Fi Domains/SSID spoofing IMS must still have physical DNS
    # overridden by android_dns_override_phys.
    rm -f "${phys_f}"
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'ni{[extra: "InterfaceName: rmnet6"]} '
        printf 'lp{{InterfaceName: wlan0 Domains: '
        printf 'Capabilities:NOT_VPN&IMS Transports:CELLULAR}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    192.168.1.1 (1, 1)
  search domains: spoof.lan
EOF
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "spoofed Wi-Fi netId 249 still gets physical DNS override"

    # Normal Android 11+ Wi-Fi TransportInfo gets physical DNS override
    rm -f "${phys_f}"
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55> SSID: "OfficeWiFi" ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "normal Wi-Fi TransportInfo netId 249 gets physical DNS override"

    # Rogue Wi-Fi SSID containing nc{[ in TransportInfo/SSID must not bypass
    # physical DNS override
    rm -f "${phys_f}"
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "nc{[", BSSID: 00:11:22:33:44:55> '
        printf 'SSID: "nc{[" ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "nc{[ SSID Wi-Fi netId 249 still gets physical DNS override"

    # Combined Domains + TransportInfo spoof with ]}, quotes, and }} nc{[
    rm -f "${phys_f}"
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS ]} }}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "a\\" ]} }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS ]}", '
        printf 'BSSID: 00:11:22:33:44:55> SSID: "nc{[" ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "combined Domains+TransportInfo spoof still gets physical DNS override"

    # Hostile 17-byte ni{ extra: "lp{{}} nc{[ SSID:" } must not bypass DNS
    rm -f "${phys_f}"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, '
        printf 'extra: "lp{{}} nc{[ SSID:", failover: false]} '
        printf 'network{249} lp{{InterfaceName: wlan0 '
        printf 'LinkAddresses: [192.0.2.10/24]}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: "lp{{}} nc{[ SSID:"> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "ni extra lp{{ SSID spoof still gets physical DNS override"

    # Unclosed lp{{ Domains: }} nc{[ ... TransportInfo: marker }} must not
    # bypass physical DNS override
    rm -f "${phys_f}"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: "corp"]} '
        printf 'network{249} lp{{InterfaceName: wlan0 Domains: }} '
        printf 'nc{[ Capabilities: NOT_VPN TransportInfo: marker }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf ']} }\n'
    } >"${mock_state}/dumpsys_conn"
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "unclosed Domains TransportInfo spoof still gets physical DNS override"

    # Forged Domains containing SSID: x ]} }} must not bypass DNS override
    rm -f "${phys_f}"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'SSID: x ]} }} nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    _reset_log
    android_dns_override_phys "99999" "gcm.internal"
    _assert_contains "$(<"${call_log}")" \
        "gcm-android-helper dns-set 249 127.0.53.1 gcm.internal" \
        "forged Domains SSID: x spoof still gets physical DNS override"

    android_dns_revert "wg-p2p"
    rm -f "${mock_state}/dumpsys_conn" "${mock_state}/dumpsys_dns"
)

# === Reconcile lock FD is not inherited by daemonized unbound ===
(
    export GCM_DRY_RUN=0
    rec_lock="${run_dir}/reconcile.lock"
    rec_ready="${tmp_dir}/unbound_lock.ready"
    : >"${GCM_UNBOUND_CONF}"
    rm -f "${GCM_UNBOUND_PIDFILE}" "${rec_ready}"

    _adns_start_and_wait() {
        _adns_unbound_start_or_reload 1 1
        : >"${rec_ready}"
        exec sleep 30
    }

    (
        with_flock "${rec_lock}" _adns_start_and_wait
    ) &
    p_rec="$!"
    for ((i = 0; i < 80; i++)); do
        [[ -e "${rec_ready}" && -s "${GCM_UNBOUND_PIDFILE}" ]] && break
        sleep 0.05
    done
    [[ -e "${rec_ready}" && -s "${GCM_UNBOUND_PIDFILE}" ]] ||
        die "Reconcile subshell did not start unbound"
    ub_pid="$(<"${GCM_UNBOUND_PIDFILE}")"
    gcm_push_trap "kill -KILL ${p_rec} ${ub_pid} 2>/dev/null || true"

    # Reconcile lock must remain held while reconcile subshell is alive.
    if flock --nonblock "${rec_lock}" true; then
        die "reconcile.lock was unlocked before reconcile subshell exited"
    fi

    # SIGKILL reconcile subshell so _gcm_flock_release cannot run.
    kill -KILL "${p_rec}" 2>/dev/null || true
    wait "${p_rec}" 2>/dev/null || true
    kill -0 "${ub_pid}" 2>/dev/null ||
        die "Daemonized unbound exited after reconcile SIGKILL"

    # reconcile.lock must be acquirable while daemonized unbound stays alive.
    flock --nonblock "${rec_lock}" true ||
        die "Daemonized unbound inherited reconcile.lock FD"

    android_unbound_stop
)
printf 'PASS: daemonized unbound does not inherit reconcile.lock FD.\n'

printf 'All test_android_dns.sh tests passed.\n'
