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
    android_dns_apply "ws-inet" "10.255.255.1" 0 ""
    nid="$(<"${run_dir}/android_netid")"
    calls="$(<"${call_log}")"
    conf1="$(<"${GCM_UNBOUND_CONF}")"
    _assert_contains "${calls}" "unbound-checkconf" \
        "Mode 1 validates unbound.conf"
    _assert_contains "${calls}" "unbound -c ${GCM_UNBOUND_CONF}" \
        "Mode 1 starts local unbound even without P2P"
    _assert_not_contains "${calls}" "dumpsys " \
        "Mode 1 Full-Tunnel makes zero dumpsys calls"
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
    _assert_not_contains "${calls}" "dumpsys " \
        "Mode 2 Full-Tunnel + P2P makes zero dumpsys calls"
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
    _adns_discover_phys_dns "" 0 big_dns
    _assert_eq $'10.0.2.3\n8.8.8.8' "${big_dns[*]}" \
        "streaming dumpsys exits early on DNS event log without SIGPIPE fail"
    rm -f "${mock_state}/dumpsys_dns_big"

    # Non-zero dumpsys dnsresolver exit falls back cleanly to getprop
    : >"${mock_state}/dumpsys_dns_fail"
    printf '9.9.9.9\n' >"${mock_state}/getprop_net_dns1"
    declare -a fail_dns=()
    _adns_discover_phys_dns "" 0 fail_dns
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

printf 'All test_android_dns.sh tests passed.\n'
