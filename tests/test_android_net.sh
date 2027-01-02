#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./android_net_test_helpers.sh
source "$(
    dirname "$(realpath "${BASH_SOURCE[0]}")"
)/android_net_test_helpers.sh"

tmp_dir="" state_dir="" mock_state="" run_dir="" call_log=""
android_test_init_sandbox

# === 1. ndc SDK <31 vs >=31, 400 retry, netid cleanup, 0-99999 fallback ===
(
    export GCM_DRY_RUN=0
    unset GCM_ANDROID_SDK

    printf '30\n' >"${mock_state}/sdk_ver"
    printf '2\n' >"${mock_state}/ndc_400_left"
    printf '999\n' >"${run_dir}/android_netid"
    cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0xc03e7/0xcffff lookup ws-inet
13000: from all fwmark 0xc04d2/0xcffff lookup wg-p2p
EOF
    _GCM_ANDROID_SDK_CACHE=""
    _reset_log
    nid=""
    android_net_create_vpn "ws-inet" nid
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "ndc network destroy 999" \
        "create_vpn destroys previous netId"
    _assert_contains "${calls}" "ndc network destroy 1234" \
        "create_vpn destroys orphaned rule netId 0x4d2"
    _assert_contains "${calls}" "ndc network create ${nid} vpn 1 1" \
        "SDK <31 uses vpn 1 1"
    _assert_contains "${calls}" "ndc network interface add ${nid} ws-inet" \
        "create_vpn adds interface"
    _assert_eq "3" "$(grep -c '^ndc network create ' "${call_log}")" \
        "400 EEXIST triggers 2 retries before 3rd attempt succeeds"
    _assert_eq "${nid}" "$(<"${run_dir}/android_netid")" \
        "android_netid persisted"
    _assert_eq "600" "$(_mode_of "${run_dir}/android_netid")" \
        "android_netid mode 0600"

    printf '34\n' >"${mock_state}/sdk_ver"
    rm -f "${mock_state}/ndc_400_left" "${mock_state}/ip_rules_4"
    : >"${mock_state}/ndc_users_large_fail"
    _GCM_ANDROID_SDK_CACHE=""
    _reset_log
    nid2=""
    android_net_create_vpn "ws-inet" nid2
    android_net_add_routes_and_users "${nid2}" "ws-inet" 1 "full_tunnel"
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "ndc network create ${nid2} vpn 1" \
        "SDK >=31 uses vpn 1"
    _assert_not_contains "${calls}" "ndc network create ${nid2} vpn 1 1" \
        "SDK >=31 omits trailing arg"
    _assert_contains "${calls}" \
        "ndc network route add ${nid2} ws-inet 0.0.0.0/0" \
        "full_tunnel adds v4 default route"
    _assert_contains "${calls}" "ndc network route add ${nid2} ws-inet ::/0" \
        "full_tunnel with has_v6=1 adds v6 default route"
    _assert_contains "${calls}" "ndc network users add ${nid2} 0-99999" \
        "users add falls back to 0-99999 when 0-99999999 rejected"
    rm -f "${mock_state}/ndc_users_large_fail"
)

# === 2. Physical table discovery, lookup check, and ip rule ladder ===
(
    export GCM_DRY_RUN=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=("203.0.113.0/24")
    export GCM_EXCLUDES_V6=("2001:db8::/32")

    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=1
    cat >"${mock_state}/ip_rules_4" <<'EOF'
0: from all lookup local
29000: from all lookup rmnet_data0
31000: from all fwmark 0x0/0xffff lookup wlan0
32766: from all lookup main
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
29000: from all lookup rmnet_data0
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF

    declare -a phys4=() phys4_all=()
    android_net_phys_tables -4 default phys4
    android_net_phys_tables -4 all phys4_all
    _assert_eq "1025" "${phys4[*]}" "phys default resolves wlan0 -> 1025"
    _assert_eq $'1026\n1025' "${phys4_all[*]}" \
        "phys all resolves rmnet_data0 and wlan0"

    _reset_log
    android_rules_install 1 1
    calls="$(<"${call_log}")"
    b4="$(<"${mock_state}/ip_batch_v4")"
    b6="$(<"${mock_state}/ip_batch_v6")"
    bh_m="blackhole default metric 10000 table ${TABLE_INET}"
    p600_r="rule add not fwmark 0x05020000/0x0f020000"
    p600_r+=" lookup ${TABLE_INET} pref 600"
    _assert_contains "${calls}" \
        "ip -4 route replace default dev ws-inet table ${TABLE_INET}" \
        "TABLE_INET v4 default route"
    _assert_contains "${calls}" "ip -4 route replace ${bh_m}" \
        "TABLE_INET v4 blackhole route"
    _assert_contains "${calls}" \
        "ip -6 route replace default dev ws-inet table ${TABLE_INET}" \
        "TABLE_INET v6 default route when has_v6=1"
    _assert_contains "${calls}" "ip -6 route replace ${bh_m}" \
        "TABLE_INET v6 blackhole route"
    _assert_contains "${b4}" \
        "rule add to 10.255.255.0/24 lookup ${TABLE_INET} pref 50" \
        "pref 50 Robert DNS route"
    _assert_contains "${b4}" \
        "rule add to 198.19.240.0/24 lookup 51802 pref 100" \
        "pref 100 P2P route"
    _assert_contains "${b4}" "rule add to 198.19.240.0/24 blackhole pref 101" \
        "pref 101 P2P blackhole"
    _assert_contains "${b4}" \
        "rule add suppress_prefixlength 0 lookup 1025 pref 200" \
        "pref 200 LAN bypass table 1025"
    _assert_contains "${b4}" \
        "rule add suppress_prefixlength 0 lookup 97 pref 200" \
        "pref 200 local_network 97"
    _assert_contains "${b4}" "rule add to 203.0.113.0/24 lookup 1025 pref 300" \
        "pref 300 v4 exclude"
    _assert_contains "${b4}" "rule add to 203.0.113.0/24 blackhole pref 301" \
        "pref 301 v4 exclude blackhole"
    _assert_contains "${b6}" "rule add to 2001:db8::/32 lookup 1025 pref 300" \
        "pref 300 v6 exclude"
    _assert_not_contains "${b4}" "pref 490" \
        "CONFIG_NET_NS=y omits pref 490"
    _assert_not_contains "${b4}" "pref 500" \
        "netd 31000 present omits static pref 500"
    _assert_contains "${b4}" "${p600_r}" "pref 600 v4 catch-all"
    _assert_contains "${b6}" "${p600_r}" "pref 600 v6 catch-all"
    _assert_not_contains "${b4}" "not fwmark 0x05020000/0x0f020000 iif lo" \
        "pref 600 v4 omits iif lo under FIB_RULE_INVERT"
    _assert_not_contains "${b6}" "not fwmark 0x05020000/0x0f020000 iif lo" \
        "pref 600 v6 omits iif lo under FIB_RULE_INVERT"

    # v4-only (has_v6=0) + ALLOW_LAN_BYPASS=0: installs v6 unreachable (for
    # immediate ENETUNREACH -> IPv4 fallback) before deleting v6 default route,
    # keeps pref 600, and keeps pref 200 for DHCP/NDP.
    ALLOW_LAN_BYPASS=0
    _reset_log
    android_rules_install 0 0
    calls="$(<"${call_log}")"
    b4="$(<"${mock_state}/ip_batch_v4")"
    b6="$(<"${mock_state}/ip_batch_v6")"
    unr_m="unreachable default metric 10000 table ${TABLE_INET}"
    _assert_contains "${calls}" "ip -6 route replace ${unr_m}" \
        "has_v6=0 installs v6 unreachable in TABLE_INET"
    _assert_not_contains "${calls}" "ip -6 route replace ${bh_m}" \
        "has_v6=0 replaces v6 blackhole with unreachable"
    _assert_contains "${calls}" \
        "ip -6 route del default dev ws-inet table ${TABLE_INET}" \
        "has_v6=0 deletes v6 default route on ws-inet in TABLE_INET"
    unr_ln="$(
        grep -n "^ip -6 route replace ${unr_m}\$" "${call_log}" |
            head -n 1 | cut -d: -f1
    )"
    del_ln="$(
        grep -n "^ip -6 route del default dev ws-inet table ${TABLE_INET}\$" \
            "${call_log}" | head -n 1 | cut -d: -f1
    )"
    [[ -n "${unr_ln}" && -n "${del_ln}" && "${unr_ln}" -lt "${del_ln}" ]] ||
        die "has_v6=0 must install v6 unreachable before deleting default"
    _assert_contains "${b4}" \
        "rule add suppress_prefixlength 0 lookup 1025 pref 200" \
        "ALLOW_LAN_BYPASS=0 retains v4 pref 200 for DHCP"
    _assert_contains "${b6}" \
        "rule add suppress_prefixlength 0 lookup 1025 pref 200" \
        "ALLOW_LAN_BYPASS=0 retains v6 pref 200 for NDP"
    _assert_contains "${b6}" "${p600_r}" \
        "has_v6=0 keeps v6 pref 600 catch-all"
    ALLOW_LAN_BYPASS=1

    # CONFIG_NET_NS=n and no 31000/29000 -> pref 490/491 + emergency 500/501
    export GCM_ANDROID_HAS_NETNS=0
    cat >"${mock_state}/ip_rules_4" <<'EOF'
23000: from all lookup rmnet_data0
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
23000: from all lookup rmnet_data0
EOF
    android_rules_install 1 1
    b4="$(<"${mock_state}/ip_batch_v4")"
    b6="$(<"${mock_state}/ip_batch_v6")"
    _assert_contains "${b4}" \
        "rule add fwmark 0x05620000/0x0fe20000 lookup 51803 pref 490" \
        "CONFIG_NET_NS=n installs pref 490"
    _assert_contains "${b4}" \
        "rule add oif ws-p2p lookup 51803 pref 491" \
        "CONFIG_NET_NS=n installs pref 491"
    _assert_contains "${b4}" \
        "rule add fwmark 0x05020000/0x0f020000 lookup 1026 pref 500" \
        "missing 31000/29000 installs emergency pref 500"
    _assert_contains "${b6}" \
        "rule add fwmark 0x05020000/0x0f020000 lookup 1026 pref 501" \
        "missing 31000/29000 installs emergency pref 501"

    # android_net_analyze_rules rejects incompatible fwmarks AND non-lookup
    # actions (unreachable, blackhole, prohibit, throw) at 29000/31000.
    # shellcheck disable=SC2034
    declare -A chk_rt=() chk_rev=() chk_ex=()
    android_net_load_rt_tables chk_rt chk_rev
    android_net_build_excluded_set chk_rt chk_rev chk_ex
    # shellcheck disable=SC2034
    declare -a chk_def=() chk_all=()
    chk_hnd=0
    for bad_netd in \
        $'31000: from all fwmark 0xc0000/0xcffff lookup wlan0' \
        $'29000: from all fwmark 0xc0000/0xcffff lookup rmnet_data0' \
        $'29000: from all unreachable' \
        $'31000: from all blackhole' \
        $'31000: from all fwmark 0x0/0xffff prohibit' \
        $'29000: from all throw' \
        $'31000: from all lookup dummy0'; do
        android_net_analyze_rules "${bad_netd}" chk_rt chk_ex \
            chk_def chk_all chk_hnd chk_rev
        _assert_eq "0" "${chk_hnd}" \
            "android_net_analyze_rules rejects '${bad_netd}'"
    done
    android_net_analyze_rules \
        $'31000: from all fwmark 0x0/0xffff lookup wlan0' \
        chk_rt chk_ex chk_def chk_all chk_hnd chk_rev
    _assert_eq "1" "${chk_hnd}" \
        "android_net_analyze_rules accepts compatible 0x0/0xffff"
    # Mixed non-lookup + valid lookup still sets has_netd=1.
    android_net_analyze_rules \
        $'29000: from all unreachable\n31000: from all lookup wlan0' \
        chk_rt chk_ex chk_def chk_all chk_hnd chk_rev
    _assert_eq "1" "${chk_hnd}" \
        "android_net_analyze_rules accepts mixed non-lookup + lookup"

    # Non-lookup at 29000/31000 with lower-priority physical lookup installs
    # fallback pref 500 and 501.
    cat >"${mock_state}/ip_rules_4" <<'EOF'
23000: from all lookup rmnet_data0
29000: from all unreachable
31000: from all blackhole
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
23000: from all lookup rmnet_data0
31000: from all prohibit
EOF
    android_rules_install 1 1
    _assert_contains "$(<"${mock_state}/ip_batch_v4")" \
        "lookup 1026 pref 500" \
        "non-lookup 29000/31000 installs fallback pref 500"
    _assert_contains "$(<"${mock_state}/ip_batch_v6")" \
        "lookup 1026 pref 501" \
        "non-lookup 31000 installs fallback pref 501"

    declare -a phys_fb=()
    rules_fb=$'31000: from all fwmark 0xc0000/0xcffff lookup wlan0\n'
    rules_fb+=$'23000: from all lookup rmnet_data0'
    android_net_phys_tables -4 default phys_fb "${rules_fb}"
    _assert_eq "1026" "${phys_fb[*]}" \
        "phys default skips 31000 0xc0000/0xcffff and uses 23000 -> 1026"
)

# === 3. Edge cases, sync caching, failure recovery, snapshot, teardown ===
(
    export GCM_DRY_RUN=0
    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=()
    export GCM_EXCLUDES_V6=()

    # Numeric dummy0 exclusion, uidrange skipping, missing rt_tables
    cat >"${GCM_ANDROID_RT_TABLES}" <<'EOF'
1010 dummy0
1025 wlan0
1026 rmnet_data0
EOF
    rules_edge=$'31000: from all lookup 1010\n'
    rules_edge+=$'31000: from all uidrange 10000-99999 lookup rmnet_data0\n'
    rules_edge+=$'29000: from all uidrange 0-99999 lookup wlan0\n'
    declare -a phys_e=()
    android_net_phys_tables -4 default phys_e "${rules_edge}"
    _assert_eq "1025" "${phys_e[*]}" \
        "phys_tables excludes numeric dummy0 and skips uidrange 10000-99999"

    (
        export GCM_ANDROID_RT_TABLES="${tmp_dir}/missing_rt_tables"
        declare -a phys_m=()
        rules_m=$'31000: from all lookup wlan_sym\n'
        if [[ -r /sys/class/net/lo/ifindex ]]; then
            lo_idx="$(<"/sys/class/net/lo/ifindex")"
            lo_tid="$((1000 + 10#${lo_idx//[$'\r\n\t ']/}))"
            rules_m=$'31000: from all lookup lo\n'
            rules_m+=$'31000: from all lookup wlan_sym\n'
            android_net_phys_tables -4 all phys_m "${rules_m}"
            _assert_eq "${lo_tid}"$'\n'"wlan_sym" "${phys_m[*]}" \
                "missing rt_tables uses 1000+ifindex and symbolic fallback"
        else
            android_net_phys_tables -4 all phys_m "${rules_m}"
            _assert_eq "wlan_sym" "${phys_m[*]}" \
                "missing rt_tables falls back to symbolic table"
        fi
    )

    # ROM-agnostic netId fwmark masks in android_net_vpn_is_live
    cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0x1234/0xffff lookup ws-inet
13000: from all fwmark 0x1001e/0x2ffff lookup ws-inet
EOF
    android_net_vpn_is_live $((0x1234)) "ws-inet" ||
        die "vpn_is_live failed on 0x1234/0xffff"
    android_net_vpn_is_live 30 "ws-inet" ||
        die "vpn_is_live failed on 0x1001e/0x2ffff"
    if android_net_vpn_is_live 31 "ws-inet"; then
        die "vpn_is_live matched wrong netId 31"
    fi

    # android_rules_sync caches fingerprint, clears on failure, updates on roam
    cat >"${GCM_ANDROID_RT_TABLES}" <<'EOF'
1025 wlan0
1026 rmnet_data0
EOF
    cat >"${mock_state}/ip_rules_4" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF
    gcm_fp_clear android_rules
    _reset_log
    android_rules_sync 1 1
    _assert_contains "$(<"${call_log}")" "ip -4 -batch -" \
        "initial android_rules_sync installs rules"
    _reset_log
    android_rules_sync 1 1
    _assert_not_contains "$(<"${call_log}")" "ip -4 -batch -" \
        "unchanged android_rules_sync skips batch via fingerprint"

    # android_rules_clear invalidates android_rules fingerprint
    fp_ar="$(gcm_fp_path android_rules)"
    [[ -e "${fp_ar}" ]] || die "expected fp_android_rules to exist"
    android_rules_clear
    [[ ! -e "${fp_ar}" ]] ||
        die "android_rules_clear must clear fp_android_rules"

    # Second-stage ip -6 -batch failure leaves fp_android_rules cleared so the
    # next identical sync reconciles cleanly.
    android_rules_sync 1 1
    cat >"${mock_state}/ip_rules_4" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup rmnet_data0
EOF
    : >"${mock_state}/ip_batch_v6_fail"
    if android_rules_sync 1 1; then
        die "android_rules_sync should fail when ip -6 -batch fails"
    fi
    [[ ! -e "${fp_ar}" ]] ||
        die "failed _anet_apply_full_rules left stale fp_android_rules"
    rm -f "${mock_state}/ip_batch_v6_fail"
    _reset_log
    android_rules_sync 1 1
    _assert_contains "$(<"${call_log}")" "ip -4 -batch -" \
        "retry after ip -6 -batch failure reapplies rules"
    _assert_contains "$(<"${mock_state}/ip_batch_v4")" "lookup 1026 pref 200" \
        "roaming android_rules_sync picks new table 1026"

    # android_rules_sync_p2p_only caching, failure recovery, and roam
    cat >"${mock_state}/ip_rules_4" <<'EOF'
23000: from all lookup wlan0
EOF
    gcm_fp_clear android_rules
    _reset_log
    android_rules_sync_p2p_only 1 1
    _assert_contains "$(<"${mock_state}/ip_batch_v4")" \
        "lookup 1025 pref 500" \
        "android_rules_sync_p2p_only installs pref 500 for wlan0"
    _reset_log
    android_rules_sync_p2p_only 1 1
    _assert_not_contains "$(<"${call_log}")" "ip -4 -batch -" \
        "android_rules_sync_p2p_only skips unchanged fingerprint"
    cat >"${mock_state}/ip_rules_4" <<'EOF'
23000: from all lookup rmnet_data0
EOF
    : >"${mock_state}/ip_batch_v4_fail"
    if android_rules_sync_p2p_only 1 1; then
        die "android_rules_sync_p2p_only should fail on ip -4 -batch error"
    fi
    [[ ! -e "${fp_ar}" ]] ||
        die "failed p2p_only apply left stale fp_android_rules"
    rm -f "${mock_state}/ip_batch_v4_fail"
    android_rules_sync_p2p_only 1 1
    _assert_contains "$(<"${mock_state}/ip_batch_v4")" \
        "lookup 1026 pref 500" \
        "android_rules_sync_p2p_only recovers and updates pref 500 on roam"

    # Cycle-scoped snapshot reuse across android_rules_sync + vpn_is_live
    cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0xc2710/0xcffff lookup ws-inet
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF
    android_rules_sync 1 1
    : >"${mock_state}/log_rule_show"
    : >"${mock_state}/rule_show.log"
    android_net_snapshot_begin
    android_rules_sync 1 1
    android_net_vpn_is_live 10000 "ws-inet" ||
        die "vpn_is_live failed inside snapshot scope"
    android_net_snapshot_end
    _assert_eq "1" \
        "$(grep -c '^ip -4 rule show$' "${mock_state}/rule_show.log")" \
        "snapshot scope reuses ip -4 rule show across sync and vpn_is_live"

    # Standalone vpn_is_live stays uncached after snapshot_end
    : >"${mock_state}/ip_rules_4"
    if android_net_vpn_is_live 10000 "ws-inet"; then
        die "standalone vpn_is_live read stale snapshot after snapshot_end"
    fi
    rm -f "${mock_state}/log_rule_show" "${mock_state}/rule_show.log"

    # android_rules_suspend_catchall and android_rules_teardown
    printf '999\n' >"${run_dir}/android_netid"
    gcm_fp_write "android_rules" "dummy-fp"
    cat >"${mock_state}/ip_rules_4" <<'EOF'
50: from all to 10.255.255.0/24 lookup 51801
600: from all not fwmark 0x05020000/0x0f020000 lookup 51801
13000: from all fwmark 0xc03e7/0xcffff lookup ws-inet
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
600: from all not fwmark 0x05020000/0x0f020000 lookup 51801
EOF
    rm -f "${mock_state}/ip_del_batch_v4" "${mock_state}/ip_del_batch_v6"
    _reset_log
    android_rules_suspend_catchall
    _assert_contains "$(<"${call_log}")" "ndc network destroy 999" \
        "android_rules_suspend_catchall destroys active VPN netId"
    _assert_contains "$(<"${mock_state}/ip_del_batch_v4")" "rule del pref 50" \
        "android_rules_suspend_catchall deletes v4 pref 50"
    _assert_contains "$(<"${mock_state}/ip_del_batch_v4")" "rule del pref 600" \
        "android_rules_suspend_catchall deletes v4 pref 600"
    _assert_contains "$(<"${mock_state}/ip_del_batch_v6")" "rule del pref 600" \
        "android_rules_suspend_catchall deletes v6 pref 600"
    [[ ! -e "${fp_ar}" ]] ||
        die "android_rules_suspend_catchall left fp_android_rules behind"

    printf '888\n' >"${run_dir}/android_netid"
    gcm_fp_write "android_rules" "dummy-fp"
    _reset_log
    android_rules_teardown 0
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "ndc network destroy 888" \
        "android_rules_teardown destroys VPN when skip_vpn=0"
    _assert_contains "${calls}" "ip -4 route flush table ${TABLE_INET}" \
        "android_rules_teardown flushes TABLE_INET v4"
    _assert_contains "${calls}" "ip -6 route flush table ${TABLE_INET}" \
        "android_rules_teardown flushes TABLE_INET v6"
    _assert_contains "${calls}" "ip -4 route flush table ${TABLE_P2P}" \
        "android_rules_teardown flushes TABLE_P2P"
    _assert_contains "${calls}" "ip -4 route flush table ${GCM_TABLE_WSP2P}" \
        "android_rules_teardown flushes GCM_TABLE_WSP2P"
    [[ ! -e "${fp_ar}" ]] ||
        die "android_rules_teardown left fp_android_rules behind"

    printf '889\n' >"${run_dir}/android_netid"
    _reset_log
    android_rules_teardown 1
    _assert_not_contains "$(<"${call_log}")" "ndc network destroy 889" \
        "android_rules_teardown skip_vpn=1 preserves VPN netId"
)

# === 4. captive_portal_mode save, apply, and restore ===
(
    export GCM_DRY_RUN=0
    export P2P_SUBNET="198.19.240.0/24"
    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=0
    cat >"${mock_state}/ip_rules_4" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup wlan0
EOF

    cp_bin="${tmp_dir}/captive_bin"
    cp_state="${state_dir}/android_captive_portal_mode"
    cp_mark="${run_dir}/captive_portal_applied"
    create_directory "${cp_bin}"
    cat >"${cp_bin}/settings" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'settings %s\n' "$*" >>"${MOCK_CALL_LOG}"
case "${1:-}" in
    get)
        if [[ -f "${MOCK_STATE_DIR}/settings_get_fail" ]]; then
            exit 1
        fi
        cat "${MOCK_STATE_DIR}/settings_val"
        ;;
    put)
        if [[ -f "${MOCK_STATE_DIR}/settings_put_fail" ]]; then
            exit 1
        fi
        printf '%s\n' "${4:-}" >"${MOCK_STATE_DIR}/settings_val"
        ;;
    delete)
        if [[ -f "${MOCK_STATE_DIR}/settings_del_fail" ]]; then
            exit 1
        fi
        printf 'null\n' >"${MOCK_STATE_DIR}/settings_val"
        ;;
esac
EOF
    chmod 0755 "${cp_bin}/settings"
    export PATH="${cp_bin}:${PATH}"

    # Initial value "1": saves 1 (0600), sets 0, writes run marker
    printf '1\n' >"${mock_state}/settings_val"
    _reset_log
    android_rules_install 0 0
    _assert_eq "1" "$(<"${cp_state}")" "captive state saved initial 1"
    _assert_eq "600" "$(_mode_of "${cp_state}")" "captive state mode 0600"
    _assert_eq "0" "$(<"${mock_state}/settings_val")" "captive mode set to 0"
    [[ -f "${cp_mark}" ]] || die "captive run marker missing after apply"
    _assert_contains "$(<"${call_log}")" \
        "settings put global captive_portal_mode 0" \
        "apply puts captive_portal_mode 0"

    # Second apply skips redundant settings calls and preserves saved 1
    _reset_log
    android_rules_install 0 0
    _assert_not_contains "$(<"${call_log}")" "settings " \
        "repeat apply skips settings calls when marker and state exist"
    _assert_eq "1" "$(<"${cp_state}")" "repeat apply preserves saved 1"

    # android_rules_sync never invokes settings
    _reset_log
    android_rules_sync 0 0
    _assert_not_contains "$(<"${call_log}")" "settings " \
        "android_rules_sync does not invoke settings"

    # Restore unit checks: restores 1 and cleans up files
    _reset_log
    android_net_captive_portal_restore
    _assert_eq "1" "$(<"${mock_state}/settings_val")" "restore restored 1"
    [[ ! -e "${cp_state}" ]] || die "restore left captive state file"
    [[ ! -e "${cp_mark}" ]] || die "restore left captive run marker"
    _assert_contains "$(<"${call_log}")" \
        "settings put global captive_portal_mode 1" \
        "restore puts saved captive_portal_mode"

    # Initial value "null": saves null, sets 0, restore deletes setting
    printf 'null\n' >"${mock_state}/settings_val"
    _reset_log
    android_rules_install 0 0
    _assert_eq "null" "$(<"${cp_state}")" "captive state saved null"
    _assert_eq "0" "$(<"${mock_state}/settings_val")" "null set to 0"
    _reset_log
    android_net_captive_portal_restore
    _assert_contains "$(<"${call_log}")" \
        "settings delete global captive_portal_mode" \
        "restore deletes captive_portal_mode for saved null"
    [[ ! -e "${cp_state}" ]] || die "null restore left captive state file"

    # Initial value "0": no state file, no put, restore is a no-op
    printf '0\n' >"${mock_state}/settings_val"
    _reset_log
    android_rules_install 0 0
    [[ ! -e "${cp_state}" ]] || die "initial 0 should not create state file"
    [[ ! -e "${cp_mark}" ]] || die "initial 0 should not create run marker"
    _assert_not_contains "$(<"${call_log}")" "settings put" \
        "initial 0 skips settings put"
    _reset_log
    android_net_captive_portal_restore
    _assert_not_contains "$(<"${call_log}")" "settings " \
        "restore is no-op when no state file exists"

    # Full-Tunnel -> P2P-only restores saved setting
    printf '2\n' >"${mock_state}/settings_val"
    android_rules_install 0 0
    _assert_eq "2" "$(<"${cp_state}")" "captive state saved 2"
    _reset_log
    android_rules_install_p2p_only 0 0
    _assert_eq "2" "$(<"${mock_state}/settings_val")" \
        "p2p_only restored captive_portal_mode=2"
    [[ ! -e "${cp_state}" ]] || die "p2p_only left captive state file"
    [[ ! -e "${cp_mark}" ]] || die "p2p_only left captive run marker"

    # Invalid/failing settings get warns, writes no state, install succeeds
    printf 'bogus\n' >"${mock_state}/settings_val"
    _reset_log
    android_rules_install 0 0
    [[ ! -e "${cp_state}" ]] || die "invalid get wrote state file"
    _assert_not_contains "$(<"${call_log}")" "settings put" \
        "invalid get skips settings put"

    : >"${mock_state}/settings_get_fail"
    _reset_log
    android_rules_install 0 0
    [[ ! -e "${cp_state}" ]] || die "failing get wrote state file"
    rm -f "${mock_state}/settings_get_fail"

    # Failing settings put on restore keeps state file for retry
    printf '1\n' >"${mock_state}/settings_val"
    android_rules_install 0 0
    : >"${mock_state}/settings_put_fail"
    android_net_captive_portal_restore
    [[ -f "${cp_state}" ]] || die "failed restore deleted state file"
    [[ ! -e "${cp_mark}" ]] || die "failed restore left run marker"
    rm -f "${mock_state}/settings_put_fail"
    android_net_captive_portal_restore
    [[ ! -e "${cp_state}" ]] || die "retry restore left state file"
    _assert_eq "1" "$(<"${mock_state}/settings_val")" "retry restored 1"

    # teardown_system_impl restores captive_portal_mode after fw_teardown
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${REPO_ROOT}/lib/reconcile_teardown.sh"
    config_load() { return 0; }
    android_dns_revert() {
        printf 'android_dns_revert\n' >>"${MOCK_CALL_LOG}"
    }
    fw_teardown() {
        printf 'fw_teardown\n' >>"${MOCK_CALL_LOG}"
    }
    printf '1\n' >"${mock_state}/settings_val"
    android_rules_install 0 0
    _reset_log
    teardown_system_impl
    [[ ! -e "${cp_state}" ]] || die "teardown_system_impl left state file"
    [[ ! -e "${cp_mark}" ]] || die "teardown_system_impl left run marker"
    _assert_eq "1" "$(<"${mock_state}/settings_val")" \
        "teardown_system_impl restored 1"
    fw_line="$(grep -n '^fw_teardown$' "${call_log}" | cut -d: -f1)"
    cp_line="$(
        grep -n '^settings put global captive_portal_mode 1$' \
            "${call_log}" | cut -d: -f1
    )"
    [[ -n "${fw_line}" && -n "${cp_line}" && "${fw_line}" -lt "${cp_line}" ]] ||
        die "fw_teardown must run before captive_portal_mode restore"

    # GCM_DRY_RUN=1 never calls settings
    printf '1\n' >"${mock_state}/settings_val"
    _reset_log
    GCM_DRY_RUN=1 android_net_captive_portal_apply
    GCM_DRY_RUN=1 android_net_captive_portal_restore
    _assert_not_contains "$(<"${call_log}")" "settings " \
        "dry-run never calls settings"
)

# === 5. Android 14+ *_local (pref 200) and carrier IMS/EIMS (pref 550) ===
(
    export GCM_DRY_RUN=0
    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=("203.0.113.0/24")
    export GCM_EXCLUDES_V6=()

    cat >"${GCM_ANDROID_RT_TABLES}" <<'EOF'
1012 dummy0
1000000012 dummy0_local
1003 rmnet0
1000000003 rmnet0_local
1009 rmnet6
1000000009 rmnet6_local
1018 wlan0
1000000018 wlan0_local
EOF

    # 5a) Standard Android 14+ 26000: defer *_local rules to default-first
    # pairing so wlan0_local precedes background rmnet0_local and unpaired
    # IMS rmnet6_local never enters pref 200.
    cat >"${mock_state}/ip_rules_4" <<'EOF'
16000: from all fwmark 0xd00f0/0xdffff iif lo lookup rmnet6
23000: from all fwmark 0xfd/0x1ffff iif lo lookup rmnet0
26000: from all fwmark 0x0/0x10000 iif lo lookup dummy0_local
26000: from all fwmark 0x0/0x10000 iif lo lookup rmnet0_local
26000: from all fwmark 0x0/0x10000 iif lo lookup rmnet6_local
26000: from all fwmark 0x0/0x10000 iif lo lookup wlan0_local
31000: from all fwmark 0x0/0xffff iif lo lookup wlan0
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
16000: from all fwmark 0xd00f0/0xdffff iif lo lookup 1009
23000: from all fwmark 0xfd/0x1ffff iif lo lookup 1003
26000: from all fwmark 0x0/0x10000 iif lo lookup 1000000003
26000: from all fwmark 0x0/0x10000 iif lo lookup 1000000009
26000: from all fwmark 0x0/0x10000 iif lo lookup 1000000018
31000: from all fwmark 0x0/0xffff iif lo lookup 1018
EOF
    declare -a p4_def=() p4_all=()
    android_net_phys_tables -4 default p4_def
    android_net_phys_tables -4 all p4_all
    _assert_eq "1018" "${p4_def[*]}" \
        "26000 wlan0_local never enters phys default"
    _assert_contains "${p4_all[*]}" "1000000018" \
        "26000 wlan0_local enters phys all for mDNS pref 200"
    _assert_not_contains "${p4_all[*]}" "1000000012" \
        "26000 dummy0_local is excluded from phys all"
    _assert_not_contains "${p4_all[*]}" "1000000009" \
        "26000 unpaired IMS rmnet6_local is omitted from phys all"
    p4_joined=$'\n'"${p4_all[*]}"$'\n'
    [[ "${p4_joined}" == *$'\n'"1000000018"$'\n'*"1000000003"$'\n'* ]] ||
        die "26000 wlan0_local must precede rmnet0_local in phys all"

    android_rules_install 0 0
    b4="$(<"${mock_state}/ip_batch_v4")"
    b6="$(<"${mock_state}/ip_batch_v6")"
    _assert_contains "${b4}" \
        "rule add suppress_prefixlength 0 lookup 1000000018 pref 200" \
        "pref 200 v4 includes wlan0_local (1000000018)"
    _assert_contains "${b6}" \
        "rule add suppress_prefixlength 0 lookup 1000000018 pref 200" \
        "pref 200 v6 includes wlan0_local (1000000018)"
    p200_w="rule add suppress_prefixlength 0 lookup 1000000018 pref 200"
    p200_r="rule add suppress_prefixlength 0 lookup 1000000003 pref 200"
    [[ "${b4}" == *"${p200_w}"*"${p200_r}"* ]] ||
        die "pref 200 v4 must order wlan0_local before rmnet0_local"
    [[ "${b6}" == *"${p200_w}"*"${p200_r}"* ]] ||
        die "pref 200 v6 must order wlan0_local before rmnet0_local"
    _assert_not_contains "${b4}" "lookup 1000000018 pref 300" \
        "pref 300 excludes never target wlan0_local"
    _assert_not_contains "${b4}" "1000000012" \
        "dummy0_local excluded from ip batch"
    _assert_not_contains "${b4}" "1000000009" \
        "rmnet6_local (non-default IMS) excluded from v4 pref 200"
    _assert_not_contains "${b6}" "1000000009" \
        "rmnet6_local (non-default IMS) excluded from v6 pref 200"

    # 26000 edge cases: non-local physical table, custom rt_tables ID, and
    # numeric-only IPv6 without rt_tables.
    (
        rules_26_phys="26000: from all iif lo lookup rmnet0"$'\n'
        rules_26_phys+="31000: from all fwmark 0x0/0xffff iif lo lookup wlan0"
        declare -a p26_def=() p26_all=()
        android_net_phys_tables -4 default p26_def "${rules_26_phys}"
        android_net_phys_tables -4 all p26_all "${rules_26_phys}"
        _assert_eq "1018" "${p26_def[*]}" \
            "26000 non-local physical table never enters phys default"
        _assert_contains "${p26_all[*]}" "1003" \
            "26000 non-local physical table enters phys all"

        custom_rt26="${tmp_dir}/custom_rt_tables_26"
        cat >"${custom_rt26}" <<'EOF'
1003 rmnet0
20003 rmnet0_local
1018 wlan0
20018 wlan0_local
EOF
        export GCM_ANDROID_RT_TABLES="${custom_rt26}"
        rules_c26="23000: from all fwmark 0xfd/0x1ffff iif lo lookup 1003"$'\n'
        rules_c26+="26000: from all fwmark 0x0/0x10000 iif lo lookup 20003"$'\n'
        rules_c26+="26000: from all fwmark 0x0/0x10000 iif lo lookup 20018"$'\n'
        rules_c26+="31000: from all fwmark 0x0/0xffff iif lo lookup 1018"
        declare -a p26_cust=()
        android_net_phys_tables -4 all p26_cust "${rules_c26}"
        c26_joined=$'\n'"${p26_cust[*]}"$'\n'
        [[ "${c26_joined}" == *$'\n'"20018"$'\n'*"20003"$'\n'* ]] ||
            die "26000 custom rt_tables must order 20018 before 20003"

        export GCM_ANDROID_RT_TABLES="${tmp_dir}/no_rt_tables_26"
        declare -a p26_v6_all=() p26_v6_def=()
        android_net_phys_tables -6 default p26_v6_def
        android_net_phys_tables -6 all p26_v6_all
        _assert_eq "1018" "${p26_v6_def[*]}" \
            "numeric 26000 IPv6 local table never enters phys default"
        v6_joined=$'\n'"${p26_v6_all[*]}"$'\n'
        [[ "${v6_joined}" == *$'\n'"1000000018"$'\n'*"1000000003"$'\n'* ]] ||
            die "numeric 26000 IPv6 without rt_tables orders wlan0 first"
        _assert_not_contains "${p26_v6_all[*]}" "1000000009" \
            "numeric 26000 IPv6 without rt_tables omits unpaired 1000000009"
    )

    # 5b) Samsung OneUI topology: 25000 per-UID lookup wlan0_local without
    # 26000, both with rt_tables and without rt_tables (numeric IDs), plus
    # background rmnet0 preceding wlan0 in 23000 (rmnet0_local must not pair
    # when absent from 25000, and wlan0_local must precede rmnet0_local if
    # both appear in 25000).
    {
        printf '16000: from all fwmark 0xd00f0/0xdffff iif lo lookup rmnet6\n'
        printf '17000: from all fwmark 0xc0000/0xc0000 iif lo oif rmnet6 '
        printf 'lookup rmnet6\n'
        printf '23000: from all fwmark 0xfd/0x1ffff iif lo lookup rmnet0\n'
        printf '23000: from all fwmark 0xf9/0x1ffff iif lo lookup wlan0\n'
        printf '25000: from all fwmark 0x0/0x10000 iif lo '
        printf 'uidrange 10109-10109 lookup wlan0_local\n'
        printf '31000: from all fwmark 0x0/0xffff iif lo lookup wlan0\n'
    } >"${mock_state}/ip_rules_4"
    {
        printf '16000: from all fwmark 0xd00f0/0xdffff iif lo lookup 1009\n'
        printf '17000: from all fwmark 0xc0000/0xc0000 iif lo oif rmnet6 '
        printf 'lookup 1009\n'
        printf '17000: from all fwmark 0xc0000/0xc0000 iif lo oif rmnet7 '
        printf 'lookup 1010\n'
        printf '25000: from all fwmark 0x0/0x10000 iif lo '
        printf 'uidrange 10109-10109 lookup 1000000018\n'
        printf '31000: from all fwmark 0x0/0xffff iif lo lookup 1018\n'
    } >"${mock_state}/ip_rules_6"
    declare -a p4_oneui=()
    android_net_phys_tables -4 all p4_oneui
    _assert_contains "${p4_oneui[*]}" "1000000018" \
        "OneUI 25000 pairs default wlan0 with wlan0_local (1000000018)"
    _assert_not_contains "${p4_oneui[*]}" "1000000003" \
        "inactive rmnet0_local absent from 25000 never hijacks mDNS"
    (
        # When both rmnet0_local and wlan0_local appear in 25000, default
        # network wlan0_local must precede background rmnet0_local.
        rules_both="$(<"${mock_state}/ip_rules_4")"$'\n'
        rules_both+="25000: from all fwmark 0x0/0x10000 iif lo "
        rules_both+="uidrange 10109-10109 lookup rmnet0_local"
        declare -a p4_both=()
        android_net_phys_tables -4 all p4_both "${rules_both}"
        joined=$'\n'"${p4_both[*]}"$'\n'
        [[ "${joined}" == *$'\n'"1000000018"$'\n'*"1000000003"$'\n'* ]] ||
            die "wlan0_local (1000000018) must precede rmnet0_local"

        # Custom non-1e9 numeric *_local table ID in rt_tables + 25000
        custom_rt="${tmp_dir}/custom_rt_tables"
        cat >"${custom_rt}" <<'EOF'
1018 wlan0
20018 wlan0_local
EOF
        export GCM_ANDROID_RT_TABLES="${custom_rt}"
        rules_cust="25000: from all fwmark 0x0/0x10000 iif lo "
        rules_cust+="uidrange 10109-10109 lookup 20018"$'\n'
        rules_cust+="31000: from all fwmark 0x0/0xffff iif lo lookup 1018"
        declare -a p4_cust=()
        android_net_phys_tables -4 all p4_cust "${rules_cust}"
        _assert_contains "${p4_cust[*]}" "20018" \
            "custom numeric *_local table ID in rt_tables pairs via 25000"
    )
    (
        export GCM_ANDROID_RT_TABLES="${tmp_dir}/no_rt_tables"
        declare -a p6_all=() p6_def=()
        android_net_phys_tables -6 all p6_all
        android_net_phys_tables -6 default p6_def
        _assert_eq "1018" "${p6_def[*]}" \
            "numeric 25000 local table never enters phys default"
        _assert_contains "${p6_all[*]}" "1000000018" \
            "numeric 25000 pairs 1018 with 1000000018 without rt_tables"
    )

    # 5c) Verified carrier IMS/EIMS bypass (pref 550) + negative filters
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{240} lp{{InterfaceName: rmnet6}}'
        printf ' nc{[ Transports: CELLULAR Capabilities:'
        printf ' IMS&NOT_METERED&TRUSTED&NOT_VPN&VALIDATED&MMTEL ]}}\n'
        printf '  NetworkAgentInfo{network{241} lp{{InterfaceName: rmnet7}}'
        printf ' nc{[ Transports: CELLULAR Capabilities:'
        printf ' EIMS&TRUSTED&NOT_VPN ]}}\n'
        printf '  NetworkAgentInfo{network{242} lp{{InterfaceName: rmnet2}}'
        printf ' nc{[ Transports: CELLULAR Capabilities:'
        printf ' IMS&INTERNET&TRUSTED&NOT_VPN ]}}\n'
        printf '  NetworkAgentInfo{network{243} lp{{InterfaceName: rmnet3}}'
        printf ' nc{[ Transports: CELLULAR Capabilities:'
        printf ' IMS&NOT_RESTRICTED&TRUSTED&NOT_VPN ]}}\n'
        printf '  NetworkAgentInfo{network{244} lp{{InterfaceName: wlan1}}'
        printf ' nc{[ Transports: WIFI Capabilities:'
        printf ' IMS&TRUSTED&NOT_VPN ]}}\n'
        printf '  NetworkAgentInfo{network{245} lp{{InterfaceName: tun9}}'
        printf ' nc{[ Transports: CELLULAR Capabilities: IMS&TRUSTED ]}}\n'
        printf '  NetworkAgentInfo{network{246} lp{{InterfaceName: rmnet8}}'
        printf ' nc{[ Transports: CELLULAR Capabilities:'
        printf ' IMS&TRUSTED&NOT_VPN ]}}\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}'
        printf ' nc{[ Transports: WIFI Capabilities:'
        printf ' INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    # Give rmnet8 a non-PERMISSION_SYSTEM 16000 rule PLUS a 17000 rule
    # (must be rejected despite the 17000 rule).
    printf '16000: from all fwmark 0x100f6/0x1ffff iif lo lookup 1020\n' \
        >>"${mock_state}/ip_rules_4"
    printf '17000: from all fwmark 0xc0000/0xc0000 iif lo oif rmnet8 ' \
        >>"${mock_state}/ip_rules_4"
    printf 'lookup 1020\n' >>"${mock_state}/ip_rules_4"

    gcm_fp_clear android_rules
    android_rules_install 0 0
    b4="$(<"${mock_state}/ip_batch_v4")"
    b6="$(<"${mock_state}/ip_batch_v6")"
    _assert_contains "${b4}" \
        "rule add fwmark 0xd00f0/0xdffff iif lo lookup 1009 pref 550" \
        "v4 pref 550 bypasses verified IMS netId 240 (0xd00f0)"
    ims_oif="rule add fwmark 0xc0000/0xc0000 iif lo oif rmnet6"
    ims_oif+=" lookup 1009 pref 550"
    _assert_contains "${b4}" "${ims_oif}" \
        "v4 pref 550 bypasses verified IMS oif rmnet6"
    _assert_contains "${b4}" \
        "rule add iif lo oif rmnet6 uidrange 0-0 lookup 1009 pref 550" \
        "v4 pref 550 bypasses root oif rmnet6"
    _assert_contains "${b6}" \
        "rule add fwmark 0xd00f0/0xdffff iif lo lookup 1009 pref 550" \
        "v6 pref 550 bypasses verified IMS netId 240"
    _assert_contains "${b6}" \
        "rule add fwmark 0xd00f1/0xdffff iif lo lookup 1010 pref 550" \
        "v6 pref 550 bypasses verified EIMS netId 241 via 17000"
    _assert_not_contains "${b4}" "0xd00f1" \
        "v4 pref 550 omits EIMS netId 241 lacking v4 netd rule"
    for bad_ims in rmnet2 rmnet3 wlan1 tun9 rmnet8 0xd00f2 0xd00f3 0xd00f6; do
        _assert_not_contains "${b4}" "${bad_ims}" \
            "v4 pref 550 rejects unverified/non-restricted ${bad_ims}"
        _assert_not_contains "${b6}" "${bad_ims}" \
            "v6 pref 550 rejects unverified/non-restricted ${bad_ims}"
    done

    # Snapshot caches dumpsys connectivity across sync + ims + phys_internet
    _reset_log
    android_net_snapshot_begin
    android_rules_sync 0 0
    declare -a snap_ims=()
    android_net_ims_networks snap_ims
    _snap_inet="$(android_net_phys_internet_netids)"
    android_net_snapshot_end
    _assert_eq "249" "${_snap_inet}" \
        "android_net_phys_internet_netids returns only INTERNET netId 249"
    _assert_eq "2" "${#snap_ims[@]}" \
        "android_net_ims_networks returns both verified IMS/EIMS entries"
    _assert_eq "1" "$(grep -c '^dumpsys connectivity$' "${call_log}")" \
        "snapshot reuses single dumpsys connectivity call"

    # IMS disappearing invalidates android_rules fingerprint and removes 550
    printf 'Active default network: 249\n' >"${mock_state}/dumpsys_conn"
    _reset_log
    android_rules_sync 0 0
    _assert_contains "$(<"${call_log}")" "ip -4 -batch -" \
        "IMS disappearance updates android_rules fingerprint"
    _assert_not_contains "$(<"${mock_state}/ip_batch_v4")" "pref 550" \
        "IMS disappearance removes v4 pref 550"
    _assert_not_contains "$(<"${mock_state}/ip_batch_v6")" "pref 550" \
        "IMS disappearance removes v6 pref 550"

    printf 'Active default network: 249\n' >"${mock_state}/dumpsys_conn"

    # Direct unit tests for android_net_default_phys_netid
    _assert_eq "249" "$(android_net_default_phys_netid)" \
        "default_phys_netid returns Active default network"
    _assert_eq "249" "$(android_net_default_phys_netid 100)" \
        "default_phys_netid keeps netId when skip_nid differs"
    _assert_eq "" "$(android_net_default_phys_netid 249)" \
        "default_phys_netid filters matching skip_nid"
    : >"${mock_state}/dumpsys_conn"
    _assert_eq "" "$(android_net_default_phys_netid)" \
        "default_phys_netid returns empty on empty dumpsys connectivity"
    rm -f "${mock_state}/dumpsys_conn"

    # 5d) FCM bypass pref 560 policy routing, fingerprint, and <4.17 fallback
    fcm_plist="${tmp_dir}/fcm_packages.list"
    printf 'com.google.android.gms 10174 0 /data/user/0/gms default\n' \
        >"${fcm_plist}"
    export GCM_ANDROID_PACKAGES_LIST="${fcm_plist}"
    export ANDROID_FCM_BYPASS=1
    fcm_rec4="${tmp_dir}/fcm_rec_v4"
    fcm_rec6="${tmp_dir}/fcm_rec_v6"
    fcm_del4="${tmp_dir}/fcm_del_v4"
    fcm_reject_560=0
    fcm_reject_fam="all"
    fcm_reject_err="RTNETLINK answers: Invalid argument"
    fcm_mark4="${GCM_RUN_DIR}/android_fcm_unsupported_v4"
    fcm_mark6="${GCM_RUN_DIR}/android_fcm_unsupported_v6"
    fcm_fp_file="$(gcm_fp_path android_rules)"
    run_ip() {
        local fam="${1:-}" op="${2:-}"
        if [[ "${op}" == "-batch" && "${3:-}" == "-" ]]; then
            local body=""
            body="$(cat)"
            printf 'ip %s -batch -\n' "${fam}" >>"${call_log}"
            if [[ "${fam}" == "-4" ]]; then
                printf '%s\n---\n' "${body}" >>"${fcm_rec4}"
            else
                printf '%s\n---\n' "${body}" >>"${fcm_rec6}"
            fi
            if ((fcm_reject_560 == 1)) && [[ "${body}" == *"pref 560"* ]]; then
                if [[ "${fcm_reject_fam}" == "all" ||
                    "${fcm_reject_fam}" == "${fam}" ]]; then
                    printf '%s\n' "${fcm_reject_err}" >&2
                    return 2
                fi
            fi
            return 0
        fi
        if [[ "${fam}" == "-4" && "${op}" == "rule" &&
            "${3:-}" == "del" && "${4:-}" == "pref" &&
            "${5:-}" == "560" ]]; then
            local dc=0
            [[ -f "${fcm_del4}" ]] && dc="$(<"${fcm_del4}")"
            if ((dc < 1)); then
                printf '%d\n' "$((dc + 1))" >"${fcm_del4}"
                return 0
            fi
            return 2
        fi
        if [[ "${fam}" == "-4" && "${op}" == "rule" &&
            "${3:-}" == "show" ]]; then
            [[ -f "${mock_state}/ip_rules_4" ]] &&
                cat "${mock_state}/ip_rules_4"
            return 0
        fi
        if [[ "${fam}" == "-6" && "${op}" == "rule" &&
            "${3:-}" == "show" ]]; then
            [[ -f "${mock_state}/ip_rules_6" ]] &&
                cat "${mock_state}/ip_rules_6"
            return 0
        fi
        return 0
    }
    gcm_fp_clear android_rules
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    _reset_log
    android_rules_install 0 0
    b4="$(<"${fcm_rec4}")"
    b6="$(<"${fcm_rec6}")"
    exp_fcm_v4="rule add iif lo ipproto tcp dport 5228-5230"
    exp_fcm_v4+=" uidrange 10174-10174 lookup 1018 pref 560"
    exp_fcm_v6="rule add iif lo ipproto tcp dport 5228-5230"
    exp_fcm_v6+=" uidrange 10174-10174 lookup 1018 pref 560"
    _assert_eq "2" "$(grep -c '^---$' "${fcm_rec4}")" \
        "v4 installs core rules and pref 560 in two separate batches"
    _assert_eq "2" "$(grep -c '^---$' "${fcm_rec6}")" \
        "v6 installs core rules and pref 560 in two separate batches"
    core_v4="$(awk '/^---$/{exit} {print}' "${fcm_rec4}")"
    fcm_only_v4="$(awk 'f{print} /^---$/{f=1}' "${fcm_rec4}")"
    _assert_not_contains "${core_v4}" "pref 560" \
        "v4 core batch excludes pref 560"
    _assert_contains "${core_v4}" "pref 600" \
        "v4 core batch includes pref 600"
    _assert_contains "${fcm_only_v4}" "${exp_fcm_v4}" \
        "v4 separate batch installs pref 560 FCM bypass rule"
    _assert_contains "${b6}" "${exp_fcm_v6}" \
        "v6 separate batch installs pref 560 FCM bypass rule"

    # Toggle off invalidates fingerprint and omits pref 560 batch
    export ANDROID_FCM_BYPASS=0
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    _reset_log
    android_rules_sync 0 0
    _assert_contains "$(<"${call_log}")" "ip -4 -batch -" \
        "ANDROID_FCM_BYPASS toggle updates android_rules fingerprint"
    _assert_not_contains "$(<"${fcm_rec4}")" "pref 560" \
        "ANDROID_FCM_BYPASS=0 omits v4 pref 560"
    _assert_not_contains "$(<"${fcm_rec6}")" "pref 560" \
        "ANDROID_FCM_BYPASS=0 omits v6 pref 560"

    # UID rotation invalidates fingerprint and updates pref 560
    export ANDROID_FCM_BYPASS=1
    android_rules_sync 0 0
    printf 'com.google.android.gms 10250 0 /data/user/0/gms default\n' \
        >"${fcm_plist}"
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    _reset_log
    android_rules_sync 0 0
    _assert_contains "$(<"${fcm_rec4}")" \
        "uidrange 10250-10250 lookup 1018 pref 560" \
        "GMS UID rotation updates v4 pref 560"
    _assert_contains "$(<"${fcm_rec6}")" \
        "uidrange 10250-10250 lookup 1018 pref 560" \
        "GMS UID rotation updates v6 pref 560"

    # Separate batch + transient vs unsupported error handling:
    # transient netlink errors do NOT poison negative cache and skip writing
    # the android_rules fingerprint so the next sync retries automatically.
    fcm_reject_560=1
    fcm_reject_fam="all"
    fcm_reject_err="RTNETLINK answers: No such device"
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    : >"${fcm_del4}"
    gcm_fp_clear android_rules
    rc=0
    android_rules_install 0 0 || rc=$?
    _assert_eq "0" "${rc}" \
        "android_rules_install returns 0 on transient pref 560 error"
    _assert_eq "0" "$([[ -f "${fcm_mark4}" ]] && echo 1 || echo 0)" \
        "transient pref 560 error does not create v4 unsupported marker"
    _assert_eq "0" "$([[ -f "${fcm_mark6}" ]] && echo 1 || echo 0)" \
        "transient pref 560 error does not create v6 unsupported marker"
    _assert_eq "0" "$([[ -f "${fcm_fp_file}" ]] && echo 1 || echo 0)" \
        "transient pref 560 error skips writing android_rules fingerprint"

    # Once transient error clears, android_rules_sync retries automatically
    # without calling gcm_fp_clear android_rules, installs both families, and
    # caches the fingerprint so a subsequent sync skips refresh.
    fcm_reject_560=0
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    android_rules_sync 0 0
    _assert_contains "$(<"${fcm_rec4}")" "pref 560" \
        "sync retries v4 pref 560 after transient error without fp clear"
    _assert_contains "$(<"${fcm_rec6}")" "pref 560" \
        "sync retries v6 pref 560 after transient error without fp clear"
    _assert_eq "1" "$([[ -f "${fcm_fp_file}" ]] && echo 1 || echo 0)" \
        "sync writes android_rules fingerprint after transient recovery"
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    android_rules_sync 0 0
    _assert_eq "" "$(<"${fcm_rec4}")" \
        "subsequent sync skips v4 refresh once fingerprint is cached"
    _assert_eq "" "$(<"${fcm_rec6}")" \
        "subsequent sync skips v6 refresh once fingerprint is cached"

    # Single-family transient error still attempts the other family, keeps
    # android_rules_install returning 0, and leaves fingerprint unwritten.
    fcm_reject_560=1
    fcm_reject_fam="-4"
    fcm_reject_err="RTNETLINK answers: No such device"
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    : >"${fcm_del4}"
    rc=0
    android_rules_install 0 0 || rc=$?
    _assert_eq "0" "${rc}" \
        "single-family transient error keeps android_rules_install rc=0"
    _assert_contains "$(<"${fcm_rec6}")" "pref 560" \
        "v4 transient error still attempts v6 pref 560"
    _assert_eq "0" "$([[ -f "${fcm_fp_file}" ]] && echo 1 || echo 0)" \
        "single-family transient error skips android_rules fingerprint"
    fcm_reject_560=0
    fcm_reject_fam="all"
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    android_rules_sync 0 0
    _assert_contains "$(<"${fcm_rec4}")" "pref 560" \
        "sync retries v4 pref 560 after single-family transient error"
    _assert_eq "1" "$([[ -f "${fcm_fp_file}" ]] && echo 1 || echo 0)" \
        "sync caches fingerprint once single-family transient error clears"

    # Unsupported kernel/ip error cleans up partial pref 560, writes 0600
    # per-family markers under GCM_RUN_DIR, and caches the fingerprint.
    fcm_reject_560=1
    fcm_reject_fam="all"
    fcm_reject_err="RTNETLINK answers: Invalid argument"
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    : >"${fcm_del4}"
    gcm_fp_clear android_rules
    android_rules_sync 0 0
    core_fb="$(awk '/^---$/{exit} {print}' "${fcm_rec4}")"
    _assert_contains "${core_fb}" "pref 600" \
        "core batch commits pref 600 even when pref 560 is rejected"
    _assert_not_contains "${core_fb}" "pref 560" \
        "core batch never mixes pref 560"
    _assert_eq "1" "$(<"${fcm_del4}")" \
        "partial pref 560 cleanup deletes stray rule on failure"
    _assert_eq "1" "$([[ -f "${fcm_mark4}" ]] && echo 1 || echo 0)" \
        "rejected v4 pref 560 writes unsupported marker"
    _assert_eq "1" "$([[ -f "${fcm_mark6}" ]] && echo 1 || echo 0)" \
        "rejected v6 pref 560 writes unsupported marker"
    _assert_eq "600" "$(_mode_of "${fcm_mark4}")" \
        "v4 unsupported marker has mode 0600"
    _assert_eq "600" "$(_mode_of "${fcm_mark6}")" \
        "v6 unsupported marker has mode 0600"
    _assert_eq "1" "$([[ -f "${fcm_fp_file}" ]] && echo 1 || echo 0)" \
        "permanent unsupported pref 560 still writes android_rules fp"

    # Unsupported markers persist across forked reconcile subshells.
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    gcm_fp_clear android_rules
    (android_rules_sync 0 0)
    _assert_eq "1" "$(grep -c '^---$' "${fcm_rec4}")" \
        "persisted marker prevents v4 pref 560 retry in forked subshell"
    _assert_eq "1" "$(grep -c '^---$' "${fcm_rec6}")" \
        "persisted marker prevents v6 pref 560 retry in forked subshell"
    _assert_not_contains "$(<"${fcm_rec4}")" "pref 560" \
        "cached unsupported v4 pref 560 is skipped in forked subshell"
    _assert_not_contains "$(<"${fcm_rec6}")" "pref 560" \
        "cached unsupported v6 pref 560 is skipped in forked subshell"

    # GCM_DRY_RUN=1 does not remove existing markers during install/teardown.
    GCM_DRY_RUN=1 android_rules_install 0 0
    _assert_eq "1" "$([[ -f "${fcm_mark4}" ]] && echo 1 || echo 0)" \
        "dry-run android_rules_install preserves v4 unsupported marker"
    _assert_eq "1" "$([[ -f "${fcm_mark6}" ]] && echo 1 || echo 0)" \
        "dry-run android_rules_install preserves v6 unsupported marker"
    GCM_DRY_RUN=1 android_rules_teardown 1
    _assert_eq "1" "$([[ -f "${fcm_mark4}" ]] && echo 1 || echo 0)" \
        "dry-run android_rules_teardown preserves v4 unsupported marker"
    _assert_eq "1" "$([[ -f "${fcm_mark6}" ]] && echo 1 || echo 0)" \
        "dry-run android_rules_teardown preserves v6 unsupported marker"

    # android_rules_teardown clears both unsupported markers.
    android_rules_teardown 1
    _assert_eq "0" "$([[ -f "${fcm_mark4}" ]] && echo 1 || echo 0)" \
        "android_rules_teardown removes v4 unsupported marker"
    _assert_eq "0" "$([[ -f "${fcm_mark6}" ]] && echo 1 || echo 0)" \
        "android_rules_teardown removes v6 unsupported marker"

    # GCM_DRY_RUN=1 does not create markers on unsupported pref 560 error.
    GCM_DRY_RUN=1 _anet_apply_fcm_rules -4 \
        "rule add iif lo ipproto tcp dport 5228-5230 lookup 1018 pref 560"$'\n'
    _assert_eq "0" "$([[ -f "${fcm_mark4}" ]] && echo 1 || echo 0)" \
        "dry-run _anet_apply_fcm_rules does not create v4 marker"

    # Snapshot cache actually persists via outvar parameter
    android_net_snapshot_begin
    snap_uid=""
    android_net_resolve_fcm_uid snap_uid
    _assert_eq "10250" "${snap_uid}" "outvar resolves GMS UID"
    _assert_eq "10250" "${_ANET_SNAP_FCM_UID}" \
        "outvar populates snapshot cache in parent shell"
    printf 'com.google.android.gms 10999 0 /data/user/0/gms default\n' \
        >"${fcm_plist}"
    snap_uid=""
    android_net_resolve_fcm_uid snap_uid
    _assert_eq "10250" "${snap_uid}" \
        "snapshot cache avoids re-reading packages.list"
    android_net_snapshot_end
    android_net_resolve_fcm_uid snap_uid
    _assert_eq "10999" "${snap_uid}" \
        "snapshot end invalidates cached GMS UID"

    # Re-create markers, then verify android_rules_install clears & re-probes.
    write_file_atomic "${fcm_mark4}" "0600" $'1\n'
    write_file_atomic "${fcm_mark6}" "0600" $'1\n'
    fcm_reject_560=0
    : >"${fcm_rec4}"
    : >"${fcm_rec6}"
    gcm_fp_clear android_rules
    android_rules_install 0 0
    _assert_eq "0" "$([[ -f "${fcm_mark4}" ]] && echo 1 || echo 0)" \
        "android_rules_install clears v4 unsupported marker"
    _assert_eq "0" "$([[ -f "${fcm_mark6}" ]] && echo 1 || echo 0)" \
        "android_rules_install clears v6 unsupported marker"
    _assert_contains "$(<"${fcm_rec4}")" "pref 560" \
        "android_rules_install re-probes v4 pref 560"
    _assert_contains "$(<"${fcm_rec6}")" "pref 560" \
        "android_rules_install re-probes v6 pref 560"
    unset -f run_ip
    unset GCM_ANDROID_PACKAGES_LIST ANDROID_FCM_BYPASS
)

printf 'All test_android_net.sh tests passed.\n'
