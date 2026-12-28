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

    android_rules_install 1 1
    b4="$(<"${mock_state}/ip_batch_v4")"
    b6="$(<"${mock_state}/ip_batch_v6")"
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

    # _anet_has_netd_default_rules rejects incompatible fwmarks AND non-lookup
    # actions (unreachable, blackhole, prohibit, throw) at 29000/31000.
    for bad_netd in \
        $'31000: from all fwmark 0xc0000/0xcffff lookup wlan0' \
        $'29000: from all fwmark 0xc0000/0xcffff lookup rmnet_data0' \
        $'29000: from all unreachable' \
        $'31000: from all blackhole' \
        $'31000: from all fwmark 0x0/0xffff prohibit' \
        $'29000: from all throw' \
        $'31000: from all lookup dummy0'; do
        if _anet_has_netd_default_rules -4 "${bad_netd}"; then
            die "_anet_has_netd_default_rules accepted '${bad_netd}'"
        fi
    done
    _anet_has_netd_default_rules -4 \
        $'31000: from all fwmark 0x0/0xffff lookup wlan0' ||
        die "_anet_has_netd_default_rules rejected compatible 0x0/0xffff"
    # Mixed non-lookup + valid lookup still returns 0.
    _anet_has_netd_default_rules -4 \
        $'29000: from all unreachable\n31000: from all lookup wlan0' ||
        die "_anet_has_netd_default_rules failed with mixed non-lookup + lookup"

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
    cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0xc03e7/0xcffff lookup ws-inet
EOF
    _reset_log
    android_rules_suspend_catchall
    _assert_contains "$(<"${call_log}")" "ndc network destroy 999" \
        "android_rules_suspend_catchall destroys active VPN netId"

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

printf 'All test_android_net.sh tests passed.\n'
