#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./android_net_test_helpers.sh
source "$(
    dirname "$(realpath "${BASH_SOURCE[0]}")"
)/android_net_test_helpers.sh"

tmp_dir="" mock_state="" cfg_dir="" state_dir="" call_log=""
android_test_init_sandbox

# === 1. Firewall apply, -w --noflush, hooks, boot-lock & wg_recover ===
(
    export GCM_DRY_RUN=0
    export GCM_ANDROID_HAS_NETNS=0
    export WS_P2P_ENABLED=1
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=("203.0.113.0/24")
    export GCM_EXCLUDES_V6=()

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
  "peers": []
}
EOF
    cp -- "${peers_dot}" "${GCM_SYNC_RUN_DIR}/peers.json"
    printf 'P2P_DEVICE_ID=phone-a\nP2P_ASSIGNED_IP=198.19.240.2\n' \
        >"${cfg_dir}/p2p.env"
    printf 'key\n' >"${cfg_dir}/wg_p2p.key"

    cat >"${mock_state}/iptables_input_rules" <<'EOF'
-P INPUT ACCEPT
-A INPUT -j oem_input
-A INPUT -j gcm_input
EOF
    _reset_log
    android_fw_apply_ruleset "100.64.0.2/32" "" "198.19.240.2/32" \
        443 "198.51.100.10"
    r4="$(<"${mock_state}/ipt_restore_v4")"
    r6="$(<"${mock_state}/ipt_restore_v6")"
    calls="$(<"${call_log}")"

    _assert_contains "${calls}" "iptables-restore -w --noflush" \
        "apply uses iptables-restore -w --noflush"
    _assert_contains "${calls}" "ip6tables-restore -w --noflush" \
        "apply uses ip6tables-restore -w --noflush"
    _assert_contains "${calls}" \
        "iptables -w -t filter -D INPUT -j gcm_input" \
        "ensure_hooks removes displaced gcm_input jump"
    _assert_contains "${calls}" \
        "iptables -w -t filter -I INPUT 1 -j gcm_input" \
        "ensure_hooks inserts gcm_input at head"
    _assert_not_contains "${calls}" "iptables -w -t filter -F INPUT" \
        "never flushes built-in INPUT"
    _assert_not_contains "${calls}" "iptables -w -t filter -F OUTPUT" \
        "never flushes built-in OUTPUT"
    _assert_not_contains "${calls}" "iptables -w -t filter -F FORWARD" \
        "never flushes built-in FORWARD"

    _assert_contains "${r4}" "-A gcm_dns_guard -o ws-inet -d 1.1.1.1/32" \
        "DoT v4 upstream permitted"
    _assert_contains "${r4}" \
        "-A gcm_api_ips_p2p -d 198.51.100.10/32 -j ACCEPT" \
        "CONFIG_NET_NS=n populates gcm_api_ips_p2p"
    _assert_contains "${r4}" "-o ws-p2p -m owner --uid-owner 0" \
        "CONFIG_NET_NS=n permits ws-p2p API probe"
    _assert_contains "${r4}" "-A gcm_input -i ws-p2p -s 10.0.0.0/8 -j DROP" \
        "CONFIG_NET_NS=n drops spoofed RFC1918 ingress on ws-p2p"
    _assert_contains "${r4}" "-A gcm_input -i ws-p2p -p udp -m udp -j ACCEPT" \
        "CONFIG_NET_NS=n permits UDP ingress on ws-p2p"
    _assert_not_contains "${r6}" "2606:4700:4700::1111" \
        "has_v6=0 drops v6 DoT upstream"

    # Second identical sync_dns_guard hits fingerprint and skips restore.
    android_fw_sync_dns_guard 0
    _reset_log
    cat >"${mock_state}/iptables_input_rules" <<'EOF'
-P INPUT ACCEPT
-A INPUT -j gcm_input
EOF
    android_fw_sync_dns_guard 0
    _assert_not_contains "$(<"${call_log}")" "iptables-restore" \
        "cached dns_guard fingerprint skips iptables-restore"

    # With p2p_active=0 and peers.json containing DoT, gcm_dns_guard permits
    # loopback and DoT :853.
    rob_rule="-A gcm_dns_guard -o ws-inet -d 10.255.255.0/24"
    rob_rule+=" -p udp -m udp --dport 53 -j ACCEPT"
    rm -f "${cfg_dir}/wg_p2p.key" "${cfg_dir}/p2p.env"
    gcm_fp_clear dns_guard
    android_fw_sync_dns_guard 0
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" \
        "-A gcm_dns_guard -o lo -j ACCEPT" \
        "sync_dns_guard with p2p_active=0 permits loopback Unbound"
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" "1.1.1.1/32" \
        "sync_dns_guard with p2p_active=0 honors peers.json DoT"

    # Empty peers with p2p_active=0 -> loopback + Robert :53 in gcm_dns_guard.
    rm -f "${GCM_SYNC_RUN_DIR}/peers.json"
    gcm_fp_clear dns_guard
    android_fw_sync_dns_guard 0
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" \
        "-A gcm_dns_guard -o lo -j ACCEPT" \
        "empty peers permits loopback Unbound"
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" "${rob_rule}" \
        "empty peers falls back to Robert :53"
    android_fw_apply_ruleset "100.64.0.2/32" "" "" 443 "198.51.100.10"
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" "${rob_rule}" \
        "apply_ruleset with p2p_active=0 and no peers permits Robert :53"
    _assert_not_contains "$(<"${mock_state}/ipt_restore_v4")" "1.1.1.1/32" \
        "apply_ruleset with p2p_active=0 and no peers omits DoT upstream"

    # Check mangle lo RETURN + anti-spoofing rule.
    m_pre="$(_afw_emit_mangle v4 "100.64.0.2/32" "" "198.19.240.2/32" 1)"
    _assert_contains "${m_pre}" "-A gcm_mangle_pre -i lo -j RETURN" \
        "mangle pre exempts lo"
    exp_m="-A gcm_mangle_pre ! -i ws-inet -d 100.64.0.2/32"
    exp_m+=" ! -s 100.64.0.2/32 -j DROP"
    _assert_contains "${m_pre}" "${exp_m}" "mangle pre drops spoofed ingress"

    # temp_allow_boot_dns opens :53 and :853 for uid 0 via *-restore.
    _reset_log
    rm -f "${mock_state}/ipt_restore_v4" "${mock_state}/ipt_restore_v6"
    android_fw_temp_allow_boot_dns
    calls="$(<"${call_log}")"
    rest4="$(<"${mock_state}/ipt_restore_v4")"
    rest6="$(<"${mock_state}/ipt_restore_v6")"
    _assert_not_contains "${calls}" "-F gcm_dns_guard" \
        "temp_allow_boot_dns updates atomically without -F gcm_dns_guard"
    for r_body in "${rest4}" "${rest6}"; do
        _assert_contains "${r_body}" "--dport 53 -j ACCEPT" \
            "temp_allow_boot_dns allows :53"
        _assert_contains "${r_body}" "--dport 853 -j ACCEPT" \
            "temp_allow_boot_dns allows :853"
        _assert_contains "${r_body}" "-p tcp -m tcp --dport 53 -j DROP" \
            "temp_allow_boot_dns drops non-root tcp :53"
        _assert_contains "${r_body}" "-p udp -m udp --dport 53 -j DROP" \
            "temp_allow_boot_dns drops non-root udp :53"
        _assert_contains "${r_body}" "-p tcp -m tcp --dport 853 -j DROP" \
            "temp_allow_boot_dns drops non-root tcp :853"
        _assert_contains "${r_body}" "-p udp -m udp --dport 853 -j DROP" \
            "temp_allow_boot_dns drops non-root udp :853"
    done

    # wg_recover re-arms boot killswitch via boot_killswitch=1 on Android.
    # shellcheck source=../lib/wg_recover.sh
    source "${REPO_ROOT}/lib/wg_recover.sh"
    boot_arm_log="${tmp_dir}/boot_arm.log"
    printf '1\n' >"${cfg_dir}/boot_killswitch"
    (
        gcm_init_traps
        fw_apply_boot_lock() { printf 'armed\n' >>"${boot_arm_log}"; }
        teardown_system_impl() { return 0; }
        rules_install() { return 0; }
        fw_apply_ruleset() { return 0; }
        fw_flush_api_ips() { return 0; }
        dns_apply() { return 0; }
        dns_revert() { return 0; }
        rules_suspend_catchall() { return 0; }
        api_host_and_port() { printf 'api.windscribe.com|443\n'; }
        # shellcheck disable=SC2034
        declare -a rec_api=()
        recover_begin rec_api "${state_dir}"
        exit 1
    ) 2>/dev/null || true
    _assert_eq "armed" "$(<"${boot_arm_log}")" \
        "wg_recover re-arms boot_killswitch=1 on Android"
)

# === 2. Table-scoped save/awk, TCPMSS & lock guard, teardown, partial fail ===
(
    export GCM_DRY_RUN=0
    export GCM_ANDROID_HAS_NETNS=0
    export WS_P2P_ENABLED=1
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=()
    export GCM_EXCLUDES_V6=()

    # Table-scoped iptables-save -t mangle / -t filter and awk fast path
    cat >"${mock_state}/ipt_save_v4" <<'EOF'
*nat
:POSTROUTING ACCEPT [0:0]
COMMIT
*mangle
:gcm_mangle_pre - [0:0]
:gcm_mangle_fwd - [0:0]
-A PREROUTING -j gcm_mangle_pre
-A FORWARD -j gcm_mangle_fwd
COMMIT
*filter
:gcm_input - [0:0]
:gcm_output - [0:0]
:gcm_forward - [0:0]
:gcm_dns_guard - [0:0]
-A INPUT -j gcm_input
-A OUTPUT -j gcm_output
-A FORWARD -j gcm_forward
COMMIT
EOF
    cp -- "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    : >"${mock_state}/log_ipt_save"
    : >"${mock_state}/ipt_save.log"
    _reset_log
    android_fw_ensure_hooks
    _assert_eq "" "$(<"${call_log}")" \
        "ensure_hooks fast path avoids per-hook iptables calls"
    save_log="$(<"${mock_state}/ipt_save.log")"
    _assert_contains "${save_log}" "iptables-save -t mangle" \
        "ensure_hooks scopes iptables-save to -t mangle"
    _assert_contains "${save_log}" "iptables-save -t filter" \
        "ensure_hooks scopes iptables-save to -t filter"
    _assert_not_contains "${save_log}" "-t nat" \
        "ensure_hooks does not request nat table"

    # Wrapper ignoring -t (returning all tables on each call) must not
    # double-count jumps thanks to duplicate-table skipping in awk.
    : >"${mock_state}/ipt_save_ignore_t"
    _reset_log
    android_fw_ensure_hooks
    _assert_eq "" "$(<"${call_log}")" \
        "duplicate table blocks in save dump do not double-count jumps"
    rm -f "${mock_state}/ipt_save_ignore_t"

    # Wrapper rejecting -t falls back to unfiltered save.
    : >"${mock_state}/ipt_save_t_fail"
    _reset_log
    android_fw_ensure_hooks
    _assert_eq "" "$(<"${call_log}")" \
        "-t failure falls back to unfiltered save cleanly"
    rm -f "${mock_state}/ipt_save_t_fail" "${mock_state}/log_ipt_save" \
        "${mock_state}/ipt_save.log"

    # Displaced hook and duplicate jump are repaired via _afw_ensure_hook_head.
    rm -f "${mock_state}/iptables_input_rules" \
        "${mock_state}/ip6tables_input_rules"
    cat >"${mock_state}/ipt_save_v4" <<'EOF'
*filter
:gcm_input - [0:0]
:gcm_output - [0:0]
-A INPUT -j oem_input
-A INPUT -j gcm_input
-A OUTPUT -j gcm_output
-A OUTPUT -j gcm_output
COMMIT
EOF
    cp -- "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    _reset_log
    android_fw_ensure_hooks
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" \
        "iptables -w -t filter -I INPUT 1 -j gcm_input" \
        "displaced hook repaired via awk fast path"
    _assert_contains "${calls}" \
        "iptables -w -t filter -I OUTPUT 1 -j gcm_output" \
        "duplicate jump repaired via awk fast path"

    # Idempotent android_fw_temp_allow_boot_dns (save path + -C fallback path)
    cat >"${mock_state}/ipt_save_v4" <<'EOF'
*filter
:gcm_dns_guard - [0:0]
:gcm_output - [0:0]
-A gcm_output -m owner --uid-owner 0 -p udp -m udp --dport 53 -j ACCEPT
-A gcm_output -m owner --uid-owner 0 -p tcp -m tcp --dport 53 -j ACCEPT
-A gcm_output -m owner --uid-owner 0 -p tcp -m tcp --dport 853 -j ACCEPT
-A gcm_output -j DROP
COMMIT
EOF
    cp -- "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    _reset_log
    android_fw_temp_allow_boot_dns
    r4="$(<"${mock_state}/ipt_restore_v4")"
    _assert_not_contains "${r4}" "-I gcm_output 1" \
        "temp_allow_boot_dns skips already-present gcm_output rules (save)"
    _assert_not_contains "${r4}" ":gcm_output" \
        "temp_allow_boot_dns never flushes gcm_output"

    # Fallback (-C) idempotency when *-save is empty
    rm -f "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    cat >"${mock_state}/iptables_output_rules" <<'EOF'
-A gcm_output -m owner --uid-owner 0 -p udp -m udp --dport 53 -j ACCEPT
-A gcm_output -m owner --uid-owner 0 -p tcp -m tcp --dport 53 -j ACCEPT
-A gcm_output -m owner --uid-owner 0 -p tcp -m tcp --dport 853 -j ACCEPT
EOF
    cp -- "${mock_state}/iptables_output_rules" \
        "${mock_state}/ip6tables_output_rules"
    android_fw_temp_allow_boot_dns
    _assert_not_contains "$(<"${mock_state}/ipt_restore_v4")" \
        "-I gcm_output 1" \
        "temp_allow_boot_dns skips already-present gcm_output rules (-C)"
    rm -f "${mock_state}/iptables_output_rules" \
        "${mock_state}/ip6tables_output_rules"

    # Teardown fast path, restore-failure fallback, and empty-save fallback
    cat >"${mock_state}/ipt_save_v4" <<'EOF'
*mangle
:gcm_mangle_pre - [0:0]
:gcm_mangle_fwd - [0:0]
-A PREROUTING -j gcm_mangle_pre
-A FORWARD -j gcm_mangle_fwd
COMMIT
*filter
:gcm_input - [0:0]
:gcm_output - [0:0]
:gcm_forward - [0:0]
:gcm_dns_guard - [0:0]
-A INPUT -j gcm_input
-A OUTPUT -j gcm_output
-A FORWARD -j gcm_forward
COMMIT
EOF
    cp -- "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -D INPUT -j gcm_input" \
        "teardown fast path removes hook jump"
    _assert_contains "${calls}" "iptables-restore -w --noflush" \
        "teardown fast path batch-deletes chains via -w --noflush"
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" "-X gcm_dns_guard" \
        "teardown fast path emits -X gcm_dns_guard"

    # Batch restore failure in teardown triggers per-chain -F/-X fallback
    : >"${mock_state}/teardown_restore_fail"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_dns_guard" \
        "teardown restore failure falls back to per-chain -F"
    _assert_contains "${calls}" "iptables -w -t filter -X gcm_dns_guard" \
        "teardown restore failure falls back to per-chain -X"
    rm -f "${mock_state}/teardown_restore_fail"

    # Empty *-save falls back to per-chain -F / -X
    rm -f "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_dns_guard" \
        "teardown empty-save fallback flushes gcm_dns_guard"
    _assert_contains "${calls}" "iptables -w -t filter -X gcm_dns_guard" \
        "teardown empty-save fallback deletes gcm_dns_guard"

    # Partial table failure (-t filter fails after -t mangle succeeds) plus
    # unfiltered fallback failure must trigger safe per-chain/per-hook fallback.
    cat >"${mock_state}/ipt_save_v4" <<'EOF'
*mangle
:gcm_mangle_pre - [0:0]
:gcm_mangle_fwd - [0:0]
-A PREROUTING -j gcm_mangle_pre
-A FORWARD -j gcm_mangle_fwd
COMMIT
*filter
:gcm_input - [0:0]
:gcm_output - [0:0]
:gcm_forward - [0:0]
:gcm_dns_guard - [0:0]
-A INPUT -j gcm_input
-A OUTPUT -j gcm_output
-A FORWARD -j gcm_forward
COMMIT
EOF
    cp -- "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    : >"${mock_state}/ipt_save_fail_tbl_filter"
    : >"${mock_state}/ipt_save_unfiltered_fail"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_dns_guard" \
        "partial table + fallback failure triggers teardown filter -F fallback"
    _assert_contains "${calls}" "iptables -w -t filter -X gcm_dns_guard" \
        "partial table + fallback failure triggers teardown filter -X fallback"
    _reset_log
    android_fw_ensure_hooks
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -L gcm_input -n" \
        "partial table + fallback failure triggers ensure_hooks -L fallback"
    rm -f "${mock_state}/ipt_save_fail_tbl_filter" \
        "${mock_state}/ipt_save_unfiltered_fail"

    # Truncated *mangle emitted before -t mangle fails must be discarded so
    # unfiltered fallback parses both *mangle and *filter cleanly on fast path.
    cat >"${mock_state}/ipt_save_partial_mangle" <<'EOF'
*mangle
:gcm_mangle_pre - [0:0]
EOF
    : >"${mock_state}/ipt_save_fail_tbl_mangle"
    _reset_log
    android_fw_ensure_hooks
    _assert_eq "" "$(<"${call_log}")" \
        "truncated *mangle before fallback still uses ensure_hooks fast path"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" \
        "iptables -w -t mangle -D PREROUTING -j gcm_mangle_pre" \
        "truncated *mangle before fallback removes mangle hook on fast path"
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" \
        "-X gcm_mangle_pre" \
        "truncated *mangle before fallback deletes mangle chains on fast path"
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" \
        "-X gcm_dns_guard" \
        "truncated *mangle before fallback deletes filter chains on fast path"
    rm -f "${mock_state}/ipt_save_partial_mangle" \
        "${mock_state}/ipt_save_fail_tbl_mangle"

    # Comment-only exit-4 output must fail the probe and trigger fallbacks.
    printf '4\n' >"${mock_state}/ipt_save_fail_all"
    printf '# Generated by iptables-save\n' \
        >"${mock_state}/ipt_save_fail_output"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_dns_guard" \
        "comment-only exit-4 triggers teardown fallback"
    _reset_log
    android_fw_temp_allow_boot_dns
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -L gcm_dns_guard -n" \
        "comment-only exit-4 triggers temp_allow_boot_dns fallback"
    rm -f "${mock_state}/ipt_save_fail_all" "${mock_state}/ipt_save_fail_output"

    # Truncated table dumps without COMMIT must fail the probe and fall back.
    cat >"${mock_state}/ipt_save_v4" <<'EOF'
*filter
:gcm_input - [0:0]
:gcm_output - [0:0]
:gcm_dns_guard - [0:0]
-A INPUT -j gcm_input
EOF
    cp -- "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    _reset_log
    android_fw_ensure_hooks
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -L gcm_input -n" \
        "truncated dump without COMMIT triggers ensure_hooks fallback"
    _reset_log
    android_fw_temp_allow_boot_dns
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -L gcm_output -n" \
        "truncated dump without COMMIT triggers temp_allow_boot_dns fallback"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_dns_guard" \
        "truncated dump without COMMIT triggers teardown fallback"
    rm -f "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"

    # tcpmss_fail triggers warning + fallback without TCPMSS; xtables lock
    # contention fails immediately without falling back to with_tcpmss=0.
    : >"${mock_state}/tcpmss_fail"
    _reset_log
    android_fw_sync_wg_raw_pre "100.64.0.2/32" "" "198.19.240.2/32" 1 \
        2>/dev/null
    _assert_not_contains "$(<"${mock_state}/ipt_restore_v4")" "TCPMSS" \
        "tcpmss_fail retries mangle restore without TCPMSS"
    # Second identical sync_wg_raw_pre hits wg_raw_pre fingerprint cache.
    _reset_log
    android_fw_sync_wg_raw_pre "100.64.0.2/32" "" "198.19.240.2/32" 1
    _assert_not_contains "$(<"${call_log}")" "iptables-restore" \
        "cached wg_raw_pre fingerprint skips restore"
    rm -f "${mock_state}/tcpmss_fail"

    gcm_fp_clear wg_raw_pre
    : >"${mock_state}/xtables_lock_fail"
    _reset_log
    if android_fw_sync_wg_raw_pre "100.64.0.2/32" "" "" 1 2>/dev/null; then
        die "sync_wg_raw_pre should fail on xtables lock contention"
    fi
    _assert_eq "1" "$(grep -c '^iptables-restore ' "${call_log}")" \
        "xtables lock error does not retry mangle restore without TCPMSS"
    rm -f "${mock_state}/xtables_lock_fail"

    # Partial IPv6 restore failures clear affected fingerprints in all 4 funcs
    fp_dg="$(gcm_fp_path dns_guard)"
    fp_wg="$(gcm_fp_path wg_raw_pre)"
    gcm_fp_write dns_guard "stale-dg"
    gcm_fp_write wg_raw_pre "stale-wg"
    : >"${mock_state}/ipt_restore_v6_fail"
    if android_fw_apply_ruleset "100.64.0.2/32" "" "" 443 \
        "198.51.100.10" 2>/dev/null; then
        die "apply_ruleset should fail on ip6tables-restore failure"
    fi
    [[ ! -e "${fp_dg}" && ! -e "${fp_wg}" ]] ||
        die "apply_ruleset left stale dns_guard or wg_raw_pre on v6 failure"

    gcm_fp_write dns_guard "stale-dg"
    if android_fw_sync_dns_guard 0 1 2>/dev/null; then
        die "sync_dns_guard should fail on ip6tables-restore failure"
    fi
    [[ ! -e "${fp_dg}" ]] ||
        die "sync_dns_guard left stale dns_guard on v6 failure"

    gcm_fp_write wg_raw_pre "stale-wg"
    if android_fw_sync_wg_raw_pre "100.64.0.3/32" "" "" 1 2>/dev/null; then
        die "sync_wg_raw_pre should fail on ip6tables-restore failure"
    fi
    [[ ! -e "${fp_wg}" ]] ||
        die "sync_wg_raw_pre left stale wg_raw_pre on v6 failure"

    gcm_fp_write dns_guard "stale-dg"
    if android_fw_temp_allow_boot_dns 2>/dev/null; then
        die "temp_allow_boot_dns should fail on ip6tables-restore failure"
    fi
    [[ ! -e "${fp_dg}" ]] ||
        die "temp_allow_boot_dns left stale dns_guard on v6 failure"
    rm -f "${mock_state}/ipt_restore_v6_fail"

    # android_fw_flush_api_ips and android_fw_sync_api_ips_p2p
    _reset_log
    android_fw_flush_api_ips
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_api_ips" \
        "flush_api_ips flushes gcm_api_ips"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_api_ips_p2p" \
        "flush_api_ips flushes gcm_api_ips_p2p"

    _reset_log
    android_fw_sync_api_ips_p2p "198.51.100.20" "bad-ip" "203.0.113.5"
    r4="$(<"${mock_state}/ipt_restore_v4")"
    _assert_contains "${r4}" \
        "-A gcm_api_ips_p2p -d 198.51.100.20/32 -j ACCEPT" \
        "sync_api_ips_p2p emits valid IPv4 #1"
    _assert_contains "${r4}" "-A gcm_api_ips_p2p -d 203.0.113.5/32 -j ACCEPT" \
        "sync_api_ips_p2p emits valid IPv4 #2"
    _assert_not_contains "${r4}" "bad-ip" \
        "sync_api_ips_p2p skips invalid IPv4 tokens"
)

# === 3. Verified IMS/EIMS chains (gcm_ims_in/out) & android_fw_sync_ims ===
(
    export GCM_DRY_RUN=0
    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=()
    export GCM_EXCLUDES_V6=()

    cat >"${GCM_ANDROID_RT_TABLES}" <<'EOF'
1009 rmnet6
1018 wlan0
EOF
    cat >"${mock_state}/ip_rules_4" <<'EOF'
16000: from all fwmark 0xd00f0/0xdffff iif lo lookup rmnet6
16000: from all fwmark 0x100f9/0x1ffff iif lo lookup wlan0
17000: from all fwmark 0xc0000/0xc0000 iif lo oif wlan0 lookup wlan0
31000: from all fwmark 0x0/0xffff iif lo lookup wlan0
EOF
    cat >"${mock_state}/ip_rules_6" <<'EOF'
16000: from all fwmark 0xd00f0/0xdffff iif lo lookup 1009
16000: from all fwmark 0x100f9/0x1ffff iif lo lookup 1018
17000: from all fwmark 0xc0000/0xc0000 iif lo oif wlan0 lookup 1018
31000: from all fwmark 0x0/0xffff iif lo lookup 1018
EOF
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{240} lp{{InterfaceName: rmnet6}}'
        printf ' nc{[ Transports: CELLULAR Capabilities:'
        printf ' IMS&NOT_METERED&TRUSTED&NOT_VPN&VALIDATED&MMTEL ]}}\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'ni{[extra: "InterfaceName: rmnet6"]} '
        printf 'lp{{InterfaceName: wlan0 Domains: '
        printf 'Capabilities:NOT_VPN&IMS Transports:CELLULAR}} '
        printf 'nc{[ Transports: WIFI Capabilities:'
        printf ' INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]}}\n'
    } >"${mock_state}/dumpsys_conn"

    _reset_log
    android_fw_apply_ruleset "100.64.0.2/32" "" "" 443 "198.51.100.10"
    r4="$(<"${mock_state}/ipt_restore_v4")"
    r6="$(<"${mock_state}/ipt_restore_v6")"
    for body in "${r4}" "${r6}"; do
        _assert_not_contains "${body}" "-A gcm_ims_in -i wlan0 -j ACCEPT" \
            "gcm_ims_in rejects spoofed Wi-Fi wlan0"
        _assert_not_contains "${body}" "-A gcm_ims_out -o wlan0 " \
            "gcm_ims_out rejects spoofed Wi-Fi wlan0"
        _assert_contains "${body}" "-A gcm_input -j gcm_ims_in" \
            "gcm_input jumps to gcm_ims_in"
        _assert_contains "${body}" "-A gcm_output -j gcm_ims_out" \
            "gcm_output jumps to gcm_ims_out"
        _assert_contains "${body}" "-A gcm_ims_in -i rmnet6 -j ACCEPT" \
            "gcm_ims_in allows verified IMS ingress"
        ims_mk="-A gcm_ims_out -o rmnet6 -m mark --mark 0xc0000/0xc0000"
        ims_mk+=" -j ACCEPT"
        _assert_contains "${body}" "${ims_mk}" \
            "gcm_ims_out allows PERMISSION_SYSTEM marked IMS egress"
        _assert_contains "${body}" \
            "-A gcm_ims_out -o rmnet6 -m owner --uid-owner 0 -j ACCEPT" \
            "gcm_ims_out allows root IMS egress"
        ims_ct="-A gcm_ims_out -o rmnet6 -m conntrack"
        ims_ct+=" --ctstate ESTABLISHED,RELATED -j ACCEPT"
        _assert_contains "${body}" "${ims_ct}" \
            "gcm_ims_out allows established IMS replies"
        ims_ln="$(
            grep -n '^-A gcm_output -j gcm_ims_out$' <<<"${body}" |
                head -n 1 | cut -d: -f1
        )"
        dns_ln="$(
            grep -n '^-A gcm_output -j gcm_dns_guard$' <<<"${body}" |
                head -n 1 | cut -d: -f1
        )"
        [[ -n "${ims_ln}" && -n "${dns_ln}" && "${ims_ln}" -lt "${dns_ln}" ]] ||
            die "gcm_ims_out must precede gcm_dns_guard in gcm_output"
    done

    # android_fw_sync_ims caches fingerprint and updates on IMS disappearance
    fp_ims="$(gcm_fp_path ims_fw)"
    _reset_log
    android_fw_sync_ims 1
    [[ -f "${fp_ims}" ]] || die "android_fw_sync_ims did not write fp_ims_fw"
    _assert_contains "$(<"${call_log}")" "iptables-restore -w --noflush" \
        "cold android_fw_sync_ims restores gcm_ims_* chains"

    _reset_log
    android_fw_sync_ims 1
    _assert_not_contains "$(<"${call_log}")" "iptables-restore" \
        "unchanged android_fw_sync_ims skips restore via fingerprint"

    printf 'Active default network: 249\n' >"${mock_state}/dumpsys_conn"
    _reset_log
    android_fw_sync_ims 1
    _assert_not_contains "$(<"${mock_state}/ipt_restore_v4")" "rmnet6" \
        "IMS disappearance clears gcm_ims_* chains in v4"
    _assert_not_contains "$(<"${mock_state}/ipt_restore_v6")" "rmnet6" \
        "IMS disappearance clears gcm_ims_* chains in v6"

    # Partial IPv6 restore failure clears fp_ims_fw
    gcm_fp_write ims_fw "stale-ims"
    : >"${mock_state}/ipt_restore_v6_fail"
    if android_fw_sync_ims 1 2>/dev/null; then
        die "android_fw_sync_ims should fail on ip6tables-restore failure"
    fi
    [[ ! -e "${fp_ims}" ]] ||
        die "android_fw_sync_ims left stale fp_ims_fw on v6 failure"
    rm -f "${mock_state}/ipt_restore_v6_fail"

    # android_fw_teardown removes gcm_ims_in/out and clears fp_ims_fw
    gcm_fp_write ims_fw "stale-ims"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -X gcm_ims_in" \
        "teardown deletes gcm_ims_in"
    _assert_contains "${calls}" "iptables -w -t filter -X gcm_ims_out" \
        "teardown deletes gcm_ims_out"
    [[ ! -e "${fp_ims}" ]] || die "teardown left fp_ims_fw behind"
    rm -f "${mock_state}/dumpsys_conn"
)

# === 4. Isolated android_fw_rules.sh, parameterized awk & shared helpers ===
(
    # 4a. Isolated sourcing of lib/android_fw_rules.sh without android_fw.sh,
    # android_net*.sh, or unbound_dns.sh.
    iso_out="$(
        env -u GCM_LIB_DIR GCM_PLATFORM=android bash \
            "${REPO_ROOT}/tests/helpers/check_module_isolation.sh" \
            android_fw_rules "${REPO_ROOT}"
    )"
    exp_dg="-A gcm_dns_guard -m owner --uid-owner 0"
    exp_dg+=" -p udp -m udp --dport 53 -j ACCEPT"
    _assert_contains "${iso_out}" "${exp_dg}" \
        "isolated android_fw_rules.sh emits boot-DNS udp:53 guard rule"
    _assert_contains "${iso_out}" \
        "-A gcm_dns_guard -p udp -m udp --dport 853 -j DROP" \
        "isolated android_fw_rules.sh emits shared DNS-guard drop rules"
    exp_out="-I gcm_output 1 -m owner --uid-owner 0"
    exp_out+=" -p tcp -m tcp --dport 853 -j ACCEPT"
    _assert_contains "${iso_out}" "${exp_out}" \
        "isolated android_fw_rules.sh emits boot-DNS output rule"

    # 4b. Parameterized _afw_awk_parse_save boot-DNS matching (default + custom)
    sample_save="$(
        cat <<'EOF'
*filter
:gcm_output - [0:0]
-A gcm_output -m owner --uid-owner 0 -p udp -m udp --dport 53 -j ACCEPT
-A gcm_output -m owner --uid-owner 0 -p udp -m udp --dport 853 -j ACCEPT
-A gcm_output -o eth0 -m owner --uid-owner 0 -p tcp --dport 53 -j ACCEPT
-A gcm_output ! -o lo -m owner --uid-owner 0 -p tcp --dport 853 -j ACCEPT
COMMIT
EOF
    )"
    parsed_def="$(_afw_awk_parse_save "filter" <<<"${sample_save}")"
    _assert_contains "${parsed_def}" $'BD\tudp:53' \
        "default boot-DNS parse matches udp:53"
    _assert_not_contains "${parsed_def}" $'BD\tudp:853' \
        "default boot-DNS parse ignores non-default udp:853"
    _assert_not_contains "${parsed_def}" $'BD\ttcp:53' \
        "boot-DNS parse rejects rule with -o flag"
    _assert_not_contains "${parsed_def}" $'BD\ttcp:853' \
        "boot-DNS parse rejects negated rule with !"

    parsed_custom="$(
        _afw_awk_parse_save "filter" "udp:853" <<<"${sample_save}"
    )"
    _assert_contains "${parsed_custom}" $'BD\tudp:853' \
        "custom boot-DNS tuple parameter matches udp:853"
    _assert_not_contains "${parsed_custom}" $'BD\tudp:53' \
        "custom boot-DNS tuple parameter excludes unlisted udp:53"

    # 4c. Exact -I gcm_output 1 insertion order (tcp:853, tcp:53, udp:53)
    export GCM_DRY_RUN=0
    cat >"${mock_state}/ipt_save_v4" <<'EOF'
*filter
:gcm_dns_guard - [0:0]
:gcm_output - [0:0]
-A gcm_output -j DROP
COMMIT
EOF
    cp -- "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    android_fw_temp_allow_boot_dns
    order_v4="$(
        grep '^-I gcm_output 1 ' "${mock_state}/ipt_restore_v4" |
            sed -nE 's/.*-p ([a-z]+).*--dport ([0-9]+).*/\1:\2/p' |
            tr '\n' ','
    )"
    _assert_eq "tcp:853,tcp:53,udp:53," "${order_v4}" \
        "temp_allow_boot_dns preserves exact -I gcm_output 1 insertion order"
    rm -f "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"

    # 4d. Shared _afw_delete_hook_jumps helper loops until -D fails
    del_count=0
    _afw_ipt() {
        if [[ "${4:-} ${5:-} ${6:-} ${7:-}" == "-D INPUT -j gcm_input" ]]; then
            del_count=$((del_count + 1))
            ((del_count <= 3))
            return
        fi
        return 1
    }
    _afw_delete_hook_jumps iptables filter INPUT gcm_input
    _assert_eq "4" "${del_count}" \
        "_afw_delete_hook_jumps deletes duplicate jumps until -D fails"

    # 4e. Shared _afw_sync_fingerprinted helper (dry-run, chain, hit, miss, err)
    sync_calls=0
    hook_calls=0
    _afw_ipt() { return 0; }
    android_fw_ensure_hooks() {
        hook_calls=$((hook_calls + 1))
        return 0
    }
    _test_sync_ok() {
        sync_calls=$((sync_calls + 1))
        return 0
    }
    _test_sync_fail() {
        sync_calls=$((sync_calls + 1))
        return 1
    }
    gcm_fp_clear test_sync
    GCM_DRY_RUN=1 _afw_sync_fingerprinted test_sync filter gcm_input 0 \
        "fp-1" _test_sync_ok
    _assert_eq "0" "${sync_calls}" \
        "_afw_sync_fingerprinted skips apply in dry-run"
    _afw_sync_fingerprinted test_sync filter gcm_input 0 "fp-1" _test_sync_ok
    _assert_eq "1" "${sync_calls}" \
        "_afw_sync_fingerprinted applies on cold fingerprint"
    _assert_eq "1" "${hook_calls}" \
        "_afw_sync_fingerprinted ensures hooks when skip_hooks=0"
    _afw_sync_fingerprinted test_sync filter gcm_input 1 "fp-1" _test_sync_ok
    _assert_eq "1" "${sync_calls}" \
        "_afw_sync_fingerprinted skips apply on fingerprint hit"
    _assert_eq "1" "${hook_calls}" \
        "_afw_sync_fingerprinted skips hooks when skip_hooks=1"
    if _afw_sync_fingerprinted test_sync filter gcm_input 1 "fp-2" \
        _test_sync_fail; then
        die "_afw_sync_fingerprinted should propagate apply failure"
    fi
    [[ ! -e "$(gcm_fp_path test_sync)" ]] ||
        die "_afw_sync_fingerprinted left stale fp on apply failure"
)

# ANDROID_FCM_BYPASS: strict UID + TCP 5228:5230 bypass & fail-closed behavior.
(
    fcm_dir="${tmp_dir}/fcm_bypass"
    pm_bin="${fcm_dir}/bin"
    pm_log="${fcm_dir}/pm.log"
    mkdir -p "${pm_bin}"

    cat >"${pm_bin}/pm" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'pm %s\n' "\$*" >>"${pm_log}"
if [[ -f "${fcm_dir}/pm_no_user0" && "\$*" == *"--user 0"* ]]; then
    exit 0
fi
if [[ -f "${fcm_dir}/pm_uid" ]]; then
    printf 'package:com.google.android.gms uid:%s\n' "\$(<"${fcm_dir}/pm_uid")"
else
    printf 'package:com.google.android.gms uid:10199\n'
fi
EOF
    chmod +x "${pm_bin}/pm"

    plist="${fcm_dir}/packages.list"
    cat >"${plist}" <<'EOF'
com.android.systemui 1000 0 /data/user/0/com.android.systemui default
com.google.android.gms 10142 0 /data/user/0/com.google.android.gms default
EOF

    : >"${pm_log}"
    uid="$(ANDROID_FCM_BYPASS=1 GCM_ANDROID_PACKAGES_LIST="${plist}" \
        PATH="${pm_bin}:${PATH}" android_fw_resolve_fcm_uid)"
    _assert_eq "10142" "${uid}" \
        "android_fw_resolve_fcm_uid resolves com.google.android.gms UID"
    _assert_eq "0" "$(wc -l <"${pm_log}" | tr -d ' ')" \
        "authoritative packages.list hit does not invoke pm"

    uid_off="$(ANDROID_FCM_BYPASS=0 GCM_ANDROID_PACKAGES_LIST="${plist}" \
        PATH="${pm_bin}:${PATH}" android_fw_resolve_fcm_uid)"
    _assert_eq "" "${uid_off}" \
        "ANDROID_FCM_BYPASS=0 disables FCM UID resolution"

    # Pure-bash fallback when awk is absent from PATH.
    uid_bash="$(ANDROID_FCM_BYPASS=1 GCM_ANDROID_PACKAGES_LIST="${plist}" \
        PATH="/nonexistent" android_fw_resolve_fcm_uid)"
    _assert_eq "10142" "${uid_bash}" \
        "pure-bash fallback resolves com.google.android.gms without awk"

    # Authoritative non-empty packages.list omitting GMS skips pm fallback.
    other_plist="${fcm_dir}/other_packages.list"
    printf 'com.example.app 10200 0 /data/user/0/com.example.app default\n' \
        >"${other_plist}"
    : >"${pm_log}"
    uid_omit="$(ANDROID_FCM_BYPASS=1 \
        GCM_ANDROID_PACKAGES_LIST="${other_plist}" \
        PATH="${pm_bin}:${PATH}" android_fw_resolve_fcm_uid)"
    _assert_eq "" "${uid_omit}" \
        "authoritative packages.list omitting GMS returns empty UID"
    _assert_eq "0" "$(wc -l <"${pm_log}" | tr -d ' ')" \
        "authoritative packages.list omitting GMS invokes pm 0 times"

    uid_missing="$(ANDROID_FCM_BYPASS=1 \
        GCM_ANDROID_PACKAGES_LIST="${other_plist}" \
        PATH="/nonexistent" android_fw_resolve_fcm_uid)"
    _assert_eq "" "${uid_missing}" \
        "missing com.google.android.gms fails closed without awk"

    # Missing packages.list invokes pm fallback (--user 0, then plain -U).
    : >"${pm_log}"
    uid_pm_miss="$(ANDROID_FCM_BYPASS=1 \
        GCM_ANDROID_PACKAGES_LIST="${fcm_dir}/nonexistent.list" \
        PATH="${pm_bin}:${PATH}" android_fw_resolve_fcm_uid)"
    _assert_eq "10199" "${uid_pm_miss}" \
        "missing packages.list falls back to pm list packages -U --user 0"
    _assert_eq "1" "$(wc -l <"${pm_log}" | tr -d ' ')" \
        "missing packages.list stops after --user 0 pm match"

    : >"${pm_log}"
    : >"${fcm_dir}/pm_no_user0"
    uid_pm_plain="$(ANDROID_FCM_BYPASS=1 \
        GCM_ANDROID_PACKAGES_LIST="${fcm_dir}/nonexistent.list" \
        PATH="${pm_bin}:${PATH}" android_fw_resolve_fcm_uid)"
    _assert_eq "10199" "${uid_pm_plain}" \
        "pm fallback retries plain pm list packages -U when --user 0 is empty"
    _assert_eq "2" "$(wc -l <"${pm_log}" | tr -d ' ')" \
        "pm fallback logs both --user 0 and plain -U calls"
    rm -f "${fcm_dir}/pm_no_user0"

    # 0-byte packages.list invokes pm fallback.
    zero_plist="${fcm_dir}/zero_packages.list"
    : >"${zero_plist}"
    : >"${pm_log}"
    uid_pm_zero="$(ANDROID_FCM_BYPASS=1 \
        GCM_ANDROID_PACKAGES_LIST="${zero_plist}" \
        PATH="${pm_bin}:${PATH}" android_fw_resolve_fcm_uid)"
    _assert_eq "10199" "${uid_pm_zero}" \
        "0-byte packages.list invokes pm fallback"
    _assert_eq "1" "$(wc -l <"${pm_log}" | tr -d ' ')" \
        "0-byte packages.list invokes pm once on --user 0 match"

    # UID < 10000 (FIRST_APPLICATION_UID) must be rejected (fail closed).
    low_plist="${fcm_dir}/low_uid_packages.list"
    printf 'com.google.android.gms 1000 0 /data/user/0/gms default\n' \
        >"${low_plist}"
    uid_low="$(ANDROID_FCM_BYPASS=1 \
        GCM_ANDROID_PACKAGES_LIST="${low_plist}" \
        PATH="${pm_bin}:${PATH}" android_fw_resolve_fcm_uid)"
    _assert_eq "" "${uid_low}" \
        "android_fw_resolve_fcm_uid rejects UID < 10000 from packages.list"

    printf '9999\n' >"${fcm_dir}/pm_uid"
    uid_low_pm="$(ANDROID_FCM_BYPASS=1 \
        GCM_ANDROID_PACKAGES_LIST="${fcm_dir}/nonexistent.list" \
        PATH="${pm_bin}:${PATH}" android_fw_resolve_fcm_uid)"
    _assert_eq "" "${uid_low_pm}" \
        "android_fw_resolve_fcm_uid rejects UID < 10000 from pm"
    rm -f "${fcm_dir}/pm_uid"

    m_v4="$(P2P_SUBNET="198.19.240.0/24" android_fw_emit_mangle v4 \
        "100.64.0.2/32" "" "198.19.240.2/32" 1)"
    _assert_not_contains "${m_v4}" "gcm_mangle_out" \
        "mangle v4 omits legacy gcm_mangle_out chain"
    _assert_not_contains "${m_v4}" "5228:5230" \
        "mangle v4 omits FCM mark rule"

    m_v6="$(android_fw_emit_mangle v6 "" "2001:db8::2/128" "" 1)"
    _assert_not_contains "${m_v6}" "gcm_mangle_out" \
        "mangle v6 omits legacy gcm_mangle_out chain"

    # shellcheck disable=SC2034
    ims_empty=()
    f_v4="$(P2P_SUBNET="198.19.240.0/24" android_fw_emit_filter_v4 \
        "robert" 0 0 443 ims_empty 0 0 "10142")"
    exp_fcm_acc="-A gcm_fcm_out -m owner --uid-owner 10142"
    exp_fcm_acc+=" -p tcp -m tcp --dport 5228:5230 -j ACCEPT"
    _assert_contains "${f_v4}" ":gcm_fcm_out - [0:0]" \
        "filter v4 declares gcm_fcm_out chain"
    _assert_contains "${f_v4}" "-A gcm_output -j gcm_fcm_out" \
        "filter v4 jumps from gcm_output to gcm_fcm_out"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -o lo -j RETURN" \
        "filter v4 gcm_fcm_out skips loopback"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -o ws-inet -j RETURN" \
        "filter v4 gcm_fcm_out skips ws-inet"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -o wg-p2p -j RETURN" \
        "filter v4 gcm_fcm_out skips wg-p2p"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -o ws-p2p -j RETURN" \
        "filter v4 gcm_fcm_out skips ws-p2p"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -d 198.19.240.0/24 -j RETURN" \
        "filter v4 gcm_fcm_out skips P2P_SUBNET"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -d 100.64.0.0/10 -j RETURN" \
        "filter v4 gcm_fcm_out skips CGNAT 100.64.0.0/10"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -d 10.0.0.0/8 -j RETURN" \
        "filter v4 gcm_fcm_out skips RFC1918"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -d 192.168.0.0/16 -j RETURN" \
        "filter v4 gcm_fcm_out skips 192.168.0.0/16"
    _assert_contains "${f_v4}" "-A gcm_fcm_out -d 224.0.0.0/4 -j RETURN" \
        "filter v4 gcm_fcm_out skips multicast"
    _assert_contains "${f_v4}" "${exp_fcm_acc}" \
        "filter v4 accepts strictly GMS TCP 5228:5230 in gcm_fcm_out"

    f_v6="$(android_fw_emit_filter_v6 "robert" 1 ims_empty "10142")"
    _assert_contains "${f_v6}" ":gcm_fcm_out - [0:0]" \
        "filter v6 declares gcm_fcm_out chain"
    _assert_contains "${f_v6}" "-A gcm_output -j gcm_fcm_out" \
        "filter v6 jumps from gcm_output to gcm_fcm_out"
    _assert_contains "${f_v6}" "-A gcm_fcm_out -o lo -j RETURN" \
        "filter v6 gcm_fcm_out skips loopback"
    _assert_contains "${f_v6}" "-A gcm_fcm_out -o ws-inet -j RETURN" \
        "filter v6 gcm_fcm_out skips ws-inet"
    _assert_contains "${f_v6}" "-A gcm_fcm_out -o wg-p2p -j RETURN" \
        "filter v6 gcm_fcm_out skips wg-p2p"
    _assert_contains "${f_v6}" "-A gcm_fcm_out -o ws-p2p -j RETURN" \
        "filter v6 gcm_fcm_out skips ws-p2p"
    _assert_contains "${f_v6}" "-A gcm_fcm_out -d fe80::/10 -j RETURN" \
        "filter v6 gcm_fcm_out skips link-local fe80::/10"
    _assert_contains "${f_v6}" "-A gcm_fcm_out -d fc00::/7 -j RETURN" \
        "filter v6 gcm_fcm_out skips ULA fc00::/7"
    _assert_contains "${f_v6}" "-A gcm_fcm_out -d ff00::/8 -j RETURN" \
        "filter v6 gcm_fcm_out skips multicast ff00::/8"
    _assert_contains "${f_v6}" "${exp_fcm_acc}" \
        "filter v6 accepts strictly GMS TCP 5228:5230 in gcm_fcm_out"

    f_v4_off="$(P2P_SUBNET="198.19.240.0/24" android_fw_emit_filter_v4 \
        "robert" 0 0 443 ims_empty 0 0 "")"
    _assert_contains "${f_v4_off}" ":gcm_fcm_out - [0:0]" \
        "filter v4 still declares empty gcm_fcm_out when disabled"
    _assert_contains "${f_v4_off}" "-A gcm_output -j gcm_fcm_out" \
        "filter v4 keeps gcm_output jump to gcm_fcm_out when disabled"
    _assert_not_contains "${f_v4_off}" "5228:5230" \
        "filter v4 omits FCM accept rule when disabled/missing"

    # Delta sync transitions: off-to-on, UID rotation, on-to-off.
    export GCM_DRY_RUN=0
    export P2P_SUBNET="198.19.240.0/24"
    export GCM_ANDROID_PACKAGES_LIST="${plist}"
    seq_log="${fcm_dir}/restore_seq.log"
    rec_dir="${fcm_dir}/restore_bodies"
    mkdir -p "${rec_dir}"
    _afw_ipt_restore() {
        local bin="${1:?missing restore bin}"
        local body="" tbl="" fam=""
        body="$(cat)"
        tbl="$(head -n 1 <<<"${body}")"
        tbl="${tbl#\*}"
        fam="v4"
        [[ "${bin}" == "ip6tables-restore" ]] && fam="v6"
        printf '%s:%s\n' "${fam}" "${tbl}" >>"${seq_log}"
        printf '%s\n' "${body}" >"${rec_dir}/${fam}_${tbl}"
        "${bin}" -w --noflush <<<"${body}"
    }

    # Start with ANDROID_FCM_BYPASS=0 (off).
    gcm_fp_clear wg_raw_pre
    : >"${seq_log}"
    _reset_log
    ANDROID_FCM_BYPASS=0 android_fw_sync_wg_raw_pre \
        "100.64.0.2/32" "2001:db8::2/128" "" 1
    _assert_contains "$(<"${call_log}")" \
        "iptables -w -t mangle -D OUTPUT -j gcm_mangle_out" \
        "delta sync cleans up legacy v4 gcm_mangle_out jump"
    _assert_contains "$(<"${call_log}")" \
        "ip6tables -w -t mangle -D OUTPUT -j gcm_mangle_out" \
        "delta sync cleans up legacy v6 gcm_mangle_out jump"
    _assert_eq $'v4:mangle\nv6:mangle\nv4:filter\nv6:filter' \
        "$(<"${seq_log}")" \
        "delta sync off updates mangle and flushes gcm_fcm_out"
    _assert_not_contains "$(<"${rec_dir}/v4_mangle")" "gcm_mangle_out" \
        "delta sync off omits legacy gcm_mangle_out"
    _assert_not_contains "$(<"${rec_dir}/v4_filter")" "5228:5230" \
        "delta sync off flushes v4 gcm_fcm_out"
    _assert_contains "$(<"${rec_dir}/v6_filter")" ":gcm_fcm_out - [0:0]" \
        "delta sync off flushes v6 gcm_fcm_out"

    # Transition 1: off-to-on (UID 10142).
    : >"${seq_log}"
    ANDROID_FCM_BYPASS=1 android_fw_sync_wg_raw_pre \
        "100.64.0.2/32" "2001:db8::2/128" "" 1
    _assert_contains "$(<"${rec_dir}/v4_filter")" "${exp_fcm_acc}" \
        "delta sync off-to-on allows UID 10142 in v4 gcm_fcm_out"
    _assert_contains "$(<"${rec_dir}/v6_filter")" "${exp_fcm_acc}" \
        "delta sync off-to-on allows UID 10142 in v6 gcm_fcm_out"
    _assert_not_contains "$(<"${rec_dir}/v4_mangle")" "gcm_mangle_out" \
        "delta sync off-to-on does not emit gcm_mangle_out"

    # Transition 2: UID rotation (10142 -> 10250).
    printf 'com.google.android.gms 10250 0 /data/user/0/gms default\n' \
        >"${plist}"
    : >"${seq_log}"
    ANDROID_FCM_BYPASS=1 android_fw_sync_wg_raw_pre \
        "100.64.0.2/32" "2001:db8::2/128" "" 1
    _assert_contains "$(<"${rec_dir}/v4_filter")" "--uid-owner 10250" \
        "delta sync UID rotation updates v4 gcm_fcm_out to 10250"
    _assert_contains "$(<"${rec_dir}/v6_filter")" "--uid-owner 10250" \
        "delta sync UID rotation updates v6 gcm_fcm_out to 10250"
    _assert_not_contains "$(<"${rec_dir}/v4_filter")" "--uid-owner 10142" \
        "delta sync UID rotation removes old UID 10142 from v4 gcm_fcm_out"

    # Transition 3: on-to-off.
    : >"${seq_log}"
    ANDROID_FCM_BYPASS=0 android_fw_sync_wg_raw_pre \
        "100.64.0.2/32" "2001:db8::2/128" "" 1
    _assert_not_contains "$(<"${rec_dir}/v4_filter")" "5228:5230" \
        "delta sync on-to-off flushes v4 gcm_fcm_out"
    _assert_not_contains "$(<"${rec_dir}/v6_filter")" "5228:5230" \
        "delta sync on-to-off flushes v6 gcm_fcm_out"

    # Teardown removes gcm_fcm_out and cleans up any legacy gcm_mangle_out.
    _reset_log
    rm -f "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_fcm_out" \
        "teardown flushes gcm_fcm_out"
    _assert_contains "${calls}" "iptables -w -t filter -X gcm_fcm_out" \
        "teardown deletes gcm_fcm_out"
    _assert_contains "${calls}" \
        "iptables -w -t mangle -D OUTPUT -j gcm_mangle_out" \
        "teardown deletes legacy gcm_mangle_out jump"
    _assert_contains "${calls}" "iptables -w -t mangle -F gcm_mangle_out" \
        "teardown flushes legacy gcm_mangle_out"
    _assert_contains "${calls}" "iptables -w -t mangle -X gcm_mangle_out" \
        "teardown deletes legacy gcm_mangle_out"
)

printf 'All test_android_fw.sh tests passed.\n'
