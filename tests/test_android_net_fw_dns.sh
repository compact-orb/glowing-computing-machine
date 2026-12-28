#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools awk jq openssl

# shellcheck disable=SC2034
tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
mock_state="" call_log=""
test_init_sandbox

export GCM_PLATFORM="android"
export GCM_SYNC_STATE_DIR="${tmp_dir}/var-sync"
export GCM_SYNC_RUN_DIR="${tmp_dir}/run-sync"
export GCM_UNBOUND_CONF="${run_dir}/unbound.conf"
export GCM_UNBOUND_PIDFILE="${run_dir}/unbound.pid"
export GCM_ANDROID_RT_TABLES="${tmp_dir}/rt_tables"
create_directory "${GCM_SYNC_STATE_DIR}" "${GCM_SYNC_RUN_DIR}"

cat >"${GCM_ANDROID_RT_TABLES}" <<'EOF'
# Android per-interface tables
1025 wlan0
1026 rmnet_data0
EOF

stub_ss --no-log
stub_unbound_checkconf
stub_wg

stub_write getprop <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "ro.build.version.sdk" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/sdk_ver" ]]; then
        cat "${MOCK_STATE_DIR}/sdk_ver"
    else
        printf '34\n'
    fi
elif [[ "${1:-}" =~ ^net\.dns[1-4]$ ]]; then
    pf="${MOCK_STATE_DIR}/getprop_${1//./_}"
    [[ -f "${pf}" ]] && cat "${pf}"
fi
EOF

stub_write ndc <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'ndc %s\n' "$*" >>"${MOCK_CALL_LOG}"
if [[ "${1:-}" == "network" && "${2:-}" == "create" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/ndc_400_left" ]]; then
        rem="$(<"${MOCK_STATE_DIR}/ndc_400_left")"
        if ((rem > 0)); then
            printf '%s\n' "$((rem - 1))" >"${MOCK_STATE_DIR}/ndc_400_left"
            printf '400 0 createNetwork() failed (File exists)\n'
            exit 1
        fi
    fi
fi
if [[ "${1:-}" == "network" && "${2:-}" == "users" && "${3:-}" == "add" &&
    "${5:-}" == "0-99999999" && -f "${MOCK_STATE_DIR}/ndc_users_large_fail" ]]
then
    printf '400 0 invalid uid range\n'
    exit 1
fi
if [[ "${1:-}" == "network" && "${2:-}" == "interface" &&
    "${3:-}" == "add" ]]; then
    printf -v hex_n '%04x' "$4"
    printf '13000: from all fwmark 0xc%s/0xcffff lookup %s\n' \
        "${hex_n}" "$5" >>"${MOCK_STATE_DIR}/ip_rules_4"
elif [[ "${1:-}" == "network" && "${2:-}" == "destroy" &&
    -f "${MOCK_STATE_DIR}/ip_rules_4" ]]; then
    printf -v hex_n '%x' "$3"
    grep -Ev "0xc0*${hex_n}/0xcffff" "${MOCK_STATE_DIR}/ip_rules_4" \
        >"${MOCK_STATE_DIR}/ip_rules_4.tmp" || true
    mv "${MOCK_STATE_DIR}/ip_rules_4.tmp" "${MOCK_STATE_DIR}/ip_rules_4"
fi
printf '200 0 success\n'
EOF

stub_write gcm-android-helper <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'gcm-android-helper %s\n' "$*" >>"${MOCK_CALL_LOG}"
if [[ "${1:-}" == "resolve" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/resolve_fail_err" ]]; then
        cat "${MOCK_STATE_DIR}/resolve_fail_err" >&2
        exit 1
    fi
    if [[ -f "${MOCK_STATE_DIR}/resolved_ips" ]]; then
        cat "${MOCK_STATE_DIR}/resolved_ips"
    else
        printf '198.51.100.10\n198.51.100.11\n'
    fi
fi
EOF

stub_write ip <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-4" && "${2:-}" == "-batch" && "${3:-}" == "-" ]]; then
    cat >"${MOCK_STATE_DIR}/ip_batch_v4"
    printf 'ip -4 -batch -\n' >>"${MOCK_CALL_LOG}"
    exit 0
fi
if [[ "${1:-}" == "-6" && "${2:-}" == "-batch" && "${3:-}" == "-" ]]; then
    cat >"${MOCK_STATE_DIR}/ip_batch_v6"
    printf 'ip -6 -batch -\n' >>"${MOCK_CALL_LOG}"
    exit 0
fi
if [[ "${1:-}" == "-4" && "${2:-}" == "rule" && "${3:-}" == "show" ]]; then
    [[ -f "${MOCK_STATE_DIR}/ip_rules_4" ]] &&
        cat "${MOCK_STATE_DIR}/ip_rules_4"
    exit 0
fi
if [[ "${1:-}" == "-6" && "${2:-}" == "rule" && "${3:-}" == "show" ]]; then
    [[ -f "${MOCK_STATE_DIR}/ip_rules_6" ]] &&
        cat "${MOCK_STATE_DIR}/ip_rules_6"
    exit 0
fi
if [[ "${1:-}" == "rule" && "${2:-}" == "list" ]]; then
    [[ -f "${MOCK_STATE_DIR}/ip_rules_4" ]] &&
        cat "${MOCK_STATE_DIR}/ip_rules_4"
    exit 0
fi
if [[ "${1:-}" == "-6" && "${2:-}" == "route" && "${3:-}" == "show" &&
    "${4:-}" == "table" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/phys_v6_default" ]]; then
        printf 'default via fe80::1 dev rmnet_data0\n'
    fi
    exit 0
fi
if [[ "${1:-}" == "-j" && "${2:-}" == "-d" && "${3:-}" == "link" ]]; then
    printf '[{"mtu":1420,"linkinfo":{"info_kind":"wireguard"}}]\n'
    exit 0
fi
if [[ "${1:-}" == "link" && "${2:-}" == "show" && "${3:-}" == "dev" ]]; then
    case "${4:-}" in
    ws-inet) [[ -f "${MOCK_STATE_DIR}/link_ws_inet" ]] || exit 1 ;;
    wg-p2p) [[ -f "${MOCK_STATE_DIR}/link_wg_p2p" ]] || exit 1 ;;
    ws-p2p) [[ -f "${MOCK_STATE_DIR}/link_ws_p2p" ]] || exit 1 ;;
    *) exit 1 ;;
    esac
    printf '2: %s: <UP> mtu 1420\n' "${4}"
    exit 0
fi
printf 'ip %s\n' "$*" >>"${MOCK_CALL_LOG}"
EOF

_write_ipt_stubs() {
    local name=""
    for name in iptables ip6tables; do
        stub_write "${name}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '${name} %s\n' "\$*" >>"\${MOCK_CALL_LOG}"
args_str=" \$* "
if [[ "\${args_str}" == *" -S INPUT "* ]]; then
    if [[ -f "\${MOCK_STATE_DIR}/${name}_input_rules" ]]; then
        cat "\${MOCK_STATE_DIR}/${name}_input_rules"
    fi
    exit 0
fi
if [[ "\${args_str}" == *" -S gcm_api_ips "* ]]; then
    if [[ -f "\${MOCK_STATE_DIR}/api_ips_rules" ]]; then
        cat "\${MOCK_STATE_DIR}/api_ips_rules"
    fi
    exit 0
fi
if [[ "\${args_str}" == *" -S gcm_api_ips_p2p "* ]]; then
    if [[ -f "\${MOCK_STATE_DIR}/api_ips_p2p_rules" ]]; then
        cat "\${MOCK_STATE_DIR}/api_ips_p2p_rules"
    fi
    exit 0
fi
if [[ "\${args_str}" == *" -L gcm_output -n -v -x "* ]]; then
    printf 'Chain gcm_output (1 references)\n'
    printf ' pkts bytes target\n'
    printf ' 7 420 DROP all -- * * 0.0.0.0/0 0.0.0.0/0\n'
    exit 0
fi
if [[ "\${args_str}" == *" -L gcm_dns_guard -n -v -x "* ]]; then
    printf 'Chain gcm_dns_guard (1 references)\n'
    printf ' pkts bytes target\n'
    printf ' 4 240 DROP udp -- * * 0.0.0.0/0 0.0.0.0/0\n'
    exit 0
fi
if [[ "\${args_str}" == *" -D "* ]]; then
    del_key="\${MOCK_STATE_DIR}/${name}_del_\${3}_\${5}"
    if [[ ! -e "\${del_key}" ]]; then
        : >"\${del_key}"
        exit 0
    fi
    exit 1
fi
if [[ "\${args_str}" == *" -L "* ]]; then
    [[ ! -f "\${MOCK_STATE_DIR}/ipt_missing" ]]
    exit \$?
fi
exit 0
EOF
    done

    stub_write iptables-restore <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'iptables-restore %s\n' "$*" >>"${MOCK_CALL_LOG}"
body="$(cat)"
printf '%s\n' "${body}" >"${MOCK_STATE_DIR}/ipt_restore_v4"
if [[ "${body}" == *"-F INPUT"* || "${body}" == *"-F OUTPUT"* ||
    "${body}" == *"-F FORWARD"* ]]; then
    printf 'Forbidden built-in chain flush\n' >&2
    exit 1
fi
if [[ "${body}" == *"TCPMSS"* && -f "${MOCK_STATE_DIR}/tcpmss_fail" ]]; then
    printf 'iptables-restore: No chain/target/match by that name (TCPMSS)\n' \
        >&2
    exit 1
fi
EOF
    stub_write ip6tables-restore <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'ip6tables-restore %s\n' "$*" >>"${MOCK_CALL_LOG}"
body="$(cat)"
printf '%s\n' "${body}" >"${MOCK_STATE_DIR}/ipt_restore_v6"
if [[ "${body}" == *"-F INPUT"* || "${body}" == *"-F OUTPUT"* ||
    "${body}" == *"-F FORWARD"* ]]; then
    printf 'Forbidden built-in chain flush\n' >&2
    exit 1
fi
if [[ "${body}" == *"TCPMSS"* && -f "${MOCK_STATE_DIR}/tcpmss_fail" ]]; then
    printf 'ip6tables-restore: No chain/target/match by that name (TCPMSS)\n' \
        >&2
    exit 1
fi
EOF
    stub_write iptables-save <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ -f "${MOCK_STATE_DIR}/ipt_save_v4" ]]; then
    cat "${MOCK_STATE_DIR}/ipt_save_v4"
fi
EOF
    stub_write ip6tables-save <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ -f "${MOCK_STATE_DIR}/ipt_save_v6" ]]; then
    cat "${MOCK_STATE_DIR}/ipt_save_v6"
fi
EOF
}
_write_ipt_stubs

stub_write unbound <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--daemon" ]]; then
    pidf="$2"
    state_d="$3"
    trap 'if [[ -f "'"${state_d}"'/unbound_hup_fail" ]]; then exit 0; fi' HUP
    trap 'exit 0' TERM
    printf '%s\n' "${BASHPID}" >"${pidf}"
    while true; do
        sleep 5 &
        wait "$!" || true
    done
fi
printf 'unbound %s\n' "$*" >>"${MOCK_CALL_LOG}"
if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import os, signal, sys
signal.signal(signal.SIGHUP, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])
' "$0" --daemon "${GCM_UNBOUND_PIDFILE}" "${MOCK_STATE_DIR}" \
        </dev/null >/dev/null 2>&1 &
else
    "$0" --daemon "${GCM_UNBOUND_PIDFILE}" "${MOCK_STATE_DIR}" \
        </dev/null >/dev/null 2>&1 &
fi
for ((i = 0; i < 50; i++)); do
    [[ -s "${GCM_UNBOUND_PIDFILE}" ]] && break
    sleep 0.02
done
EOF

stub_write dumpsys <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'dumpsys %s\n' "$*" >>"${MOCK_CALL_LOG}"
if [[ "${1:-}" == "dnsresolver" && -f "${MOCK_STATE_DIR}/dumpsys_dns" ]]; then
    cat "${MOCK_STATE_DIR}/dumpsys_dns"
elif [[ "${1:-}" == "connectivity" && -f "${MOCK_STATE_DIR}/dumpsys_conn" ]]
then
    cat "${MOCK_STATE_DIR}/dumpsys_conn"
fi
EOF

# shellcheck source=../lib/routing_fw.sh
source "${REPO_ROOT}/lib/routing_fw.sh"
# shellcheck source=../lib/android_fw.sh
source "${REPO_ROOT}/lib/android_fw.sh"
# shellcheck source=../lib/android_dns.sh
source "${REPO_ROOT}/lib/android_dns.sh"
# shellcheck source=../lib/android_supervisor.sh
source "${REPO_ROOT}/lib/android_supervisor.sh"

config_set_defaults

# Clean up any stubbed unbound background process on exit.
_cleanup_unbound_stub() {
    android_unbound_stop 2>/dev/null || true
}
gcm_push_trap "_cleanup_unbound_stub"

# === 1. ndc SDK <31 vs >=31, 400 retry, netid cleanup, 0-99999 fallback ===
(
    export GCM_DRY_RUN=0
    unset GCM_ANDROID_SDK

    # SDK 30 -> network create <nid> vpn 1 1 + 400 retry + orphan destroy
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

    # SDK 34 -> vpn 1 + routes + 0-99999 UID fallback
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

# === 2. Physical table discovery and Android ip rule ladder ===
(
    export GCM_DRY_RUN=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=("203.0.113.0/24")
    export GCM_EXCLUDES_V6=("2001:db8::/32")

    # 2a) netd 31000/29000 present, CONFIG_NET_NS=y -> no pref 490/500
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

    # 2b) CONFIG_NET_NS=n and no 31000/29000 -> pref 490/491 + emergency 500/501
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

    # _anet_has_netd_default_rules rejects incompatible fwmark rules.
    for bad_netd in \
        $'31000: from all fwmark 0xc0000/0xcffff lookup wlan0' \
        $'29000: from all fwmark 0xc0000/0xcffff lookup rmnet_data0'; do
        if _anet_has_netd_default_rules -4 "${bad_netd}"; then
            die "_anet_has_netd_default_rules accepted '${bad_netd}'"
        fi
    done
    _anet_has_netd_default_rules -4 \
        $'31000: from all fwmark 0x0/0xffff lookup wlan0' ||
        die "_anet_has_netd_default_rules rejected compatible 0x0/0xffff"

    declare -a phys_fb=()
    rules_fb=$'31000: from all fwmark 0xc0000/0xcffff lookup wlan0\n'
    rules_fb+=$'23000: from all lookup rmnet_data0'
    android_net_phys_tables -4 default phys_fb "${rules_fb}"
    _assert_eq "1026" "${phys_fb[*]}" \
        "phys default skips 31000 0xc0000/0xcffff and uses 23000 -> 1026"
)

# === 3. Android iptables/ip6tables firewall, hooks, boot-lock & wg_recover ===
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

    # Simulate OEM hook ahead of gcm_input so ensure_hooks re-inserts at head.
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

    _assert_contains "${calls}" "iptables-restore --noflush" \
        "apply uses iptables-restore --noflush"
    _assert_contains "${calls}" "ip6tables-restore --noflush" \
        "apply uses ip6tables-restore --noflush"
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

    # With p2p_active=0 and peers.json containing DoT, gcm_dns_guard mirrors
    # Linux and android_dns_apply by permitting loopback and DoT :853.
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

    # Check mangle lo RETURN + anti-spoofing rule (single -i per rule).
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

# === 4. 3-mode Android DNS matrix + Unbound SIGHUP -> TERM fallback ===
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
  "dns": {
    "domain": "mesh.example",
    "upstreams": ["1.1.1.1@853#cloudflare-dns.com"]
  },
  "peers": [
    {"device_id": "node-b", "assigned_ip": "198.19.240.6"}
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
    # Tests active default netId preference, own-netId/loopback/Robert/invalid
    # filtering, IPv4-only vs IPv6, real unbound-checkconf syntax, and roam.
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

    # Own netId is skipped; single remaining physical netId skips connectivity
    # dump; Java /ip + trailing field + nested IPv6 brackets parse cleanly.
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
    for real_ucc in /usr/bin/unbound-checkconf /usr/sbin/unbound-checkconf; do
        if [[ -x "${real_ucc}" ]]; then
            "${real_ucc}" "${GCM_UNBOUND_CONF}" >/dev/null ||
                die "Real ${real_ucc} rejected IPv6 physical DNS config"
            break
        fi
    done

    # Unchanged single-netId physical DNS hits fingerprint cache and skips
    # dumpsys connectivity; inline bracketless DNS servers also parses.
    _reset_log
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    _assert_not_contains "$(<"${call_log}")" "unbound-checkconf" \
        "Mode 3a unchanged physical DNS hits fingerprint cache"
    _assert_not_contains "$(<"${call_log}")" "dumpsys connectivity" \
        "Mode 3a idle single-netId tick skips dumpsys connectivity"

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

    printf 'Active default network: 100\n' >"${mock_state}/dumpsys_conn"
    cat >"${mock_state}/dumpsys_dns" <<EOF
NetId: 100
  dnsServers=[192.168.1.1]

NetId: 101
  dnsServers=[10.0.2.3]
EOF
    _reset_log
    android_dns_apply "wg-p2p" "10.255.255.1" 0 ""
    _assert_contains "$(<"${call_log}")" "unbound-checkconf" \
        "Mode 3a roaming triggers fingerprint miss and unbound reload"
    _assert_contains "$(<"${GCM_UNBOUND_CONF}")" \
        "forward-addr: 192.168.1.1@53" \
        "Mode 3a roaming updates forward-addr to new Wi-Fi DNS"

    # Mode 3b: non-empty unparseable dumpsys falls through to getprop net.dns*
    # with injection and forbidden-IP rejection.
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

    # Mode 3d: P2P-only with DoT still prefers DoT over physical DNS, while
    # v6-only DoT under eff_v6=0 falls back to physical IPv4 DNS.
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
    _assert_not_contains "${conf3_dot}" "192.168.1.1" \
        "Mode 3d omits physical DNS when DoT is usable"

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

# === 5. p2p_notify_android_supervisor, status -j, --help, dry-run ===
(
    # shellcheck source=../lib/p2p_proto.sh
    source "${REPO_ROOT}/lib/p2p_proto.sh"

    # Non-gcm PID must not receive SIGUSR1.
    sleep 10 &
    non_gcm_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${non_gcm_pid}"
    printf '%s\n' "${non_gcm_pid}" >"${run_dir}/supervisor.pid"
    p2p_notify_android_supervisor
    kill -0 "${non_gcm_pid}" 2>/dev/null ||
        die "SIGUSR1 was sent to non-gcm process"

    # Process with 'gcm' in /proc/<pid>/cmdline receives SIGUSR1.
    sig_f="${tmp_dir}/sup.usr1"
    sup_script="${tmp_dir}/gcm_sup_mock.sh"
    cat >"${sup_script}" <<EOF
#!/usr/bin/env bash
trap 'printf "usr1\n" >"${sig_f}"; exit 0' USR1
while true; do
    sleep 5 &
    wait "\$!" || true
done
EOF
    chmod 0755 "${sup_script}"
    bash "${sup_script}" &
    gcm_sup_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${gcm_sup_pid}"
    printf '%s\n' "${gcm_sup_pid}" >"${run_dir}/supervisor.pid"
    sleep 0.1
    p2p_notify_android_supervisor
    for ((i = 0; i < 40; i++)); do
        [[ -s "${sig_f}" ]] && break
        sleep 0.05
    done
    _assert_eq "usr1" "$(<"${sig_f}")" \
        "p2p_notify_android_supervisor sent SIGUSR1 to gcm supervisor"

    # bin/gcm --help omits 'app' on Android while keeping it on Linux.
    help_lin="$(GCM_PLATFORM=linux "${REPO_ROOT}/bin/gcm" --help)"
    help_and="$(GCM_PLATFORM=android "${REPO_ROOT}/bin/gcm" --help)"
    _assert_contains "${help_lin}" "  app " \
        "bin/gcm --help lists app subcommand on Linux"
    _assert_not_contains "${help_and}" "  app " \
        "bin/gcm --help omits app subcommand on Android"

    # gcm status -j on Android
    printf 'WS_INET_ENABLED=1\nWS_P2P_ENABLED=0\n' >"${cfg_dir}/config.env"
    : >"${mock_state}/link_ws_inet"
    printf '42424\n' >"${run_dir}/android_netid"
    cat >"${mock_state}/dumpsys_dns" <<'EOF'
netId=42424
  dnsServers=[127.0.53.1]

EOF
    cat >"${GCM_SYNC_RUN_DIR}/state.json" <<'EOF'
{"schema_version":1,"status":"ok","revision":9,"http_code":200}
EOF
    st_json="$(
        "${REPO_ROOT}/bin/gcm" --dry-run -c "${cfg_dir}" -s "${state_dir}" \
            status -j
    )"
    _assert_eq "full_tunnel" "$(jq -r '.p2p_mode' <<<"${st_json}")" \
        "Android status -j p2p_mode"
    _assert_eq "true" "$(jq -r '.firewall.table_present' <<<"${st_json}")" \
        "Android status -j firewall.table_present"
    _assert_eq "11" "$(jq -r '.firewall.output_drop_packets' <<<"${st_json}")" \
        "Android status -j firewall.output_drop_packets"
    _assert_eq "true" \
        "$(jq -r '.dns.resolv_conf_stub_127_0_0_53' <<<"${st_json}")" \
        "Android status -j dns stub true"
    _assert_contains "$(jq -r '.dns.ws_inet_dns' <<<"${st_json}")" \
        "netId=42424 (dnsresolver)" \
        "Android status -j reports netId dnsresolver"

    # android_supervisor dry-run connect & disconnect
    conn_out="$(
        "${REPO_ROOT}/bin/gcm" --dry-run -c "${cfg_dir}" -s "${state_dir}" \
            connect
    )"
    _assert_contains "${conn_out}" \
        "Dry-run: would enable and start Android gcm supervisor" \
        "Android dry-run connect"
    [[ ! -e "${cfg_dir}/enabled" ]] ||
        die "Android dry-run connect created enabled marker"
    disc_out="$(
        "${REPO_ROOT}/bin/gcm" --dry-run -c "${cfg_dir}" -s "${state_dir}" \
            disconnect
    )"
    _assert_contains "${disc_out}" \
        "Dry-run: would disable and stop Android gcm supervisor" \
        "Android dry-run disconnect"
)

# === 6. gcm_pidfile_matches, supervisor.lock guard, stray cleanup ===
(
    # 6a) gcm_pidfile_matches positive and negative cases
    sleep 15 &
    live_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${live_pid}"
    for ((i = 0; i < 50; i++)); do
        cmd_chk="$(tr '\0' ' ' <"/proc/${live_pid}/cmdline" 2>/dev/null ||
            true)"
        [[ "${cmd_chk}" == *sleep* ]] && break
        sleep 0.02
    done
    pid_f="${run_dir}/match_test.pid"
    printf '%s\n' "${live_pid}" >"${pid_f}"

    matched_pid=""
    gcm_pidfile_matches "${pid_f}" "sleep" matched_pid
    _assert_eq "${live_pid}" "${matched_pid}" \
        "gcm_pidfile_matches returns 0 and populates outvar"

    wrong_out=""
    if gcm_pidfile_matches "${pid_f}" "nonexistent-gcm-cmd" wrong_out; then
        die "gcm_pidfile_matches matched wrong cmdline substring"
    fi
    _assert_eq "" "${wrong_out}" \
        "gcm_pidfile_matches leaves outvar empty on cmdline mismatch"

    gcm_terminate_pids "${live_pid}"
    if gcm_pidfile_matches "${pid_f}" "sleep"; then
        die "gcm_pidfile_matches matched dead PID"
    fi

    for bad_pid in "0" "abc" "-1" ""; do
        printf '%s\n' "${bad_pid}" >"${pid_f}"
        if gcm_pidfile_matches "${pid_f}" "sleep"; then
            die "gcm_pidfile_matches matched malformed PID '${bad_pid}'"
        fi
    done
    rm -f "${pid_f}"
    if gcm_pidfile_matches "${pid_f}" "sleep"; then
        die "gcm_pidfile_matches matched missing pidfile"
    fi

    # 6b) android_supervisor_run single-instance supervisor.lock guard
    sup_ready="${mock_state}/sup_guard_ready"
    sup_guard_script="${tmp_dir}/gcm_sup_guard.sh"
    rm -f "${sup_ready}" "${run_dir}/supervisor.pid" \
        "${run_dir}/supervisor.lock"
    cat >"${sup_guard_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${REPO_ROOT}/lib/android_supervisor.sh"
config_set_defaults
gcm_find_wg_bin() { return 0; }
gcm_cmd_reconcile() {
    if [[ "\${1:-}" == "--init" ]]; then
        : >"${sup_ready}"
    fi
    while [[ -e "${cfg_dir}/enabled" ]]; do
        sleep 0.1
    done
}
_GCM_RECONCILE_DELTA_LOADED=1
android_supervisor_run 0
EOF
    chmod 0755 "${sup_guard_script}"
    bash "${sup_guard_script}" >/dev/null 2>&1 &
    sup_bg_pid="$!"
    gcm_push_trap "rm -f ${cfg_dir}/enabled; gcm_terminate_pids ${sup_bg_pid}"

    for ((i = 0; i < 60; i++)); do
        if [[ -e "${sup_ready}" && -s "${run_dir}/supervisor.pid" ]]; then
            break
        fi
        kill -0 "${sup_bg_pid}" 2>/dev/null ||
            die "Supervisor guard mock exited unexpectedly"
        sleep 0.05
    done
    [[ -e "${sup_ready}" && -s "${run_dir}/supervisor.pid" ]] ||
        die "Timed out waiting for supervisor guard mock"
    orig_sup_pid="$(<"${run_dir}/supervisor.pid")"
    _assert_eq "${sup_bg_pid}" "${orig_sup_pid}" \
        "supervisor.pid holds live supervisor PID"

    guard_calls="${tmp_dir}/sup_guard_calls.log"
    : >"${guard_calls}"
    (
        android_cmd_disconnect() {
            printf 'disconnect %s\n' "$*" >>"${guard_calls}"
        }
        teardown_system_impl() {
            printf 'teardown %s\n' "$*" >>"${guard_calls}"
        }
        android_supervisor_run 1 >/dev/null
        _assert_eq "${orig_sup_pid}" "$(<"${run_dir}/supervisor.pid")" \
            "duplicate android_supervisor_run 1 preserves supervisor.pid"
        android_cmd_connect 0 >/dev/null
        _assert_eq "${orig_sup_pid}" "$(<"${run_dir}/supervisor.pid")" \
            "duplicate android_cmd_connect 0 preserves supervisor.pid"
    )
    _assert_eq "" "$(<"${guard_calls}")" \
        "duplicate supervisor skips disconnect and teardown_system_impl"

    rm -f "${cfg_dir}/enabled"
    gcm_terminate_pids "${sup_bg_pid}"

    # Spawned supervisor exits cleanly when enabled marker is already removed.
    rm -f "${cfg_dir}/enabled" "${run_dir}/supervisor.pid"
    _GCM_ANDROID_CONNECT_SPAWNED=1 android_supervisor_run 0
    [[ ! -e "${cfg_dir}/enabled" && ! -e "${run_dir}/supervisor.pid" ]] ||
        die "spawned supervisor recreated enabled or left supervisor.pid"

    # 6c) android_cmd_disconnect cleans up stray gcm connect --foreground
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${REPO_ROOT}/lib/reconcile_teardown.sh"
    disc_teardown_log="${tmp_dir}/disc_teardown.log"
    : >"${disc_teardown_log}"
    teardown_system_impl() {
        printf 'teardown_called\n' >>"${disc_teardown_log}"
    }

    printf '1\n' >"${cfg_dir}/enabled"
    rm -f "${run_dir}/supervisor.pid" "${run_dir}/netmon.pid" \
        "${run_dir}/sync.pid"
    stray_script="${tmp_dir}/gcm_stray_mock.sh"
    cat >"${stray_script}" <<'EOF'
#!/usr/bin/env bash
while true; do
    sleep 5 &
    wait "$!" || true
done
EOF
    chmod 0755 "${stray_script}"
    bash "${stray_script}" -c "${cfg_dir}" connect --foreground &
    stray_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${stray_pid}"
    sleep 0.1
    kill -0 "${stray_pid}" 2>/dev/null ||
        die "Stray gcm mock failed to start"

    android_cmd_disconnect 0
    if kill -0 "${stray_pid}" 2>/dev/null; then
        die "android_cmd_disconnect left stray gcm process running"
    fi
    [[ ! -e "${cfg_dir}/enabled" ]] ||
        die "android_cmd_disconnect left enabled marker"
    _assert_eq "teardown_called" "$(<"${disc_teardown_log}")" \
        "android_cmd_disconnect called teardown_system_impl"

    # 6c2) Batched teardown in _asup_stop_pid_tree, _asup_cleanup, disconnect.
    (
        _real_gcd_def="$(declare -f gcm_collect_descendants)"
        eval "_real_${_real_gcd_def}"
        gcd_calls=0
        gcm_collect_descendants() {
            gcd_calls=$((gcd_calls + 1))
            _real_gcm_collect_descendants "$@"
        }

        # Invalid/empty PIDs return 0 with zero scans.
        _asup_stop_pid_tree "" "0" "abc"
        _assert_eq "0" "${gcd_calls}" \
            "_asup_stop_pid_tree skips scan on invalid/empty PIDs"

        # _asup_cleanup batches netmon + sync trees into a single scan.
        nm_child_f="${tmp_dir}/asup_nm_child.pid"
        sy_child_f="${tmp_dir}/asup_sy_child.pid"
        (
            sleep 30 &
            printf '%s\n' "$!" >"${nm_child_f}"
            wait
        ) &
        _ASUP_NETMON_PID="$!"
        (
            sleep 30 &
            printf '%s\n' "$!" >"${sy_child_f}"
            wait
        ) &
        _ASUP_SYNC_PID="$!"
        gcm_push_trap \
            "gcm_terminate_pids ${_ASUP_NETMON_PID} ${_ASUP_SYNC_PID}"
        for ((i = 0; i < 40; i++)); do
            [[ -s "${nm_child_f}" && -s "${sy_child_f}" ]] && break
            sleep 0.02
        done
        nm_child="$(<"${nm_child_f}")"
        sy_child="$(<"${sy_child_f}")"
        nm_root="${_ASUP_NETMON_PID}"
        sy_root="${_ASUP_SYNC_PID}"
        gcd_calls=0
        GCM_TEST_FORCE_PROC_STAT=1 _asup_cleanup "${run_dir}" ""
        _assert_eq "1" "${gcd_calls}" \
            "_asup_cleanup calls gcm_collect_descendants once for two children"
        for p_chk in "${nm_root}" "${nm_child}" "${sy_root}" "${sy_child}"; do
            for ((i = 0; i < 40; i++)); do
                kill -0 "${p_chk}" 2>/dev/null || break
                sleep 0.02
            done
            if kill -0 "${p_chk}" 2>/dev/null; then
                kill -KILL "${p_chk}" 2>/dev/null || true
                die "_asup_cleanup left PID ${p_chk} alive"
            fi
        done

        # android_cmd_disconnect batches matched sync.pid + netmon.pid trees.
        d_sync_child_f="${tmp_dir}/disc_sync_child.pid"
        d_nm_child_f="${tmp_dir}/disc_nm_child.pid"
        d_sync_script="${tmp_dir}/mock_sync.sh"
        d_nm_script="${tmp_dir}/mock_netmon.sh"
        cat >"${d_sync_script}" <<EOF
#!/usr/bin/env bash
sleep 30 &
printf '%s\n' "\$!" >'${d_sync_child_f}'
wait
EOF
        cat >"${d_nm_script}" <<EOF
#!/usr/bin/env bash
sleep 30 &
printf '%s\n' "\$!" >'${d_nm_child_f}'
wait
EOF
        chmod 0755 "${d_sync_script}" "${d_nm_script}"
        bash "${d_sync_script}" "p2p sync" &
        d_sync_pid="$!"
        bash "${d_nm_script}" "gcm" &
        d_nm_pid="$!"
        gcm_push_trap \
            "gcm_terminate_pids ${d_sync_pid} ${d_nm_pid}"
        for ((i = 0; i < 40; i++)); do
            [[ -s "${d_sync_child_f}" && -s "${d_nm_child_f}" ]] && break
            sleep 0.02
        done
        d_sync_child="$(<"${d_sync_child_f}")"
        d_nm_child="$(<"${d_nm_child_f}")"
        printf '%s\n' "${d_sync_pid}" >"${run_dir}/sync.pid"
        printf '%s\n' "${d_nm_pid}" >"${run_dir}/netmon.pid"
        rm -f "${run_dir}/supervisor.pid"
        gcd_calls=0
        GCM_TEST_FORCE_PROC_STAT=1 android_cmd_disconnect 0
        _assert_eq "1" "${gcd_calls}" \
            "android_cmd_disconnect batches sync + netmon into 1x scan"
        [[ ! -e "${run_dir}/sync.pid" && ! -e "${run_dir}/netmon.pid" ]] ||
            die "android_cmd_disconnect left sync.pid or netmon.pid"
        for p_chk in "${d_sync_pid}" "${d_sync_child}" \
            "${d_nm_pid}" "${d_nm_child}"; do
            for ((i = 0; i < 40; i++)); do
                kill -0 "${p_chk}" 2>/dev/null || break
                sleep 0.02
            done
            if kill -0 "${p_chk}" 2>/dev/null; then
                kill -KILL "${p_chk}" 2>/dev/null || true
                die "android_cmd_disconnect left PID ${p_chk} alive"
            fi
        done
    )

    # 6d) Android sync dirs default to /data/adb/gcm and p2p_seed_sync_dirs
    _assert_eq "/data/adb/gcm/var/sync" "$(gcm_default_sync_state_dir)" \
        "Android default sync state dir"
    _assert_eq "/data/adb/gcm/run/sync" "$(gcm_default_sync_run_dir)" \
        "Android default sync run dir"
    (
        # shellcheck source=../lib/p2p_proto.sh
        source "${REPO_ROOT}/lib/p2p_proto.sh"
        unset GCM_SYNC_STATE_DIR GCM_SYNC_RUN_DIR
        gcm_default_sync_state_dir() {
            printf '%s\n' "${tmp_dir}/and_sync_var"
        }
        gcm_default_sync_run_dir() {
            printf '%s\n' "${tmp_dir}/and_sync_run"
        }
        p2p_seed_sync_dirs '{"peers":[]}' 7
        _assert_eq '{"peers":[]}' \
            "$(<"${tmp_dir}/and_sync_var/peers.json")" \
            "p2p_seed_sync_dirs seeds Android state peers.json"
        _assert_eq "7" "$(<"${tmp_dir}/and_sync_var/last_event_id")" \
            "p2p_seed_sync_dirs seeds Android last_event_id"
        _assert_eq '{"peers":[]}' \
            "$(<"${tmp_dir}/and_sync_run/peers.json")" \
            "p2p_seed_sync_dirs seeds Android run peers.json"
    )
)

# === 7. Net/fw fast-paths & edge cases, supervisor sync rotation & netmon ===
(
    export GCM_DRY_RUN=0
    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=()
    export GCM_EXCLUDES_V6=()

    # 7a) numeric dummy0 exclusion, uidrange skipping, missing rt_tables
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

    # android_rules_sync caches fingerprint and updates on roaming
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
    cat >"${mock_state}/ip_rules_4" <<'EOF'
31000: from all fwmark 0x0/0xffff lookup rmnet_data0
EOF
    android_rules_sync 1 1
    _assert_contains "$(<"${call_log}")" "ip -4 -batch -" \
        "roaming android_rules_sync re-applies rules"
    _assert_contains "$(<"${mock_state}/ip_batch_v4")" "lookup 1026 pref 200" \
        "roaming android_rules_sync picks new table 1026"

    # 7b) android_fw_ensure_hooks & android_fw_teardown *-save fast path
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
    android_fw_ensure_hooks
    _assert_eq "" "$(<"${call_log}")" \
        "ensure_hooks fast path avoids per-hook iptables calls"

    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -D INPUT -j gcm_input" \
        "teardown fast path removes hook jump"
    _assert_contains "${calls}" "iptables-restore --noflush" \
        "teardown fast path batch-deletes chains via restore"
    _assert_contains "$(<"${mock_state}/ipt_restore_v4")" "-X gcm_dns_guard" \
        "teardown fast path emits -X gcm_dns_guard"

    # Empty *-save falls back to per-chain -L / -F / -X
    rm -f "${mock_state}/ipt_save_v4" "${mock_state}/ipt_save_v6"
    _reset_log
    android_fw_teardown
    calls="$(<"${call_log}")"
    _assert_contains "${calls}" "iptables -w -t filter -F gcm_dns_guard" \
        "teardown fallback flushes gcm_dns_guard"
    _assert_contains "${calls}" "iptables -w -t filter -X gcm_dns_guard" \
        "teardown fallback deletes gcm_dns_guard"

    # 7c) _asup_sync_reconcile token rotation skips backoff and restarts sync
    (
        sync_bin="${tmp_dir}/gcm_sync_stub"
        sync_started="${tmp_dir}/sync_started"
        sync_args="${tmp_dir}/sync_args.log"
        rm -f "${sync_started}" "${sync_args}"
        cat >"${sync_bin}" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${sync_args}"
: >"${sync_started}"
while true; do
    sleep 5 &
    wait "\$!" || true
done
EOF
        chmod 0755 "${sync_bin}"
        export GCM_BIN="${sync_bin}"
        printf 'token-rotated-1\n' >"${cfg_dir}/p2p.token"
        _ASUP_SYNC_AUTH_ERR=1
        _ASUP_SYNC_TOK_SUM="old-sum"
        _ASUP_SYNC_FAILS=4
        _ASUP_SYNC_NEXT_TS=$((SECONDS + 60))
        _ASUP_SYNC_PID=""
        _asup_sync_reconcile "${cfg_dir}" "${run_dir}"
        _assert_eq "0" "${_ASUP_SYNC_AUTH_ERR}" \
            "token rotation clears _ASUP_SYNC_AUTH_ERR"
        _assert_eq "0" "${_ASUP_SYNC_FAILS}" \
            "token rotation clears _ASUP_SYNC_FAILS"
        [[ -n "${_ASUP_SYNC_PID}" ]] ||
            die "token rotation did not start sync immediately"
        gcm_push_trap "gcm_terminate_pids ${_ASUP_SYNC_PID}"
        for ((i = 0; i < 40; i++)); do
            [[ -e "${sync_started}" ]] && break
            sleep 0.05
        done
        [[ -e "${sync_started}" ]] ||
            die "rotated sync process did not start immediately"

        # Rotating p2p.token while _ASUP_SYNC_PID is alive stops old and
        # immediately spawns a new gcm p2p sync child.
        old_sync_pid="${_ASUP_SYNC_PID}"
        rm -f "${sync_started}"
        printf 'token-rotated-2\n' >"${cfg_dir}/p2p.token"
        _asup_sync_reconcile "${cfg_dir}" "${run_dir}"
        if kill -0 "${old_sync_pid}" 2>/dev/null; then
            die "token rotation left old sync PID ${old_sync_pid} alive"
        fi
        [[ -n "${_ASUP_SYNC_PID}" &&
            "${_ASUP_SYNC_PID}" != "${old_sync_pid}" ]] ||
            die "token rotation while live did not spawn new sync PID"
        gcm_push_trap "gcm_terminate_pids ${_ASUP_SYNC_PID}"
        _assert_eq "${_ASUP_SYNC_PID}" "$(<"${run_dir}/sync.pid")" \
            "sync.pid updated to new sync PID after live token rotation"
        for ((i = 0; i < 40; i++)); do
            [[ -e "${sync_started}" ]] && break
            sleep 0.05
        done
        [[ -e "${sync_started}" ]] ||
            die "new sync process did not start after live token rotation"
        _assert_eq "2" "$(grep -c 'p2p sync' "${sync_args}")" \
            "live token rotation spawned second gcm p2p sync child"

        gcm_terminate_pids "${_ASUP_SYNC_PID}"
        _ASUP_SYNC_PID=""
        rm -f "${cfg_dir}/p2p.token" "${run_dir}/sync.pid"
    )

    # 7d) _asup_start_netmon ignores self/rule events and cleans up ip monitor
    (
        nm_usr1=0
        trap 'nm_usr1=$((nm_usr1 + 1))' USR1
        printf '1\n' >"${cfg_dir}/enabled"
        nm_phase="${mock_state}/nm_phase"
        ip_mon_pid_f="${mock_state}/ip_mon.pid"
        rm -f "${ip_mon_pid_f}"
        printf 'self\n' >"${nm_phase}"
        ip() {
            if [[ "${1:-}" == "monitor" ]]; then
                if [[ "$(<"${nm_phase}")" == "self" ]]; then
                    printf '5: ws-inet: <POINTOPOINT,UP>\n'
                    printf 'default dev ws-inet table 51801\n'
                    printf '127.0.53.1\n'
                    printf '100: from all to 198.19.240.0/24 lookup 51802\n'
                    printf '200: from all suppress_prefixlength 0 lookup 1025\n'
                    printf '[RULE]Deleted 300: from all to 203.0.113.0/24 '
                    printf 'lookup 1025\n'
                    printf 'Deleted 500: from all fwmark 0x05020000 '
                    printf 'lookup 1026\n'
                    return 0
                fi
                printf '%s\n' "${BASHPID}" >"${ip_mon_pid_f}"
                printf '3: wlan0: <UP>\n'
                while true; do
                    sleep 5 &
                    wait "$!" || true
                done
            fi
            return 0
        }
        _asup_start_netmon "${BASHPID}" "${run_dir}" "${cfg_dir}"
        gcm_push_trap \
            "rm -f ${cfg_dir}/enabled; gcm_terminate_pids ${_ASUP_NETMON_PID}"
        sleep 0.3
        _assert_eq "0" "${nm_usr1}" \
            "netmon ignores self-loops and 100/200/Deleted 500 rule events"
        printf 'ext\n' >"${nm_phase}"
        for ((i = 0; i < 60; i++)); do
            if ((nm_usr1 > 0)) && [[ -s "${ip_mon_pid_f}" ]]; then
                break
            fi
            sleep 0.1
        done
        ((nm_usr1 > 0)) ||
            die "netmon did not send SIGUSR1 on external wlan0 event"
        ip_mon_pid="$(<"${ip_mon_pid_f}")"
        kill -0 "${ip_mon_pid}" 2>/dev/null ||
            die "ip monitor mock was not running before netmon stop"
        rm -f "${cfg_dir}/enabled"
        nm_pid="$(<"${run_dir}/netmon.pid")"
        kill -TERM "${nm_pid}" 2>/dev/null || true
        wait "${nm_pid}" 2>/dev/null || true
        for ((i = 0; i < 30; i++)); do
            kill -0 "${ip_mon_pid}" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "${ip_mon_pid}" 2>/dev/null; then
            kill -KILL "${ip_mon_pid}" 2>/dev/null || true
            die "killing netmon.pid left ip monitor child running"
        fi
        _ASUP_NETMON_PID=""
    )

    # 7e) uidrange 0-99999999 VPN rule, stale netId status/doctor, p2p_only roam
    (
        # shellcheck source=../lib/status_doctor.sh
        source "${REPO_ROOT}/lib/status_doctor.sh"

        cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0xc03e7/0xcffff uidrange 0-99999999 lookup ws-inet
EOF
        android_net_vpn_is_live 999 "ws-inet" ||
            die "vpn_is_live failed with uidrange 0-99999999"
        fw_uid_j="$(_status_collect_fw_json)"
        _assert_eq "true" "$(jq -r '.has_pref600' <<<"${fw_uid_j}")" \
            "_status_collect_fw_json matches uidrange 0-99999999 VPN rule"

        rm -f "${run_dir}/android_netid"
        _reset_log
        android_net_destroy_vpn
        _assert_contains "$(<"${call_log}")" "ndc network destroy 999" \
            "destroy_vpn destroys uidrange 0-99999999 orphan netId 999"

        # Missing netId in dumpsys dnsresolver / not live -> stale_netid
        printf '42424\n' >"${run_dir}/android_netid"
        cat >"${mock_state}/dumpsys_dns" <<'EOF'
netId=99999
  dnsServers=[127.0.53.1]

EOF
        dns_stale_j="$(_status_collect_dns_json)"
        _assert_eq "false" \
            "$(jq -r '.resolv_conf_stub_127_0_0_53' <<<"${dns_stale_j}")" \
            "missing netId in dumpsys sets stub_127_0_0_53=false"
        _assert_eq "stale_netid=42424" \
            "$(jq -r '.ws_inet_dns' <<<"${dns_stale_j}")" \
            "missing netId in dumpsys reports stale_netid=42424"

        : >"${mock_state}/dumpsys_dns"
        : >"${mock_state}/ip_rules_4"
        dns_dead_j="$(_status_collect_dns_json)"
        _assert_eq "false" \
            "$(jq -r '.resolv_conf_stub_127_0_0_53' <<<"${dns_dead_j}")" \
            "non-live netId without dumpsys sets stub_127_0_0_53=false"
        _assert_eq "stale_netid=42424" \
            "$(jq -r '.ws_inet_dns' <<<"${dns_dead_j}")" \
            "non-live netId without dumpsys reports stale_netid=42424"

        # shellcheck disable=SC2034
        declare -A doc_st=(
            [sync_status]="ok"
            [wg_p2p_up]="false"
            [ws_inet_enabled]="true"
            [dns_stub_ok]="false"
            [dns_ws_inet]="stale_netid=42424"
        )
        if (_doctor_check_sync_and_dns doc_st) 2>/dev/null; then
            die "_doctor_check_sync_and_dns accepted stale_netid=42424"
        fi

        # Full-Tunnel no-P2P requires live unbound in doctor.
        # shellcheck disable=SC2034
        declare -A doc_ub_st=(
            [sync_status]="inactive"
            [wg_p2p_up]="false"
            [ws_inet_enabled]="true"
            [dns_stub_ok]="true"
            [dns_ws_inet]="netId=42424 (dnsresolver)"
        )
        rm -f "${GCM_UNBOUND_PIDFILE}"
        if (_doctor_check_sync_and_dns doc_ub_st) 2>/dev/null; then
            die "_doctor_check_sync_and_dns accepted dead unbound (full-tunnel)"
        fi
        unbound -c "${GCM_UNBOUND_CONF}"
        _doctor_check_sync_and_dns doc_ub_st ||
            die "_doctor_check_sync_and_dns rejected live unbound (full-tunnel)"
        android_unbound_stop

        # android_rules_sync_p2p_only updates pref 500 on roam without 31000
        cat >"${GCM_ANDROID_RT_TABLES}" <<'EOF'
1025 wlan0
1026 rmnet_data0
EOF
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
        android_rules_sync_p2p_only 1 1
        _assert_contains "$(<"${mock_state}/ip_batch_v4")" \
            "lookup 1026 pref 500" \
            "android_rules_sync_p2p_only updates pref 500 on roam"

        # Invalid dumpsys output falls back to android_net_vpn_is_live, and
        # human status renders android_dns= instead of stub_127.0.0.53=.
        printf '42424\n' >"${run_dir}/android_netid"
        printf 'Service dnsresolver not found\n' >"${mock_state}/dumpsys_dns"
        cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0x1a5b8/0xffff lookup ws-inet
EOF
        # 0xa5b8 == 42424
        dns_fb_j="$(_status_collect_dns_json)"
        _assert_eq "true" \
            "$(jq -r '.resolv_conf_stub_127_0_0_53' <<<"${dns_fb_j}")" \
            "invalid dumpsys falls back to live netId=42424"
        _assert_eq "netId=42424" \
            "$(jq -r '.ws_inet_dns' <<<"${dns_fb_j}")" \
            "invalid dumpsys reports netId=42424 when live"

        : >"${mock_state}/ip_rules_4"
        dns_fb_dead="$(_status_collect_dns_json)"
        _assert_eq "stale_netid=42424" \
            "$(jq -r '.ws_inet_dns' <<<"${dns_fb_dead}")" \
            "invalid dumpsys reports stale_netid=42424 when not live"

        st_human="$(
            printf 'NetId: 42424\n  dnsServers=[127.0.53.1]\n' \
                >"${mock_state}/dumpsys_dns"
            "${REPO_ROOT}/bin/gcm" --dry-run -c "${cfg_dir}" \
                -s "${state_dir}" status
        )"
        _assert_contains "${st_human}" "android_dns=netId=42424" \
            "Android human status prints android_dns="
        _assert_not_contains "${st_human}" "stub_127.0.0.53=" \
            "Android human status omits stub_127.0.0.53="

        st_inactive_j='{"p2p_mode":"full_tunnel","ws_protocol":"wireguard",'
        st_inactive_j+='"ws_inet_enabled":true,"ws_inet":{"up":false,'
        st_inactive_j+='"kind":null,"mtu":0,"host":null},"ws_p2p":null,'
        st_inactive_j+='"wg_p2p":{"up":false,"mtu":0,"listen_port":0,'
        st_inactive_j+='"peers":[]},"direct_wan":null,"awg":{'
        st_inactive_j+='"module_loaded":false,"active":null},"firewall":{'
        st_inactive_j+='"table_present":false,"gcm_rule_count":0,'
        st_inactive_j+='"api_ips_count":0},"dns":{"mode":"robert",'
        st_inactive_j+='"resolv_conf_stub_127_0_0_53":false,'
        st_inactive_j+='"ws_inet_dns":""},"sync":{"status":"disabled",'
        st_inactive_j+='"revision":0}}'
        st_inactive="$(
            GCM_PLATFORM=android _print_status_human "${st_inactive_j}"
        )"
        _assert_contains "${st_inactive}" "android_dns=inactive" \
            "Android human status prints android_dns=inactive"
        _assert_not_contains "${st_inactive}" "stub_127.0.0.53=" \
            "Android human status omits stub_127.0.0.53= when dns empty"
    )

    # 7f) _reconcile_delta_ws_p2p_only / _reconcile_delta_full_tunnel guards
    (
        # shellcheck source=../lib/reconcile_delta.sh
        source "${REPO_ROOT}/lib/reconcile_delta.sh"

        d_log="${tmp_dir}/delta_trans.log"
        export HANDSHAKE_STALE_SEC=120
        WS_P2P_ENABLED=1
        _mock_prev_mode="ws_p2p_only"
        _mock_has_inet=0
        _mock_has_wsp2p=1
        reconcile_state_load() {
            local -n _ms="$1"
            _ms=(["p2p_mode"]="${_mock_prev_mode}" ["config_hash"]="h1")
        }
        gcm_p2p_netns() { printf -v "$1" '%s' ""; }
        wg_link_exists() {
            case "$1" in
            "${GCM_IF_INET}") ((_mock_has_inet == 1)) ;;
            "${GCM_IF_WSP2P}") ((_mock_has_wsp2p == 1)) ;;
            *) return 1 ;;
            esac
        }
        wg_link_kind() {
            if wg_link_exists "$1"; then
                printf 'wireguard\n'
            fi
        }
        wg_has_stale_handshake() { return 1; }
        reconcile_init_p2p_only() {
            printf 'init_p2p_only\n' >>"${d_log}"
        }
        reconcile_init_impl() {
            printf 'init_impl\n' >>"${d_log}"
        }
        refresh_ws_p2p_mtu() { return 0; }
        _reconcile_delta_p2p_and_apps() {
            printf 'delta_p2p\n' >>"${d_log}"
        }

        # Mode transition full_tunnel -> ws_p2p_only re-initializes.
        : >"${d_log}"
        _mock_prev_mode="full_tunnel"
        _mock_has_inet=1
        _reconcile_delta_ws_p2p_only "${cfg_dir}" "${state_dir}" \
            "wireguard" "h1" "" "" 0
        _assert_eq "init_p2p_only" "$(<"${d_log}")" \
            "full_tunnel -> ws_p2p_only triggers reconcile_init_p2p_only"

        # Mode transition ws_p2p_only -> full_tunnel re-initializes.
        : >"${d_log}"
        _mock_prev_mode="ws_p2p_only"
        _mock_has_inet=1
        _reconcile_delta_full_tunnel "${cfg_dir}" "${state_dir}" \
            "wireguard" "h1" "" "" 0 >/dev/null
        _assert_eq "init_impl" "$(<"${d_log}")" \
            "ws_p2p_only -> full_tunnel triggers reconcile_init_impl"

        # Leftover ws-p2p when WS_P2P_ENABLED=0 triggers teardown via init.
        : >"${d_log}"
        _mock_prev_mode="full_tunnel"
        WS_P2P_ENABLED=0
        _mock_has_inet=1
        _mock_has_wsp2p=1
        _reconcile_delta_full_tunnel "${cfg_dir}" "${state_dir}" \
            "wireguard" "h1" "" "" 0 >/dev/null 2>&1
        _assert_eq "init_impl" "$(<"${d_log}")" \
            "WS_P2P_ENABLED=0 with leftover ws-p2p triggers init"
    )

    # 7g) reconcile_init_p2p_only destroys Android VPN before ip link del,
    # and reconcile_delta_impl skips systemctl under INVOCATION_ID.
    (
        # shellcheck source=../lib/reconcile_delta.sh
        source "${REPO_ROOT}/lib/reconcile_delta.sh"
        export WS_INET_ENABLED=0
        export WS_P2P_ENABLED=1
        export P2P_DIRECT_WAN=0
        export WS_PROTOCOL="wireguard"
        rm -f "${cfg_dir}/wg_p2p.key" "${cfg_dir}/p2p.env"
        printf '42424\n' >"${run_dir}/android_netid"
        : >"${mock_state}/ip_rules_4"
        _reset_log
        clear_gcm_rules() { return 0; }
        fw_teardown() { return 0; }
        dns_require_resolved() { return 0; }
        dns_revert() { return 0; }
        rules_install_p2p_only() { return 0; }
        wg_wait_handshake_or_die() { return 0; }
        build_ws_p2p_json() { printf '{}'; }
        reconcile_persist_state() { return 0; }
        init_ws_p2p_transport() {
            local -n _p2p_out="$1"
            _p2p_out=(
                ["cidr_v4"]="10.0.0.0/8"
                ["peer_key"]="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            )
        }
        reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
        destroy_line="$(
            grep -n '^ndc network destroy 42424$' "${call_log}" |
                head -n 1 | cut -d: -f1 || true
        )"
        del_line="$(
            grep -n "^ip link del ${GCM_IF_INET}\$" "${call_log}" |
                head -n 1 | cut -d: -f1 || true
        )"
        [[ -n "${destroy_line}" && -n "${del_line}" ]] ||
            die "missing ndc destroy or ip link del in ${call_log}"
        ((destroy_line < del_line)) ||
            die "ndc network destroy (${destroy_line}) must precede" \
                "ip link del (${del_line})"
    )

    (
        # shellcheck source=../lib/reconcile_delta.sh
        source "${REPO_ROOT}/lib/reconcile_delta.sh"
        guard_log="${tmp_dir}/android_delta_systemctl.log"
        delta_hit="${tmp_dir}/android_delta_hit.log"
        : >"${guard_log}"
        : >"${delta_hit}"
        printf 'WS_INET_ENABLED=1\nWS_P2P_ENABLED=0\n' \
            >"${cfg_dir}/config.env"
        : >"${cfg_dir}/excludes.cidr"
        command -v systemctl >/dev/null 2>&1 ||
            die "expected systemctl stub on PATH"
        _reconcile_delta_full_tunnel() {
            printf 'full_tunnel\n' >>"${delta_hit}"
        }
        GCM_PLATFORM="android" INVOCATION_ID="test-inv-1" \
            TEST_DAEMON_GUARD_LOG="${guard_log}" reconcile_delta_impl
        _assert_eq "" "$(<"${guard_log}")" \
            "Android reconcile_delta_impl skips systemctl"
        _assert_eq "full_tunnel" "$(<"${delta_hit}")" \
            "Android reconcile_delta_impl runs delta path"
    )

    # 7h) gcm_api_ips_p2p leak counting, dynamic GCM_ANDROID_RULE_PREFS,
    #     and _doctor_check_full_tunnel pass/fail cases
    (
        # shellcheck source=../lib/status_doctor.sh
        source "${REPO_ROOT}/lib/status_doctor.sh"

        cat >"${mock_state}/api_ips_rules" <<'EOF'
-N gcm_api_ips
-A gcm_api_ips -d 198.51.100.10/32 -j ACCEPT
EOF
        cat >"${mock_state}/api_ips_p2p_rules" <<'EOF'
-N gcm_api_ips_p2p
-A gcm_api_ips_p2p -d 203.0.113.5/32 -j ACCEPT
-A gcm_api_ips_p2p -d 203.0.113.6/32 -j ACCEPT
EOF
        cat >"${mock_state}/ip_rules_4" <<'EOF'
50: from all to 10.255.255.0/24 lookup 51801
600: from all lookup 51801
13000: from all fwmark 0xc03e7/0xcffff lookup ws-inet
EOF
        fw_p2p_j="$(_status_collect_fw_json)"
        _assert_eq "3" "$(jq -r '.api_ips_count' <<<"${fw_p2p_j}")" \
            "_status_collect_fw_json sums gcm_api_ips and gcm_api_ips_p2p"
        _assert_eq "2" "$(jq -r '.gcm_rule_count' <<<"${fw_p2p_j}")" \
            "_status_collect_fw_json matches dynamic prefs 50 and 600"
        rm -f "${mock_state}/api_ips_rules" "${mock_state}/api_ips_p2p_rules"

        # _doctor_check_full_tunnel pass and fail cases
        # shellcheck disable=SC2034
        declare -A doc_ft_ok=(
            [ws_inet_up]="true"
            [ws_protocol]="wireguard"
            [ws_inet_kind]="wireguard"
            [ws_p2p_up]="false"
            [ws_p2p_kind]=""
            [fw_table_present]="true"
            [fw_api_ips_count]="0"
            [fw_rule_count]="2"
            [fw_has_pref600]="true"
        )
        _doctor_check_full_tunnel doc_ft_ok ||
            die "_doctor_check_full_tunnel rejected healthy Android state"

        doc_ft_ok[fw_api_ips_count]="1"
        ft_err="${tmp_dir}/doc_ft.err"
        if _doctor_check_full_tunnel doc_ft_ok 2>"${ft_err}"; then
            die "_doctor_check_full_tunnel accepted leaked api_ips_count=1"
        fi
        _assert_contains "$(<"${ft_err}")" "gcm_api_ips_p2p" \
            "_doctor_check_full_tunnel flags non-empty gcm_api_ips_p2p"

        # shellcheck disable=SC2034
        doc_ft_ok[fw_api_ips_count]="0"
        # shellcheck disable=SC2034
        doc_ft_ok[fw_rule_count]="1"
        if _doctor_check_full_tunnel doc_ft_ok 2>/dev/null; then
            die "_doctor_check_full_tunnel accepted fw_rule_count=1 (<2)"
        fi
    )

    # 7i) Default-logging diagnostics: netd, TCPMSS, DNS helper, build_tools
    (
        export GCM_DEBUG=0
        export GCM_VERBOSE=0

        # 1) netd failure text surfaced without GCM_DEBUG=1
        ndc_err="${tmp_dir}/diag_ndc.err"
        (
            ndc() {
                printf '500 0 Permission denied by netd\n'
                return 1
            }
            if android_net_create_vpn ws-inet _out_nid 2>"${ndc_err}"; then
                die "android_net_create_vpn succeeded on 500 netd error"
            fi
        )
        _assert_contains "$(<"${ndc_err}")" "Permission denied by netd" \
            "android_net_create_vpn surfaces netd error without debug"

        (
            ndc() {
                printf '500 0 Route table busy\n'
                return 1
            }
            if android_net_add_routes_and_users 12345 ws-inet 0 \
                full_tunnel 2>"${ndc_err}"; then
                die "android_net_add_routes_and_users succeeded on 500 error"
            fi
        )
        _assert_contains "$(<"${ndc_err}")" "Route table busy" \
            "android_net_add_routes_and_users surfaces netd error"

        # 2) TCPMSS fallback logs restore stderr warning in both functions
        mss_err="${tmp_dir}/diag_tcpmss.err"
        : >"${mock_state}/tcpmss_fail"
        android_fw_apply_ruleset "10.0.0.2/32" "" "198.19.240.1/32" 443 \
            2>"${mss_err}"
        _assert_contains "$(<"${mss_err}")" \
            "No chain/target/match by that name (TCPMSS)" \
            "android_fw_apply_ruleset warns with TCPMSS restore stderr"
        gcm_fp_clear wg_raw_pre
        : >"${mss_err}"
        android_fw_sync_wg_raw_pre "10.0.0.2/32" "" "198.19.240.1/32" 1 \
            2>"${mss_err}"
        _assert_contains "$(<"${mss_err}")" \
            "No chain/target/match by that name (TCPMSS)" \
            "android_fw_sync_wg_raw_pre warns with TCPMSS restore stderr"
        rm -f "${mock_state}/tcpmss_fail"

        # 3) gcm-android-helper resolve stderr warning with clean stdout
        dns_err="${tmp_dir}/diag_dns.err"
        printf 'getaddrinfo(api.example): Name or service not known\n' \
            >"${mock_state}/resolve_fail_err"
        dns_out="$(android_resolve_api_ips "api.example" 2>"${dns_err}")"
        rm -f "${mock_state}/resolve_fail_err"
        _assert_eq "" "${dns_out}" \
            "android_resolve_api_ips writes nothing to stdout on error"
        _assert_contains "$(<"${dns_err}")" \
            "Name or service not known" \
            "android_resolve_api_ips warns with helper stderr"

        # 4) android/build_tools.sh --unknown-flag prints error + usage
        bt_err="${tmp_dir}/diag_bt.err"
        if bash "${REPO_ROOT}/android/build_tools.sh" --unknown-flag \
            >/dev/null 2>"${bt_err}"; then
            die "build_tools.sh --unknown-flag exited 0"
        fi
        _assert_contains "$(<"${bt_err}")" "Unknown option: --unknown-flag" \
            "build_tools.sh reports unknown option on stderr"
        _assert_contains "$(<"${bt_err}")" "Usage: android/build_tools.sh" \
            "build_tools.sh prints usage to stderr on unknown option"
    )
)

printf 'All test_android_net_fw_dns.sh tests passed.\n'
