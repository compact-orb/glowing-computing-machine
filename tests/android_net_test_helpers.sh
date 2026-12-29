# shellcheck shell=bash
# Shared Android sandbox and mock stubs for tests/test_android_*.sh.

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

android_test_init_sandbox() {
    test_require_tools awk jq openssl

    # shellcheck disable=SC2034
    tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
    # shellcheck disable=SC2034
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

    _android_write_core_stubs
    _android_write_ipt_stubs
    _android_write_daemon_stubs

    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"
    # shellcheck source=../lib/android_fw.sh
    source "${REPO_ROOT}/lib/android_fw.sh"
    # shellcheck source=../lib/android_dns.sh
    source "${REPO_ROOT}/lib/android_dns.sh"
    # shellcheck source=../lib/android_supervisor.sh
    source "${REPO_ROOT}/lib/android_supervisor.sh"

    config_set_defaults
    gcm_push_trap "_android_cleanup_unbound_stub"
}

_android_cleanup_unbound_stub() {
    android_unbound_stop 2>/dev/null || true
}

_android_write_core_stubs() {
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
    if [[ -f "${MOCK_STATE_DIR}/ndc_create_fail" ]]; then
        printf '500 0 createNetwork() fatal\n'
        exit 1
    fi
    if [[ -f "${MOCK_STATE_DIR}/ndc_400_left" ]]; then
        rem="$(<"${MOCK_STATE_DIR}/ndc_400_left")"
        if ((rem > 0)); then
            printf '%s\n' "$((rem - 1))" >"${MOCK_STATE_DIR}/ndc_400_left"
            printf '400 0 createNetwork() failed (File exists)\n'
            exit 1
        fi
    fi
fi
if [[ "${1:-}" == "network" && "${2:-}" == "route" && "${3:-}" == "add" &&
    -f "${MOCK_STATE_DIR}/ndc_route_fail" ]]; then
    printf '400 0 route add failed\n'
    exit 1
fi
if [[ "${1:-}" == "network" && "${2:-}" == "users" && "${3:-}" == "add" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/ndc_users_fail" ]]; then
        printf '400 0 users add failed\n'
        exit 1
    fi
    if [[ "${5:-}" == "0-99999999" &&
        -f "${MOCK_STATE_DIR}/ndc_users_large_fail" ]]; then
        printf '400 0 invalid uid range\n'
        exit 1
    fi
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
if [[ "${1:-}" == "dns-set" && -f "${MOCK_STATE_DIR}/dns_set_fail" ]]; then
    exit 1
fi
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
    [[ -f "${MOCK_STATE_DIR}/ip_batch_v4_fail" ]] && exit 1
    exit 0
fi
if [[ "${1:-}" == "-6" && "${2:-}" == "-batch" && "${3:-}" == "-" ]]; then
    cat >"${MOCK_STATE_DIR}/ip_batch_v6"
    printf 'ip -6 -batch -\n' >>"${MOCK_CALL_LOG}"
    [[ -f "${MOCK_STATE_DIR}/ip_batch_v6_fail" ]] && exit 1
    exit 0
fi
if [[ "${1:-}" == "-4" && "${2:-}" == "-force" && "${3:-}" == "-batch" &&
    "${4:-}" == "-" ]]; then
    cat >"${MOCK_STATE_DIR}/ip_del_batch_v4"
    printf 'ip -4 -force -batch -\n' >>"${MOCK_CALL_LOG}"
    exit 0
fi
if [[ "${1:-}" == "-6" && "${2:-}" == "-force" && "${3:-}" == "-batch" &&
    "${4:-}" == "-" ]]; then
    cat >"${MOCK_STATE_DIR}/ip_del_batch_v6"
    printf 'ip -6 -force -batch -\n' >>"${MOCK_CALL_LOG}"
    exit 0
fi
if [[ "${1:-}" == "-4" && "${2:-}" == "rule" &&
    ("${3:-}" == "show" || "${3:-}" == "list") ]]; then
    if [[ "${3:-}" == "show" && -f "${MOCK_STATE_DIR}/log_rule_show" ]]; then
        printf 'ip -4 rule show\n' >>"${MOCK_STATE_DIR}/rule_show.log"
    fi
    [[ -f "${MOCK_STATE_DIR}/ip_rules_4" ]] &&
        cat "${MOCK_STATE_DIR}/ip_rules_4"
    exit 0
fi
if [[ "${1:-}" == "-6" && "${2:-}" == "rule" &&
    ("${3:-}" == "show" || "${3:-}" == "list") ]]; then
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
}

_android_write_ipt_stubs() {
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
if [[ "\${args_str}" == *" -C gcm_output "* ]]; then
    out_f="\${MOCK_STATE_DIR}/${name}_output_rules"
    if [[ -f "\${out_f}" ]]; then
        for tok in "--dport 853" "--dport 53"; do
            if [[ "\${args_str}" == *" \${tok} "* ]]; then
                proto="tcp"
                [[ "\${args_str}" == *" -p udp "* ]] && proto="udp"
                grep -Fq -- "-p \${proto}" "\${out_f}" &&
                    grep -Fq -- "\${tok}" "\${out_f}" && exit 0
            fi
        done
    fi
    exit 1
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

    local fam="" rbin=""
    for fam in v4 v6; do
        if [[ "${fam}" == "v4" ]]; then
            rbin="iptables-restore"
        else
            rbin="ip6tables-restore"
        fi
        stub_write "${rbin}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '${rbin} %s\n' "\$*" >>"\${MOCK_CALL_LOG}"
body="\$(cat)"
printf '%s\n' "\${body}" >"\${MOCK_STATE_DIR}/ipt_restore_${fam}"
if [[ "\${body}" == *"-F INPUT"* || "\${body}" == *"-F OUTPUT"* ||
    "\${body}" == *"-F FORWARD"* ]]; then
    printf 'Forbidden built-in chain flush\n' >&2
    exit 1
fi
if [[ -f "\${MOCK_STATE_DIR}/xtables_lock_fail" ]]; then
    printf 'Another app is currently holding the xtables lock.\n' >&2
    exit 4
fi
if [[ "\${body}" == *"-X "* &&
    -f "\${MOCK_STATE_DIR}/teardown_restore_fail" ]]; then
    printf 'teardown restore failed\n' >&2
    exit 1
fi
if [[ -f "\${MOCK_STATE_DIR}/ipt_restore_${fam}_fail" ]]; then
    printf 'simulated ${rbin} failure\n' >&2
    exit 1
fi
if [[ "\${body}" == *"TCPMSS"* && -f "\${MOCK_STATE_DIR}/tcpmss_fail" ]]; then
    printf '${rbin}: No chain/target/match by that name (TCPMSS)\n' >&2
    exit 1
fi
EOF
    done

    local sbin=""
    for fam in v4 v6; do
        if [[ "${fam}" == "v4" ]]; then
            sbin="iptables-save"
        else
            sbin="ip6tables-save"
        fi
        stub_write "${sbin}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [[ -f "\${MOCK_STATE_DIR}/log_ipt_save" ]]; then
    printf '${sbin} %s\n' "\$*" >>"\${MOCK_STATE_DIR}/ipt_save.log"
fi
if [[ -f "\${MOCK_STATE_DIR}/ipt_save_fail_all" ]]; then
    if [[ -f "\${MOCK_STATE_DIR}/ipt_save_fail_output" ]]; then
        cat "\${MOCK_STATE_DIR}/ipt_save_fail_output"
    fi
    rc="\$(<"\${MOCK_STATE_DIR}/ipt_save_fail_all")"
    exit "\${rc:-1}"
fi
src="\${MOCK_STATE_DIR}/ipt_save_${fam}"
[[ -f "\${src}" ]] || exit 0
if [[ "\${1:-}" == "-t" && -n "\${2:-}" ]]; then
    if [[ -f "\${MOCK_STATE_DIR}/ipt_save_partial_\${2}" ]]; then
        cat "\${MOCK_STATE_DIR}/ipt_save_partial_\${2}"
    fi
    if [[ -f "\${MOCK_STATE_DIR}/ipt_save_t_fail" ]] ||
        [[ -f "\${MOCK_STATE_DIR}/ipt_save_fail_tbl_\${2}" ]]; then
        exit 1
    fi
    if [[ -f "\${MOCK_STATE_DIR}/ipt_save_ignore_t" ]]; then
        cat "\${src}"
        exit 0
    fi
    awk -v want="\${2}" '
        /^\*/ { on = (substr(\$0, 2) == want) }
        on { print }
        \$0 == "COMMIT" && on { on = 0 }
    ' "\${src}"
    exit 0
fi
if [[ -f "\${MOCK_STATE_DIR}/ipt_save_unfiltered_fail" ]]; then
    exit 1
fi
cat "\${src}"
EOF
    done
}

_android_write_daemon_stubs() {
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
if [[ "${1:-}" == "dnsresolver" ]]; then
    if [[ -f "${MOCK_STATE_DIR}/dumpsys_dns_fail" ]]; then
        exit 1
    fi
    if [[ -f "${MOCK_STATE_DIR}/dumpsys_dns_big" ]]; then
        printf 'NetId: 101\n  dnsServers=[10.0.2.3, 8.8.8.8]\n\n'
        printf 'DNS event log:\n'
        awk 'BEGIN {
            for (i = 0; i < 6000; i++) {
                printf "12-27 00:00:00.000 DnsEvent netId=101 line=%06d\n", i
            }
        }'
        exit 0
    fi
    if [[ -f "${MOCK_STATE_DIR}/dumpsys_dns" ]]; then
        cat "${MOCK_STATE_DIR}/dumpsys_dns"
    fi
elif [[ "${1:-}" == "connectivity" && -f "${MOCK_STATE_DIR}/dumpsys_conn" ]]
then
    cat "${MOCK_STATE_DIR}/dumpsys_conn"
fi
EOF
}
