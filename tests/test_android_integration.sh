#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./android_net_test_helpers.sh
source "$(
    dirname "$(realpath "${BASH_SOURCE[0]}")"
)/android_net_test_helpers.sh"

tmp_dir="" mock_state="" cfg_dir="" state_dir="" run_dir="" call_log=""
android_test_init_sandbox

# === 1. p2p_notify_android_supervisor, status -j, --help, dry-run ===
(
    # shellcheck source=../lib/p2p_proto.sh
    source "${REPO_ROOT}/lib/p2p_proto.sh"

    sleep 10 &
    non_gcm_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${non_gcm_pid}"
    printf '%s\n' "${non_gcm_pid}" >"${run_dir}/supervisor.pid"
    p2p_notify_android_supervisor
    kill -0 "${non_gcm_pid}" 2>/dev/null ||
        die "SIGUSR1 was sent to non-gcm process"

    sig_f="${tmp_dir}/sup.usr1"
    sup_ready="${tmp_dir}/sup.ready"
    sup_script="${tmp_dir}/gcm_sup_mock.sh"
    rm -f "${sig_f}" "${sup_ready}"
    cat >"${sup_script}" <<EOF
#!/usr/bin/env bash
trap 'printf "usr1\n" >"${sig_f}"; exit 0' USR1
: >"${sup_ready}"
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
    for ((i = 0; i < 60; i++)); do
        [[ -e "${sup_ready}" ]] && break
        kill -0 "${gcm_sup_pid}" 2>/dev/null ||
            die "gcm_sup_mock exited before becoming ready"
        sleep 0.05
    done
    [[ -e "${sup_ready}" ]] ||
        die "Timed out waiting for gcm_sup_mock readiness"
    p2p_notify_android_supervisor
    for ((i = 0; i < 40; i++)); do
        [[ -s "${sig_f}" ]] && break
        sleep 0.05
    done
    _assert_eq "usr1" "$(<"${sig_f}")" \
        "p2p_notify_android_supervisor sent SIGUSR1 to gcm supervisor"

    help_lin="$(GCM_PLATFORM=linux "${REPO_ROOT}/bin/gcm" --help)"
    help_and="$(GCM_PLATFORM=android "${REPO_ROOT}/bin/gcm" --help)"
    _assert_contains "${help_lin}" "  app " \
        "bin/gcm --help lists app subcommand on Linux"
    _assert_not_contains "${help_and}" "  app " \
        "bin/gcm --help omits app subcommand on Android"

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

# === 2. gcm_pidfile_matches, supervisor.lock guard, stray cleanup ===
(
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

    # android_supervisor_run single-instance supervisor.lock guard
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

    rm -f "${cfg_dir}/enabled" "${run_dir}/supervisor.pid"
    _GCM_ANDROID_CONNECT_SPAWNED=1 android_supervisor_run 0
    [[ ! -e "${cfg_dir}/enabled" && ! -e "${run_dir}/supervisor.pid" ]] ||
        die "spawned supervisor recreated enabled or left supervisor.pid"

    # android_cmd_disconnect cleans up stray gcm connect --foreground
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
    stray_ready=0
    for ((i = 0; i < 60; i++)); do
        cmd_chk="$(tr '\0' ' ' <"/proc/${stray_pid}/cmdline" 2>/dev/null ||
            true)"
        if [[ "${cmd_chk}" == *gcm* &&
            "${cmd_chk}" == *"connect --foreground"* &&
            "${cmd_chk}" == *"${cfg_dir}"* ]]; then
            stray_ready=1
            break
        fi
        kill -0 "${stray_pid}" 2>/dev/null ||
            die "Stray gcm mock exited before cmdline became ready"
        sleep 0.05
    done
    ((stray_ready == 1)) ||
        die "Timed out waiting for stray gcm mock cmdline"

    android_cmd_disconnect 0
    if kill -0 "${stray_pid}" 2>/dev/null; then
        die "android_cmd_disconnect left stray gcm process running"
    fi
    [[ ! -e "${cfg_dir}/enabled" ]] ||
        die "android_cmd_disconnect left enabled marker"
    _assert_eq "teardown_called" "$(<"${disc_teardown_log}")" \
        "android_cmd_disconnect called teardown_system_impl"

    # Batched teardown in _asup_stop_pid_tree, _asup_cleanup, disconnect.
    (
        _real_gcd_def="$(declare -f gcm_collect_descendants)"
        eval "_real_${_real_gcd_def}"
        gcd_calls=0
        gcm_collect_descendants() {
            gcd_calls=$((gcd_calls + 1))
            _real_gcm_collect_descendants "$@"
        }

        # Invalid/empty PIDs return 0 with zero scans.
        android_sup_stop_pid_tree "" "0" "abc"
        _assert_eq "0" "${gcd_calls}" \
            "android_sup_stop_pid_tree skips scan on invalid/empty PIDs"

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

# === 3. Sync rotation, netmon, status/doctor & reconcile transitions ===
(
    export GCM_DRY_RUN=0
    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=1
    export GCM_EXCLUDES_V4=()
    export GCM_EXCLUDES_V6=()

    # _asup_sync_reconcile token rotation skips backoff and restarts sync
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
        export P2P_SYNC_MODE="sse"
        printf 'token-rotated-1\n' >"${cfg_dir}/p2p.token"
        _ASUP_SYNC_AUTH_ERR=1
        _ASUP_SYNC_TOK_SUM="old-sum"
        _ASUP_SYNC_FAILS=4
        _ASUP_SYNC_NEXT_TS=$((SECONDS + 60))
        _ASUP_SYNC_PID=""
        android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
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

        old_sync_pid="${_ASUP_SYNC_PID}"
        rm -f "${sync_started}"
        printf 'token-rotated-2\n' >"${cfg_dir}/p2p.token"
        android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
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

    # _asup_start_netmon ignores self/rule events and cleans up ip monitor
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

    # uidrange 0-99999999 VPN rule, stale netId status/doctor
    (
        # shellcheck source=../lib/status_doctor.sh
        source "${REPO_ROOT}/lib/status_doctor.sh"

        cat >"${mock_state}/ip_rules_4" <<'EOF'
600: from all not fwmark 0x05020000/0x0f020000 lookup 51801
13000: from all fwmark 0xc03e7/0xcffff uidrange 0-99999999 lookup ws-inet
EOF
        android_net_vpn_is_live 999 "ws-inet" ||
            die "vpn_is_live failed with uidrange 0-99999999"
        fw_uid_j="$(_status_collect_fw_json)"
        _assert_eq "true" "$(jq -r '.has_pref600' <<<"${fw_uid_j}")" \
            "_status_collect_fw_json matches pref 600 + uidrange VPN rule"

        cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0xc03e7/0xcffff uidrange 0-99999999 lookup ws-inet
EOF
        fw_uid_j="$(_status_collect_fw_json)"
        _assert_eq "false" "$(jq -r '.has_pref600' <<<"${fw_uid_j}")" \
            "_status_collect_fw_json flags missing pref 600 on Android"

        cat >"${mock_state}/ip_rules_4" <<'EOF'
600: from all not fwmark 0x05020000/0x0f020000 lookup 51801
EOF
        fw_uid_j="$(_status_collect_fw_json)"
        _assert_eq "false" "$(jq -r '.has_pref600' <<<"${fw_uid_j}")" \
            "_status_collect_fw_json flags missing ndc VPN rule on Android"

        cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0xc03e7/0xcffff uidrange 0-99999999 lookup ws-inet
EOF

        rm -f "${run_dir}/android_netid"
        _reset_log
        android_net_destroy_vpn
        _assert_contains "$(<"${call_log}")" "ndc network destroy 999" \
            "destroy_vpn destroys uidrange 0-99999999 orphan netId 999"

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

        for log_hdr in "Log:" "Event log:" "PrivateDnsLog:"; do
            printf 'NetId: 100\n  dnsServers=[8.8.8.8]\n\n%s\nNetId: 42424\n' \
                "${log_hdr}" >"${mock_state}/dumpsys_dns"
            printf '  dnsServers=[127.0.53.1]\n' >>"${mock_state}/dumpsys_dns"
            dns_log_j="$(_status_collect_dns_json)"
            _assert_eq "false" \
                "$(jq -r '.resolv_conf_stub_127_0_0_53' <<<"${dns_log_j}")" \
                "trailing ${log_hdr} netId sets stub_127_0_0_53=false"
            _assert_eq "stale_netid=42424" \
                "$(jq -r '.ws_inet_dns' <<<"${dns_log_j}")" \
                "trailing ${log_hdr} netId reports stale_netid=42424"
        done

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

        printf '42424\n' >"${run_dir}/android_netid"
        printf 'Service dnsresolver not found\n' >"${mock_state}/dumpsys_dns"
        cat >"${mock_state}/ip_rules_4" <<'EOF'
13000: from all fwmark 0x1a5b8/0xffff lookup ws-inet
EOF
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

    # _reconcile_delta_ws_p2p_only / _reconcile_delta_full_tunnel guards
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

        : >"${d_log}"
        _mock_prev_mode="full_tunnel"
        _mock_has_inet=1
        _reconcile_delta_ws_p2p_only "${cfg_dir}" "${state_dir}" \
            "wireguard" "h1" "" "" 0
        _assert_eq "init_p2p_only" "$(<"${d_log}")" \
            "full_tunnel -> ws_p2p_only triggers reconcile_init_p2p_only"

        : >"${d_log}"
        _mock_prev_mode="ws_p2p_only"
        _mock_has_inet=1
        _reconcile_delta_full_tunnel "${cfg_dir}" "${state_dir}" \
            "wireguard" "h1" "" "" 0 >/dev/null
        _assert_eq "init_impl" "$(<"${d_log}")" \
            "ws_p2p_only -> full_tunnel triggers reconcile_init_impl"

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

    # reconcile_init_p2p_only destroys Android VPN before ip link del,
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
        printf '249\t172.64.36.1,172.64.36.2\tbbrouter\n' \
            >"${run_dir}/android_phys_dns"
        cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)
  search domains: gcm.internal
EOF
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
        p2p_dns_line="$(
            grep -n '^gcm-android-helper dns-set 249 172\.64\.36\.1' \
                "${call_log}" | head -n 1 | cut -d: -f1 || true
        )"
        destroy_line="$(
            grep -n '^ndc network destroy 42424$' "${call_log}" |
                head -n 1 | cut -d: -f1 || true
        )"
        del_line="$(
            grep -n "^ip link del ${GCM_IF_INET}\$" "${call_log}" |
                head -n 1 | cut -d: -f1 || true
        )"
        [[ -n "${p2p_dns_line}" && -n "${destroy_line}" &&
            -n "${del_line}" ]] ||
            die "missing dns-set, ndc destroy, or ip link del in ${call_log}"
        ((p2p_dns_line < del_line)) ||
            die "dns-set (${p2p_dns_line}) must precede" \
                "ip link del (${del_line})"
        ((destroy_line < del_line)) ||
            die "ndc network destroy (${destroy_line}) must precede" \
                "ip link del (${del_line})"
        [[ ! -e "${run_dir}/android_phys_dns" ]] ||
            die "ws_p2p_only left android_phys_dns behind"
        _assert_eq "1" \
            "$(grep -c '^ndc network destroy ' "${call_log}")" \
            "ws_p2p_only calls ndc network destroy once"
        _assert_eq "1" \
            "$(grep -c '^gcm-android-helper dns-set ' "${call_log}")" \
            "ws_p2p_only calls gcm-android-helper dns-set once"
        rm -f "${mock_state}/dumpsys_dns"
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

        # 5) recover_begin with empty API cache suspends pref 50/600 and
        # restores physical DNS before fw_resolve_api_ips.
        # shellcheck source=../lib/wg_recover.sh
        source "${REPO_ROOT}/lib/wg_recover.sh"
        rm -f "${state_dir}/tunnels.json"
        printf '999\n' >"${run_dir}/android_netid"
        printf '249\t172.64.36.1,172.64.36.2\tbbrouter\n' \
            >"${run_dir}/android_phys_dns"
        cat >"${mock_state}/ip_rules_4" <<'EOF'
50: from all to 10.255.255.0/24 lookup 51801
600: from all not fwmark 0x05020000/0x0f020000 lookup 51801
13000: from all fwmark 0xc03e7/0xcffff lookup ws-inet
EOF
        cat >"${mock_state}/dumpsys_dns" <<'EOF'
NetId: 249
  DNS servers: # IP
    127.0.53.1 (1, 1)
  search domains: gcm.internal
EOF
        _reset_log
        rm -f "${mock_state}/ip_del_batch_v4"
        fw_apply_ruleset() { :; }
        fw_temp_allow_boot_dns() {
            printf 'fw_temp_allow_boot_dns\n' >>"${MOCK_CALL_LOG}"
        }
        # shellcheck disable=SC2034
        declare -a rec_ips=()
        recover_begin rec_ips "${state_dir}"
        recover_end
        _assert_contains "$(<"${mock_state}/ip_del_batch_v4")" \
            "rule del pref 600" \
            "recover_begin suspends pref 600 before resolving API IPs"
        _assert_contains "$(<"${call_log}")" \
            "ndc network destroy 999" \
            "recover_begin destroys active VPN netId before resolve"
        restore_ln="$(
            grep -n '^gcm-android-helper dns-set 249 172\.64\.36\.1' \
                "${call_log}" | head -n 1 | cut -d: -f1 || true
        )"
        resolve_ln="$(
            grep -n '^gcm-android-helper resolve ' \
                "${call_log}" | head -n 1 | cut -d: -f1 || true
        )"
        [[ -n "${restore_ln}" && -n "${resolve_ln}" &&
            "${restore_ln}" -lt "${resolve_ln}" ]] ||
            die "recover_begin must restore physical DNS before resolve"
        [[ ! -e "${run_dir}/android_phys_dns" ]] ||
            die "recover_begin left android_phys_dns behind"
        _assert_eq "1" \
            "$(grep -c '^ndc network destroy ' "${call_log}")" \
            "recover_begin cache miss calls ndc network destroy once"
        _assert_eq "1" \
            "$(grep -c '^gcm-android-helper dns-set ' "${call_log}")" \
            "recover_begin cache miss calls gcm-android-helper dns-set once"
        _assert_eq "1" \
            "$(grep -c '^ip -4 -force -batch -$' "${call_log}")" \
            "recover_begin cache miss suspends catch-all rules once"

        # 5b) recover_begin with cached API IPs still suspends catch-all,
        # destroys VPN, and restores physical DNS once each.
        cat >"${state_dir}/tunnels.json" <<'EOF'
{"api_ips":["198.51.100.20"]}
EOF
        printf '999\n' >"${run_dir}/android_netid"
        printf '249\t172.64.36.1,172.64.36.2\tbbrouter\n' \
            >"${run_dir}/android_phys_dns"
        cat >"${mock_state}/ip_rules_4" <<'EOF'
50: from all to 10.255.255.0/24 lookup 51801
600: from all not fwmark 0x05020000/0x0f020000 lookup 51801
13000: from all fwmark 0xc03e7/0xcffff lookup ws-inet
EOF
        _reset_log
        rm -f "${mock_state}/ip_del_batch_v4"
        # shellcheck disable=SC2034
        declare -a rec_hit_ips=()
        recover_begin rec_hit_ips "${state_dir}"
        recover_end
        rm -f "${state_dir}/tunnels.json"
        _assert_eq "1" \
            "$(grep -c '^ndc network destroy ' "${call_log}")" \
            "recover_begin cache hit calls ndc network destroy once"
        _assert_eq "1" \
            "$(grep -c '^gcm-android-helper dns-set ' "${call_log}")" \
            "recover_begin cache hit calls gcm-android-helper dns-set once"
        _assert_eq "1" \
            "$(grep -c '^ip -4 -force -batch -$' "${call_log}")" \
            "recover_begin cache hit suspends catch-all rules once"

        # 6) reconcile_init_p2p_only in direct_wan mode restores physical DNS
        # even when has_wg_p2p=0 (no wg_p2p.key).
        # shellcheck source=../lib/reconcile_init.sh
        source "${REPO_ROOT}/lib/reconcile_init.sh"
        (
            export WS_INET_ENABLED=0
            export WS_P2P_ENABLED=0
            export P2P_DIRECT_WAN=1
            export P2P_ASSIGNED_IP=""
            rm -f "${cfg_dir}/wg_p2p.key" "${cfg_dir}/p2p.env"
            printf '999\n' >"${run_dir}/android_netid"
            printf '249\t172.64.36.1,172.64.36.2\tbbrouter\n' \
                >"${run_dir}/android_phys_dns"
            fw_teardown() { :; }
            rules_install_p2p_only() { :; }
            reconcile_persist_state() { :; }
            _reset_log
            reconcile_init_p2p_only "${cfg_dir}" "${state_dir}"
            dw_exp="gcm-android-helper dns-set 249 "
            dw_exp+="172.64.36.1,172.64.36.2 bbrouter"
            _assert_contains "$(<"${call_log}")" "${dw_exp}" \
                "direct_wan p2p_only restores physical DNS"
            _assert_contains "$(<"${call_log}")" \
                "ndc network destroy 999" \
                "direct_wan p2p_only destroys active VPN netId"
            [[ ! -e "${run_dir}/android_phys_dns" ]] ||
                die "direct_wan p2p_only left android_phys_dns behind"
            _assert_eq "1" \
                "$(grep -c '^ndc network destroy ' "${call_log}")" \
                "direct_wan p2p_only calls ndc network destroy once"
            _assert_eq "1" \
                "$(grep -c '^gcm-android-helper dns-set ' "${call_log}")" \
                "direct_wan p2p_only calls gcm-android-helper dns-set once"
            dw_dns_ln="$(
                grep -n '^gcm-android-helper dns-set 249 172\.64\.36\.1' \
                    "${call_log}" | head -n 1 | cut -d: -f1 || true
            )"
            dw_destroy_ln="$(
                grep -n '^ndc network destroy 999$' "${call_log}" |
                    head -n 1 | cut -d: -f1 || true
            )"
            dw_del_ln="$(
                grep -n "^ip link del ${GCM_IF_INET}\$" "${call_log}" |
                    head -n 1 | cut -d: -f1 || true
            )"
            [[ -n "${dw_dns_ln}" && -n "${dw_destroy_ln}" &&
                -n "${dw_del_ln}" && "${dw_dns_ln}" -lt "${dw_del_ln}" &&
                "${dw_destroy_ln}" -lt "${dw_del_ln}" ]] ||
                die "direct_wan must restore DNS and destroy VPN before del"
        )
        rm -f "${mock_state}/dumpsys_dns"
    )
)

printf 'All test_android_integration.sh tests passed.\n'
