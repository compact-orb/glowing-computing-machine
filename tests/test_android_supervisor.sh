#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

# shellcheck disable=SC2034
tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
# shellcheck disable=SC2034
mock_state="" call_log=""
test_init_sandbox

export GCM_PLATFORM="android"
export GCM_ANDROID_HAS_NETNS=1

# shellcheck source=../lib/android_supervisor.sh
source "${REPO_ROOT}/lib/android_supervisor.sh"
config_set_defaults

_asup_wait_file_ready() {
    local path="$1" pid="$2" label="${3:-process}" i=0
    for ((i = 0; i < 60; i++)); do
        [[ -e "${path}" ]] && return 0
        kill -0 "${pid}" 2>/dev/null ||
            die "${label} exited before becoming ready"
        sleep 0.05
    done
    [[ -e "${path}" ]] || die "Timed out waiting for ${label} readiness"
}

_asup_wait_proc_cmdline() {
    local pid="$1" needle="$2" label="${3:-process}" i=0 cmd=""
    for ((i = 0; i < 60; i++)); do
        cmd="$(tr '\0' ' ' <"/proc/${pid}/cmdline" 2>/dev/null || true)"
        [[ "${cmd}" == *"${needle}"* ]] && return 0
        kill -0 "${pid}" 2>/dev/null ||
            die "${label} exited before cmdline became ready"
        sleep 0.05
    done
    die "Timed out waiting for ${label} cmdline (${needle})"
}

# === 1. _asup_init_loop: exponential backoff, wg warning, SIGUSR1 reset ===
(
    init_calls="${tmp_dir}/init_calls.log"
    sleep_calls="${tmp_dir}/init_sleeps.log"
    init_err="${tmp_dir}/init_err.log"
    : >"${init_calls}"
    : >"${sleep_calls}"
    : >"${init_err}"
    printf '1\n' >"${cfg_dir}/enabled"

    init_attempt=0
    gcm_find_wg_bin() { return 1; }
    gcm_interruptible_sleep() {
        printf '%s\n' "$1" >>"${sleep_calls}"
        return 0
    }
    gcm_cmd_reconcile() {
        printf '%s\n' "$*" >>"${init_calls}"
        return 1
    }
    _asup_run_reconcile_child() {
        init_attempt=$((init_attempt + 1))
        printf 'attempt=%d args=%s\n' "${init_attempt}" "$*" >>"${init_calls}"
        # Succeed on 7th attempt: sleeps 2,4,8,16,30 -> waited=60 -> wg warn,
        # then SIGUSR1 resets backoff to 2 before final success.
        if ((init_attempt == 6)); then
            _GCM_SIGUSR1_DIRTY=1
            return 1
        fi
        if ((init_attempt >= 7)); then
            return 0
        fi
        return 1
    }

    _GCM_SIGUSR1_DIRTY=0
    _asup_init_loop "${cfg_dir}" 9 2>"${init_err}" ||
        die "_asup_init_loop failed unexpectedly"

    expected_sleeps=$'2\n4\n8\n16\n30\n1'
    _assert_eq "${expected_sleeps}" "$(<"${sleep_calls}")" \
        "_asup_init_loop backoff sequence 2,4,8,16,30 then SIGUSR1 1s reset"
    _assert_contains "$(<"${init_err}")" "wg CLI unavailable after 60s" \
        "_asup_init_loop warns once wg CLI unavailable >=60s"
    _assert_eq "1" "$(grep -c 'wg CLI unavailable' "${init_err}")" \
        "_asup_init_loop emits wg warning only once"
)
printf 'PASS: _asup_init_loop backoff, wg warning, and SIGUSR1 reset.\n'

# === 2. _asup_next_sleep_sec and _asup_delta_loop scheduling ===
_assert_eq "45" "$(_asup_next_sleep_sec 100 145 0)" \
    "next_sleep uses poll deadline when sync_next_ts=0"
_assert_eq "4" "$(_asup_next_sleep_sec 100 145 104)" \
    "next_sleep wakes early at sync_next_ts"
_assert_eq "10" "$(_asup_next_sleep_sec 100 110 130)" \
    "next_sleep uses poll deadline when earlier than sync_next_ts"
_assert_eq "0" "$(_asup_next_sleep_sec 150 145 0)" \
    "next_sleep clamps negative remaining to 0"

(
    delta_log="${tmp_dir}/delta_loop.log"
    sync_log="${tmp_dir}/delta_sync.log"
    sleep_log="${tmp_dir}/delta_sleep.log"
    : >"${delta_log}"
    : >"${sync_log}"
    : >"${sleep_log}"
    printf '1\n' >"${cfg_dir}/enabled"

    export GCM_SUPERVISOR_POLL_SEC=45
    _GCM_SIGUSR1_DIRTY=0
    _ASUP_SYNC_PID=""
    _ASUP_SYNC_AUTH_ERR=0
    _ASUP_SYNC_NEXT_TS=0

    sync_step=0
    android_sup_sync_reconcile() {
        sync_step=$((sync_step + 1))
        printf 'sync=%d ts=%d\n' "${sync_step}" "${SECONDS}" >>"${sync_log}"
        if ((sync_step == 1)); then
            # Schedule a 4s sync retry well before 45s poll deadline.
            _ASUP_SYNC_PID=""
            _ASUP_SYNC_NEXT_TS=$((SECONDS + 4))
        elif ((sync_step == 2)); then
            # Retry ran at +4s; now simulate running sync.
            _ASUP_SYNC_PID="99999"
            _ASUP_SYNC_NEXT_TS=0
        elif ((sync_step == 3)); then
            # Trigger SIGUSR1 force refresh on next iteration.
            _GCM_SIGUSR1_DIRTY=1
        fi
    }
    gcm_interruptible_sleep() {
        printf '%s\n' "$1" >>"${sleep_log}"
        SECONDS=$((SECONDS + $1))
        return 0
    }
    delta_count=0
    _asup_run_reconcile_child() {
        delta_count=$((delta_count + 1))
        printf 'force=%s args=%s\n' "$2" "$3" >>"${delta_log}"
        if ((delta_count >= 2)); then
            rm -f "${cfg_dir}/enabled"
        fi
        return 0
    }

    _asup_delta_loop "${cfg_dir}" "${run_dir}" 9

    _assert_eq $'4\n41' "$(<"${sleep_log}")" \
        "delta_loop sleeps 4s for sync retry then 41s to poll deadline"
    _assert_eq $'force=0 args=--delta\nforce=1 args=--delta' \
        "$(<"${delta_log}")" \
        "delta_loop skips early delta on sync wake and honors SIGUSR1 force"
    _assert_eq "3" "${sync_step}" \
        "delta_loop called android_sup_sync_reconcile on retry wake and polls"
)
printf 'PASS: _asup_delta_loop sync retry wakeup, polling, and SIGUSR1.\n'

# === 3. _asup_sync_reconcile: exit-78 halt, non-78 backoff, token removal ===
(
    sync_err="${tmp_dir}/sync_err.log"
    sync_stub="${tmp_dir}/gcm_sync_exit"
    sync_rc_f="${mock_state}/sync_exit_rc"
    : >"${sync_err}"

    cat >"${sync_stub}" <<EOF
#!/usr/bin/env bash
rc="\$(<"${sync_rc_f}")"
exit "\${rc}"
EOF
    chmod 0755 "${sync_stub}"
    export GCM_BIN="${sync_stub}"
    export P2P_SYNC_MODE="sse"

    # Non-78 exit triggers exponential backoff (2s, 4s).
    printf 'tok-a\n' >"${cfg_dir}/p2p.token"
    printf '1\n' >"${sync_rc_f}"
    _ASUP_SYNC_PID=""
    _ASUP_SYNC_AUTH_ERR=0
    _ASUP_SYNC_TOK_SUM=""
    _ASUP_SYNC_FAILS=0
    _ASUP_SYNC_NEXT_TS=0

    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    [[ -n "${_ASUP_SYNC_PID}" ]] || die "sync did not start"
    wait "${_ASUP_SYNC_PID}" || true
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${sync_err}"
    _assert_eq "1" "${_ASUP_SYNC_FAILS}" "non-78 increments _ASUP_SYNC_FAILS"
    _assert_eq "0" "${_ASUP_SYNC_AUTH_ERR}" "non-78 leaves auth_err=0"
    _assert_contains "$(<"${sync_err}")" "retrying in 2s" \
        "first non-78 backoff is 2s"
    ((_ASUP_SYNC_NEXT_TS > SECONDS)) ||
        die "expected _ASUP_SYNC_NEXT_TS > SECONDS after non-78"

    # Advance past backoff, fail again -> 4s backoff.
    SECONDS=$((_ASUP_SYNC_NEXT_TS + 1))
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    wait "${_ASUP_SYNC_PID}" || true
    : >"${sync_err}"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${sync_err}"
    _assert_eq "2" "${_ASUP_SYNC_FAILS}" "second non-78 increments fails to 2"
    _assert_contains "$(<"${sync_err}")" "retrying in 4s" \
        "second non-78 backoff is 4s"

    # Exit 78 sets _ASUP_SYNC_AUTH_ERR=1 and halts restarts.
    SECONDS=$((_ASUP_SYNC_NEXT_TS + 1))
    printf '78\n' >"${sync_rc_f}"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    wait "${_ASUP_SYNC_PID}" || true
    : >"${sync_err}"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${sync_err}"
    _assert_eq "1" "${_ASUP_SYNC_AUTH_ERR}" "exit 78 sets _ASUP_SYNC_AUTH_ERR=1"
    _assert_contains "$(<"${sync_err}")" "exit 78 auth_error" \
        "exit 78 logs auth_error"
    _assert_contains "$(<"${sync_err}")" \
        "gcm p2p sync rejected (exit 78 auth_error)" \
        "SSE exit 78 logs gcm p2p sync label"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    _assert_eq "" "${_ASUP_SYNC_PID}" "auth_error halts further sync spawns"

    # Removing p2p.token stops live sync child and resets state.
    cat >"${sync_stub}" <<'EOF'
#!/usr/bin/env bash
while true; do
    sleep 5 &
    wait "$!" || true
done
EOF
    chmod 0755 "${sync_stub}"
    printf 'tok-live\n' >"${cfg_dir}/p2p.token"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    live_spid="${_ASUP_SYNC_PID}"
    [[ -n "${live_spid}" ]] || die "live sync did not start after token change"
    gcm_push_trap "gcm_terminate_pids ${live_spid}"
    rm -f "${cfg_dir}/p2p.token"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    if kill -0 "${live_spid}" 2>/dev/null; then
        die "p2p.token removal left sync child alive"
    fi
    _assert_eq "" "${_ASUP_SYNC_PID}" "p2p.token removal clears _ASUP_SYNC_PID"
    _assert_eq "0" "${_ASUP_SYNC_AUTH_ERR}" "p2p.token removal resets auth_err"
    _assert_eq "0" "${_ASUP_SYNC_FAILS}" "p2p.token removal resets fails"
    [[ ! -e "${run_dir}/sync.pid" ]] || die "p2p.token removal left sync.pid"
)
printf 'PASS: _asup_sync_reconcile exit-78, backoff, and token removal.\n'

# === 3b. _asup_sync_reconcile: Android async poll mode and mode switching ===
(
    poll_err="${tmp_dir}/poll_err.log"
    poll_args="${tmp_dir}/poll_args.log"
    poll_stub="${tmp_dir}/gcm_poll_stub"
    poll_rc_f="${mock_state}/poll_exit_rc"
    poll_rev_f="${mock_state}/poll_next_rev"
    poll_sync_st="${tmp_dir}/poll_sync_state"
    mkdir -p "${poll_sync_st}"
    export GCM_SYNC_STATE_DIR="${poll_sync_st}"
    : >"${poll_err}"
    : >"${poll_args}"
    : >"${poll_rev_f}"

    cat >"${poll_stub}" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${poll_args}"
next_rev="\$(<"${poll_rev_f}")"
if [[ -n "\${next_rev}" ]]; then
    printf '%s\n' "\${next_rev}" >"${poll_sync_st}/last_event_id"
fi
rc="\$(<"${poll_rc_f}")"
exit "\${rc}"
EOF
    chmod 0755 "${poll_stub}"
    export GCM_BIN="${poll_stub}"
    export P2P_SYNC_MODE="poll"
    export P2P_POLL_SEC="120"

    printf 'tok-poll\n' >"${cfg_dir}/p2p.token"
    printf '0\n' >"${poll_rc_f}"
    printf '10\n' >"${poll_sync_st}/last_event_id"
    printf '11\n' >"${poll_rev_f}"
    _ASUP_SYNC_PID=""
    _ASUP_POLL_PID=""
    _ASUP_POLL_PREV_REV=""
    _ASUP_POLL_ROAM_PENDING=0
    _ASUP_POLL_TRAP_ARMED=0
    _ASUP_SYNC_AUTH_ERR=0
    _ASUP_SYNC_TOK_SUM=""
    _ASUP_SYNC_FAILS=0
    _ASUP_SYNC_NEXT_TS=0
    _ASUP_SYNC_UPDATED=0

    # Async launch sets _ASUP_POLL_PID without setting _ASUP_SYNC_PID.
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    _assert_eq "" "${_ASUP_SYNC_PID}" \
        "poll mode does not leave a persistent sync child PID"
    [[ -n "${_ASUP_POLL_PID}" ]] || die "poll mode did not launch poll child"
    wait "${_ASUP_POLL_PID}" || true

    # Reap finished poll child: sets _ASUP_SYNC_UPDATED=1 on rev change.
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    _assert_eq "" "${_ASUP_POLL_PID}" "reap clears _ASUP_POLL_PID"
    _assert_contains "$(<"${poll_args}")" "p2p sync --once" \
        "poll mode invokes gcm p2p sync --once"
    _assert_eq "1" "${_ASUP_SYNC_UPDATED}" \
        "poll rev change sets _ASUP_SYNC_UPDATED=1"
    ((_ASUP_SYNC_NEXT_TS >= SECONDS + 115)) ||
        die "poll mode should schedule next poll ~P2P_POLL_SEC ahead"
    _ASUP_SYNC_UPDATED=0

    # Calling again before deadline is a no-op.
    : >"${poll_args}"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    _assert_eq "" "${_ASUP_POLL_PID}" \
        "poll mode skips launch before _ASUP_SYNC_NEXT_TS"
    _assert_eq "" "$(<"${poll_args}")" \
        "poll mode skips sync before _ASUP_SYNC_NEXT_TS"

    # Non-78 errors trigger 2s then 4s exponential backoff.
    SECONDS=$((_ASUP_SYNC_NEXT_TS + 1))
    printf '1\n' >"${poll_rc_f}"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    wait "${_ASUP_POLL_PID}" || true
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    _assert_eq "1" "${_ASUP_SYNC_FAILS}" "poll non-78 increments fails to 1"
    _assert_contains "$(<"${poll_err}")" "retrying in 2s" \
        "poll first non-78 logs 2s backoff"

    SECONDS=$((_ASUP_SYNC_NEXT_TS + 1))
    : >"${poll_err}"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    wait "${_ASUP_POLL_PID}" || true
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    _assert_eq "2" "${_ASUP_SYNC_FAILS}" "poll non-78 increments fails to 2"
    _assert_contains "$(<"${poll_err}")" "retrying in 4s" \
        "poll second non-78 logs 4s backoff"

    # Exit 78 halts further polls.
    SECONDS=$((_ASUP_SYNC_NEXT_TS + 1))
    printf '78\n' >"${poll_rc_f}"
    : >"${poll_err}"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    wait "${_ASUP_POLL_PID}" || true
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    _assert_eq "1" "${_ASUP_SYNC_AUTH_ERR}" "poll exit 78 sets auth_err=1"
    _assert_contains "$(<"${poll_err}")" \
        "gcm p2p sync --once rejected (exit 78 auth_error)" \
        "poll exit 78 logs gcm p2p sync --once label"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}" 2>"${poll_err}"
    _assert_eq "" "${_ASUP_POLL_PID}" "auth_err halts further poll spawns"

    # Roam restart stops stale in-flight poll and launches a fresh one.
    slow_stub="${tmp_dir}/gcm_slow_poll_roam"
    cat >"${slow_stub}" <<'EOF'
#!/usr/bin/env bash
sleep 30 &
wait "$!" || true
EOF
    chmod 0755 "${slow_stub}"
    export GCM_BIN="${slow_stub}"
    printf 'tok-roam\n' >"${cfg_dir}/p2p.token"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    first_poll_pid="${_ASUP_POLL_PID}"
    [[ -n "${first_poll_pid}" ]] || die "roam test did not start poll child"
    gcm_push_trap "gcm_terminate_pids ${first_poll_pid}"

    _ASUP_POLL_ROAM_PENDING=1
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    second_poll_pid="${_ASUP_POLL_PID}"
    [[ -n "${second_poll_pid}" &&
        "${second_poll_pid}" != "${first_poll_pid}" ]] ||
        die "roam restart did not replace in-flight poll child"
    gcm_push_trap "gcm_terminate_pids ${second_poll_pid}"
    if kill -0 "${first_poll_pid}" 2>/dev/null; then
        die "roam restart left stale poll child alive"
    fi

    # Runtime mode switch: poll -> sse stops poll child and starts SSE child.
    export P2P_SYNC_MODE="sse"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    _assert_eq "" "${_ASUP_POLL_PID}" "mode switch to sse clears poll pid"
    if kill -0 "${second_poll_pid}" 2>/dev/null; then
        die "mode switch to sse left poll child alive"
    fi
    sse_pid="${_ASUP_SYNC_PID}"
    [[ -n "${sse_pid}" ]] || die "mode switch to sse did not start sync child"
    gcm_push_trap "gcm_terminate_pids ${sse_pid}"

    # Runtime mode switch: sse -> poll stops SSE child and starts poll child.
    export P2P_SYNC_MODE="poll"
    _ASUP_SYNC_NEXT_TS=0
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    _assert_eq "" "${_ASUP_SYNC_PID}" "mode switch to poll clears sync pid"
    if kill -0 "${sse_pid}" 2>/dev/null; then
        die "mode switch to poll left sse child alive"
    fi
    [[ -n "${_ASUP_POLL_PID}" ]] ||
        die "mode switch to poll did not start poll child"
    gcm_push_trap "gcm_terminate_pids ${_ASUP_POLL_PID}"
    rm -f "${cfg_dir}/p2p.token"
    android_sup_sync_reconcile "${cfg_dir}" "${run_dir}"
    _assert_eq "" "${_ASUP_POLL_PID}" "token removal clears _ASUP_POLL_PID"
)
printf 'PASS: _asup_sync_reconcile Android async poll and mode switching.\n'

# === 3c. _asup_read_sync_prefs: empty mode, clamping, and metadata cache ===
(
    prefs_cfg="${tmp_dir}/prefs_cfg"
    mkdir -p "${prefs_cfg}"
    prefs_err="${tmp_dir}/prefs_err.log"
    _ASUP_PREFS_CACHE_KEY=""
    _ASUP_PREFS_CACHE_MODE=""
    _ASUP_PREFS_CACHE_POLL=""
    unset P2P_SYNC_MODE P2P_POLL_SEC

    # Omitted P2P_SYNC_MODE with custom P2P_POLL_SEC preserves poll_sec.
    printf 'P2P_POLL_SEC=60\n' >"${prefs_cfg}/config.env"
    pm="" pp=""
    _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "poll" "${pm}" "omitted P2P_SYNC_MODE defaults to poll"
    _assert_eq "60" "${pp}" "omitted P2P_SYNC_MODE preserves P2P_POLL_SEC=60"

    # Env P2P_SYNC_MODE=sse with config.env P2P_POLL_SEC=60 preserves both.
    P2P_SYNC_MODE="sse" _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "sse" "${pm}" "env P2P_SYNC_MODE=sse preserved when omitted"
    _assert_eq "60" "${pp}" "config.env P2P_POLL_SEC=60 preserved with env sse"

    # Blank P2P_SYNC_MODE= with P2P_POLL_SEC=90 preserves 90 and env override.
    printf 'P2P_SYNC_MODE=\nP2P_POLL_SEC=90\n' >"${prefs_cfg}/config.env"
    _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "poll" "${pm}" "blank P2P_SYNC_MODE= defaults to poll"
    _assert_eq "90" "${pp}" "blank P2P_SYNC_MODE= preserves P2P_POLL_SEC=90"
    P2P_SYNC_MODE="sse" _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "sse" "${pm}" "blank P2P_SYNC_MODE= preserves env sse"
    _assert_eq "90" "${pp}" "blank P2P_SYNC_MODE= preserves 90 with env sse"

    # Both keys set.
    printf 'P2P_SYNC_MODE=sse\nP2P_POLL_SEC=45\n' >"${prefs_cfg}/config.env"
    _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "sse" "${pm}" "both keys set reads mode=sse"
    _assert_eq "45" "${pp}" "both keys set reads poll_sec=45"

    # Out-of-range and invalid values clamp/fall back to defaults.
    printf 'P2P_SYNC_MODE=bogus\nP2P_POLL_SEC=10\n' >"${prefs_cfg}/config.env"
    _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "poll" "${pm}" "invalid P2P_SYNC_MODE falls back to poll"
    _assert_eq "300" "${pp}" "too-small P2P_POLL_SEC=10 falls back to 300"
    printf 'P2P_POLL_SEC=999999\n' >"${prefs_cfg}/config.env"
    _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "300" "${pp}" "too-large P2P_POLL_SEC=999999 falls back to 300"

    # Malformed config.env logs warning and falls back to defaults.
    printf 'NOT_A_VALID_LINE\n' >"${prefs_cfg}/config.env"
    : >"${prefs_err}"
    _asup_read_sync_prefs "${prefs_cfg}" pm pp 2>"${prefs_err}"
    _assert_eq "poll" "${pm}" "malformed config.env falls back to poll"
    _assert_eq "300" "${pp}" "malformed config.env falls back to 300"
    _assert_contains "$(<"${prefs_err}")" "Failed to parse" \
        "malformed config.env logs warning"

    # Metadata cache skips config_parse_file on unchanged config.env.
    parse_log="${tmp_dir}/prefs_parse_calls.log"
    : >"${parse_log}"
    _real_cpf_def="$(declare -f config_parse_file)"
    eval "_real_${_real_cpf_def}"
    config_parse_file() {
        printf '1\n' >>"${parse_log}"
        _real_config_parse_file "$@"
    }
    printf 'P2P_SYNC_MODE=poll\nP2P_POLL_SEC=75\n' >"${prefs_cfg}/config.env"
    _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "75" "${pp}" "cached prefs return 75"
    _assert_eq "1" "$(wc -l <"${parse_log}")" \
        "unchanged config.env hits prefs cache without re-parsing"

    # Updating config.env invalidates cache.
    printf 'P2P_SYNC_MODE=sse\nP2P_POLL_SEC=120\n' >"${prefs_cfg}/config.env"
    _asup_read_sync_prefs "${prefs_cfg}" pm pp
    _assert_eq "sse" "${pm}" "updated config.env invalidates mode cache"
    _assert_eq "120" "${pp}" "updated config.env invalidates poll cache"
    _assert_eq "2" "$(wc -l <"${parse_log}")" \
        "updated config.env re-parses once"
)
printf 'PASS: _asup_read_sync_prefs empty mode, clamping, and cache.\n'

# === 3d. _asup_delta_loop: non-blocking SIGUSR1 during slow poll & wakeup ===
(
    slow_ready="${tmp_dir}/slow_poll.ready"
    slow_done="${tmp_dir}/slow_poll.done"
    delta_ev="${tmp_dir}/slow_delta_ev.log"
    rm -f "${slow_ready}" "${slow_done}" "${delta_ev}"
    printf '1\n' >"${cfg_dir}/enabled"
    printf 'tok-slow\n' >"${cfg_dir}/p2p.token"

    slow_bin="${tmp_dir}/gcm_slow_poll_delta"
    cat >"${slow_bin}" <<EOF
#!/usr/bin/env bash
: >"${slow_ready}"
sleep 2
: >"${slow_done}"
exit 0
EOF
    chmod 0755 "${slow_bin}"
    export GCM_BIN="${slow_bin}"
    export P2P_SYNC_MODE="poll"
    export P2P_POLL_SEC="120"
    export GCM_SUPERVISOR_POLL_SEC="120"

    (
        _GCM_SIGUSR1_DIRTY=0
        _ASUP_SYNC_PID=""
        _ASUP_POLL_PID=""
        _ASUP_POLL_PREV_REV=""
        _ASUP_POLL_ROAM_PENDING=0
        _ASUP_SYNC_AUTH_ERR=0
        _ASUP_SYNC_TOK_SUM=""
        _ASUP_SYNC_FAILS=0
        _ASUP_SYNC_NEXT_TS=0
        _ASUP_SYNC_UPDATED=0
        trap '_GCM_SIGUSR1_DIRTY=1' USR1
        _asup_run_reconcile_child() {
            local done_exists=0
            [[ -e "${slow_done}" ]] && done_exists=1
            printf 'force=%s args=%s done=%d\n' "$2" "$3" \
                "${done_exists}" >>"${delta_ev}"
            rm -f "${cfg_dir}/enabled"
            return 0
        }
        _asup_delta_loop "${cfg_dir}" "${run_dir}" 9
    ) &
    loop_pid="$!"
    gcm_push_trap "rm -f ${cfg_dir}/enabled; gcm_terminate_pids ${loop_pid}"

    _asup_wait_file_ready "${slow_ready}" "${loop_pid}" "slow poll stub"
    kill -USR1 "${loop_pid}"
    loop_rc=0
    wait "${loop_pid}" || loop_rc=$?
    _assert_eq "0" "${loop_rc}" \
        "SIGUSR1 delta loop exits cleanly with status 0"
    _assert_eq "force=1 args=--delta done=0" "$(<"${delta_ev}")" \
        "SIGUSR1 ran reconcile --delta before slow poll stub exited"

    # Fast poll updating last_event_id wakes _asup_delta_loop via SIGUSR2.
    wake_st="${tmp_dir}/wake_sync_st"
    mkdir -p "${wake_st}"
    export GCM_SYNC_STATE_DIR="${wake_st}"
    printf '1\n' >"${wake_st}/last_event_id"
    printf '1\n' >"${cfg_dir}/enabled"
    : >"${delta_ev}"
    wake_bin="${tmp_dir}/gcm_wake_poll"
    cat >"${wake_bin}" <<EOF
#!/usr/bin/env bash
sleep 0.1
printf '2\n' >"${wake_st}/last_event_id"
exit 0
EOF
    chmod 0755 "${wake_bin}"
    export GCM_BIN="${wake_bin}"
    (
        _GCM_SIGUSR1_DIRTY=0
        _ASUP_SYNC_PID=""
        _ASUP_POLL_PID=""
        _ASUP_POLL_PREV_REV=""
        _ASUP_POLL_ROAM_PENDING=0
        _ASUP_SYNC_AUTH_ERR=0
        _ASUP_SYNC_TOK_SUM=""
        _ASUP_SYNC_FAILS=0
        _ASUP_SYNC_NEXT_TS=0
        _ASUP_SYNC_UPDATED=0
        _asup_run_reconcile_child() {
            printf 'force=%s args=%s\n' "$2" "$3" >>"${delta_ev}"
            rm -f "${cfg_dir}/enabled"
            return 0
        }
        _asup_delta_loop "${cfg_dir}" "${run_dir}" 9
    ) &
    wake_pid="$!"
    gcm_push_trap "rm -f ${cfg_dir}/enabled; gcm_terminate_pids ${wake_pid}"
    wake_rc=0
    wait "${wake_pid}" || wake_rc=$?
    _assert_eq "0" "${wake_rc}" \
        "SIGUSR2 wakeup delta loop exits cleanly with status 0"
    _assert_eq "force=0 args=--delta" "$(<"${delta_ev}")" \
        "poll rev change wakes delta loop with force=0 via SIGUSR2"
    rm -f "${cfg_dir}/p2p.token"

    # Active _ASUP_POLL_PID caps sleep to 5s; idle poll uses full sleep.
    cap_sleeps="${tmp_dir}/cap_sleeps.log"
    : >"${cap_sleeps}"
    printf '1\n' >"${cfg_dir}/enabled"
    export GCM_SUPERVISOR_POLL_SEC=60
    (
        _GCM_SIGUSR1_DIRTY=0
        _ASUP_SYNC_PID=""
        _ASUP_POLL_PID=""
        _ASUP_SYNC_AUTH_ERR=0
        _ASUP_SYNC_NEXT_TS=0
        _ASUP_SYNC_UPDATED=0
        cap_step=0
        android_sup_sync_reconcile() {
            cap_step=$((cap_step + 1))
            if ((cap_step == 1)); then
                _ASUP_POLL_PID="99998"
            else
                _ASUP_POLL_PID=""
            fi
        }
        gcm_interruptible_sleep() {
            printf '%s\n' "$1" >>"${cap_sleeps}"
            SECONDS=$((SECONDS + $1))
            if ((cap_step >= 2)); then
                rm -f "${cfg_dir}/enabled"
            fi
            return 0
        }
        _asup_run_reconcile_child() { return 0; }
        _asup_delta_loop "${cfg_dir}" "${run_dir}" 9
    )
    _assert_eq $'5\n55' "$(<"${cap_sleeps}")" \
        "delta_loop caps sleep to 5s while _ASUP_POLL_PID active, full idle"
)
printf 'PASS: _asup_delta_loop non-blocking SIGUSR1 and SIGUSR2 wakeup.\n'

# === 4. Netmon pref-600 and GCM_UNBOUND_ADDR filtering ===
(
    nm_usr1=0
    trap 'nm_usr1=$((nm_usr1 + 1))' USR1
    printf '1\n' >"${cfg_dir}/enabled"
    nm_phase="${mock_state}/nm_sup_phase"
    nm_ign_done="${mock_state}/nm_sup_ign_done"
    rm -f "${nm_ign_done}"
    printf 'ignore\n' >"${nm_phase}"
    gcm_interruptible_sleep() {
        if [[ "$(<"${nm_phase}")" == "ignore" ]]; then
            : >"${nm_ign_done}"
            while [[ -e "${cfg_dir}/enabled" &&
                "$(<"${nm_phase}")" == "ignore" ]]; do
                sleep 0.02
            done
        fi
        return 0
    }
    ip() {
        if [[ "${1:-}" == "monitor" ]]; then
            if [[ "$(<"${nm_phase}")" == "ignore" ]]; then
                printf '600: from all lookup 51801\n'
                printf '[RULE]Deleted 600: from all lookup 51801\n'
                printf 'local %s dev lo scope host\n' "${GCM_UNBOUND_ADDR}"
                return 0
            fi
            printf '4: eth0: <UP>\n'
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
    _asup_wait_file_ready "${nm_ign_done}" "${_ASUP_NETMON_PID}" \
        "netmon ignore cycle"
    _assert_eq "0" "${nm_usr1}" \
        "netmon ignores pref 600 and GCM_UNBOUND_ADDR events"
    printf 'ext\n' >"${nm_phase}"
    for ((i = 0; i < 60; i++)); do
        ((nm_usr1 > 0)) && break
        sleep 0.1
    done
    ((nm_usr1 > 0)) || die "netmon did not send SIGUSR1 on external eth0 event"
    rm -f "${cfg_dir}/enabled"
    gcm_terminate_pids "${_ASUP_NETMON_PID}"
    _ASUP_NETMON_PID=""
)
printf 'PASS: _asup_start_netmon pref-600 and GCM_UNBOUND_ADDR filtering.\n'

# === 5. Detached setsid and nohup spawns + startup failure markers ===
(
    spawn_log="${tmp_dir}/spawn_mode.log"
    fake_gcm="${tmp_dir}/gcm_fake_bin"
    cat >"${fake_gcm}" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${spawn_log}"
printf '%s\n' "\$\$" >"${run_dir}/supervisor.pid"
while [[ -e "${cfg_dir}/enabled" ]]; do
    sleep 0.1
done
EOF
    chmod 0755 "${fake_gcm}"
    export GCM_BIN="${fake_gcm}"

    # 5a) setsid path
    rm -f "${cfg_dir}/enabled" "${run_dir}/supervisor.pid" "${spawn_log}"
    android_cmd_connect 0 >/dev/null
    [[ -s "${run_dir}/supervisor.pid" ]] || die "setsid spawn missing pidfile"
    spid="$(<"${run_dir}/supervisor.pid")"
    _assert_contains "$(<"${spawn_log}")" "connect --foreground" \
        "setsid spawn invoked connect --foreground"
    rm -f "${cfg_dir}/enabled"
    gcm_terminate_pids "${spid}"
    rm -f "${run_dir}/supervisor.pid"

    # 5b) nohup fallback path (mask setsid via command wrapper)
    rm -f "${cfg_dir}/enabled" "${run_dir}/supervisor.pid" "${spawn_log}"
    (
        command() {
            if [[ "${1:-}" == "-v" && "${2:-}" == "setsid" ]]; then
                return 1
            fi
            builtin command "$@"
        }
        android_cmd_connect 0 >/dev/null
    )
    [[ -s "${run_dir}/supervisor.pid" ]] || die "nohup spawn missing pidfile"
    spid="$(<"${run_dir}/supervisor.pid")"
    _assert_contains "$(<"${spawn_log}")" "connect --foreground" \
        "nohup spawn invoked connect --foreground"
    rm -f "${cfg_dir}/enabled"
    gcm_terminate_pids "${spid}"
    rm -f "${run_dir}/supervisor.pid"

    # 5c) startup failure removes newly created enabled and logs gcm.log
    fail_gcm="${tmp_dir}/gcm_fail_bin"
    cat >"${fail_gcm}" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
    chmod 0755 "${fail_gcm}"
    export GCM_BIN="${fail_gcm}"

    rm -f "${cfg_dir}/enabled" "${run_dir}/supervisor.pid"
    fail_err="${tmp_dir}/start_fail.err"
    if android_cmd_connect 0 >/dev/null 2>"${fail_err}"; then
        die "android_cmd_connect returned 0 on failing GCM_BIN"
    fi
    [[ ! -e "${cfg_dir}/enabled" ]] ||
        die "failed connect left newly created enabled marker"
    _assert_contains "$(<"${fail_err}")" "${run_dir}/gcm.log" \
        "failed connect logs error pointing to gcm.log"
    (
        probe_fd=""
        exec {probe_fd}>"${run_dir}/supervisor.start.lock"
        flock --nonblock "${probe_fd}"
    ) || die "failed connect left supervisor.start.lock held"

    # 5d) startup failure preserves pre-existing enabled marker
    printf '1\n' >"${cfg_dir}/enabled"
    if android_cmd_connect 0 >/dev/null 2>"${fail_err}"; then
        die "android_cmd_connect returned 0 with pre-existing enabled"
    fi
    [[ -e "${cfg_dir}/enabled" ]] ||
        die "failed connect removed pre-existing enabled marker"
    (
        probe_fd=""
        exec {probe_fd}>"${run_dir}/supervisor.start.lock"
        flock --nonblock "${probe_fd}"
    ) || die "failed connect (pre-existing enabled) left start.lock held"
    rm -f "${cfg_dir}/enabled"
)
printf 'PASS: detached setsid/nohup spawns and startup failure markers.\n'

# === 6. android_cmd_disconnect sys_mode=1 and live pidfile teardown ===
(
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${REPO_ROOT}/lib/reconcile_teardown.sh"
    # shellcheck source=../lib/android_dns.sh
    source "${REPO_ROOT}/lib/android_dns.sh"

    td_log="${tmp_dir}/disc_modes.log"
    : >"${td_log}"
    teardown_system_impl() {
        printf 'teardown_system\n' >>"${td_log}"
    }
    android_unbound_stop() {
        printf 'unbound_stop\n' >>"${td_log}"
    }

    # 6a) sys_mode=1 runs teardown without removing enabled
    printf '1\n' >"${cfg_dir}/enabled"
    android_cmd_disconnect 1
    [[ -e "${cfg_dir}/enabled" ]] ||
        die "android_cmd_disconnect 1 removed enabled marker"
    _assert_eq "teardown_system" "$(<"${td_log}")" \
        "android_cmd_disconnect 1 calls teardown_system_impl"

    # 6b) live pidfile teardown stops supervisor.pid, sync.pid, netmon.pid
    : >"${td_log}"
    live_mock="${tmp_dir}/gcm_live_mock.sh"
    cat >"${live_mock}" <<'EOF'
#!/usr/bin/env bash
while true; do
    sleep 5 &
    wait "$!" || true
done
EOF
    chmod 0755 "${live_mock}"
    bash "${live_mock}" gcm &
    p_sup="$!"
    bash "${live_mock}" p2p sync &
    p_sync="$!"
    bash "${live_mock}" gcm netmon &
    p_nm="$!"
    gcm_push_trap "gcm_terminate_pids ${p_sup} ${p_sync} ${p_nm}"
    printf '%s\n' "${p_sup}" >"${run_dir}/supervisor.pid"
    printf '%s\n' "${p_sync}" >"${run_dir}/sync.pid"
    printf '%s\n' "${p_nm}" >"${run_dir}/netmon.pid"
    _asup_wait_proc_cmdline "${p_sup}" "gcm" "mock supervisor"
    _asup_wait_proc_cmdline "${p_sync}" "p2p sync" "mock sync"
    _asup_wait_proc_cmdline "${p_nm}" "gcm" "mock netmon"

    android_cmd_disconnect 0
    for lp in "${p_sup}" "${p_sync}" "${p_nm}"; do
        if kill -0 "${lp}" 2>/dev/null; then
            die "android_cmd_disconnect left live PID ${lp} running"
        fi
    done
    [[ ! -e "${cfg_dir}/enabled" ]] ||
        die "android_cmd_disconnect 0 left enabled marker"
    _assert_eq $'unbound_stop\nteardown_system' "$(<"${td_log}")" \
        "android_cmd_disconnect 0 stops unbound and runs teardown_system_impl"
)
printf 'PASS: android_cmd_disconnect sys_mode=1 and live pidfile teardown.\n'

# === 7. Concurrent connect/disconnect serialization under start.lock ===
(
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${REPO_ROOT}/lib/reconcile_teardown.sh"
    # shellcheck source=../lib/android_dns.sh
    source "${REPO_ROOT}/lib/android_dns.sh"

    race_log="${tmp_dir}/race_order.log"
    td_gate="${tmp_dir}/race_td_gate"
    td_entered="${tmp_dir}/race_td_entered"
    : >"${race_log}"
    rm -f "${td_gate}" "${td_entered}"

    # Start a foreground supervisor mock with fg_trap active.
    sup_race_script="${tmp_dir}/gcm_race_sup.sh"
    cat >"${sup_race_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${REPO_ROOT}/lib/android_supervisor.sh"
config_set_defaults
gcm_find_wg_bin() { return 0; }
_GCM_RECONCILE_DELTA_LOADED=1
gcm_cmd_reconcile() { return 0; }
android_cmd_disconnect() {
    printf 'fg_trap_disconnect %s\n' "\$*" >>"${race_log}"
}
android_supervisor_run 1
EOF
    chmod 0755 "${sup_race_script}"
    printf '1\n' >"${cfg_dir}/enabled"
    bash "${sup_race_script}" >/dev/null 2>&1 &
    r_sup_pid="$!"
    gcm_push_trap "rm -f ${cfg_dir}/enabled; gcm_terminate_pids ${r_sup_pid}"
    for ((i = 0; i < 60; i++)); do
        [[ -s "${run_dir}/supervisor.pid" ]] && break
        sleep 0.05
    done
    [[ -s "${run_dir}/supervisor.pid" ]] ||
        die "race supervisor did not write supervisor.pid"

    # Mock GCM_BIN for the concurrent connect call.
    conn_gcm="${tmp_dir}/gcm_race_connect"
    cat >"${conn_gcm}" <<EOF
#!/usr/bin/env bash
printf 'connect_spawned\n' >>"${race_log}"
printf '%s\n' "\$\$" >"${run_dir}/supervisor.pid"
while [[ -e "${cfg_dir}/enabled" ]]; do
    sleep 0.1
done
EOF
    chmod 0755 "${conn_gcm}"
    export GCM_BIN="${conn_gcm}"

    # Run disconnect in background, holding lock across unbound + teardown.
    (
        android_unbound_stop() {
            printf 'unbound_stop\n' >>"${race_log}"
            : >"${td_entered}"
            while [[ ! -e "${td_gate}" ]]; do
                sleep 0.05
            done
        }
        teardown_system_impl() {
            printf 'teardown_done\n' >>"${race_log}"
        }
        android_cmd_disconnect 0
    ) &
    disc_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${disc_pid}"

    for ((i = 0; i < 60; i++)); do
        [[ -e "${td_entered}" ]] && break
        sleep 0.05
    done
    [[ -e "${td_entered}" ]] || die "disconnect did not reach unbound_stop"

    # Launch concurrent connect while disconnect is inside unbound_stop.
    (
        android_cmd_connect 0 >/dev/null
    ) &
    conn_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${conn_pid}"

    sleep 0.2
    [[ ! -e "${cfg_dir}/enabled" ]] ||
        die "concurrent connect wrote enabled while disconnect held lock"
    _assert_not_contains "$(<"${race_log}")" "connect_spawned" \
        "concurrent connect waited for disconnect lock before spawning"

    # Release disconnect teardown gate and wait for both to finish.
    : >"${td_gate}"
    wait "${disc_pid}"
    wait "${conn_pid}"

    new_sup_pid="$(<"${run_dir}/supervisor.pid")"
    rm -f "${cfg_dir}/enabled"
    gcm_terminate_pids "${new_sup_pid}"

    race_out="$(<"${race_log}")"
    _assert_eq $'unbound_stop\nteardown_done\nconnect_spawned' "${race_out}" \
        "connect serialized after disconnect teardown without fg_trap race"
)
printf 'PASS: concurrent connect/disconnect lock serialization.\n'

# === 8. Batched teardown in _asup_stop_pid_tree, _asup_cleanup, disconnect ===
(
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${REPO_ROOT}/lib/reconcile_teardown.sh"
    # shellcheck source=../lib/android_dns.sh
    source "${REPO_ROOT}/lib/android_dns.sh"

    teardown_system_impl() { :; }
    android_unbound_stop() { :; }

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

    # _asup_cleanup batches netmon + sync + poll trees into a single scan.
    nm_child_f="${tmp_dir}/asup_nm_child.pid"
    sy_child_f="${tmp_dir}/asup_sy_child.pid"
    pl_child_f="${tmp_dir}/asup_pl_child.pid"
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
    (
        sleep 30 &
        printf '%s\n' "$!" >"${pl_child_f}"
        wait
    ) &
    _ASUP_POLL_PID="$!"
    _cln_pids="${_ASUP_NETMON_PID} ${_ASUP_SYNC_PID} ${_ASUP_POLL_PID}"
    gcm_push_trap "gcm_terminate_pids ${_cln_pids}"
    for ((i = 0; i < 40; i++)); do
        [[ -s "${nm_child_f}" && -s "${sy_child_f}" &&
            -s "${pl_child_f}" ]] && break
        sleep 0.02
    done
    nm_child="$(<"${nm_child_f}")"
    sy_child="$(<"${sy_child_f}")"
    pl_child="$(<"${pl_child_f}")"
    nm_root="${_ASUP_NETMON_PID}"
    sy_root="${_ASUP_SYNC_PID}"
    pl_root="${_ASUP_POLL_PID}"
    gcd_calls=0
    GCM_TEST_FORCE_PROC_STAT=1 _asup_cleanup "${run_dir}" ""
    _assert_eq "1" "${gcd_calls}" \
        "_asup_cleanup calls gcm_collect_descendants once for three children"
    _assert_eq "" "${_ASUP_POLL_PID}" "_asup_cleanup clears _ASUP_POLL_PID"
    for p_chk in "${nm_root}" "${nm_child}" "${sy_root}" "${sy_child}" \
        "${pl_root}" "${pl_child}"; do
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
printf 'PASS: batched teardown in supervisor cleanup and disconnect.\n'

# === 9. Scoped start.lock: fg handoff, already-running, non-zero teardown ===
(
    # shellcheck source=../lib/reconcile_teardown.sh
    source "${REPO_ROOT}/lib/reconcile_teardown.sh"
    # shellcheck source=../lib/android_dns.sh
    source "${REPO_ROOT}/lib/android_dns.sh"

    _start_lock_is_free() {
        (
            local pfd=""
            exec {pfd}>"${run_dir}/supervisor.start.lock"
            flock --nonblock "${pfd}"
        )
    }

    # 9a) Foreground handoff writes enabled and releases start.lock first.
    rm -f "${cfg_dir}/enabled"
    fg_log="${tmp_dir}/fg_handoff.log"
    : >"${fg_log}"
    android_supervisor_run() {
        printf 'fg=%s\n' "$1" >>"${fg_log}"
        [[ -e "${cfg_dir}/enabled" ]] ||
            die "enabled missing before android_supervisor_run 1"
        _start_lock_is_free ||
            die "supervisor.start.lock still held in android_supervisor_run 1"
        return 0
    }
    android_cmd_connect 1
    _assert_eq "fg=1" "$(<"${fg_log}")" \
        "foreground connect hands off to android_supervisor_run 1"
    _start_lock_is_free || die "foreground connect left start.lock held"
    rm -f "${cfg_dir}/enabled"

    # 9b) Already-running connect sends SIGUSR1, skips spawn, releases lock.
    usr1_mark="${tmp_dir}/already_usr1.mark"
    already_ready="${tmp_dir}/already_ready.mark"
    spawn_mark="${tmp_dir}/already_spawn.mark"
    already_out="${tmp_dir}/already_running.out"
    rm -f "${usr1_mark}" "${already_ready}" "${spawn_mark}" "${already_out}"

    already_sup="${tmp_dir}/gcm_already_sup.sh"
    cat >"${already_sup}" <<EOF
#!/usr/bin/env bash
trap ': >"${usr1_mark}"' USR1
: >"${already_ready}"
while true; do
    sleep 5 &
    wait "\$!" || true
done
EOF
    chmod 0755 "${already_sup}"
    bash "${already_sup}" gcm &
    already_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${already_pid}"
    printf '%s\n' "${already_pid}" >"${run_dir}/supervisor.pid"
    _asup_wait_file_ready "${already_ready}" "${already_pid}" "already_sup"

    no_spawn_gcm="${tmp_dir}/gcm_no_spawn.sh"
    cat >"${no_spawn_gcm}" <<EOF
#!/usr/bin/env bash
: >"${spawn_mark}"
exit 1
EOF
    chmod 0755 "${no_spawn_gcm}"
    export GCM_BIN="${no_spawn_gcm}"

    android_cmd_connect 0 >"${already_out}" 2>&1
    _assert_contains "$(<"${already_out}")" "already running (PID" \
        "already-running connect logs existing PID"
    for ((i = 0; i < 40; i++)); do
        [[ -e "${usr1_mark}" ]] && break
        sleep 0.05
    done
    [[ -e "${usr1_mark}" ]] ||
        die "already-running connect did not send SIGUSR1"
    [[ ! -e "${spawn_mark}" ]] ||
        die "already-running connect spawned duplicate supervisor"
    _start_lock_is_free || die "already-running connect left start.lock held"
    gcm_terminate_pids "${already_pid}"
    rm -f "${run_dir}/supervisor.pid" "${cfg_dir}/enabled"

    # 9c) Already-running via held supervisor.lock without pidfile.
    : >"${already_out}"
    rm -f "${spawn_mark}"
    sup_lock_fd=""
    exec {sup_lock_fd}>"${run_dir}/supervisor.lock"
    flock --nonblock "${sup_lock_fd}"
    gcm_push_trap "_asup_release_fd ${sup_lock_fd}"
    android_cmd_connect 0 >"${already_out}" 2>&1
    _assert_contains "$(<"${already_out}")" "already running." \
        "lock-busy connect logs already running"
    [[ ! -e "${spawn_mark}" ]] ||
        die "lock-busy connect spawned duplicate supervisor"
    _start_lock_is_free || die "lock-busy connect left start.lock held"
    _asup_release_fd "${sup_lock_fd}"
    rm -f "${cfg_dir}/enabled"

    # 9d) Non-zero teardown exit code preserved and start.lock released.
    printf '1\n' >"${cfg_dir}/enabled"
    android_unbound_stop() { return 0; }
    teardown_system_impl() { return 42; }
    disc_rc=0
    android_cmd_disconnect 0 || disc_rc=$?
    _assert_eq "42" "${disc_rc}" \
        "android_cmd_disconnect preserves non-zero teardown_system_impl rc"
    [[ ! -e "${cfg_dir}/enabled" ]] ||
        die "non-zero disconnect left enabled marker"
    _start_lock_is_free ||
        die "non-zero disconnect left supervisor.start.lock held"
)
printf 'PASS: scoped start.lock fg handoff, already-running, and teardown.\n'

# === 10. Error hardening: missing binary, early write fail, set -e lock ===
(
    _lock_is_free() {
        local lock_path="$1"
        (
            local pfd=""
            exec {pfd}>"${lock_path}"
            flock --nonblock "${pfd}"
        )
    }

    # 10a) Missing or empty android_sup_gcm_bin rolls back without spawn.
    wait_called="${tmp_dir}/asup_wait_called"
    rm -f "${wait_called}" "${cfg_dir}/enabled" "${run_dir}/supervisor.pid"
    (
        android_sup_gcm_bin() { return 1; }
        _asup_wait_supervisor_ready() {
            : >"${wait_called}"
            return 1
        }
        if android_cmd_connect 0 >/dev/null 2>&1; then
            die "connect returned 0 when android_sup_gcm_bin failed"
        fi
    )
    [[ ! -e "${wait_called}" ]] ||
        die "connect waited for readiness after android_sup_gcm_bin failure"
    [[ ! -e "${cfg_dir}/enabled" ]] ||
        die "failing android_sup_gcm_bin left newly created enabled marker"
    _lock_is_free "${run_dir}/supervisor.start.lock" ||
        die "failing android_sup_gcm_bin left supervisor.start.lock held"

    # Empty android_sup_gcm_bin output preserves pre-existing enabled marker.
    printf '1\n' >"${cfg_dir}/enabled"
    rm -f "${wait_called}"
    (
        android_sup_gcm_bin() { return 0; }
        _asup_wait_supervisor_ready() {
            : >"${wait_called}"
            return 1
        }
        if android_cmd_connect 0 >/dev/null 2>&1; then
            die "connect returned 0 when android_sup_gcm_bin returned empty"
        fi
    )
    [[ ! -e "${wait_called}" ]] ||
        die "connect waited for readiness after empty android_sup_gcm_bin"
    [[ -e "${cfg_dir}/enabled" ]] ||
        die "empty android_sup_gcm_bin removed pre-existing enabled marker"
    _lock_is_free "${run_dir}/supervisor.start.lock" ||
        die "empty android_sup_gcm_bin left supervisor.start.lock held"
    rm -f "${cfg_dir}/enabled"

    # 10b) Early write_file_atomic failures release supervisor.lock & traps.
    (
        gcm_init_traps
        _GCM_RECONCILE_DELTA_LOADED=1
        fail_target="${cfg_dir}/enabled"
        _real_wfa_def="$(declare -f write_file_atomic)"
        eval "_real_${_real_wfa_def}"
        write_file_atomic() {
            if [[ "${1:-}" == "${fail_target}" ]]; then
                return 1
            fi
            _real_write_file_atomic "$@"
        }

        rc=0
        android_supervisor_run 1 || rc=$?
        _assert_eq "1" "${rc}" \
            "android_supervisor_run returns 1 on enabled write failure"
        _lock_is_free "${run_dir}/supervisor.lock" ||
            die "enabled write failure left supervisor.lock held"
        _assert_eq "0" "${#_GCM_TRAP_ORDER[@]}" \
            "enabled write failure disarms sup_trap and fg_trap"

        fail_target="${run_dir}/supervisor.pid"
        rc=0
        android_supervisor_run 1 || rc=$?
        _assert_eq "1" "${rc}" \
            "android_supervisor_run returns 1 on supervisor.pid write failure"
        _lock_is_free "${run_dir}/supervisor.lock" ||
            die "supervisor.pid write failure left supervisor.lock held"
        _assert_eq "0" "${#_GCM_TRAP_ORDER[@]}" \
            "supervisor.pid write failure disarms sup_trap and fg_trap"

        rc=0
        android_supervisor_run 0 || rc=$?
        _assert_eq "1" "${rc}" \
            "android_supervisor_run fg=0 returns 1 on supervisor.pid failure"
        _lock_is_free "${run_dir}/supervisor.lock" ||
            die "fg=0 supervisor.pid failure left supervisor.lock held"
        _assert_eq "0" "${#_GCM_TRAP_ORDER[@]}" \
            "fg=0 supervisor.pid failure disarms sup_trap"
    )
    rm -f "${cfg_dir}/enabled" "${run_dir}/supervisor.pid"

    # 10c) _asup_with_start_lock cleans up under set -e when cb fails.
    cb_log="${tmp_dir}/start_lock_errexit.log"
    : >"${cb_log}"
    (
        set -euo pipefail
        gcm_init_traps
        _real_rel_def="$(declare -f _asup_release_fd)"
        eval "_real_${_real_rel_def}"
        _asup_release_fd() {
            printf 'release\n' >>"${cb_log}"
            _real__asup_release_fd "$@"
        }
        _real_dis_def="$(declare -f gcm_disarm_trap)"
        eval "_real_${_real_dis_def}"
        gcm_disarm_trap() {
            printf 'disarm\n' >>"${cb_log}"
            _real_gcm_disarm_trap "$@"
        }
        _asup_test_fail_cb() {
            return 23
        }
        _asup_with_start_lock "${run_dir}" _asup_test_fail_cb
    ) &
    sub_rc=0
    wait "$!" || sub_rc=$?
    _assert_eq "23" "${sub_rc}" \
        "_asup_with_start_lock preserves non-zero cb exit code under set -e"
    _assert_eq $'release\ndisarm' "$(<"${cb_log}")" \
        "_asup_with_start_lock releases fd and disarms trap before returning"
    _lock_is_free "${run_dir}/supervisor.start.lock" ||
        die "_asup_with_start_lock left supervisor.start.lock held under set -e"
)
printf 'PASS: spawn rollback, early write cleanup, and set -e start.lock.\n'

# === 11. _asup_read_sync_prefs error logging, MARK_API, and _asup_cleanup ===
(
    pref_cfg="${tmp_dir}/pref_cfg"
    pref_run="${tmp_dir}/pref_run"
    create_directory "${pref_cfg}" "${pref_run}"

    # 11a) Invalid config.env logs sanitized stderr with file/line/key details
    # and falls back to defaults.
    cat >"${pref_cfg}/config.env" <<'EOF'
P2P_SYNC_MODE=sse
BOGUS_SYNC_KEY=1
EOF
    pref_mode=""
    pref_poll=""
    pref_err=""
    pref_err="$(
        _asup_read_sync_prefs "${pref_cfg}" pref_mode pref_poll 2>&1
    )"
    _assert_contains "${pref_err}" "Failed to parse ${pref_cfg}/config.env" \
        "invalid config.env logs parse failure warning"
    _assert_contains "${pref_err}" "config.env:2: disallowed key" \
        "invalid config.env warning includes line number and key error"
    _assert_contains "${pref_err}" "BOGUS_SYNC_KEY" \
        "invalid config.env warning includes offending key name"
    _asup_read_sync_prefs "${pref_cfg}" pref_mode pref_poll 2>/dev/null
    _assert_eq "poll" "${pref_mode}" \
        "invalid config.env falls back to default sync mode"
    _assert_eq "300" "${pref_poll}" \
        "invalid config.env falls back to default poll interval"

    # 11a-env) Parse failure with active env overrides reports environment or
    # default fallback wording and preserves env overrides.
    pref_env_err="${tmp_dir}/pref_env.err"
    : >"${pref_env_err}"
    P2P_SYNC_MODE="sse" P2P_POLL_SEC="45" \
        _asup_read_sync_prefs "${pref_cfg}" pref_mode pref_poll \
        2>"${pref_env_err}"
    _assert_eq "sse" "${pref_mode}" \
        "invalid config.env preserves env P2P_SYNC_MODE override"
    _assert_eq "45" "${pref_poll}" \
        "invalid config.env preserves env P2P_POLL_SEC override"
    _assert_contains "$(<"${pref_env_err}")" \
        "Failed to parse ${pref_cfg}/config.env" \
        "env fallback parse error keeps Failed to parse prefix"
    _assert_contains "$(<"${pref_env_err}")" "BOGUS_SYNC_KEY" \
        "env fallback parse error keeps sanitized details"
    _assert_contains "$(<"${pref_env_err}")" \
        "using environment or default sync preferences." \
        "env fallback parse error mentions environment or default preferences"

    # 11a-val) Invalid P2P_SYNC_MODE and P2P_POLL_SEC emit sanitized log_warn
    # once per config/env change (cached via _ASUP_PREFS_CACHE_KEY).
    : >"${pref_cfg}/config.env"
    pref_val_err="${tmp_dir}/pref_val.err"
    : >"${pref_val_err}"
    bad_mode=$'bogus\nFAKE_MODE'
    bad_poll=$'10\x1b[31m\nFAKE_POLL'
    P2P_SYNC_MODE="${bad_mode}" P2P_POLL_SEC="${bad_poll}" \
        _asup_read_sync_prefs "${pref_cfg}" pref_mode pref_poll \
        2>"${pref_val_err}"
    _assert_eq "poll" "${pref_mode}" \
        "invalid env P2P_SYNC_MODE defaults to poll"
    _assert_eq "300" "${pref_poll}" \
        "invalid env P2P_POLL_SEC defaults to 300"
    _assert_contains "$(<"${pref_val_err}")" \
        "Invalid P2P_SYNC_MODE 'bogus FAKE_MODE'; defaulting to poll." \
        "invalid P2P_SYNC_MODE logs sanitized warning"
    _assert_contains "$(<"${pref_val_err}")" \
        "Invalid P2P_POLL_SEC '10 FAKE_POLL'; defaulting to 300." \
        "invalid P2P_POLL_SEC logs sanitized warning"
    _assert_eq "2" "$(wc -l <"${pref_val_err}")" \
        "sanitized warnings emit exactly two lines without newline injection"
    : >"${pref_val_err}"
    P2P_SYNC_MODE="${bad_mode}" P2P_POLL_SEC="${bad_poll}" \
        _asup_read_sync_prefs "${pref_cfg}" pref_mode pref_poll \
        2>"${pref_val_err}"
    _assert_eq "" "$(<"${pref_val_err}")" \
        "cached invalid prefs do not re-warn on unchanged config/env"

    # 11b) Deprecated MARK_API warning on stderr does not corrupt stdout values.
    cat >"${pref_cfg}/config.env" <<'EOF'
MARK_API=0x51804
P2P_SYNC_MODE=sse
P2P_POLL_SEC=600
EOF
    pref_mode=""
    pref_poll=""
    _asup_read_sync_prefs "${pref_cfg}" pref_mode pref_poll
    _assert_eq "sse" "${pref_mode}" \
        "deprecated MARK_API does not corrupt parsed P2P_SYNC_MODE"
    _assert_eq "600" "${pref_poll}" \
        "deprecated MARK_API does not corrupt parsed P2P_POLL_SEC"

    # 11c) _asup_cleanup removes wg_transfer_*.state files in run_dir.
    printf 'peer\t1\t2\t3\n' >"${pref_run}/wg_transfer_ws-inet_abc.state"
    _asup_cleanup "${pref_run}"
    [[ ! -e "${pref_run}/wg_transfer_ws-inet_abc.state" ]] ||
        die "_asup_cleanup left wg_transfer_*.state behind"
)
printf 'PASS: _asup_read_sync_prefs error logging, MARK_API, and cleanup.\n'

# === 12. SIGUSR2 teardown race during android_supervisor_run shutdown ===
(
    td_cfg="${tmp_dir}/td_race_cfg"
    td_run="${tmp_dir}/td_race_run"
    td_sync_st="${tmp_dir}/td_race_sync_st"
    create_directory "${td_cfg}" "${td_run}" "${td_sync_st}"
    printf '1\n' >"${td_cfg}/enabled"
    printf 'tok-td-race\n' >"${td_cfg}/p2p.token"
    printf 'P2P_SYNC_MODE=poll\nP2P_POLL_SEC=120\n' >"${td_cfg}/config.env"

    poll_started="${tmp_dir}/td_race_poll.started"
    rm -f "${poll_started}"
    td_gcm_stub="${tmp_dir}/gcm_td_race_poll"
    cat >"${td_gcm_stub}" <<EOF
#!/usr/bin/env bash
: >"${poll_started}"
# Sleep briefly so SIGTERM arrives during teardown and triggers subshell
# exit + kill -USR2 while supervisor exits _asup_delta_loop.
trap 'exit 0' TERM
sleep 5 &
wait "\$!" || true
exit 0
EOF
    chmod 0755 "${td_gcm_stub}"

    td_sup_script="${tmp_dir}/td_race_sup.sh"
    cat >"${td_sup_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export GCM_PLATFORM="android"
export GCM_ANDROID_HAS_NETNS=1
export GCM_CONFIG_DIR="${td_cfg}"
export GCM_RUN_DIR="${td_run}"
export GCM_SYNC_STATE_DIR="${td_sync_st}"
export GCM_BIN="${td_gcm_stub}"
export GCM_SUPERVISOR_POLL_SEC=60
source "${REPO_ROOT}/lib/android_supervisor.sh"
config_set_defaults
gcm_init_traps
_GCM_RECONCILE_DELTA_LOADED=1
gcm_find_wg_bin() { return 0; }
gcm_cmd_reconcile() { return 0; }
ip() {
    if [[ "\${1:-}" == "monitor" ]]; then
        while true; do
            sleep 5 &
            wait "\$!" || true
        done
    fi
    return 0
}
android_supervisor_run 0
EOF
    chmod 0755 "${td_sup_script}"

    bash "${td_sup_script}" >/dev/null 2>&1 &
    td_sup_pid="$!"
    gcm_push_trap "rm -f ${td_cfg}/enabled; gcm_terminate_pids ${td_sup_pid}"

    _asup_wait_file_ready "${poll_started}" "${td_sup_pid}" "td race poll"
    _asup_wait_file_ready "${td_run}/netmon.pid" "${td_sup_pid}" \
        "td race netmon.pid"
    td_nm_pid="$(<"${td_run}/netmon.pid")"
    [[ -n "${td_nm_pid}" ]] || die "td race missing netmon pid"
    gcm_push_trap "gcm_terminate_pids ${td_nm_pid}"

    # Remove enabled while poll child is active, then wake sleep via SIGUSR1.
    rm -f "${td_cfg}/enabled"
    kill -USR1 "${td_sup_pid}" 2>/dev/null || true

    td_rc=0
    wait "${td_sup_pid}" || td_rc=$?
    _assert_eq "0" "${td_rc}" \
        "android_supervisor_run exits 0 without SIGUSR2 kill during teardown"
    for ((i = 0; i < 40; i++)); do
        kill -0 "${td_nm_pid}" 2>/dev/null || break
        sleep 0.05
    done
    if kill -0 "${td_nm_pid}" 2>/dev/null; then
        kill -KILL "${td_nm_pid}" 2>/dev/null || true
        die "SIGUSR2 teardown race leaked netmon PID ${td_nm_pid}"
    fi
    [[ ! -e "${td_run}/netmon.pid" ]] ||
        die "teardown left netmon.pid behind"
    [[ ! -e "${td_run}/supervisor.pid" ]] ||
        die "teardown left supervisor.pid behind"
)
printf 'PASS: SIGUSR2 teardown race regression test.\n'

# === 13. Mode transition, P2P_POLL_SEC clamping, and signal-safe SSE reap ===
(
    tr_cfg="${tmp_dir}/tr_cfg"
    tr_run="${tmp_dir}/tr_run"
    tr_sync_st="${tmp_dir}/tr_sync_st"
    create_directory "${tr_cfg}" "${tr_run}" "${tr_sync_st}"
    export GCM_SYNC_STATE_DIR="${tr_sync_st}"
    unset P2P_SYNC_MODE P2P_POLL_SEC

    tr_stub="${tmp_dir}/gcm_tr_stub"
    cat >"${tr_stub}" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *"--once"* ]]; then
    exit 0
fi
while true; do
    sleep 5 &
    wait "$!" || true
done
EOF
    chmod 0755 "${tr_stub}"
    export GCM_BIN="${tr_stub}"

    # 13a) poll -> sse transition resets far-future poll deadline immediately.
    printf 'tok-tr\n' >"${tr_cfg}/p2p.token"
    printf 'P2P_SYNC_MODE=poll\nP2P_POLL_SEC=3600\n' >"${tr_cfg}/config.env"
    android_sup_sync_reset_state
    android_sup_sync_reconcile "${tr_cfg}" "${tr_run}"
    [[ -n "${_ASUP_POLL_PID}" ]] || die "13a did not start initial poll"
    wait "${_ASUP_POLL_PID}" || true
    android_sup_sync_reconcile "${tr_cfg}" "${tr_run}"
    ((_ASUP_SYNC_NEXT_TS >= SECONDS + 3500)) ||
        die "13a expected far-future _ASUP_SYNC_NEXT_TS"

    printf 'P2P_SYNC_MODE=sse\nP2P_POLL_SEC=3600\n' >"${tr_cfg}/config.env"
    android_sup_sync_reconcile "${tr_cfg}" "${tr_run}"
    [[ -n "${_ASUP_SYNC_PID}" ]] ||
        die "poll -> sse transition must launch SSE immediately"
    _assert_eq "0" "${_ASUP_SYNC_NEXT_TS}" \
        "poll -> sse transition resets _ASUP_SYNC_NEXT_TS"
    gcm_push_trap "gcm_terminate_pids ${_ASUP_SYNC_PID}"
    android_sup_sync_stop_children
    rm -f "${tr_run}/sync.pid"

    # 13b) Lowering P2P_POLL_SEC clamps _ASUP_SYNC_NEXT_TS promptly.
    printf 'P2P_SYNC_MODE=poll\nP2P_POLL_SEC=3600\n' >"${tr_cfg}/config.env"
    android_sup_sync_reset_state
    android_sup_sync_reconcile "${tr_cfg}" "${tr_run}"
    wait "${_ASUP_POLL_PID}" || true
    android_sup_sync_reconcile "${tr_cfg}" "${tr_run}"
    ((_ASUP_SYNC_NEXT_TS >= SECONDS + 3500)) ||
        die "13b expected ~3600s deadline before clamping"

    printf 'P2P_SYNC_MODE=poll\nP2P_POLL_SEC=60\n' >"${tr_cfg}/config.env"
    android_sup_sync_reconcile "${tr_cfg}" "${tr_run}"
    ((_ASUP_SYNC_NEXT_TS <= SECONDS + 60)) ||
        die "lowering P2P_POLL_SEC to 60 must clamp _ASUP_SYNC_NEXT_TS"

    # 13c) Signal-safe SSE reaping uses android_sup_wait_child.
    sse_reap_stub="${tmp_dir}/gcm_sse_reap"
    cat >"${sse_reap_stub}" <<'EOF'
#!/usr/bin/env bash
exit 78
EOF
    chmod 0755 "${sse_reap_stub}"
    export GCM_BIN="${sse_reap_stub}"
    printf 'P2P_SYNC_MODE=sse\n' >"${tr_cfg}/config.env"
    android_sup_sync_reset_state
    android_sup_sync_reconcile "${tr_cfg}" "${tr_run}"
    [[ -n "${_ASUP_SYNC_PID}" ]] || die "13c did not start SSE child"
    wait_calls=0
    _real_awc_def="$(declare -f android_sup_wait_child)"
    eval "_real_${_real_awc_def}"
    android_sup_wait_child() {
        wait_calls=$((wait_calls + 1))
        _real_android_sup_wait_child "$@"
    }
    # Let child become a zombie so _asup_pid_is_alive returns 1.
    for ((i = 0; i < 40; i++)); do
        _asup_pid_is_alive "${_ASUP_SYNC_PID}" || break
        sleep 0.02
    done
    android_sup_sync_reconcile "${tr_cfg}" "${tr_run}" 2>/dev/null
    _assert_eq "1" "${wait_calls}" \
        "SSE reaping invokes signal-safe android_sup_wait_child"
    _assert_eq "1" "${_ASUP_SYNC_AUTH_ERR}" \
        "signal-safe SSE reap preserves exit 78 auth_error"
    _assert_eq "" "${_ASUP_SYNC_PID}" \
        "signal-safe SSE reap clears _ASUP_SYNC_PID"
)
printf 'PASS: mode transition, poll clamping, and signal-safe SSE reaping.\n'

printf 'All test_android_supervisor.sh tests passed.\n'
