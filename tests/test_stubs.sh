# shellcheck shell=bash
# Composable command stub builders for glowing-computing-machine shell tests.

[[ -n "${_GCM_TEST_STUBS_LOADED:-}" ]] && return 0
readonly _GCM_TEST_STUBS_LOADED=1

stub_write() {
    local name="${1:?missing stub name}"
    # shellcheck disable=SC2154
    local dir="${2:-${stub_bin:?stub_bin is not set}}"
    cat >"${dir}/${name}"
    chmod 0755 "${dir}/${name}"
}

stub_noop() {
    local cmd=""
    for cmd in "$@"; do
        stub_write "${cmd}" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    done
}

stub_noop_log() {
    local cmd=""
    for cmd in "$@"; do
        stub_write "${cmd}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s %s\n' '${cmd}' "\$*" >>"\${MOCK_CALL_LOG}"
exit 0
EOF
    done
}

stub_passthrough_log() {
    local name="${1:?missing stub name}"
    local real_bin="${2:?missing real binary path}"
    local log_var="${3:-MOCK_CALL_LOG}"
    local mode="${4:-args}"
    local q_real="" log_stmt=""
    printf -v q_real '%q' "${real_bin}"
    if [[ "${mode}" == "name" ]]; then
        log_stmt="printf '%s\n' '${name}' >>\"\${${log_var}}\""
    else
        log_stmt="printf '%s %s\n' '${name}' \"\$*\" >>\"\${${log_var}}\""
    fi
    stub_write "${name}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
${log_stmt}
exec ${q_real} "\$@"
EOF
}

test_guard_host_daemons() {
    # shellcheck disable=SC2154
    local dir="${1:-${stub_bin:?stub_bin is not set}}"
    stub_write systemctl "${dir}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${TEST_DAEMON_GUARD_LOG:-}" ]]; then
    printf 'systemctl %s\n' "$*" >>"${TEST_DAEMON_GUARD_LOG}"
fi
verb=""
for arg in "$@"; do
    case "${arg}" in
    -*) ;;
    *)
        verb="${arg}"
        break
        ;;
    esac
done
case "${verb}" in
is-active | is-enabled | show)
    exit 1
    ;;
*)
    exit 0
    ;;
esac
EOF
    stub_write resolvectl "${dir}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${TEST_DAEMON_GUARD_LOG:-}" ]]; then
    printf 'resolvectl %s\n' "$*" >>"${TEST_DAEMON_GUARD_LOG}"
fi
exit 0
EOF
    stub_write nmcli "${dir}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--probe-exec" ]]; then
    exit 0
fi
if [[ -n "${TEST_DAEMON_GUARD_LOG:-}" ]]; then
    printf 'nmcli %s\n' "$*" >>"${TEST_DAEMON_GUARD_LOG}"
fi
if [[ "${1:-}" == "-t" ]]; then
    exit 1
fi
exit 0
EOF
    if ! "${dir}/nmcli" --probe-exec >/dev/null 2>&1; then
        die "TMPDIR (${TMPDIR:-/tmp}) is mounted noexec;" \
            "set TMPDIR to an exec-capable directory."
    fi
    if [[ "${PATH%%:*}" != "${dir}" ]]; then
        export PATH="${dir}:${PATH}"
    fi
}

stub_systemctl() {
    local mode="${1:-unit}"
    if [[ "${mode}" == "unbound" ]]; then
        stub_write systemctl <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "is-active" ]]; then
    [[ -f "${MOCK_STATE_DIR}/unbound_active" ]]
    exit $?
fi
if [[ "${1:-}" == "show" && "${2:-}" == "--property=InvocationID" &&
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
printf 'systemctl %s\n' "$*" >>"${MOCK_CALL_LOG}"
if [[ "${1:-}" == "start" || "${1:-}" == "reload-or-restart" ||
    "${1:-}" == "restart" ]]; then
    : >"${MOCK_STATE_DIR}/unbound_active"
    if [[ "${1}" == "restart" ]]; then
        : >"${MOCK_STATE_DIR}/restarted_gcm-unbound.service"
    fi
elif [[ "${1:-}" == "stop" ]]; then
    rm -f "${MOCK_STATE_DIR}/unbound_active" \
        "${MOCK_STATE_DIR}/restarted_gcm-unbound.service"
fi
EOF
        return 0
    fi
    stub_write systemctl <<'EOF'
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
start | reload-or-restart | restart)
    unit="${2:-}"
    : >"${MOCK_STATE_DIR}/active_${unit}"
    if [[ "${1}" == "restart" ]]; then
        : >"${MOCK_STATE_DIR}/restarted_${unit}"
    fi
    exit 0
    ;;
stop)
    unit="${2:-}"
    rm -f "${MOCK_STATE_DIR}/active_${unit}" \
        "${MOCK_STATE_DIR}/restarted_${unit}"
    exit 0
    ;;
esac
exit 0
EOF
}

stub_unbound_checkconf() {
    local log_calls=1
    if [[ "${1:-}" == "--no-log" ]]; then
        log_calls=0
    fi
    if ((log_calls == 1)); then
        stub_write unbound-checkconf <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'unbound-checkconf %s\n' "$*" >>"${MOCK_CALL_LOG}"
if [[ -f "${MOCK_STATE_DIR}/checkconf_fail" ]]; then
    exit 1
fi
exit 0
EOF
        return 0
    fi
    stub_write unbound-checkconf <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ -f "${MOCK_STATE_DIR}/checkconf_fail" ]]; then
    exit 1
fi
exit 0
EOF
}

stub_ss() {
    local log_calls=1
    if [[ "${1:-}" == "--no-log" ]]; then
        log_calls=0
    fi
    if ((log_calls == 0)); then
        stub_write ss <<'EOF'
#!/usr/bin/env bash
printf 'UNCONN 0 0 127.0.53.1:53 0.0.0.0:*\n'
EOF
        return 0
    fi
    stub_write ss <<'EOF'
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
after_restart)
    if [[ -f "${MOCK_STATE_DIR}/restarted_gcm-unbound.service" ]]; then
        printf 'UNCONN 0 0 127.0.53.1:53 0.0.0.0:*\n'
    else
        printf 'UNCONN 0 0 127.0.0.53:53 0.0.0.0:*\n'
    fi
    ;;
never)
    printf 'UNCONN 0 0 127.0.0.53:53 0.0.0.0:*\n'
    ;;
esac
exit 0
EOF
}

stub_wg() {
    stub_write wg <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'wg %s\n' "$*" >>"${MOCK_CALL_LOG}"
case "${1:-}" in
pubkey)
    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
    ;;
show)
    case "${3:-}" in
    peers)
        if [[ -f "${MOCK_STATE_DIR}/wg_peers_live" ]]; then
            cat "${MOCK_STATE_DIR}/wg_peers_live"
        fi
        ;;
    latest-handshakes)
        if [[ -f "${MOCK_STATE_DIR}/wg_hs_seq" ]]; then
            idx=0
            if [[ -f "${MOCK_STATE_DIR}/wg_hs_idx" ]]; then
                idx="$(<"${MOCK_STATE_DIR}/wg_hs_idx")"
            fi
            idx=$((idx + 1))
            printf '%s\n' "${idx}" >"${MOCK_STATE_DIR}/wg_hs_idx"
            line="$(sed -n "${idx}p" "${MOCK_STATE_DIR}/wg_hs_seq")"
            if [[ -n "${line}" ]]; then
                printf '%b\n' "${line}"
            fi
        else
            now="$(date +%s)"
            printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\t%s\n' \
                "$((now - 5))"
        fi
        ;;
    esac
    ;;
setconf | syncconf)
    printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\n' \
        >"${MOCK_STATE_DIR}/wg_peers_live"
    ;;
esac
EOF
}

stub_wg_keygen_fallback() {
    if command -v wg >/dev/null 2>&1; then
        return 0
    fi
    stub_write wg <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "genkey" || "${1:-}" == "pubkey" ]]; then
    openssl rand -base64 32
fi
EOF
    # shellcheck disable=SC2154
    export PATH="${stub_bin}:${PATH}"
}

stub_nft() {
    local mode="${1:-reconcile}"
    if [[ "${mode}" == "apps" ]]; then
        stub_write nft <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
    [[ -f "${MOCK_STATE_DIR}/nft_apps_table" ]]
    exit $?
elif [[ "${1:-}" == "delete" && "${2:-}" == "table" ]]; then
    printf 'nft delete %s\n' "$3" >>"${MOCK_CALL_LOG}"
    rm -f "${MOCK_STATE_DIR}/nft_apps_table"
    exit 0
elif [[ "${1:-}" == "-f" && "${2:-}" == "-" ]]; then
    cat >"${MOCK_NFT_ROOT}"
    : >"${MOCK_STATE_DIR}/nft_apps_table"
    printf 'nft -f -\n' >>"${MOCK_CALL_LOG}"
    exit 0
fi
printf 'nft %s\n' "$*" >>"${MOCK_CALL_LOG}"
exit 0
EOF
        return 0
    fi
    stub_write nft <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
    tbl="${3:-}"
    if [[ "${tbl}" == "inet gcm" ]]; then
        [[ -f "${MOCK_STATE_DIR}/nft_gcm" ]]
        exit $?
    elif [[ "${tbl}" == "inet gcm_apps" ]]; then
        [[ -f "${MOCK_STATE_DIR}/nft_gcm_apps" ]]
        exit $?
    fi
    exit 1
elif [[ "${1:-}" == "delete" && "${2:-}" == "table" ]]; then
    tbl="${3:-}"
    printf 'nft delete %s\n' "${tbl}" >>"${MOCK_CALL_LOG}"
    [[ "${tbl}" == "inet gcm" ]] && rm -f "${MOCK_STATE_DIR}/nft_gcm"
    [[ "${tbl}" == "inet gcm_apps" ]] &&
        rm -f "${MOCK_STATE_DIR}/nft_gcm_apps"
    exit 0
elif [[ "${1:-}" == "-f" && "${2:-}" == "-" ]]; then
    body="$(cat)"
    if [[ "${body}" == *"flush chain inet gcm dns_guard"* ]]; then
        printf 'nft_dns_guard_flush\n' >>"${MOCK_CALL_LOG}"
        : >"${MOCK_STATE_DIR}/nft_gcm"
    elif [[ "${body}" == *"inet gcm_apps"* ]]; then
        printf 'nft_apps_flush\n' >>"${MOCK_CALL_LOG}"
        printf '%s\n' "${body}" >"${MOCK_STATE_DIR}/nft_apps_last"
        : >"${MOCK_STATE_DIR}/nft_gcm_apps"
    else
        printf 'nft_other\n' >>"${MOCK_CALL_LOG}"
    fi
    exit 0
fi
printf 'nft %s\n' "$*" >>"${MOCK_CALL_LOG}"
EOF
}
