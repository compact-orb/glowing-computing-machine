# shellcheck shell=bash
# Shared test helpers for glowing-computing-machine shell test suites.

[[ -n "${_GCM_TEST_HELPERS_LOADED:-}" ]] && return 0
readonly _GCM_TEST_HELPERS_LOADED=1

# Isolate tests from any outer systemd runner (e.g. GitHub Actions).
unset INVOCATION_ID

if [[ -z "${REPO_ROOT:-}" ]]; then
    _gcm_th_self="$(realpath "${BASH_SOURCE[0]}")"
    REPO_ROOT="${_gcm_th_self%/*/*}"
    unset _gcm_th_self
fi

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%q actual=%q\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

_assert_contains() {
    local haystack="$1" needle="$2" label="$3"
    if [[ "${haystack}" != *"${needle}"* ]]; then
        printf 'FAIL [%s]: missing %q\n' "${label}" "${needle}" >&2
        exit 1
    fi
}

_assert_not_contains() {
    local haystack="$1" needle="$2" label="$3"
    if [[ "${haystack}" == *"${needle}"* ]]; then
        printf 'FAIL [%s]: unexpected %q\n' "${label}" "${needle}" >&2
        exit 1
    fi
}

test_require_tools() {
    local -a missing_tools=()
    local cmd=""
    for cmd in "$@"; do
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            missing_tools+=("${cmd}")
        fi
    done
    if ((${#missing_tools[@]} > 0)); then
        local IFS=' '
        printf 'SKIP: %s requires: %s\n' \
            "${0##*/}" "${missing_tools[*]}" >&2
        exit 77
    fi
}

# Note: when /tmp is mounted noexec, set TMPDIR to an exec-capable directory
# so generated executable stubs in stub_bin can run.
test_init_sandbox() {
    if ! declare -F gcm_init_traps >/dev/null 2>&1; then
        # shellcheck source=../lib/common.sh
        source "${REPO_ROOT}/lib/common.sh"
    fi
    if ! declare -F test_guard_host_daemons >/dev/null 2>&1; then
        # shellcheck source=./test_stubs.sh
        source "${REPO_ROOT}/tests/test_stubs.sh"
    fi
    gcm_init_traps

    tmp_dir=""
    gcm_mktemp_dir tmp_dir

    stub_bin="${tmp_dir}/bin"
    cfg_dir="${tmp_dir}/etc-gcm"
    state_dir="${tmp_dir}/var-gcm"
    run_dir="${tmp_dir}/run-gcm"
    mock_state="${tmp_dir}/mock-state"
    call_log="${tmp_dir}/calls.log"

    create_directory "${stub_bin}" "${cfg_dir}" "${state_dir}" \
        "${run_dir}" "${mock_state}" "$@"

    export GCM_CONFIG_DIR="${cfg_dir}"
    export GCM_STATE_DIR="${state_dir}"
    export GCM_RUN_DIR="${run_dir}"
    export GCM_DRY_RUN=0
    export GCM_FORCE_REFRESH=0
    export MOCK_CALL_LOG="${call_log}"
    export MOCK_STATE_DIR="${mock_state}"

    if [[ "${TEST_ALLOW_REAL_SYSTEM_PATH:-0}" != "1" ]]; then
        test_guard_host_daemons "${stub_bin}"
    fi
}

_reset_log() {
    local log_file="${1:-${MOCK_CALL_LOG:-${call_log:-}}}"
    [[ -n "${log_file}" ]] || return 0
    : >"${log_file}"
}

_cleanup_procs() {
    local -a pids=()
    local pid=""
    if (($# > 0)); then
        for pid in "$@"; do
            [[ -n "${pid}" ]] && pids+=("${pid}")
        done
    else
        # shellcheck disable=SC2154
        for pid in "${sync_pid:-}" "${mock_pid:-}"; do
            [[ -n "${pid}" ]] && pids+=("${pid}")
        done
    fi
    ((${#pids[@]} > 0)) || return 0
    if declare -F gcm_terminate_pids >/dev/null 2>&1; then
        gcm_terminate_pids "${pids[@]}"
        return 0
    fi
    for pid in "${pids[@]}"; do
        kill "${pid}" 2>/dev/null || true
        wait "${pid}" 2>/dev/null || true
    done
}

declare -Ag _GCM_MOCK_TRAPS=()

# Start a background mock HTTP server, wait for port file, register LIFO trap.
# Usage: test_start_mock_server <port_var> <pid_var> <port_file> <cmd...>
test_start_mock_server() {
    local _tms_port_var="$1"
    local _tms_pid_var="$2"
    local _tms_port_file="$3"
    shift 3

    rm -f "${_tms_port_file}"
    "$@" &
    local _tms_pid="$!"
    local _tms_handle=""
    gcm_push_trap "_cleanup_procs ${_tms_pid}" _tms_handle
    _GCM_MOCK_TRAPS["${_tms_pid}"]="${_tms_handle}"

    local _tms_max="${TEST_MOCK_TIMEOUT_TICKS:-100}"
    local _tms_i=0
    for ((_tms_i = 0; _tms_i < _tms_max; _tms_i++)); do
        if [[ -s "${_tms_port_file}" ]]; then
            break
        fi
        if ! kill -0 "${_tms_pid}" 2>/dev/null; then
            wait "${_tms_pid}" 2>/dev/null || true
            die "Mock HTTP server exited before writing ${_tms_port_file}"
        fi
        sleep 0.05
    done
    if [[ ! -s "${_tms_port_file}" ]]; then
        test_stop_mock_server "${_tms_pid}"
        die "Mock HTTP server failed to write ${_tms_port_file}"
    fi

    local _tms_port=""
    _tms_port="$(<"${_tms_port_file}")"
    _tms_port="${_tms_port//$'\r'/}"
    _tms_port="${_tms_port//$'\n'/}"
    if [[ -n "${_tms_port_var}" ]]; then
        printf -v "${_tms_port_var}" '%s' "${_tms_port}"
    fi
    if [[ -n "${_tms_pid_var}" ]]; then
        printf -v "${_tms_pid_var}" '%s' "${_tms_pid}"
    fi
}

test_stop_mock_server() {
    local _tms_pid="${1:-}"
    [[ -n "${_tms_pid}" ]] || return 0
    _cleanup_procs "${_tms_pid}"
    local _tms_handle="${_GCM_MOCK_TRAPS[${_tms_pid}]:-}"
    if [[ -n "${_tms_handle}" ]]; then
        unset '_GCM_MOCK_TRAPS['"${_tms_pid}"']'
        if [[ "${_tms_handle}" == "t_${_GCM_TRAP_OWNER_PID:-}_"* ]]; then
            gcm_disarm_trap "${_tms_handle}"
        fi
    fi
}

_now_ms() {
    local now="${EPOCHREALTIME:-}"
    if [[ "${now}" == *.* || "${now}" == *,* ]]; then
        local sec="${now%%[.,]*}"
        local frac="${now#*[.,]}000"
        printf '%d\n' $((10#${sec} * 1000 + 10#${frac:0:3}))
        return 0
    fi
    date +%s%3N
}

_mode_of() {
    stat --format='%a' "$1"
}

_setup_app_env() {
    local cfg_d="$1" app_name="$2" slot="$3" ports="$4"
    create_directory "${cfg_d}/apps.d/${app_name}"
    cat >"${cfg_d}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
EOF
    cat >"${cfg_d}/apps.d/${app_name}.conf" <<EOF
APP_SLOT=${slot}
APP_LOCAL_PORTS=${ports}
WS_LOCATION=US
EOF
    cat >"${cfg_d}/apps.d/${app_name}/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-sess-hash
DEVICE_ID_INET=dev-reconcile-lock
WS_IS_PREMIUM=1
EOF
    (
        umask 077
        wg genkey >"${cfg_d}/apps.d/${app_name}/wg_inet.key"
        wg pubkey <"${cfg_d}/apps.d/${app_name}/wg_inet.key" \
            >"${cfg_d}/apps.d/${app_name}/wg_inet.pub"
    )
}
