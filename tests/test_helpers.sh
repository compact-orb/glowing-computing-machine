# shellcheck shell=bash
# Shared test helpers for glowing-computing-machine shell test suites.

[[ -n "${_GCM_TEST_HELPERS_LOADED:-}" ]] && return 0
readonly _GCM_TEST_HELPERS_LOADED=1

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

test_init_sandbox() {
    if ! declare -F gcm_init_traps >/dev/null 2>&1; then
        # shellcheck source=../lib/common.sh
        source "${REPO_ROOT}/lib/common.sh"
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
}

_reset_log() {
    local log_file="${1:-${MOCK_CALL_LOG:-${call_log:-}}}"
    [[ -n "${log_file}" ]] || return 0
    : >"${log_file}"
}

_cleanup_procs() {
    local pid=""
    if (($# > 0)); then
        for pid in "$@"; do
            if [[ -n "${pid}" ]]; then
                kill "${pid}" 2>/dev/null || true
                wait "${pid}" 2>/dev/null || true
            fi
        done
        return 0
    fi
    # shellcheck disable=SC2154
    for pid in "${sync_pid:-}" "${mock_pid:-}"; do
        if [[ -n "${pid}" ]]; then
            kill "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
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
