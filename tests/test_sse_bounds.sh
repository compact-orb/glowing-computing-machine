#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools curl jq openssl python3

tmp_dir="" cfg_dir=""
test_init_sandbox

# shellcheck disable=SC2034
mock_pid=""
sync_pid=""
gcm_push_trap "_cleanup_procs"

_read_vmhwm_kb() {
    local pid="$1"
    awk '/^VmHWM:/ { print $2 }' "/proc/${pid}/status" 2>/dev/null || printf '0'
}

sync_state="${tmp_dir}/var-sync"
sync_run="${tmp_dir}/run-sync"
create_directory "${sync_state}" "${sync_run}"
set_permissions 0750 "${cfg_dir}" "${sync_state}" "${sync_run}"

own_pub="$(openssl rand -base64 32)"
peer_b_pub="$(openssl rand -base64 32)"

cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_P2P_ENABLED=0
EOF
printf '%s\n' "mock-ctrl-secret" >"${cfg_dir}/control.secret"
printf '%s\n' "mock-bearer-token" >"${cfg_dir}/p2p.token"
printf '%s\n' "${own_pub}" >"${cfg_dir}/wg_p2p.pub"
set_permissions 0600 "${cfg_dir}/control.secret" "${cfg_dir}/p2p.token"

port_file="${tmp_dir}/mock.port"
log_file="${tmp_dir}/mock.jsonl"

mock_port=""
# shellcheck disable=SC2034
test_start_mock_server mock_port mock_pid "${port_file}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    --log-file "${log_file}" \
    --mode sse_bounds \
    --peer-b-pub "${peer_b_pub}" \
    --port-file "${port_file}"
mock_url="http://127.0.0.1:${mock_port}"

cat >"${cfg_dir}/p2p.env" <<EOF
CONTROL_URL=${mock_url}
P2P_DEVICE_ID=host-a
P2P_ASSIGNED_IP=198.19.240.2
EOF

sync_log="${tmp_dir}/sync.log"
GCM_CONFIG_DIR="${cfg_dir}" \
    GCM_P2P_REQUIRE_INET=0 \
    GCM_SYNC_RUN_DIR="${sync_run}" \
    GCM_SYNC_STATE_DIR="${sync_state}" \
    "${REPO_ROOT}/bin/gcm" p2p sync >"${sync_log}" 2>&1 &
sync_pid="$!"

# Wait for initial valid snapshot rev=1 before sampling baseline VmHWM.
for ((_i = 0; _i < 50; _i++)); do
    if [[ -r "${sync_run}/peers.json" ]] &&
        [[ "$(jq -r '.revision' "${sync_run}/peers.json" 2>/dev/null)" == "1" ]]; then # gcm-lint: long-line
        break
    fi
    sleep 0.05
done
_assert_eq "1" "$(jq -r '.revision' "${sync_run}/peers.json")" \
    "initial rev=1 applied"

base_hwm="$(_read_vmhwm_kb "${sync_pid}")"
peak_hwm="${base_hwm}"

# Wait for calls 1..4 to complete (call 4 returns HTTP 401 -> exit 78).
for ((_i = 0; _i < 250; _i++)); do
    if ! kill -0 "${sync_pid}" 2>/dev/null; then
        break
    fi
    cur_hwm="$(_read_vmhwm_kb "${sync_pid}")"
    if ((cur_hwm > peak_hwm)); then
        peak_hwm="${cur_hwm}"
    fi
    sleep 0.1
done

sync_rc=0
wait "${sync_pid}" || sync_rc=$?
sync_pid=""

_assert_eq "78" "${sync_rc}" "gcm p2p sync exits 78 on HTTP 401"
_assert_eq "2" "$(jq -r '.revision' "${sync_run}/peers.json")" \
    "rev=2 applied after oversized SSE rejections"
_assert_eq "2" "$(<"${sync_state}/last_event_id")" \
    "last_event_id updated to 2"

call2_last="$(jq -r 'select(.call == 2) | .last_event_id' "${log_file}")"
call3_last="$(jq -r 'select(.call == 3) | .last_event_id' "${log_file}")"
_assert_eq "1" "${call2_last}" "call 2 preserved Last-Event-ID: 1"
_assert_eq "1" "${call3_last}" "call 3 preserved Last-Event-ID: 1"

grep -Fq "SSE event exceeded 262144 bytes" "${sync_log}" ||
    die "Expected multi-line SSE cap warning in log: $(<"${sync_log}")"
grep -Fq "SSE line exceeded 262160 bytes" "${sync_log}" ||
    die "Expected single-line SSE cap warning in log: $(<"${sync_log}")"

delta_hwm=$((peak_hwm - base_hwm))
if ((delta_hwm >= 4096)); then
    die "Unbounded SSE buffer: VmHWM delta=${delta_hwm} KiB" \
        "(base=${base_hwm}, peak=${peak_hwm})"
fi

printf 'All test_sse_bounds.sh tests passed (VmHWM delta=%d KiB).\n' \
    "${delta_hwm}"
