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
for ((_i = 0; _i < 100; _i++)); do
    if [[ -r "${sync_run}/peers.json" ]] &&
        [[ "$(jq -r '.revision' "${sync_run}/peers.json" 2>/dev/null)" == "1" ]]; then # gcm-lint: long-line
        break
    fi
    if ! kill -0 "${sync_pid}" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
if [[ ! -r "${sync_run}/peers.json" ]] ||
    [[ "$(jq -r '.revision' "${sync_run}/peers.json" 2>/dev/null)" != "1" ]]; then # gcm-lint: long-line
    gcm_terminate_pids "${sync_pid}"
    sync_pid=""
    _sync_out="$(cat "${sync_log}" 2>/dev/null || true)"
    _mock_out="$(cat "${log_file}" 2>/dev/null || true)"
    die "initial rev=1 not applied; log=${_sync_out}; mock=${_mock_out}"
fi

base_hwm="$(_read_vmhwm_kb "${sync_pid}")"
peak_hwm="${base_hwm}"

# Wait for calls 1..4 to complete (call 4 returns HTTP 401 -> exit 78).
for ((_i = 0; _i < 350; _i++)); do
    if ! kill -0 "${sync_pid}" 2>/dev/null; then
        break
    fi
    cur_hwm="$(_read_vmhwm_kb "${sync_pid}")"
    if ((cur_hwm > peak_hwm)); then
        peak_hwm="${cur_hwm}"
    fi
    sleep 0.1
done

if kill -0 "${sync_pid}" 2>/dev/null; then
    _hung_desc=()
    gcm_collect_descendants _hung_desc "${sync_pid}"
    gcm_terminate_pids "${sync_pid}"
    sync_pid=""
    _sync_out="$(cat "${sync_log}" 2>/dev/null || true)"
    _mock_out="$(cat "${log_file}" 2>/dev/null || true)"
    die "gcm p2p sync timed out (descendants=${_hung_desc[*]});" \
        "mock=${_mock_out}; log=${_sync_out}"
fi

sync_rc=0
wait "${sync_pid}" || sync_rc=$?
sync_pid=""

test_stop_mock_server "${mock_pid}"
mock_pid=""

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

# Direct bounded framing tests: burst delivery, newline-free overflow teardown,
# and strace read(2) syscall regression on a 200-peer SSE event.
# shellcheck source=../lib/p2p_sync.sh
source "${REPO_ROOT}/lib/p2p_sync.sh"

sse_awk_bin="awk"
sse_awk_chunked=0
sse_awk_opts=()
if [[ "$(awk -W version 2>&1 || true)" == mawk* ]]; then
    if command -v gawk >/dev/null 2>&1; then
        sse_awk_bin="gawk"
    else
        sse_awk_opts=(-W interactive)
        sse_awk_chunked=1
    fi
fi
sse_fold_bin="fold"
if command -v gnufold >/dev/null 2>&1; then
    sse_fold_bin="gnufold"
fi
sse_stdbuf_bin="stdbuf"
if command -v gnustdbuf >/dev/null 2>&1; then
    sse_stdbuf_bin="gnustdbuf"
fi

_sse_run_framer() {
    local _rf_hdr="$1" _rf_work="$2"
    if ((sse_awk_chunked == 1)); then
        LC_ALL=C "${sse_stdbuf_bin}" -oL "${sse_fold_bin}" -b -w 262161 |
            jq -R -r --unbuffered "${_P2P_JQ_CHUNK_MAWK}" |
            LC_ALL=C "${sse_awk_bin}" "${sse_awk_opts[@]}" \
                -v chunked=1 \
                -v hdr_file="${_rf_hdr}" \
                -v tmp_dir="${_rf_work}" \
                -v max_bytes=262144 \
                -v max_line=262160 \
                "${_P2P_AWK_SSE_FRAME}"
    else
        LC_ALL=C "${sse_stdbuf_bin}" -oL "${sse_fold_bin}" -b -w 262161 |
            LC_ALL=C "${sse_awk_bin}" "${sse_awk_opts[@]}" \
                -v chunked=0 \
                -v hdr_file="${_rf_hdr}" \
                -v tmp_dir="${_rf_work}" \
                -v max_bytes=262144 \
                -v max_line=262160 \
                "${_P2P_AWK_SSE_FRAME}"
    fi
}

_sse_start_watchdog() {
    local _sw_sec="$1" _sw_pid="$2" _sw_marker="$3" _sw_out="$4"
    (
        sleep "${_sw_sec}"
        printf 'timeout\n' >"${_sw_marker}"
        gcm_terminate_pids "${_sw_pid}"
    ) &
    printf -v "${_sw_out}" '%s' "$!"
}

# 1) Back-to-back event burst test (unnamed + snapshot events, comments, CRLF).
burst_work="${tmp_dir}/burst-work"
burst_state="${tmp_dir}/burst-state"
burst_run="${tmp_dir}/burst-run"
create_directory "${burst_work}" "${burst_state}" "${burst_run}"
burst_hdr="${burst_work}/sse.hdr"
burst_fifo="${burst_work}/sse.fifo"
burst_tmo="${burst_work}/timed_out"
printf 'HTTP/1.1 200 OK\r\nX-Request-Id: req-burst\r\n\r\n' >"${burst_hdr}"
mkfifo --mode=0600 "${burst_fifo}"

burst_in="${burst_work}/burst.sse"
python3 - "${burst_in}" "${peer_b_pub}" <<'PY'
import json, sys
out_path, pub = sys.argv[1], sys.argv[2]
chunks = [": keepalive\r\nretry: 5000\r\n\r\n"]
for rev in range(10, 15):
    snap = {
        "schema_version": 1,
        "revision": rev,
        "peers": [
            {
                "device_id": "peer-b",
                "wg_p2p_pubkey": pub,
                "assigned_ip": "198.19.240.3",
                "endpoint_ip": f"198.51.100.{rev}",
                "endpoint_port": 11135,
            }
        ],
    }
    ev_hdr = "event: snapshot\r\n" if rev % 2 == 0 else ""
    chunks.append(
        f"id: {rev}\r\n{ev_hdr}data: {json.dumps(snap)}\r\n\r\n"
    )
with open(out_path, "wb") as f:
    f.write("".join(chunks).encode("utf-8"))
PY

(
    _sse_run_framer "${burst_hdr}" "${burst_work}" <"${burst_in}"
) >"${burst_fifo}" &
burst_pid="$!"
burst_trap=""
gcm_push_trap "gcm_terminate_pids ${burst_pid}" burst_trap
burst_watch=""
_sse_start_watchdog 20 "${burst_pid}" "${burst_tmo}" burst_watch
burst_watch_trap=""
gcm_push_trap "gcm_terminate_pids ${burst_watch}" burst_watch_trap
burst_rev=0
burst_delay=8
# shellcheck disable=SC2034
burst_err=""
exec {burst_fd}<"${burst_fifo}"
_p2p_sync_consume_stream "${burst_fd}" "${burst_hdr}" "req-burst" \
    "${burst_pid}" "${own_pub}" "198.19.240.0/24" "${burst_state}" \
    "${burst_run}" 262144 "${burst_work}" burst_rev burst_delay burst_err
exec {burst_fd}<&-
gcm_terminate_pids "${burst_watch}"
gcm_disarm_trap "${burst_watch_trap}"
gcm_terminate_pids "${burst_pid}"
gcm_disarm_trap "${burst_trap}"
[[ ! -e "${burst_tmo}" ]] || die "burst test timed out after 20s"

_assert_eq "14" "${burst_rev}" "burst test processed all back-to-back events"
_assert_eq "2" "${burst_delay}" "burst test resets delay to 2 on HTTP 200"
_assert_eq "14" "$(jq -r '.revision' "${burst_run}/peers.json")" \
    "burst test persisted final snapshot rev=14"
_assert_eq "198.51.100.14" \
    "$(jq -r '.peers[0].endpoint_ip' "${burst_run}/peers.json")" \
    "burst test persisted final peer endpoint"
if compgen -G "${burst_work}/ev.*.json" >/dev/null; then
    die "burst test leaked ev.<seq>.json temp files"
fi

# 2) Newline-free oversized line test (triggers immediately, zero orphans).
ovf_work="${tmp_dir}/ovf-work"
ovf_state="${tmp_dir}/ovf-state"
ovf_run="${tmp_dir}/ovf-run"
create_directory "${ovf_work}" "${ovf_state}" "${ovf_run}"
ovf_hdr="${ovf_work}/sse.hdr"
ovf_fifo="${ovf_work}/sse.fifo"
ovf_src_pid_file="${ovf_work}/src.pid"
ovf_tmo="${ovf_work}/timed_out"
printf 'HTTP/1.1 200 OK\r\nX-Request-Id: req-ovf-line\r\n\r\n' >"${ovf_hdr}"
mkfifo --mode=0600 "${ovf_fifo}"

ovf_t0="$(_now_ms)"
(
    python3 -c '
import os, sys, time
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    fh.write(f"{os.getpid()}\n")
try:
    sys.stdout.buffer.write(b"data: " + b"X" * 524288)
    sys.stdout.buffer.flush()
    time.sleep(30)
except BrokenPipeError:
    pass
' "${ovf_src_pid_file}" 2>/dev/null |
        _sse_run_framer "${ovf_hdr}" "${ovf_work}"
) >"${ovf_fifo}" &
ovf_pipe_pid="$!"
ovf_trap=""
gcm_push_trap "gcm_terminate_pids ${ovf_pipe_pid}" ovf_trap
ovf_watch=""
_sse_start_watchdog 20 "${ovf_pipe_pid}" "${ovf_tmo}" ovf_watch
ovf_watch_trap=""
gcm_push_trap "gcm_terminate_pids ${ovf_watch}" ovf_watch_trap
ovf_rev=0
ovf_delay=16
# shellcheck disable=SC2034
ovf_err=""
ovf_log="${ovf_work}/ovf.log"
exec {ovf_fd}<"${ovf_fifo}"
ovf_desc=()
gcm_collect_descendants ovf_desc "${ovf_pipe_pid}"
_p2p_sync_consume_stream "${ovf_fd}" "${ovf_hdr}" "req-ovf-line" \
    "${ovf_pipe_pid}" "${own_pub}" "198.19.240.0/24" "${ovf_state}" \
    "${ovf_run}" 262144 "${ovf_work}" ovf_rev ovf_delay ovf_err 2>"${ovf_log}"
exec {ovf_fd}<&-
gcm_terminate_pids "${ovf_watch}"
gcm_disarm_trap "${ovf_watch_trap}"
gcm_terminate_pids "${ovf_pipe_pid}"
gcm_disarm_trap "${ovf_trap}"
ovf_t1="$(_now_ms)"
ovf_elapsed_ms=$((ovf_t1 - ovf_t0))
[[ ! -e "${ovf_tmo}" ]] ||
    die "newline-free overflow test timed out after 20s: $(<"${ovf_log}")"

_assert_eq "0" "${ovf_rev}" "newline-free overflow leaves last_rev unchanged"
_assert_eq "16" "${ovf_delay}" "newline-free overflow restores prev delay"
grep -Fq "SSE line exceeded 262160 bytes (id=req-ovf-line)" "${ovf_log}" ||
    die "Expected newline-free line cap warning: $(<"${ovf_log}")"
((ovf_elapsed_ms < 10000)) ||
    die "Newline-free overflow took too long (${ovf_elapsed_ms}ms)"
if [[ -r "${ovf_src_pid_file}" ]]; then
    ovf_src_pid="$(<"${ovf_src_pid_file}")"
    ovf_src_pid="${ovf_src_pid//$'\n'/}"
    if [[ -n "${ovf_src_pid}" ]]; then
        ovf_desc+=("${ovf_src_pid}")
    fi
fi
for _c_pid in "${ovf_desc[@]}"; do
    [[ "${_c_pid}" =~ ^[0-9]+$ ]] ||
        die "Invalid pipeline child PID '${_c_pid}'"
    for ((_i = 0; _i < 40; _i++)); do
        kill -0 "${_c_pid}" 2>/dev/null || break
        sleep 0.05
    done
    if kill -0 "${_c_pid}" 2>/dev/null; then
        die "Orphan pipeline process still alive: ${_c_pid}"
    fi
done

# 3) strace read(2) regression check on a 200-peer SSE event (< 2000 reads).
if command -v strace >/dev/null 2>&1 &&
    strace -f -e trace=read -c bash -c 'true | true' >/dev/null 2>&1; then
    st_work="${tmp_dir}/strace-work"
    st_state="${tmp_dir}/strace-state"
    st_run="${tmp_dir}/strace-run"
    create_directory "${st_work}" "${st_state}" "${st_run}"
    st_hdr="${st_work}/sse.hdr"
    st_sse="${st_work}/sse_200.txt"
    st_log="${st_work}/strace.txt"
    printf 'HTTP/1.1 200 OK\r\nX-Request-Id: req-strace\r\n\r\n' >"${st_hdr}"
    python3 - "${st_sse}" <<'PY'
import base64, json, sys
peers = []
for i in range(1, 201):
    k = base64.b64encode(bytes([i % 256]) * 32).decode()
    peers.append({
        "device_id": f"peer-{i}",
        "wg_p2p_pubkey": k,
        "assigned_ip": f"198.18.{i // 250}.{i % 250 + 1}",
        "endpoint_ip": f"198.51.100.{(i % 250) + 1}",
        "endpoint_port": 10000 + i,
    })
snap = json.dumps(
    {"schema_version": 1, "revision": 42, "peers": peers},
    separators=(",", ":"),
)
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(f"id: 42\nevent: snapshot\ndata: {snap}\n\n")
PY
    if ! timeout --kill-after=5 30 strace -f -e trace=read -c -o "${st_log}" \
        bash -c '
            set -euo pipefail
            source "$1"
            hdr="$2"; work="$3"; st="$4"; rn="$5"; sse_in="$6"; pub="$7"
            awk_bin="$8"; awk_chunked="$9"
            stdbuf_bin="${10}"; fold_bin="${11}"
            fifo="${work}/sse.fifo"
            mkfifo --mode=0600 "${fifo}"
            (
                if ((awk_chunked == 1)); then
                    LC_ALL=C "${stdbuf_bin}" -oL "${fold_bin}" -b -w 262161 \
                        <"${sse_in}" |
                        jq -R -r --unbuffered "${_P2P_JQ_CHUNK_MAWK}" |
                        LC_ALL=C "${awk_bin}" -W interactive \
                            -v chunked=1 \
                            -v hdr_file="${hdr}" \
                            -v tmp_dir="${work}" \
                            -v max_bytes=262144 \
                            -v max_line=262160 \
                            "${_P2P_AWK_SSE_FRAME}"
                else
                    LC_ALL=C "${stdbuf_bin}" -oL "${fold_bin}" -b -w 262161 \
                        <"${sse_in}" |
                        LC_ALL=C "${awk_bin}" \
                            -v chunked=0 \
                            -v hdr_file="${hdr}" \
                            -v tmp_dir="${work}" \
                            -v max_bytes=262144 \
                            -v max_line=262160 \
                            "${_P2P_AWK_SSE_FRAME}"
                fi
            ) >"${fifo}" &
            pid="$!"
            last_rev=0; delay_sec=2; err_body=""
            exec {fd}<"${fifo}"
            _p2p_sync_consume_stream "${fd}" "${hdr}" "req-strace" \
                "${pid}" "${pub}" "198.18.0.0/15" "${st}" "${rn}" \
                262144 "${work}" last_rev delay_sec err_body
            exec {fd}<&-
            gcm_terminate_pids "${pid}"
            [[ "${last_rev}" == "42" ]]
        ' _ "${REPO_ROOT}/lib/p2p_sync.sh" "${st_hdr}" "${st_work}" \
        "${st_state}" "${st_run}" "${st_sse}" "${own_pub}" \
        "${sse_awk_bin}" "${sse_awk_chunked}" \
        "${sse_stdbuf_bin}" "${sse_fold_bin}"; then
        st_out="$(cat "${st_log}" 2>/dev/null || true)"
        die "strace 200-peer SSE framing check failed: ${st_out}"
    fi
    _assert_eq "200" "$(jq -r '.peers | length' "${st_run}/peers.json")" \
        "strace 200-peer SSE snapshot applied"
    st_reads="$(
        awk '$NF == "read" && $4 ~ /^[0-9]+$/ { print $4; exit }' "${st_log}"
    )"
    st_reads="${st_reads:-0}"
    ((st_reads > 0 && st_reads < 2000)) ||
        die "Too many read(2) syscalls in 200-peer SSE framing: ${st_reads}"
fi

printf 'All test_sse_bounds.sh tests passed (VmHWM delta=%d KiB).\n' \
    "${delta_hwm}"
