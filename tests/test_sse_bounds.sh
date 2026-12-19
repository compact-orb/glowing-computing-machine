#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

gcm_init_traps

missing_tools=()
for cmd in curl jq openssl python3; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        missing_tools+=("${cmd}")
    fi
done
if ((${#missing_tools[@]} > 0)); then
    printf 'SKIP: test_sse_bounds.sh requires: %s\n' \
        "${missing_tools[*]}" >&2
    exit 77
fi

tmp_dir=""
gcm_mktemp_dir tmp_dir
mock_pid=""
sync_pid=""

_cleanup_procs() {
    if [[ -n "${sync_pid}" ]]; then
        kill "${sync_pid}" 2>/dev/null || true
        wait "${sync_pid}" 2>/dev/null || true
    fi
    if [[ -n "${mock_pid}" ]]; then
        kill "${mock_pid}" 2>/dev/null || true
        wait "${mock_pid}" 2>/dev/null || true
    fi
}
gcm_push_trap "_cleanup_procs"

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%s actual=%s\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

_read_vmhwm_kb() {
    local pid="$1"
    awk '/^VmHWM:/ { print $2 }' "/proc/${pid}/status" 2>/dev/null || printf '0'
}

cfg_dir="${tmp_dir}/etc-gcm"
sync_state="${tmp_dir}/var-sync"
sync_run="${tmp_dir}/run-sync"
create_directory "${cfg_dir}" "${sync_state}" "${sync_run}"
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

cat >"${tmp_dir}/mock_sse.py" <<'PY'
import http.server
import json
import sys
import time
from pathlib import Path

PEER_B_PUB = sys.argv[1]
PORT_FILE = Path(sys.argv[2])
LOG_FILE = Path(sys.argv[3])
STATE = {"calls": 0}


def log_req(entry):
    with LOG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send_sse_headers(self, req_id):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store, no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Request-Id", req_id)
        self.end_headers()

    def do_GET(self):
        if self.path != "/v1/events":
            self.send_response(404)
            self.end_headers()
            return

        STATE["calls"] += 1
        call_n = STATE["calls"]
        last_id = self.headers.get("Last-Event-ID", "")
        req_id = self.headers.get("X-Request-Id", f"req-{call_n}")
        log_req({
            "call": call_n,
            "last_event_id": last_id,
            "ts": time.monotonic(),
        })

        try:
            if call_n == 1:
                self._send_sse_headers(req_id)
                self.wfile.write(b": keepalive\n\n")
                snap1 = {
                    "schema_version": 1,
                    "revision": 1,
                    "peers": [{
                        "device_id": "peer-b",
                        "wg_p2p_pubkey": PEER_B_PUB,
                        "assigned_ip": "198.19.240.3",
                        "endpoint_ip": "198.51.100.10",
                        "endpoint_port": 11135,
                    }],
                }
                frame1 = (
                    f"id: 1\nevent: snapshot\n"
                    f"data: {json.dumps(snap1)}\n\n"
                ).encode("utf-8")
                self.wfile.write(frame1)
                self.wfile.flush()
                time.sleep(0.2)

                # Stream 2 MiB (256 x 8 KiB) of unterminated data: lines.
                line = b"data: " + (b"A" * 8192) + b"\n"
                for _ in range(256):
                    self.wfile.write(line)
                    self.wfile.flush()
                time.sleep(0.5)
                return

            if call_n == 2:
                self._send_sse_headers(req_id)
                self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
                # Stream a single 512 KiB data: line with no trailing newline.
                self.wfile.write(b"data: " + (b"B" * 524288))
                self.wfile.flush()
                time.sleep(0.5)
                return

            if call_n == 3:
                self._send_sse_headers(req_id)
                snap2 = {
                    "schema_version": 1,
                    "revision": 2,
                    "peers": [{
                        "device_id": "peer-b",
                        "wg_p2p_pubkey": PEER_B_PUB,
                        "assigned_ip": "198.19.240.3",
                        "endpoint_ip": "198.51.100.20",
                        "endpoint_port": 11135,
                    }],
                }
                frame2 = (
                    f"id: 2\nevent: snapshot\n"
                    f"data: {json.dumps(snap2)}\n\n"
                ).encode("utf-8")
                self.wfile.write(frame2)
                self.wfile.flush()
                time.sleep(0.2)
                return

            raw = b'{"schema_version":1,"error":"invalid_token"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Request-Id", req_id)
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            return


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
PORT_FILE.write_text(str(srv.server_address[1]), encoding="utf-8")
srv.serve_forever()
PY

python3 "${tmp_dir}/mock_sse.py" "${peer_b_pub}" "${port_file}" \
    "${log_file}" &
mock_pid="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -s "${port_file}" ]] && break
    sleep 0.1
done
[[ -s "${port_file}" ]] || die "Mock SSE server failed to start"
mock_url="http://127.0.0.1:$(<"${port_file}")"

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
