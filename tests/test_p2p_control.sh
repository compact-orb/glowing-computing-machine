#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/p2p_control.sh
source "${REPO_ROOT}/lib/p2p_control.sh"

gcm_init_traps

missing_tools=()
for cmd in curl jq openssl python3 wg; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        missing_tools+=("${cmd}")
    fi
done
if ((${#missing_tools[@]} > 0)); then
    printf 'SKIP: test_p2p_control.sh requires: %s\n' \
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

cfg_dir="${tmp_dir}/etc-gcm"
state_dir="${tmp_dir}/var-gcm"
sync_state="${tmp_dir}/var-sync"
sync_run="${tmp_dir}/run-sync"
create_directory "${cfg_dir}" "${state_dir}" "${sync_state}" "${sync_run}"
set_permissions 0750 "${cfg_dir}" "${state_dir}" "${sync_state}" "${sync_run}"

cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_P2P_ENABLED=0
EOF

ctrl_sec="mock-ctrl-secret-999"
boot_sec="mock-boot-secret-888"
edge_in="${tmp_dir}/ctrl.in"
boot_in="${tmp_dir}/boot.in"
printf '%s\n' "${ctrl_sec}" >"${edge_in}"
printf '%s\n' "${boot_sec}" >"${boot_in}"

peer_b_pub="$(wg genkey | wg pubkey)"
port_file="${tmp_dir}/mock.port"
log_file="${tmp_dir}/mock.jsonl"

cat >"${tmp_dir}/mock_ctrl.py" <<'PY'
import http.server
import json
import sys
import time
from pathlib import Path

PEER_B_PUB = sys.argv[1]
PORT_FILE = Path(sys.argv[2])
LOG_FILE = Path(sys.argv[3])
CTRL_SEC = sys.argv[4]
BOOT_SEC = sys.argv[5]
STATE = {"sse_calls": 0}


def log_req(entry):
    with LOG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send_json(self, code, obj, req_id="mock-req"):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Request-Id", req_id)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        edge = self.headers.get("X-Control-Secret", "")
        auth = self.headers.get("Authorization", "")
        req_id = self.headers.get("X-Request-Id", "req")
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        if edge != CTRL_SEC:
            self._send_json(403, {"schema_version": 1, "error": "forbidden"},
                            req_id)
            return

        if self.path == "/v1/register":
            if auth != f"Bearer {BOOT_SEC}":
                self._send_json(403, {"schema_version": 1,
                                      "error": "forbidden"}, req_id)
                return
            log_req({"path": self.path, "body": body})
            own_pub = body["wg_p2p_pubkey"]
            self._send_json(200, {
                "schema_version": 1,
                "device_id": body["device_id"],
                "assigned_ip": "198.19.240.2",
                "bearer_token": "devtok-secret-123",
                "revision": 1,
                "peers": [
                    {
                        "device_id": body["device_id"],
                        "wg_p2p_pubkey": own_pub,
                        "assigned_ip": "198.19.240.2",
                        "endpoint_ip": None,
                        "endpoint_port": None,
                    },
                    {
                        "device_id": "peer-b",
                        "wg_p2p_pubkey": PEER_B_PUB,
                        "assigned_ip": "198.19.240.3",
                        "endpoint_ip": None,
                        "endpoint_port": None,
                    },
                ],
            }, req_id)
            return

        if self.path == "/v1/endpoint":
            if auth != "Bearer devtok-secret-123":
                self._send_json(403, {"schema_version": 1,
                                      "error": "forbidden"}, req_id)
                return
            log_req({"path": self.path, "body": body})
            self._send_json(200, {"schema_version": 1, "revision": 2}, req_id)
            return

        self._send_json(404, {"schema_version": 1, "error": "not_found"},
                        req_id)

    def do_GET(self):
        if self.path != "/v1/events":
            self._send_json(404, {"schema_version": 1, "error": "not_found"})
            return
        STATE["sse_calls"] += 1
        call_n = STATE["sse_calls"]
        last_id = self.headers.get("Last-Event-ID", "")
        req_id = self.headers.get("X-Request-Id", "sse")
        log_req({"path": self.path, "call": call_n, "last_event_id": last_id})

        if call_n >= 2:
            self._send_json(403, {"schema_version": 1, "error": "revoked",
                                  "message": "revoked"}, req_id)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store, no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Request-Id", req_id)
        self.end_headers()

        # 1) Keepalive ping.
        self.wfile.write(b": ping\n\n")
        self.wfile.flush()
        time.sleep(0.1)

        # 2) Valid snapshot rev=3 updating peer-b endpoint.
        snap3 = {
            "schema_version": 1,
            "revision": 3,
            "peers": [
                {
                    "device_id": "peer-b",
                    "wg_p2p_pubkey": PEER_B_PUB,
                    "assigned_ip": "198.19.240.3",
                    "endpoint_ip": "198.51.100.44",
                    "endpoint_port": 11135,
                }
            ],
        }
        frame3 = (f"id: 3\nevent: snapshot\n"
                  f"data: {json.dumps(snap3)}\n\n").encode("utf-8")
        self.wfile.write(frame3)
        self.wfile.flush()
        time.sleep(0.15)

        # 3) Rogue snapshot outside P2P_SUBNET must be rejected by sync client.
        rogue = {
            "schema_version": 1,
            "revision": 4,
            "peers": [
                {
                    "device_id": "evil",
                    "wg_p2p_pubkey": PEER_B_PUB,
                    "assigned_ip": "10.0.0.5",
                    "endpoint_ip": "198.51.100.99",
                    "endpoint_port": 443,
                }
            ],
        }
        frame4 = (f"id: 4\nevent: snapshot\n"
                  f"data: {json.dumps(rogue)}\n\n").encode("utf-8")
        self.wfile.write(frame4)
        self.wfile.flush()
        time.sleep(0.15)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
PORT_FILE.write_text(str(srv.server_address[1]), encoding="utf-8")
srv.serve_forever()
PY

python3 "${tmp_dir}/mock_ctrl.py" "${peer_b_pub}" "${port_file}" \
    "${log_file}" "${ctrl_sec}" "${boot_sec}" &
mock_pid="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -s "${port_file}" ]] && break
    sleep 0.1
done
[[ -s "${port_file}" ]] || die "Mock control server failed to start"
MOCK_URL="http://127.0.0.1:$(<"${port_file}")"

export GCM_P2P_REQUIRE_INET=0
export GCM_SYNC_STATE_DIR="${sync_state}"
export GCM_SYNC_RUN_DIR="${sync_run}"

# 1) Test registration & own-pubkey filtering & secret hygiene.
reg_out="$(
    p2p_register_device "${cfg_dir}" "${state_dir}" "${MOCK_URL}" \
        "host-a" "${boot_in}" "${edge_in}" 2>&1
)"
[[ "${reg_out}" != *"${ctrl_sec}"* ]] || die "Control secret leaked in output"
[[ "${reg_out}" != *"${boot_sec}"* ]] || die "Bootstrap secret leaked"
[[ "${reg_out}" != *"devtok-secret-123"* ]] || die "Bearer token leaked"

_assert_eq "600" "$(stat --format='%a' "${cfg_dir}/wg_p2p.key")" \
    "wg_p2p.key mode"
_assert_eq "600" "$(stat --format='%a' "${cfg_dir}/p2p.token")" \
    "p2p.token mode"
_assert_eq "600" "$(stat --format='%a' "${cfg_dir}/control.secret")" \
    "control.secret mode"
_assert_eq "1" "$(jq -r '.peers | length' "${sync_run}/peers.json")" \
    "self filtered from peers.json"

# 2) Test bin/gcm --dry-run p2p set-endpoint and register defaults/validation.
GCM_CONFIG_DIR="${cfg_dir}" GCM_STATE_DIR="${state_dir}" \
    "${REPO_ROOT}/bin/gcm" --dry-run p2p set-endpoint \
    --ip 198.51.100.10 --listen-port 22235 --port 11135 >/dev/null
"${REPO_ROOT}/bin/gcm" p2p register --help >/dev/null
GCM_CONFIG_DIR="${cfg_dir}" GCM_STATE_DIR="${state_dir}" \
    "${REPO_ROOT}/bin/gcm" --dry-run p2p register \
    --bootstrap-secret-file "${boot_in}" --control-secret-file "${edge_in}" \
    --control-url "${MOCK_URL}" >/dev/null
if GCM_CONFIG_DIR="${cfg_dir}" GCM_STATE_DIR="${state_dir}" \
    "${REPO_ROOT}/bin/gcm" --dry-run p2p register \
    --bootstrap-secret-file "${boot_in}" --control-secret-file "${edge_in}" \
    --control-url "${MOCK_URL}" --device-id "Bad_Id" >/dev/null 2>&1; then
    die "Should reject non-DNS-label --device-id"
fi

# 3) Test set-endpoint valid, invalid, and 'none'.
ep_out="$(p2p_set_endpoint "${cfg_dir}" "198.51.100.10" "11135" "22235" 2>&1)"
[[ "${ep_out}" != *"devtok-secret-123"* ]] || die "Token leaked on endpoint"
config_load_p2p "${cfg_dir}"
_assert_eq "198.51.100.10" "${P2P_ENDPOINT_IP}" "P2P_ENDPOINT_IP"
_assert_eq "11135" "${P2P_ENDPOINT_PORT}" "P2P_ENDPOINT_PORT"
_assert_eq "22235" "${P2P_LISTEN_PORT}" "P2P_LISTEN_PORT"

if (p2p_set_endpoint "${cfg_dir}" "127.0.0.1" "11135" "" 2>/dev/null); then
    die "Should reject non-unicast 127.0.0.1"
fi

p2p_set_endpoint "${cfg_dir}" "none" "" "" >/dev/null
config_load_p2p "${cfg_dir}"
_assert_eq "" "${P2P_ENDPOINT_IP}" "cleared P2P_ENDPOINT_IP"

# 4) Test p2p_sync_loop via CREDENTIALS_DIRECTORY.
cred_dir="${tmp_dir}/creds"
mkdir --mode=0700 "${cred_dir}"
copy_file "${cfg_dir}/control.secret" "${cred_dir}/control_secret"
copy_file "${cfg_dir}/p2p.token" "${cred_dir}/p2p_token"
copy_file "${cfg_dir}/config.env" "${cred_dir}/config_env"
copy_file "${cfg_dir}/p2p.env" "${cred_dir}/p2p_env"
copy_file "${cfg_dir}/wg_p2p.pub" "${cred_dir}/wg_p2p_pub"

CREDENTIALS_DIRECTORY="${cred_dir}" p2p_sync_loop "${cfg_dir}" \
    >"${tmp_dir}/sync.log" 2>&1 &
sync_pid="$!"

# Wait for reconnect (call 2 triggers 403 auth_error after rev=3 applied).
for ((_i = 0; _i < 80; _i++)); do
    if [[ -r "${sync_run}/state.json" ]]; then
        cur_st="$(jq -r '.status' "${sync_run}/state.json" 2>/dev/null || true)"
        [[ "${cur_st}" == "auth_error" ]] && break
    fi
    sleep 0.1
done

_assert_eq "auth_error" "$(jq -r '.status' "${sync_run}/state.json")" \
    "sync final status"
_assert_eq "403" "$(jq -r '.http_code' "${sync_run}/state.json")" \
    "sync http_code"
_assert_eq "3" "$(jq -r '.revision' "${sync_run}/peers.json")" \
    "rogue rev=4 rejected, rev=3 kept"
_assert_eq "198.51.100.44" \
    "$(jq -r '.peers[0].endpoint_ip' "${sync_run}/peers.json")" \
    "synced peer endpoint"
_assert_eq "3" "$(<"${sync_state}/last_event_id")" "last_event_id cursor"

last_hdr="$(
    jq -r 'select(.path == "/v1/events" and .call == 2) | .last_event_id' \
        "${log_file}"
)"
_assert_eq "3" "${last_hdr}" "reconnect sent Last-Event-ID: 3"

kill "${sync_pid}" 2>/dev/null || true
wait "${sync_pid}" 2>/dev/null || true
sync_pid=""

# 5) Security & validation negative checks.
bad_delim_snap="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:5,peers:[{device_id:"bad|id",
        wg_p2p_pubkey:$k,assigned_ip:"198.19.240.9",
        endpoint_ip:null,endpoint_port:null}]}'
)"
if _p2p_validate_and_filter_snapshot "${bad_delim_snap}" "" \
    "198.19.240.0/24" >/dev/null 2>&1; then
    die "Should reject pipe delimiter smuggling in snapshot"
fi

bad_rev_snap="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:1.5,peers:[{device_id:"ok-id",
        wg_p2p_pubkey:$k,assigned_ip:"198.19.240.9",
        endpoint_ip:null,endpoint_port:null}]}'
)"
if _p2p_validate_and_filter_snapshot "${bad_rev_snap}" "" \
    "198.19.240.0/24" >/dev/null 2>&1; then
    die "Should reject non-integer revision in snapshot"
fi

_assert_eq 'edge\"inj' "$(curl_config_escape 'edge"inj')" \
    "curl config quote escape"
if (_p2p_http_post "${MOCK_URL}/v1/endpoint" $'edge\ninj' "tok" '{}' \
    "${tmp_dir}/b" "${tmp_dir}/h" "r1" 2>/dev/null); then
    die "Should reject newline in X-Control-Secret"
fi
if "${REPO_ROOT}/bin/gcm" p2p bogus >/dev/null 2>&1; then
    die "Should reject unknown gcm p2p action"
fi
if "${REPO_ROOT}/bin/gcm" --dry-run p2p set-endpoint \
    --ip 198.51.100.10 >/dev/null 2>&1; then
    die "Should require --port unless --ip none"
fi

_assert_eq "peer-b" "$(jq -r '.peers[0].device_id' "${sync_run}/peers.json")" \
    "peers json intact"

# Check .dns policy snapshot acceptance & rejection.
dns_snap="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:6,dns:{domain:"corp.internal",
        upstreams:["1.1.1.1@853#cloudflare-dns.com"]},
        peers:[{device_id:"peer-b",wg_p2p_pubkey:$k,
        assigned_ip:"198.19.240.9",endpoint_ip:null,endpoint_port:null}]}'
)"
clean_dns_snap="$(
    _p2p_validate_and_filter_snapshot "${dns_snap}" "" "198.19.240.0/24"
)"
_assert_eq "corp.internal" "$(jq -r '.dns.domain' <<<"${clean_dns_snap}")" \
    "snapshot dns.domain preserved"

bad_dns_snap="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:6,dns:{domain:"mesh.local",
        upstreams:["1.1.1.1@853#cloudflare-dns.com"]},peers:[]}'
)"
if _p2p_validate_and_filter_snapshot "${bad_dns_snap}" "" \
    "198.19.240.0/24" >/dev/null 2>&1; then
    die "Should reject .local domain in snapshot dns"
fi

printf 'All test_p2p_control.sh tests passed.\n'
