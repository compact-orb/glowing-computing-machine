#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools curl jq openssl python3 wg

tmp_dir="" cfg_dir="" state_dir=""
test_init_sandbox

export GCM_APPS_RUN_DIR="${tmp_dir}/run-apps"
export GCM_APPS_LOCK="${tmp_dir}/apps.lock"
export GCM_RECONCILE_LOCK="${tmp_dir}/reconcile.lock"
export GCM_UNBOUND_CONF="${tmp_dir}/unbound.conf"
# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/p2p_control.sh
source "${REPO_ROOT}/lib/p2p_control.sh"
# shellcheck source=../lib/netns_wg.sh
source "${REPO_ROOT}/lib/netns_wg.sh"
# shellcheck disable=SC2034
mock_pid=""
sync_pid=""
gcm_push_trap "_cleanup_procs"

sync_state="${tmp_dir}/var-sync"
sync_run="${tmp_dir}/run-sync"
create_directory "${sync_state}" "${sync_run}"
set_permissions 0750 "${cfg_dir}" "${state_dir}" "${sync_state}" "${sync_run}"

cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_P2P_ENABLED=0
EOF

ctrl_sec="mock-ctrl-secret-999"
boot_sec="mock-boot-secret-888"
printf '%s\n' "${ctrl_sec}" >"${cfg_dir}/control.secret"
printf '%s\n' "${boot_sec}" >"${cfg_dir}/bootstrap.secret"
set_permissions 0600 "${cfg_dir}/control.secret" "${cfg_dir}/bootstrap.secret"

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
                self._send_json(401, {"schema_version": 1,
                                      "error": "invalid_token"}, req_id)
                return
            log_req({"path": self.path, "body": body})
            if body.get("endpoint_mode") == "direct":
                if body.get("endpoint_ip") is not None:
                    self._send_json(422, {"schema_version": 1,
                                          "error": "invalid_endpoint"}, req_id)
                    return
                self._send_json(200, {
                    "schema_version": 1,
                    "revision": 2,
                    "endpoint_ip": "203.0.113.77",
                    "endpoint_port": body.get("endpoint_port"),
                }, req_id)
                return
            self._send_json(200, {
                "schema_version": 1,
                "revision": 2,
                "endpoint_ip": body.get("endpoint_ip"),
                "endpoint_port": body.get("endpoint_port"),
            }, req_id)
            return

        if self.path == "/v1/unregister":
            if auth != "Bearer devtok-secret-123":
                self._send_json(401, {"schema_version": 1,
                                      "error": "invalid_token"}, req_id)
                return
            log_req({"path": self.path, "body": body})
            self._send_json(200, {
                "schema_version": 1,
                "removed": "host-a",
                "revision": 9,
            }, req_id)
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

        if call_n == 2:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store, no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Request-Id", req_id)
            self.end_headers()
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            snap2 = {
                "schema_version": 1,
                "revision": 2,
                "peers": [
                    {
                        "device_id": "peer-b",
                        "wg_p2p_pubkey": PEER_B_PUB,
                        "assigned_ip": "198.19.240.3",
                        "endpoint_ip": "198.51.100.55",
                        "endpoint_port": 11135,
                    }
                ],
            }
            frame2 = (f"id: 2\nevent: snapshot\n"
                      f"data: {json.dumps(snap2)}\n\n").encode("utf-8")
            self.wfile.write(frame2)
            self.wfile.flush()
            time.sleep(0.15)
            return

        if call_n == 3:
            self._send_json(403, {"schema_version": 1, "error": "forbidden",
                                  "message": "proxy denied"}, req_id)
            return

        if call_n == 4:
            self._send_json(401, {"schema_version": 1,
                                  "error": "invalid_token",
                                  "message": "removed"}, req_id)
            return

        if call_n >= 5:
            raw = b'{"schema_version":1,"error":"device_revoked"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Request-Id", req_id)
            self.end_headers()
            self.wfile.write(raw)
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
# shellcheck disable=SC2034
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
systemctl() { return 1; }
export -f systemctl

# 1) Test registration & own-pubkey filtering & secret hygiene.
reg_out="$(
    p2p_register_device "${cfg_dir}" "${state_dir}" "${MOCK_URL}" \
        "host-a" 2>&1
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

# 2) Test bin/gcm p2p CLI surface and register validation unprivileged.
"${REPO_ROOT}/bin/gcm" p2p login --help >/dev/null
"${REPO_ROOT}/bin/gcm" p2p register --help >/dev/null
GCM_CONFIG_DIR="${cfg_dir}" GCM_STATE_DIR="${state_dir}" \
    "${REPO_ROOT}/bin/gcm" --dry-run p2p register \
    --control-url "${MOCK_URL}" >/dev/null
if GCM_CONFIG_DIR="${cfg_dir}" GCM_STATE_DIR="${state_dir}" \
    "${REPO_ROOT}/bin/gcm" --dry-run p2p register \
    --control-url "${MOCK_URL}" --device-id "Bad_Id" >/dev/null 2>&1; then
    die "Should reject non-DNS-label --device-id"
fi

# 3) Test internal p2p_publish_endpoint valid & invalid inputs.
pub_out="$(p2p_publish_endpoint "${cfg_dir}" "198.51.100.10" "11135" 2>&1)"
[[ "${pub_out}" != *"devtok-secret-123"* ]] || die "Token leaked on endpoint"

if (p2p_publish_endpoint "${cfg_dir}" "127.0.0.1" "11135" 2>/dev/null); then
    die "Should reject non-unicast 127.0.0.1"
fi
if (p2p_publish_endpoint "${cfg_dir}" "198.51.100.10" "70000" 2>/dev/null); then
    die "Should reject out-of-range port"
fi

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

# Wait for reconnect (call 2 tests rollback rev=2, call 3 generic 403
# backs off, call 4 triggers 401 auth_error).
for ((_i = 0; _i < 150; _i++)); do
    if [[ -r "${sync_run}/state.json" ]]; then
        cur_st="$(jq -r '.status' "${sync_run}/state.json" 2>/dev/null || true)"
        [[ "${cur_st}" == "auth_error" ]] && break
    fi
    sleep 0.1
done

_assert_eq "auth_error" "$(jq -r '.status' "${sync_run}/state.json")" \
    "sync final status"
_assert_eq "401" "$(jq -r '.http_code' "${sync_run}/state.json")" \
    "sync http_code"
_assert_eq "2" "$(jq -r '.revision' "${sync_run}/peers.json")" \
    "rollback rev=2 accepted after rogue rev=4 rejected"
_assert_eq "198.51.100.55" \
    "$(jq -r '.peers[0].endpoint_ip' "${sync_run}/peers.json")" \
    "synced rollback peer endpoint"
_assert_eq "2" "$(<"${sync_state}/last_event_id")" "last_event_id cursor"

last_hdr="$(
    jq -r 'select(.path == "/v1/events" and .call == 2) | .last_event_id' \
        "${log_file}"
)"
_assert_eq "3" "${last_hdr}" "reconnect sent Last-Event-ID: 3"

sync_rc=0
wait "${sync_pid}" || sync_rc=$?
_assert_eq "78" "${sync_rc}" "sync exits 78 on HTTP 401"
sync_pid=""
grep -Fq "SSE auth rejected (HTTP 401, id=" "${tmp_dir}/sync.log" ||
    die "Missing HTTP 401 SSE auth rejected prefix in sync.log"
grep -Fq "gcm p2p register" "${tmp_dir}/sync.log" ||
    die "Missing 'gcm p2p register' hint on HTTP 401 SSE auth error"

# Legacy 403 device_revoked without trailing newline still exits 78.
legacy_rc=0
CREDENTIALS_DIRECTORY="${cred_dir}" p2p_sync_loop "${cfg_dir}" \
    >"${tmp_dir}/sync_legacy.log" 2>&1 || legacy_rc=$?
_assert_eq "78" "${legacy_rc}" "sync exits 78 on legacy 403 device_revoked"
_assert_eq "403" "$(jq -r '.http_code' "${sync_run}/state.json")" \
    "legacy 403 http_code recorded"
grep -Fq "SSE auth rejected (HTTP 403, id=" "${tmp_dir}/sync_legacy.log" ||
    die "Missing HTTP 403 SSE auth rejected prefix in sync_legacy.log"
grep -Fq "gcm p2p register" "${tmp_dir}/sync_legacy.log" ||
    die "Missing 'gcm p2p register' hint on legacy 403 SSE auth error"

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
if "${REPO_ROOT}/bin/gcm" p2p set-endpoint >/dev/null 2>&1; then
    die "Should reject removed gcm p2p set-endpoint action"
fi

_assert_eq "peer-b" "$(jq -r '.peers[0].device_id' "${sync_run}/peers.json")" \
    "peers json intact"

# Check .dns and .p2p_port policy snapshot acceptance & rejection.
dns_snap="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:6,dns:{domain:"corp.internal",
        upstreams:["1.1.1.1@853#cloudflare-dns.com"]},p2p_port:41234,
        peers:[{device_id:"peer-b",wg_p2p_pubkey:$k,
        assigned_ip:"198.19.240.9",endpoint_ip:null,endpoint_port:null}]}'
)"
clean_dns_snap="$(
    _p2p_validate_and_filter_snapshot "${dns_snap}" "" "198.19.240.0/24"
)" || die "Should accept valid dns_snap"
_assert_eq "corp.internal" "$(jq -r '.dns.domain' <<<"${clean_dns_snap}")" \
    "snapshot dns.domain preserved"
_assert_eq "41234" "$(jq -r '.p2p_port' <<<"${clean_dns_snap}")" \
    "snapshot p2p_port preserved"

bad_port_snap="$(
    jq -n -c '{schema_version:1,revision:6,p2p_port:99999,peers:[]}'
)"
if _p2p_validate_and_filter_snapshot "${bad_port_snap}" "" \
    "198.19.240.0/24" >/dev/null 2>&1; then
    die "Should reject out-of-range p2p_port in snapshot"
fi

bad_dns_snap="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:6,dns:{domain:"mesh.local",
        upstreams:["1.1.1.1@853#cloudflare-dns.com"]},peers:[]}'
)"
if _p2p_validate_and_filter_snapshot "${bad_dns_snap}" "" \
    "198.19.240.0/24" >/dev/null 2>&1; then
    die "Should reject .local domain in snapshot dns"
fi

# Check ipv4_host_mask outvar and /0, /32 subnet handling.
hm_val=""
ipv4_host_mask 0 hm_val
_assert_eq "4294967295" "${hm_val}" "ipv4_host_mask /0 outvar"
_assert_eq "4294967295" "$(ipv4_host_mask 0)" "ipv4_host_mask /0 stdout"
ipv4_host_mask 15 hm_val
_assert_eq "131071" "${hm_val}" "ipv4_host_mask /15 outvar"
ipv4_host_mask 32 hm_val
_assert_eq "0" "${hm_val}" "ipv4_host_mask /32 outvar"
_assert_eq "0" "$(ipv4_host_mask 32)" "ipv4_host_mask /32 stdout"

_p2p_ip_in_subnet "0.0.0.0" "0.0.0.0/0" ||
    die "0.0.0.0 should be in 0.0.0.0/0"
_p2p_ip_in_subnet "255.255.255.255" "0.0.0.0/0" ||
    die "255.255.255.255 should be in 0.0.0.0/0"
_p2p_ip_in_subnet "198.19.240.9" "198.19.240.9/32" ||
    die "198.19.240.9 should be in 198.19.240.9/32"
if _p2p_ip_in_subnet "198.19.240.10" "198.19.240.9/32"; then
    die "198.19.240.10 should not be in 198.19.240.9/32"
fi

slash0_snap="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:7,peers:[
            {device_id:"p0",wg_p2p_pubkey:$k,assigned_ip:"0.0.0.0",
             endpoint_ip:null,endpoint_port:null},
            {device_id:"p1",wg_p2p_pubkey:$k,assigned_ip:"255.255.255.255",
             endpoint_ip:null,endpoint_port:null}
        ]}'
)"
_p2p_validate_and_filter_snapshot "${slash0_snap}" "" "0.0.0.0/0" >/dev/null ||
    die "Should accept /0 subnet snapshot"

slash32_ok="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:7,peers:[
            {device_id:"p32",wg_p2p_pubkey:$k,assigned_ip:"198.19.240.9",
             endpoint_ip:"198.51.100.44",endpoint_port:11135}
        ]}'
)"
_p2p_validate_and_filter_snapshot "${slash32_ok}" "" \
    "198.19.240.9/32" >/dev/null ||
    die "Should accept matching /32 subnet snapshot"

slash32_bad="$(
    jq -n -c --arg k "${peer_b_pub}" \
        '{schema_version:1,revision:7,peers:[
            {device_id:"p32",wg_p2p_pubkey:$k,assigned_ip:"198.19.240.10",
             endpoint_ip:null,endpoint_port:null}
        ]}'
)"
if _p2p_validate_and_filter_snapshot "${slash32_bad}" "" \
    "198.19.240.9/32" >/dev/null 2>&1; then
    die "Should reject non-matching /32 subnet snapshot"
fi

# Reject non-unicast endpoint_ip values.
for bad_ep in 0.1.2.3 127.0.0.1 169.254.1.1 224.0.0.1 255.255.255.255; do
    bad_ep_snap="$(
        jq -n -c --arg k "${peer_b_pub}" --arg ep "${bad_ep}" \
            '{schema_version:1,revision:7,peers:[
                {device_id:"peer-b",wg_p2p_pubkey:$k,
                 assigned_ip:"198.19.240.9",endpoint_ip:$ep,
                 endpoint_port:11135}
            ]}'
    )"
    if _p2p_validate_and_filter_snapshot "${bad_ep_snap}" "" \
        "198.19.240.0/24" >/dev/null 2>&1; then
        die "Should reject non-unicast endpoint_ip ${bad_ep}"
    fi
done

# Reject leading-zero octets, non-object dns, newlines, and partial endpoints.
while IFS= read -r bad_case; do
    if _p2p_validate_and_filter_snapshot "${bad_case}" "" \
        "198.19.240.0/24" >/dev/null 2>&1; then
        die "Should reject invalid snapshot edge case: ${bad_case}"
    fi
done < <(
    jq -n -c --arg k "${peer_b_pub}" '
        {schema_version:1,revision:7,peers:[{device_id:"peer-b",
            wg_p2p_pubkey:$k,assigned_ip:"198.19.240.09",
            endpoint_ip:null,endpoint_port:null}]},
        {schema_version:1,revision:7,dns:"bad",peers:[]},
        {schema_version:1,revision:7,dns:123,peers:[]},
        {schema_version:1,revision:7,dns:[],peers:[]},
        {schema_version:1,revision:7,dns:false,peers:[]},
        {schema_version:1,revision:7,
            dns:{domain:"corp.internal\nevil"},peers:[]},
        {schema_version:1,revision:7,
            dns:{upstreams:["1.1.1.1@853#cloudflare-dns.com\nevil"]},
            peers:[]},
        {schema_version:1,revision:7,peers:[{device_id:"peer-b\n",
            wg_p2p_pubkey:$k,assigned_ip:"198.19.240.9",
            endpoint_ip:null,endpoint_port:null}]},
        {schema_version:1,revision:7,peers:[{device_id:"peer-b",
            wg_p2p_pubkey:$k,assigned_ip:"198.19.240.9",
            endpoint_ip:"198.51.100.44",endpoint_port:null}]},
        {schema_version:1,revision:7,peers:[{device_id:"peer-b",
            wg_p2p_pubkey:$k,assigned_ip:"198.19.240.9",
            endpoint_ip:null,endpoint_port:11135}]}
    '
)

# DNS domain and upstream parity checks against Bash validators.
while IFS= read -r ok_dns_case; do
    _p2p_validate_and_filter_snapshot "${ok_dns_case}" "" \
        "198.19.240.0/24" >/dev/null ||
        die "Should accept null/empty DNS case: ${ok_dns_case}"
done < <(
    jq -n -c '
        {schema_version:1,revision:8,dns:null,peers:[]},
        {schema_version:1,revision:8,dns:{},peers:[]},
        {schema_version:1,revision:8,dns:{domain:null,upstreams:null},peers:[]},
        {schema_version:1,revision:8,dns:{domain:"",upstreams:[]},peers:[]}
    '
)

while IFS= read -r bad_dns_type; do
    if _p2p_validate_and_filter_snapshot "${bad_dns_type}" "" \
        "198.19.240.0/24" >/dev/null 2>&1; then
        die "Should reject non-string DNS field: ${bad_dns_type}"
    fi
done < <(
    jq -n -c '
        {schema_version:1,revision:8,dns:{domain:123},peers:[]},
        {schema_version:1,revision:8,dns:{domain:false},peers:[]},
        {schema_version:1,revision:8,
            dns:{upstreams:"1.1.1.1@853#dns.example"},peers:[]},
        {schema_version:1,revision:8,dns:{upstreams:[123]},peers:[]},
        {schema_version:1,revision:8,dns:{upstreams:[null]},peers:[]}
    '
)

printf -v lbl50 '%50s' ''
lbl50="${lbl50// /a}"
dom253="${lbl50}.${lbl50}.${lbl50}.${lbl50}.${lbl50%?}"
dom254="${dom253}a"
for dom_case in \
    "1:a" \
    "1:corp.internal" \
    "1:a-b.c-d.example" \
    "1:${dom253}" \
    "0:local" \
    "0:mesh.local" \
    "0:foo.bar.local" \
    "0:CORP.INTERNAL" \
    "0:-bad.example" \
    "0:bad-.example" \
    "0:a..b" \
    "0:.example" \
    "0:example." \
    "0:bad_char.example" \
    "0:${dom254}"; do
    dom_exp="${dom_case%%:*}"
    dom_val="${dom_case#*:}"
    dom_bash=0
    if is_valid_dns_domain "${dom_val}"; then
        dom_bash=1
    fi
    _assert_eq "${dom_exp}" "${dom_bash}" \
        "bash is_valid_dns_domain '${dom_val}'"
    dom_snap="$(
        jq -n -c --arg d "${dom_val}" \
            '{schema_version:1,revision:8,dns:{domain:$d},peers:[]}'
    )"
    dom_jq=0
    if _p2p_validate_and_filter_snapshot "${dom_snap}" "" \
        "198.19.240.0/24" >/dev/null 2>&1; then
        dom_jq=1
    fi
    _assert_eq "${dom_bash}" "${dom_jq}" \
        "snapshot jq/bash parity for dns.domain '${dom_val}'"
done

for up_case in \
    "1|1.1.1.1@853#cloudflare-dns.com" \
    "1|1.1.1.1@853#CloudFlare-DNS.COM" \
    "1|1.1.1.1@0853#cloudflare-dns.com" \
    "1|1.1.1.1@1#dns.example" \
    "1|1.1.1.1@65535#dns.example" \
    "1|[1.1.1.1]@853#cloudflare-dns.com" \
    "1|[2606:4700:4700::1111]@853#cloudflare-dns.com" \
    "1|2606:4700:4700::1111@853#cloudflare-dns.com" \
    "1|[::]@853#dns.example" \
    "1|[::1]@853#dns.example" \
    "1|[fe80::]@853#dns.example" \
    "1|[2001:0db8:85a3:0000:0000:8a2e:0370:7334]@853#dns.example" \
    "1|[1:2:3:4:5:6:7::]@853#dns.example" \
    "0|" \
    "0|1.1.1.1@0#dns.example" \
    "0|1.1.1.1@000#dns.example" \
    "0|1.1.1.1@65536#dns.example" \
    "0|1.1.1.1@abc#dns.example" \
    "0|1.1.1.1@#dns.example" \
    "0|1.1.1.1@853#" \
    "0|1.1.1.1@853#foo.local" \
    "0|1.1.1.1#dns.example" \
    "0|1.1.1.1@853" \
    "0|1.1.1.1@853#a#b" \
    "0|1.1.1.1@853@443#dns.example" \
    "0|1.1.1.01@853#dns.example" \
    "0|256.1.1.1@853#dns.example" \
    "0|[:::]@853#dns.example" \
    "0|[1::2::3]@853#dns.example" \
    "0|[:1::2]@853#dns.example" \
    "0|[1::2:]@853#dns.example" \
    "0|[1:2:3:4:5:6:7:8::]@853#dns.example" \
    "0|[1:2:3:4:5:6:7]@853#dns.example" \
    "0|[1:2:3:4:5:6:7:8:9]@853#dns.example" \
    "0|[12345::1]@853#dns.example" \
    "0|[::ffff:192.0.2.1]@853#dns.example" \
    "0|[[::1]]@853#dns.example" \
    "0|1.1.1.1@853#dns.example;evil" \
    '0|1.1.1.1@853#dns.example"evil' \
    '0|1.1.1.1@853#dns.example\evil' \
    "0|1.1.1.1@853#dns.example evil" \
    $'0|1.1.1.1@853#dns.example\tevil' \
    $'0|1.1.1.1@853#dns.example\nevil'; do
    up_exp="${up_case%%|*}"
    up_val="${up_case#*|}"
    up_bash=0
    if _validate_dns_upstream_entry "${up_val}"; then
        up_bash=1
    fi
    _assert_eq "${up_exp}" "${up_bash}" \
        "bash _validate_dns_upstream_entry '${up_val}'"
    up_snap="$(
        jq -n -c --arg u "${up_val}" \
            '{schema_version:1,revision:8,dns:{upstreams:[$u]},peers:[]}'
    )"
    up_jq=0
    if _p2p_validate_and_filter_snapshot "${up_snap}" "" \
        "198.19.240.0/24" >/dev/null 2>&1; then
        up_jq=1
    fi
    _assert_eq "${up_bash}" "${up_jq}" \
        "snapshot jq/bash parity for dns.upstreams '${up_val}'"
done

# 200-peer snapshot validation latency check (baseline ~739 ms).
bench_snap="$(
    python3 -c '
import base64, json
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
print(json.dumps({
    "schema_version": 1,
    "revision": 42,
    "dns": {
        "domain": "corp.internal",
        "upstreams": ["1.1.1.1@853#cloudflare-dns.com"],
    },
    "p2p_port": 41234,
    "peers": peers,
}))
'
)"
bench_t0="${EPOCHREALTIME}"
bench_out="$(
    _p2p_validate_and_filter_snapshot "${bench_snap}" "" "198.18.0.0/15"
)" || die "Should accept 200-peer bench_snap"
bench_t1="${EPOCHREALTIME}"
_assert_eq "200" "$(jq -r '.peers | length' <<<"${bench_out}")" \
    "200-peer snapshot validated"
bench_ms="$(
    python3 -c \
        "print(int((float('${bench_t1}') - float('${bench_t0}')) * 1000))"
)"
bench_max_ms="${GCM_BENCH_MAX_MS:-2000}"
((bench_ms < bench_max_ms)) ||
    die "200-peer snapshot validation too slow: ${bench_ms} ms" \
        "(limit ${bench_max_ms} ms)"

# Regression check: ensure snapshot validation does not use per-byte read(2).
if command -v strace >/dev/null 2>&1 &&
    strace -f -e trace=read -c bash -c 'true | true' >/dev/null 2>&1; then
    bench_snap_file="${tmp_dir}/bench_snap.json"
    bench_strace_log="${tmp_dir}/bench_strace.txt"
    printf '%s' "${bench_snap}" >"${bench_snap_file}"
    if ! strace -f -e trace=read -c -o "${bench_strace_log}" \
        bash -c '
            set -euo pipefail
            source "$1"
            raw="$(<"$2")"
            _p2p_validate_and_filter_snapshot \
                "${raw}" "" "198.18.0.0/15" >/dev/null
        ' _ "${REPO_ROOT}/lib/p2p_sync.sh" "${bench_snap_file}"; then
        bench_strace_out="$(cat "${bench_strace_log}" 2>/dev/null || true)"
        die "strace snapshot validation failed: ${bench_strace_out}"
    fi
    bench_reads="$(
        awk '$NF == "read" && $4 ~ /^[0-9]+$/ { print $4; exit }' \
            "${bench_strace_log}"
    )"
    bench_reads="${bench_reads:-0}"
    ((bench_reads > 0 && bench_reads < 500)) ||
        die "Too many read(2) syscalls in snapshot validation: ${bench_reads}"
fi

# 6) NetworkManager dispatcher hook behavior checks.
disp_log="${tmp_dir}/disp_systemctl.log"
disp_script="${REPO_ROOT}/systemd/90-gcm-dispatcher.sh"
(
    systemctl() {
        local IFS=' '
        printf '%s\n' "$*" >>"${TEST_DISP_LOG}"
        case "$1" in
        is-enabled)
            [[ "${TEST_GCM_ENABLED:-0}" == "1" ]]
            return
            ;;
        is-active)
            [[ "${TEST_GCM_ACTIVE:-0}" == "1" ]]
            return
            ;;
        show)
            if [[ -n "${TEST_GCM_STATE:-}" ]]; then
                printf '%s\n' "${TEST_GCM_STATE}"
            elif [[ "${TEST_GCM_ACTIVE:-0}" == "1" ]]; then
                printf 'active\n'
            else
                printf 'inactive\n'
            fi
            return 0
            ;;
        esac
        return 0
    }
    export -f systemctl
    _run_disp() {
        local en="$1" act="$2" iface="$3" action="$4" st="${5:-}"
        TEST_DISP_LOG="${disp_log}" TEST_GCM_ENABLED="${en}" \
            TEST_GCM_ACTIVE="${act}" TEST_GCM_STATE="${st}" \
            bash "${disp_script}" "${iface}" "${action}"
    }

    : >"${disp_log}"
    _run_disp 1 1 ws-inet up
    _run_disp 1 1 wg-p2p up
    _run_disp 1 1 lo up
    _run_disp 1 1 vp_1 up
    _run_disp 1 1 wlan0 pre-up
    _run_disp 0 0 wlan0 up
    _run_disp 1 0 wlan0 down
    _run_disp 1 0 wlan0 up activating
    if grep -Fq "start " "${disp_log}"; then
        die "Dispatcher unexpectedly started unit: $(<"${disp_log}")"
    fi

    : >"${disp_log}"
    _run_disp 1 0 wlan0 up
    grep -Fqx "start --no-block gcm-tunnel.service" "${disp_log}" ||
        die "Expected boot-offline tunnel start, got: $(<"${disp_log}")"

    : >"${disp_log}"
    _run_disp 1 1 eth0 down
    _run_disp 1 1 wlan0 up
    _run_disp 1 1 wlan0 dhcp6-change
    _run_disp 1 1 wlan0 connectivity-change
    n_rec="$(grep -cFx "start --no-block gcm-reconcile.service" "${disp_log}")"
    _assert_eq "1" "${n_rec}" "dispatcher reconcile starts on down"
    n_res="$(grep -cFx "start --no-block gcm-resume.service" "${disp_log}")"
    _assert_eq "3" "${n_res}" "dispatcher resume starts on link changes"
)

# 7) Direct-WAN port selection, config validation, and CLI help checks.
d_port1="$(p2p_ensure_direct_port "${state_dir}")"
is_valid_port "${d_port1}" || die "Invalid direct port '${d_port1}'"
_assert_eq "${d_port1}" "$(p2p_ensure_direct_port "${state_dir}")" \
    "p2p_ensure_direct_port persists port"
_assert_eq "600" "$(stat --format='%a' "${state_dir}/p2p_port")" \
    "p2p_port mode"
d_port2="$(p2p_pick_random_port "${d_port1}")"
[[ "${d_port2}" != "${d_port1}" ]] ||
    die "p2p_pick_random_port did not exclude previous port"

resolved_ip=""
p2p_publish_endpoint "${cfg_dir}" "" "${d_port1}" "direct" resolved_ip
_assert_eq "203.0.113.77" "${resolved_ip}" "direct endpoint_ip returned"

# New CLI help surfaces.
"${REPO_ROOT}/bin/gcm" --dry-run presets >/dev/null
"${REPO_ROOT}/bin/gcm" p2p unregister --help >/dev/null
"${REPO_ROOT}/bin/gcm" p2p rotate-port --help >/dev/null
"${REPO_ROOT}/bin/gcm" p2p refresh-endpoint --help >/dev/null
"${REPO_ROOT}/bin/gcm" app logout --help >/dev/null

# Config guardrails: 0/0 requires explicit P2P_DIRECT_WAN=1.
bad_cfg="${tmp_dir}/bad_cfg"
create_directory "${bad_cfg}"
printf 'WS_INET_ENABLED=0\nWS_P2P_ENABLED=0\n' >"${bad_cfg}/config.env"
if (config_load "${bad_cfg}" 2>/dev/null); then
    die "Should reject WS_INET_ENABLED=0, WS_P2P_ENABLED=0 without flag"
fi
printf 'WS_INET_ENABLED=0\nWS_P2P_ENABLED=0\nP2P_DIRECT_WAN=1\n' \
    >"${bad_cfg}/config.env"
config_load "${bad_cfg}"
_assert_eq "direct_wan" "$(gcm_runtime_mode)" "gcm_runtime_mode direct_wan"

# App config must reject global-only WS_PROTOCOL / WS_AWG_* keys.
bad_app="${tmp_dir}/bad_app.conf"
printf 'APP_SLOT=1\nWS_PROTOCOL=amneziawg\n' >"${bad_app}"
if (config_load_app "${bad_app}" 2>/dev/null); then
    die "Should reject WS_PROTOCOL in app config"
fi
printf 'APP_SLOT=1\nWS_AWG_JC=5\n' >"${bad_app}"
if (config_load_app "${bad_app}" 2>/dev/null); then
    die "Should reject WS_AWG_JC in app config"
fi

# Unregister remote (200) cleans local credentials and state.
_wg_link_exists() { return 1; }
_run_ip() { return 0; }
_del_rules_for_prefs() { return 0; }
dns_revert() { return 0; }
_p2p_unregister_impl "${cfg_dir}" "${state_dir}" 0 >/dev/null 2>&1
[[ ! -e "${cfg_dir}/p2p.env" && ! -e "${cfg_dir}/p2p.token" &&
    ! -e "${cfg_dir}/wg_p2p.key" && ! -e "${state_dir}/p2p_port" ]] ||
    die "Remote unregister left local P2P files behind"

# Local-only unregister logs full gcm-control --remove hint and single-line
# cleaned paths even under IFS=$'\n\t', without mutating caller IFS.
printf 'P2P_DEVICE_ID=host-local\n' >"${cfg_dir}/p2p.env"
unreg_local_log="${tmp_dir}/unreg_local.log"
IFS=$'\n\t'
_p2p_unregister_impl "${cfg_dir}" "${state_dir}" 1 >"${unreg_local_log}" 2>&1
_assert_eq $'\n\t' "${IFS}" "unregister preserves caller IFS"
expected_rm_cmd="sudo -u gcm-control gcm-control --db"
expected_rm_cmd+=" /var/lib/gcm-control/control.db --remove host-local"
grep -Fq "${expected_rm_cmd}" "${unreg_local_log}" ||
    die "Missing sudo/db gcm-control --remove hint: $(<"${unreg_local_log}")"
cleaned_line="$(grep -F "Cleaned local P2P state:" "${unreg_local_log}")"
[[ "${cleaned_line}" == *"${cfg_dir}/p2p.env ${cfg_dir}/p2p.token"* ]] ||
    die "Cleaned local P2P state not space-joined: ${cleaned_line}"
if grep -Evq '^\[' "${unreg_local_log}"; then
    die "Unprefixed continuation line in unregister log:" \
        "$(<"${unreg_local_log}")"
fi

# 8) Regression: P2P remote HTTP error handlers sanitize OSC/control bytes.
(
    gcm_init_traps
    san_dir=""
    gcm_mktemp_dir san_dir
    err_f="${san_dir}/err.log"

    _assert_p2p_clean() {
        local f="$1" expect="$2" label="$3" max_bytes="${4:-0}"
        python3 - "${f}" "${expect}" "${label}" "${max_bytes}" <<'PY'
import sys

data = open(sys.argv[1], "rb").read()
expect = sys.argv[2].encode("utf-8")
label = sys.argv[3]
max_bytes = int(sys.argv[4])
assert b"\x1b" not in data, f"{label}: ESC byte leaked: {data!r}"
assert b"\x07" not in data, f"{label}: BEL byte leaked: {data!r}"
assert expect in data, f"{label}: missing {expect!r} in {data!r}"
lines = data.splitlines()
assert len(lines) == 1, f"{label}: expected 1 line, got {len(lines)}: {data!r}"
if max_bytes > 0:
    assert len(data) <= max_bytes, (
        f"{label}: output length {len(data)} > {max_bytes}"
    )
PY
    }

    # 8a) _p2p_post_json with JSON OSC payload.
    (
        _p2p_http_post() {
            local out_body="$5" out_hdrs="$6"
            printf 'HTTP/1.1 500 Internal Server Error\r\n' >"${out_hdrs}"
            printf 'X-Request-Id: req-1\r\n\r\n' >>"${out_hdrs}"
            printf '%s%s\n' \
                '{"error":"err\u001b]0;INERT_TITLE_MARKER\u0007code",' \
                '"message":"err\u001b]0;INERT_TITLE_MARKER\u0007tail"}' \
                >"${out_body}"
            return 0
        }
        declare -A san_res=()
        _p2p_post_json san_res "http://127.0.0.1:1/v1/register" \
            "ctrl" "tok" '{}'
        _assert_eq "500" "${san_res["http_code"]}" \
            "_p2p_post_json JSON OSC http_code"
        _assert_eq "req-1" "${san_res["req_id"]}" \
            "_p2p_post_json JSON OSC req_id"
        _assert_eq "errcode" "${san_res["err_code"]}" \
            "_p2p_post_json JSON OSC err_code"
        _assert_eq "errtail" "${san_res["err_msg"]}" \
            "_p2p_post_json JSON OSC err_msg"
        _assert_eq "errtail" "${san_res["err_json"]}" \
            "_p2p_post_json JSON OSC err_json"
        printf 'Register failed (HTTP %s, id=%s): %s\n' \
            "${san_res["http_code"]}" "${san_res["req_id"]}" \
            "${san_res["err_detail"]}" >"${err_f}"
    )
    _assert_p2p_clean "${err_f}" \
        "Register failed (HTTP 500, id=req-1): errtail" \
        "_p2p_post_json JSON OSC"

    # 8b) _p2p_post_json with oversized non-JSON HTML + OSC/CSI/newlines.
    html_f="${san_dir}/err.html"
    python3 - "${html_f}" <<'PY'
import sys

body = (
    "<html>\n\t<body>\x1b]0;INERT_TITLE_MARKER\x07"
    "\x1b[31m502 Bad Gateway\x1b[0m\n"
    + ("A" * 1024)
    + "</body></html>"
)
with open(sys.argv[1], "wb") as fh:
    fh.write(body.encode("utf-8"))
PY
    (
        _p2p_http_post() {
            local out_body="$5" out_hdrs="$6"
            printf 'HTTP/1.1 502 Bad Gateway\r\n' >"${out_hdrs}"
            printf 'X-Request-Id: req-2\r\n\r\n' >>"${out_hdrs}"
            cat "${html_f}" >"${out_body}"
            return 0
        }
        declare -A san_res=()
        _p2p_post_json san_res "http://127.0.0.1:1/v1/register" \
            "ctrl" "tok" '{}'
        _assert_eq "502" "${san_res["http_code"]}" \
            "_p2p_post_json HTML OSC http_code"
        _assert_eq "unknown" "${san_res["err_code"]}" \
            "_p2p_post_json HTML OSC err_code"
        _assert_eq "" "${san_res["err_msg"]}" \
            "_p2p_post_json HTML OSC err_msg"
        _assert_eq "error" "${san_res["err_json"]}" \
            "_p2p_post_json HTML OSC err_json"
        printf 'Register failed (HTTP %s, id=%s): %s\n' \
            "${san_res["http_code"]}" "${san_res["req_id"]}" \
            "${san_res["err_detail"]}" >"${err_f}"
    )
    _assert_p2p_clean "${err_f}" \
        "Register failed (HTTP 502, id=req-2): <html> <body>502 Bad Gateway" \
        "_p2p_post_json HTML OSC" 380

    # 8c) p2p_publish_endpoint & _p2p_unregister_impl with HTTP 500 OSC JSON.
    san_port_f="${san_dir}/port"
    san_pid=""
    _stop_p2p_san() {
        if [[ -n "${san_pid}" ]]; then
            kill "${san_pid}" 2>/dev/null || true
            wait "${san_pid}" 2>/dev/null || true
        fi
    }
    gcm_push_trap "_stop_p2p_san"

    cat >"${san_dir}/mock_p2p_err.py" <<'PY'
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT_FILE = sys.argv[1]


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        if self.path == "/v1/unregister":
            obj = {
                "error": "err_code",
                "message": "unreg\x1b]0;INERT_TITLE_MARKER\x07tail",
            }
        else:
            obj = {
                "error": "err\x1b]0;INERT_TITLE_MARKER\x07code",
                "message": "msg\x1b]0;INERT_TITLE_MARKER\x07tail",
            }
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(500)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Request-Id", "req-san-500")
        self.end_headers()
        self.wfile.write(raw)


srv = HTTPServer(("127.0.0.1", 0), H)
with open(PORT_FILE, "w", encoding="utf-8") as fh:
    fh.write(str(srv.server_address[1]))
srv.serve_forever()
PY

    python3 "${san_dir}/mock_p2p_err.py" "${san_port_f}" &
    san_pid="$!"
    for ((_j = 0; _j < 50; _j++)); do
        [[ -s "${san_port_f}" ]] && break
        sleep 0.1
    done
    [[ -s "${san_port_f}" ]] || die "P2P sanitization mock failed to start"
    san_url="http://127.0.0.1:$(<"${san_port_f}")"

    san_cfg="${san_dir}/cfg"
    san_st="${san_dir}/st"
    create_directory "${san_cfg}" "${san_st}"
    cat >"${san_cfg}/p2p.env" <<EOF
CONTROL_URL=${san_url}
P2P_DEVICE_ID=san-dev
P2P_ASSIGNED_IP=198.19.240.9
EOF
    printf 'mock-ctrl-secret\n' >"${san_cfg}/control.secret"
    printf 'mock-bearer-token\n' >"${san_cfg}/p2p.token"
    set_permissions 0600 "${san_cfg}/control.secret" "${san_cfg}/p2p.token"

    if p2p_publish_endpoint "${san_cfg}" "203.0.113.10" "51820" "epf" \
        2>"${err_f}"; then
        die "Expected p2p_publish_endpoint to fail on HTTP 500"
    fi
    exp_pub="Endpoint update returned HTTP 500"
    exp_pub+=" (error=errcode, req=req-san-500, msgtail)."
    _assert_p2p_clean "${err_f}" "${exp_pub}" "p2p_publish_endpoint OSC"

    if (_p2p_unregister_impl "${san_cfg}" "${san_st}" 0) 2>"${err_f}"; then
        die "Expected _p2p_unregister_impl to fail on HTTP 500"
    fi
    _assert_p2p_clean "${err_f}" \
        "Unregister rejected (HTTP 500, req=req-san-500): unregtail." \
        "_p2p_unregister_impl OSC"
)

# 9) Regression: remote field validation/sanitization in P2P & netns_wg.
(
    gcm_init_traps
    rf_dir=""
    gcm_mktemp_dir rf_dir
    rf_port_f="${rf_dir}/port"
    rf_pid=""
    _stop_rf_mock() {
        if [[ -n "${rf_pid}" ]]; then
            kill "${rf_pid}" 2>/dev/null || true
            wait "${rf_pid}" 2>/dev/null || true
        fi
    }
    gcm_push_trap "_stop_rf_mock"

    cat >"${rf_dir}/mock_rf.py" <<'PY'
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT_FILE = sys.argv[1]


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode("utf-8"))
        did = body.get("device_id", "")
        if self.path == "/v1/register":
            obj = {
                "assigned_ip": "\x1b]0;gcm-test-title\x07",
                "bearer_token": "tok-verify-123",
                "revision": 1,
                "peers": [],
            }
        elif did == "dev-bad-rev":
            obj = {
                "revision": "\x1b[31m1\x1b[0m",
                "endpoint_ip": "\x1b]0;gcm-test-title\x07",
                "endpoint_port": 51820,
            }
        elif did == "dev-bad-ep-ip":
            obj = {
                "revision": 2,
                "endpoint_ip": "\x1b]0;gcm-test-title\x07",
                "endpoint_port": 51820,
            }
        elif did == "dev-direct-bad-rev":
            obj = {
                "revision": "\x1b[31m9\x1b[0m",
                "endpoint_ip": "203.0.113.10",
                "endpoint_port": 51820,
            }
        else:
            obj = {"revision": 3, "endpoint_port": 51820}
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Request-Id", "req-rf-200")
        self.end_headers()
        self.wfile.write(raw)


srv = HTTPServer(("127.0.0.1", 0), H)
with open(PORT_FILE, "w", encoding="utf-8") as fh:
    fh.write(str(srv.server_address[1]))
srv.serve_forever()
PY

    python3 "${rf_dir}/mock_rf.py" "${rf_port_f}" &
    rf_pid="$!"
    for ((_j = 0; _j < 50; _j++)); do
        [[ -s "${rf_port_f}" ]] && break
        sleep 0.1
    done
    [[ -s "${rf_port_f}" ]] || die "Remote-field mock failed to start"
    rf_url="http://127.0.0.1:$(<"${rf_port_f}")"

    _assert_no_esc() {
        local f="$1" expect="$2" label="$3"
        python3 - "${f}" "${expect}" "${label}" <<'PY'
import sys

data = open(sys.argv[1], "rb").read()
expect = sys.argv[2].encode("utf-8")
label = sys.argv[3]
assert b"\x1b" not in data, f"{label}: ESC byte leaked: {data!r}"
assert b"\x07" not in data, f"{label}: BEL byte leaked: {data!r}"
assert expect in data, f"{label}: missing {expect!r} in {data!r}"
PY
    }

    rf_cfg="${rf_dir}/cfg"
    rf_st="${rf_dir}/st"
    rf_out="${rf_dir}/out.log"
    create_directory "${rf_cfg}" "${rf_st}"
    cat >"${rf_cfg}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_P2P_ENABLED=0
EOF
    printf 'mock-ctrl-secret\n' >"${rf_cfg}/control.secret"
    printf 'mock-boot-secret\n' >"${rf_cfg}/bootstrap.secret"
    printf 'mock-bearer-token\n' >"${rf_cfg}/p2p.token"
    set_permissions 0600 "${rf_cfg}/control.secret" \
        "${rf_cfg}/bootstrap.secret" "${rf_cfg}/p2p.token"

    # 9a) p2p_publish_endpoint rejects CSI .revision in epf mode.
    cat >"${rf_cfg}/p2p.env" <<EOF
CONTROL_URL=${rf_url}
P2P_DEVICE_ID=dev-bad-rev
P2P_ASSIGNED_IP=198.19.240.9
EOF
    out_ip="unchanged"
    if p2p_publish_endpoint "${rf_cfg}" "203.0.113.10" "51820" "epf" out_ip \
        >"${rf_out}" 2>&1; then
        die "Expected p2p_publish_endpoint to reject CSI revision"
    fi
    _assert_eq "unchanged" "${out_ip}" "epf bad rev leaves out_ip untouched"
    _assert_no_esc "${rf_out}" "Endpoint response has invalid revision" \
        "p2p_publish_endpoint epf CSI revision"

    # 9b) p2p_publish_endpoint rejects OSC .endpoint_ip in epf mode.
    cat >"${rf_cfg}/p2p.env" <<EOF
CONTROL_URL=${rf_url}
P2P_DEVICE_ID=dev-bad-ep-ip
P2P_ASSIGNED_IP=198.19.240.9
EOF
    out_ip="unchanged"
    if p2p_publish_endpoint "${rf_cfg}" "203.0.113.10" "51820" "epf" out_ip \
        >"${rf_out}" 2>&1; then
        die "Expected p2p_publish_endpoint to reject OSC endpoint_ip"
    fi
    _assert_eq "unchanged" "${out_ip}" "epf bad ip leaves out_ip untouched"
    _assert_no_esc "${rf_out}" \
        "EPF endpoint response missing valid endpoint_ip" \
        "p2p_publish_endpoint epf OSC endpoint_ip"

    # 9c) p2p_publish_endpoint falls back to local IP when omitted in epf mode.
    cat >"${rf_cfg}/p2p.env" <<EOF
CONTROL_URL=${rf_url}
P2P_DEVICE_ID=dev-epf-omit
P2P_ASSIGNED_IP=198.19.240.9
EOF
    out_ip=""
    p2p_publish_endpoint "${rf_cfg}" "203.0.113.10" "51820" "epf" out_ip \
        >"${rf_out}" 2>&1
    _assert_eq "203.0.113.10" "${out_ip}" "epf omitted endpoint_ip fallback"
    _assert_no_esc "${rf_out}" \
        "Published P2P endpoint (epf) 203.0.113.10:51820 (rev=3," \
        "p2p_publish_endpoint epf fallback"

    # 9d) p2p_publish_endpoint rejects CSI .revision in direct mode.
    cat >"${rf_cfg}/p2p.env" <<EOF
CONTROL_URL=${rf_url}
P2P_DEVICE_ID=dev-direct-bad-rev
P2P_ASSIGNED_IP=198.19.240.9
EOF
    out_ip="unchanged"
    if p2p_publish_endpoint "${rf_cfg}" "" "51820" "direct" out_ip \
        >"${rf_out}" 2>&1; then
        die "Expected p2p_publish_endpoint direct to reject CSI revision"
    fi
    _assert_eq "unchanged" "${out_ip}" "direct bad rev leaves out_ip untouched"
    _assert_no_esc "${rf_out}" "Endpoint response has invalid revision" \
        "p2p_publish_endpoint direct CSI revision"

    # 9e) p2p_register_device sanitizes OSC .assigned_ip in die.
    if (p2p_register_device "${rf_cfg}" "${rf_st}" "${rf_url}" "test-dev") \
        >"${rf_out}" 2>&1; then
        die "Expected p2p_register_device to reject OSC assigned_ip"
    fi
    _assert_no_esc "${rf_out}" \
        "Server returned assigned_ip outside 198.19.240.0/24: <redacted>" \
        "p2p_register_device OSC assigned_ip"

    # 9f) _configure_ws_inet_dev & _configure_ws_p2p_dev sanitize die fields.
    # shellcheck disable=SC2034
    declare -A rf_res=()
    rf_pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    rf_init="${rf_dir}/init.json"
    rf_node="${rf_dir}/node.json"
    printf '{"data":{"config":{"DNS":"10.255.255.1"}}}\n' >"${rf_init}"

    printf '{"endpoint_ip":"\\u001b]0;gcm-test-title\\u0007",' >"${rf_node}"
    printf '"port":443,"wg_pubkey":"%s","srv_ipv6":0}\n' \
        "${rf_pub}" >>"${rf_node}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject OSC endpoint_ip"
    fi
    _assert_no_esc "${rf_out}" "Invalid endpoint_ip from API: <redacted>" \
        "_configure_ws_inet_dev OSC endpoint_ip"

    if (_configure_ws_p2p_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_p2p_dev to reject OSC endpoint_ip"
    fi
    _assert_no_esc "${rf_out}" "Invalid P2P endpoint_ip: <redacted>" \
        "_configure_ws_p2p_dev OSC endpoint_ip"

    printf '{"endpoint_ip":"198.51.100.22",' >"${rf_node}"
    printf '"port":"\\u001b[31m99999\\u001b[0m",' >>"${rf_node}"
    printf '"wg_pubkey":"%s","srv_ipv6":0}\n' "${rf_pub}" >>"${rf_node}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject CSI port"
    fi
    _assert_no_esc "${rf_out}" "Invalid port from API: 99999" \
        "_configure_ws_inet_dev CSI port"

    if (_configure_ws_p2p_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_p2p_dev to reject CSI port"
    fi
    _assert_no_esc "${rf_out}" "Invalid P2P port: 99999" \
        "_configure_ws_p2p_dev CSI port"

    printf '{"endpoint_ip":"198.51.100.22","port":443,' >"${rf_node}"
    printf '"wg_pubkey":"%s","srv_ipv6":"\\u001b[31m2\\u001b[0m"}\n' \
        "${rf_pub}" >>"${rf_node}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject CSI srv_ipv6"
    fi
    _assert_no_esc "${rf_out}" "Invalid srv_ipv6 from API: 2" \
        "_configure_ws_inet_dev CSI srv_ipv6"

    printf '{"endpoint_ip":"198.51.100.22","port":443,' >"${rf_node}"
    printf '"wg_pubkey":"%s","srv_ipv6":0}\n' "${rf_pub}" >>"${rf_node}"
    printf '{"data":{"config":{"DNS":"\\u001b]0;gcm-test-title\\u0007"}}}\n' \
        >"${rf_init}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject OSC DNS IPv4"
    fi
    _assert_no_esc "${rf_out}" "Invalid DNS IPv4 from API: <redacted>" \
        "_configure_ws_inet_dev OSC DNS IPv4"

    printf '%s%s\n' \
        '{"data":{"config":{"DNS":"::\u001b]0;gcm-test-title\u0007z"}}}' \
        '' >"${rf_init}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject OSC DNS IPv6"
    fi
    _assert_no_esc "${rf_out}" "Invalid DNS IPv6 from API: ::z" \
        "_configure_ws_inet_dev OSC DNS IPv6"
)

# 10) Regression: lazy module dispatch and isolated P2P module sourcing.
(
    gcm_init_traps
    lazy_dir=""
    gcm_mktemp_dir lazy_dir

    sync_sources="$(
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run p2p sync 2>&1 >/dev/null |
            awk '/^\++ source / { print $3 }'
    )"
    expected_sync_sources="$(
        printf '%s\n' \
            "${REPO_ROOT}/lib/common.sh" \
            "${REPO_ROOT}/lib/common_core.sh" \
            "${REPO_ROOT}/lib/validate.sh" \
            "${REPO_ROOT}/lib/cli.sh" \
            "${REPO_ROOT}/lib/curl_helpers.sh" \
            "${REPO_ROOT}/lib/fp_cache.sh" \
            "${REPO_ROOT}/lib/wg_keys.sh" \
            "${REPO_ROOT}/lib/config.sh" \
            "${REPO_ROOT}/lib/p2p_sync.sh"
    )"
    _assert_eq "${expected_sync_sources}" "${sync_sources}" \
        "gcm p2p sync loads only common facade, config, and p2p_sync"

    help_sources="$(
        bash -x "${REPO_ROOT}/bin/gcm" help 2>&1 >/dev/null |
            awk '/^\++ source / { print $3 }'
    )"
    expected_help_sources="$(
        printf '%s\n' \
            "${REPO_ROOT}/lib/common.sh" \
            "${REPO_ROOT}/lib/common_core.sh" \
            "${REPO_ROOT}/lib/validate.sh" \
            "${REPO_ROOT}/lib/cli.sh" \
            "${REPO_ROOT}/lib/curl_helpers.sh" \
            "${REPO_ROOT}/lib/fp_cache.sh" \
            "${REPO_ROOT}/lib/wg_keys.sh" \
            "${REPO_ROOT}/lib/config.sh"
    )"
    _assert_eq "${expected_help_sources}" "${help_sources}" \
        "gcm help does not eagerly load windscribe_api"

    # Isolated sourcing of lib/validate.sh requires no common_core or common.
    bash -euo pipefail -c '
        source "$1/lib/validate.sh"
        is_valid_cidr "198.19.240.0/24"
        is_valid_cidr "2001:db8::/32"
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_CLI_LOADED:-}" ]]
        [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
        [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
        [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of curl_helpers, fp_cache, cli, and wg_keys loads
    # common_core without pulling in unrelated common sub-modules.
    bash -euo pipefail -c '
        source "$1/lib/curl_helpers.sh"
        declare -F curl_tls_args >/dev/null
        [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
        [[ -z "${_GCM_CLI_LOADED:-}" ]]
        [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
        [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    bash -euo pipefail -c '
        source "$1/lib/fp_cache.sh"
        declare -F _gcm_fp_clear >/dev/null
        [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
        [[ -z "${_GCM_CLI_LOADED:-}" ]]
        [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
        [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    bash -euo pipefail -c '
        source "$1/lib/cli.sh"
        declare -F cli_parse >/dev/null
        [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
        [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
        [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
        [[ -z "${_GCM_WG_KEYS_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    bash -euo pipefail -c '
        source "$1/lib/wg_keys.sh"
        declare -F stage_wg_keypair >/dev/null
        [[ -n "${_GCM_COMMON_CORE_LOADED:-}" ]]
        [[ -z "${_GCM_COMMON_LOADED:-}" ]]
        [[ -z "${_GCM_VALIDATE_LOADED:-}" ]]
        [[ -z "${_GCM_CLI_LOADED:-}" ]]
        [[ -z "${_GCM_CURL_HELPERS_LOADED:-}" ]]
        [[ -z "${_GCM_FP_CACHE_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_sync.sh requires only common and config.
    bash -euo pipefail -c '
        source "$1/lib/p2p_sync.sh"
        declare -F p2p_sync_loop >/dev/null
        declare -F _p2p_cmd_sync >/dev/null
        [[ -z "${_GCM_WS_API_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_API_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
        [[ -z "${_GCM_NETNS_WG_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_api.sh loads only common, config, p2p_sync.
    bash -euo pipefail -c '
        source "$1/lib/p2p_api.sh"
        for fn in _p2p_is_valid_unicast_ipv4 p2p_ensure_direct_port \
            _p2p_post_json p2p_publish_endpoint; do
            declare -F "${fn}" >/dev/null
        done
        [[ "${_GCM_P2P_API_LOADED:-}" == "1" ]]
        [[ "${_GCM_P2P_SYNC_LOADED:-}" == "1" ]]
        [[ -z "${_GCM_P2P_ENDPOINT_LOADED:-}" ]]
        [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]
        [[ -z "${_GCM_WS_API_LOADED:-}" ]]
        [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_endpoint.sh loads p2p_api without lifecycle.
    bash -euo pipefail -c '
        source "$1/lib/p2p_endpoint.sh"
        for fn in _p2p_sync_endpoint p2p_ensure_direct_port \
            _p2p_is_valid_unicast_ipv4 p2p_publish_endpoint; do
            declare -F "${fn}" >/dev/null
        done
        [[ "${_GCM_P2P_ENDPOINT_LOADED:-}" == "1" ]]
        [[ "${_GCM_P2P_API_LOADED:-}" == "1" ]]
        [[ -z "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]]
    ' _ "${REPO_ROOT}"

    # Isolated sourcing of lib/p2p_lifecycle.sh loads host dependencies
    # explicitly and runs _p2p_unregister_impl without netns_wg.sh.
    iso_cfg="${lazy_dir}/cfg"
    iso_st="${lazy_dir}/st"
    iso_sync_st="${lazy_dir}/sync-st"
    iso_sync_run="${lazy_dir}/sync-run"
    create_directory "${iso_cfg}" "${iso_st}" "${iso_sync_st}" "${iso_sync_run}"
    printf 'P2P_SUBNET=198.19.240.0/24\nWS_P2P_ENABLED=0\n' \
        >"${iso_cfg}/config.env"
    printf 'P2P_DEVICE_ID=iso-dev\n' >"${iso_cfg}/p2p.env"
    env \
        "GCM_SYNC_STATE_DIR=${iso_sync_st}" \
        "GCM_SYNC_RUN_DIR=${iso_sync_run}" \
        "GCM_UNBOUND_CONF=${lazy_dir}/unbound.conf" \
        "GCM_APPS_RUN_DIR=${lazy_dir}/apps" \
        bash -euo pipefail -c '
        source "$1/lib/p2p_lifecycle.sh"
        for fn in _wg_link_exists _run_ip rules_install fw_apply_ruleset \
            _api_host_and_port fw_sync_dns_guard dns_apply \
            _del_rules_for_prefs dns_revert; do
            declare -F "${fn}" >/dev/null
        done
        _wg_link_exists() { return 1; }
        _run_ip() { return 0; }
        _del_rules_for_prefs() { return 0; }
        dns_revert() { return 0; }
        systemctl() { return 1; }
        _p2p_unregister_impl "$2" "$3" 1 >/dev/null 2>&1
        [[ ! -e "$2/p2p.env" ]]
    ' _ "${REPO_ROOT}" "${iso_cfg}" "${iso_st}"
)

# 11) Unit tests: SSE overflow reset, _p2p_post_json cleanup, register commit.
(
    gcm_init_traps
    unit_dir=""
    gcm_mktemp_dir unit_dir

    # 11a) _p2p_sync_reset_overflow clears buffers, restores delay, kills PID.
    sleep 30 &
    ovf_pid="$!"
    ev_id="42"
    ev_name="snapshot"
    ev_data='{"schema_version":1}'
    ev_data_len="${#ev_data}"
    delay_sec=2
    ovf_log="${unit_dir}/ovf.log"
    _p2p_sync_reset_overflow "event" 262144 "req-ovf" "${ovf_pid}" 16 \
        ev_id ev_name ev_data ev_data_len delay_sec 2>"${ovf_log}"
    wait "${ovf_pid}" 2>/dev/null || true
    if kill -0 "${ovf_pid}" 2>/dev/null; then
        die "Expected _p2p_sync_reset_overflow to terminate curl_pid"
    fi
    _assert_eq "" "${ev_id}" "overflow reset clears ev_id"
    _assert_eq "" "${ev_name}" "overflow reset clears ev_name"
    _assert_eq "" "${ev_data}" "overflow reset clears ev_data"
    _assert_eq "0" "${ev_data_len}" "overflow reset clears ev_data_len"
    _assert_eq "16" "${delay_sec}" "overflow reset restores prev_delay_sec"
    grep --fixed-strings --quiet \
        "SSE event exceeded 262144 bytes (id=req-ovf); resetting stream" \
        "${ovf_log}" ||
        die "Expected overflow warning in log: $(<"${ovf_log}")"

    # 11b) _p2p_post_json cleans temp dir and disarms trap on error paths.
    post_tmp="${unit_dir}/post-tmp"
    create_directory "${post_tmp}"
    (
        gcm_init_traps
        export TMPDIR="${post_tmp}"
        traps_before="${#_GCM_TRAP_ORDER[@]}"

        # Transport failure path (_p2p_http_post returns 1).
        _p2p_http_post() { return 1; }
        declare -A post_res=()
        if _p2p_post_json post_res "http://127.0.0.1:1/v1/endpoint" \
            "ctrl" "tok" '{}'; then
            die "Expected _p2p_post_json to fail on transport error"
        fi
        _assert_eq "${traps_before}" "${#_GCM_TRAP_ORDER[@]}" \
            "_p2p_post_json disarms trap on transport failure"
        if compgen -G "${post_tmp}/*" >/dev/null; then
            die "_p2p_post_json leaked temp dir on transport failure"
        fi

        # Non-200 HTTP error path.
        _p2p_http_post() {
            local out_body="$5" out_hdrs="$6"
            printf 'HTTP/1.1 500 Internal Server Error\r\n' >"${out_hdrs}"
            printf 'X-Request-Id: req-err-500\r\n\r\n' >>"${out_hdrs}"
            printf '{"error":"boom","message":"server exploded"}\n' \
                >"${out_body}"
            return 0
        }
        post_res=()
        _p2p_post_json post_res "http://127.0.0.1:1/v1/endpoint" \
            "ctrl" "tok" '{}'
        _assert_eq "500" "${post_res[http_code]}" \
            "_p2p_post_json parses HTTP 500"
        _assert_eq "req-err-500" "${post_res[req_id]}" \
            "_p2p_post_json parses X-Request-Id"
        _assert_eq "boom" "${post_res[err_code]}" \
            "_p2p_post_json extracts err_code"
        _assert_eq "server exploded" "${post_res[err_msg]}" \
            "_p2p_post_json extracts err_msg"
        _assert_eq "${traps_before}" "${#_GCM_TRAP_ORDER[@]}" \
            "_p2p_post_json disarms trap on HTTP 500"
        if compgen -G "${post_tmp}/*" >/dev/null; then
            die "_p2p_post_json leaked temp dir on HTTP 500"
        fi
    )

    # 11c) Top-level _p2p_register_commit takes explicit positional args.
    cm_cfg="${unit_dir}/cm-cfg"
    cm_st="${unit_dir}/cm-st"
    cm_stage="${unit_dir}/cm-stage"
    cm_sync_st="${unit_dir}/cm-sync-st"
    cm_sync_run="${unit_dir}/cm-sync-run"
    create_directory "${cm_cfg}" "${cm_st}" "${cm_stage}" \
        "${cm_sync_st}" "${cm_sync_run}"
    printf 'stale-ep\n' >"${cm_st}/p2p_endpoint"
    printf 'fake-priv-key\n' >"${cm_stage}/wg_p2p.key"
    printf 'fake-pub-key\n' >"${cm_stage}/wg_p2p.pub"
    cm_snap='{"schema_version":1,"revision":7,"dns":null,'
    cm_snap+='"p2p_port":null,"peers":[]}'
    env \
        "GCM_SYNC_STATE_DIR=${cm_sync_st}" \
        "GCM_SYNC_RUN_DIR=${cm_sync_run}" \
        bash -euo pipefail -c '
        source "$1/lib/p2p_lifecycle.sh"
        declare -F _p2p_register_commit >/dev/null
        systemctl() { return 1; }
        _p2p_register_commit "$2" "$3" "$4" \
            "https://ctrl.example.test" "unit-host" "198.19.240.9" \
            "tok-unit-123" "$5" "7"
    ' _ "${REPO_ROOT}" "${cm_cfg}" "${cm_st}" "${cm_stage}" "${cm_snap}"
    _assert_eq "fake-priv-key" "$(<"${cm_cfg}/wg_p2p.key")" \
        "_p2p_register_commit writes wg_p2p.key"
    _assert_eq "fake-pub-key" "$(<"${cm_cfg}/wg_p2p.pub")" \
        "_p2p_register_commit writes wg_p2p.pub"
    _assert_eq "tok-unit-123" "$(<"${cm_cfg}/p2p.token")" \
        "_p2p_register_commit writes p2p.token"
    grep --fixed-strings --quiet "CONTROL_URL=https://ctrl.example.test" \
        "${cm_cfg}/p2p.env" || die "_p2p_register_commit missing CONTROL_URL"
    grep --fixed-strings --quiet "P2P_ASSIGNED_IP=198.19.240.9" \
        "${cm_cfg}/p2p.env" || die "_p2p_register_commit missing assigned IP"
    grep --fixed-strings --quiet "P2P_DEVICE_ID=unit-host" \
        "${cm_cfg}/p2p.env" || die "_p2p_register_commit missing device ID"
    [[ ! -e "${cm_st}/p2p_endpoint" ]] ||
        die "_p2p_register_commit did not remove stale p2p_endpoint"
    _assert_eq "7" "$(<"${cm_sync_st}/last_event_id")" \
        "_p2p_register_commit seeds last_event_id"
    _assert_eq "${cm_snap}" "$(<"${cm_sync_run}/peers.json")" \
        "_p2p_register_commit seeds run peers.json"

    # 11d) _p2p_register_post_sync warns on failed gcm-reconcile.service start,
    # preserves systemctl stderr, returns 0, and still syncs apps root nft.
    (
        ps_err="${unit_dir}/post_sync.err"
        ps_log="${unit_dir}/post_sync.log"
        systemctl() {
            local IFS=' '
            if [[ "$1" == "is-active" ]]; then
                return 0
            fi
            if [[ "$*" == "start --no-block gcm-reconcile.service" ]]; then
                printf 'mock-p2p-reconcile-error\n' >&2
                return 1
            fi
            return 0
        }
        _p2p_sync_apps_root_nft() {
            printf 'sync_nft|%s|%s\n' "$1" "$2" >>"${ps_log}"
        }

        : >"${ps_log}"
        ps_rc=0
        _p2p_register_post_sync "${cm_cfg}" 2>"${ps_err}" || ps_rc=$?
        _assert_eq "0" "${ps_rc}" \
            "_p2p_register_post_sync returns 0 on reconcile start error"
        ps_txt="$(<"${ps_err}")"
        [[ "${ps_txt}" == *"WARNING:"* &&
            "${ps_txt}" == *"gcm-reconcile.service"* &&
            "${ps_txt}" == *"systemctl status gcm-reconcile.service"* ]] ||
            die "Missing post_sync warning: ${ps_txt}"
        [[ "${ps_txt}" == *"mock-p2p-reconcile-error"* ]] ||
            die "Missing post_sync systemctl stderr: ${ps_txt}"
        _assert_eq "sync_nft|${cm_cfg}|1" "$(<"${ps_log}")" \
            "_p2p_register_post_sync still calls _p2p_sync_apps_root_nft"
    )
)

printf 'All test_p2p_control.sh tests passed.\n'
