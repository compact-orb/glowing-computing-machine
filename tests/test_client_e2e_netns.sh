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
# shellcheck source=../lib/windscribe_api.sh
source "${REPO_ROOT}/lib/windscribe_api.sh"
# shellcheck source=../lib/netns_wg.sh
source "${REPO_ROOT}/lib/netns_wg.sh"

gcm_init_traps

missing=()
for cmd in curl jq openssl wg ip nft nsenter flock python3; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        missing+=("${cmd}")
    fi
done
if ((${#missing[@]} > 0)); then
    printf 'SKIP: test_client_e2e_netns.sh requires: %s\n' \
        "${missing[*]}" >&2
    exit 77
fi
if ((EUID != 0)); then
    printf 'SKIP: test_client_e2e_netns.sh requires root (EUID 0)\n' >&2
    exit 77
fi
if ! modprobe wireguard 2>/dev/null &&
    ! ip link add "wgchk$$" type wireguard 2>/dev/null; then
    printf 'SKIP: wireguard kernel support unavailable\n' >&2
    exit 77
fi
ip link del "wgchk$$" 2>/dev/null || true

NS_SRV="gcm_e2e_srv_$$"
NS_CLI="gcm_e2e_cli_$$"
TMP_DIR=""
gcm_mktemp_dir TMP_DIR
MOCK_PID=""

_cleanup_e2e() {
    set +e
    if [[ -n "${MOCK_PID}" ]]; then
        kill "${MOCK_PID}" 2>/dev/null || true
        wait "${MOCK_PID}" 2>/dev/null || true
    fi
    nsenter --net="/run/netns/${NS_CLI}" -- \
        "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
        --state-dir "${TMP_DIR}/st" disconnect --system 2>/dev/null || true
    ip netns del "${GCM_P2P_NS}" 2>/dev/null || true
    ip netns del "${NS_CLI}" 2>/dev/null || true
    ip netns del "${NS_SRV}" 2>/dev/null || true
}
gcm_push_trap "_cleanup_e2e"

ip netns add "${NS_SRV}"
ip netns add "${NS_CLI}"
ip -n "${NS_SRV}" link set lo up
ip -n "${NS_CLI}" link set lo up

# Primary WAN (Wi-Fi) and secondary WAN (LTE) veth links.
ip link add veth_srv1 type veth peer name veth_cli1
ip link set veth_srv1 netns "${NS_SRV}"
ip link set veth_cli1 netns "${NS_CLI}"
ip -n "${NS_SRV}" addr add 172.30.0.1/24 dev veth_srv1
ip -n "${NS_SRV}" addr add 172.31.50.1/32 dev lo
ip -n "${NS_CLI}" addr add 172.30.0.2/24 dev veth_cli1
ip -n "${NS_SRV}" link set veth_srv1 up
ip -n "${NS_CLI}" link set veth_cli1 mtu 1450 up
ip -n "${NS_CLI}" route add default via 172.30.0.1 dev veth_cli1
ip -n "${NS_SRV}" route add 172.31.50.0/24 dev veth_srv1

ip link add veth_srv2 type veth peer name veth_cli2
ip link set veth_srv2 netns "${NS_SRV}"
ip link set veth_cli2 netns "${NS_CLI}"
ip -n "${NS_SRV}" addr add 172.30.2.1/24 dev veth_srv2
ip -n "${NS_CLI}" addr add 172.30.2.2/24 dev veth_cli2
ip -n "${NS_SRV}" link set veth_srv2 up
ip -n "${NS_CLI}" link set veth_cli2 up
ip -n "${NS_SRV}" route add 172.31.50.0/24 dev veth_srv2 metric 200 || true

# Create real kernel WireGuard endpoints inside NS_SRV.
SRV_INET_KEY="$(wg genkey)"
SRV_INET_PUB="$(printf '%s' "${SRV_INET_KEY}" | wg pubkey)"
SRV_P2P_KEY="$(wg genkey)"
SRV_P2P_PUB="$(printf '%s' "${SRV_P2P_KEY}" | wg pubkey)"
SRV_SW_KEY="$(wg genkey)"
SRV_SW_PUB="$(printf '%s' "${SRV_SW_KEY}" | wg pubkey)"

create_directory "${TMP_DIR}/srv" "${TMP_DIR}/cfg" "${TMP_DIR}/st" \
    "${TMP_DIR}/bin" /run/gcm-sync /var/lib/gcm-sync
set_permissions 0755 "${TMP_DIR}" "${TMP_DIR}/srv" "${TMP_DIR}/bin"

# Mock resolvectl and systemctl loggers inside PATH for isolated E2E tests.
cat >"${TMP_DIR}/bin/resolvectl" <<SH
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${TMP_DIR}/resolvectl.log"
SH
cat >"${TMP_DIR}/bin/systemctl" <<SH
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${TMP_DIR}/systemctl.log"
exit 0
SH
set_permissions 0755 "${TMP_DIR}/bin/resolvectl" "${TMP_DIR}/bin/systemctl"

# Generate self-signed TLS 1.3 cert for mock Windscribe API inside NS_SRV.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "${TMP_DIR}/srv.key" -out "${TMP_DIR}/srv.crt" \
    -subj "/CN=172.30.0.1" -addext "subjectAltName=IP:172.30.0.1" \
    >/dev/null 2>&1

# Serve tailored Windscribe mock API inside NS_SRV pointing to local WG ports.
cat >"${TMP_DIR}/srv_api.py" <<PY
import hashlib, json, ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SIG_TOKEN = "if_you_copy_this_you_might_die_a_painful_death"
PSK = "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcGs="
INIT_CALLS = []
EP_CALLS = []

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): return
    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode()
        path = urlparse(self.path).path
        if path == "/v1/endpoint":
            j = json.loads(raw)
            ep_ip = j.get("endpoint_ip")
            if j.get("endpoint_mode") == "direct":
                ep_ip = "203.0.113.88"
            EP_CALLS.append({"device_id": j.get("device_id"),
                             "mode": j.get("endpoint_mode"),
                             "ip": ep_ip,
                             "port": j.get("endpoint_port")})
            return self._send({"schema_version": 1, "revision": 5,
                               "endpoint_ip": ep_ip,
                               "endpoint_port": j.get("endpoint_port")})
        p = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if path == "/AuthToken/login":
            return self._send({"data": {"token": "tok1"}})
        if path == "/Session":
            return self._send({"data": {"session_auth_hash": "e2e-sess",
                                        "is_premium": 1}})
        if path == "/WgConfigs/init":
            INIT_CALLS.append(p.get("device_id", ""))
            return self._send({"data": {"config": {
                "PresharedKey": PSK,
                "AllowedIPs": "0.0.0.0/0",
                "HashedCIDR": ["100.64.0.0/10"],
                "DNS": "10.255.255.3"
            }}})
        self._send({"errorCode": 404})
    def do_DELETE(self):
        if urlparse(self.path).path == "/Session":
            return self._send({"data": {"success": 1}})
        self._send({"errorCode": 404})
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/calls":
            return self._send({"init_calls": INIT_CALLS, "ep_calls": EP_CALLS})
        if path == "/MyIp":
            return self._send({"data": {"user_ip": "198.51.100.77"}})
        if path == "/PortMap":
            return self._send({"data": {"portmap": [
                {"heading": "WireGuard", "use": "ip3", "ports": ["51820"]}
            ]}})
        if path == "/Inventory/locations":
            return self._send({"data": {"locations": [{
                "id": 1, "name": "Test US", "country_code": "US",
                "short_name": "US",
                "datacenters": [
                    {"id": 10, "city": "Primary", "nick": "p1", "iata": "TST",
                     "status": 1, "p2p": 0, "premium": 0,
                     "wg_pubkey": "${SRV_INET_PUB}", "wg_endpoint": "a",
                     "ovpn_x509": "a", "link_speed": 10000},
                    {"id": 11, "city": "P2P", "nick": "p2", "iata": "P2P",
                     "status": 1, "p2p": 1, "premium": 0,
                     "wg_pubkey": "${SRV_P2P_PUB}", "wg_endpoint": "b",
                     "ovpn_x509": "b", "link_speed": 10000},
                    {"id": 12, "city": "Switch", "nick": "sw", "iata": "SW",
                     "status": 1, "p2p": 0, "premium": 0,
                     "wg_pubkey": "${SRV_SW_PUB}", "wg_endpoint": "c",
                     "ovpn_x509": "c", "link_speed": 10000}
                ]
            }]}})
        if path == "/Inventory/servers":
            return self._send({"data": {"servers": [
                {"id": 1, "host": "inet1.test", "ip": "172.30.0.1",
                 "ip2": "172.30.0.1", "ip3": "172.30.0.1", "ipv6": 0,
                 "dc_id": 10, "weight": 10, "net_load": 10},
                {"id": 2, "host": "p2p1.test", "ip": "172.30.11.2",
                 "ip2": "172.30.11.2", "ip3": "172.30.11.2", "ipv6": 0,
                 "dc_id": 11, "weight": 10, "net_load": 20},
                {"id": 3, "host": "inet2.test", "ip": "172.30.12.2",
                 "ip2": "172.30.12.2", "ip3": "172.30.12.2", "ipv6": 0,
                 "dc_id": 12, "weight": 10, "net_load": 30}
            ]}})
        self._send({"errorCode": 404})
    def do_DELETE(self):
        if urlparse(self.path).path == "/Session":
            return self._send({"data": {"success": 1}})
        self._send({"errorCode": 404})

srv = ThreadingHTTPServer(("172.30.0.1", 18080), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain("${TMP_DIR}/srv.crt", "${TMP_DIR}/srv.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY

nsenter --net="/run/netns/${NS_SRV}" -- \
    python3 "${TMP_DIR}/srv_api.py" &
MOCK_PID="$!"
sleep 0.3

# Client config + login with WS_P2P_ENABLED=1.
cat >"${TMP_DIR}/cfg/config.env" <<'EOF'
WS_LOCATION=Primary
WS_P2P_ENABLED=1
WS_P2P_LOCATION=P2P
P2P_SUBNET=198.19.240.0/24
HANDSHAKE_STALE_SEC=10
HANDSHAKE_WAIT_SEC=10
ALLOW_LAN_BYPASS=1
EOF
cat >"${TMP_DIR}/cfg/excludes.cidr" <<'EOF'
172.31.50.0/24
172.31.50.0/25
EOF

cat >"${TMP_DIR}/cfg/p2p.env" <<'EOF'
CONTROL_URL=https://mock-ctrl.invalid
P2P_DEVICE_ID=e2e-cli
P2P_ASSIGNED_IP=198.19.240.2
EOF
(
    umask 077
    wg genkey >"${TMP_DIR}/cfg/wg_p2p.key"
    wg pubkey <"${TMP_DIR}/cfg/wg_p2p.key" >"${TMP_DIR}/cfg/wg_p2p.pub"
)

export WS_API_BASE="https://172.30.0.1:18080"
export WS_CURL_CA_FILE="${TMP_DIR}/srv.crt"
export GCM_FORCE_STDIN=1
export PATH="${TMP_DIR}/bin:${PATH}"

nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" login --username testuser <<'EOF'
testpass
EOF
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" p2p login --username testp2p <<'EOF'
testpass
EOF

INET_PUB="$(<"${TMP_DIR}/cfg/wg_inet.pub")"
P2P_PUB="$(<"${TMP_DIR}/cfg/p2p/wg_inet.pub")"
PSK_PATH="${TMP_DIR}/cfg/wg_inet.psk"
P2P_PSK_PATH="${TMP_DIR}/cfg/p2p/wg_inet.psk"
INET_IP="$(derive_hashed_ip "${INET_PUB}" "100.64.0.0/10")"
P2P_TR_IP="$(derive_hashed_ip "${P2P_PUB}" "100.64.0.0/10")"

# Verify server WG endpoints in NS_SRV / NS_SW / NS_P2P (all port 51820).
NS_SRV_P2P="gcm_e2e_sp2p_$$"
NS_SRV_SW="gcm_e2e_ssw_$$"
ip netns add "${NS_SRV_P2P}"
ip netns add "${NS_SRV_SW}"
ip -n "${NS_SRV_P2P}" link set lo up
ip -n "${NS_SRV_SW}" link set lo up
ip -n "${NS_SRV}" sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 ||
    nsenter --net="/run/netns/${NS_SRV}" -- \
        sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip -n "${NS_SRV_P2P}" sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 ||
    nsenter --net="/run/netns/${NS_SRV_P2P}" -- \
        sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip link add veth_sp2p_r type veth peer name veth_sp2p_n
ip link set veth_sp2p_r netns "${NS_SRV}"
ip link set veth_sp2p_n netns "${NS_SRV_P2P}"
ip -n "${NS_SRV}" addr add 172.30.11.1/24 dev veth_sp2p_r
ip -n "${NS_SRV_P2P}" addr add 172.30.11.2/24 dev veth_sp2p_n
ip -n "${NS_SRV}" link set veth_sp2p_r up
ip -n "${NS_SRV_P2P}" link set veth_sp2p_n up
ip -n "${NS_SRV_P2P}" route add default via 172.30.11.1
ip -n "${NS_SRV}" route add "${P2P_TR_IP}" via 172.30.11.2

ip link add veth_ssw_r type veth peer name veth_ssw_n
ip link set veth_ssw_r netns "${NS_SRV}"
ip link set veth_ssw_n netns "${NS_SRV_SW}"
ip -n "${NS_SRV}" addr add 172.30.12.1/24 dev veth_ssw_r
ip -n "${NS_SRV_SW}" addr add 172.30.12.2/24 dev veth_ssw_n
ip -n "${NS_SRV}" link set veth_ssw_r up
ip -n "${NS_SRV_SW}" link set veth_ssw_n up
ip -n "${NS_SRV_SW}" route add default via 172.30.12.1

# Update NS_SRV cleanup trap cleanly.
_cleanup_e2e_extra() {
    ip netns del "${NS_SRV_P2P}" 2>/dev/null || true
    ip netns del "${NS_SRV_SW}" 2>/dev/null || true
}
gcm_push_trap "_cleanup_e2e_extra"

printf '%s' "${SRV_INET_KEY}" >"${TMP_DIR}/srv/i.key"
printf '%s' "${SRV_P2P_KEY}" >"${TMP_DIR}/srv/p.key"
printf '%s' "${SRV_SW_KEY}" >"${TMP_DIR}/srv/s.key"
set_permissions 0600 "${TMP_DIR}"/srv/*.key

nsenter --net="/run/netns/${NS_SRV}" -- bash -euo pipefail -c "
    ip link add srv-inet type wireguard
    wg set srv-inet listen-port 51820 private-key '${TMP_DIR}/srv/i.key' \
        peer '${INET_PUB}' preshared-key '${PSK_PATH}' \
        allowed-ips '${INET_IP}'
    ip addr add 10.255.255.3/32 dev lo
    ip addr add 100.64.0.1/32 dev srv-inet
    ip link set srv-inet up
    ip route add '${INET_IP}' dev srv-inet
"
nsenter --net="/run/netns/${NS_SRV_P2P}" -- bash -euo pipefail -c "
    ip link add srv-p2p type wireguard
    wg set srv-p2p listen-port 51820 private-key '${TMP_DIR}/srv/p.key' \
        peer '${P2P_PUB}' preshared-key '${P2P_PSK_PATH}' \
        allowed-ips '${P2P_TR_IP}'
    ip addr add 100.64.0.2/32 dev srv-p2p
    ip link set srv-p2p up
    ip route add '${P2P_TR_IP}' dev srv-p2p
"
nsenter --net="/run/netns/${NS_SRV_SW}" -- bash -euo pipefail -c "
    ip link add srv-sw type wireguard
    wg set srv-sw listen-port 51820 private-key '${TMP_DIR}/srv/s.key' \
        peer '${INET_PUB}' preshared-key '${PSK_PATH}' \
        allowed-ips '${INET_IP}'
    ip addr add 100.64.0.3/32 dev srv-sw
    ip link set srv-sw up
    ip route add '${INET_IP}' dev srv-sw
"

# Test WS_P2P_ENABLED=1 init, rules, nftables, DNS ordering, setconf/syncconf.
PEER_K1="$(wg genkey | wg pubkey)"
PEER_K2="$(wg genkey | wg pubkey)"
cat >"${TMP_DIR}/peers_2.json" <<JSON
{"schema_version":1,"revision":1,"peers":[
  {"device_id":"p1","wg_p2p_pubkey":"${PEER_K1}",
   "assigned_ip":"198.19.240.3","endpoint_ip":"198.51.100.10",
   "endpoint_port":51201},
  {"device_id":"p2","wg_p2p_pubkey":"${PEER_K2}",
   "assigned_ip":"198.19.240.4","endpoint_ip":null,"endpoint_port":null}
]}
JSON
copy_file "${TMP_DIR}/peers_2.json" /run/gcm-sync/peers.json

nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --init

grep -Fqx 'domain ws-inet ~. gcm.internal' "${TMP_DIR}/resolvectl.log"
grep -Fqx 'default-route ws-inet yes' "${TMP_DIR}/resolvectl.log"

# 1. Verify wg-p2p (0 -> 2 peers via setconf), ip rules, nft counters, doctor.
nsenter --net="/run/netns/${NS_CLI}" -- bash -euo pipefail -c '
    mapfile -t _peers < <(wg show wg-p2p peers)
    ((${#_peers[@]} == 2))
    mtu_line=$(ip link show dev wg-p2p)
    [[ "${mtu_line}" =~ mtu[[:space:]]+([0-9]+) ]]
    mtu_p2p="${BASH_REMATCH[1]}"
    [[ "${mtu_p2p}" -eq 1290 ]]
    r_dns=$(ip route get 10.255.255.3)
    [[ "${r_dns}" == *"dev ws-inet"* ]]
    r_ex=$(ip route get 172.31.50.1)
    [[ "${r_ex}" == *"dev veth_cli1"* ]]
    api_set=$(nft list set inet gcm api_ips)
    [[ "${api_set}" != *"172.30.0.1"* ]]
    st_j=$("'"${REPO_ROOT}"'/bin/gcm" --config-dir "'"${TMP_DIR}"'/cfg" \
        --state-dir "'"${TMP_DIR}"'/st" status --json)
    d_before=$(jq -r ".firewall.output_drop_packets" <<< "${st_j}")
    timeout 1 bash -c "echo hi > /dev/udp/172.31.50.1/53" 2>/dev/null || true
    st_j2=$("'"${REPO_ROOT}"'/bin/gcm" --config-dir "'"${TMP_DIR}"'/cfg" \
        --state-dir "'"${TMP_DIR}"'/st" status --json)
    d_after=$(jq -r ".firewall.output_drop_packets" <<< "${st_j2}")
    (( d_after > d_before ))
    jq --exit-status ".schema_version == 1 and .ws_inet.up == true and
        .ws_p2p.up == true and .firewall.api_ips_count == 0" \
        <<< "${st_j2}" > /dev/null
    [[ "${st_j2}" != *"e2e-sess"* ]]
    GCM_SKIP_RESOLVECTL=1 "'"${REPO_ROOT}"'/bin/gcm" \
        --config-dir "'"${TMP_DIR}"'/cfg" \
        --state-dir "'"${TMP_DIR}"'/st" doctor > /dev/null
'

# 2. Verify syncconf (2 -> 1) and setconf (1 -> 0) transitions.
cat >"${TMP_DIR}/peers_1.json" <<JSON
{"schema_version":1,"revision":2,"peers":[
  {"device_id":"p1","wg_p2p_pubkey":"${PEER_K1}",
   "assigned_ip":"198.19.240.3","endpoint_ip":null,"endpoint_port":null}
]}
JSON
copy_file "${TMP_DIR}/peers_1.json" /run/gcm-sync/peers.json
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --delta
mapfile -t _p1 < <(
    nsenter --net="/run/netns/${NS_CLI}" -- wg show wg-p2p peers
)
((${#_p1[@]} == 1))

printf '{"schema_version":1,"revision":3,"peers":[]}\n' \
    >/run/gcm-sync/peers.json
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --delta
mapfile -t _p0 < <(
    nsenter --net="/run/netns/${NS_CLI}" -- wg show wg-p2p peers
)
((${#_p0[@]} == 0))

# 3. Verify Wi-Fi to LTE gateway flip retains exclude routing automatically.
nsenter --net="/run/netns/${NS_CLI}" -- bash -euo pipefail -c '
    ping -c 1 -W 1 172.31.50.1 > /dev/null
    ip route replace default via 172.30.2.1 dev veth_cli2
    r_ex2=$(ip route get 172.31.50.1)
    [[ "${r_ex2}" == *"via 172.30.2.1"* ]]
    ping -c 1 -W 1 172.31.50.1 > /dev/null
    ip route replace default via 172.30.0.1 dev veth_cli1
'

# 4. Verify switch --location (--inet-only) preserves ws-p2p / wg-p2p!
IFS=: read -r wsp2p_ifindex_before _ < <(
    ip -n "${GCM_P2P_NS}" link show dev ws-p2p
)
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" switch --location Switch
IFS=: read -r wsp2p_ifindex_after _ < <(
    ip -n "${GCM_P2P_NS}" link show dev ws-p2p
)
[[ "${wsp2p_ifindex_before}" == "${wsp2p_ifindex_after}" ]]

# 5. Verify 180s (configured 10s) stale-handshake recovery path triggers
# WgConfigs/init when ws-inet handshake exceeds HANDSHAKE_STALE_SEC.
sleep 11
calls_before="$(nsenter --net="/run/netns/${NS_SRV}" -- \
    curl --cacert "${TMP_DIR}/srv.crt" --silent \
    https://172.30.0.1:18080/calls | jq '.init_calls | length')"
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --delta
calls_after="$(nsenter --net="/run/netns/${NS_SRV}" -- \
    curl --cacert "${TMP_DIR}/srv.crt" --silent \
    https://172.30.0.1:18080/calls | jq '.init_calls | length')"
((calls_after > calls_before))

# 6. Verify ExecStop disconnect --system and WS_P2P_ENABLED=0 mode!
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" disconnect --system
! ip -n "${NS_CLI}" link show dev ws-inet 2>/dev/null
_assert_no_p2p_ns() {
    local _ns _rest
    while IFS=' ' read -r _ns _rest; do
        [[ "${_ns}" != "${GCM_P2P_NS}" ]] || return 1
    done < <(ip netns list)
}
_assert_no_p2p_ns

cfg_raw="$(<"${TMP_DIR}/cfg/config.env")"
printf '%s\n' "${cfg_raw/WS_P2P_ENABLED=1/WS_P2P_ENABLED=0}" \
    >"${TMP_DIR}/cfg/config.env"
: >"${TMP_DIR}/resolvectl.log"
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --init

grep -Fqx 'domain ws-inet ~. gcm.internal' "${TMP_DIR}/resolvectl.log"
grep -Fqx 'default-route ws-inet yes' "${TMP_DIR}/resolvectl.log"
_assert_no_p2p_ns
nsenter --net="/run/netns/${NS_CLI}" -- ip link show dev wg-p2p >/dev/null
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" disconnect --system

# 7. Verify WS_INET_ENABLED=0 (P2P-only) + Unbound DoT + MyIp + EPF port!
cat >"${TMP_DIR}/cfg/config.env" <<'EOF'
ALLOW_LAN_BYPASS=1
HANDSHAKE_STALE_SEC=10
HANDSHAKE_WAIT_SEC=10
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=0
WS_LOCATION=Primary
WS_P2P_ENABLED=1
WS_P2P_LOCATION=P2P
EOF
cat >"${TMP_DIR}/cfg/p2p.env" <<'EOF'
CONTROL_URL=https://172.30.0.1:18080
P2P_ASSIGNED_IP=198.19.240.2
P2P_DEVICE_ID=alpha
EOF
printf 'e2e-ctrl-secret\n' >"${TMP_DIR}/cfg/control.secret"
printf 'e2e-bearer-tok\n' >"${TMP_DIR}/cfg/p2p.token"
set_permissions 0600 "${TMP_DIR}/cfg/control.secret" "${TMP_DIR}/cfg/p2p.token"
cat >"${TMP_DIR}/peers_dns.json" <<JSON
{"schema_version":1,"revision":4,"p2p_port":41234,
 "dns":{"domain":"gcm.internal",
        "upstreams":["9.9.9.9@853#dns.quad9.net",
                     "2620:fe::fe@853#dns.quad9.net"]},
 "peers":[
  {"device_id":"beta","wg_p2p_pubkey":"${PEER_K1}",
   "assigned_ip":"198.19.240.3","endpoint_ip":null,"endpoint_port":null}
]}
JSON
copy_file "${TMP_DIR}/peers_dns.json" /run/gcm-sync/peers.json
: >"${TMP_DIR}/resolvectl.log"
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --init

! ip -n "${NS_CLI}" link show dev ws-inet 2>/dev/null
nsenter --net="/run/netns/${NS_CLI}" -- ip link show dev wg-p2p >/dev/null
grep -Fqx 'dns wg-p2p 127.0.53.1' "${TMP_DIR}/resolvectl.log"
grep -Fqx 'domain wg-p2p ~gcm.internal' "${TMP_DIR}/resolvectl.log"
grep -Fqx 'default-route wg-p2p no' "${TMP_DIR}/resolvectl.log"
! grep -Fq 'domain wg-p2p ~.' "${TMP_DIR}/resolvectl.log"
wg_lp="$(nsenter --net="/run/netns/${NS_CLI}" -- wg show wg-p2p listen-port)"
[[ "${wg_lp}" == "41234" ]]
ep_calls_j="$(nsenter --net="/run/netns/${NS_SRV}" -- \
    curl --cacert "${TMP_DIR}/srv.crt" --silent \
    https://172.30.0.1:18080/calls)"
jq --exit-status \
    '.ep_calls[-1] | .device_id == "alpha" and .ip == "198.51.100.77" and
     .port == 41234' <<<"${ep_calls_j}" >/dev/null
grep -Fq 'alpha.gcm.internal. 60 IN A 198.19.240.2' /run/gcm/unbound.conf
grep -Fq 'beta.gcm.internal. 60 IN A 198.19.240.3' /run/gcm/unbound.conf
grep -Fq 'forward-addr: 9.9.9.9@853#dns.quad9.net' /run/gcm/unbound.conf
! grep -Fq '2620:fe::fe' /run/gcm/unbound.conf
if command -v unbound-checkconf >/dev/null 2>&1; then
    unbound-checkconf /run/gcm/unbound.conf >/dev/null
fi

# Verify P2P-only tunnels.json + --delta MTU adaptation across WAN MTU swaps.
jq --exit-status \
    '.schema_version == 1 and .ws_inet == null and
     .ws_p2p.endpoint_ip == "172.30.11.2"' \
    "${TMP_DIR}/st/tunnels.json" >/dev/null
ip -n "${NS_CLI}" link set veth_cli1 mtu 1380
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --delta
wsp2p_mtu_low="$(ip -n "${GCM_P2P_NS}" link show dev ws-p2p)"
[[ "${wsp2p_mtu_low}" =~ mtu[[:space:]]+1300[[:space:]] ]]
wgp2p_mtu_low="$(
    nsenter --net="/run/netns/${NS_CLI}" -- ip link show dev wg-p2p
)"
[[ "${wgp2p_mtu_low}" =~ mtu[[:space:]]+1220[[:space:]] ]]
ip -n "${NS_CLI}" link set veth_cli1 mtu 1450
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --delta
wsp2p_mtu_hi="$(ip -n "${GCM_P2P_NS}" link show dev ws-p2p)"
[[ "${wsp2p_mtu_hi}" =~ mtu[[:space:]]+1370[[:space:]] ]]
wgp2p_mtu_hi="$(
    nsenter --net="/run/netns/${NS_CLI}" -- ip link show dev wg-p2p
)"
[[ "${wgp2p_mtu_hi}" =~ mtu[[:space:]]+1290[[:space:]] ]]

# Verify gcm connect enables+starts and gcm disconnect disables+stops.
: >"${TMP_DIR}/systemctl.log"
"${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" connect
grep -Fqx 'enable --now gcm-tunnel.service' "${TMP_DIR}/systemctl.log"
: >"${TMP_DIR}/systemctl.log"
"${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" disconnect
grep -Fqx 'disable --now gcm-tunnel.service' "${TMP_DIR}/systemctl.log"

nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" disconnect --system

# 8. Verify direct-WAN P2P mode (0/0 + P2P_DIRECT_WAN=1) & --local-only unreg.
cat >"${TMP_DIR}/cfg/config.env" <<'EOF'
ALLOW_LAN_BYPASS=1
HANDSHAKE_STALE_SEC=10
HANDSHAKE_WAIT_SEC=10
P2P_DIRECT_WAN=1
P2P_SUBNET=198.19.240.0/24
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
EOF
rm -f "${TMP_DIR}/st/p2p_port" "${TMP_DIR}/st/p2p_endpoint"
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" reconcile --init
! ip -n "${NS_CLI}" link show dev ws-inet 2>/dev/null
_assert_no_p2p_ns
nsenter --net="/run/netns/${NS_CLI}" -- ip link show dev wg-p2p >/dev/null
[[ -s "${TMP_DIR}/st/p2p_port" ]]
d_lp="$(nsenter --net="/run/netns/${NS_CLI}" -- wg show wg-p2p listen-port)"
[[ "${d_lp}" == "$(<"${TMP_DIR}/st/p2p_port")" ]]
jq --exit-status '.p2p_mode == "direct_wan" and .ws_inet == null and
    .ws_p2p == null' "${TMP_DIR}/st/tunnels.json" >/dev/null
ep_direct_j="$(nsenter --net="/run/netns/${NS_SRV}" -- \
    curl --cacert "${TMP_DIR}/srv.crt" --silent \
    https://172.30.0.1:18080/calls)"
jq --exit-status --argjson lp "${d_lp}" \
    '.ep_calls[-1] | .mode == "direct" and .ip == "203.0.113.88" and
     .port == $lp' <<<"${ep_direct_j}" >/dev/null
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" p2p unregister --local-only
! ip -n "${NS_CLI}" link show dev wg-p2p 2>/dev/null
[[ ! -e "${TMP_DIR}/cfg/p2p.env" && ! -e "${TMP_DIR}/st/p2p_port" ]]

# 9. Verify gcm app logout refuses active app and succeeds after removal.
mkdir -p "${TMP_DIR}/cfg/apps.d/demo" /run/gcm/apps
printf '%s\n%s\n%s\n' \
    'SESSION_AUTH_HASH=e2e-app-sess' 'DEVICE_ID_INET=app-1' 'WS_IS_PREMIUM=0' \
    >"${TMP_DIR}/cfg/apps.d/demo/auth.env"
printf '{"name":"demo","ns":"ns_app_demo"}\n' >/run/gcm/apps/demo.json
if nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" app logout demo 2>/dev/null; then
    die "Expected gcm app logout to refuse active app"
fi
rm -f /run/gcm/apps/demo.json
nsenter --net="/run/netns/${NS_CLI}" -- \
    "${REPO_ROOT}/bin/gcm" --config-dir "${TMP_DIR}/cfg" \
    --state-dir "${TMP_DIR}/st" app logout demo
[[ ! -e "${TMP_DIR}/cfg/apps.d/demo/auth.env" ]]

printf 'All test_client_e2e_netns.sh tests passed.\n'
