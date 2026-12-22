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

mock_port=""
# shellcheck disable=SC2034
test_start_mock_server mock_port mock_pid "${port_file}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    --boot-sec "${boot_sec}" \
    --ctrl-sec "${ctrl_sec}" \
    --log-file "${log_file}" \
    --mode p2p_ctrl \
    --peer-b-pub "${peer_b_pub}" \
    --port-file "${port_file}"
MOCK_URL="http://127.0.0.1:${mock_port}"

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

    # Also verify 200-peer SSE event framing avoids per-byte read(2) syscalls.
    sse_st_dir="${tmp_dir}/sse_strace"
    create_directory "${sse_st_dir}/st" "${sse_st_dir}/rn"
    sse_st_hdr="${sse_st_dir}/sse.hdr"
    sse_st_in="${sse_st_dir}/sse_200.txt"
    sse_st_log="${sse_st_dir}/strace.txt"
    printf 'HTTP/1.1 200 OK\r\nX-Request-Id: req-sse-st\r\n\r\n' \
        >"${sse_st_hdr}"
    printf 'id: 42\nevent: snapshot\ndata: %s\n\n' "${bench_snap}" \
        >"${sse_st_in}"
    sse_fold_bin="fold"
    if command -v gnufold >/dev/null 2>&1; then
        sse_fold_bin="gnufold"
    fi
    sse_stdbuf_bin="stdbuf"
    if command -v gnustdbuf >/dev/null 2>&1; then
        sse_stdbuf_bin="gnustdbuf"
    fi
    if ! strace -f -e trace=read -c -o "${sse_st_log}" \
        bash -c '
            set -euo pipefail
            source "$1"
            hdr="$2"; work="$3"; sse_in="$4"; pub="$5"
            stdbuf_bin="$6"; fold_bin="$7"
            fifo="${work}/sse.fifo"
            mkfifo --mode=0600 "${fifo}"
            (
                LC_ALL=C "${stdbuf_bin}" -oL "${fold_bin}" -b -w 262161 \
                    <"${sse_in}" |
                    LC_ALL=C awk \
                        -v hdr_file="${hdr}" \
                        -v tmp_dir="${work}" \
                        -v max_bytes=262144 \
                        -v max_line=262160 \
                        "${_P2P_AWK_SSE_FRAME}" >"${fifo}"
            ) &
            pid="$!"
            last_rev=0; delay_sec=2; err_body=""
            exec {fd}<"${fifo}"
            _p2p_sync_consume_stream "${fd}" "${hdr}" "req-sse-st" \
                "${pid}" "${pub}" "198.18.0.0/15" "${work}/st" \
                "${work}/rn" 262144 "${work}" last_rev delay_sec err_body
            exec {fd}<&-
            wait "${pid}" 2>/dev/null || true
            [[ "${last_rev}" == "42" ]]
        ' _ "${REPO_ROOT}/lib/p2p_sync.sh" "${sse_st_hdr}" "${sse_st_dir}" \
        "${sse_st_in}" "${peer_b_pub}" \
        "${sse_stdbuf_bin}" "${sse_fold_bin}"; then
        sse_st_out="$(cat "${sse_st_log}" 2>/dev/null || true)"
        die "strace SSE event framing failed: ${sse_st_out}"
    fi
    sse_reads="$(
        awk '$NF == "read" && $4 ~ /^[0-9]+$/ { print $4; exit }' \
            "${sse_st_log}"
    )"
    sse_reads="${sse_reads:-0}"
    ((sse_reads > 0 && sse_reads < 2000)) ||
        die "Too many read(2) syscalls in SSE framing: ${sse_reads}"
fi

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
