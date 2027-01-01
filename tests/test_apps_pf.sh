#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools flock jq openssl

tmp_dir="" stub_bin="" cfg_dir="" run_dir="" mock_state="" call_log=""
test_init_sandbox

apps_dir="${run_dir}/apps"
netns_run="${tmp_dir}/run-netns"
netns_etc="${tmp_dir}/etc-netns"
nft_root_batch="${tmp_dir}/nft_root.batch"
nft_ns_batch="${tmp_dir}/nft_ns.batch"

create_directory "${cfg_dir}/apps.d" "${apps_dir}" "${netns_run}" \
    "${netns_etc}"

export GCM_APPS_RUN_DIR="${apps_dir}"
export GCM_APPS_LOCK="${run_dir}/apps.lock"
export GCM_NETNS_RUN_DIR="${netns_run}"
export GCM_NETNS_ETC_DIR="${netns_etc}"
export MOCK_NFT_ROOT="${nft_root_batch}"
export MOCK_NFT_NS="${nft_ns_batch}"

stub_write ip <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'ip %s\n' "$*" >>"${MOCK_CALL_LOG}"
case "${1:-}" in
netns)
    if [[ "${2:-}" == "add" ]]; then
        : >"${GCM_NETNS_RUN_DIR}/${3}"
    elif [[ "${2:-}" == "del" ]]; then
        rm -f "${GCM_NETNS_RUN_DIR}/${3}" "${MOCK_STATE_DIR}/ws_pf_${3}"
    fi
    exit 0
    ;;
link)
    if [[ "${2:-}" == "add" && "${3:-}" == vp_* ]]; then
        : >"${MOCK_STATE_DIR}/link_${3}"
        exit 0
    elif [[ "${2:-}" == "del" && "${3:-}" == vp_* ]]; then
        rm -f "${MOCK_STATE_DIR}/link_${3}"
        exit 0
    elif [[ "${2:-}" == "set" && "${4:-}" == "netns" &&
        "${6:-}" == "name" && "${7:-}" == "ws-pf" ]]; then
        : >"${MOCK_STATE_DIR}/ws_pf_${5}"
        exit 0
    elif [[ "${2:-}" == "show" && "${3:-}" == "dev" ]]; then
        if [[ "${4:-}" == "wg-p2p" && -f "${MOCK_STATE_DIR}/has_wg_p2p" ]]; then
            printf '5: wg-p2p: <POINTOPOINT,UP> mtu 1340\n'
            exit 0
        fi
        exit 1
    fi
    ;;
esac
exit 0
EOF

stub_nft apps

stub_write nsenter <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
net_arg="${1:-}"
ns_path="${net_arg#--net=}"
shift
[[ "${1:-}" == "--" ]] && shift
cmd="${1:-}"
shift || true
printf 'nsenter %s %s %s\n' "${ns_path}" "${cmd}" "$*" >>"${MOCK_CALL_LOG}"
case "${cmd}" in
true)
    [[ -e "${ns_path}" ]]
    exit $?
    ;;
nft)
    if [[ "${1:-}" == "-f" && "${2:-}" == "-" ]]; then
        cat >"${MOCK_NFT_NS}"
    fi
    exit 0
    ;;
ip)
    ns_name="${ns_path##*/}"
    if [[ "${1:-}" == "link" && "${2:-}" == "del" &&
        "${3:-}" == "ws-pf" ]]; then
        rm -f "${MOCK_STATE_DIR}/ws_pf_${ns_name}"
        exit 0
    elif [[ "${1:-}" == "-j" && "${2:-}" == "-d" &&
        "${3:-}" == "link" ]]; then
        if [[ -f "${MOCK_STATE_DIR}/ws_pf_${ns_name}" ]]; then
            printf '[{"ifname":"ws-pf","mtu":1360,'
            printf '"linkinfo":{"info_kind":"wireguard"}}]\n'
            exit 0
        fi
        exit 1
    fi
    exit 0
    ;;
wg)
    if [[ "${1:-}" == "show" && "${3:-}" == "latest-handshakes" ]]; then
        now_s="$(date +%s)"
        printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\t%s\n' \
            "$((now_s - 42))"
    fi
    exit 0
    ;;
esac
exit 0
EOF

stub_noop_log sysctl wg curl
export PATH="${stub_bin}:${PATH}"

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/windscribe_api.sh
source "${REPO_ROOT}/lib/windscribe_api.sh"
# shellcheck source=../lib/netns_wg.sh
source "${REPO_ROOT}/lib/netns_wg.sh"

# Non-root override for unit tests
require_root() { return 0; }

# Base config and P2P identity
cat >"${cfg_dir}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
WS_PROTOCOL=wireguard
P2P_SUBNET=198.18.0.0/16
HANDSHAKE_WAIT_SEC=1
EOF

cat >"${cfg_dir}/p2p.env" <<'EOF'
P2P_DEVICE_ID=host-a
P2P_ASSIGNED_IP=198.18.0.10
EOF

# === Test 1: app_apply_ns_nft ===
# shellcheck disable=SC2034
P2P_SUBNET="198.18.0.0/16"
_reset_log
app_apply_ns_nft "ns_app_web" 1 "169.254.240.5" "8080,8443" "100.64.0.2"
ns_nft_body="$(<"${nft_ns_batch}")"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "nsenter ${netns_run}/ns_app_web nft -f -" \
    "apply_ns_nft invokes nsenter with GCM_NETNS_RUN_DIR"
_assert_contains "${ns_nft_body}" "add table inet gcm_app" \
    "apply_ns_nft adds gcm_app table"
_assert_contains "${ns_nft_body}" \
    'iifname != "ws-pf" ip daddr 100.64.0.2' \
    "apply_ns_nft includes wg_raw_pre spoofing guard"
_assert_contains "${ns_nft_body}" \
    'iifname "vp-host" ip saddr 198.18.0.0/16 counter accept' \
    "apply_ns_nft allows p2p ingress when allow_p2p=1"
_assert_contains "${ns_nft_body}" \
    'ip saddr 169.254.240.5 tcp dport { 8080,8443 } counter accept' \
    "apply_ns_nft allows local ports"

app_apply_ns_nft "ns_app_web" 0 "169.254.240.5" "" "100.64.0.2"
ns_nft_body="$(<"${nft_ns_batch}")"
_assert_not_contains "${ns_nft_body}" "ip saddr 198.18.0.0/16" \
    "apply_ns_nft omits p2p rule when allow_p2p=0"
_assert_not_contains "${ns_nft_body}" "tcp dport" \
    "apply_ns_nft omits port rule when ports_csv empty"

# === Test 2: app_sync_root_nft ===
# Empty apps dir deletes existing table and clears fingerprint
: >"${mock_state}/nft_apps_table"
gcm_fp_write "apps_nft" "old-fp"
_reset_log
app_sync_root_nft "${cfg_dir}"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "nft delete inet gcm_apps" \
    "sync_root_nft deletes table when no apps active"
if [[ -e "$(gcm_fp_path "apps_nft")" ]]; then
    printf 'FAIL: sync_root_nft did not clear apps_nft fp\n' >&2
    exit 1
fi

# Active app renders forward, nat_pre, nat_out, nat_post rules
cat >"${apps_dir}/web.json" <<'EOF'
{
  "name": "web",
  "ns": "ns_app_web",
  "vp_if": "vp_1",
  "app_ip": "169.254.240.6",
  "allow_p2p": "1",
  "ports": "8080"
}
EOF
_reset_log
app_sync_root_nft "${cfg_dir}"
root_nft_body="$(<"${nft_root_batch}")"
_assert_contains "${root_nft_body}" \
    'iifname "vp_1" oifname "wg-p2p" ip saddr 169.254.240.6' \
    "sync_root_nft adds p2p forward rule"
_assert_contains "${root_nft_body}" 'snat ip to 198.18.0.10' \
    "sync_root_nft adds p2p snat rule"
_assert_contains "${root_nft_body}" \
    'ip daddr 127.0.0.1 tcp dport 8080 dnat ip to 169.254.240.6:8080' \
    "sync_root_nft adds localhost dnat rule"
_assert_contains "${root_nft_body}" \
    'iifname "wg-p2p" ip daddr 198.18.0.10 tcp dport 8080' \
    "sync_root_nft adds p2p dnat rule"
_assert_contains "${root_nft_body}" \
    'oifname "vp_1" ip saddr != 198.18.0.0/16 ip daddr 169.254.240.6' \
    "sync_root_nft adds non-p2p masquerade rule"
_assert_contains "${root_nft_body}" "masquerade" \
    "sync_root_nft masquerade action"

# Second call with unchanged state skips nft -f -
_reset_log
app_sync_root_nft "${cfg_dir}"
_assert_not_contains "$(<"${call_log}")" "nft -f -" \
    "sync_root_nft skips flush when fingerprint matches"
rm -f "${apps_dir}/web.json"

# === Test 3: _app_logout_impl ===
logout_called=""
ws_logout_local_cleanup() {
    logout_called="$1|$2"
    printf -v "$3" '%s' "captured-tok"
}

# Blocks when .json exists
: >"${apps_dir}/box.json"
rc=0
(_app_logout_impl "box" 0) 2>/dev/null || rc=$?
_assert_eq 1 "${rc}" "logout_impl blocks when .json exists"
rm -f "${apps_dir}/box.json"

# Blocks when .pending exists
: >"${apps_dir}/box.pending"
rc=0
(_app_logout_impl "box" 0) 2>/dev/null || rc=$?
_assert_eq 1 "${rc}" "logout_impl blocks when .pending exists"
rm -f "${apps_dir}/box.pending"

# Blocks when live netns exists under GCM_NETNS_RUN_DIR
: >"${netns_run}/ns_app_box"
rc=0
(_app_logout_impl "box" 0) 2>/dev/null || rc=$?
_assert_eq 1 "${rc}" "logout_impl blocks when netns exists"
rm -f "${netns_run}/ns_app_box"

# Succeeds and invokes ws_logout_local_cleanup when inactive
captured_box_tok=""
_app_logout_impl "box" 1 captured_box_tok
_assert_eq "${cfg_dir}/apps.d/box|1" "${logout_called}" \
    "logout_impl calls ws_logout_local_cleanup when inactive"
_assert_eq "captured-tok" "${captured_box_tok}" \
    "logout_impl returns captured session token"

# === Test 4: app_up and app_down ===
app_dir="${cfg_dir}/apps.d/torrent"
create_directory "${app_dir}"
cat >"${cfg_dir}/apps.d/torrent.conf" <<'EOF'
APP_SLOT=2
APP_ALLOW_P2P=1
APP_LOCAL_PORTS=9091
WS_LOCATION=US
WS_PORT=443
EOF
cat >"${app_dir}/auth.env" <<'EOF'
SESSION_AUTH_HASH=dummy-session-hash
DEVICE_ID_INET=dev-torrent
EOF
printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' \
    >"${app_dir}/wg_inet.key"
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\n' \
    >"${app_dir}/wg_inet.pub"

ws_prefetch_tunnel_api() {
    local init_f="$5"
    cat >"${init_f}" <<'EOF'
{
  "data": {
    "config": {
      "DNS": "10.255.255.1,10.255.255.2",
      "PresharedKey": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=",
      "HashedCIDR": ["100.64.0.0/16"]
    }
  }
}
EOF
}

ws_select_node() {
    local node_f="$6"
    cat >"${node_f}" <<'EOF'
{
  "endpoint_ip": "198.51.100.20",
  "port": 443,
  "wg_pubkey": "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA="
}
EOF
}

derive_hashed_ip() { printf '100.64.1.2/32\n'; }
wg_compute_outer_mtu() { printf '1360\n'; }
apply_outer_wg_link() {
    printf 'apply_outer_wg_link %s\n' "$*" >>"${MOCK_CALL_LOG}"
}
MOCK_HS_FAIL=0
MOCK_REMOVE_JSON_ON_HS=0
wg_wait_handshake() {
    if ((MOCK_REMOVE_JSON_ON_HS == 1)); then
        with_flock "${GCM_APPS_LOCK}" force_remove "${apps_dir}/torrent.json"
    fi
    ((MOCK_HS_FAIL == 0))
}

# Dry-run path does not touch netns or state
_reset_log
GCM_DRY_RUN=1 app_up "torrent"
_assert_eq "" "$(<"${call_log}")" "app_up dry-run runs no commands"

# Full app_up lifecycle under temp GCM_NETNS_RUN_DIR / GCM_NETNS_ETC_DIR
: >"${mock_state}/has_wg_p2p"
_reset_log
app_up "torrent"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "ip netns add ns_app_torrent" \
    "app_up creates netns"
_assert_contains "${log_body}" \
    "ip link add vp_2 type veth peer name vp-host netns ns_app_torrent" \
    "app_up creates veth pair"
_assert_contains "${log_body}" \
    "sysctl -w net.ipv4.conf.vp_2.forwarding=1" \
    "app_up enables vp_2 forwarding"
_assert_contains "${log_body}" \
    "sysctl -w net.ipv4.conf.vp_2.route_localnet=1" \
    "app_up enables vp_2 route_localnet"
_assert_contains "${log_body}" \
    "sysctl -w net.ipv4.conf.wg-p2p.forwarding=1" \
    "app_up enables wg-p2p forwarding"
_assert_eq "nameserver 10.255.255.1" \
    "$(<"${netns_etc}/ns_app_torrent/resolv.conf")" \
    "app_up writes resolv.conf under GCM_NETNS_ETC_DIR"
_assert_eq "nameserver 10.255.255.1" \
    "$(<"${apps_dir}/torrent.resolv.conf")" \
    "app_up writes resolv.conf under GCM_APPS_RUN_DIR"
if [[ -e "${apps_dir}/torrent.pending" ]]; then
    printf 'FAIL: app_up left pending file after commit\n' >&2
    exit 1
fi
_assert_eq "ns_app_torrent" \
    "$(jq -r '.ns' "${apps_dir}/torrent.json")" \
    "app_up commits state json"

# === Test 5: _app_status ===
status_line="$(_app_status)"
_assert_eq "torrent" "$(jq -r '.name' <<<"${status_line}")" \
    "app_status emits app name"
_assert_eq "wireguard" "$(jq -r '.kind' <<<"${status_line}")" \
    "app_status enriches live link kind"
_assert_eq "1360" "$(jq -r '.mtu' <<<"${status_line}")" \
    "app_status enriches live mtu"
hs_age="$(jq -r '.latest_handshake_age_sec' <<<"${status_line}")"
if [[ ! "${hs_age}" =~ ^[0-9]+$ ]] || ((hs_age < 40 || hs_age > 60)); then
    printf 'FAIL [app_status hs_age]: got %q\n' "${hs_age}" >&2
    exit 1
fi

# === Test 6: app_down cleans up state, resolv.conf, etc/netns, and nft ===
_reset_log
app_down "torrent"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "ip link del vp_2" "app_down deletes veth"
_assert_contains "${log_body}" "ip netns del ns_app_torrent" \
    "app_down deletes netns"
_assert_contains "${log_body}" "nft delete inet gcm_apps" \
    "app_down syncs root nft and removes empty table"
if [[ -e "${apps_dir}/torrent.json" ||
    -e "${apps_dir}/torrent.resolv.conf" ||
    -e "${netns_etc}/ns_app_torrent" ]]; then
    printf 'FAIL: app_down left runtime or etc/netns artifacts\n' >&2
    exit 1
fi
_assert_eq "No active app namespaces." "$(_app_status)" \
    "app_status reports empty after app_down"

# === Test 7: app_up cleanup trap on handshake failure ===
MOCK_HS_FAIL=1
hs_err_f="${tmp_dir}/hs_err.txt"
rc=0
(
    gcm_init_traps
    app_up "torrent"
) 2>"${hs_err_f}" &
wait "$!" || rc=$?
_assert_eq 1 "${rc}" "app_up fails on handshake timeout"
hs_err_body="$(<"${hs_err_f}")"
_assert_contains "${hs_err_body}" \
    "Timed out after 1s waiting for ws-pf handshake for app 'torrent';" \
    "app_up handshake timeout includes wait duration and app name"
_assert_contains "${hs_err_body}" "HANDSHAKE_WAIT_SEC" \
    "app_up handshake timeout includes remediation guidance"
if [[ -e "${apps_dir}/torrent.pending" ||
    -e "${apps_dir}/torrent.json" ||
    -e "${netns_etc}/ns_app_torrent" ]]; then
    printf 'FAIL: app_up cleanup trap left artifacts behind\n' >&2
    exit 1
fi

# === Test 7b: app_restart_batch failure preserves active app state ===
MOCK_HS_FAIL=0
MOCK_REMOVE_JSON_ON_HS=0
app_up "torrent"
if [[ ! -e "${apps_dir}/torrent.json" ||
    ! -e "${mock_state}/link_vp_2" ||
    ! -e "${mock_state}/ws_pf_ns_app_torrent" ]]; then
    printf 'FAIL: restart_fail setup missing app state or links\n' >&2
    exit 1
fi

MOCK_HS_FAIL=1
_reset_log
app_restart_batch "torrent" 2>/dev/null
log_body="$(<"${call_log}")"
_assert_not_contains "${log_body}" "ip netns del ns_app_torrent" \
    "restart_fail preserves ns_app_torrent"
_assert_contains "${log_body}" \
    "nsenter ${netns_run}/ns_app_torrent ip link del ws-pf" \
    "restart_fail removes unverified ws-pf"
if [[ ! -e "${apps_dir}/torrent.json" ||
    ! -e "${netns_run}/ns_app_torrent" ||
    ! -e "${mock_state}/link_vp_2" ]]; then
    printf 'FAIL: restart_fail removed active app state or veth\n' >&2
    exit 1
fi
if [[ -e "${apps_dir}/torrent.pending" ||
    -e "${mock_state}/ws_pf_ns_app_torrent" ]]; then
    printf 'FAIL: restart_fail left pending marker or ws-pf behind\n' >&2
    exit 1
fi

queued_restarts=()
app_reconcile_active queued_restarts
_assert_eq "torrent" "${queued_restarts[*]:-}" \
    "reconcile_active queues torrent after failed restart"

# === Test 7c: concurrent app down mid-restart tears down and syncs nft ===
MOCK_HS_FAIL=1
MOCK_REMOVE_JSON_ON_HS=1
_reset_log
app_restart_batch "torrent" 2>/dev/null
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "ip link del vp_2" \
    "concurrent app down cleanup deletes vp_2"
_assert_contains "${log_body}" "ip netns del ns_app_torrent" \
    "concurrent app down cleanup deletes ns_app_torrent"
_assert_contains "${log_body}" "nft delete inet gcm_apps" \
    "concurrent app down cleanup syncs root nft"
if [[ -e "${apps_dir}/torrent.pending" ||
    -e "${apps_dir}/torrent.json" ||
    -e "${apps_dir}/torrent.resolv.conf" ||
    -e "${netns_run}/ns_app_torrent" ||
    -e "${netns_etc}/ns_app_torrent" ||
    -e "${mock_state}/link_vp_2" ||
    -e "${mock_state}/nft_apps_table" ]]; then
    printf 'FAIL: concurrent app down cleanup left artifacts behind\n' >&2
    exit 1
fi
MOCK_HS_FAIL=0
MOCK_REMOVE_JSON_ON_HS=0

# === Test 8: gcm app up/down/login/status help flags ===
expected_login_usage='Usage: gcm app login <name>'
expected_login_usage+=' [-f|--force-init] [-u|--username <user>]'
for help_flag in --help -h help; do
    up_help="$(
        "${REPO_ROOT}/bin/gcm" app up "${help_flag}"
    )"
    _assert_eq "Usage: gcm app up <name>" "${up_help}" \
        "gcm app up ${help_flag} prints usage"
    down_help="$(
        "${REPO_ROOT}/bin/gcm" app down "${help_flag}"
    )"
    _assert_eq "Usage: gcm app down <name>" "${down_help}" \
        "gcm app down ${help_flag} prints usage"
    login_help="$(
        "${REPO_ROOT}/bin/gcm" app login "${help_flag}"
    )"
    _assert_eq "${expected_login_usage}" "${login_help}" \
        "gcm app login ${help_flag} prints usage"
    status_help="$(
        "${REPO_ROOT}/bin/gcm" app status "${help_flag}"
    )"
    _assert_eq "Usage: gcm app status" "${status_help}" \
        "gcm app status ${help_flag} prints usage"
done

rc=0
status_extra_err="$("${REPO_ROOT}/bin/gcm" app status extra 2>&1)" || rc=$?
_assert_eq 1 "${rc}" "gcm app status rejects extra args"
_assert_contains "${status_extra_err}" "Usage: gcm app status" \
    "gcm app status extra arg prints usage"

rc=0
login_missing_err="$("${REPO_ROOT}/bin/gcm" app login 2>&1)" || rc=$?
_assert_eq 1 "${rc}" "gcm app login rejects missing name"
_assert_contains "${login_missing_err}" "${expected_login_usage}" \
    "gcm app login missing name prints usage"

rc=0
bad_name_err="$("${REPO_ROOT}/bin/gcm" app login "-bad" 2>&1)" || rc=$?
_assert_eq 1 "${rc}" "gcm app login rejects leading-hyphen name"
_assert_contains "${bad_name_err}" "starting and ending with [a-z0-9]." \
    "gcm app login invalid name mentions start/end [a-z0-9]"

# === Test 9: app_load_run_records batch + corrupted-file fallback ===
lr_dir="${tmp_dir}/load-records"
create_directory "${lr_dir}"
printf '{"name":"alpha","ns":"ns_app_alpha"}\n' >"${lr_dir}/a.json"
printf '{broken-json\n' >"${lr_dir}/b.json"
printf '{"name":"gamma","ns":"ns_app_gamma"}\n' >"${lr_dir}/c.json"
declare -a lr_out=()
app_load_run_records lr_out '[(.name // ""), (.ns // "")] | join("|")' \
    "${lr_dir}/a.json" "${lr_dir}/c.json"
_assert_eq "2" "${#lr_out[@]}" "load_run_records batch count"
_assert_eq "alpha|ns_app_alpha" "${lr_out[0]}" "load_run_records batch[0]"
_assert_eq "gamma|ns_app_gamma" "${lr_out[1]}" "load_run_records batch[1]"

app_load_run_records lr_out '[(.name // ""), (.ns // "")] | join("|")' \
    "${lr_dir}/a.json" "${lr_dir}/b.json" "${lr_dir}/c.json"
_assert_eq "2" "${#lr_out[@]}" "load_run_records fallback skips corrupt file"
_assert_eq "alpha|ns_app_alpha" "${lr_out[0]}" "load_run_records fallback[0]"
_assert_eq "gamma|ns_app_gamma" "${lr_out[1]}" "load_run_records fallback[1]"

# === Test 10: _app_teardown_ns removes links, netns, and runtime files ===
create_directory "${netns_etc}/ns_app_td"
: >"${netns_run}/ns_app_td"
: >"${apps_dir}/td.json"
: >"${apps_dir}/td.pending"
: >"${apps_dir}/td.resolv.conf"
_reset_log
_app_teardown_ns "td" "ns_app_td" "vp_7" "app_tmp_7" "${apps_dir}/td.pending"
td_log="$(<"${call_log}")"
_assert_contains "${td_log}" "ip link del app_tmp_7" \
    "teardown_ns deletes app_tmp link"
_assert_contains "${td_log}" "ip link del vp_7" \
    "teardown_ns deletes vp link"
_assert_contains "${td_log}" "ip netns del ns_app_td" \
    "teardown_ns deletes netns"
if [[ -e "${apps_dir}/td.json" || -e "${apps_dir}/td.pending" ||
    -e "${apps_dir}/td.resolv.conf" || -e "${netns_etc}/ns_app_td" ]]; then
    printf 'FAIL: _app_teardown_ns left artifacts behind\n' >&2
    exit 1
fi

# === Test 11: _app_status uses jq JSON escaping without _app_json_escape ===
if declare -F _app_json_escape >/dev/null 2>&1; then
    printf 'FAIL: _app_json_escape should be removed\n' >&2
    exit 1
fi
printf '{"name":"esc","ns":"ns_app_esc"}\n' >"${apps_dir}/esc.json"
esc_status="$(
    wg_link_kind_mtu() {
        printf -v "$3" '%s' $'amnezia"wg\\\t1'
        printf -v "$4" '%s' "1350"
    }
    wg_latest_handshakes() { return 0; }
    _app_status
)"
_assert_eq $'amnezia"wg\\\t1' "$(jq -r '.kind' <<<"${esc_status}")" \
    "app_status escapes special chars via jq"
_assert_eq "1350" "$(jq -r '.mtu' <<<"${esc_status}")" \
    "app_status sets numeric mtu"
_assert_eq "null" "$(jq -r '.latest_handshake_age_sec' <<<"${esc_status}")" \
    "app_status sets null handshake age when absent"
rm -f "${apps_dir}/esc.json"

# === Test 12: apps_nft.sh isolation & app_list_state_files ===
bash "${REPO_ROOT}/tests/helpers/check_module_isolation.sh" \
    apps_nft "${REPO_ROOT}"

printf '{"name":"z"}\n' >"${apps_dir}/z.json"
printf '{"name":"a"}\n' >"${apps_dir}/a.json"
listed_files=()
app_list_state_files listed_files
_assert_eq "2" "${#listed_files[@]}" "list_state_files count"
_assert_eq "${apps_dir}/a.json" "${listed_files[0]}" "list_state_files[0]"
_assert_eq "${apps_dir}/z.json" "${listed_files[1]}" "list_state_files[1]"
rm -f "${apps_dir}/a.json" "${apps_dir}/z.json"

declare -F _app_restart_check_state >/dev/null ||
    die "_app_restart_check_state must be a top-level function"
declare -F _app_restart_reap_one >/dev/null ||
    die "_app_restart_reap_one must be a top-level function"

# === Test 13: same-name .pending collision check ===
printf '{"name":"torrent","vp_if":"vp_2","ports":"9091","token":"tok-1"}\n' \
    >"${apps_dir}/torrent.pending"
pend_err="${tmp_dir}/pend_col.err"
rc=0
(app_check_unique_slot "${cfg_dir}" "torrent" 2 "9091") \
    2>"${pend_err}" || rc=$?
_assert_eq 1 "${rc}" "same-name .pending rejected without owner token"
_assert_contains "$(<"${pend_err}")" \
    "App 'torrent' start already pending in ${apps_dir}/torrent.pending" \
    "same-name .pending error message"
rc=0
(app_check_unique_slot "${cfg_dir}" "torrent" 2 "9091" "tok-other") \
    2>"${pend_err}" || rc=$?
_assert_eq 1 "${rc}" "same-name .pending rejected with mismatched token"
app_check_unique_slot "${cfg_dir}" "torrent" 2 "9091" "tok-1"
rm -f "${apps_dir}/torrent.pending"

# === Test 14: concurrent app_up vs _app_restart_one serialization ===
MOCK_HS_FAIL=0
MOCK_REMOVE_JSON_ON_HS=0
app_up "torrent"
if [[ ! -e "${apps_dir}/torrent.json" ||
    ! -e "${netns_run}/ns_app_torrent" ||
    ! -e "${mock_state}/link_vp_2" ||
    ! -e "${mock_state}/ws_pf_ns_app_torrent" ]]; then
    printf 'FAIL: test 14 setup missing live torrent state\n' >&2
    exit 1
fi

net_active_flag="${tmp_dir}/net_active"
net_overlap_flag="${tmp_dir}/net_overlap"
restart_entered="${tmp_dir}/restart_entered"
restart_release="${tmp_dir}/restart_release"
rm -f "${net_active_flag}" "${net_overlap_flag}" \
    "${restart_entered}" "${restart_release}"

_orig_cfg_net="$(declare -f _app_up_configure_net)"
eval "_real_${_orig_cfg_net}"
_app_up_configure_net() {
    if ! (set -o noclobber && : >"${net_active_flag}") 2>/dev/null; then
        : >"${net_overlap_flag}"
    fi
    local _rc=0
    _real__app_up_configure_net "$@" || _rc=$?
    rm -f "${net_active_flag}"
    return "${_rc}"
}

(
    gcm_init_traps
    wg_wait_handshake() {
        : >"${restart_entered}"
        for ((_i = 0; _i < 100; _i++)); do
            [[ -e "${restart_release}" ]] && break
            sleep 0.05
        done
        return 0
    }
    _app_restart_one "torrent"
) >/dev/null 2>&1 &
p_restart="$!"

for ((_i = 0; _i < 100; _i++)); do
    [[ -e "${restart_entered}" ]] && break
    sleep 0.05
done
[[ -e "${restart_entered}" ]] ||
    die "_app_restart_one did not enter wg_wait_handshake"

if flock --nonblock "${apps_dir}/torrent.lock" true; then
    die "Expected torrent.lock to be held during _app_restart_one"
fi

# Launch concurrent failing app_up while _app_restart_one holds torrent.lock.
(
    gcm_init_traps
    ws_provision_fetch_tunnel() {
        die "simulated api failure"
    }
    app_up "torrent"
) >/dev/null 2>&1 &
p_up_fail="$!"

sleep 0.15
if ! kill -0 "${p_up_fail}" 2>/dev/null; then
    die "Expected app_up to block on torrent.lock while restart is active"
fi

: >"${restart_release}"
wait "${p_restart}"
rc_up=0
wait "${p_up_fail}" || rc_up=$?
_assert_eq 1 "${rc_up}" "failing app_up exits non-zero after restart finishes"
if [[ -e "${net_overlap_flag}" ]]; then
    die "Concurrent workers entered _app_up_configure_net simultaneously"
fi
if [[ ! -e "${apps_dir}/torrent.json" ||
    ! -e "${netns_run}/ns_app_torrent" ||
    ! -e "${mock_state}/link_vp_2" ||
    ! -e "${mock_state}/ws_pf_ns_app_torrent" ]]; then
    die "Failing app_up damaged healthy live namespace after restart"
fi
if [[ -e "${apps_dir}/torrent.pending" ]]; then
    die "Unexpected torrent.pending left after serialized restart/up"
fi

# Reverse direction: _app_restart_one skips cleanly while app_up holds lock.
up_entered="${tmp_dir}/up_entered"
up_release="${tmp_dir}/up_release"
skip_log="${tmp_dir}/restart_skip.log"
rm -f "${up_entered}" "${up_release}" "${skip_log}"
(
    gcm_init_traps
    wg_wait_handshake() {
        : >"${up_entered}"
        for ((_i = 0; _i < 100; _i++)); do
            [[ -e "${up_release}" ]] && break
            sleep 0.05
        done
        return 0
    }
    app_up "torrent"
) >/dev/null 2>&1 &
p_up_hold="$!"

for ((_i = 0; _i < 100; _i++)); do
    [[ -e "${up_entered}" ]] && break
    sleep 0.05
done
[[ -e "${up_entered}" ]] || die "app_up did not enter wg_wait_handshake"

_app_restart_one "torrent" >"${skip_log}" 2>&1
_assert_contains "$(<"${skip_log}")" \
    "App 'torrent' startup or restart already in progress; skipping." \
    "_app_restart_one skips cleanly when app_up holds per-app lock"

: >"${up_release}"
wait "${p_up_hold}"
if [[ -e "${net_overlap_flag}" ]]; then
    die "Concurrent _app_restart_one overlapped _app_up_configure_net"
fi

# Mismatched-token _app_up_cleanup must leave live namespace/state intact.
(
    # shellcheck disable=SC2034
    declare -gA _GCM_APP_UP_CTX=(
        [cfg_dir]="${cfg_dir}"
        [committed]=0
        [name]="torrent"
        [ns]="ns_app_torrent"
        [pending]="${apps_dir}/torrent.pending"
        [restart]=0
        [slot]="2"
        [token]="stale-tok"
    )
    _app_up_cleanup
)
if [[ ! -e "${apps_dir}/torrent.json" ||
    ! -e "${netns_run}/ns_app_torrent" ||
    ! -e "${mock_state}/link_vp_2" ||
    ! -e "${mock_state}/ws_pf_ns_app_torrent" ]]; then
    die "Mismatched-token _app_up_cleanup deleted live namespace or state"
fi

# Restore original _app_up_configure_net and stop torrent cleanly.
eval "${_orig_cfg_net}"
app_down "torrent"

# === Test 15: gcm app down during initial app_up (is_restart=0) ===
init_entered="${tmp_dir}/init_entered"
init_release="${tmp_dir}/init_release"
init_out="${tmp_dir}/init_up.out"
rm -f "${init_entered}" "${init_release}" "${init_out}"

(
    gcm_init_traps
    wg_wait_handshake() {
        : >"${init_entered}"
        for ((_i = 0; _i < 100; _i++)); do
            [[ -e "${init_release}" ]] && break
            sleep 0.05
        done
        return 0
    }
    app_up "torrent"
) >"${init_out}" 2>&1 &
p_init_up="$!"

for ((_i = 0; _i < 100; _i++)); do
    [[ -e "${init_entered}" ]] && break
    sleep 0.05
done
[[ -e "${init_entered}" ]] || die "initial app_up did not enter handshake"

if [[ ! -r "${apps_dir}/torrent.pending" ]]; then
    die "Expected torrent.pending during initial app_up"
fi
_assert_eq "vp_2" "$(jq -r '.vp_if' "${apps_dir}/torrent.pending")" \
    "torrent.pending records vp_if"
if [[ -z "$(jq -r '.token // empty' "${apps_dir}/torrent.pending")" ]]; then
    die "Expected non-empty invocation token in torrent.pending"
fi
if [[ -e "${apps_dir}/torrent.json" ]]; then
    die "torrent.json should not exist before commit"
fi

# Run gcm app down while initial app_up is blocked in handshake.
_reset_log
gcm_cmd_app down torrent >/dev/null
down_log="$(<"${call_log}")"
_assert_contains "${down_log}" "ip link del app_tmp_2" \
    "pre-commit app down deletes app_tmp_2 from .pending vp_if"
_assert_contains "${down_log}" "ip link del vp_2" \
    "pre-commit app down deletes vp_2 from .pending vp_if"
_assert_contains "${down_log}" "ip netns del ns_app_torrent" \
    "pre-commit app down deletes ns_app_torrent"
if [[ -e "${apps_dir}/torrent.pending" ||
    -e "${apps_dir}/torrent.json" ||
    -e "${netns_run}/ns_app_torrent" ||
    -e "${mock_state}/link_vp_2" ]]; then
    die "pre-commit app down left pending, json, netns, or vp_2 behind"
fi

# Release handshake and verify in-flight app_up aborts commit cleanly.
: >"${init_release}"
wait "${p_init_up}"
_assert_contains "$(<"${init_out}")" \
    "App 'torrent' stopped during startup; cleaned up." \
    "in-flight initial app_up logs startup abort after app down"
if [[ -e "${apps_dir}/torrent.json" ||
    -e "${apps_dir}/torrent.pending" ||
    -e "${netns_run}/ns_app_torrent" ||
    -e "${mock_state}/link_vp_2" ]]; then
    die "in-flight initial app_up revived app or left artifacts after down"
fi

# === Test 16: concurrent app_logout (default and -p) vs app_up ===
# test_init_sandbox sources lib/cli.sh in a function; re-declare global maps.
# shellcheck disable=SC2034
declare -gA _cli_opt_map=() _cli_short_map=() _cli_long_map=() _cli_desc_map=()
# shellcheck disable=SC2034
declare -gA _cli_req_map=() _cli_def_map=() _cli_flag_map=()
torrent_dir="${cfg_dir}/apps.d/torrent"
saved_auth="$(<"${torrent_dir}/auth.env")"
saved_key="$(<"${torrent_dir}/wg_inet.key")"
saved_pub="$(<"${torrent_dir}/wg_inet.pub")"

for lo_mode in "default" "purge"; do
    fetch_entered="${tmp_dir}/fetch_entered_${lo_mode}"
    fetch_release="${tmp_dir}/fetch_release_${lo_mode}"
    lo_err="${tmp_dir}/lo_race_${lo_mode}.err"
    rm -f "${fetch_entered}" "${fetch_release}" "${lo_err}"
    printf '%s\n' "${saved_auth}" >"${torrent_dir}/auth.env"
    printf '%s\n' "${saved_key}" >"${torrent_dir}/wg_inet.key"
    printf '%s\n' "${saved_pub}" >"${torrent_dir}/wg_inet.pub"

    (
        gcm_init_traps
        _orig_fetch="$(declare -f ws_provision_fetch_tunnel)"
        eval "_real_${_orig_fetch}"
        ws_provision_fetch_tunnel() {
            : >"${fetch_entered}"
            for ((_i = 0; _i < 100; _i++)); do
                [[ -e "${fetch_release}" ]] && break
                sleep 0.05
            done
            _real_ws_provision_fetch_tunnel "$@"
        }
        app_up "torrent"
    ) >/dev/null 2>&1 &
    p_up_race="$!"

    for ((_i = 0; _i < 100; _i++)); do
        [[ -e "${fetch_entered}" ]] && break
        sleep 0.05
    done
    [[ -e "${fetch_entered}" ]] ||
        die "app_up did not enter ws_provision_fetch_tunnel (${lo_mode})"

    (
        gcm_init_traps
        ws_logout_revoke_remote() { return 0; }
        if [[ "${lo_mode}" == "purge" ]]; then
            app_logout "torrent" -p
        else
            app_logout "torrent"
        fi
    ) >"${lo_err}" 2>&1 &
    p_lo_race="$!"

    sleep 0.15
    if ! kill -0 "${p_lo_race}" 2>/dev/null; then
        die "Expected app_logout (${lo_mode}) to block on torrent.lock"
    fi

    : >"${fetch_release}"
    wait "${p_up_race}"
    lo_rc=0
    wait "${p_lo_race}" || lo_rc=$?
    _assert_eq 1 "${lo_rc}" "app_logout (${lo_mode}) fails once app is active"
    _assert_contains "$(<"${lo_err}")" "App 'torrent' is still active;" \
        "app_logout (${lo_mode}) reports active app"
    [[ -r "${torrent_dir}/auth.env" && -r "${torrent_dir}/wg_inet.key" &&
        -r "${torrent_dir}/wg_inet.pub" && -r "${torrent_dir}/wg_inet.psk" ]] ||
        die "app_logout (${lo_mode}) removed credentials of active app"
    app_down "torrent"
done

# === Test 17: concurrent app_login commit serialized with app_up ===
login_fetch_in="${tmp_dir}/login_fetch_in"
login_fetch_go="${tmp_dir}/login_fetch_go"
login_staged="${tmp_dir}/login_staged"
rm -f "${login_fetch_in}" "${login_fetch_go}" "${login_staged}"
printf '%s\n' "${saved_auth}" >"${torrent_dir}/auth.env"
printf '%s\n' "${saved_key}" >"${torrent_dir}/wg_inet.key"
printf '%s\n' "${saved_pub}" >"${torrent_dir}/wg_inet.pub"

(
    gcm_init_traps
    _orig_fetch="$(declare -f ws_provision_fetch_tunnel)"
    eval "_real_${_orig_fetch}"
    ws_provision_fetch_tunnel() {
        : >"${login_fetch_in}"
        for ((_i = 0; _i < 100; _i++)); do
            [[ -e "${login_fetch_go}" ]] && break
            sleep 0.05
        done
        _real_ws_provision_fetch_tunnel "$@"
    }
    app_up "torrent"
) >/dev/null 2>&1 &
p_up_login="$!"

for ((_i = 0; _i < 100; _i++)); do
    [[ -e "${login_fetch_in}" ]] && break
    sleep 0.05
done
[[ -e "${login_fetch_in}" ]] ||
    die "app_up did not enter ws_provision_fetch_tunnel (login race)"

(
    gcm_init_traps
    _ws_session_login_loop() { return 0; }
    _ws_stage_login_artifacts() {
        local stg="$3"
        # shellcheck disable=SC2034
        WS_IS_PREMIUM=1
        create_directory "${stg}"
        printf 'NEW-LOGIN-PSK-VALUE=\n' >"${stg}/wg_inet.psk"
        cat >"${stg}/auth.env" <<'EOF'
SESSION_AUTH_HASH=1001:3:1700000000:new-login-hash
WS_IS_PREMIUM=1
DEVICE_ID_INET=11111111-2222-3333-4444-555555555555
EOF
        : >"${login_staged}"
    }
    GCM_FORCE_STDIN=1 app_login "torrent" -u alice <<<'secretpass'
) >/dev/null 2>&1 &
p_login_race="$!"

for ((_i = 0; _i < 100; _i++)); do
    [[ -e "${login_staged}" ]] && break
    sleep 0.05
done
[[ -e "${login_staged}" ]] || die "app_login did not reach commit stage"
sleep 0.15
if ! kill -0 "${p_login_race}" 2>/dev/null; then
    die "Expected app_login commit to block on torrent.lock"
fi

: >"${login_fetch_go}"
wait "${p_up_login}"
wait "${p_login_race}"
_assert_eq "NEW-LOGIN-PSK-VALUE=" "$(<"${torrent_dir}/wg_inet.psk")" \
    "app_up did not clobber newly committed login wg_inet.psk"
_assert_contains "$(<"${torrent_dir}/auth.env")" "new-login-hash" \
    "app_login committed updated auth.env after app_up released lock"
app_down "torrent"

# === Test 18: _app_up_reserve credential drift & missing wg_inet.key ===
printf '%s\n' "${saved_auth}" >"${torrent_dir}/auth.env"
printf '%s\n' "${saved_key}" >"${torrent_dir}/wg_inet.key"
printf '%s\n' "${saved_pub}" >"${torrent_dir}/wg_inet.pub"
printf 'ORIGINAL-PSK=\n' >"${torrent_dir}/wg_inet.psk"

drift_err="${tmp_dir}/drift.err"
for drift_case in "rm_auth" "chg_hash" "chg_pub"; do
    printf '%s\n' "${saved_auth}" >"${torrent_dir}/auth.env"
    printf '%s\n' "${saved_key}" >"${torrent_dir}/wg_inet.key"
    printf '%s\n' "${saved_pub}" >"${torrent_dir}/wg_inet.pub"
    printf 'ORIGINAL-PSK=\n' >"${torrent_dir}/wg_inet.psk"
    drift_rc=0
    (
        gcm_init_traps
        _orig_fetch="$(declare -f ws_provision_fetch_tunnel)"
        eval "_real_${_orig_fetch}"
        ws_provision_fetch_tunnel() {
            _real_ws_provision_fetch_tunnel "$@"
            case "${drift_case}" in
            rm_auth) rm -f "${torrent_dir}/auth.env" ;;
            chg_hash)
                printf 'SESSION_AUTH_HASH=1001:3:1700000000:drifted\n' \
                    >"${torrent_dir}/auth.env"
                ;;
            chg_pub)
                printf 'ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZA=\n' \
                    >"${torrent_dir}/wg_inet.pub"
                ;;
            esac
        }
        app_up "torrent"
    ) >"${drift_err}" 2>&1 &
    wait "$!" || drift_rc=$?
    _assert_eq 1 "${drift_rc}" "credential drift (${drift_case}) aborts app_up"
    _assert_contains "$(<"${drift_err}")" \
        "credentials changed or removed during startup;" \
        "credential drift (${drift_case}) logs retry message"
    [[ ! -e "${apps_dir}/torrent.pending" ]] ||
        die "credential drift (${drift_case}) left torrent.pending"
    _assert_eq "ORIGINAL-PSK=" "$(<"${torrent_dir}/wg_inet.psk")" \
        "credential drift (${drift_case}) did not overwrite wg_inet.psk"
done

# Missing wg_inet.key in _app_up_configure_net aborts without writing psk.
rm -f "${torrent_dir}/wg_inet.key" "${torrent_dir}/wg_inet.psk"
cfg_net_err="${tmp_dir}/cfg_net.err"
cfg_net_rc=0
(
    # shellcheck disable=SC2034
    declare -A ncfg=([allow_p2p]=0 [app_dir]="${torrent_dir}"
        [app_ip]="169.254.240.10" [app_mark]="0x51812" [awg_json]=""
        [host_ip]="169.254.240.9" [name]="torrent" [ns]="ns_app_torrent"
        [ports_csv]="9091" [proto]="wireguard" [slot]="2" [vp_if]="vp_2")
    # shellcheck disable=SC2034
    declare -A nprov=([dns]="10.255.255.1" [ep_ip]="198.51.100.1"
        [ep_port]="443" [ip_v4]="100.64.0.2/32" [outer_mtu]="1420"
        [peer_key]="pk" [psk]="SHOULD-NOT-WRITE=")
    _app_up_configure_net ncfg nprov
) >"${cfg_net_err}" 2>&1 &
wait "$!" || cfg_net_rc=$?
_assert_eq 1 "${cfg_net_rc}" "_app_up_configure_net fails without wg_inet.key"
[[ ! -e "${torrent_dir}/wg_inet.psk" ]] ||
    die "_app_up_configure_net wrote wg_inet.psk when wg_inet.key was missing"

# === Test 19: _app_pending_is_owned & racing teardown rollback helpers ===
p_file="${apps_dir}/torrent.pending"
j_file="${apps_dir}/torrent.json"
rm -f "${p_file}" "${j_file}"

# 19a) _app_pending_is_owned token matching and legacy tokenless gating.
printf '{"name":"torrent","token":"tok-a"}\n' >"${p_file}"
_app_pending_is_owned "${p_file}" "tok-a" 0 ||
    die "_app_pending_is_owned should match exact token (allow_tokenless=0)"
_app_pending_is_owned "${p_file}" "tok-a" 1 ||
    die "_app_pending_is_owned should match exact token (allow_tokenless=1)"
if _app_pending_is_owned "${p_file}" "tok-b" 0; then
    die "_app_pending_is_owned should reject mismatched token (0)"
fi
if _app_pending_is_owned "${p_file}" "tok-b" 1; then
    die "_app_pending_is_owned should reject mismatched token (1)"
fi
if _app_pending_is_owned "${p_file}" "" 1; then
    die "_app_pending_is_owned should not claim tagged marker with empty token"
fi

printf '{"name":"torrent"}\n' >"${p_file}"
if _app_pending_is_owned "${p_file}" "" 0; then
    die "_app_pending_is_owned should reject tokenless marker when disabled"
fi
_app_pending_is_owned "${p_file}" "" 1 ||
    die "_app_pending_is_owned should accept tokenless marker when enabled"

# 19b) Restart cleanup does not claim legacy tokenless .pending.
_reset_log
_app_up_cleanup_restart "torrent" "ns_app_torrent" "2" "vp_2" "${p_file}" \
    "${cfg_dir}" ""
[[ -e "${p_file}" ]] ||
    die "_app_up_cleanup_restart must not remove tokenless .pending"
_assert_not_contains "$(<"${call_log}")" "ip netns del ns_app_torrent" \
    "_app_up_cleanup_restart skips teardown when tokenless .pending exists"

# 19c) Mismatched token with live .pending preserves newer invocation state.
printf '{"name":"torrent","token":"tok-new"}\n' >"${p_file}"
for mode in "restart" "initial" "commit"; do
    _reset_log
    if [[ "${mode}" == "restart" ]]; then
        _app_up_cleanup_restart "torrent" "ns_app_torrent" "2" "vp_2" \
            "${p_file}" "${cfg_dir}" "tok-old"
    elif [[ "${mode}" == "initial" ]]; then
        _app_up_cleanup_initial "torrent" "ns_app_torrent" "2" "vp_2" \
            "${p_file}" "${cfg_dir}" "tok-old"
    else
        aborted_c=0
        _app_up_commit "${cfg_dir}" "torrent" "ns_app_torrent" "2" "vp_2" \
            "${p_file}" '{"name":"torrent"}' 0 "tok-old" aborted_c
        _assert_eq 1 "${aborted_c}" "_app_up_commit aborts on token mismatch"
    fi
    [[ -e "${p_file}" ]] ||
        die "${mode} removed newer invocation .pending on token mismatch"
    _assert_not_contains "$(<"${call_log}")" "ip netns del ns_app_torrent" \
        "${mode} skips teardown when newer .pending exists"
done

# 19d) Racing `gcm app down` (both .json and .pending absent) tears down
#      residual links/netns without re-entering apps.lock.
rm -f "${p_file}" "${j_file}"
for mode in "restart" "initial"; do
    (
        _reset_log
        with_flock() { die "unexpected recursive with_flock in ${mode}"; }
        if [[ "${mode}" == "restart" ]]; then
            _app_up_cleanup_restart "torrent" "ns_app_torrent" "2" "vp_2" \
                "${p_file}" "${cfg_dir}" "tok-old"
        else
            _app_up_cleanup_initial "torrent" "ns_app_torrent" "2" "vp_2" \
                "${p_file}" "${cfg_dir}" "tok-old"
        fi
        body="$(<"${call_log}")"
        _assert_contains "${body}" "ip link del app_tmp_2" \
            "${mode} racing teardown removes app_tmp_2"
        _assert_contains "${body}" "ip link del vp_2" \
            "${mode} racing teardown removes vp_2"
        _assert_contains "${body}" "ip netns del ns_app_torrent" \
            "${mode} racing teardown removes ns_app_torrent"
    )
done

# 19e) _app_up_commit abort on restart when .json was removed while owning
#      .pending removes .pending and tears down without recursive with_flock.
printf '{"name":"torrent","token":"tok-rst"}\n' >"${p_file}"
rm -f "${j_file}"
(
    _reset_log
    with_flock() { die "unexpected recursive with_flock in _app_up_commit"; }
    aborted_r=0
    _app_up_commit "${cfg_dir}" "torrent" "ns_app_torrent" "2" "vp_2" \
        "${p_file}" '{"name":"torrent"}' 1 "tok-rst" aborted_r
    _assert_eq 1 "${aborted_r}" "_app_up_commit aborts restart when json gone"
    [[ ! -e "${p_file}" ]] ||
        die "_app_up_commit did not remove owned .pending on restart abort"
    body="$(<"${call_log}")"
    _assert_contains "${body}" "ip link del app_tmp_2" \
        "_app_up_commit restart abort removes app_tmp_2"
    _assert_contains "${body}" "ip link del vp_2" \
        "_app_up_commit restart abort removes vp_2"
    _assert_contains "${body}" "ip netns del ns_app_torrent" \
        "_app_up_commit restart abort removes ns_app_torrent"
)

# === Test 20: Namespaced ws-pf transfer state cleanup ===
printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' \
    >"${app_dir}/wg_inet.key"
st_pf="${run_dir}/wg_transfer_ns_app_torrent_ws-pf_peer1.state"
st_other_app="${run_dir}/wg_transfer_ns_app_other_ws-pf_peer1.state"
st_inet="${run_dir}/wg_transfer_ws-inet_peer1.state"
printf '1 2 3\n' >"${st_other_app}"
printf '1 2 3\n' >"${st_inet}"

# 20a) app_up (_app_up_configure_net) clears stale ws-pf state for target ns.
MOCK_HS_FAIL=0
MOCK_REMOVE_JSON_ON_HS=0
printf '1 2 3\n' >"${st_pf}"
app_up "torrent"
[[ ! -e "${st_pf}" ]] ||
    die "app_up did not clear stale namespaced ws-pf transfer state"
[[ -e "${st_other_app}" && -e "${st_inet}" ]] ||
    die "app_up removed unrelated transfer state files"

# 20b) _app_up_cleanup_restart (active .json) clears ws-pf state for target ns.
printf '1 2 3\n' >"${st_pf}"
printf '{"name":"torrent","token":"tok-st"}\n' >"${p_file}"
_app_up_cleanup_restart "torrent" "ns_app_torrent" "2" "vp_2" \
    "${p_file}" "${cfg_dir}" "tok-st"
[[ ! -e "${st_pf}" ]] ||
    die "_app_up_cleanup_restart did not clear namespaced ws-pf transfer state"
[[ -e "${st_other_app}" && -e "${st_inet}" ]] ||
    die "_app_up_cleanup_restart removed unrelated transfer state files"

# 20c) app_down (_app_teardown_ns) clears ws-pf state for target ns.
printf '1 2 3\n' >"${st_pf}"
app_down "torrent"
[[ ! -e "${st_pf}" ]] ||
    die "app_down did not clear namespaced ws-pf transfer state"
[[ -e "${st_other_app}" && -e "${st_inet}" ]] ||
    die "app_down removed unrelated transfer state files"
rm -f "${st_other_app}" "${st_inet}"

printf 'PASS: apps_pf.sh unit tests verified.\n'
