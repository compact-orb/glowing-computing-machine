#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self

missing_tools=()
for cmd in jq openssl; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        missing_tools+=("${cmd}")
    fi
done
if ((${#missing_tools[@]} > 0)); then
    printf 'SKIP: test_apps_pf.sh requires: %s\n' \
        "${missing_tools[*]}" >&2
    exit 77
fi

# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
gcm_init_traps

tmp_dir=""
gcm_mktemp_dir tmp_dir

stub_bin="${tmp_dir}/bin"
cfg_dir="${tmp_dir}/etc-gcm"
state_dir="${tmp_dir}/var-gcm"
run_dir="${tmp_dir}/run-gcm"
apps_dir="${run_dir}/apps"
netns_run="${tmp_dir}/run-netns"
netns_etc="${tmp_dir}/etc-netns"
mock_state="${tmp_dir}/mock-state"
call_log="${tmp_dir}/calls.log"
nft_root_batch="${tmp_dir}/nft_root.batch"
nft_ns_batch="${tmp_dir}/nft_ns.batch"

create_directory "${stub_bin}" "${cfg_dir}/apps.d" "${state_dir}" \
    "${run_dir}" "${apps_dir}" "${netns_run}" "${netns_etc}" "${mock_state}"

export GCM_CONFIG_DIR="${cfg_dir}"
export GCM_STATE_DIR="${state_dir}"
export GCM_RUN_DIR="${run_dir}"
export GCM_APPS_RUN_DIR="${apps_dir}"
export GCM_APPS_LOCK="${run_dir}/apps.lock"
export GCM_NETNS_RUN_DIR="${netns_run}"
export GCM_NETNS_ETC_DIR="${netns_etc}"
export GCM_DRY_RUN=0
export GCM_FORCE_REFRESH=0
export MOCK_CALL_LOG="${call_log}"
export MOCK_STATE_DIR="${mock_state}"
export MOCK_NFT_ROOT="${nft_root_batch}"
export MOCK_NFT_NS="${nft_ns_batch}"

cat >"${stub_bin}/ip" <<'EOF'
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

cat >"${stub_bin}/nft" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
    [[ -f "${MOCK_STATE_DIR}/nft_apps_table" ]]
    exit $?
elif [[ "${1:-}" == "delete" && "${2:-}" == "table" ]]; then
    printf 'nft delete %s\n' "$3" >>"${MOCK_CALL_LOG}"
    rm -f "${MOCK_STATE_DIR}/nft_apps_table"
    exit 0
elif [[ "${1:-}" == "-f" && "${2:-}" == "-" ]]; then
    cat >"${MOCK_NFT_ROOT}"
    : >"${MOCK_STATE_DIR}/nft_apps_table"
    printf 'nft -f -\n' >>"${MOCK_CALL_LOG}"
    exit 0
fi
printf 'nft %s\n' "$*" >>"${MOCK_CALL_LOG}"
exit 0
EOF

cat >"${stub_bin}/nsenter" <<'EOF'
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
        printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t%s\n' \
            "$((now_s - 42))"
    fi
    exit 0
    ;;
esac
exit 0
EOF

cat >"${stub_bin}/sysctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'sysctl %s\n' "$*" >>"${MOCK_CALL_LOG}"
exit 0
EOF

cat >"${stub_bin}/wg" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'wg %s\n' "$*" >>"${MOCK_CALL_LOG}"
exit 0
EOF

cat >"${stub_bin}/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'curl %s\n' "$*" >>"${MOCK_CALL_LOG}"
exit 0
EOF

chmod 0755 "${stub_bin}/ip" "${stub_bin}/nft" "${stub_bin}/nsenter" \
    "${stub_bin}/sysctl" "${stub_bin}/wg" "${stub_bin}/curl"
export PATH="${stub_bin}:${PATH}"

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/windscribe_api.sh
source "${REPO_ROOT}/lib/windscribe_api.sh"
# shellcheck source=../lib/netns_wg.sh
source "${REPO_ROOT}/lib/netns_wg.sh"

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

_reset_log() {
    : >"${call_log}"
}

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

# === Test 1: _app_apply_ns_nft ===
# shellcheck disable=SC2034
P2P_SUBNET="198.18.0.0/16"
_reset_log
_app_apply_ns_nft "ns_app_web" 1 "169.254.240.5" "8080,8443" "100.64.0.2"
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

_app_apply_ns_nft "ns_app_web" 0 "169.254.240.5" "" "100.64.0.2"
ns_nft_body="$(<"${nft_ns_batch}")"
_assert_not_contains "${ns_nft_body}" "ip saddr 198.18.0.0/16" \
    "apply_ns_nft omits p2p rule when allow_p2p=0"
_assert_not_contains "${ns_nft_body}" "tcp dport" \
    "apply_ns_nft omits port rule when ports_csv empty"

# === Test 2: _app_sync_root_nft ===
# Empty apps dir deletes existing table and clears fingerprint
: >"${mock_state}/nft_apps_table"
_gcm_fp_write "apps_nft" "old-fp"
_reset_log
_app_sync_root_nft "${cfg_dir}"
log_body="$(<"${call_log}")"
_assert_contains "${log_body}" "nft delete inet gcm_apps" \
    "sync_root_nft deletes table when no apps active"
if [[ -e "$(_gcm_fp_path "apps_nft")" ]]; then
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
_app_sync_root_nft "${cfg_dir}"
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
_app_sync_root_nft "${cfg_dir}"
_assert_not_contains "$(<"${call_log}")" "nft -f -" \
    "sync_root_nft skips flush when fingerprint matches"
rm -f "${apps_dir}/web.json"

# === Test 3: _app_logout_impl ===
logout_called=""
ws_logout_session() {
    logout_called="$1|$2"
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

# Succeeds and invokes ws_logout_session when inactive
_app_logout_impl "box" 1
_assert_eq "${cfg_dir}/apps.d/box|1" "${logout_called}" \
    "logout_impl calls ws_logout_session when inactive"

# === Test 4: _app_up and _app_down ===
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
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' \
    >"${app_dir}/wg_inet.pub"

ws_prefetch_tunnel_api() {
    local init_f="$5"
    cat >"${init_f}" <<'EOF'
{
  "data": {
    "config": {
      "DNS": "10.255.255.1,10.255.255.2",
      "PresharedKey": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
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
  "wg_pubkey": "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD="
}
EOF
}

derive_hashed_ip() { printf '100.64.1.2/32\n'; }
wg_compute_outer_mtu() { printf '1360\n'; }
_apply_outer_wg_link() {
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
GCM_DRY_RUN=1 _app_up "torrent"
_assert_eq "" "$(<"${call_log}")" "app_up dry-run runs no commands"

# Full _app_up lifecycle under temp GCM_NETNS_RUN_DIR / GCM_NETNS_ETC_DIR
: >"${mock_state}/has_wg_p2p"
_reset_log
_app_up "torrent"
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

# === Test 6: _app_down cleans up state, resolv.conf, etc/netns, and nft ===
_reset_log
_app_down "torrent"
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

# === Test 7: _app_up cleanup trap on handshake failure ===
MOCK_HS_FAIL=1
hs_err_f="${tmp_dir}/hs_err.txt"
rc=0
(
    gcm_init_traps
    _app_up "torrent"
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

# === Test 7b: _app_restart_batch failure preserves active app state ===
MOCK_HS_FAIL=0
MOCK_REMOVE_JSON_ON_HS=0
_app_up "torrent"
if [[ ! -e "${apps_dir}/torrent.json" ||
    ! -e "${mock_state}/link_vp_2" ||
    ! -e "${mock_state}/ws_pf_ns_app_torrent" ]]; then
    printf 'FAIL: restart_fail setup missing app state or links\n' >&2
    exit 1
fi

MOCK_HS_FAIL=1
_reset_log
_app_restart_batch "torrent" 2>/dev/null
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
_app_reconcile_active queued_restarts
_assert_eq "torrent" "${queued_restarts[*]:-}" \
    "reconcile_active queues torrent after failed restart"

# === Test 7c: concurrent app down mid-restart tears down and syncs nft ===
MOCK_HS_FAIL=1
MOCK_REMOVE_JSON_ON_HS=1
_reset_log
_app_restart_batch "torrent" 2>/dev/null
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

# === Test 8: gcm app up/down help flags ===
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
done

# === Test 9: _app_load_run_records batch + corrupted-file fallback ===
lr_dir="${tmp_dir}/load-records"
create_directory "${lr_dir}"
printf '{"name":"alpha","ns":"ns_app_alpha"}\n' >"${lr_dir}/a.json"
printf '{broken-json\n' >"${lr_dir}/b.json"
printf '{"name":"gamma","ns":"ns_app_gamma"}\n' >"${lr_dir}/c.json"
declare -a lr_out=()
_app_load_run_records lr_out '[(.name // ""), (.ns // "")] | join("|")' \
    "${lr_dir}/a.json" "${lr_dir}/c.json"
_assert_eq "2" "${#lr_out[@]}" "load_run_records batch count"
_assert_eq "alpha|ns_app_alpha" "${lr_out[0]}" "load_run_records batch[0]"
_assert_eq "gamma|ns_app_gamma" "${lr_out[1]}" "load_run_records batch[1]"

_app_load_run_records lr_out '[(.name // ""), (.ns // "")] | join("|")' \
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
    _wg_link_kind_mtu() {
        printf -v "$3" '%s' $'amnezia"wg\\\t1'
        printf -v "$4" '%s' "1350"
    }
    _wg_latest_handshakes() { return 0; }
    _app_status
)"
_assert_eq $'amnezia"wg\\\t1' "$(jq -r '.kind' <<<"${esc_status}")" \
    "app_status escapes special chars via jq"
_assert_eq "1350" "$(jq -r '.mtu' <<<"${esc_status}")" \
    "app_status sets numeric mtu"
_assert_eq "null" "$(jq -r '.latest_handshake_age_sec' <<<"${esc_status}")" \
    "app_status sets null handshake age when absent"
rm -f "${apps_dir}/esc.json"

# === Test 12: apps_nft.sh isolation & _app_list_state_files ===
bash -c '
    set -euo pipefail
    source "$1/lib/apps_nft.sh"
    [[ "${_GCM_APPS_STATE_LOADED:-}" == "1" ]] || exit 31
    [[ "${_GCM_APPS_NFT_LOADED:-}" == "1" ]] || exit 32
    [[ -z "${_GCM_WS_PROVISION_LOADED:-}" ]] || exit 33
    [[ -z "${_GCM_WG_RECOVER_LOADED:-}" ]] || exit 34
    [[ -z "${_GCM_APPS_LIFECYCLE_LOADED:-}" ]] || exit 35
    [[ -z "${_GCM_APPS_OPS_LOADED:-}" ]] || exit 36
    [[ -z "${_GCM_APPS_PF_LOADED:-}" ]] || exit 37
' _ "${REPO_ROOT}"

printf '{"name":"z"}\n' >"${apps_dir}/z.json"
printf '{"name":"a"}\n' >"${apps_dir}/a.json"
listed_files=()
_app_list_state_files listed_files
_assert_eq "2" "${#listed_files[@]}" "list_state_files count"
_assert_eq "${apps_dir}/a.json" "${listed_files[0]}" "list_state_files[0]"
_assert_eq "${apps_dir}/z.json" "${listed_files[1]}" "list_state_files[1]"
rm -f "${apps_dir}/a.json" "${apps_dir}/z.json"

declare -F _app_restart_check_state >/dev/null ||
    die "_app_restart_check_state must be a top-level function"
declare -F _app_restart_reap_one >/dev/null ||
    die "_app_restart_reap_one must be a top-level function"

printf 'PASS: apps_pf.sh unit tests verified.\n'
