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

gcm_init_traps

missing_tools=()
for cmd in curl jq openssl; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        missing_tools+=("${cmd}")
    fi
done
if ((${#missing_tools[@]} > 0)); then
    printf 'SKIP: test_windscribe_api.sh requires: %s\n' \
        "${missing_tools[*]}" >&2
    exit 77
fi

tmp_dir=""
gcm_mktemp_dir tmp_dir
port_file="${tmp_dir}/mock.port"
mock_pid=""

_stop_mock() {
    if [[ -n "${mock_pid}" ]]; then
        kill "${mock_pid}" 2>/dev/null || true
        wait "${mock_pid}" 2>/dev/null || true
    fi
}
gcm_push_trap "_stop_mock"

python3 "${REPO_ROOT}/tests/mock_windscribe_api.py" \
    --large-inventory \
    --port-file "${port_file}" &
mock_pid="$!"

for ((_i = 0; _i < 50; _i++)); do
    if [[ -s "${port_file}" ]]; then
        break
    fi
    sleep 0.1
done
[[ -s "${port_file}" ]] || die "Mock Windscribe API failed to bind port"

MOCK_PORT="$(<"${port_file}")"
export WS_API_BASE="http://127.0.0.1:${MOCK_PORT}"
export WS_RETRY_SLEEP_SEC=0
export GCM_FORCE_STDIN=1

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%s actual=%s\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

# 1. Test MyIp with Bearer 0 -> user_ip extraction.
ip_res="$(ws_myip)"
_assert_eq "203.0.113.55" "${ip_res}" "MyIp user_ip"

# 2. Test Base64 CAPTCHA login + key generation + WgConfigs/init + auth.env.
cfg_a="${tmp_dir}/cfg_a"
st_a="${tmp_dir}/st_a"
create_directory "${cfg_a}" "${st_a}"
export WS_P2P_ENABLED=0
config_set_defaults

if ! command -v wg >/dev/null 2>&1; then
    # Provide deterministic valid 32-byte keypair stub for keygen tests only.
    fake_bin="${tmp_dir}/fake_wg"
    create_directory "${fake_bin}"
    cat >"${fake_bin}/wg" <<'SH'
#!/usr/bin/env bash
if [[ "$1" == "genkey" ]]; then
    openssl rand -base64 32
elif [[ "$1" == "pubkey" ]]; then
    openssl rand -base64 32
fi
SH
    set_permissions 0755 "${fake_bin}/wg"
    PATH="${fake_bin}:${PATH}"
fi

# shellcheck disable=SC2034
GCM_DRY_RUN=0
ws_login_interactive "${cfg_a}" "${st_a}" "user_captcha" 0 <<'EOF'
goodpass
9421
EOF
config_load_auth "${cfg_a}"
_assert_eq "1001:3:1700000000:sess-user_captcha" \
    "${SESSION_AUTH_HASH}" "captcha login hash"
_assert_eq "1" "${WS_IS_PREMIUM}" "captcha is_premium"
_assert_eq "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcGs=" \
    "$(<"${cfg_a}/wg_inet.psk")" "wg_inet.psk persisted"
[[ ! -e "${cfg_a}/wg_p2p_transport.key" ]] ||
    die "Login should not create wg_p2p_transport.key"

# 3. Test 2FA flow (1340 missing -> 1341 bad -> valid 123456).
cfg_b="${tmp_dir}/cfg_b"
create_directory "${cfg_b}"
ws_login_interactive "${cfg_b}" "${st_a}" "user_2fa" 0 <<'EOF'
goodpass
000000
123456
EOF
config_load_auth "${cfg_b}"
_assert_eq "1001:3:1700000000:sess-user_2fa" \
    "${SESSION_AUTH_HASH}" "2FA login hash"

# 4. Test Node Selection over >150KB inventory (fd omitted, nullable ip3).
node_p2p="${tmp_dir}/node_p2p.json"
ws_select_node "${SESSION_AUTH_HASH}" "US" 1 1 "" "${node_p2p}"
_assert_eq "us-east-good.windscribe.com" \
    "$(jq -r '.host' "${node_p2p}")" "P2P selection skips fd=1 and null ip3"
_assert_eq "198.51.100.22" \
    "$(jq -r '.endpoint_ip' "${node_p2p}")" "PortMap ip3"
_assert_eq "443" "$(jq -r '.port' "${node_p2p}")" "PortMap WireGuard port"

for filt in "ash" "us-east-good.windscribe.com" \
    "198.51.100.20" "198.51.100.22"; do
    ws_select_node "${SESSION_AUTH_HASH}" "${filt}" 1 1 "" "${node_p2p}"
    _assert_eq "us-east-good.windscribe.com" \
        "$(jq -r '.host' "${node_p2p}")" "Exact match (${filt})"
done

node_nop2p="${tmp_dir}/node_nop2p.json"
ws_select_node "${SESSION_AUTH_HASH}" "MIA" 0 0 "" "${node_nop2p}"
_assert_eq "us-mia-nop2p.windscribe.com" \
    "$(jq -r '.host' "${node_nop2p}")" "Free/non-P2P node filter"

loc_all="$(ws_list_locations "${cfg_b}" 0)"
[[ "${loc_all}" == *"ash"* && "${loc_all}" == *"us-east-good.windscribe.com"* &&
    "${loc_all}" == *"198.51.100.20"* && "${loc_all}" == *"198.51.100.22"* &&
    "${loc_all}" == *"Miami"* ]] ||
    die "ws_list_locations should include nick, host, ping_ip, and wg_ip"
[[ "${loc_all}" != *"us-east-fd"* && "${loc_all}" != *"nullip3"* ]] ||
    die "ws_list_locations should skip fd=1 and null ip3 servers"
loc_p2p="$(ws_list_locations "${cfg_b}" 1)"
[[ "${loc_p2p}" == *"Ashburn"* && "${loc_p2p}" != *"Miami"* ]] ||
    die "ws_list_locations --p2p should filter out non-P2P datacenters"
loc_filt="$(ws_list_locations "${cfg_b}" 0 "mia")"
[[ "${loc_filt}" == *"us-mia-nop2p.windscribe.com"* &&
    "${loc_filt}" != *"Ashburn"* ]] ||
    die "ws_list_locations --location should filter servers"

cfg_p2p_only="${tmp_dir}/cfg_p2p_only"
create_directory "${cfg_p2p_only}/p2p"
copy_file "${cfg_b}/auth.env" "${cfg_p2p_only}/p2p/auth.env"
loc_p2p_auth="$(ws_list_locations "${cfg_p2p_only}" 0 "ash")"
[[ "${loc_p2p_auth}" == *"us-east-good.windscribe.com"* ]] ||
    die "ws_list_locations should fall back to p2p auth.env"

# 5. Test WgConfigs/init 1310 single retry and 1313 -> force_init=1 flow.
pub_test="$(<"${cfg_a}/wg_inet.pub")"
wgi_out="${tmp_dir}/wgi_retry.json"
ws_wg_init "${SESSION_AUTH_HASH}" "${pub_test}" "retry-1310" 0 "${wgi_out}"
_assert_eq "10.255.255.3" \
    "$(jq -r '.data.config.DNS' "${wgi_out}")" "1310 retry + dynamic DNS"

if (ws_wg_init "${SESSION_AUTH_HASH}" "${pub_test}" "fourth-slot" 0 \
    "${tmp_dir}/wgi_1313.json") 2>/dev/null; then
    die "Expected 1313 without force_init=1 to fail"
fi
ws_wg_init "${SESSION_AUTH_HASH}" "${pub_test}" "fourth-slot" 1 \
    "${tmp_dir}/wgi_force.json"

# 5b. AmneziaWG UnblockParams fetch, filter, selection, overrides, fallback.
node_awg="${tmp_dir}/node_awg.json"
ws_select_node "${SESSION_AUTH_HASH}" "US" 1 1 "" "${node_awg}"
_assert_eq "p2" "$(jq -r '.amneziawg_config_id' "${node_awg}")" \
    "amneziawg_config_id extracted"

awg_st="${tmp_dir}/awg_state"
create_directory "${awg_st}"
awg_params="${tmp_dir}/awg_params.json"
awg_err=""
ws_fetch_awg_params "${SESSION_AUTH_HASH}" "${awg_params}" awg_err
_assert_eq "" "${awg_err}" "awg_err empty on success"
_assert_eq "2" "$(jq -r '.params | length' "${awg_params}")" \
    "non-printable AWG preset dropped"

awg_res="${tmp_dir}/awg_res.json"
WS_AWG_JC=7 WS_AWG_JMIN=20 WS_AWG_JMAX=60 WS_AWG_I3="<r 8>" \
    ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_st}" "" "p2" \
    "${awg_res}" 1
_assert_eq "p2" "$(jq -r '.id' "${awg_res}")" "hinted preset selected"
_assert_eq "api" "$(jq -r '.source' "${awg_res}")" "preset source=api"
_assert_eq "7" "$(jq -r '.jc' "${awg_res}")" "WS_AWG_JC override"
_assert_eq "20" "$(jq -r '.jmin' "${awg_res}")" "WS_AWG_JMIN override"
_assert_eq "60" "$(jq -r '.jmax' "${awg_res}")" "WS_AWG_JMAX override"
_assert_eq "<r 8>" "$(jq -r '.i3' "${awg_res}")" "WS_AWG_I3 override"
_assert_eq "16" "$(jq -r '.s4' "${awg_res}")" "preset s4"

# Explicit title match (case-insensitive) and explicit unknown preset fail.
ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_st}" "standard" "" \
    "${awg_res}" 1
_assert_eq "p1" "$(jq -r '.id' "${awg_res}")" "case-insensitive preset match"
_assert_eq "cache" "$(jq -r '.source' "${awg_res}")" "fresh cache reused"
if (ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_st}" "no-such-preset" \
    "" "${awg_res}" 1 2>/dev/null); then
    die "Should fail on unknown explicit WS_AWG_PRESET"
fi

# Live fetch failure falls back to stale cache, then static Z - API Blocked.
awg_res_fb="${tmp_dir}/awg_fb.json"
WS_API_BASE="http://127.0.0.1:1" \
    ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_st}" "" "p2" \
    "${awg_res_fb}" 0
_assert_eq "cache" "$(jq -r '.source' "${awg_res_fb}")" \
    "stale cache fallback on API failure"

awg_st_empty="${tmp_dir}/awg_state_empty"
create_directory "${awg_st_empty}"
WS_API_BASE="http://127.0.0.1:1" \
    ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_st_empty}" \
    "nonexistent" "" "${awg_res_fb}" 0
_assert_eq "fallback" "$(jq -r '.source' "${awg_res_fb}")" \
    "static fallback on API failure with no cache"
_assert_eq "Z - API Blocked" "$(jq -r '.title' "${awg_res_fb}")" \
    "static fallback title"
_assert_eq "29" "$(jq -r '.s1' "${awg_res_fb}")" "static fallback S1"
_assert_eq "87" "$(jq -r '.s2' "${awg_res_fb}")" "static fallback S2"

# ws_list_awg_presets prints table; dry-run skips network.
presets_cfg="${tmp_dir}/presets_cfg"
create_directory "${presets_cfg}"
printf 'WS_PROTOCOL=amneziawg\nWS_AWG_PRESET=p2\n' >"${presets_cfg}/config.env"
cat >"${presets_cfg}/auth.env" <<EOF
SESSION_AUTH_HASH=${SESSION_AUTH_HASH}
DEVICE_ID_INET=dev-awg-test
WS_IS_PREMIUM=1
EOF
# shellcheck disable=SC2034
GCM_DRY_RUN=1
ws_list_awg_presets "${presets_cfg}" "${awg_st_empty}" >/dev/null
# shellcheck disable=SC2034
GCM_DRY_RUN=0
config_load "${presets_cfg}"
presets_out="$(ws_list_awg_presets "${presets_cfg}" "${awg_st}")"
[[ "${presets_out}" == *"Hinted Preset"* &&
    "${presets_out}" == *"Effective:"* ]] ||
    die "ws_list_awg_presets output missing expected rows: ${presets_out}"

# 6. Test tunnels.json persistence and DELETE /Session logout + purge.
sample_tj='{"schema_version":1,"api_ips":["198.51.100.5"],"ws_inet":null}'
tunnels_state_write "${st_a}" "${sample_tj}"
_assert_eq "198.51.100.5" \
    "$(tunnels_state_read "${st_a}" | jq -r '.api_ips[0]')" "tunnels.json"

ws_logout_session "${cfg_a}" 1
[[ ! -e "${cfg_a}/auth.env" ]] || die "auth.env not removed on logout"
[[ ! -e "${cfg_a}/wg_inet.key" ]] || die "wg_inet.key not purged"

# 7. Preserve keys when purge_keys=0 and reject curl config injection.
ws_logout_session "${cfg_b}" 0
[[ ! -e "${cfg_b}/auth.env" ]] || die "auth.env not removed on logout 0"
[[ -e "${cfg_b}/wg_inet.key" ]] || die "wg_inet.key purged unexpectedly"

if (ws_http_call GET $'MyIp\nurl="http://evil"' "0" \
    "${tmp_dir}/bad_ep.json" 2>/dev/null); then
    die "Should reject newline in endpoint"
fi
if (ws_http_call GET "Session" $'bad"header' \
    "${tmp_dir}/bad_tok.json" 2>/dev/null); then
    die "Should reject quote in auth token"
fi

# 8. Test inventory reuse via optional inv_dir argument (zero extra fetches).
_mock_reset() {
    local base_url="$1"
    curl --request POST --silent "${base_url}/_mock/reset" >/dev/null
}

_mock_count() {
    local base_url="$1"
    local path="$2"
    curl --silent "${base_url}/_mock/stats" |
        jq -r --arg p "${path}" '.counts[$p] // 0'
}

_now_ms() {
    python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

_start_extra_mock() {
    local pf="$1"
    local pid_var="$2"
    shift 2
    python3 "${REPO_ROOT}/tests/mock_windscribe_api.py" \
        --port-file "${pf}" "$@" &
    local pid="$!"
    printf -v "${pid_var}" '%s' "${pid}"
    local i
    for ((i = 0; i < 50; i++)); do
        if [[ -s "${pf}" ]]; then
            return 0
        fi
        sleep 0.05
    done
    kill "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
    die "Extra mock Windscribe API failed to bind port"
}

_stop_pid() {
    local pid="$1"
    if [[ -n "${pid}" ]]; then
        kill "${pid}" 2>/dev/null || true
        wait "${pid}" 2>/dev/null || true
    fi
}

shared_inv="${tmp_dir}/shared_inv"
_mock_reset "${WS_API_BASE}"
ws_fetch_inventory_dir "valid-sess-hash" "${shared_inv}"
_assert_eq "1" "$(_mock_count "${WS_API_BASE}" "/PortMap")" \
    "shared inv PortMap count"
_assert_eq "1" "$(_mock_count "${WS_API_BASE}" "/Inventory/locations")" \
    "shared inv locations count"
_assert_eq "1" "$(_mock_count "${WS_API_BASE}" "/Inventory/servers")" \
    "shared inv servers count"
[[ ! -e "${shared_inv}/portmap.json.hc" &&
    ! -e "${shared_inv}/locs.json.hc" &&
    ! -e "${shared_inv}/srvs.json.hc" ]] ||
    die "Sidecar .hc files leaked after _ws_fetch_inventory"

reuse_inet="${tmp_dir}/reuse_inet.json"
reuse_p2p="${tmp_dir}/reuse_p2p.json"
ws_select_node "valid-sess-hash" "" 0 1 "" "${reuse_inet}" "${shared_inv}"
ws_select_node "valid-sess-hash" "US" 1 1 "" "${reuse_p2p}" "${shared_inv}"
_assert_eq "1" "$(_mock_count "${WS_API_BASE}" "/PortMap")" \
    "reuse PortMap count unchanged"
_assert_eq "1" "$(_mock_count "${WS_API_BASE}" "/Inventory/locations")" \
    "reuse locations count unchanged"
_assert_eq "1" "$(_mock_count "${WS_API_BASE}" "/Inventory/servers")" \
    "reuse servers count unchanged"

fresh_inet="${tmp_dir}/fresh_inet.json"
fresh_p2p="${tmp_dir}/fresh_p2p.json"
ws_select_node "valid-sess-hash" "" 0 1 "" "${fresh_inet}"
ws_select_node "valid-sess-hash" "US" 1 1 "" "${fresh_p2p}"
_assert_eq "$(<"${fresh_inet}")" "$(<"${reuse_inet}")" \
    "ws-inet output identical with inv_dir"
_assert_eq "$(<"${fresh_p2p}")" "$(<"${reuse_p2p}")" \
    "ws-p2p output identical with inv_dir"

if (ws_select_node "valid-sess-hash" "US" 1 1 "" "${tmp_dir}/bad_sel.json" \
    "${tmp_dir}/missing_inv" 2>/dev/null); then
    die "ws_select_node should fail on missing inv_dir files"
fi

# 9. Parallel latency benchmark & dual-tunnel prefetch overlap (--delay-ms 250).
delay_pf="${tmp_dir}/delay.port"
delay_pid=""
_start_extra_mock "${delay_pf}" delay_pid --delay-ms 250
gcm_push_trap "_stop_pid ${delay_pid}"
delay_base="http://127.0.0.1:$(<"${delay_pf}")"

t0="$(_now_ms)"
WS_API_BASE="${delay_base}" _ws_fetch_inventory "valid-sess-hash" \
    "${tmp_dir}/par_pm.json" "${tmp_dir}/par_lo.json" "${tmp_dir}/par_sr.json"
t1="$(_now_ms)"
par_inv_ms=$((t1 - t0))
printf 'Benchmark: parallel _ws_fetch_inventory (250ms/req) = %d ms\n' \
    "${par_inv_ms}"
if ((par_inv_ms >= 700)); then
    die "Parallel _ws_fetch_inventory too slow (${par_inv_ms}ms >= 700ms);" \
        "likely reverted to sequential execution"
fi

# Test dual-tunnel + cold AWG overlap in one parallel batch.
_mock_reset "${delay_base}"
bundle_st="${tmp_dir}/bundle_st"
create_directory "${bundle_st}"
bundle_inv="${tmp_dir}/bundle_inv"
bundle_awg_pre="${tmp_dir}/bundle_awg_pre.json"
bundle_awg_meta="${tmp_dir}/bundle_awg_meta.txt"
t0="$(_now_ms)"
(
    gcm_init_traps
    WS_API_BASE="${delay_base}" ws_wg_init "valid-sess-hash" "${pub_test}" \
        "p2p-slot" 0 "${tmp_dir}/bundle_p2p_init.json"
) &
p2p_bg_pid=$!
WS_API_BASE="${delay_base}" ws_prefetch_tunnel_api "valid-sess-hash" \
    "${bundle_inv}" "${pub_test}" "inet-slot" \
    "${tmp_dir}/bundle_inet_init.json" "${bundle_st}" \
    "${bundle_awg_pre}" "${bundle_awg_meta}" "${p2p_bg_pid}"
WS_API_BASE="${delay_base}" ws_select_node "valid-sess-hash" "" 0 1 "" \
    "${tmp_dir}/bundle_inet_node.json" "${bundle_inv}"
WS_API_BASE="${delay_base}" ws_select_node "valid-sess-hash" "US" 1 1 "" \
    "${tmp_dir}/bundle_p2p_node.json" "${bundle_inv}"
b_hint="$(jq -r '.amneziawg_config_id // ""' \
    "${tmp_dir}/bundle_inet_node.json")"
WS_API_BASE="${delay_base}" ws_resolve_awg_preset "valid-sess-hash" \
    "${bundle_st}" "" "${b_hint}" "${tmp_dir}/bundle_awg_res.json" 1 \
    "${bundle_awg_pre}" "${bundle_awg_meta}"
t1="$(_now_ms)"
bundle_ms=$((t1 - t0))
printf 'Benchmark: parallel dual-tunnel+awg (250ms/req) = %d ms\n' \
    "${bundle_ms}"
if ((bundle_ms >= 1500)); then
    die "Parallel dual-tunnel+awg too slow (${bundle_ms}ms >= 1500ms)"
fi
_assert_eq "1" "$(_mock_count "${delay_base}" "/PortMap")" \
    "dual-tunnel PortMap count"
_assert_eq "1" "$(_mock_count "${delay_base}" "/Inventory/locations")" \
    "dual-tunnel locations count"
_assert_eq "1" "$(_mock_count "${delay_base}" "/Inventory/servers")" \
    "dual-tunnel servers count"
_assert_eq "2" "$(_mock_count "${delay_base}" "/WgConfigs/init")" \
    "dual-tunnel WgConfigs/init count"
_assert_eq "1" "$(_mock_count "${delay_base}" "/UnblockParams/amneziawg")" \
    "dual-tunnel cold AWG count"
_assert_eq "api" "$(jq -r '.source' "${tmp_dir}/bundle_awg_res.json")" \
    "prefetched AWG source=api"
_assert_eq "p2" "$(jq -r '.id' "${tmp_dir}/bundle_awg_res.json")" \
    "prefetched AWG hinted preset"

# Warm AWG cache should skip UnblockParams/amneziawg during prefetch.
WS_API_BASE="${delay_base}" ws_prefetch_tunnel_api "valid-sess-hash" \
    "${tmp_dir}/bundle_inv2" "${pub_test}" "inet-slot" \
    "${tmp_dir}/bundle_inet_init2.json" "${bundle_st}" \
    "${tmp_dir}/bundle_awg_pre2.json" "${tmp_dir}/bundle_awg_meta2.txt"
_assert_eq "1" "$(_mock_count "${delay_base}" "/UnblockParams/amneziawg")" \
    "warm AWG cache skips prefetch network call"
_stop_pid "${delay_pid}"
gcm_pop_trap

# 10. Deterministic single-endpoint error diagnostics in _ws_fetch_inventory.
_assert_inv_fault() {
    local spec="$1"
    local expected_substr="$2"
    local label="$3"
    local f_pf="${tmp_dir}/fault_${label}.port"
    local f_pid=""
    _start_extra_mock "${f_pf}" f_pid --fail-endpoint "${spec}"
    local f_base="http://127.0.0.1:$(<"${f_pf}")"
    local err_out="" rc=0
    err_out="$(
        WS_API_BASE="${f_base}" _ws_fetch_inventory "valid-sess-hash" \
            "${tmp_dir}/f_${label}_pm.json" \
            "${tmp_dir}/f_${label}_lo.json" \
            "${tmp_dir}/f_${label}_sr.json" 2>&1
    )" || rc=$?
    _stop_pid "${f_pid}"
    if ((rc == 0)); then
        die "Expected _ws_fetch_inventory to fail for ${label}"
    fi
    if [[ "${err_out}" != *"${expected_substr}"* ]]; then
        die "Fault [${label}] wrong diagnostic: ${err_out}"
    fi
}

_assert_inv_fault "/PortMap:close" \
    "PortMap request failed (curl exit" "transport"
_assert_inv_fault "/Inventory/locations:invalid_json" \
    "Invalid JSON returned from f_json_lo.json" "json"
_assert_inv_fault "/Inventory/servers:701" \
    "Windscribe session expired (701)" "err701"
_assert_inv_fault "/Inventory/servers:error500" \
    "Inventory fetch failed on f_err500_sr.json (500): Injected error" "err500"

printf 'All test_windscribe_api.sh tests passed.\n'
