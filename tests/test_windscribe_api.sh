#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools curl jq openssl python3

tmp_dir=""
test_init_sandbox

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/windscribe_api.sh
source "${REPO_ROOT}/lib/windscribe_api.sh"

port_file="${tmp_dir}/mock.port"
MOCK_PORT=""
test_start_mock_server MOCK_PORT "" "${port_file}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    windscribe \
    --large-inventory \
    --port-file "${port_file}"
export WS_API_BASE="http://127.0.0.1:${MOCK_PORT}"
export WS_RETRY_SLEEP_SEC=0
export GCM_FORCE_STDIN=1

# 1. Test MyIp with Bearer 0 -> user_ip extraction.
ip_res="$(ws_myip)"
_assert_eq "203.0.113.55" "${ip_res}" "MyIp user_ip"

# 2. Test Base64 CAPTCHA login + key generation + WgConfigs/init + auth.env.
cfg_a="${tmp_dir}/cfg_a"
st_a="${tmp_dir}/st_a"
create_directory "${cfg_a}" "${st_a}"
export WS_P2P_ENABLED=0
config_set_defaults

stub_wg_keygen_fallback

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

# 4b. Test location/DC/server filters, tie-breaking, and dc_id edge cases.
node_de="${tmp_dir}/node_de.json"
for filt in "DE" "de-c" "Germany" "fra" "Frankfurt" "FRA"; do
    ws_select_node "${SESSION_AUTH_HASH}" "${filt}" 1 1 "" "${node_de}"
    _assert_eq "de-fra-hiw.windscribe.com" \
        "$(jq -r '.host' "${node_de}")" \
        "Location/DC match and weight tie-break (${filt})"
done

ws_select_node "${SESSION_AUTH_HASH}" "ber" 1 1 "" "${node_de}"
_assert_eq "de-ber-a.windscribe.com" \
    "$(jq -r '.host' "${node_de}")" "Host tie-break on equal load and weight"

ws_select_node "${SESSION_AUTH_HASH}" "de-fra-b.windscribe.com" \
    1 1 "" "${node_de}"
_assert_eq "de-fra-b.windscribe.com" \
    "$(jq -r '.host' "${node_de}")" "Server host filter"

ws_select_node "${SESSION_AUTH_HASH}" "198.51.100.43" 1 1 "" "${node_de}"
_assert_eq "de-fra-a.windscribe.com" \
    "$(jq -r '.host' "${node_de}")" "Server ping IP filter"

ws_select_node "${SESSION_AUTH_HASH}" "198.51.100.51" 1 1 "" "${node_de}"
_assert_eq "de-fra-heavy.windscribe.com" \
    "$(jq -r '.host' "${node_de}")" "Server WireGuard IP filter"

[[ "${loc_all}" != *"null-dc.windscribe.com"* &&
    "${loc_all}" != *"str-dc.windscribe.com"* ]] ||
    die "ws_list_locations should ignore null and mismatched-type dc_id"

loc_de_hosts="$(ws_list_locations "${cfg_b}" 0 "germany" |
    awk 'NR > 1 { print $4 }')"
expected_de_hosts=$'de-ber-a.windscribe.com\nde-ber-z.windscribe.com'
expected_de_hosts+=$'\nde-fra-a.windscribe.com\nde-fra-b.windscribe.com'
expected_de_hosts+=$'\nde-fra-hiw.windscribe.com\nde-fra-heavy.windscribe.com'
_assert_eq "${expected_de_hosts}" "${loc_de_hosts}" \
    "ws_list_locations sort order (cc, city, nick, load, host)"

for pair in \
    "de-fra-b.windscribe.com:de-fra-b.windscribe.com" \
    "198.51.100.43:de-fra-a.windscribe.com" \
    "198.51.100.51:de-fra-heavy.windscribe.com"; do
    filt="${pair%%:*}"
    exp_h="${pair#*:}"
    got_h="$(ws_list_locations "${cfg_b}" 0 "${filt}" |
        awk 'NR > 1 { print $4 }')"
    _assert_eq "${exp_h}" "${got_h}" "ws_list_locations filter (${filt})"
done

if (ws_select_node "${SESSION_AUTH_HASH}" "bos" 1 1 "" \
    "${tmp_dir}/node_empty.json") 2>/dev/null; then
    die "Expected datacenter with no servers to fail selection"
fi
if (ws_select_node "${SESSION_AUTH_HASH}" "no-such-loc" 1 1 "" \
    "${tmp_dir}/node_none.json") 2>/dev/null; then
    die "Expected unknown location filter to fail selection"
fi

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

# 9. Parallel latency benchmark & dual-tunnel prefetch overlap (--delay-ms 400).
delay_pf="${tmp_dir}/delay.port"
delay_port=""
delay_pid=""
test_start_mock_server delay_port delay_pid "${delay_pf}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    windscribe \
    --delay-ms 400 \
    --port-file "${delay_pf}"
delay_base="http://127.0.0.1:${delay_port}"

t0="$(_now_ms)"
WS_API_BASE="${delay_base}" _ws_fetch_inventory "valid-sess-hash" \
    "${tmp_dir}/par_pm.json" "${tmp_dir}/par_lo.json" "${tmp_dir}/par_sr.json"
t1="$(_now_ms)"
par_inv_ms=$((t1 - t0))
printf 'Benchmark: parallel _ws_fetch_inventory (400ms/req) = %d ms\n' \
    "${par_inv_ms}"
if ((par_inv_ms >= 1100)); then
    die "Parallel _ws_fetch_inventory too slow (${par_inv_ms}ms >= 1100ms);" \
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
printf 'Benchmark: parallel dual-tunnel+awg (400ms/req) = %d ms\n' \
    "${bundle_ms}"
if ((bundle_ms >= 2200)); then
    die "Parallel dual-tunnel+awg too slow (${bundle_ms}ms >= 2200ms)"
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
test_stop_mock_server "${delay_pid}"

# 10. Deterministic single-endpoint error diagnostics in _ws_fetch_inventory.
_assert_inv_fault() {
    local spec="$1"
    local expected_substr="$2"
    local label="$3"
    local f_pf="${tmp_dir}/fault_${label}.port"
    local f_port="" f_pid=""
    test_start_mock_server f_port f_pid "${f_pf}" \
        python3 "${REPO_ROOT}/tests/mock_http_server.py" \
        windscribe \
        --fail-endpoint "${spec}" \
        --port-file "${f_pf}"
    local f_base="http://127.0.0.1:${f_port}"
    local err_out="" rc=0
    err_out="$(
        WS_API_BASE="${f_base}" _ws_fetch_inventory "valid-sess-hash" \
            "${tmp_dir}/f_${label}_pm.json" \
            "${tmp_dir}/f_${label}_lo.json" \
            "${tmp_dir}/f_${label}_sr.json" 2>&1
    )" || rc=$?
    test_stop_mock_server "${f_pid}"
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
    "Invalid JSON returned from Inventory/locations" "json"
_assert_inv_fault "/Inventory/servers:701" \
    "Windscribe session expired (701)" "err701"
_assert_inv_fault "/Inventory/servers:error500" \
    "Inventory fetch failed on Inventory/servers (500): Injected error" \
    "err500"

# 15. Single-jq-pass inventory validation: jq spawn counts and fresh-fetch
# single-endpoint faults for ws_select_node, ws_list_locations, and
# _ws_fetch_inventory.
(
    gcm_init_traps
    sp_dir="${tmp_dir}/single_pass_inv"
    create_directory "${sp_dir}/bin" "${sp_dir}/cfg" \
        "${sp_dir}/cfg_p2p/p2p" "${sp_dir}/cfg_app/apps.d/torrent"

    sp_jq_real="$(command -v jq)"
    sp_jq_cnt="${sp_dir}/jq.count"
    cat >"${sp_dir}/bin/jq" <<SH
#!/usr/bin/env bash
printf '1\n' >>"${sp_jq_cnt}"
exec "${sp_jq_real}" "\$@"
SH
    set_permissions 0755 "${sp_dir}/bin/jq"

    sp_pub="QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
    cat >"${sp_dir}/ok_pm.json" <<'JSON'
{"data":{"portmap":[{"heading":"WireGuard","use":"ip3","ports":["443"]}]}}
JSON
    cat >"${sp_dir}/ok_lo.json" <<JSON
{"data":{"locations":[{"country_code":"NL","short_name":"nl","name":"NL",
"datacenters":[{"id":100,"city":"Amsterdam","nick":"ams","iata":"AMS",
"status":1,"p2p":1,"premium":0,"wg_pubkey":"${sp_pub}"}]}]}}
JSON
    cat >"${sp_dir}/ok_sr.json" <<'JSON'
{"data":{"amneziawg_config_id":"p1","servers":[{"dc_id":100,
"host":"nl-1.windscribe.com","ip":"198.51.100.10","ip3":"198.51.100.11",
"net_load":15,"weight":50,"fd":0,"ipv6":1}]}}
JSON

    printf 'SESSION_AUTH_HASH=1:2:3:sp\nWS_IS_PREMIUM=1\n' \
        >"${sp_dir}/cfg/auth.env"
    printf 'SESSION_AUTH_HASH=1:2:3:sp-p2p\nWS_IS_PREMIUM=1\n' \
        >"${sp_dir}/cfg_p2p/p2p/auth.env"
    printf 'SESSION_AUTH_HASH=1:2:3:sp-app\nWS_IS_PREMIUM=1\n' \
        >"${sp_dir}/cfg_app/apps.d/torrent/auth.env"

    sp_fault_ep=""
    sp_fault_kind=""
    ws_http_call() {
        local ep="$2" out="$4"
        if [[ "${ep}" == "${sp_fault_ep}" ]]; then
            case "${sp_fault_kind}" in
            invalid_json)
                printf 'not-valid-json\n' >"${out}"
                ;;
            701)
                printf '{"errorCode":701,"errorMessage":"expired"}\n' \
                    >"${out}"
                ;;
            err500_esc)
                printf '{"errorCode":500,"errorMessage":' >"${out}"
                printf '"\\u001b]0;SP_TITLE\\u0007\\u001b[31mSpBoom' >>"${out}"
                printf '\\u001b[0m"}\n' >>"${out}"
                ;;
            *)
                die "Unknown sp_fault_kind: ${sp_fault_kind}"
                ;;
            esac
            printf '200\n'
            return 0
        fi
        case "${ep}" in
        PortMap)
            cp "${sp_dir}/ok_pm.json" "${out}"
            ;;
        Inventory/locations)
            cp "${sp_dir}/ok_lo.json" "${out}"
            ;;
        Inventory/servers)
            cp "${sp_dir}/ok_sr.json" "${out}"
            ;;
        *)
            die "Unexpected endpoint: ${ep}"
            ;;
        esac
        printf '200\n'
    }

    # Count jq invocations on success: 1 each for fresh ws_select_node,
    # fresh ws_list_locations, and _ws_fetch_inventory.
    : >"${sp_jq_cnt}"
    PATH="${sp_dir}/bin:${PATH}" ws_select_node "1:2:3:sp" "NL" 1 0 "" \
        "${sp_dir}/fresh_sel.json"
    _assert_eq "1" "$(wc -l <"${sp_jq_cnt}")" \
        "fresh ws_select_node invokes jq exactly once"
    _assert_eq "nl-1.windscribe.com" \
        "$(jq -r '.host' "${sp_dir}/fresh_sel.json")" \
        "fresh ws_select_node selects expected host"

    : >"${sp_jq_cnt}"
    PATH="${sp_dir}/bin:${PATH}" ws_list_locations "${sp_dir}/cfg" 1 "NL" \
        >"${sp_dir}/fresh_loc.out"
    _assert_eq "1" "$(wc -l <"${sp_jq_cnt}")" \
        "fresh ws_list_locations invokes jq exactly once"
    _assert_contains "$(<"${sp_dir}/fresh_loc.out")" "nl-1.windscribe.com" \
        "fresh ws_list_locations renders expected row"

    : >"${sp_jq_cnt}"
    PATH="${sp_dir}/bin:${PATH}" _ws_fetch_inventory "1:2:3:sp" \
        "${sp_dir}/fi_pm.json" "${sp_dir}/fi_lo.json" "${sp_dir}/fi_sr.json"
    _assert_eq "1" "$(wc -l <"${sp_jq_cnt}")" \
        "_ws_fetch_inventory invokes jq exactly once on success"

    # Single-endpoint invalid JSON faults on fresh ws_select_node and
    # ws_list_locations (verifying exact endpoint diagnostic and empty stdout).
    sp_out="${sp_dir}/fault.out"
    sp_err="${sp_dir}/fault.err"
    sp_sel="${sp_dir}/fault_sel.json"
    for sp_ep in "PortMap" "Inventory/locations" "Inventory/servers"; do
        sp_fault_ep="${sp_ep}"
        sp_fault_kind="invalid_json"
        printf 'stale\n' >"${sp_sel}"
        if (ws_select_node "1:2:3:sp" "NL" 1 0 "" "${sp_sel}") \
            2>"${sp_err}"; then
            die "Expected fresh ws_select_node to fail on ${sp_ep} bad JSON"
        fi
        _assert_contains "$(<"${sp_err}")" \
            "Invalid JSON returned from ${sp_ep}" \
            "fresh ws_select_node invalid JSON (${sp_ep})"
        [[ ! -s "${sp_sel}" ]] ||
            die "fresh ws_select_node should leave out_file empty on fault"

        if (ws_list_locations "${sp_dir}/cfg" 0 "") \
            >"${sp_out}" 2>"${sp_err}"; then
            die "Expected ws_list_locations to fail on ${sp_ep} bad JSON"
        fi
        _assert_contains "$(<"${sp_err}")" \
            "Invalid JSON returned from ${sp_ep}" \
            "ws_list_locations invalid JSON (${sp_ep})"
        [[ ! -s "${sp_out}" ]] ||
            die "ws_list_locations must not print table header on ${sp_ep} err"
    done

    # 701 with slot-specific login_cmd on fresh ws_select_node and
    # ws_list_locations.
    sp_fault_ep="Inventory/locations"
    sp_fault_kind="701"
    if (ws_select_node "1:2:3:sp" "NL" 1 0 "" "${sp_sel}" "" \
        "gcm p2p login") 2>"${sp_err}"; then
        die "Expected fresh ws_select_node 701 p2p to fail"
    fi
    _assert_contains "$(<"${sp_err}")" \
        "run 'gcm p2p login' to re-authenticate." \
        "fresh ws_select_node 701 p2p hint"

    if (ws_select_node "1:2:3:sp" "NL" 1 0 "" "${sp_sel}" "" \
        "gcm app login torrent") 2>"${sp_err}"; then
        die "Expected fresh ws_select_node 701 app to fail"
    fi
    _assert_contains "$(<"${sp_err}")" \
        "run 'gcm app login torrent' to re-authenticate." \
        "fresh ws_select_node 701 app hint"

    if (ws_list_locations "${sp_dir}/cfg_p2p" 0 "") \
        >"${sp_out}" 2>"${sp_err}"; then
        die "Expected ws_list_locations 701 p2p to fail"
    fi
    _assert_contains "$(<"${sp_err}")" \
        "run 'gcm p2p login' to re-authenticate." \
        "ws_list_locations 701 p2p hint"
    [[ ! -s "${sp_out}" ]] ||
        die "ws_list_locations must not print table header on 701"

    if (ws_list_locations "${sp_dir}/cfg_app/apps.d/torrent" 0 "") \
        >"${sp_out}" 2>"${sp_err}"; then
        die "Expected ws_list_locations 701 app to fail"
    fi
    _assert_contains "$(<"${sp_err}")" \
        "run 'gcm app login torrent' to re-authenticate." \
        "ws_list_locations 701 app hint"
    [[ ! -s "${sp_out}" ]] ||
        die "ws_list_locations must not print table header on app 701"

    # Sanitized 500 errorMessage on fresh ws_select_node and ws_list_locations.
    sp_fault_ep="Inventory/servers"
    sp_fault_kind="err500_esc"
    sp_err_sel="${sp_dir}/err500_sel.err"
    sp_err_loc="${sp_dir}/err500_loc.err"
    if (ws_select_node "1:2:3:sp" "NL" 1 0 "" "${sp_sel}") \
        2>"${sp_err_sel}"; then
        die "Expected fresh ws_select_node 500 to fail"
    fi
    if (ws_list_locations "${sp_dir}/cfg" 0 "") \
        >"${sp_out}" 2>"${sp_err_loc}"; then
        die "Expected ws_list_locations 500 to fail"
    fi
    [[ ! -s "${sp_out}" ]] ||
        die "ws_list_locations must not print table header on 500"

    python3 - "${sp_err_sel}" "${sp_err_loc}" <<'PY'
import pathlib
import sys

for name, path in [
    ("ws_select_node", sys.argv[1]),
    ("ws_list_locations", sys.argv[2]),
]:
    data = pathlib.Path(path).read_bytes()
    assert b"\x1b" not in data, f"{name} contained ESC: {data!r}"
    assert b"\x07" not in data, f"{name} contained BEL: {data!r}"
    text = data.decode("utf-8")
    assert "Inventory fetch failed on Inventory/servers (500): " in text, text
    assert "SpBoom" in text and "SP_TITLE" not in text, text
PY
)

printf 'All test_windscribe_api.sh tests passed.\n'
