#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools curl jq openssl

tmp_dir=""
test_init_sandbox

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/windscribe_api.sh
source "${REPO_ROOT}/lib/windscribe_api.sh"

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

# 5c. AmneziaWG preset ASCII validation edge cases & O(1) jq invocation count.
awg_srv_dir="${tmp_dir}/awg_custom"
create_directory "${awg_srv_dir}"
awg_srv_port_f="${awg_srv_dir}/port"
awg_srv_body="${awg_srv_dir}/body.json"
printf '{"data":{"params":[]}}\n' >"${awg_srv_body}"
awg_srv_pid=""
_stop_awg_srv() {
    if [[ -n "${awg_srv_pid}" ]]; then
        kill "${awg_srv_pid}" 2>/dev/null || true
        wait "${awg_srv_pid}" 2>/dev/null || true
    fi
}
gcm_push_trap "_stop_awg_srv"
python3 - "${awg_srv_port_f}" "${awg_srv_body}" <<'PY' &
import http.server
import pathlib
import socketserver
import sys

port_path = pathlib.Path(sys.argv[1])
body_path = pathlib.Path(sys.argv[2])


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        data = body_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
port_path.write_text(str(srv.server_address[1]))
srv.serve_forever()
PY
awg_srv_pid="$!"
for ((_i = 0; _i < 50; _i++)); do
    if [[ -s "${awg_srv_port_f}" ]]; then
        break
    fi
    sleep 0.05
done
[[ -s "${awg_srv_port_f}" ]] || die "Custom AWG test server failed to start"
awg_srv_url="http://127.0.0.1:$(<"${awg_srv_port_f}")"

python3 - "${awg_srv_body}" <<'PY'
import json
import pathlib
import sys

payload = {
    "data": {
        "params": [
            {"id": 123, "title": "NonStringId"},
            {"id": "non_str_title", "title": None},
            {
                "id": "ok_4096",
                "title": "Exact4096",
                "H1": "100",
                "I4": "a" * 4096,
            },
            {
                "id": "",
                "title": "",
                "H1": "",
                "I1": "",
            },
            {
                "id": "bad_embed",
                "title": "EmbedNL",
                "I1": "bad\nline",
            },
            {
                "id": "bad_trail",
                "title": "TrailNL",
                "H1": "100-200\n",
            },
            {
                "id": "bad_utf8",
                "title": "NonAscii",
                "I2": "caf\u00e9",
            },
            {
                "id": "bad_4097",
                "title": "TooLong",
                "I3": "a" * 4097,
            },
            {
                "id": "bad\tid",
                "title": "BadIdTitle",
                "H1": "1",
            },
            {
                "id": "bad_title_id",
                "title": "bad\rtitle",
                "I1": "also\nbad",
            },
        ]
    }
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(payload))
PY

awg_edge_out="${awg_srv_dir}/edge_out.json"
awg_edge_warn="${awg_srv_dir}/edge_warn.log"
awg_edge_err=""
WS_API_BASE="${awg_srv_url}" \
    ws_fetch_awg_params "${SESSION_AUTH_HASH}" "${awg_edge_out}" \
    awg_edge_err 2>"${awg_edge_warn}"
_assert_eq "" "${awg_edge_err}" "edge fetch err empty"
_assert_eq "2" "$(jq -r '.params | length' "${awg_edge_out}")" \
    "edge fetch keeps 4096-byte and empty-string presets"
_assert_eq "ok_4096" "$(jq -r '.params[0].id' "${awg_edge_out}")" \
    "4096-byte preset kept"
_assert_eq "" "$(jq -r '.params[1].id' "${awg_edge_out}")" \
    "empty-string preset kept"

expected_warns="$(
    cat <<EOF
[${0##*/}] WARNING: Dropping AWG preset 'EmbedNL' (non-printable I1).
[${0##*/}] WARNING: Dropping AWG preset 'TrailNL' (non-printable H1).
[${0##*/}] WARNING: Dropping AWG preset 'NonAscii' (non-printable I2).
[${0##*/}] WARNING: Dropping AWG preset 'TooLong' (non-printable I3).
[${0##*/}] WARNING: Dropping AWG preset (non-printable ID).
[${0##*/}] WARNING: Dropping AWG preset (non-printable TITLE).
EOF
)"
_assert_eq "${expected_warns}" "$(<"${awg_edge_warn}")" \
    "edge fetch warnings match exact format and order"

# All-invalid payload fails with expected error string.
printf '{"data":{"params":[{"id":"x","title":"y","I1":"a\\nb"}]}}\n' \
    >"${awg_srv_body}"
awg_empty_err=""
if WS_API_BASE="${awg_srv_url}" \
    ws_fetch_awg_params "${SESSION_AUTH_HASH}" \
    "${awg_srv_dir}/empty_out.json" awg_empty_err 2>/dev/null; then
    die "Expected all-invalid AWG preset payload to fail"
fi
_assert_eq "no valid AmneziaWG presets returned" "${awg_empty_err}" \
    "all-invalid AWG payload error"

# O(1) jq invocation count regression test across 5 vs 25 presets.
jq_wrap_dir="${awg_srv_dir}/jq_wrap"
create_directory "${jq_wrap_dir}"
real_jq="$(command -v jq)"
jq_count_file="${awg_srv_dir}/jq_calls.log"
cat >"${jq_wrap_dir}/jq" <<SH
#!/usr/bin/env bash
printf '1\n' >>'${jq_count_file}'
exec '${real_jq}' "\$@"
SH
set_permissions 0755 "${jq_wrap_dir}/jq"

_count_awg_jq_calls() {
    local n_presets="$1"
    python3 - "${awg_srv_body}" "${n_presets}" <<'PY'
import json
import pathlib
import sys

n = int(sys.argv[2])
params = [
    {
        "id": f"p{i}",
        "title": f"Preset {i}",
        "countries": ["US"],
        "Jc": 4,
        "Jmin": 40,
        "Jmax": 70,
        "S1": 15,
        "S2": 30,
        "S3": 10,
        "S4": 16,
        "H1": "100-200",
        "H2": "300-400",
        "H3": "500-600",
        "H4": "700-800",
        "I1": "<b 0xc600>",
        "I2": "<t>",
    }
    for i in range(1, n + 1)
]
pathlib.Path(sys.argv[1]).write_text(json.dumps({"data": {"params": params}}))
PY
    : >"${jq_count_file}"
    local out_f="${awg_srv_dir}/cnt_${n_presets}.json"
    local err_v=""
    PATH="${jq_wrap_dir}:${PATH}" WS_API_BASE="${awg_srv_url}" \
        ws_fetch_awg_params "${SESSION_AUTH_HASH}" "${out_f}" err_v
    _assert_eq "" "${err_v}" "jq count fetch (${n_presets})"
    local out_len
    out_len="$("${real_jq}" -r '.params | length' "${out_f}")"
    _assert_eq "${n_presets}" "${out_len}" \
        "jq count output length (${n_presets})"
    wc -l <"${jq_count_file}"
}

jq_calls_5="$(_count_awg_jq_calls 5)"
jq_calls_25="$(_count_awg_jq_calls 25)"
_assert_eq "${jq_calls_5}" "${jq_calls_25}" \
    "jq invocation count stays constant across 5 and 25 presets"
if ((jq_calls_25 > 5)); then
    die "Expected O(1) jq calls (<=5), got ${jq_calls_25}"
fi
_stop_awg_srv
awg_srv_pid=""

# 5d. jq spawn-count & NUL-delimiter edge-case regression tests.
awg_reg_dir="${tmp_dir}/awg_reg"
create_directory "${awg_reg_dir}"
reg_presets="${awg_reg_dir}/presets.json"
reg_meta="${awg_reg_dir}/meta.txt"
printf 'api\n\n' >"${reg_meta}"
cat >"${reg_presets}" <<'JSON'
{
  "fetched_at": 1700000000,
  "params": [
    {
      "id": "p_edge",
      "title": "Spaced  Title",
      "jc": 4,
      "jmin": 40,
      "jmax": 70,
      "s1": 15,
      "s2": 30,
      "s3": 0,
      "s4": 16,
      "h1": "100-200",
      "h2": "",
      "h3": "300-400",
      "h4": "",
      "i1": "",
      "i2": "  <r 4>  ",
      "i3": "",
      "i4": "",
      "i5": "<t>"
    }
  ]
}
JSON

reg_out_no_ovr="${awg_reg_dir}/res_no_ovr.json"
: >"${jq_count_file}"
PATH="${jq_wrap_dir}:${PATH}" \
    ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_reg_dir}" \
    "p_edge" "" "${reg_out_no_ovr}" 1 "${reg_presets}" "${reg_meta}"
reg_cnt_no_ovr="$(wc -l <"${jq_count_file}")"
if ((reg_cnt_no_ovr > 2)); then
    die "Expected <=2 jq calls in ws_resolve_awg_preset (no ovr), got" \
        "${reg_cnt_no_ovr}"
fi
_assert_eq "Spaced  Title" "$("${real_jq}" -r '.title' "${reg_out_no_ovr}")" \
    "title with spaces preserved"
_assert_eq "" "$("${real_jq}" -r '.h2' "${reg_out_no_ovr}")" \
    "empty h2 preserved"
_assert_eq "300-400" "$("${real_jq}" -r '.h3' "${reg_out_no_ovr}")" \
    "h3 after empty h2 not shifted"
_assert_eq "" "$("${real_jq}" -r '.i1' "${reg_out_no_ovr}")" \
    "empty i1 preserved"
_assert_eq "  <r 4>  " "$("${real_jq}" -r '.i2' "${reg_out_no_ovr}")" \
    "i2 with leading/trailing spaces preserved"
_assert_eq "<t>" "$("${real_jq}" -r '.i5' "${reg_out_no_ovr}")" \
    "i5 after empty i3/i4 not shifted"
_assert_eq "[]" "$("${real_jq}" -c '.overrides' "${reg_out_no_ovr}")" \
    "empty overrides array"

reg_out_ovr="${awg_reg_dir}/res_ovr.json"
: >"${jq_count_file}"
PATH="${jq_wrap_dir}:${PATH}" \
    WS_AWG_JC=7 WS_AWG_I1="<r 8>" WS_AWG_I5="<c>" \
    ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_reg_dir}" \
    "p_edge" "" "${reg_out_ovr}" 1 "${reg_presets}" "${reg_meta}"
reg_cnt_ovr="$(wc -l <"${jq_count_file}")"
if ((reg_cnt_ovr > 2)); then
    die "Expected <=2 jq calls in ws_resolve_awg_preset (ovr), got" \
        "${reg_cnt_ovr}"
fi
_assert_eq '["WS_AWG_JC","WS_AWG_I1","WS_AWG_I5"]' \
    "$("${real_jq}" -c '.overrides' "${reg_out_ovr}")" \
    "overrides array order and values preserved"
_assert_eq "7" "$("${real_jq}" -r '.jc' "${reg_out_ovr}")" \
    "overridden jc preserved"
_assert_eq "<r 8>" "$("${real_jq}" -r '.i1' "${reg_out_ovr}")" \
    "overridden i1 preserved"
_assert_eq "<c>" "$("${real_jq}" -r '.i5' "${reg_out_ovr}")" \
    "overridden i5 preserved"

# _apply_outer_wg_link jq spawn count, config output, and combined counts.
reg_priv="${awg_reg_dir}/priv.key"
reg_psk="${awg_reg_dir}/psk.key"
printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${reg_priv}"
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' >"${reg_psk}"
reg_peer="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
reg_conf_cap="${awg_reg_dir}/captured.conf"

(
    gcm_init_traps
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"
    _run_wg_kind() {
        cp -- "${4}" "${reg_conf_cap}"
        return 0
    }

    : >"${jq_count_file}"
    PATH="${jq_wrap_dir}:${PATH}" \
        _apply_outer_wg_link "ws-inet" "amneziawg" "0x51801" \
        "${reg_priv}" "${reg_psk}" "${reg_peer}" \
        "198.51.100.1" "51820" "0.0.0.0/0" "${reg_out_ovr}"
    apply_cnt="$(wc -l <"${jq_count_file}")"
    _assert_eq "1" "${apply_cnt}" "_apply_outer_wg_link spawns exactly 1 jq"

    : >"${jq_count_file}"
    PATH="${jq_wrap_dir}:${PATH}" \
        WS_AWG_JC=7 WS_AWG_I1="<r 8>" WS_AWG_I5="<c>" \
        ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_reg_dir}" \
        "p_edge" "" "${reg_out_ovr}" 1 "${reg_presets}" "${reg_meta}"
    PATH="${jq_wrap_dir}:${PATH}" \
        _apply_outer_wg_link "ws-inet" "amneziawg" "0x51801" \
        "${reg_priv}" "${reg_psk}" "${reg_peer}" \
        "198.51.100.1" "51820" "0.0.0.0/0" "${reg_out_ovr}"
    single_cnt="$(wc -l <"${jq_count_file}")"
    _assert_eq "3" "${single_cnt}" "single-tunnel bringup spawns 3 jq"

    PATH="${jq_wrap_dir}:${PATH}" \
        _apply_outer_wg_link "ws-p2p" "amneziawg" "0x51802" \
        "${reg_priv}" "${reg_psk}" "${reg_peer}" \
        "198.51.100.2" "51820" "0.0.0.0/0" "${reg_out_ovr}"
    dual_cnt="$(wc -l <"${jq_count_file}")"
    _assert_eq "4" "${dual_cnt}" "dual-tunnel init spawns 4 jq"
)

reg_conf_txt="$(<"${reg_conf_cap}")"
[[ "${reg_conf_txt}" == *$'Jc = 7\n'* &&
    "${reg_conf_txt}" == *$'H1 = 100-200\n'* &&
    "${reg_conf_txt}" == *$'H3 = 300-400\n'* &&
    "${reg_conf_txt}" == *$'I1 = <r 8>\n'* &&
    "${reg_conf_txt}" == *$'I2 =   <r 4>  \n'* &&
    "${reg_conf_txt}" == *$'I5 = <c>\n'* &&
    "${reg_conf_txt}" != *$'H2 ='* &&
    "${reg_conf_txt}" != *$'I3 ='* ]] ||
    die "Captured AWG config missing expected fields: ${reg_conf_txt}"

# Delimiter edge cases: embedded/trailing newlines, tabs, and NUL rejection.
reg_bad_nl="${awg_reg_dir}/bad_nl.json"
printf '%s\n' \
    '{"params":[{"id":"p1","title":"NL","jc":4,"jmin":40,"jmax":70,' \
    '"i2":"line1\nline2","i3":"ok"}]}' >"${reg_bad_nl}"
reg_err_log="${awg_reg_dir}/err.log"
if (ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_reg_dir}" \
    "p1" "" "${awg_reg_dir}/bad.out" 1 "${reg_bad_nl}" "${reg_meta}") \
    2>"${reg_err_log}"; then
    die "ws_resolve_awg_preset should reject embedded newline in i2"
fi
[[ "$(<"${reg_err_log}")" == *"Invalid AWG I2"* ]] ||
    die "Unexpected error for embedded newline: $(<"${reg_err_log}")"

reg_bad_trail="${awg_reg_dir}/bad_trail.json"
printf '%s\n' \
    '{"params":[{"id":"p1","title":"Trail","jc":4,"jmin":40,"jmax":70,' \
    '"i1":"<t>\n"}]}' >"${reg_bad_trail}"
if (ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_reg_dir}" \
    "p1" "" "${awg_reg_dir}/bad.out" 1 "${reg_bad_trail}" "${reg_meta}") \
    2>"${reg_err_log}"; then
    die "ws_resolve_awg_preset should reject trailing newline in i1"
fi
[[ "$(<"${reg_err_log}")" == *"Invalid AWG I1"* ]] ||
    die "Unexpected error for trailing newline: $(<"${reg_err_log}")"

reg_bad_tab="${awg_reg_dir}/bad_tab.json"
printf '%s\n' \
    '{"params":[{"id":"p1","title":"Tab","jc":4,"jmin":40,"jmax":70,' \
    '"i2":"a\tb","i3":"ok"}]}' >"${reg_bad_tab}"
if (ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_reg_dir}" \
    "p1" "" "${awg_reg_dir}/bad.out" 1 "${reg_bad_tab}" "${reg_meta}") \
    2>"${reg_err_log}"; then
    die "ws_resolve_awg_preset should reject tab in i2"
fi
[[ "$(<"${reg_err_log}")" == *"Invalid AWG I2"* ]] ||
    die "Unexpected error for tab in i2: $(<"${reg_err_log}")"

reg_bad_nul="${awg_reg_dir}/bad_nul.json"
printf '%s\n' \
    '{"params":[{"id":"p1","title":"Nul","jc":4,"jmin":40,"jmax":70,' \
    '"i3":"abc\u0000def"}]}' >"${reg_bad_nul}"
if (ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${awg_reg_dir}" \
    "p1" "" "${awg_reg_dir}/bad.out" 1 "${reg_bad_nul}" "${reg_meta}") \
    2>"${reg_err_log}"; then
    die "ws_resolve_awg_preset should reject embedded NUL byte"
fi
[[ "$(<"${reg_err_log}")" == *"NUL byte in field"* ]] ||
    die "Unexpected error for NUL byte: $(<"${reg_err_log}")"

# _apply_outer_wg_link rejects embedded/trailing newlines & NUL before mktemp.
reg_apply_tmp="${awg_reg_dir}/apply_tmp"
create_directory "${reg_apply_tmp}"
reg_apply_nl="${awg_reg_dir}/apply_nl.json"
printf '{"jc":4,"jmin":40,"jmax":70,"i2":"line1\\nline2","i3":"ok"}\n' \
    >"${reg_apply_nl}"
if (
    gcm_init_traps
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"
    _run_wg_kind() { return 0; }
    TMPDIR="${reg_apply_tmp}" \
        _apply_outer_wg_link "ws-inet" "amneziawg" "0x51801" \
        "${reg_priv}" "${reg_psk}" "${reg_peer}" \
        "198.51.100.1" "51820" "0.0.0.0/0" "${reg_apply_nl}"
) 2>"${reg_err_log}"; then
    die "_apply_outer_wg_link should reject embedded newline in i2"
fi
[[ "$(<"${reg_err_log}")" == *"Non-printable AmneziaWG field I2"* ]] ||
    die "Unexpected _apply_outer_wg_link NL error: $(<"${reg_err_log}")"
_assert_eq "" "$(ls -A "${reg_apply_tmp}")" \
    "no temp dir leaked on _apply_outer_wg_link NL error"

reg_apply_nul="${awg_reg_dir}/apply_nul.json"
printf '{"jc":4,"jmin":40,"jmax":70,"i3":"abc\\u0000def"}\n' \
    >"${reg_apply_nul}"
if (
    gcm_init_traps
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"
    _run_wg_kind() { return 0; }
    TMPDIR="${reg_apply_tmp}" \
        _apply_outer_wg_link "ws-inet" "amneziawg" "0x51801" \
        "${reg_priv}" "${reg_psk}" "${reg_peer}" \
        "198.51.100.1" "51820" "0.0.0.0/0" "${reg_apply_nul}"
) 2>"${reg_err_log}"; then
    die "_apply_outer_wg_link should reject embedded NUL byte"
fi
[[ "$(<"${reg_err_log}")" == *"NUL byte in AWG field"* ]] ||
    die "Unexpected _apply_outer_wg_link NUL error: $(<"${reg_err_log}")"
_assert_eq "" "$(ls -A "${reg_apply_tmp}")" \
    "no temp dir leaked on _apply_outer_wg_link NUL error"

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

# 9. Parallel latency benchmark & dual-tunnel prefetch overlap (--delay-ms 400).
delay_pf="${tmp_dir}/delay.port"
delay_pid=""
_start_extra_mock "${delay_pf}" delay_pid --delay-ms 400
delay_trap=""
gcm_push_trap "_stop_pid ${delay_pid}" delay_trap
delay_base="http://127.0.0.1:$(<"${delay_pf}")"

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
_stop_pid "${delay_pid}"
gcm_disarm_trap "${delay_trap}"

# 10. Deterministic single-endpoint error diagnostics in _ws_fetch_inventory.
_assert_inv_fault() {
    local spec="$1"
    local expected_substr="$2"
    local label="$3"
    local f_pf="${tmp_dir}/fault_${label}.port"
    local f_pid=""
    _start_extra_mock "${f_pf}" f_pid --fail-endpoint "${spec}"
    local f_base=""
    f_base="http://127.0.0.1:$(<"${f_pf}")"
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
    "Invalid JSON returned from Inventory/locations" "json"
_assert_inv_fault "/Inventory/servers:701" \
    "Windscribe session expired (701)" "err701"
_assert_inv_fault "/Inventory/servers:error500" \
    "Inventory fetch failed on Inventory/servers (500): Injected error" \
    "err500"

# 11. Terminal escape sequence sanitization (CWE-150).
esc_dir="${tmp_dir}/esc_test"
create_directory "${esc_dir}" "${esc_dir}/cfg" "${esc_dir}/st"
cat >"${esc_dir}/cfg/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-sess-hash
DEVICE_ID_INET=dev-esc-test
WS_IS_PREMIUM=1
EOF
printf 'WS_PROTOCOL=amneziawg\nWS_AWG_PRESET=p_ok\n' \
    >"${esc_dir}/cfg/config.env"
esc_port_f="${esc_dir}/port"
esc_mode_f="${esc_dir}/mode"
printf 'normal\n' >"${esc_mode_f}"
esc_pid=""
_stop_esc_srv() {
    if [[ -n "${esc_pid}" ]]; then
        kill "${esc_pid}" 2>/dev/null || true
        wait "${esc_pid}" 2>/dev/null || true
    fi
}
gcm_push_trap "_stop_esc_srv"
python3 - "${esc_port_f}" "${esc_mode_f}" <<'PY' &
import http.server
import json
import pathlib
import socketserver
import sys
from urllib.parse import urlparse

port_path = pathlib.Path(sys.argv[1])
mode_path = pathlib.Path(sys.argv[2])


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        mode = mode_path.read_text().strip()
        if mode == "err":
            return self._send(
                {
                    "errorCode": 500,
                    "errorMessage": (
                        "\x1b]0;ERR_TITLE\x07\x1b[31mBadErr\x1b[0m"
                    ),
                }
            )
        if path == "/PortMap":
            return self._send(
                {
                    "data": {
                        "portmap": [
                            {
                                "heading": "WireGuard",
                                "use": "ip3",
                                "ports": ["443"],
                            }
                        ]
                    }
                }
            )
        if path == "/Inventory/locations":
            return self._send(
                {
                    "data": {
                        "locations": [
                            {
                                "id": 1,
                                "name": "US",
                                "country_code": "\x1b[33mUS\x1b[0m",
                                "short_name": "US",
                                "datacenters": [
                                    {
                                        "id": 10,
                                        "city": (
                                            "\x1b]0;INERT_LOC_TITLE\x07"
                                            "TestCity"
                                        ),
                                        "nick": "\x1b[31mINERT_NICK\x1b[0m",
                                        "iata": "TST",
                                        "status": 1,
                                        "p2p": 1,
                                        "premium": 0,
                                        "wg_pubkey": "A" * 43 + "=",
                                    }
                                ],
                            },
                            {
                                "id": 2,
                                "name": "DE",
                                "country_code": "DE",
                                "short_name": "DE",
                                "datacenters": [
                                    {
                                        "id": 20,
                                        "city": "M\u00fcnchen",
                                        "nick": "Z\u00fcrich",
                                        "iata": "MUC",
                                        "status": 1,
                                        "p2p": 1,
                                        "premium": 0,
                                        "wg_pubkey": "A" * 43 + "=",
                                    }
                                ],
                            },
                        ]
                    }
                }
            )
        if path == "/Inventory/servers":
            return self._send(
                {
                    "data": {
                        "servers": [
                            {
                                "id": 100,
                                "host": "\x1b[32mtest.ws.example\x1b[0m",
                                "ip": "198.51.100.70\x07",
                                "ip3": "198.51.100.71\x1b[0m",
                                "dc_id": 10,
                                "net_load": 10,
                            },
                            {
                                "id": 101,
                                "host": "muc.ws.example",
                                "ip": "198.51.100.72",
                                "ip3": "198.51.100.73",
                                "dc_id": 20,
                                "net_load": 12,
                            },
                        ]
                    }
                }
            )
        if path == "/UnblockParams/amneziawg":
            return self._send(
                {
                    "data": {
                        "params": [
                            {
                                "id": "p_ok",
                                "title": "SafePreset",
                                "countries": ["US"],
                                "Jc": 4,
                                "Jmin": 40,
                                "Jmax": 70,
                                "S1": 15,
                                "S2": 30,
                                "S3": 0,
                                "S4": 0,
                                "H1": "100",
                                "H2": "200",
                                "H3": "300",
                                "H4": "400",
                                "I1": "<t>",
                            },
                            {
                                "id": "p_empty",
                                "title": "NoCountries",
                                "countries": None,
                                "Jc": 4,
                                "Jmin": 40,
                                "Jmax": 70,
                                "S1": 15,
                                "S2": 30,
                                "S3": 0,
                                "S4": 0,
                                "H1": "100",
                                "H2": "200",
                                "H3": "300",
                                "H4": "400",
                                "I1": "<t>",
                            },
                            {
                                "id": "p_bad_c",
                                "title": "BadCountries",
                                "countries": [
                                    "\x1b]0;INERT_AWG_TITLE\x07US"
                                ],
                                "Jc": 4,
                                "Jmin": 40,
                                "Jmax": 70,
                                "S1": 15,
                                "S2": 30,
                                "S3": 0,
                                "S4": 0,
                                "H1": "100",
                                "H2": "200",
                                "H3": "300",
                                "H4": "400",
                                "I1": "<t>",
                            },
                        ]
                    }
                }
            )
        return self._send({"errorCode": 404, "errorMessage": "Not found"})

    def log_message(self, *args):
        pass


srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
port_path.write_text(str(srv.server_address[1]))
srv.serve_forever()
PY
esc_pid="$!"
for ((_i = 0; _i < 50; _i++)); do
    if [[ -s "${esc_port_f}" ]]; then
        break
    fi
    sleep 0.05
done
[[ -s "${esc_port_f}" ]] || die "Escape test server failed to start"
esc_url="http://127.0.0.1:$(<"${esc_port_f}")"

loc_bytes_f="${esc_dir}/loc.out"
WS_API_BASE="${esc_url}" ws_list_locations "${esc_dir}/cfg" 0 >"${loc_bytes_f}"

awg_bytes_f="${esc_dir}/awg.out"
awg_warn_f="${esc_dir}/awg.err"
config_load "${esc_dir}/cfg"
WS_API_BASE="${esc_url}" ws_list_awg_presets "${esc_dir}/cfg" "${esc_dir}/st" \
    >"${awg_bytes_f}" 2>"${awg_warn_f}"

printf 'err\n' >"${esc_mode_f}"
awg_api_err=""
if WS_API_BASE="${esc_url}" ws_fetch_awg_params "valid-sess-hash" \
    "${esc_dir}/err_awg.json" awg_api_err 2>/dev/null; then
    die "Expected ws_fetch_awg_params to fail on error500"
fi
inv_err_f="${esc_dir}/inv.err"
if (WS_API_BASE="${esc_url}" _ws_fetch_inventory "valid-sess-hash" \
    "${esc_dir}/e_pm.json" "${esc_dir}/e_lo.json" \
    "${esc_dir}/e_sr.json") 2>"${inv_err_f}"; then
    die "Expected _ws_fetch_inventory to fail on error500"
fi

python3 - "${loc_bytes_f}" "${awg_bytes_f}" "${awg_warn_f}" \
    "${inv_err_f}" "${awg_api_err}" <<'PY'
import pathlib
import sys

loc_b = pathlib.Path(sys.argv[1]).read_bytes()
awg_b = pathlib.Path(sys.argv[2]).read_bytes()
warn_b = pathlib.Path(sys.argv[3]).read_bytes()
inv_err_b = pathlib.Path(sys.argv[4]).read_bytes()
awg_err_b = sys.argv[5].encode()

for name, data in [
    ("ws_list_locations", loc_b),
    ("ws_list_awg_presets", awg_b),
    ("awg_warn", warn_b),
    ("_ws_check_api_json", inv_err_b),
    ("ws_fetch_awg_params_err", awg_err_b),
]:
    assert b"\x1b" not in data, f"{name} contained ESC byte: {data!r}"
    assert b"\x07" not in data, f"{name} contained BEL byte: {data!r}"

loc_s = loc_b.decode("utf-8")
assert "TestCity" in loc_s and "INERT_LOC_TITLE" not in loc_s, loc_s
assert "INERT_NICK" in loc_s and "test.ws.example" in loc_s, loc_s
assert "M\u00fcnchen" in loc_s and "Z\u00fcrich" in loc_s, loc_s

awg_s = awg_b.decode("utf-8")
assert "SafePreset" in awg_s and "NoCountries" in awg_s, awg_s
assert "BadCountries" not in awg_s and "INERT_AWG_TITLE" not in awg_s, awg_s
assert "p_empty" in awg_s and " - " in awg_s, awg_s

warn_s = warn_b.decode("utf-8")
assert "Dropping AWG preset 'BadCountries' (non-printable COUNTRIES)." in warn_s

assert b"BadErr" in inv_err_b and b"ERR_TITLE" not in inv_err_b, inv_err_b
assert b"BadErr" in awg_err_b and b"ERR_TITLE" not in awg_err_b, awg_err_b
PY

_stop_esc_srv
esc_pid=""

# 11. Regression tests for ws_select_node: single jq spawn, equal load/weight
# tie-breaking, strict dc_id type matching, and invalid-field validation.
reg_dir="${tmp_dir}/reg_select"
create_directory "${reg_dir}/inv" "${reg_dir}/bin"
valid_wg_pub="QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="

cat >"${reg_dir}/inv/portmap.json" <<'JSON'
{"data":{"portmap":[{"heading":"WireGuard","use":"ip3","ports":["443"]}]}}
JSON

cat >"${reg_dir}/inv/locs.json" <<JSON
{"data":{"locations":[{"country_code":"NL","short_name":"nl","name":"NL",
"datacenters":[{"id":100,"city":"Amsterdam","nick":"ams","iata":"AMS",
"status":1,"p2p":1,"premium":0,"wg_pubkey":"${valid_wg_pub}"}]}]}}
JSON

cat >"${reg_dir}/inv/srvs.json" <<'JSON'
{"data":{"amneziawg_config_id":"p1","servers":[
{"dc_id":"100","host":"nl-str-dc.windscribe.com","ip":"198.51.100.1",
"ip3":"198.51.100.2","net_load":1,"weight":999,"fd":0,"ipv6":1},
{"dc_id":null,"host":"nl-null-dc.windscribe.com","ip":"198.51.100.3",
"ip3":"198.51.100.4","net_load":1,"weight":999,"fd":0,"ipv6":1},
{"dc_id":100,"host":"nl-z.windscribe.com","ip":"198.51.100.10",
"ip3":"198.51.100.11","net_load":20,"weight":50,"fd":0,"ipv6":1},
{"dc_id":100,"host":"nl-a.windscribe.com","ip":"198.51.100.12",
"ip3":"198.51.100.13","net_load":20,"weight":50,"fd":0,"ipv6":1},
{"dc_id":100,"host":"nl-m.windscribe.com","ip":"198.51.100.14",
"ip3":"198.51.100.15","net_load":20,"weight":50,"fd":0,"ipv6":0}
]}}
JSON

jq_real="$(command -v jq)"
jq_count_f="${reg_dir}/jq.count"
cat >"${reg_dir}/bin/jq" <<SH
#!/usr/bin/env bash
printf '1\n' >>"${jq_count_f}"
exec "${jq_real}" "\$@"
SH
set_permissions 0755 "${reg_dir}/bin/jq"

: >"${jq_count_f}"
reg_out="${reg_dir}/sel.json"
PATH="${reg_dir}/bin:${PATH}" ws_select_node "valid-sess-hash" "NL" 1 0 "" \
    "${reg_out}" "${reg_dir}/inv"
_assert_eq "1" "$(wc -l <"${jq_count_f}")" \
    "ws_select_node invokes jq exactly once"
_assert_eq "nl-a.windscribe.com" "$(jq -r '.host' "${reg_out}")" \
    "equal load/weight host tie-break and strict dc_id type match"
_assert_eq "198.51.100.13" "$(jq -r '.endpoint_ip' "${reg_out}")" \
    "selected endpoint_ip parity"
_assert_eq "null" "$(jq -r '.net_load // "null"' "${reg_out}")" \
    "net_load omitted from selected JSON"
_assert_eq "null" "$(jq -r '.weight // "null"' "${reg_out}")" \
    "weight omitted from selected JSON"

# Missing match leaves pre-existing out_file empty and dies with expected msg.
printf 'stale\n' >"${reg_out}"
reg_err="${reg_dir}/err.txt"
if (ws_select_node "valid-sess-hash" "NO_SUCH_LOC" 1 0 "" \
    "${reg_out}" "${reg_dir}/inv") 2>"${reg_err}"; then
    die "Expected missing match to fail"
fi
[[ ! -s "${reg_out}" ]] || die "Expected out_file to be empty on no match"
reg_err_txt="$(<"${reg_err}")"
[[ "${reg_err_txt}" == *"No eligible Windscribe WireGuard server"* ]] &&
    [[ "${reg_err_txt}" == *"--location"* ]] &&
    [[ "${reg_err_txt}" == *"WS_LOCATION"* ]] &&
    [[ "${reg_err_txt}" == *"WS_P2P_LOCATION"* ]] &&
    [[ "${reg_err_txt}" == *"apps.d/<name>.conf"* ]] ||
    die "Unexpected no-match error: ${reg_err_txt}"

# Strict dc_id type rejection when only string/null dc_id servers exist.
create_directory "${reg_dir}/inv_str"
copy_file "${reg_dir}/inv/portmap.json" "${reg_dir}/inv_str/portmap.json"
copy_file "${reg_dir}/inv/locs.json" "${reg_dir}/inv_str/locs.json"
cat >"${reg_dir}/inv_str/srvs.json" <<'JSON'
{"data":{"servers":[
{"dc_id":"100","host":"nl-str-only.windscribe.com","ip":"198.51.100.1",
"ip3":"198.51.100.2","net_load":5,"weight":100,"fd":0},
{"dc_id":null,"host":"nl-null-only.windscribe.com","ip":"198.51.100.3",
"ip3":"198.51.100.4","net_load":5,"weight":100,"fd":0}
]}}
JSON
if (ws_select_node "valid-sess-hash" "NL" 1 0 "" \
    "${reg_out}" "${reg_dir}/inv_str") 2>/dev/null; then
    die "Expected string/null dc_id servers to be rejected"
fi
[[ ! -s "${reg_out}" ]] || die "Expected out_file empty on dc_id mismatch"

# Invalid-field validation failures (host, endpoint_ip, port, wg_pubkey).
create_directory "${reg_dir}/inv_bad_host"
copy_file "${reg_dir}/inv/portmap.json" "${reg_dir}/inv_bad_host/portmap.json"
copy_file "${reg_dir}/inv/locs.json" "${reg_dir}/inv_bad_host/locs.json"
cat >"${reg_dir}/inv_bad_host/srvs.json" <<'JSON'
{"data":{"servers":[{"dc_id":100,"host":"bad host!","ip":"198.51.100.1",
"ip3":"198.51.100.2","net_load":5,"weight":10,"fd":0}]}}
JSON
if (ws_select_node "valid-sess-hash" "NL" 1 0 "" \
    "${reg_out}" "${reg_dir}/inv_bad_host") 2>"${reg_err}"; then
    die "Expected invalid host to fail validation"
fi
[[ "$(<"${reg_err}")" == *"Invalid server host from API: bad host!"* ]] ||
    die "Unexpected invalid host error: $(<"${reg_err}")"

create_directory "${reg_dir}/inv_bad_ip"
copy_file "${reg_dir}/inv/portmap.json" "${reg_dir}/inv_bad_ip/portmap.json"
copy_file "${reg_dir}/inv/locs.json" "${reg_dir}/inv_bad_ip/locs.json"
cat >"${reg_dir}/inv_bad_ip/srvs.json" <<'JSON'
{"data":{"servers":[{"dc_id":100,"host":"nl-a.windscribe.com",
"ip":"198.51.100.1","ip3":"999.999.999.999","net_load":5,"fd":0}]}}
JSON
if (ws_select_node "valid-sess-hash" "NL" 1 0 "" \
    "${reg_out}" "${reg_dir}/inv_bad_ip") 2>"${reg_err}"; then
    die "Expected invalid endpoint_ip to fail validation"
fi
[[ "$(<"${reg_err}")" == *"Invalid endpoint_ip from API: 999.999.999.999"* ]] ||
    die "Unexpected invalid ip error: $(<"${reg_err}")"

if (ws_select_node "valid-sess-hash" "NL" 1 0 "70000" \
    "${reg_out}" "${reg_dir}/inv") 2>"${reg_err}"; then
    die "Expected invalid port to fail validation"
fi
[[ "$(<"${reg_err}")" == *"Invalid port from API: 70000"* ]] ||
    die "Unexpected invalid port error: $(<"${reg_err}")"

create_directory "${reg_dir}/inv_bad_key"
copy_file "${reg_dir}/inv/portmap.json" "${reg_dir}/inv_bad_key/portmap.json"
copy_file "${reg_dir}/inv/srvs.json" "${reg_dir}/inv_bad_key/srvs.json"
cat >"${reg_dir}/inv_bad_key/locs.json" <<'JSON'
{"data":{"locations":[{"country_code":"NL","short_name":"nl","name":"NL",
"datacenters":[{"id":100,"city":"Amsterdam","nick":"ams","iata":"AMS",
"status":1,"p2p":1,"premium":0,"wg_pubkey":"not-a-valid-key"}]}]}}
JSON
if (ws_select_node "valid-sess-hash" "NL" 1 0 "" \
    "${reg_out}" "${reg_dir}/inv_bad_key") 2>"${reg_err}"; then
    die "Expected invalid wg_pubkey to fail validation"
fi
[[ "$(<"${reg_err}")" == *"Invalid wg_pubkey from API."* ]] ||
    die "Unexpected invalid wg_pubkey error: $(<"${reg_err}")"

# Regression: remote API error output must strip OSC/control sequences.
(
    gcm_init_traps
    san_dir=""
    gcm_mktemp_dir san_dir
    san_port_f="${san_dir}/port"
    san_pid=""
    _stop_san_mock() {
        if [[ -n "${san_pid}" ]]; then
            kill "${san_pid}" 2>/dev/null || true
            wait "${san_pid}" 2>/dev/null || true
        fi
    }
    gcm_push_trap "_stop_san_mock"

    cat >"${san_dir}/mock_err.py" <<'PY'
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

PORT_FILE = sys.argv[1]
OSC_MSG = "err\x1b]0;INERT_TITLE_MARKER\x07tail"
OSC_CODE = "999\x1b]0;INERT_TITLE_MARKER\x07"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send(self, code, obj):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode("utf-8")
        params = {k: v[0] for k, v in parse_qs(body).items()}
        path = urlparse(self.path).path
        user = params.get("username", "")
        if path == "/WgConfigs/init":
            return self._send(200, {"errorCode": 999, "errorMessage": OSC_MSG})
        if path == "/AuthToken/login":
            if user == "u_auth_err":
                return self._send(
                    200, {"errorCode": 999, "errorMessage": OSC_MSG}
                )
            return self._send(200, {"data": {"token": "tok_san"}})
        if path == "/Session":
            code = 706 if user == "u_sess_706" else 999
            return self._send(200, {"errorCode": code, "errorMessage": OSC_MSG})
        return self._send(404, {"errorCode": 404, "errorMessage": OSC_MSG})

    def do_DELETE(self):
        auth = self.headers.get("Authorization", "")
        if "logout-http500" in auth:
            return self._send(
                500, {"errorCode": OSC_CODE, "errorMessage": OSC_MSG}
            )
        return self._send(200, {"errorCode": 999, "errorMessage": OSC_MSG})


srv = HTTPServer(("127.0.0.1", 0), H)
with open(PORT_FILE, "w", encoding="utf-8") as fh:
    fh.write(str(srv.server_address[1]))
srv.serve_forever()
PY

    python3 "${san_dir}/mock_err.py" "${san_port_f}" &
    san_pid="$!"
    for ((_j = 0; _j < 50; _j++)); do
        [[ -s "${san_port_f}" ]] && break
        sleep 0.1
    done
    [[ -s "${san_port_f}" ]] || die "Sanitization mock failed to start"
    WS_API_BASE="http://127.0.0.1:$(<"${san_port_f}")"
    export WS_API_BASE

    _assert_no_ctrl() {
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

    err_f="${san_dir}/err.log"
    if (ws_wg_init "1001:3:1700000000:abcdef0123456789" \
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" \
        "00000000-0000-4000-8000-000000000001" 0 \
        "${san_dir}/wg_init.json") 2>"${err_f}"; then
        die "Expected ws_wg_init to fail on errorCode 999"
    fi
    _assert_no_ctrl "${err_f}" "WgConfigs/init failed (999): errtail" \
        "ws_wg_init OSC sanitize"

    san_cfg="${san_dir}/cfg"
    san_st="${san_dir}/st"
    create_directory "${san_cfg}" "${san_st}"

    if (ws_login_interactive "${san_cfg}" "${san_st}" "u_auth_err" 0 \
        <<<'pass123') 2>"${err_f}"; then
        die "Expected ws_login_interactive AuthToken/login to fail"
    fi
    _assert_no_ctrl "${err_f}" "AuthToken/login failed (999): errtail" \
        "ws_login_interactive AuthToken OSC sanitize"

    if (ws_login_interactive "${san_cfg}" "${san_st}" "u_sess_706" 0 \
        <<<'pass123') 2>"${err_f}"; then
        die "Expected ws_login_interactive Session 706 to fail"
    fi
    _assert_no_ctrl "${err_f}" "Windscribe login blocked (706): errtail" \
        "ws_login_interactive Session 706 OSC sanitize"

    if (ws_login_interactive "${san_cfg}" "${san_st}" "u_sess_999" 0 \
        <<<'pass123') 2>"${err_f}"; then
        die "Expected ws_login_interactive Session 999 to fail"
    fi
    _assert_no_ctrl "${err_f}" "Session login failed (999): errtail" \
        "ws_login_interactive Session 999 OSC sanitize"

    printf 'SESSION_AUTH_HASH=1001:3:1700000000:logout-http500\n' \
        >"${san_cfg}/auth.env"
    ws_logout_session "${san_cfg}" 0 >/dev/null 2>"${err_f}"
    _assert_no_ctrl "${err_f}" \
        "DELETE Session returned HTTP 500 (errorCode=999, errtail)" \
        "ws_logout_session HTTP 500 OSC sanitize"

    printf 'SESSION_AUTH_HASH=1001:3:1700000000:logout-http200\n' \
        >"${san_cfg}/auth.env"
    ws_logout_session "${san_cfg}" 0 >/dev/null 2>"${err_f}"
    _assert_no_ctrl "${err_f}" \
        "DELETE Session rejected (errorCode=999, errtail)" \
        "ws_logout_session HTTP 200 OSC sanitize"

    # Regression: derive_hashed_ip & ws_select_node sanitize rejected values.
    if (derive_hashed_ip "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" \
        $'\x1b]0;gcm-test-title\x07') >"${err_f}" 2>&1; then
        die "Expected derive_hashed_ip to reject OSC HashedCIDR"
    fi
    _assert_no_ctrl "${err_f}" "Invalid HashedCIDR value: <redacted>" \
        "derive_hashed_ip OSC sanitize"

    if (derive_hashed_ip "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" \
        $'\x1b[31m10.0.0.0/99\x1b[0m') >"${err_f}" 2>&1; then
        die "Expected derive_hashed_ip to reject CSI HashedCIDR"
    fi
    _assert_no_ctrl "${err_f}" "Invalid HashedCIDR value: 10.0.0.0/99" \
        "derive_hashed_ip CSI sanitize"

    ws_inv="${san_dir}/inv_ctrl"
    create_directory "${ws_inv}"
    cat >"${ws_inv}/portmap.json" <<'JSON'
{"data":{"portmap":[{"heading":"WireGuard","use":"ip3","ports":["443"]}]}}
JSON
    cat >"${ws_inv}/locs.json" <<'JSON'
{"data":{"locations":[{"country_code":"NL","short_name":"nl","name":"NL",
"datacenters":[{"id":100,"city":"Amsterdam","nick":"ams","iata":"AMS",
"status":1,"p2p":1,"premium":0,
"wg_pubkey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}]}}
JSON
    printf '%s%s%s\n' \
        '{"data":{"servers":[{"dc_id":100,' \
        '"host":"\u001b]0;gcm-test-title\u0007",' \
        '"ip":"198.51.100.1","ip3":"198.51.100.2","net_load":5,"fd":0}]}}' \
        >"${ws_inv}/srvs.json"
    if (ws_select_node "valid-sess-hash" "NL" 1 0 "" \
        "${san_dir}/sel_out.json" "${ws_inv}") >"${err_f}" 2>&1; then
        die "Expected ws_select_node to reject OSC host"
    fi
    _assert_no_ctrl "${err_f}" "Invalid server host from API: <redacted>" \
        "ws_select_node OSC host sanitize"

    printf '%s%s%s\n' \
        '{"data":{"servers":[{"dc_id":100,"host":"nl-a.windscribe.com",' \
        '"ip":"198.51.100.1","ip3":"\u001b]0;gcm-test-title\u0007",' \
        '"net_load":5,"fd":0}]}}' >"${ws_inv}/srvs.json"
    if (ws_select_node "valid-sess-hash" "NL" 1 0 "" \
        "${san_dir}/sel_out.json" "${ws_inv}") >"${err_f}" 2>&1; then
        die "Expected ws_select_node to reject OSC endpoint_ip"
    fi
    _assert_no_ctrl "${err_f}" "Invalid endpoint_ip from API: <redacted>" \
        "ws_select_node OSC endpoint_ip sanitize"

    printf '%s%s\n' \
        '{"data":{"portmap":[{"heading":"WireGuard","use":"ip3",' \
        '"ports":["\u001b[31m70000\u001b[0m"]}]}}' >"${ws_inv}/portmap.json"
    printf '%s%s\n' \
        '{"data":{"servers":[{"dc_id":100,"host":"nl-a.windscribe.com",' \
        '"ip":"198.51.100.1","ip3":"198.51.100.2","net_load":5,"fd":0}]}}' \
        >"${ws_inv}/srvs.json"
    if (ws_select_node "valid-sess-hash" "NL" 1 0 "" \
        "${san_dir}/sel_out.json" "${ws_inv}") >"${err_f}" 2>&1; then
        die "Expected ws_select_node to reject CSI port"
    fi
    _assert_no_ctrl "${err_f}" "Invalid port from API: 70000" \
        "ws_select_node CSI port sanitize"
)

# 12. Slot-aware login hints and explicit endpoint labels.
(
    _assert_contains() {
        local haystack="$1" needle="$2" label="$3"
        if [[ "${haystack}" != *"${needle}"* ]]; then
            die "FAIL [${label}]: missing ${needle} in ${haystack}"
        fi
    }

    _assert_eq "gcm login" "$(_ws_login_cmd_for_dir "/etc/gcm")" \
        "slot hint default"
    _assert_eq "gcm p2p login" "$(_ws_login_cmd_for_dir "/etc/gcm/p2p")" \
        "slot hint p2p"
    _assert_eq "gcm p2p login" "$(_ws_login_cmd_for_dir "/etc/gcm/p2p/")" \
        "slot hint p2p trailing slash"
    _assert_eq "gcm app login torrent" \
        "$(_ws_login_cmd_for_dir "/etc/gcm/apps.d/torrent")" \
        "slot hint app"
    _assert_eq "gcm app login torrent" \
        "$(_ws_login_cmd_for_dir "/etc/gcm/apps.d/torrent/")" \
        "slot hint app trailing slash"

    slot_dir="${tmp_dir}/slot_hints"
    create_directory "${slot_dir}"
    err_f="${slot_dir}/err.txt"
    bad_f="${slot_dir}/portmap.json"
    err701_f="${slot_dir}/locs.json"
    err500_f="${slot_dir}/srvs.json"
    printf 'not-json\n' >"${bad_f}"
    printf '{"errorCode":701,"errorMessage":"expired"}\n' >"${err701_f}"
    printf '{"errorCode":500,"errorMessage":"boom"}\n' >"${err500_f}"

    if (_ws_check_api_json "${bad_f}" "PortMap") 2>"${err_f}"; then
        die "Expected _ws_check_api_json invalid JSON to fail"
    fi
    _assert_contains "$(<"${err_f}")" "Invalid JSON returned from PortMap" \
        "_ws_check_api_json reports PortMap on invalid JSON"

    if (_ws_check_api_json "${err500_f}" "Inventory/servers") 2>"${err_f}"; then
        die "Expected _ws_check_api_json error 500 to fail"
    fi
    _assert_contains "$(<"${err_f}")" \
        "Inventory fetch failed on Inventory/servers (500): boom" \
        "_ws_check_api_json reports Inventory/servers on error 500"

    if (_ws_check_api_json "${err701_f}" "Inventory/locations") \
        2>"${err_f}"; then
        die "Expected _ws_check_api_json 701 default to fail"
    fi
    _assert_contains "$(<"${err_f}")" "run 'gcm login' to re-authenticate." \
        "_ws_check_api_json 701 default hint"

    if (_ws_check_api_json "${err701_f}" "Inventory/locations" \
        "gcm p2p login") 2>"${err_f}"; then
        die "Expected _ws_check_api_json 701 p2p to fail"
    fi
    _assert_contains "$(<"${err_f}")" \
        "run 'gcm p2p login' to re-authenticate." \
        "_ws_check_api_json 701 p2p hint"

    if (_ws_check_api_json "${err701_f}" "Inventory/locations" \
        "gcm app login torrent") 2>"${err_f}"; then
        die "Expected _ws_check_api_json 701 app to fail"
    fi
    _assert_contains "$(<"${err_f}")" \
        "run 'gcm app login torrent' to re-authenticate." \
        "_ws_check_api_json 701 app hint"

    # Mock ws_http_call to test ws_wg_init (701/1313), ws_login_interactive
    # (708/1313), and ws_list_locations (p2p fallback 701).
    _mock_mode=""
    ws_http_call() {
        local ep="$2" out="$4"
        case "${_mock_mode}:${ep}" in
        wg701:WgConfigs/init)
            printf '{"errorCode":701,"errorMessage":"bad session"}\n' >"${out}"
            ;;
        wg1313:WgConfigs/init | login1313:WgConfigs/init)
            printf '{"errorCode":1313,"errorMessage":"key limit"}\n' >"${out}"
            ;;
        login708:AuthToken/login | login1313:AuthToken/login)
            printf '{"data":{"token":"tok123"}}\n' >"${out}"
            ;;
        login708:Session)
            printf '{"errorCode":708,"errorMessage":"expired token"}\n' \
                >"${out}"
            ;;
        login1313:Session)
            printf '%s\n' \
                '{"data":{"session_auth_hash":"1:2:3:valid","is_premium":1}}' \
                >"${out}"
            ;;
        list701:*)
            printf '{"errorCode":701,"errorMessage":"expired"}\n' >"${out}"
            ;;
        *)
            printf '{"data":{}}\n' >"${out}"
            ;;
        esac
        printf '200\n'
    }

    pub_k="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    _mock_mode="wg701"
    if (ws_wg_init "sess" "${pub_k}" "dev1" 0 "${slot_dir}/w1.json" \
        "gcm p2p login") 2>"${err_f}"; then
        die "Expected ws_wg_init 701 p2p to fail"
    fi
    _assert_contains "$(<"${err_f}")" \
        "run 'gcm p2p login' to re-authenticate." \
        "ws_wg_init 701 p2p hint"

    _mock_mode="wg1313"
    if (ws_wg_init "sess" "${pub_k}" "dev1" 0 "${slot_dir}/w2.json" \
        "gcm app login torrent") 2>"${err_f}"; then
        die "Expected ws_wg_init 1313 app to fail"
    fi
    _assert_contains "$(<"${err_f}")" \
        "run 'gcm app login torrent --force-init'." \
        "ws_wg_init 1313 app hint"

    create_directory "${slot_dir}/cfg/p2p" "${slot_dir}/cfg/apps.d/torrent" \
        "${slot_dir}/st"
    printf '%s\n' "${pub_k}" >"${slot_dir}/cfg/wg_inet.pub"
    printf '%s\n' "${pub_k}" >"${slot_dir}/cfg/wg_inet.key"
    printf '%s\n' "${pub_k}" >"${slot_dir}/cfg/p2p/wg_inet.pub"
    printf '%s\n' "${pub_k}" >"${slot_dir}/cfg/p2p/wg_inet.key"
    printf '%s\n' "${pub_k}" >"${slot_dir}/cfg/apps.d/torrent/wg_inet.pub"
    printf '%s\n' "${pub_k}" >"${slot_dir}/cfg/apps.d/torrent/wg_inet.key"

    _mock_mode="login708"
    if (ws_login_interactive "${slot_dir}/cfg" "${slot_dir}/st" "user" 0 \
        <<<'pass') 2>"${err_f}"; then
        die "Expected ws_login_interactive 708 default to fail"
    fi
    _assert_contains "$(<"${err_f}")" "re-run 'gcm login'." \
        "ws_login_interactive 708 default hint"

    if (ws_login_interactive "${slot_dir}/cfg/p2p" "${slot_dir}/st" "user" 0 \
        <<<'pass') 2>"${err_f}"; then
        die "Expected ws_login_interactive 708 p2p to fail"
    fi
    _assert_contains "$(<"${err_f}")" "re-run 'gcm p2p login'." \
        "ws_login_interactive 708 p2p hint"

    if (ws_login_interactive "${slot_dir}/cfg/apps.d/torrent" "${slot_dir}/st" \
        "user" 0 <<<'pass') 2>"${err_f}"; then
        die "Expected ws_login_interactive 708 app to fail"
    fi
    _assert_contains "$(<"${err_f}")" "re-run 'gcm app login torrent'." \
        "ws_login_interactive 708 app hint"

    _mock_mode="login1313"
    if (ws_login_interactive "${slot_dir}/cfg/p2p" "${slot_dir}/st" "user" 0 \
        <<<'pass') 2>"${err_f}"; then
        die "Expected ws_login_interactive 1313 p2p to fail"
    fi
    _assert_contains "$(<"${err_f}")" "run 'gcm p2p login --force-init'." \
        "ws_login_interactive 1313 p2p hint"

    if (ws_login_interactive "${slot_dir}/cfg/apps.d/torrent" "${slot_dir}/st" \
        "user" 0 <<<'pass') 2>"${err_f}"; then
        die "Expected ws_login_interactive 1313 app to fail"
    fi
    _assert_contains "$(<"${err_f}")" \
        "run 'gcm app login torrent --force-init'." \
        "ws_login_interactive 1313 app hint"

    _mock_mode="list701"
    printf 'SESSION_AUTH_HASH=1:2:3:p2p\nWS_IS_PREMIUM=1\n' \
        >"${slot_dir}/cfg/p2p/auth.env"
    if (ws_list_locations "${slot_dir}/cfg" 1 "") 2>"${err_f}"; then
        die "Expected ws_list_locations p2p 701 to fail"
    fi
    _assert_contains "$(<"${err_f}")" \
        "run 'gcm p2p login' to re-authenticate." \
        "ws_list_locations p2p fallback 701 hint"
)

# 14. Standalone domain module sourcing and shared AWG bounds validation.
bash -c '
    set -euo pipefail
    source "$1/lib/common.sh"
    source "$1/lib/ws_cidr.sh"
    declare -F derive_hashed_ip >/dev/null
    ! declare -F ws_http_call >/dev/null
    ! declare -F ws_select_node >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
    ! declare -F ws_login_interactive >/dev/null
' _ "${REPO_ROOT}"

bash -c '
    set -euo pipefail
    source "$1/lib/common.sh"
    source "$1/lib/ws_inventory.sh"
    declare -F ws_select_node >/dev/null
    declare -F ws_list_locations >/dev/null
    declare -F ws_http_call >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
    ! declare -F ws_login_interactive >/dev/null
' _ "${REPO_ROOT}"

bash -c '
    set -euo pipefail
    source "$1/lib/common.sh"
    source "$1/lib/ws_auth.sh"
    declare -F ws_login_interactive >/dev/null
    declare -F ws_logout_session >/dev/null
    ! declare -F ws_select_node >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
' _ "${REPO_ROOT}"

config_validate_awg_params 0 "WS_AWG_" "" "" "" "" "" "" "" ""
config_validate_awg_params 1 "AWG " 4 40 70 "<t>" "" "" "" "<c>"
if (config_validate_awg_params 1 "AWG " "" 40 70) 2>/dev/null; then
    die "config_validate_awg_params should require Jc when require_j=1"
fi
if (config_validate_awg_params 0 "WS_AWG_" 129 "" "") 2>/dev/null; then
    die "config_validate_awg_params should reject Jc > 128"
fi
if (config_validate_awg_params 0 "WS_AWG_" 4 80 40) 2>/dev/null; then
    die "config_validate_awg_params should reject Jmin > Jmax"
fi
if (config_validate_awg_params 0 "WS_AWG_" 4 40 70 $'bad\nline') \
    2>/dev/null; then
    die "config_validate_awg_params should reject non-printable I1"
fi

# 15. Stage helper unit tests (AWG, wg_link pre-mktemp, node validation).
stage_dir="${tmp_dir}/stage_helpers"
create_directory "${stage_dir}"

# _ws_awg_normalize_params_json: keeps valid, drops non-printable with warning
norm_raw="${stage_dir}/norm_raw.json"
norm_out="${stage_dir}/norm_out.json"
norm_err=""
cat >"${norm_raw}" <<'JSON'
{
  "data": {
    "params": [
      {"id": "ok1", "title": "Good", "Jc": 4, "Jmin": 40, "Jmax": 70,
       "S1": 15, "S2": 20, "H1": "100", "I1": "<t>"},
      {"id": "bad1", "title": "BadI2", "Jc": 4, "Jmin": 40, "Jmax": 70,
       "I2": "bad\nctrl"}
    ]
  }
}
JSON
norm_warn="$(
    _ws_awg_normalize_params_json "${norm_raw}" "${norm_out}" norm_err \
        "${stage_dir}" 2>&1
)"
[[ "${norm_warn}" == *"Dropping AWG preset 'BadI2' (non-printable I2)."* ]] ||
    die "_ws_awg_normalize_params_json did not warn on dropped preset"
_assert_eq "1" "$(jq '.params | length' "${norm_out}")" \
    "_ws_awg_normalize_params_json keeps only valid preset"
_assert_eq "ok1" "$(jq -r '.params[0].id' "${norm_out}")" \
    "_ws_awg_normalize_params_json preserves valid id"

norm_empty="${stage_dir}/norm_empty.json"
printf '{"data":{"params":[]}}\n' >"${norm_empty}"
if _ws_awg_normalize_params_json "${norm_empty}" "${norm_out}" norm_err \
    "${stage_dir}" 2>/dev/null; then
    die "_ws_awg_normalize_params_json should reject empty params"
fi
_assert_eq "no valid AmneziaWG presets returned" "${norm_err}" \
    "_ws_awg_normalize_params_json sets error on empty params"

# _ws_awg_normalize_params_json without _np_tmp: 1 jq call, no leftover tmp
norm_notmp_out="${stage_dir}/norm_notmp.json"
norm_err=""
: >"${jq_count_file}"
norm_notmp_warn="$(
    PATH="${jq_wrap_dir}:${PATH}" \
        _ws_awg_normalize_params_json "${norm_raw}" "${norm_notmp_out}" \
        norm_err 2>&1
)"
_assert_eq "1" "$(wc -l <"${jq_count_file}")" \
    "_ws_awg_normalize_params_json spawns exactly 1 jq without _np_tmp"
[[ "${norm_notmp_warn}" == *"Dropping AWG preset 'BadI2'"* ]] ||
    die "_ws_awg_normalize_params_json (no tmp) missing warning"
if [[ -e "${norm_notmp_out}.parsed.tmp" ]]; then
    die "_ws_awg_normalize_params_json left behind .parsed.tmp"
fi
_assert_eq "ok1" "$("${real_jq}" -r '.params[0].id' "${norm_notmp_out}")" \
    "_ws_awg_normalize_params_json (no tmp) writes valid preset"

# _ws_awg_normalize_params_json rejects malformed JSON without writing output
norm_bad="${stage_dir}/norm_bad.json"
norm_bad_out="${stage_dir}/norm_bad_out.json"
printf '{invalid\n' >"${norm_bad}"
norm_err=""
if _ws_awg_normalize_params_json "${norm_bad}" "${norm_bad_out}" norm_err \
    2>/dev/null; then
    die "_ws_awg_normalize_params_json should reject malformed JSON"
fi
_assert_eq "no valid AmneziaWG presets returned" "${norm_err}" \
    "_ws_awg_normalize_params_json sets error on malformed JSON"
if [[ -e "${norm_bad_out}" || -e "${norm_bad_out}.parsed.tmp" ]]; then
    die "_ws_awg_normalize_params_json wrote output or tmp on malformed JSON"
fi

# _ws_load_any_auth: primary auth.env, p2p fallback, missing/empty errors
la_dir="${stage_dir}/load_any_auth"
create_directory "${la_dir}/primary" "${la_dir}/p2p_only/p2p" \
    "${la_dir}/empty_tok" "${la_dir}/none"
printf 'SESSION_AUTH_HASH=%s\nWS_IS_PREMIUM=1\n' \
    "${SESSION_AUTH_HASH}" >"${la_dir}/primary/auth.env"
printf 'SESSION_AUTH_HASH=%s\nWS_IS_PREMIUM=0\n' \
    "${SESSION_AUTH_HASH}" >"${la_dir}/p2p_only/p2p/auth.env"
printf 'SESSION_AUTH_HASH=\nWS_IS_PREMIUM=0\n' \
    >"${la_dir}/empty_tok/auth.env"

declare -A la_auth=()
la_cmd=""
_ws_load_any_auth "${la_dir}/primary" la_auth la_cmd
_assert_eq "${SESSION_AUTH_HASH}" "${la_auth[SESSION_AUTH_HASH]}" \
    "_ws_load_any_auth loads primary auth.env"
_assert_eq "1" "${la_auth[WS_IS_PREMIUM]}" \
    "_ws_load_any_auth loads primary WS_IS_PREMIUM"
_assert_eq "gcm login" "${la_cmd}" \
    "_ws_load_any_auth sets login_cmd for primary auth.env"

la_auth=()
_ws_load_any_auth "${la_dir}/primary" la_auth
_assert_eq "${SESSION_AUTH_HASH}" "${la_auth[SESSION_AUTH_HASH]}" \
    "_ws_load_any_auth works without optional login_cmd outvar"

la_auth=()
la_cmd=""
_ws_load_any_auth "${la_dir}/p2p_only" la_auth la_cmd
_assert_eq "${SESSION_AUTH_HASH}" "${la_auth[SESSION_AUTH_HASH]}" \
    "_ws_load_any_auth falls back to p2p/auth.env"
_assert_eq "gcm p2p login" "${la_cmd}" \
    "_ws_load_any_auth sets login_cmd for p2p fallback"

la_err_f="${la_dir}/err.txt"
la_exp="Not logged in; run 'gcm login' or 'gcm p2p login'."
if (_ws_load_any_auth "${la_dir}/none" la_auth la_cmd) 2>"${la_err_f}"; then
    die "_ws_load_any_auth should fail when no auth.env exists"
fi
[[ "$(<"${la_err_f}")" == *"${la_exp}"* ]] ||
    die "_ws_load_any_auth unexpected missing-auth error"

if (_ws_load_any_auth "${la_dir}/empty_tok" la_auth la_cmd) \
    2>"${la_err_f}"; then
    die "_ws_load_any_auth should fail on empty SESSION_AUTH_HASH"
fi
[[ "$(<"${la_err_f}")" == *"${la_exp}"* ]] ||
    die "_ws_load_any_auth unexpected empty-token error"

# _ws_awg_apply_env_overrides and _ws_awg_validate_merged_preset
declare -A st_preset=(
    [id]="p1" [title]="Stage"
    [jc]="4" [jmin]="40" [jmax]="70"
    [s1]="10" [s2]="20" [s3]="0" [s4]="0"
    [h1]="100-200" [h2]="" [h3]="" [h4]=""
    [i1]="<t>" [i2]="" [i3]="" [i4]="" [i5]=""
)
declare -a st_ovr=()
WS_AWG_JC="9" WS_AWG_I3="<r 4>" \
    _ws_awg_apply_env_overrides st_preset st_ovr
_assert_eq "9" "${st_preset[jc]}" "override updates jc"
_assert_eq "<r 4>" "${st_preset[i3]}" "override updates i3"
_assert_eq $'WS_AWG_JC\nWS_AWG_I3' "${st_ovr[*]}" "override keys order"
_ws_awg_validate_merged_preset st_preset

if (
    st_preset[s1]="1133"
    _ws_awg_validate_merged_preset st_preset
) 2>/dev/null; then
    die "_ws_awg_validate_merged_preset should reject S1 > 1132"
fi
if (
    st_preset[h2]="999-100"
    _ws_awg_validate_merged_preset st_preset
) 2>/dev/null; then
    die "_ws_awg_validate_merged_preset should reject inverted H2 range"
fi
if (
    # shellcheck disable=SC2034
    declare -A empty_preset=(
        [jc]="0" [jmin]="0" [jmax]="0"
        [s1]="0" [s2]="0" [s3]="0" [s4]="0"
        [h1]="" [h2]="" [h3]="" [h4]=""
        [i1]="" [i2]="" [i3]="" [i4]="" [i5]=""
    )
    _ws_awg_validate_merged_preset empty_preset
) 2>/dev/null; then
    die "_ws_awg_validate_merged_preset should reject all-empty preset"
fi

# _awg_load_and_validate_params: pre-mktemp validation in isolation
(
    gcm_init_traps
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"
    st_priv="${stage_dir}/priv.key"
    st_psk="${stage_dir}/psk.key"
    st_awg_json="${stage_dir}/awg_ok.json"
    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${st_priv}"
    printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' >"${st_psk}"
    printf '{"jc":4,"jmin":40,"jmax":70,"h1":"100-200","i1":"<t>"}\n' \
        >"${st_awg_json}"

    got_priv="" got_psk=""
    declare -A got_awg=()
    _awg_load_and_validate_params "ws-inet" "${st_priv}" "${st_psk}" \
        "${st_awg_json}" got_priv got_psk got_awg
    _assert_eq "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" "${got_priv}" \
        "_awg_load_and_validate_params trims private key"
    _assert_eq "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" "${got_psk}" \
        "_awg_load_and_validate_params trims preshared key"
    _assert_eq "100-200" "${got_awg[h1]}" \
        "_awg_load_and_validate_params populates awg map"

    st_bad_priv="${stage_dir}/bad_priv.key"
    printf 'not-a-valid-key\n' >"${st_bad_priv}"
    if (_awg_load_and_validate_params "ws-inet" "${st_bad_priv}" "${st_psk}" \
        "${st_awg_json}" got_priv got_psk got_awg) 2>/dev/null; then
        die "_awg_load_and_validate_params should reject invalid private key"
    fi

    st_bad_awg="${stage_dir}/awg_bad_ascii.json"
    printf '{"jc":4,"jmin":40,"jmax":70,"i1":"bad\\tval"}\n' >"${st_bad_awg}"
    if (_awg_load_and_validate_params "ws-inet" "${st_priv}" "${st_psk}" \
        "${st_bad_awg}" got_priv got_psk got_awg) 2>/dev/null; then
        die "_awg_load_and_validate_params should reject non-printable I1"
    fi
)

# _ws_validate_selected_node: valid fields and sanitized rejections
_ws_validate_selected_node "us-east.windscribe.com" "198.51.100.10" \
    "51820" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" "1"

st_val_err="${stage_dir}/node_val.err"
if (_ws_validate_selected_node $'bad\033[31mhost' "198.51.100.10" \
    "51820" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" "1") \
    2>"${st_val_err}"; then
    die "_ws_validate_selected_node should reject invalid host"
fi
[[ "$(<"${st_val_err}")" != *$'\033'* ]] ||
    die "_ws_validate_selected_node must sanitize ANSI escapes in host error"

if (_ws_validate_selected_node "us-east.windscribe.com" "999.1.1.1" \
    "51820" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" "1") \
    2>/dev/null; then
    die "_ws_validate_selected_node should reject invalid endpoint_ip"
fi
if (_ws_validate_selected_node "us-east.windscribe.com" "198.51.100.10" \
    "70000" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" "1") \
    2>/dev/null; then
    die "_ws_validate_selected_node should reject invalid port"
fi
if (_ws_validate_selected_node "us-east.windscribe.com" "198.51.100.10" \
    "51820" "not-base64" "1") 2>/dev/null; then
    die "_ws_validate_selected_node should reject invalid wg_pubkey"
fi
if (_ws_validate_selected_node "us-east.windscribe.com" "198.51.100.10" \
    "51820" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" "2") \
    2>/dev/null; then
    die "_ws_validate_selected_node should reject invalid srv_ipv6"
fi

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
