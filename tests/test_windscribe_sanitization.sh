#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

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
    python3 "${REPO_ROOT}/tests/mock_windscribe_api.py" \
    --large-inventory \
    --port-file "${port_file}"
export WS_API_BASE="http://127.0.0.1:${MOCK_PORT}"
export WS_RETRY_SLEEP_SEC=0
export GCM_FORCE_STDIN=1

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
esc_port=""
esc_pid=""
test_start_mock_server esc_port esc_pid "${esc_port_f}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    --mode ws_escape \
    --mode-file "${esc_mode_f}" \
    --port-file "${esc_port_f}"
esc_url="http://127.0.0.1:${esc_port}"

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

test_stop_mock_server "${esc_pid}"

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
    san_port=""
    test_start_mock_server san_port "" "${san_port_f}" \
        python3 "${REPO_ROOT}/tests/mock_http_server.py" \
        --mode ws_san_err \
        --port-file "${san_port_f}"
    WS_API_BASE="http://127.0.0.1:${san_port}"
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

stage_dir="${tmp_dir}/node_validation"
create_directory "${stage_dir}"
# _ws_validate_selected_node: valid fields and sanitized rejections
_ws_validate_selected_node "us-east.windscribe.com" "198.51.100.10" \
    "51820" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" "1"

st_val_err="${stage_dir}/node_val.err"
if (_ws_validate_selected_node $'bad\033[31mhost' "198.51.100.10" \
    "51820" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" "1") \
    2>"${st_val_err}"; then
    die "_ws_validate_selected_node should reject invalid host"
fi
[[ "$(<"${st_val_err}")" != *$'\033'* ]] ||
    die "_ws_validate_selected_node must sanitize ANSI escapes in host error"

if (_ws_validate_selected_node "us-east.windscribe.com" "999.1.1.1" \
    "51820" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" "1") \
    2>/dev/null; then
    die "_ws_validate_selected_node should reject invalid endpoint_ip"
fi
if (_ws_validate_selected_node "us-east.windscribe.com" "198.51.100.10" \
    "70000" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" "1") \
    2>/dev/null; then
    die "_ws_validate_selected_node should reject invalid port"
fi
if (_ws_validate_selected_node "us-east.windscribe.com" "198.51.100.10" \
    "51820" "not-base64" "1") 2>/dev/null; then
    die "_ws_validate_selected_node should reject invalid wg_pubkey"
fi
if (_ws_validate_selected_node "us-east.windscribe.com" "198.51.100.10" \
    "51820" "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" "2") \
    2>/dev/null; then
    die "_ws_validate_selected_node should reject invalid srv_ipv6"
fi

printf 'All test_windscribe_sanitization.sh tests passed.\n'
