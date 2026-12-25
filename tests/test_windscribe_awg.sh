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
SESSION_AUTH_HASH="valid-sess-hash"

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
awg_srv_body="${awg_srv_dir}/body.json"
printf '{}' >"${awg_srv_body}"
awg_srv_port=""
awg_srv_pid=""
test_start_mock_server awg_srv_port awg_srv_pid "${awg_srv_port_f}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    static_json \
    --body-file "${awg_srv_body}" \
    --port-file "${awg_srv_port_f}"
awg_srv_url="http://127.0.0.1:${awg_srv_port}"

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
test_stop_mock_server "${awg_srv_pid}"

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
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\n' >"${reg_psk}"
reg_peer="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="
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
stage_jq_cnt="${stage_dir}/jq_calls.log"
stage_jq_bin="${stage_dir}/jq_bin"
stage_real_jq="$(command -v jq)"
create_directory "${stage_jq_bin}"
cat >"${stage_jq_bin}/jq" <<EOF
#!/usr/bin/env bash
printf '1\n' >>"${stage_jq_cnt}"
exec "${stage_real_jq}" "\$@"
EOF
chmod 0755 "${stage_jq_bin}/jq"
: >"${stage_jq_cnt}"
norm_notmp_warn="$(
    PATH="${stage_jq_bin}:${PATH}" \
        _ws_awg_normalize_params_json "${norm_raw}" "${norm_notmp_out}" \
        norm_err 2>&1
)"
_assert_eq "1" "$(wc -l <"${stage_jq_cnt}")" \
    "_ws_awg_normalize_params_json spawns exactly 1 jq without _np_tmp"
[[ "${norm_notmp_warn}" == *"Dropping AWG preset 'BadI2'"* ]] ||
    die "_ws_awg_normalize_params_json (no tmp) missing warning"
if [[ -e "${norm_notmp_out}.parsed.tmp" ]]; then
    die "_ws_awg_normalize_params_json left behind .parsed.tmp"
fi
_assert_eq "ok1" \
    "$("${stage_real_jq}" -r '.params[0].id' "${norm_notmp_out}")" \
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

printf 'All test_windscribe_awg.sh tests passed.\n'
