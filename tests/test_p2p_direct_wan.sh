#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools curl jq openssl python3

tmp_dir="" cfg_dir="" state_dir="" stub_bin="" call_log=""
test_init_sandbox
stub_systemctl
export PATH="${stub_bin}:${PATH}"

export GCM_SYNC_STATE_DIR="${tmp_dir}/var-sync"
export GCM_SYNC_RUN_DIR="${tmp_dir}/run-sync"
create_directory "${GCM_SYNC_STATE_DIR}" "${GCM_SYNC_RUN_DIR}"
set_permissions 0750 "${cfg_dir}" "${state_dir}" \
    "${GCM_SYNC_STATE_DIR}" "${GCM_SYNC_RUN_DIR}"

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/p2p_control.sh
source "${REPO_ROOT}/lib/p2p_control.sh"

ctrl_sec="mock-ctrl-secret-999"
boot_sec="mock-boot-secret-888"
peer_b_pub="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
port_file="${tmp_dir}/mock.port"
log_file="${tmp_dir}/mock.jsonl"
mock_port=""
test_start_mock_server mock_port "" "${port_file}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    p2p_ctrl \
    --boot-sec "${boot_sec}" \
    --ctrl-sec "${ctrl_sec}" \
    --log-file "${log_file}" \
    --peer-b-pub "${peer_b_pub}" \
    --port-file "${port_file}"
MOCK_URL="http://127.0.0.1:${mock_port}"

cat >"${cfg_dir}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_P2P_ENABLED=0
EOF
cat >"${cfg_dir}/p2p.env" <<EOF
CONTROL_URL=${MOCK_URL}
P2P_DEVICE_ID=host-a
P2P_ASSIGNED_IP=198.19.240.2
EOF
printf '%s\n' "${ctrl_sec}" >"${cfg_dir}/control.secret"
printf '%s\n' "devtok-secret-123" >"${cfg_dir}/p2p.token"
printf '%s\n' "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" \
    >"${cfg_dir}/wg_p2p.key"
set_permissions 0600 "${cfg_dir}/control.secret" "${cfg_dir}/p2p.token" \
    "${cfg_dir}/wg_p2p.key"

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
_assert_eq "${stub_bin}/systemctl" "$(command -v systemctl)" \
    "systemctl resolves to stub"
_reset_log
wg_link_exists() { return 1; }
run_ip() { return 0; }
del_rules_for_prefs() { return 0; }
dns_revert() { return 0; }
_p2p_unregister_impl "${cfg_dir}" "${state_dir}" 0 >/dev/null 2>&1
_assert_contains "$(<"${call_log}")" "systemctl stop gcm-sync.service" \
    "unregister calls stubbed systemctl"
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

    # 8a) p2p_post_json with JSON OSC payload.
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
        p2p_post_json san_res "http://127.0.0.1:1/v1/register" \
            "ctrl" "tok" '{}'
        _assert_eq "500" "${san_res["http_code"]}" \
            "p2p_post_json JSON OSC http_code"
        _assert_eq "req-1" "${san_res["req_id"]}" \
            "p2p_post_json JSON OSC req_id"
        _assert_eq "errcode" "${san_res["err_code"]}" \
            "p2p_post_json JSON OSC err_code"
        _assert_eq "errtail" "${san_res["err_msg"]}" \
            "p2p_post_json JSON OSC err_msg"
        _assert_eq "errtail" "${san_res["err_json"]}" \
            "p2p_post_json JSON OSC err_json"
        printf 'Register failed (HTTP %s, id=%s): %s\n' \
            "${san_res["http_code"]}" "${san_res["req_id"]}" \
            "${san_res["err_detail"]}" >"${err_f}"
    )
    _assert_p2p_clean "${err_f}" \
        "Register failed (HTTP 500, id=req-1): errtail" \
        "p2p_post_json JSON OSC"

    # 8b) p2p_post_json with oversized non-JSON HTML + OSC/CSI/newlines.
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
        p2p_post_json san_res "http://127.0.0.1:1/v1/register" \
            "ctrl" "tok" '{}'
        _assert_eq "502" "${san_res["http_code"]}" \
            "p2p_post_json HTML OSC http_code"
        _assert_eq "unknown" "${san_res["err_code"]}" \
            "p2p_post_json HTML OSC err_code"
        _assert_eq "" "${san_res["err_msg"]}" \
            "p2p_post_json HTML OSC err_msg"
        _assert_eq "error" "${san_res["err_json"]}" \
            "p2p_post_json HTML OSC err_json"
        printf 'Register failed (HTTP %s, id=%s): %s\n' \
            "${san_res["http_code"]}" "${san_res["req_id"]}" \
            "${san_res["err_detail"]}" >"${err_f}"
    )
    _assert_p2p_clean "${err_f}" \
        "Register failed (HTTP 502, id=req-2): <html> <body>502 Bad Gateway" \
        "p2p_post_json HTML OSC" 380

    # 8c) p2p_publish_endpoint & _p2p_unregister_impl with HTTP 500 OSC JSON.
    san_port_f="${san_dir}/port"
    san_port=""
    test_start_mock_server san_port "" "${san_port_f}" \
        python3 "${REPO_ROOT}/tests/mock_http_server.py" \
        p2p_san_err \
        --port-file "${san_port_f}"
    san_url="http://127.0.0.1:${san_port}"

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

printf 'All test_p2p_direct_wan.sh tests passed.\n'
