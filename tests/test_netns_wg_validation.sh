#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools curl jq openssl python3

cfg_dir=""
test_init_sandbox

# Provide deterministic wg stub when wireguard-tools is not installed.
stub_wg_keygen_fallback

export GCM_P2P_REQUIRE_INET=0

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/p2p_control.sh
source "${REPO_ROOT}/lib/p2p_control.sh"
# shellcheck source=../lib/netns_wg.sh
source "${REPO_ROOT}/lib/netns_wg.sh"

printf 'P2P_SUBNET=198.19.240.0/24\nWS_P2P_ENABLED=0\n' >"${cfg_dir}/config.env"
config_load "${cfg_dir}"

# 9) Regression: remote field validation/sanitization in P2P & netns_wg.
(
    gcm_init_traps
    rf_dir=""
    gcm_mktemp_dir rf_dir
    rf_port_f="${rf_dir}/port"
    rf_port=""
    test_start_mock_server rf_port "" "${rf_port_f}" \
        python3 "${REPO_ROOT}/tests/mock_http_server.py" \
        --mode p2p_remote_fields \
        --port-file "${rf_port_f}"
    rf_url="http://127.0.0.1:${rf_port}"

    _assert_no_esc() {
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

    rf_cfg="${rf_dir}/cfg"
    rf_st="${rf_dir}/st"
    rf_out="${rf_dir}/out.log"
    create_directory "${rf_cfg}" "${rf_st}"
    cat >"${rf_cfg}/config.env" <<'EOF'
P2P_SUBNET=198.19.240.0/24
WS_P2P_ENABLED=0
EOF
    printf 'mock-ctrl-secret\n' >"${rf_cfg}/control.secret"
    printf 'mock-boot-secret\n' >"${rf_cfg}/bootstrap.secret"
    printf 'mock-bearer-token\n' >"${rf_cfg}/p2p.token"
    set_permissions 0600 "${rf_cfg}/control.secret" \
        "${rf_cfg}/bootstrap.secret" "${rf_cfg}/p2p.token"

    # 9a) p2p_publish_endpoint rejects CSI .revision in epf mode.
    cat >"${rf_cfg}/p2p.env" <<EOF
CONTROL_URL=${rf_url}
P2P_DEVICE_ID=dev-bad-rev
P2P_ASSIGNED_IP=198.19.240.9
EOF
    out_ip="unchanged"
    if p2p_publish_endpoint "${rf_cfg}" "203.0.113.10" "51820" "epf" out_ip \
        >"${rf_out}" 2>&1; then
        die "Expected p2p_publish_endpoint to reject CSI revision"
    fi
    _assert_eq "unchanged" "${out_ip}" "epf bad rev leaves out_ip untouched"
    _assert_no_esc "${rf_out}" "Endpoint response has invalid revision" \
        "p2p_publish_endpoint epf CSI revision"

    # 9b) p2p_publish_endpoint rejects OSC .endpoint_ip in epf mode.
    cat >"${rf_cfg}/p2p.env" <<EOF
CONTROL_URL=${rf_url}
P2P_DEVICE_ID=dev-bad-ep-ip
P2P_ASSIGNED_IP=198.19.240.9
EOF
    out_ip="unchanged"
    if p2p_publish_endpoint "${rf_cfg}" "203.0.113.10" "51820" "epf" out_ip \
        >"${rf_out}" 2>&1; then
        die "Expected p2p_publish_endpoint to reject OSC endpoint_ip"
    fi
    _assert_eq "unchanged" "${out_ip}" "epf bad ip leaves out_ip untouched"
    _assert_no_esc "${rf_out}" \
        "EPF endpoint response missing valid endpoint_ip" \
        "p2p_publish_endpoint epf OSC endpoint_ip"

    # 9c) p2p_publish_endpoint falls back to local IP when omitted in epf mode.
    cat >"${rf_cfg}/p2p.env" <<EOF
CONTROL_URL=${rf_url}
P2P_DEVICE_ID=dev-epf-omit
P2P_ASSIGNED_IP=198.19.240.9
EOF
    out_ip=""
    p2p_publish_endpoint "${rf_cfg}" "203.0.113.10" "51820" "epf" out_ip \
        >"${rf_out}" 2>&1
    _assert_eq "203.0.113.10" "${out_ip}" "epf omitted endpoint_ip fallback"
    _assert_no_esc "${rf_out}" \
        "Published P2P endpoint (epf) 203.0.113.10:51820 (rev=3," \
        "p2p_publish_endpoint epf fallback"

    # 9d) p2p_publish_endpoint rejects CSI .revision in direct mode.
    cat >"${rf_cfg}/p2p.env" <<EOF
CONTROL_URL=${rf_url}
P2P_DEVICE_ID=dev-direct-bad-rev
P2P_ASSIGNED_IP=198.19.240.9
EOF
    out_ip="unchanged"
    if p2p_publish_endpoint "${rf_cfg}" "" "51820" "direct" out_ip \
        >"${rf_out}" 2>&1; then
        die "Expected p2p_publish_endpoint direct to reject CSI revision"
    fi
    _assert_eq "unchanged" "${out_ip}" "direct bad rev leaves out_ip untouched"
    _assert_no_esc "${rf_out}" "Endpoint response has invalid revision" \
        "p2p_publish_endpoint direct CSI revision"

    # 9e) p2p_register_device sanitizes OSC .assigned_ip in die.
    if (p2p_register_device "${rf_cfg}" "${rf_st}" "${rf_url}" "test-dev") \
        >"${rf_out}" 2>&1; then
        die "Expected p2p_register_device to reject OSC assigned_ip"
    fi
    _assert_no_esc "${rf_out}" \
        "Server returned assigned_ip outside 198.19.240.0/24: <redacted>" \
        "p2p_register_device OSC assigned_ip"

    # 9f) _configure_ws_inet_dev & _configure_ws_p2p_dev sanitize die fields.
    # shellcheck disable=SC2034
    declare -A rf_res=()
    rf_pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    rf_init="${rf_dir}/init.json"
    rf_node="${rf_dir}/node.json"
    printf '{"data":{"config":{"DNS":"10.255.255.1"}}}\n' >"${rf_init}"

    printf '{"endpoint_ip":"\\u001b]0;gcm-test-title\\u0007",' >"${rf_node}"
    printf '"port":443,"wg_pubkey":"%s","srv_ipv6":0}\n' \
        "${rf_pub}" >>"${rf_node}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject OSC endpoint_ip"
    fi
    _assert_no_esc "${rf_out}" "Invalid endpoint_ip from API: <redacted>" \
        "_configure_ws_inet_dev OSC endpoint_ip"

    if (_configure_ws_p2p_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_p2p_dev to reject OSC endpoint_ip"
    fi
    _assert_no_esc "${rf_out}" "Invalid P2P endpoint_ip: <redacted>" \
        "_configure_ws_p2p_dev OSC endpoint_ip"

    printf '{"endpoint_ip":"198.51.100.22",' >"${rf_node}"
    printf '"port":"\\u001b[31m99999\\u001b[0m",' >>"${rf_node}"
    printf '"wg_pubkey":"%s","srv_ipv6":0}\n' "${rf_pub}" >>"${rf_node}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject CSI port"
    fi
    _assert_no_esc "${rf_out}" "Invalid port from API: 99999" \
        "_configure_ws_inet_dev CSI port"

    if (_configure_ws_p2p_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_p2p_dev to reject CSI port"
    fi
    _assert_no_esc "${rf_out}" "Invalid P2P port: 99999" \
        "_configure_ws_p2p_dev CSI port"

    printf '{"endpoint_ip":"198.51.100.22","port":443,' >"${rf_node}"
    printf '"wg_pubkey":"%s","srv_ipv6":"\\u001b[31m2\\u001b[0m"}\n' \
        "${rf_pub}" >>"${rf_node}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject CSI srv_ipv6"
    fi
    _assert_no_esc "${rf_out}" "Invalid srv_ipv6 from API: 2" \
        "_configure_ws_inet_dev CSI srv_ipv6"

    printf '{"endpoint_ip":"198.51.100.22","port":443,' >"${rf_node}"
    printf '"wg_pubkey":"%s","srv_ipv6":0}\n' "${rf_pub}" >>"${rf_node}"
    printf '{"data":{"config":{"DNS":"\\u001b]0;gcm-test-title\\u0007"}}}\n' \
        >"${rf_init}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject OSC DNS IPv4"
    fi
    _assert_no_esc "${rf_out}" "Invalid DNS IPv4 from API: <redacted>" \
        "_configure_ws_inet_dev OSC DNS IPv4"

    printf '%s%s\n' \
        '{"data":{"config":{"DNS":"::\u001b]0;gcm-test-title\u0007z"}}}' \
        '' >"${rf_init}"
    if (_configure_ws_inet_dev rf_res "${rf_cfg}" "${rf_node}" "${rf_init}") \
        >"${rf_out}" 2>&1; then
        die "Expected _configure_ws_inet_dev to reject OSC DNS IPv6"
    fi
    _assert_no_esc "${rf_out}" "Invalid DNS IPv6 from API: ::z" \
        "_configure_ws_inet_dev OSC DNS IPv6"
)

printf 'All test_netns_wg_validation.sh tests passed.\n'
