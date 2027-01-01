#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools jq openssl

tmp_dir=""
test_init_sandbox

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"

stage_dir="${tmp_dir}/wg_link"
create_directory "${stage_dir}"

# 14. Standalone domain module sourcing and shared AWG bounds validation.
for _iso_mod in ws_cidr ws_inventory ws_auth; do
    bash "${REPO_ROOT}/tests/helpers/check_module_isolation.sh" \
        "${_iso_mod}" "${REPO_ROOT}"
done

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

# _awg_load_and_validate_params: pre-mktemp validation in isolation
(
    gcm_init_traps
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"
    st_priv="${stage_dir}/priv.key"
    st_psk="${stage_dir}/psk.key"
    st_awg_json="${stage_dir}/awg_ok.json"
    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${st_priv}"
    printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\n' >"${st_psk}"
    printf '{"jc":4,"jmin":40,"jmax":70,"h1":"100-200","i1":"<t>"}\n' \
        >"${st_awg_json}"

    got_priv="" got_psk=""
    declare -A got_awg=()
    _awg_load_and_validate_params "ws-inet" "${st_priv}" "${st_psk}" \
        "${st_awg_json}" got_priv got_psk got_awg
    _assert_eq "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" "${got_priv}" \
        "_awg_load_and_validate_params trims private key"
    _assert_eq "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=" "${got_psk}" \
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

# wg_apply_peers: single-pass jq validation parity, permissions, transitions,
# and 200-peer single-jq-invocation regression check.
(
    gcm_init_traps
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"

    real_jq="$(command -v jq)"
    wg_dir="${stage_dir}/wg_apply_peers"
    wg_bin="${wg_dir}/bin"
    create_directory "${wg_dir}" "${wg_bin}"

    wg_priv="${wg_dir}/wg_p2p.key"
    wg_live="${wg_dir}/live_peers"
    wg_log="${wg_dir}/wg.log"
    jq_log="${wg_dir}/jq.log"
    perm_log="${wg_dir}/perm.log"
    cap_conf="${wg_dir}/captured.conf"
    stderr_log="${wg_dir}/stderr.log"

    own_pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    priv_val="PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPA="
    k1="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
    k2="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="
    k3="DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA="
    k4="EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE="
    k5="FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA="
    k6="GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGA="
    k7="HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHA="
    k8="IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII="

    printf '%s\n' "${priv_val}" >"${wg_priv}"
    chmod 0600 "${wg_priv}"
    : >"${wg_live}"

    export WG_TEST_OWN_PUB="${own_pub}"
    export WG_TEST_PRIV="${priv_val}"
    export WG_TEST_LIVE="${wg_live}"
    export WG_TEST_LOG="${wg_log}"
    export WG_TEST_JQ_LOG="${jq_log}"
    export WG_TEST_PERM_LOG="${perm_log}"
    export WG_TEST_CAP_CONF="${cap_conf}"
    export WG_TEST_REAL_JQ="${real_jq}"

    cat >"${wg_bin}/wg" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
pubkey)
    printf '%s\n' "${WG_TEST_OWN_PUB}"
    ;;
show)
    if [[ -s "${WG_TEST_LIVE}" ]]; then
        cat "${WG_TEST_LIVE}"
    fi
    ;;
setconf | syncconf)
    printf 'wg %s %s\n' "$1" "$2" >>"${WG_TEST_LOG}"
    printf '%s %s\n' "$(stat -c '%a' "$3")" "$(stat -c '%a' "${3%/*}")" \
        >"${WG_TEST_PERM_LOG}"
    cp "$3" "${WG_TEST_CAP_CONF}"
    ;;
*)
    exit 1
    ;;
esac
EOF
    chmod 0755 "${wg_bin}/wg"

    cat >"${wg_bin}/jq" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
    if [[ "${arg}" == *"${WG_TEST_PRIV}"* ]]; then
        printf 'FAIL: priv_key leaked into jq argv\n' >&2
        exit 99
    fi
done
printf 'jq\n' >>"${WG_TEST_JQ_LOG}"
exec "${WG_TEST_REAL_JQ}" "$@"
EOF
    chmod 0755 "${wg_bin}/jq"

    export PATH="${wg_bin}:${PATH}"

    _count_lines() {
        if [[ ! -f "$1" ]]; then
            printf '0\n'
            return 0
        fi
        wc -l <"$1" | tr -d ' '
    }

    # Test A: Full validation parity, edge cases, 0600 perms, 0->N setconf
    export P2P_SUBNET="198.19.240.0/24"
    peers_mix="${wg_dir}/peers_mix.json"
    cat >"${peers_mix}" <<EOF
{
  "revision": 1,
  "peers": [
    {
      "wg_p2p_pubkey": "${k1}",
      "assigned_ip": "198.19.240.2",
      "endpoint_ip": "203.0.113.2",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k2}",
      "assigned_ip": "198.19.240.3/32",
      "endpoint_ip": "203.0.113.3",
      "endpoint_port": "51821"
    },
    {
      "wg_p2p_pubkey": "${k3}",
      "assigned_ip": "198.19.240.4",
      "endpoint_ip": null,
      "endpoint_port": null
    },
    {
      "wg_p2p_pubkey": "${k4}",
      "assigned_ip": "198.19.240.5",
      "endpoint_ip": "203.0.113.04",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k5}",
      "assigned_ip": "198.19.240.6",
      "endpoint_ip": "203.0.113.6",
      "endpoint_port": 0
    },
    {
      "wg_p2p_pubkey": "${k6}",
      "assigned_ip": "198.19.240.7",
      "endpoint_ip": "203.0.113.7",
      "endpoint_port": 65536
    },
    {
      "wg_p2p_pubkey": "${k7}",
      "assigned_ip": "198.19.240.8",
      "endpoint_ip": 12345,
      "endpoint_port": true
    },
    {
      "wg_p2p_pubkey": "${own_pub}",
      "assigned_ip": "198.19.240.1",
      "endpoint_ip": "203.0.113.1",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "",
      "assigned_ip": "198.19.240.10"
    },
    {
      "wg_p2p_pubkey": "shortkey=",
      "assigned_ip": "198.19.240.11"
    },
    {
      "wg_p2p_pubkey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==",
      "assigned_ip": "198.19.240.12"
    },
    {
      "wg_p2p_pubkey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB!=",
      "assigned_ip": "198.19.240.13"
    },
    {
      "wg_p2p_pubkey": 999,
      "assigned_ip": "198.19.240.14"
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.09"
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.256"
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.15/24"
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.16/032"
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.241.10/32"
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": 12345
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.20",
      "endpoint_ip": "203.0.113.20|bad",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.21",
      "endpoint_ip": "203.0.113.21\n[Peer]",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.22",
      "endpoint_ip": "203.0.113.22",
      "endpoint_port": "51820\r"
    },
    null,
    42,
    "not-an-object",
    [],
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.99",
      "endpoint_ip": "203.0.113.99",
      "endpoint_port": "abc"
    }
  ]
}
EOF

    : >"${wg_log}"
    : >"${jq_log}"
    : >"${stderr_log}"
    wg_apply_peers "wg-p2p" "${wg_priv}" "51820" "${peers_mix}" \
        2>"${stderr_log}"

    _assert_eq "wg setconf wg-p2p" "$(<"${wg_log}")" \
        "0->N transition uses setconf"
    _assert_eq "1" "$(_count_lines "${jq_log}")" \
        "wg_apply_peers invokes jq once"
    _assert_eq "600 700" "$(<"${perm_log}")" \
        "cfg_file is 0600 inside 0700 temp dir"
    _assert_eq "" "$(<"${stderr_log}")" \
        "no stderr leaked on mixed/invalid peer entries"

    expected_mix="${wg_dir}/expected_mix.conf"
    cat >"${expected_mix}" <<EOF
[Interface]
PrivateKey = ${priv_val}
ListenPort = 51820

[Peer]
PublicKey = ${k1}
AllowedIPs = 198.19.240.2/32
Endpoint = 203.0.113.2:51820

[Peer]
PublicKey = ${k2}
AllowedIPs = 198.19.240.3/32
Endpoint = 203.0.113.3:51821

[Peer]
PublicKey = ${k3}
AllowedIPs = 198.19.240.4/32

[Peer]
PublicKey = ${k4}
AllowedIPs = 198.19.240.5/32

[Peer]
PublicKey = ${k5}
AllowedIPs = 198.19.240.6/32

[Peer]
PublicKey = ${k6}
AllowedIPs = 198.19.240.7/32

[Peer]
PublicKey = ${k7}
AllowedIPs = 198.19.240.8/32

[Peer]
PublicKey = ${k8}
AllowedIPs = 198.19.240.99/32
EOF
    cmp -s "${expected_mix}" "${cap_conf}" ||
        die "rendered config mismatch for peers_mix.json"

    # Test B: Fingerprint cache hit, N->M syncconf, M->0 setconf
    printf '%s\n' "${k1}" >"${wg_live}"
    : >"${wg_log}"
    : >"${jq_log}"
    wg_apply_peers "wg-p2p" "${wg_priv}" "51820" "${peers_mix}"
    _assert_eq "0" "$(_count_lines "${wg_log}")" \
        "unchanged fingerprint skips wg apply"
    _assert_eq "0" "$(_count_lines "${jq_log}")" \
        "unchanged fingerprint skips jq"

    peers_one="${wg_dir}/peers_one.json"
    printf '{"peers":[{"wg_p2p_pubkey":"%s","assigned_ip":"198.19.240.2"}]}\n' \
        "${k1}" >"${peers_one}"
    : >"${wg_log}"
    : >"${jq_log}"
    wg_apply_peers "wg-p2p" "${wg_priv}" "51820" "${peers_one}"
    _assert_eq "wg syncconf wg-p2p" "$(<"${wg_log}")" \
        "N->M transition uses syncconf"
    _assert_eq "1" "$(_count_lines "${jq_log}")" \
        "N->M invokes jq once"

    peers_empty="${wg_dir}/peers_empty.json"
    printf '{"peers":[]}\n' >"${peers_empty}"
    : >"${wg_log}"
    wg_apply_peers "wg-p2p" "${wg_priv}" "51820" "${peers_empty}"
    _assert_eq "wg setconf wg-p2p" "$(<"${wg_log}")" \
        "M->0 transition uses setconf"
    _assert_not_contains "$(<"${cap_conf}")" "[Peer]" \
        "empty peers renders no [Peer] block"

    # Test C: Malformed JSON and missing peers file trigger setconf cleanly
    peers_bad="${wg_dir}/peers_bad.json"
    printf '{not valid json\n' >"${peers_bad}"
    : >"${wg_log}"
    : >"${stderr_log}"
    wg_apply_peers "wg-p2p" "${wg_priv}" "not-a-port" "${peers_bad}" \
        2>"${stderr_log}"
    _assert_eq "wg setconf wg-p2p" "$(<"${wg_log}")" \
        "malformed JSON triggers setconf"
    _assert_eq "" "$(<"${stderr_log}")" \
        "malformed JSON produces no stderr"
    _assert_contains "$(<"${cap_conf}")" "ListenPort = 0" \
        "invalid listen_port normalizes to 0"
    _assert_not_contains "$(<"${cap_conf}")" "[Peer]" \
        "malformed JSON renders no [Peer] block"

    : >"${wg_log}"
    wg_apply_peers "wg-p2p" "${wg_priv}" "51820" "${wg_dir}/missing.json"
    _assert_eq "wg setconf wg-p2p" "$(<"${wg_log}")" \
        "missing peers file triggers setconf"

    # Test D: Unset, empty, invalid, and /0 P2P_SUBNET
    unset P2P_SUBNET
    : >"${wg_log}"
    GCM_FORCE_REFRESH=1 wg_apply_peers "wg-p2p" "${wg_priv}" "51820" \
        "${peers_one}"
    _assert_eq "wg setconf wg-p2p" "$(<"${wg_log}")" \
        "unset P2P_SUBNET renders 0 peers and uses setconf"
    _assert_not_contains "$(<"${cap_conf}")" "[Peer]" \
        "unset P2P_SUBNET emits no [Peer]"

    export P2P_SUBNET=""
    : >"${wg_log}"
    GCM_FORCE_REFRESH=1 wg_apply_peers "wg-p2p" "${wg_priv}" "51820" \
        "${peers_one}"
    _assert_eq "wg setconf wg-p2p" "$(<"${wg_log}")" \
        "empty P2P_SUBNET renders 0 peers and uses setconf"

    export P2P_SUBNET="198.19.240.0/33"
    : >"${wg_log}"
    GCM_FORCE_REFRESH=1 wg_apply_peers "wg-p2p" "${wg_priv}" "51820" \
        "${peers_one}"
    _assert_eq "wg setconf wg-p2p" "$(<"${wg_log}")" \
        "invalid P2P_SUBNET renders 0 peers and uses setconf"

    export P2P_SUBNET="0.0.0.0/0"
    peers_slash0="${wg_dir}/peers_slash0.json"
    cat >"${peers_slash0}" <<EOF
{"peers":[
  {"wg_p2p_pubkey":"${k1}","assigned_ip":"10.1.2.3"},
  {"wg_p2p_pubkey":"${k2}","assigned_ip":"203.0.113.5/32"}
]}
EOF
    : >"${wg_log}"
    GCM_FORCE_REFRESH=1 wg_apply_peers "wg-p2p" "${wg_priv}" "51820" \
        "${peers_slash0}"
    _assert_eq "wg syncconf wg-p2p" "$(<"${wg_log}")" \
        "/0 P2P_SUBNET matches valid /32 IPv4s and uses syncconf"
    _assert_eq "2" "$(grep -c '^\[Peer\]$' "${cap_conf}")" \
        "/0 P2P_SUBNET emits both peers"

    # Test E: 200-peer single-jq-invocation regression test
    export P2P_SUBNET="198.19.0.0/16"
    peers_200="${wg_dir}/peers_200.json"
    "${real_jq}" -n '{
        revision: 200,
        peers: [
            range(0; 200) as $i |
            {
                wg_p2p_pubkey: (
                    ("K" * 38) +
                    (($i + 1000) | tostring) + "A="
                ),
                assigned_ip: (
                    "198.19.\(($i / 250 | floor) + 1).\((($i % 250) + 2))"
                ),
                endpoint_ip: "203.0.113.\((($i % 250) + 1))",
                endpoint_port: (51820 + ($i % 100))
            }
        ]
    }' >"${peers_200}"

    : >"${wg_log}"
    : >"${jq_log}"
    GCM_FORCE_REFRESH=1 wg_apply_peers "wg-p2p" "${wg_priv}" "51820" \
        "${peers_200}"
    _assert_eq "1" "$(_count_lines "${jq_log}")" \
        "200-peer snapshot uses exactly one jq invocation"
    _assert_eq "wg syncconf wg-p2p" "$(<"${wg_log}")" \
        "200-peer snapshot uses syncconf"
    _assert_eq "200" "$(grep -c '^\[Peer\]$' "${cap_conf}")" \
        "200-peer snapshot renders all 200 peers"
    _assert_eq "200" "$(grep -c '^Endpoint = ' "${cap_conf}")" \
        "200-peer snapshot renders all 200 endpoints"
    _assert_eq "0" "$(grep -c '^PersistentKeepalive' "${cap_conf}" || true)" \
        "default P2P_KEEPALIVE_SEC=0 omits PersistentKeepalive"
    : >"${wg_log}"
    P2P_KEEPALIVE_SEC=25 wg_apply_peers "wg-p2p" "${wg_priv}" "51820" \
        "${peers_200}"
    _assert_eq "wg syncconf wg-p2p" "$(<"${wg_log}")" \
        "changing P2P_KEEPALIVE_SEC invalidates wg_peers fingerprint"
    _assert_eq "200" "$(grep -c '^PersistentKeepalive = 25$' "${cap_conf}")" \
        "P2P_KEEPALIVE_SEC=25 renders PersistentKeepalive for all 200 peers"

    # Test F: Non-unicast endpoints dropped; numeric/exponent ports normalized
    export P2P_SUBNET="198.19.240.0/24"
    peers_ep_ports="${wg_dir}/peers_ep_ports.json"
    cat >"${peers_ep_ports}" <<EOF
{
  "revision": 201,
  "peers": [
    {
      "wg_p2p_pubkey": "${k1}",
      "assigned_ip": "198.19.240.10",
      "endpoint_ip": "0.1.2.3",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k2}",
      "assigned_ip": "198.19.240.11",
      "endpoint_ip": "127.0.0.1",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k3}",
      "assigned_ip": "198.19.240.12",
      "endpoint_ip": "169.254.1.1",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k4}",
      "assigned_ip": "198.19.240.13",
      "endpoint_ip": "224.0.0.1",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k5}",
      "assigned_ip": "198.19.240.14",
      "endpoint_ip": "255.255.255.255",
      "endpoint_port": 51820
    },
    {
      "wg_p2p_pubkey": "${k6}",
      "assigned_ip": "198.19.240.15",
      "endpoint_ip": "203.0.113.15",
      "endpoint_port": 51820.0
    },
    {
      "wg_p2p_pubkey": "${k7}",
      "assigned_ip": "198.19.240.16",
      "endpoint_ip": "203.0.113.16",
      "endpoint_port": 1e4
    },
    {
      "wg_p2p_pubkey": "${k8}",
      "assigned_ip": "198.19.240.17",
      "endpoint_ip": "203.0.113.17",
      "endpoint_port": "051820"
    },
    {
      "wg_p2p_pubkey": "I11111111111111111111111111111111111111111A=",
      "assigned_ip": "198.19.240.18",
      "endpoint_ip": "203.0.113.18",
      "endpoint_port": 51820.5
    },
    {
      "wg_p2p_pubkey": "J11111111111111111111111111111111111111111A=",
      "assigned_ip": "198.19.240.19",
      "endpoint_ip": "203.0.113.19",
      "endpoint_port": 1e5
    }
  ]
}
EOF
    : >"${wg_log}"
    : >"${stderr_log}"
    GCM_FORCE_REFRESH=1 wg_apply_peers "wg-p2p" "${wg_priv}" "51820" \
        "${peers_ep_ports}" 2>"${stderr_log}"
    _assert_eq "" "$(<"${stderr_log}")" \
        "no stderr on non-unicast and numeric port peer cases"
    _assert_eq "10" "$(grep -c '^\[Peer\]$' "${cap_conf}")" \
        "all 10 peers rendered with AllowedIPs"
    _assert_eq "3" "$(grep -c '^Endpoint = ' "${cap_conf}")" \
        "only 3 valid unicast+port endpoints rendered"
    for bad_ep in 0.1.2.3 127.0.0.1 169.254.1.1 224.0.0.1 255.255.255.255; do
        _assert_not_contains "$(<"${cap_conf}")" "Endpoint = ${bad_ep}:" \
            "non-unicast endpoint ${bad_ep} dropped"
    done
    _assert_contains "$(<"${cap_conf}")" "Endpoint = 203.0.113.15:51820" \
        "float-integer port 51820.0 normalized to 51820"
    _assert_contains "$(<"${cap_conf}")" "Endpoint = 203.0.113.16:10000" \
        "exponent port 1e4 normalized to 10000"
    _assert_contains "$(<"${cap_conf}")" "Endpoint = 203.0.113.17:51820" \
        "leading-zero string port 051820 normalized to 51820"
    _assert_not_contains "$(<"${cap_conf}")" "Endpoint = 203.0.113.18:" \
        "fractional port 51820.5 dropped"
    _assert_not_contains "$(<"${cap_conf}")" "Endpoint = 203.0.113.19:" \
        "out-of-range exponent port 1e5 dropped"
)

# wg_has_stale_handshake: fail closed on empty output, wg errors, missing
# expected_peer, or malformed timestamps; evaluate fresh vs stale peers.
(
    gcm_init_traps
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"

    hs_dir="${stage_dir}/wg_stale_hs"
    hs_bin="${hs_dir}/bin"
    create_directory "${hs_dir}" "${hs_bin}"

    hs_out="${hs_dir}/latest_handshakes"
    hs_rc="${hs_dir}/wg_rc"
    printf '0\n' >"${hs_rc}"
    : >"${hs_out}"

    export WG_HS_TEST_OUT="${hs_out}"
    export WG_HS_TEST_RC="${hs_rc}"

    cat >"${hs_bin}/wg" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
rc="$(<"${WG_HS_TEST_RC}")"
if ((rc != 0)); then
    printf 'Unable to access interface: No such device\n' >&2
    exit "${rc}"
fi
if [[ -s "${WG_HS_TEST_OUT}" ]]; then
    cat "${WG_HS_TEST_OUT}"
fi
EOF
    chmod 0755 "${hs_bin}/wg"
    export PATH="${hs_bin}:${PATH}"

    peer_a="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    peer_b="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
    now_ts=""
    printf -v now_ts '%(%s)T' -1
    fresh_ts=$((now_ts - 10))
    stale_ts=$((now_ts - 200))

    # Empty latest-handshakes output fails closed (returns 0 / stale)
    : >"${hs_out}"
    printf '0\n' >"${hs_rc}"
    if ! wg_has_stale_handshake 180 "ws-inet" "" "" "wireguard"; then
        die "empty latest-handshakes should be treated as stale"
    fi
    if ! wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "empty latest-handshakes with expected_peer should be stale"
    fi

    # wg inspection failure fails closed (returns 0 / stale)
    printf '%s\t%s\n' "${peer_a}" "${fresh_ts}" >"${hs_out}"
    printf '1\n' >"${hs_rc}"
    if ! wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "wg command failure should be treated as stale"
    fi
    printf '0\n' >"${hs_rc}"

    # Missing expected_peer (only another fresh peer present) fails closed
    printf '%s\t%s\n' "${peer_b}" "${fresh_ts}" >"${hs_out}"
    if ! wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "missing expected_peer should be treated as stale"
    fi

    # Malformed and non-numeric timestamp lines do not count as valid peers
    {
        printf '%s\tnot-a-number\n' "${peer_a}"
        printf '%s\t\n' "${peer_a}"
        printf '\t%s\n' "${fresh_ts}"
        printf '%s\t%s\textra\n' "${peer_a}" "${fresh_ts}"
    } >"${hs_out}"
    if ! wg_has_stale_handshake 180 "ws-inet" "" "" "wireguard"; then
        die "malformed/non-numeric timestamps should be treated as stale"
    fi
    if ! wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "malformed expected_peer timestamps should be treated as stale"
    fi

    # Fresh peer returns 1 (healthy) with and without expected_peer
    printf '%s\t%s\n' "${peer_a}" "${fresh_ts}" >"${hs_out}"
    if wg_has_stale_handshake 180 "ws-inet" "" "" "wireguard"; then
        die "fresh peer without expected_peer should be healthy"
    fi
    if wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "fresh matching expected_peer should be healthy"
    fi

    # Fresh expected_peer ignores unrelated stale peer
    {
        printf '%s\t0\n' "${peer_b}"
        printf '%s\t%s\n' "${peer_a}" "${fresh_ts}"
    } >"${hs_out}"
    if wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "fresh expected_peer should ignore unrelated stale peer"
    fi

    # Stale peer (expired timestamp and zero timestamp) returns 0 (stale)
    printf '%s\t%s\n' "${peer_a}" "${stale_ts}" >"${hs_out}"
    if ! wg_has_stale_handshake 180 "ws-inet" "" "" "wireguard"; then
        die "expired handshake without expected_peer should be stale"
    fi
    if ! wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "expired expected_peer handshake should be stale"
    fi

    printf '%s\t0\n' "${peer_a}" >"${hs_out}"
    if ! wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "zero handshake timestamp should be stale"
    fi
)

# apply_outer_wg_link: WS_KEEPALIVE_SEC parameterizes persistent-keepalive
# (Linux default 25, Android default 0, explicit override honored).
(
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"
    ka_dir="${tmp_dir}/outer_ka"
    mkdir -p "${ka_dir}"
    ka_log="${ka_dir}/wg.log"
    priv_f="${ka_dir}/priv.key"
    psk_f="${ka_dir}/psk.key"
    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${priv_f}"
    printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' >"${psk_f}"
    run_wg() {
        printf '%s ' "$@" >"${ka_log}"
        printf '\n' >>"${ka_log}"
    }
    GCM_PLATFORM=linux WS_KEEPALIVE_SEC="" apply_outer_wg_link \
        "ws-inet" "wireguard" "0x51801" "${priv_f}" "${psk_f}" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" \
        "203.0.113.10" "443" "0.0.0.0/0"
    grep -q 'persistent-keepalive 25' "${ka_log}" ||
        die "Linux default WS_KEEPALIVE_SEC should be 25"
    GCM_PLATFORM=android WS_KEEPALIVE_SEC="" apply_outer_wg_link \
        "ws-inet" "wireguard" "0x05220000" "${priv_f}" "${psk_f}" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" \
        "203.0.113.10" "443" "0.0.0.0/0"
    grep -q 'persistent-keepalive 0' "${ka_log}" ||
        die "Android default WS_KEEPALIVE_SEC should be 0"
    GCM_PLATFORM=android WS_KEEPALIVE_SEC=30 apply_outer_wg_link \
        "ws-inet" "wireguard" "0x05220000" "${priv_f}" "${psk_f}" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" \
        "203.0.113.10" "443" "0.0.0.0/0"
    grep -q 'persistent-keepalive 30' "${ka_log}" ||
        die "explicit WS_KEEPALIVE_SEC=30 should override Android default"
)

# wg_has_stale_handshake: HANDSHAKE_STALE_SEC=0 disables check, and
# WS_KEEPALIVE_SEC=0 gates staleness on tx_bytes growth without rx/handshake.
(
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"
    tx_dir="${tmp_dir}/tx_stale"
    mkdir -p "${tx_dir}"
    export GCM_RUN_DIR="${tx_dir}"
    hs_out="${tx_dir}/hs"
    tx_out="${tx_dir}/tx"
    peer_a="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    now="$(printf '%(%s)T' -1)"
    stale_ts=$((now - 600))

    wg_latest_handshakes() { cat "${hs_out}"; }
    wg_transfer_stats() { cat "${tx_out}"; }

    printf '%s\t%s\n' "${peer_a}" "${stale_ts}" >"${hs_out}"
    if wg_has_stale_handshake 0 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "stale_sec=0 must disable stale handshake detection"
    fi

    # WS_KEEPALIVE_SEC=0: first observation records baseline, not stale (idle)
    export WS_KEEPALIVE_SEC=0
    printf '%s\t1000\t500\n' "${peer_a}" >"${tx_out}"
    if wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "idle tunnel on first check with WS_KEEPALIVE_SEC=0 must not stale"
    fi

    # Still idle (same tx/rx): not stale
    if wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "unchanged tx/rx with WS_KEEPALIVE_SEC=0 must not stale"
    fi

    # Traffic flowing in both directions: not stale
    printf '%s\t2000\t1200\n' "${peer_a}" >"${tx_out}"
    if wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "growing rx+tx with WS_KEEPALIVE_SEC=0 must not stale"
    fi

    # Outbound tx grows while rx and handshake stay frozen: stale!
    printf '%s\t2000\t1900\n' "${peer_a}" >"${tx_out}"
    if ! wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "tx growth with frozen rx and old handshake must be stale"
    fi

    # Never handshaken (ts=0) is always stale even with WS_KEEPALIVE_SEC=0
    printf '%s\t0\n' "${peer_a}" >"${hs_out}"
    if ! wg_has_stale_handshake 180 "ws-inet" "" "${peer_a}" "wireguard"; then
        die "ts=0 must still be stale when WS_KEEPALIVE_SEC=0"
    fi

    # _wg_peer_tx_stalled fails closed on empty stats or missing target peer
    : >"${tx_out}"
    if ! _wg_peer_tx_stalled "ws-inet" "" "wireguard" "${peer_a}" \
        "${stale_ts}"; then
        die "_wg_peer_tx_stalled must fail closed on empty transfer stats"
    fi
    printf '%s\t1000\t500\n' \
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" >"${tx_out}"
    if ! _wg_peer_tx_stalled "ws-inet" "" "wireguard" "${peer_a}" \
        "${stale_ts}"; then
        die "_wg_peer_tx_stalled must fail closed when target peer is missing"
    fi

    # _wg_peer_tx_stalled warns with sanitized error on write failure, rc=1
    printf '%s\t3000\t2000\n' "${peer_a}" >"${tx_out}"
    write_file_atomic() {
        printf 'disk full\n\033[31mro fs\033[0m\n' >&2
        return 1
    }
    w_err=""
    w_rc=0
    w_err="$(
        _wg_peer_tx_stalled "ws-inet" "" "wireguard" "${peer_a}" \
            "${stale_ts}" 2>&1
    )" || w_rc=$?
    _assert_eq "1" "${w_rc}" \
        "_wg_peer_tx_stalled returns 1 when write_file_atomic fails"
    _assert_contains "${w_err}" "Failed to write transfer state" \
        "_wg_peer_tx_stalled logs warning on write failure"
    _assert_contains "${w_err}" "wg_transfer_ws-inet_" \
        "_wg_peer_tx_stalled warning includes state_file path"
    _assert_contains "${w_err}" "disk full ro fs" \
        "_wg_peer_tx_stalled warning includes sanitized error"
)

# apply_outer_wg_link with amneziawg and WS_KEEPALIVE_SEC=0 omits
# PersistentKeepalive, and non-zero keepalive includes it.
(
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"
    awg_dir="${tmp_dir}/outer_awg_ka"
    mkdir -p "${awg_dir}"
    export GCM_RUN_DIR="${awg_dir}/run"
    mkdir -p "${GCM_RUN_DIR}"
    priv_f="${awg_dir}/priv.key"
    psk_f="${awg_dir}/psk.key"
    awg_j="${awg_dir}/preset.json"
    captured="${awg_dir}/captured.conf"
    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${priv_f}"
    printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ=\n' >"${psk_f}"
    printf '{"jc":4,"jmin":40,"jmax":70,"s1":15,"s2":20}\n' >"${awg_j}"
    run_wg_kind() {
        cp "$4" "${captured}"
        return 0
    }
    GCM_PLATFORM=android WS_KEEPALIVE_SEC=0 apply_outer_wg_link \
        "ws-inet" "amneziawg" "0x05220000" "${priv_f}" "${psk_f}" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" \
        "203.0.113.10" "443" "0.0.0.0/0" "${awg_j}"
    if grep -q '^PersistentKeepalive' "${captured}"; then
        die "amneziawg with WS_KEEPALIVE_SEC=0 must omit PersistentKeepalive"
    fi
    GCM_PLATFORM=linux WS_KEEPALIVE_SEC=25 apply_outer_wg_link \
        "ws-inet" "amneziawg" "0x51801" "${priv_f}" "${psk_f}" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" \
        "203.0.113.10" "443" "0.0.0.0/0" "${awg_j}"
    grep -q '^PersistentKeepalive = 25$' "${captured}" ||
        die "amneziawg with WS_KEEPALIVE_SEC=25 must emit PersistentKeepalive"
)

# wg_transfer_state_clear removes by peer, interface/netns, all, and handles
# empty GCM_RUN_DIR safely without unexpanded globs.
(
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"
    clr_dir="${tmp_dir}/transfer_clear"
    mkdir -p "${clr_dir}"
    export GCM_RUN_DIR="${clr_dir}"
    p1="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    p2="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    f_inet_p1="$(_wg_transfer_state_path "ws-inet" "" "${p1}")"
    f_inet_p2="$(_wg_transfer_state_path "ws-inet" "" "${p2}")"
    f_p2p_ns="$(_wg_transfer_state_path "ws-p2p" "ns_p2p" "${p1}")"
    f_other="${clr_dir}/unrelated.state"
    printf '1\n' >"${f_inet_p1}"
    printf '2\n' >"${f_inet_p2}"
    printf '3\n' >"${f_p2p_ns}"
    printf 'keep\n' >"${f_other}"

    wg_transfer_state_clear "ws-inet" "" "${p1}"
    [[ ! -e "${f_inet_p1}" ]] || die "peer-specific clear did not remove p1"
    [[ -e "${f_inet_p2}" && -e "${f_p2p_ns}" ]] ||
        die "peer-specific clear removed unrelated state files"

    wg_transfer_state_clear "ws-p2p" "ns_p2p"
    [[ ! -e "${f_p2p_ns}" ]] || die "iface+netns clear did not remove ws-p2p"
    [[ -e "${f_inet_p2}" ]] || die "iface+netns clear removed ws-inet"

    wg_transfer_state_clear
    [[ ! -e "${f_inet_p2}" ]] || die "global clear did not remove remaining"
    [[ -e "${f_other}" ]] || die "global clear removed unrelated file"

    # Empty run dir must not pass an unexpanded glob to force_remove.
    shopt -u nullglob
    force_remove() {
        local arg
        for arg in "$@"; do
            [[ "${arg}" != *"*"* ]] ||
                die "unexpanded glob passed to force_remove: ${arg}"
        done
    }
    wg_transfer_state_clear
    wg_transfer_state_clear "ws-inet"
    if shopt -q nullglob; then
        die "wg_transfer_state_clear leaked nullglob shell option"
    fi
)

printf 'All test_wg_link.sh tests passed.\n'
