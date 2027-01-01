#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# Parity test suite between Bash validators in lib/validate.sh (plus
# lib/config.sh and lib/p2p_api.sh) and shared jq predicates in
# _GCM_JQ_VALIDATE_DEFS, plus cross-module agreement across p2p_sync.sh,
# wg_link.sh, and unbound_dns.sh.

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools jq

tmp_dir=""
test_init_sandbox

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/p2p_api.sh
source "${REPO_ROOT}/lib/p2p_api.sh"
# shellcheck source=../lib/p2p_sync.sh
source "${REPO_ROOT}/lib/p2p_sync.sh"
# shellcheck source=../lib/wg_link.sh
source "${REPO_ROOT}/lib/wg_link.sh"
# shellcheck source=../lib/unbound_dns.sh
source "${REPO_ROOT}/lib/unbound_dns.sh"

_jq_bool() {
    local expr="$1"
    local val="$2"
    jq -n --arg v "${val}" "${_GCM_JQ_VALIDATE_DEFS}"'$v | ('"${expr}"')'
}

_jq_json_bool() {
    local expr="$1"
    local raw_json="$2"
    jq -n --argjson v "${raw_json}" \
        "${_GCM_JQ_VALIDATE_DEFS}"'$v | ('"${expr}"')'
}

_bash_bool() {
    if "$@" >/dev/null 2>&1; then
        printf 'true\n'
    else
        printf 'false\n'
    fi
}

# === 1. IPv4 parse_ipv4 & ipv4_int parity ===
ipv4_cases=(
    "0.0.0.0"
    "1.2.3.4"
    "10.0.0.1"
    "127.0.0.1"
    "169.254.1.1"
    "198.19.240.1"
    "224.0.0.1"
    "255.255.255.255"
    ""
    "01.2.3.4"
    "1.02.3.4"
    "00.0.0.0"
    "256.0.0.1"
    "1.2.3.999"
    "1.2.3"
    "1.2.3.4.5"
    "1.2.3.4/32"
    "1.2.3.a"
    " 1.2.3.4"
    $'1.2.3.4\n'
)
for ip in "${ipv4_cases[@]}"; do
    b_res="$(_bash_bool is_valid_ipv4 "${ip}")"
    j_res="$(_jq_bool 'parse_ipv4 != null' "${ip}")"
    _assert_eq "${b_res}" "${j_res}" "parse_ipv4 parity for ${ip}"
    if [[ "${b_res}" == "true" ]]; then
        b_int=""
        ipv4_to_int "${ip}" b_int
        j_int="$(
            jq -n --arg v "${ip}" \
                "${_GCM_JQ_VALIDATE_DEFS}"'$v | parse_ipv4 | ipv4_int'
        )"
        _assert_eq "${b_int}" "${j_int}" "ipv4_int parity for ${ip}"
    fi
done

# === 2. is_unicast parity ===
unicast_cases=(
    "0.0.0.0"
    "0.1.2.3"
    "0.255.255.255"
    "1.0.0.1"
    "10.0.0.1"
    "126.255.255.255"
    "127.0.0.1"
    "127.255.255.254"
    "128.0.0.1"
    "169.253.255.255"
    "169.254.0.0"
    "169.254.1.1"
    "169.254.255.255"
    "169.255.0.1"
    "203.0.113.10"
    "223.255.255.255"
    "224.0.0.1"
    "239.255.255.255"
    "240.0.0.1"
    "255.255.255.255"
)
for ip in "${unicast_cases[@]}"; do
    b_res="$(_bash_bool p2p_is_valid_unicast_ipv4 "${ip}")"
    j_res="$(_jq_bool '(parse_ipv4) as $o | $o != null and ($o | is_unicast)' \
        "${ip}")"
    _assert_eq "${b_res}" "${j_res}" "is_unicast parity for ${ip}"
done

# === 3. valid_port parity (strings + JSON numbers/types) ===
port_str_cases=(
    "1"
    "80"
    "443"
    "10000"
    "51820"
    "65535"
    "01"
    "0853"
    "051820"
    "00000065535"
    ""
    "0"
    "0000"
    "65536"
    "99999"
    "100000"
    "18446744073709552469"
    "00018446744073709552469"
    "-1"
    "+80"
    "51820.0"
    "1e4"
    "abc"
    $'51820\n'
)
for p in "${port_str_cases[@]}"; do
    b_res="$(_bash_bool is_valid_port "${p}")"
    j_res="$(_jq_bool 'valid_port' "${p}")"
    _assert_eq "${b_res}" "${j_res}" "valid_port string parity for ${p}"
done

_assert_eq "true" "$(_jq_json_bool 'valid_port' '1')" "valid_port int 1"
_assert_eq "true" "$(_jq_json_bool 'valid_port' '65535')" "valid_port int 65535"
_assert_eq "true" "$(_jq_json_bool 'valid_port' '51820.0')" \
    "valid_port float-int 51820.0"
_assert_eq "true" "$(_jq_json_bool 'valid_port' '1e4')" \
    "valid_port exponent 1e4"
_assert_eq "false" "$(_jq_json_bool 'valid_port' '0')" "valid_port int 0"
_assert_eq "false" "$(_jq_json_bool 'valid_port' '-1')" "valid_port int -1"
_assert_eq "false" "$(_jq_json_bool 'valid_port' '65536')" \
    "valid_port int 65536"
_assert_eq "false" "$(_jq_json_bool 'valid_port' '51820.5')" \
    "valid_port fractional 51820.5"
_assert_eq "false" "$(_jq_json_bool 'valid_port' '1e5')" \
    "valid_port exponent 1e5"
_assert_eq "false" "$(_jq_json_bool 'valid_port' 'null')" "valid_port null"
_assert_eq "false" "$(_jq_json_bool 'valid_port' 'true')" "valid_port bool"
_assert_eq "false" "$(_jq_json_bool 'valid_port' '[]')" "valid_port array"
_assert_eq "false" "$(_jq_json_bool 'valid_port' '{}')" "valid_port object"

# === 4. valid_b64_key parity (shared JSON corpus + all 64 padding chars) ===
wg_fixture="${REPO_ROOT}/tests/fixtures/wg_pubkeys.json"
[[ -r "${wg_fixture}" ]] || die "Missing fixture: ${wg_fixture}"
mapfile -t wg_rows < <(jq -c '.[]' "${wg_fixture}")
((${#wg_rows[@]} > 0)) || die "Empty fixture: ${wg_fixture}"
for row in "${wg_rows[@]}"; do
    k_name="$(jq -r '.name' <<<"${row}")"
    k_exp="$(jq -r '.valid' <<<"${row}")"
    k_raw="$(jq -r '.input + "x"' <<<"${row}")"
    k="${k_raw%x}"
    b_res="$(_bash_bool is_valid_b64_key "${k}")"
    j_res="$(
        jq -r "${_GCM_JQ_VALIDATE_DEFS}"'.input | valid_b64_key' <<<"${row}"
    )"
    _assert_eq "${k_exp}" "${b_res}" "bash valid_b64_key (${k_name})"
    _assert_eq "${k_exp}" "${j_res}" "jq valid_b64_key (${k_name})"
    _assert_eq "${b_res}" "${j_res}" "valid_b64_key parity (${k_name})"
done

b64_alpha="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
b64_canon="AEIMQUYcgkosw048"
b64_prefix="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
for ((idx = 0; idx < ${#b64_alpha}; idx++)); do
    ch="${b64_alpha:idx:1}"
    k="${b64_prefix}${ch}="
    want="false"
    [[ "${b64_canon}" == *"${ch}"* ]] && want="true"
    b_res="$(_bash_bool is_valid_b64_key "${k}")"
    j_res="$(_jq_bool 'valid_b64_key' "${k}")"
    _assert_eq "${want}" "${b_res}" "bash b64 padding char '${ch}'"
    _assert_eq "${want}" "${j_res}" "jq b64 padding char '${ch}'"
done

# === 5. valid_hostname_label parity ===
lbl63="a1234567890123456789012345678901234567890123456789012345678901b"
lbl64="${lbl63}c"
host_cases=(
    "a"
    "0"
    "node-1"
    "${lbl63}"
    "${lbl64}"
    ""
    "-lead"
    "trail-"
    "Upper"
    "a.b"
    "bad space"
    "bad|pipe"
    $'node-1\n'
)
for h in "${host_cases[@]}"; do
    b_res="$(_bash_bool is_valid_hostname_label "${h}")"
    j_res="$(_jq_bool 'valid_hostname_label' "${h}")"
    _assert_eq "${b_res}" "${j_res}" "valid_hostname_label parity for ${h}"
done

# === 6. valid_dns_domain parity ===
dom253="${lbl63}.${lbl63}.${lbl63}.${lbl63:0:61}"
dom254="${lbl63}.${lbl63}.${lbl63}.${lbl63:0:62}"
dom_cases=(
    "a"
    "gcm.internal"
    "cloudflare-dns.com"
    "sub.mesh.example"
    "${dom253}"
    "${dom254}"
    ""
    "local"
    "foo.local"
    "Upper.example"
    "-bad.example"
    "bad-.example"
    "a..b"
    ".leading"
    "trailing."
    $'gcm.internal\n'
)
for d in "${dom_cases[@]}"; do
    b_res="$(_bash_bool is_valid_dns_domain "${d}")"
    j_res="$(_jq_bool 'valid_dns_domain' "${d}")"
    _assert_eq "${b_res}" "${j_res}" "valid_dns_domain parity for ${d}"
done

# === 7. valid_ipv6 parity ===
v6_cases=(
    "::"
    "::1"
    "2001:db8::"
    "2606:4700:4700::1111"
    "fe80::1"
    "0:1:2:3:4:5:6:7"
    "ABCD:ef01:2345:6789:abcd:EF01:2345:6789"
    ""
    ":::"
    "2001:db8::1::2"
    ":1:2:3:4:5:6:7"
    "1:2:3:4:5:6:7:"
    "1:2:3:4:5:6:7"
    "1:2:3:4:5:6:7:8:9"
    "1:2:3:4:5:6:7:8::"
    "12345::1"
    "gggg::1"
    "::ffff:192.0.2.1"
    $'::1\n'
)
for v6 in "${v6_cases[@]}"; do
    b_res="$(_bash_bool ipv6_expand_bytes "${v6}")"
    j_res="$(_jq_bool 'valid_ipv6' "${v6}")"
    _assert_eq "${b_res}" "${j_res}" "valid_ipv6 parity for ${v6}"
done

# === 8. valid_dns_upstream parity (shared JSON corpus) ===
ups_fixture="${REPO_ROOT}/tests/fixtures/dns_upstreams.json"
[[ -r "${ups_fixture}" ]] || die "Missing fixture: ${ups_fixture}"
mapfile -t ups_rows < <(jq -c '.[]' "${ups_fixture}")
((${#ups_rows[@]} > 0)) || die "Empty fixture: ${ups_fixture}"
for row in "${ups_rows[@]}"; do
    u_name="$(jq -r '.name' <<<"${row}")"
    u_exp="$(jq -r '.valid' <<<"${row}")"
    u_raw="$(jq -r '.input + "x"' <<<"${row}")"
    u="${u_raw%x}"
    b_res="$(_bash_bool validate_dns_upstream_entry "${u}")"
    j_res="$(
        jq -r "${_GCM_JQ_VALIDATE_DEFS}"'.input | valid_dns_upstream' \
            <<<"${row}"
    )"
    _assert_eq "${u_exp}" "${b_res}" "bash valid_dns_upstream (${u_name})"
    _assert_eq "${u_exp}" "${j_res}" "jq valid_dns_upstream (${u_name})"
    _assert_eq "${b_res}" "${j_res}" "valid_dns_upstream parity (${u_name})"
done

# === 9. parse_subnet parity against _p2p_ip_in_subnet & CIDR edge cases ===
subnet_pairs=(
    "198.19.240.0/24|198.19.240.5"
    "198.19.240.0/24|198.19.241.5"
    "198.19.240.9/32|198.19.240.9"
    "198.19.240.9/32|198.19.240.10"
    "0.0.0.0/0|0.0.0.0"
    "0.0.0.0/0|255.255.255.255"
    "0.0.0.0/00|0.0.0.0"
    "0.0.0.0/000|0.0.0.0"
    "198.19.240.0/024|198.19.240.1"
    "198.19.240.0/18446744073709551640|198.19.240.1"
    "198.19.240.0/33|198.19.240.1"
    "198.19.240.0/bad|198.19.240.1"
    "198.19.240.01/24|198.19.240.1"
    "2001:db8::/64|198.19.240.1"
)
for pair in "${subnet_pairs[@]}"; do
    sub="${pair%%|*}"
    ip="${pair#*|}"
    b_res="$(_bash_bool _p2p_ip_in_subnet "${ip}" "${sub}")"
    j_res="$(
        jq -n --arg s "${sub}" --arg ip "${ip}" \
            "${_GCM_JQ_VALIDATE_DEFS}"'
            ($s | parse_subnet) as $sub |
            ($ip | parse_ipv4) as $o |
            ($sub != null) and ($o != null) and
            ((($o | ipv4_int) / $sub.div | floor) == $sub.net)
        '
    )"
    _assert_eq "${b_res}" "${j_res}" "parse_subnet parity for ${pair}"
done

cidr_cases=(
    "0.0.0.0/0|true"
    "198.19.240.0/24|true"
    "0.0.0.0/00|false"
    "0.0.0.0/000|false"
    "198.19.240.0/024|false"
    "198.19.240.0/18446744073709551640|false"
    "::/0|true"
    "2001:db8::/64|true"
    "2001:db8::/128|true"
    "::/00|false"
    "::/000|false"
    "2001:db8::/064|false"
    "2001:db8::/129|false"
    "2001:db8::/18446744073709551680|false"
)
for cspec in "${cidr_cases[@]}"; do
    c_val="${cspec%%|*}"
    c_exp="${cspec#*|}"
    b_res="$(_bash_bool is_valid_cidr "${c_val}")"
    _assert_eq "${c_exp}" "${b_res}" "is_valid_cidr for ${c_val}"
done

# === 9b. P2P subnet parity (shared JSON corpus) ===
p2p_fixture="${REPO_ROOT}/tests/fixtures/p2p_subnets.json"
[[ -r "${p2p_fixture}" ]] || die "Missing fixture: ${p2p_fixture}"
mapfile -t p2p_rows < <(jq -c '.[]' "${p2p_fixture}")
((${#p2p_rows[@]} > 0)) || die "Empty fixture: ${p2p_fixture}"
for row in "${p2p_rows[@]}"; do
    s_name="$(jq -r '.name' <<<"${row}")"
    s_exp="$(jq -r '.valid' <<<"${row}")"
    s_raw="$(jq -r '.input + "x"' <<<"${row}")"
    s="${s_raw%x}"
    b_res="$(_bash_bool validate_p2p_subnet "${s}")"
    j_res="$(
        jq -r "${_GCM_JQ_VALIDATE_DEFS}"'
            .input |
            (type == "string") and contains("/") and
            ((parse_subnet) as $sub |
                if $sub == null then false
                else
                    (split("/") | .[0] | parse_ipv4) as $o |
                    (split("/") | .[1] | tonumber) as $pref |
                    ($o != null) and ($pref >= 15) and ($pref <= 29) and
                    (($o | ipv4_int) % $sub.div == 0) and
                    ($o[0] == 198 and ($o[1] == 18 or $o[1] == 19))
                end)
        ' <<<"${row}"
    )"
    _assert_eq "${s_exp}" "${b_res}" "bash validate_p2p_subnet (${s_name})"
    _assert_eq "${s_exp}" "${j_res}" "jq p2p_subnet (${s_name})"
    _assert_eq "${b_res}" "${j_res}" "p2p_subnet parity (${s_name})"
done

# === 10. Cross-module agreement (p2p_sync, wg_link, unbound_dns) ===
peer_k="K11111111111111111111111111111111111111111A="
own_k="O11111111111111111111111111111111111111111A="
empty_cfg="${tmp_dir}/empty-cfg"
create_directory "${empty_cfg}"

# 10a. Non-unicast endpoint_ip rejected by p2p_sync and dropped by wg_link
for bad_ep in 0.1.2.3 127.0.0.1 169.254.1.1 224.0.0.1 255.255.255.255; do
    snap="$(
        jq -n -c --arg k "${peer_k}" --arg ep "${bad_ep}" \
            '{schema_version:1,revision:1,peers:[
                {device_id:"peer-a",wg_p2p_pubkey:$k,
                 assigned_ip:"198.19.240.2",endpoint_ip:$ep,
                 endpoint_port:51820}
            ]}'
    )"
    if p2p_validate_and_filter_snapshot "${snap}" "${own_k}" \
        "198.19.240.0/24" >/dev/null 2>&1; then
        die "p2p_sync should reject non-unicast endpoint ${bad_ep}"
    fi
    wg_out="$(
        jq -r --arg own_pub "${own_k}" --arg subnet "198.19.240.0/24" \
            --argjson keepalive 0 \
            "${_GCM_JQ_VALIDATE_DEFS}${_WG_JQ_RENDER_PEERS}" <<<"${snap}"
    )"
    _assert_not_contains "${wg_out}" "Endpoint =" \
        "wg_link drops Endpoint for non-unicast ${bad_ep}"
done

# 10b. JSON numeric/string port agreement between p2p_sync and wg_link
for port_spec in "51820:true:51820" "51820.0:true:51820" "1e4:true:10000" \
    '"51820":true:51820' '"051820":true:51820' "51820.5:false:" \
    "1e5:false:" "0:false:" "65536:false:"; do
    raw_p="${port_spec%%:*}"
    rest="${port_spec#*:}"
    want_ok="${rest%%:*}"
    want_norm="${rest#*:}"
    snap="$(
        jq -n -c --arg k "${peer_k}" --argjson p "${raw_p}" \
            '{schema_version:1,revision:1,peers:[
                {device_id:"peer-a",wg_p2p_pubkey:$k,
                 assigned_ip:"198.19.240.2",endpoint_ip:"203.0.113.2",
                 endpoint_port:$p}
            ]}'
    )"
    p2p_ok="$(_bash_bool p2p_validate_and_filter_snapshot \
        "${snap}" "${own_k}" "198.19.240.0/24")"
    _assert_eq "${want_ok}" "${p2p_ok}" \
        "p2p_sync port agreement for ${raw_p}"
    wg_out="$(
        jq -r --arg own_pub "${own_k}" --arg subnet "198.19.240.0/24" \
            --argjson keepalive 0 \
            "${_GCM_JQ_VALIDATE_DEFS}${_WG_JQ_RENDER_PEERS}" <<<"${snap}"
    )"
    if [[ "${want_ok}" == "true" ]]; then
        _assert_contains "${wg_out}" "Endpoint = 203.0.113.2:${want_norm}" \
            "wg_link normalizes port ${raw_p} to ${want_norm}"
    else
        _assert_not_contains "${wg_out}" "Endpoint =" \
            "wg_link drops Endpoint for invalid port ${raw_p}"
    fi
done

# 10c. assigned_ip /32 policy agreement across p2p_sync, wg_link, unbound_dns
for aip_spec in "198.19.240.3:true" "198.19.240.3/32:true" \
    "198.19.240.3/24:false" "198.19.240.3/032:false" \
    "198.19.240.3/32/32:false"; do
    aip="${aip_spec%%:*}"
    want_ok="${aip_spec#*:}"
    snap="$(
        jq -n -c --arg k "${peer_k}" --arg aip "${aip}" \
            '{schema_version:1,revision:1,peers:[
                {device_id:"peer-c",wg_p2p_pubkey:$k,
                 assigned_ip:$aip,endpoint_ip:null,endpoint_port:null}
            ]}'
    )"
    p2p_ok="$(_bash_bool p2p_validate_and_filter_snapshot \
        "${snap}" "${own_k}" "198.19.240.0/24")"
    _assert_eq "${want_ok}" "${p2p_ok}" \
        "p2p_sync assigned_ip agreement for ${aip}"

    wg_out="$(
        jq -r --arg own_pub "${own_k}" --arg subnet "198.19.240.0/24" \
            --argjson keepalive 0 \
            "${_GCM_JQ_VALIDATE_DEFS}${_WG_JQ_RENDER_PEERS}" <<<"${snap}"
    )"
    peers_f="${tmp_dir}/peers_aip.json"
    printf '%s\n' "${snap}" >"${peers_f}"
    ub_out="$(
        _unbound_render_conf "robert" "gcm.internal" "" 0 "10.255.255.1" \
            "${empty_cfg}" "${peers_f}"
    )"
    if [[ "${want_ok}" == "true" ]]; then
        _assert_contains "${wg_out}" "AllowedIPs = 198.19.240.3/32" \
            "wg_link accepts assigned_ip ${aip}"
        _assert_contains "${ub_out}" \
            'local-data: "peer-c.gcm.internal. 60 IN A 198.19.240.3"' \
            "unbound_dns accepts assigned_ip ${aip}"
    else
        _assert_not_contains "${wg_out}" "[Peer]" \
            "wg_link rejects assigned_ip ${aip}"
        _assert_not_contains "${ub_out}" "peer-c.gcm.internal." \
            "unbound_dns rejects assigned_ip ${aip}"
    fi
done

printf 'PASS: Bash vs jq validator parity and cross-module checks passed.\n'
