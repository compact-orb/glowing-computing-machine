#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools awk base64 openssl python3

test_init_sandbox

# shellcheck source=../lib/ws_cidr.sh
source "${REPO_ROOT}/lib/ws_cidr.sh"

# Generate test keys in Python, including keys whose SHA-256 contains 0x00 bytes
# at offset 0 and in IPv6-mapped ranges, plus Desktop-App C++-equivalent oracle.
mapfile -t VECTORS < <(
    python3 - <<'PY'
import base64
import hashlib
import ipaddress

def find_key_with_zero(offset):
    for i in range(1, 50000):
        raw = i.to_bytes(32, "little")
        d = hashlib.sha256(raw).digest()
        if d[offset] == 0:
            return base64.b64encode(raw).decode()
    raise RuntimeError(f"no key found with zero at {offset}")

keys = [
    base64.b64encode(bytes(range(32))).decode(),
    find_key_with_zero(0),
    find_key_with_zero(2),
    find_key_with_zero(8),
]

cidrs_v4 = ["100.64.0.0/10", "10.0.0.0/8", "172.16.128.0/17", "192.0.2.5/32"]
cidrs_v6 = [
    "fd00:1234::/48",
    "2607:f010::/53",
    "2001:db8::/64",
    "fe80::/120",
    "::/128",
]

def oracle_v4(pub_b64, cidr):
    key_bytes = base64.b64decode(pub_b64)
    digest = hashlib.sha256(key_bytes).digest()
    h = (digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]
    net = ipaddress.IPv4Network(cidr, strict=False)
    prefix = net.prefixlen
    host_bits = 32 - prefix
    host_mask = 0xFFFFFFFF if host_bits == 32 else (1 << host_bits) - 1
    net_mask = (~host_mask) & 0xFFFFFFFF
    ip_int = (int(net.network_address) & net_mask) | (h & host_mask)
    return f"{ipaddress.IPv4Address(ip_int)}/32"

def oracle_v6(pub_b64, cidr):
    key_bytes = base64.b64decode(pub_b64)
    digest = hashlib.sha256(key_bytes).digest()
    addr_s, pref_s = cidr.split("/")
    prefix = int(pref_s)
    buf = bytearray(ipaddress.IPv6Address(addr_s).packed)
    for i in range(prefix, 128):
        b_idx = i // 8
        b_bit = 7 - (i % 8)
        h_bit_pos = i - prefix
        h_idx = h_bit_pos // 8
        h_bit = 7 - (h_bit_pos % 8)
        if digest[h_idx] & (1 << h_bit):
            buf[b_idx] |= (1 << b_bit)
        else:
            buf[b_idx] &= ~(1 << b_bit) & 0xFF
    return f"{ipaddress.IPv6Address(bytes(buf))}/128"

for k in keys:
    for c in cidrs_v4:
        print(f"{k}\t{c}\t{oracle_v4(k, c)}")
    for c in cidrs_v6:
        print(f"{k}\t{c}\t{oracle_v6(k, c)}")
PY
)

for row in "${VECTORS[@]}"; do
    IFS=$'\t' read -r pub cidr expected <<<"${row}"
    actual="$(derive_hashed_ip "${pub}" "${cidr}")"
    _assert_eq "${expected}" "${actual}" "HashedCIDR ${cidr}"
done
printf 'PASS: %d HashedCIDR / HashedCIDRv6 vectors matched C++ oracle.\n' \
    "${#VECTORS[@]}"

printf 'All unit_hashed_cidr.sh tests passed.\n'
