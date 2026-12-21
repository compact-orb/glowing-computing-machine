# shellcheck shell=bash
# Windscribe HashedCIDR and HashedCIDRv6 IP derivation.

[[ -n "${_GCM_WS_CIDR_LOADED:-}" ]] && return 0
readonly _GCM_WS_CIDR_LOADED=1

_ws_sha256_pubkey_hex() {
    local _ws_pub="${1:?missing wg pubkey}"
    local _ws_outvar="${2:-}"
    is_valid_b64_key "${_ws_pub}" ||
        die "Invalid 32-byte base64 WireGuard public key"
    local _ws_hex
    _ws_hex="$(
        printf '%s' "${_ws_pub}" |
            base64 --decode |
            openssl dgst -sha256 -r
    )"
    _ws_hex="${_ws_hex%% *}"
    if ((${#_ws_hex} != 64)); then
        die "Failed to compute 256-bit SHA-256 digest"
    fi
    if [[ -n "${_ws_outvar}" ]]; then
        printf -v "${_ws_outvar}" '%s' "${_ws_hex}"
    else
        printf '%s\n' "${_ws_hex}"
    fi
}

_derive_ipv4_from_hex() {
    local digest_hex="$1"
    local cidr="$2"
    local net_ip="${cidr%/*}"
    local prefix="${cidr#*/}"
    local net_int
    ipv4_to_int "${net_ip}" net_int ||
        die "Invalid IPv4 HashedCIDR: $(sanitize_log_value "${cidr}")"
    local hash_u32=$((16#${digest_hex:0:8}))
    local host_mask
    ipv4_host_mask "${prefix}" host_mask
    local net_mask=$(((~host_mask) & 0xFFFFFFFF))
    local ip_int=$(((net_int & net_mask) | (hash_u32 & host_mask)))
    local ip_str
    int_to_ipv4 "${ip_int}" ip_str
    printf '%s/32\n' "${ip_str}"
}

_format_ipv6_rfc5952() {
    local -a words=()
    local i
    for ((i = 0; i < 8; i++)); do
        local hi="$1" lo="$2"
        shift 2
        words+=($(((hi << 8) | lo)))
    done

    local best_start=-1 best_len=0 cur_start=-1 cur_len=0
    for ((i = 0; i < 8; i++)); do
        if ((words[i] == 0)); then
            if ((cur_start == -1)); then
                cur_start="${i}"
                cur_len=1
            else
                cur_len=$((cur_len + 1))
            fi
            if ((cur_len > best_len)); then
                best_start="${cur_start}"
                best_len="${cur_len}"
            fi
        else
            cur_start=-1
            cur_len=0
        fi
    done

    if ((best_len < 2)); then
        best_start=-1
        best_len=0
    fi

    local out="" hex_w=""
    for ((i = 0; i < 8; i++)); do
        if ((best_start != -1 && i == best_start)); then
            out+="::"
            i=$((i + best_len - 1))
            continue
        fi
        if [[ -n "${out}" && "${out}" != *:: ]]; then
            out+=":"
        fi
        printf -v hex_w '%x' "${words[${i}]}"
        out+="${hex_w}"
    done
    printf '%s/128\n' "${out}"
}

_derive_ipv6_from_hex() {
    local digest_hex="$1"
    local cidr="$2"
    local addr="${cidr%/*}"
    local prefix="${cidr#*/}"
    local bytes_str
    ipv6_expand_bytes "${addr}" bytes_str ||
        die "Invalid IPv6 HashedCIDRv6: $(sanitize_log_value "${cidr}")"

    local -a net_bytes=() hash_bytes=()
    IFS=' ' read -r -a net_bytes <<<"${bytes_str}"

    local j
    for ((j = 0; j < 32; j++)); do
        hash_bytes+=($((16#${digest_hex:$((j * 2)):2})))
    done

    local p=$((10#${prefix}))
    local i
    for ((i = p; i < 128; i++)); do
        local b_idx=$((i / 8))
        local b_bit=$((7 - (i % 8)))
        local h_pos=$((i - p))
        local h_idx=$((h_pos / 8))
        local h_bit=$((7 - (h_pos % 8)))
        if (((hash_bytes[h_idx] & (1 << h_bit)) != 0)); then
            net_bytes[b_idx]=$((net_bytes[b_idx] | (1 << b_bit)))
        else
            net_bytes[b_idx]=$((net_bytes[b_idx] & ~(1 << b_bit) & 255))
        fi
    done

    _format_ipv6_rfc5952 "${net_bytes[@]}"
}

derive_hashed_ip() {
    local wg_pubkey="${1:?missing wg pubkey}"
    local cidr="${2:?missing cidr}"
    is_valid_cidr "${cidr}" ||
        die "Invalid HashedCIDR value: $(sanitize_log_value "${cidr}")"
    local digest_hex
    _ws_sha256_pubkey_hex "${wg_pubkey}" digest_hex
    if [[ "${cidr}" == *:* ]]; then
        _derive_ipv6_from_hex "${digest_hex}" "${cidr}"
    else
        _derive_ipv4_from_hex "${digest_hex}" "${cidr}"
    fi
}
