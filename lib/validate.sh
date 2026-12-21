# shellcheck shell=bash
# Pure network and encoding validators with zero runtime state.

[[ -n "${_GCM_VALIDATE_LOADED:-}" ]] && return 0
readonly _GCM_VALIDATE_LOADED=1

ipv4_to_int() {
    local _v4_ip="${1:-}"
    local _v4_out="${2:-}"
    local _v4_re='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'
    if [[ ! "${_v4_ip}" =~ ${_v4_re} ]]; then
        return 1
    fi
    local _v4_a="${BASH_REMATCH[1]}"
    local _v4_b="${BASH_REMATCH[2]}"
    local _v4_c="${BASH_REMATCH[3]}"
    local _v4_d="${BASH_REMATCH[4]}"
    local _v4_o
    for _v4_o in "${_v4_a}" "${_v4_b}" "${_v4_c}" "${_v4_d}"; do
        if [[ "${_v4_o}" =~ ^0[0-9]+$ ]] || ((_v4_o > 255)); then
            return 1
        fi
    done
    local _v4_val=$(((10#${_v4_a} << 24) | (10#${_v4_b} << 16) | (\
        10#${_v4_c} << 8) | 10#${_v4_d}))
    if [[ -n "${_v4_out}" ]]; then
        printf -v "${_v4_out}" '%u' "${_v4_val}"
    else
        printf '%u\n' "${_v4_val}"
    fi
}

int_to_ipv4() {
    local _iv_val="${1:?missing ipv4 int}"
    local _iv_out="${2:-}"
    local _iv_str
    printf -v _iv_str '%d.%d.%d.%d' \
        $(((_iv_val >> 24) & 255)) \
        $(((_iv_val >> 16) & 255)) \
        $(((_iv_val >> 8) & 255)) \
        $((_iv_val & 255))
    if [[ -n "${_iv_out}" ]]; then
        printf -v "${_iv_out}" '%s' "${_iv_str}"
    else
        printf '%s\n' "${_iv_str}"
    fi
}

ipv4_host_mask() {
    local _hm_prefix="${1:?missing prefix}"
    local _hm_out="${2:-}"
    local _hm_bits=$((32 - 10#${_hm_prefix}))
    local _hm_val
    if ((_hm_bits == 32)); then
        _hm_val=4294967295
    else
        _hm_val=$(((1 << _hm_bits) - 1))
    fi
    if [[ -n "${_hm_out}" ]]; then
        printf -v "${_hm_out}" '%u' "${_hm_val}"
    else
        printf '%u\n' "${_hm_val}"
    fi
}

is_valid_ipv4() {
    local _unused
    ipv4_to_int "${1:-}" _unused
}

is_valid_port() {
    local p="${1:-}"
    [[ "${p}" =~ ^[0-9]+$ ]] && ((10#${p} >= 1 && 10#${p} <= 65535))
}

is_valid_b64_key() {
    local key="${1:-}"
    [[ "${key}" =~ ^[A-Za-z0-9+/]{43}=$ ]]
}

is_valid_ws_token() {
    local tok="${1:-}"
    [[ -n "${tok}" && "${tok}" =~ ^[A-Za-z0-9:._~+/=-]+$ ]]
}

is_printable_single_line_ascii() {
    local val="${1-}"
    local max_len="${2:-4096}"
    local LC_ALL=C
    local re='^[ -~]+$'
    [[ -n "${val}" && "${val}" =~ ${re} ]] && ((${#val} <= max_len))
}

is_valid_hostname_label() {
    local lbl="${1:-}"
    [[ "${lbl}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]
}

is_valid_dns_domain() {
    local dom="${1:-}"
    local lbl_re='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    ((${#dom} >= 1 && ${#dom} <= 253)) &&
        [[ "${dom}" =~ ^${lbl_re}(\.${lbl_re})*$ ]] &&
        [[ "${dom}" != "local" && "${dom}" != *.local ]]
}

ipv6_expand_bytes() {
    local _v6_addr="${1:-}"
    local _v6_out="${2:-}"
    if [[ -z "${_v6_addr}" || "${_v6_addr}" == *:::* ||
        "${_v6_addr}" == *.* ]]; then
        return 1
    fi
    local _v6_left="" _v6_right=""
    if [[ "${_v6_addr}" == *::* ]]; then
        _v6_left="${_v6_addr%%::*}"
        _v6_right="${_v6_addr#*::}"
        if [[ "${_v6_right}" == *::* ]]; then
            return 1
        fi
    else
        _v6_left="${_v6_addr}"
    fi

    local -a _v6_lp=() _v6_rp=()
    if [[ -n "${_v6_left}" ]]; then
        IFS=':' read -r -a _v6_lp <<<"${_v6_left}"
        if [[ "${_v6_left}" == *: || "${_v6_left}" == :* ]]; then
            return 1
        fi
    fi
    if [[ -n "${_v6_right}" ]]; then
        IFS=':' read -r -a _v6_rp <<<"${_v6_right}"
        if [[ "${_v6_right}" == *: || "${_v6_right}" == :* ]]; then
            return 1
        fi
    fi

    local _v6_tot=$((${#_v6_lp[@]} + ${#_v6_rp[@]}))
    local -a _v6_words=()
    local _v6_zeros=0
    if [[ "${_v6_addr}" == *::* ]]; then
        ((_v6_tot <= 7)) || return 1
        _v6_zeros=$((8 - _v6_tot))
    elif ((_v6_tot != 8)); then
        return 1
    fi

    local _v6_p _v6_i
    for _v6_p in "${_v6_lp[@]}"; do
        [[ "${_v6_p}" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
        _v6_words+=("$((16#${_v6_p}))")
    done
    for ((_v6_i = 0; _v6_i < _v6_zeros; _v6_i++)); do
        _v6_words+=(0)
    done
    for _v6_p in "${_v6_rp[@]}"; do
        [[ "${_v6_p}" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
        _v6_words+=("$((16#${_v6_p}))")
    done

    local -a _v6_bytes=()
    local _v6_w
    for _v6_w in "${_v6_words[@]}"; do
        _v6_bytes+=($(((_v6_w >> 8) & 255)) $((_v6_w & 255)))
    done
    local IFS=' '
    if [[ -n "${_v6_out}" ]]; then
        printf -v "${_v6_out}" '%s' "${_v6_bytes[*]}"
    else
        printf '%s\n' "${_v6_bytes[*]}"
    fi
}

is_valid_cidr() {
    local cidr="${1:-}"
    if [[ "${cidr}" != */* ]]; then
        return 1
    fi
    local addr="${cidr%/*}"
    local prefix="${cidr#*/}"
    if [[ ! "${prefix}" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    if [[ "${addr}" == *:* ]]; then
        ((10#${prefix} >= 0 && 10#${prefix} <= 128)) || return 1
        local _unused
        ipv6_expand_bytes "${addr}" _unused
        return $?
    fi
    ((10#${prefix} >= 0 && 10#${prefix} <= 32)) || return 1
    is_valid_ipv4 "${addr}"
}
