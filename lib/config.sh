# shellcheck shell=bash
# Strict configuration, allowlist parsing, and state file helpers.

[[ -n "${_GCM_CONFIG_LOADED:-}" ]] && return 0
readonly _GCM_CONFIG_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    if [[ ! -L "${BASH_SOURCE[0]}" &&
        -r "${BASH_SOURCE[0]%/*}/lib_dir.sh" ]]; then
        # shellcheck source=../lib/lib_dir.sh
        source "${BASH_SOURCE[0]%/*}/lib_dir.sh"
    else
        _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
        unset _gcm_self
    fi
fi
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi

readonly -A _GCM_CONFIG_DEFAULTS=(
    [ALLOW_LAN_BYPASS]="1"
    [HANDSHAKE_STALE_SEC]="180"
    [HANDSHAKE_WAIT_SEC]="15"
    [MARK_INET]="${GCM_FWMARK_INET_DEFAULT}"
    [MARK_P2P]="${GCM_FWMARK_P2P_DEFAULT}"
    [P2P_DIRECT_WAN]="0"
    [P2P_SUBNET]="198.19.240.0/24"
    [TABLE_INET]="51801"
    [TABLE_P2P]="51802"
    [WS_AWG_I1]=""
    [WS_AWG_I2]=""
    [WS_AWG_I3]=""
    [WS_AWG_I4]=""
    [WS_AWG_I5]=""
    [WS_AWG_JC]=""
    [WS_AWG_JMAX]=""
    [WS_AWG_JMIN]=""
    [WS_AWG_PRESET]=""
    [WS_INET_ENABLED]="1"
    [WS_LOCATION]=""
    [WS_P2P_ENABLED]="0"
    [WS_P2P_LOCATION]=""
    [WS_PORT]=""
    [WS_PROTOCOL]="wireguard"
)

_gcm_build_keys_re() {
    local -n _bkr_map="$1"
    local _bkr_out="$2"
    local IFS='|'
    printf -v "${_bkr_out}" '^(%s)$' "${!_bkr_map[*]}"
}

_GCM_CONFIG_KEYS_RE=""
_gcm_build_keys_re _GCM_CONFIG_DEFAULTS _GCM_CONFIG_KEYS_RE
readonly _GCM_CONFIG_KEYS_RE

_GCM_APP_KEYS_RE='^(APP_ALLOW_P2P|APP_LOCAL_PORTS|APP_SLOT|'
_GCM_APP_KEYS_RE+='WS_LOCATION|WS_PORT)$'
readonly _GCM_APP_KEYS_RE

_GCM_AUTH_KEYS_RE='^(DEVICE_ID_INET|SESSION_AUTH_HASH|WS_IS_PREMIUM)$'
readonly _GCM_AUTH_KEYS_RE

_GCM_P2P_KEYS_RE='^(CONTROL_URL|P2P_ASSIGNED_IP|P2P_DEVICE_ID)$'
readonly _GCM_P2P_KEYS_RE

declare -ga GCM_EXCLUDES_V4=()
declare -ga GCM_EXCLUDES_V6=()

config_set_defaults() {
    local _csd_k _csd_v _csd_android=0
    gcm_is_android && _csd_android=1
    for _csd_k in "${!_GCM_CONFIG_DEFAULTS[@]}"; do
        if [[ -z "${!_csd_k:-}" ]]; then
            case "${_csd_k}" in
            MARK_INET)
                if ((_csd_android == 1)); then
                    _csd_v="${GCM_ANDROID_MARK_INET}"
                else
                    _csd_v="${GCM_FWMARK_INET_DEFAULT}"
                fi
                ;;
            MARK_P2P)
                if ((_csd_android == 1)); then
                    _csd_v="${GCM_ANDROID_MARK_P2P}"
                else
                    _csd_v="${GCM_FWMARK_P2P_DEFAULT}"
                fi
                ;;
            *) _csd_v="${_GCM_CONFIG_DEFAULTS[${_csd_k}]}" ;;
            esac
            printf -v "${_csd_k}" '%s' "${_csd_v}"
        fi
    done
}

trim_ws() {
    local _tw_s="$1"
    local _tw_out="${2:?missing outvar}"
    _tw_s="${_tw_s#"${_tw_s%%[![:space:]]*}"}"
    _tw_s="${_tw_s%"${_tw_s##*[![:space:]]}"}"
    printf -v "${_tw_out}" '%s' "${_tw_s}"
}

_strip_matching_quotes() {
    local _sq_val="$1"
    local _sq_out="${2:?missing outvar}"
    local _sq_len="${#_sq_val}"
    if ((_sq_len >= 2)); then
        local _sq_first="${_sq_val:0:1}"
        local _sq_last="${_sq_val:$((_sq_len - 1)):1}"
        if [[ "${_sq_first}" == '"' && "${_sq_last}" == '"' ]] ||
            [[ "${_sq_first}" == "'" && "${_sq_last}" == "'" ]]; then
            printf -v "${_sq_out}" '%s' "${_sq_val:1:$((_sq_len - 2))}"
            return 0
        fi
    fi
    printf -v "${_sq_out}" '%s' "${_sq_val}"
}

parse_env_allowlist() {
    local _pea_file="${1:?missing env file path}"
    local _pea_re="${2:?missing allowed keys regex}"
    local _pea_map_name="${3:-}"
    if [[ -n "${_pea_map_name}" ]]; then
        local -n _pea_map="${_pea_map_name}"
    fi
    local _pea_lineno=0
    local _pea_line=""

    [[ -f "${_pea_file}" ]] || return 0
    [[ -r "${_pea_file}" ]] || die "Cannot read env file: ${_pea_file}"

    while IFS= read -r _pea_line || [[ -n "${_pea_line}" ]]; do
        _pea_lineno=$((_pea_lineno + 1))
        _pea_line="${_pea_line%$'\r'}"
        local _pea_trimmed
        trim_ws "${_pea_line}" _pea_trimmed
        if [[ -z "${_pea_trimmed}" || "${_pea_trimmed}" == \#* ]]; then
            continue
        fi
        if [[ "${_pea_trimmed}" != *=* ]]; then
            die "${_pea_file}:${_pea_lineno}: expected KEY=VALUE"
        fi
        local _pea_key="${_pea_trimmed%%=*}"
        local _pea_raw="${_pea_trimmed#*=}"
        trim_ws "${_pea_key}" _pea_key
        if [[ "${_pea_key}" == "MARK_API" ]]; then
            log_warn "${_pea_file}:${_pea_lineno}: deprecated key" \
                "'${_pea_key}' ignored"
            continue
        fi
        if [[ "${_pea_re}" == "${_GCM_APP_KEYS_RE}" &&
            "${_pea_key}" =~ ^(WS_PROTOCOL|WS_AWG_.+)$ ]]; then
            die "${_pea_file}:${_pea_lineno}: '${_pea_key}' is global-only;" \
                "configure it in config.env instead."
        fi
        if [[ ! "${_pea_key}" =~ ${_pea_re} ]]; then
            die "${_pea_file}:${_pea_lineno}: disallowed key '${_pea_key}'"
        fi
        trim_ws "${_pea_raw}" _pea_raw
        local _pea_val
        _strip_matching_quotes "${_pea_raw}" _pea_val
        if [[ -n "${_pea_map_name}" ]]; then
            _pea_map["${_pea_key}"]="${_pea_val}"
        else
            printf -v "${_pea_key}" '%s' "${_pea_val}"
        fi
    done <"${_pea_file}"
}

_parse_mark_u32() {
    local _pm_raw="${1:-}"
    local _pm_out="${2:?missing outvar}"
    local _pm_val=0
    if [[ "${_pm_raw}" =~ ^0[xX][0-9a-fA-F]{1,8}$ ]]; then
        _pm_val=$((_pm_raw))
        ((_pm_val <= 0xFFFFFFFF)) || return 1
        printf -v "${_pm_out}" '%u' "${_pm_val}"
        return 0
    fi
    if [[ "${_pm_raw}" =~ ^[0-9]{1,10}$ ]]; then
        _pm_val=$((10#${_pm_raw}))
        ((_pm_val <= 0xFFFFFFFF)) || return 1
        printf -v "${_pm_out}" '%u' "${_pm_val}"
        return 0
    fi
    return 1
}

validate_p2p_subnet() {
    local subnet="${1:-}"
    is_valid_cidr "${subnet}" || return 1
    [[ "${subnet}" != *:* ]] || return 1
    local addr="${subnet%/*}"
    local prefix="${subnet#*/}"
    ((10#${prefix} >= 15 && 10#${prefix} <= 29)) || return 1
    local ip_int host_mask
    ipv4_to_int "${addr}" ip_int || return 1
    ipv4_host_mask "${prefix}" host_mask
    (((ip_int & host_mask) == 0)) || return 1
    local rfc2544_base
    ipv4_to_int "198.18.0.0" rfc2544_base
    local rfc2544_mask=$((0xFFFE0000))
    (((ip_int & rfc2544_mask) == rfc2544_base))
}

validate_dns_upstream_entry() {
    local LC_ALL=C
    local entry="${1:-}"
    ((${#entry} >= 1 && ${#entry} <= 256)) || return 1
    [[ ! "${entry}" =~ [[:space:]\"\;\\] ]] || return 1
    [[ "${entry}" == *#* && "${entry}" == *@* ]] || return 1
    local hostport="${entry%%#*}"
    local sni="${entry#*#}"
    is_valid_dns_domain "${sni,,}" || return 1
    [[ "${hostport}" == *@* ]] || return 1
    local ip="${hostport%%@*}"
    local port="${hostport#*@}"
    is_valid_port "${port}" || return 1
    local _u
    if [[ "${ip}" == "["* || "${ip}" == *"]" ]]; then
        [[ "${ip}" == "["?*"]" ]] || return 1
        ip="${ip:1:${#ip}-2}"
        ipv6_expand_bytes "${ip}" _u || return 1
    elif [[ "${ip}" == *:* ]]; then
        ipv6_expand_bytes "${ip}" _u || return 1
    else
        is_valid_ipv4 "${ip}" || return 1
    fi
}

validate_dns_upstreams() {
    local raw="${1:-}"
    [[ -n "${raw}" ]] || return 1
    local normalized="${raw//,/ }"
    local -a specs=()
    IFS=' ' read -r -a specs <<<"${normalized}"
    local s count=0
    for s in "${specs[@]}"; do
        [[ -n "${s}" ]] || continue
        validate_dns_upstream_entry "${s}" || return 1
        count=$((count + 1))
    done
    ((count > 0))
}

# Validate shared AmneziaWG bounds for Jc, Jmin, Jmax, and I1..I5.
# Args:
#   1: require_j (0=optional in config.env, 1=required in merged preset)
#   2: label_prefix (e.g. "WS_AWG_" or "merged AWG ")
#   3: jc  4: jmin  5: jmax  6..10: i1..i5
config_validate_awg_params() {
    local require_j="${1:?missing require_j}"
    local prefix="${2:-WS_AWG_}"
    local jc="${3:-}"
    local jmin="${4:-}"
    local jmax="${5:-}"
    shift 5 2>/dev/null || shift $#

    local jc_lbl="${prefix}JC"
    local jmin_lbl="${prefix}JMIN"
    local jmax_lbl="${prefix}JMAX"
    if [[ "${prefix}" != *"_" ]]; then
        jc_lbl="${prefix}Jc"
        jmin_lbl="${prefix}Jmin"
        jmax_lbl="${prefix}Jmax"
    fi

    if ((require_j == 1)) || [[ -n "${jc}" ]]; then
        [[ "${jc}" =~ ^[0-9]+$ ]] && ((10#${jc} >= 0 && 10#${jc} <= 128)) ||
            die "Invalid ${jc_lbl} '${jc}'; must be in 0..128."
    fi
    if ((require_j == 1)) || [[ -n "${jmin}" ]]; then
        [[ "${jmin}" =~ ^[0-9]+$ ]] &&
            ((10#${jmin} >= 0 && 10#${jmin} <= 1280)) ||
            die "Invalid ${jmin_lbl} '${jmin}'; must be in 0..1280."
    fi
    if ((require_j == 1)) || [[ -n "${jmax}" ]]; then
        [[ "${jmax}" =~ ^[0-9]+$ ]] &&
            ((10#${jmax} >= 0 && 10#${jmax} <= 1280)) ||
            die "Invalid ${jmax_lbl} '${jmax}'; must be in 0..1280."
    fi
    if [[ -n "${jmin}" && -n "${jmax}" ]] && ((10#${jmin} > 10#${jmax})); then
        die "Invalid ${jmin_lbl}/${jmax_lbl}: Jmin must be <= Jmax."
    fi
    local idx=0 iv
    for iv in "$@"; do
        idx=$((idx + 1))
        if [[ -n "${iv}" ]] &&
            ! is_printable_single_line_ascii "${iv}" 4096; then
            die "Invalid ${prefix}I${idx};" \
                "must be printable single-line ASCII (<=4096)."
        fi
    done
}

config_validate() {
    [[ "${WS_PROTOCOL}" == "wireguard" || "${WS_PROTOCOL}" == "amneziawg" ]] ||
        die "Unsupported WS_PROTOCOL '${WS_PROTOCOL}';" \
            "must be 'wireguard' or 'amneziawg'."
    [[ "${WS_INET_ENABLED}" =~ ^[01]$ ]] ||
        die "Invalid WS_INET_ENABLED '${WS_INET_ENABLED}'; must be 0 or 1."
    if [[ -n "${WS_PORT}" ]] && ! is_valid_port "${WS_PORT}"; then
        die "Invalid WS_PORT '${WS_PORT}'; must be an integer in 1..65535."
    fi
    [[ "${WS_P2P_ENABLED}" =~ ^[01]$ ]] ||
        die "Invalid WS_P2P_ENABLED '${WS_P2P_ENABLED}'; must be 0 or 1."
    [[ "${P2P_DIRECT_WAN}" =~ ^[01]$ ]] ||
        die "Invalid P2P_DIRECT_WAN '${P2P_DIRECT_WAN}'; must be 0 or 1."
    if ((P2P_DIRECT_WAN == 1 && (\
        WS_INET_ENABLED != 0 || WS_P2P_ENABLED != 0))); then
        die "P2P_DIRECT_WAN=1 requires WS_INET_ENABLED=0 and WS_P2P_ENABLED=0."
    fi
    if ((WS_INET_ENABLED == 0 && WS_P2P_ENABLED == 0 && \
        P2P_DIRECT_WAN == 0)); then
        die "WS_INET_ENABLED=0 and WS_P2P_ENABLED=0 require explicit" \
            "P2P_DIRECT_WAN=1 (non-NAT servers only)."
    fi
    if [[ -n "${WS_AWG_PRESET}" ]] &&
        ! is_printable_single_line_ascii "${WS_AWG_PRESET}" 128; then
        die "Invalid WS_AWG_PRESET; must be printable single-line ASCII."
    fi
    config_validate_awg_params 0 "WS_AWG_" \
        "${WS_AWG_JC}" "${WS_AWG_JMIN}" "${WS_AWG_JMAX}" \
        "${WS_AWG_I1}" "${WS_AWG_I2}" "${WS_AWG_I3}" \
        "${WS_AWG_I4}" "${WS_AWG_I5}"
    [[ "${ALLOW_LAN_BYPASS}" =~ ^[01]$ ]] ||
        die "Invalid ALLOW_LAN_BYPASS '${ALLOW_LAN_BYPASS}'; must be 0 or 1."
    validate_p2p_subnet "${P2P_SUBNET}" ||
        die "Invalid P2P_SUBNET '${P2P_SUBNET}'; must sit in" \
            "198.18.0.0/15 with prefix /15../29."
    [[ "${HANDSHAKE_STALE_SEC}" =~ ^[0-9]+$ ]] &&
        ((10#${HANDSHAKE_STALE_SEC} >= 10)) ||
        die "Invalid HANDSHAKE_STALE_SEC '${HANDSHAKE_STALE_SEC}';" \
            "must be >= 10."
    [[ "${HANDSHAKE_WAIT_SEC}" =~ ^[0-9]+$ ]] &&
        ((10#${HANDSHAKE_WAIT_SEC} >= 1)) ||
        die "Invalid HANDSHAKE_WAIT_SEC '${HANDSHAKE_WAIT_SEC}'; must be >= 1."

    local m_inet m_p2p
    _parse_mark_u32 "${MARK_INET}" m_inet ||
        die "Invalid MARK_INET '${MARK_INET}'; must be a valid uint32."
    _parse_mark_u32 "${MARK_P2P}" m_p2p ||
        die "Invalid MARK_P2P '${MARK_P2P}'; must be a valid uint32."

    local fw_domain fw_mask fw_spec
    if gcm_is_android; then
        fw_domain="${GCM_ANDROID_FWMARK_DOMAIN}"
        fw_mask="${GCM_ANDROID_FWMARK_MASK}"
        fw_spec="${GCM_ANDROID_FWMARK_SPEC}"
    else
        fw_domain="${GCM_FWMARK_DOMAIN}"
        fw_mask="${GCM_FWMARK_MASK}"
        fw_spec="${GCM_FWMARK_SPEC}"
    fi

    # All GCM fwmarks share the domain/mask matched in firewall rules.
    (((m_inet & fw_mask) == fw_domain)) ||
        die "MARK_INET '${MARK_INET}' must sit under ${fw_spec}."
    (((m_p2p & fw_mask) == fw_domain)) ||
        die "MARK_P2P '${MARK_P2P}' must sit under ${fw_spec}."
    if gcm_is_android; then
        (((m_inet & 0xffff) == 0 && (m_p2p & 0xffff) == 0)) ||
            die "MARK_INET and MARK_P2P must keep low 16 bits (netId) zero" \
                "on Android."
        local ul_mark="${GCM_ANDROID_MARK_WGP2P_UL}"
        local ul_mask="${GCM_ANDROID_FWMARK_WGP2P_UL_MASK}"
        if (((m_inet & ul_mask) == ul_mark)) ||
            (((m_p2p & ul_mask) == ul_mark)); then
            die "MARK_INET and MARK_P2P cannot overlap Android P2P" \
                "underlay mark ${GCM_ANDROID_WGP2P_UL_SPEC}."
        fi
    else
        local app_min="${GCM_APP_FWMARK_MIN}" app_max="${GCM_APP_FWMARK_MAX}"
        if ((m_inet >= app_min && m_inet <= app_max)) ||
            ((m_p2p >= app_min && m_p2p <= app_max)); then
            die "MARK_INET and MARK_P2P cannot overlap app slots" \
                "${GCM_APP_FWMARK_MIN}..${GCM_APP_FWMARK_MAX}."
        fi
    fi
    if ((m_inet == m_p2p)); then
        die "MARK_INET and MARK_P2P must be distinct."
    fi

    [[ "${TABLE_INET}" =~ ^[0-9]+$ ]] &&
        ((10#${TABLE_INET} >= 1 && 10#${TABLE_INET} <= 2147483647)) ||
        die "Invalid TABLE_INET '${TABLE_INET}'; must be in 1..2147483647."
    [[ "${TABLE_P2P}" =~ ^[0-9]+$ ]] &&
        ((10#${TABLE_P2P} >= 1 && 10#${TABLE_P2P} <= 2147483647)) ||
        die "Invalid TABLE_P2P '${TABLE_P2P}'; must be in 1..2147483647."
    if ((10#${TABLE_INET} == 10#${TABLE_P2P})); then
        die "TABLE_INET and TABLE_P2P must be distinct."
    fi
}

config_load_excludes() {
    local file_path="${1:?missing excludes file}"
    GCM_EXCLUDES_V4=()
    GCM_EXCLUDES_V6=()
    [[ -f "${file_path}" ]] || return 0
    [[ -r "${file_path}" ]] ||
        die "Cannot read excludes file '${file_path}'; check permissions."

    local dns_addr="${GCM_ROBERT_DNS_SUBNET%/*}"
    local dns_prefix="${GCM_ROBERT_DNS_SUBNET#*/}"
    local dns_ip=0 dns_hmask=0 dns_start=0 dns_end=0
    ipv4_to_int "${dns_addr}" dns_ip
    ipv4_host_mask "${dns_prefix}" dns_hmask
    dns_start=$((dns_ip & ((~dns_hmask) & 0xFFFFFFFF)))
    dns_end=$((dns_ip | dns_hmask))

    local lineno=0
    local line=""
    while IFS= read -r line || [[ -n "${line}" ]]; do
        lineno=$((lineno + 1))
        line="${line%$'\r'}"
        line="${line%%#*}"
        trim_ws "${line}" line
        [[ -z "${line}" ]] && continue
        if ! is_valid_cidr "${line}"; then
            die "${file_path}:${lineno}: invalid CIDR '${line}'"
        fi
        local ex_prefix="${line#*/}"
        if ((10#${ex_prefix} == 0)); then
            die "${file_path}:${lineno}: default-route CIDR '${line}' forbidden"
        fi
        if [[ "${line}" == *:* ]]; then
            GCM_EXCLUDES_V6+=("${line}")
        else
            local ex_addr="${line%/*}" ex_ip=0 ex_hmask=0 ex_start=0 ex_end=0
            ipv4_to_int "${ex_addr}" ex_ip
            ipv4_host_mask "${ex_prefix}" ex_hmask
            ex_start=$((ex_ip & ((~ex_hmask) & 0xFFFFFFFF)))
            ex_end=$((ex_ip | ex_hmask))
            # Forbid overlapping Windscribe internal DNS subnet.
            if ((ex_start <= dns_end && ex_end >= dns_start)); then
                die "${file_path}:${lineno}: CIDR '${line}' overlaps" \
                    "${GCM_ROBERT_DNS_SUBNET}"
            fi
            GCM_EXCLUDES_V4+=("${line}")
        fi
    done <"${file_path}"
}

gcm_runtime_mode() {
    if ((${WS_INET_ENABLED:-1} == 1)); then
        printf 'full_tunnel\n'
    elif ((${WS_P2P_ENABLED:-0} == 1)); then
        printf 'ws_p2p_only\n'
    else
        printf 'direct_wan\n'
    fi
}

config_awg_fingerprint() {
    local _digest
    _digest="$(
        printf '%s\0' \
            "${WS_PROTOCOL:-wireguard}" \
            "${WS_AWG_PRESET:-}" \
            "${WS_AWG_JC:-}" \
            "${WS_AWG_JMIN:-}" \
            "${WS_AWG_JMAX:-}" \
            "${WS_AWG_I1:-}" \
            "${WS_AWG_I2:-}" \
            "${WS_AWG_I3:-}" \
            "${WS_AWG_I4:-}" \
            "${WS_AWG_I5:-}" |
            openssl dgst -sha256 -r
    )"
    printf '%s\n' "${_digest%% *}"
}

config_load() {
    local config_dir="${1:?missing config dir}"
    local _cl_k
    for _cl_k in "${!_GCM_CONFIG_DEFAULTS[@]}"; do
        printf -v "${_cl_k}" '%s' ""
    done

    config_set_defaults
    parse_env_allowlist "${config_dir}/config.env" "${_GCM_CONFIG_KEYS_RE}"
    config_validate
    config_load_excludes "${config_dir}/excludes.cidr"
}

config_load_app() {
    local _cla_conf="${1:?missing app config path}"
    local _cla_out_name="${2:-}"
    [[ -r "${_cla_conf}" ]] || die "Missing app config '${_cla_conf}'."

    local -A _cla_data=(
        [APP_ALLOW_P2P]="1"
        [APP_LOCAL_PORTS]=""
        [APP_SLOT]=""
        [WS_LOCATION]=""
        [WS_PORT]=""
    )
    parse_env_allowlist "${_cla_conf}" "${_GCM_APP_KEYS_RE}" _cla_data

    local _cla_allow="${_cla_data[APP_ALLOW_P2P]}"
    local _cla_slot="${_cla_data[APP_SLOT]}"
    local _cla_port="${_cla_data[WS_PORT]}"
    local _cla_ports="${_cla_data[APP_LOCAL_PORTS]}"

    [[ "${_cla_allow}" =~ ^[01]$ ]] ||
        die "${_cla_conf}: invalid APP_ALLOW_P2P '${_cla_allow}'."
    [[ "${_cla_slot}" =~ ^[0-9]+$ ]] &&
        ((10#${_cla_slot} >= GCM_APP_SLOT_MIN)) &&
        ((10#${_cla_slot} <= GCM_APP_SLOT_MAX)) ||
        die "${_cla_conf}: APP_SLOT must be an integer in" \
            "${GCM_APP_SLOT_MIN}..${GCM_APP_SLOT_MAX}."
    if [[ -n "${_cla_port}" ]] && ! is_valid_port "${_cla_port}"; then
        die "${_cla_conf}: invalid WS_PORT '${_cla_port}'."
    fi
    if [[ -n "${_cla_ports}" ]]; then
        local -a _cla_plist=() _cla_norm=()
        local -A _cla_seen=()
        IFS=',' read -r -a _cla_plist <<<"${_cla_ports}"
        local _cla_p
        for _cla_p in "${_cla_plist[@]}"; do
            trim_ws "${_cla_p}" _cla_p
            is_valid_port "${_cla_p}" ||
                die "${_cla_conf}: invalid APP_LOCAL_PORTS entry '${_cla_p}'."
            if [[ -z "${_cla_seen[${_cla_p}]:-}" ]]; then
                _cla_seen["${_cla_p}"]=1
                _cla_norm+=("${_cla_p}")
            fi
        done
        ((${#_cla_norm[@]} > 0)) ||
            die "${_cla_conf}: APP_LOCAL_PORTS cannot be empty."
        local _cla_joined=""
        printf -v _cla_joined '%s,' "${_cla_norm[@]}"
        _cla_data[APP_LOCAL_PORTS]="${_cla_joined%,}"
    fi

    if [[ -n "${_cla_out_name}" ]]; then
        local -n _cla_out="${_cla_out_name}"
        _cla_out=()
        local _cla_k
        for _cla_k in "${!_cla_data[@]}"; do
            _cla_out["${_cla_k}"]="${_cla_data[${_cla_k}]}"
        done
    else
        APP_ALLOW_P2P="${_cla_data[APP_ALLOW_P2P]}"
        APP_LOCAL_PORTS="${_cla_data[APP_LOCAL_PORTS]}"
        APP_SLOT="${_cla_data[APP_SLOT]}"
        WS_LOCATION="${_cla_data[WS_LOCATION]}"
        WS_PORT="${_cla_data[WS_PORT]}"
    fi
}

config_load_auth() {
    local _cau_dir="${1:?missing config dir}"
    local _cau_out_name="${2:-}"
    local -A _cau_data=(
        [DEVICE_ID_INET]=""
        [SESSION_AUTH_HASH]=""
        [WS_IS_PREMIUM]="0"
    )
    parse_env_allowlist "${_cau_dir}/auth.env" "${_GCM_AUTH_KEYS_RE}" _cau_data
    local _cau_hash="${_cau_data[SESSION_AUTH_HASH]}"
    local _cau_prem="${_cau_data[WS_IS_PREMIUM]:-0}"
    if [[ -n "${_cau_hash}" ]] && ! is_valid_ws_token "${_cau_hash}"; then
        die "Invalid SESSION_AUTH_HASH in ${_cau_dir}/auth.env"
    fi
    [[ "${_cau_prem}" =~ ^[01]$ ]] ||
        die "Invalid WS_IS_PREMIUM in ${_cau_dir}/auth.env"

    if [[ -n "${_cau_out_name}" ]]; then
        local -n _cau_out="${_cau_out_name}"
        _cau_out=()
        local _cau_k
        for _cau_k in "${!_cau_data[@]}"; do
            _cau_out["${_cau_k}"]="${_cau_data[${_cau_k}]}"
        done
    else
        SESSION_AUTH_HASH="${_cau_data[SESSION_AUTH_HASH]}"
        DEVICE_ID_INET="${_cau_data[DEVICE_ID_INET]}"
        WS_IS_PREMIUM="${_cau_data[WS_IS_PREMIUM]}"
    fi
}

config_load_p2p() {
    local config_dir="${1:?missing config dir}"
    # shellcheck disable=SC2034
    CONTROL_URL=""
    # shellcheck disable=SC2034
    P2P_DEVICE_ID=""
    # shellcheck disable=SC2034
    P2P_ASSIGNED_IP=""
    parse_env_allowlist "${config_dir}/p2p.env" "${_GCM_P2P_KEYS_RE}"
    if [[ -n "${CONTROL_URL}" ]] &&
        [[ ! "${CONTROL_URL}" =~ ^https?://[^[:space:]\"\\]+$ ]]; then
        die "Invalid CONTROL_URL in ${config_dir}/p2p.env"
    fi
    if [[ -n "${P2P_DEVICE_ID}" ]] &&
        ! is_valid_hostname_label "${P2P_DEVICE_ID}"; then
        die "Invalid P2P_DEVICE_ID in ${config_dir}/p2p.env"
    fi
}

sanitize_host_label() {
    local _sh_out="${1:?missing outvar}"
    local _sh_raw="${HOSTNAME:-}"
    if [[ -z "${_sh_raw}" && -r /proc/sys/kernel/hostname ]]; then
        IFS= read -r _sh_raw </proc/sys/kernel/hostname || true
    fi
    _sh_raw="${_sh_raw:-$(gcm_platform)}"
    _sh_raw="${_sh_raw%%.*}"
    _sh_raw="${_sh_raw,,}"
    _sh_raw="${_sh_raw//[^a-z0-9-]/-}"
    while [[ "${_sh_raw}" == *--* ]]; do
        _sh_raw="${_sh_raw//--/-}"
    done
    _sh_raw="${_sh_raw:0:63}"
    _sh_raw="${_sh_raw#-}"
    _sh_raw="${_sh_raw%-}"
    printf -v "${_sh_out}" '%s' "${_sh_raw:-linux}"
}

config_ensure_device_ids() {
    local suffix host_tag
    sanitize_host_label host_tag
    if [[ -z "${DEVICE_ID_INET:-}" ]]; then
        generate_uuid suffix
        DEVICE_ID_INET="gcm-${host_tag}-${suffix:0:8}"
    fi
}

config_write_auth_env() {
    local config_dir="${1:?missing config dir}"
    is_valid_ws_token "${SESSION_AUTH_HASH}" ||
        die "Refusing to persist invalid SESSION_AUTH_HASH."
    [[ "${WS_IS_PREMIUM:-0}" =~ ^[01]$ ]] ||
        die "Refusing to persist invalid WS_IS_PREMIUM."
    [[ "${DEVICE_ID_INET}" =~ ^[A-Za-z0-9._-]+$ ]] ||
        die "Refusing to persist invalid device identifier."
    local content
    printf -v content \
        'SESSION_AUTH_HASH=%s\nDEVICE_ID_INET=%s\nWS_IS_PREMIUM=%s\n' \
        "${SESSION_AUTH_HASH}" "${DEVICE_ID_INET}" "${WS_IS_PREMIUM:-0}"
    write_secret_file "${config_dir}/auth.env" "0600" "${content}"
}

tunnels_state_write() {
    local state_dir="${1:?missing state dir}"
    local json="${2:?missing json payload}"
    printf '%s' "${json}" | jq --exit-status '.schema_version == 1' \
        >/dev/null ||
        die "Refusing to write invalid tunnels.json (need schema_version=1)."
    write_file_atomic "${state_dir}/tunnels.json" "0600" "${json}"$'\n'
}

tunnels_state_read() {
    local state_dir="${1:?missing state dir}"
    local path="${state_dir}/tunnels.json"
    [[ -r "${path}" ]] || return 1
    local data=""
    IFS= read -r -d '' data <"${path}" || true
    printf '%s' "${data}"
}

find_peers_json() {
    local run_dir="${GCM_SYNC_RUN_DIR:-$(gcm_default_sync_run_dir)}"
    local state_dir="${GCM_SYNC_STATE_DIR:-$(gcm_default_sync_state_dir)}"
    if [[ -r "${run_dir}/peers.json" ]]; then
        printf '%s/peers.json\n' "${run_dir}"
    elif [[ -r "${state_dir}/peers.json" ]]; then
        printf '%s/peers.json\n' "${state_dir}"
    fi
}

_config_usage() {
    cat <<'EOF'
Usage: gcm config <command> [args]

Commands:
  show                       Print effective configuration and excludes
  get <KEY>                  Print effective value of a config.env key
  set <KEY> <VALUE> [<KEY> <VALUE>...]  Validate and update config.env key(s)
  boot-lock <on|off>         Enable or disable Android boot kill-switch
                             (Android only)
  excludes list              List configured bypass CIDRs
  excludes add <CIDR>        Validate and add a bypass CIDR
  excludes del <CIDR>        Remove a bypass CIDR
EOF
}

_config_format_env_val() {
    local val="${1-}" outvar="${2:?missing outvar}"
    if [[ -z "${val}" ]]; then
        printf -v "${outvar}" '%s' ""
    elif [[ "${val}" != *[[:space:]#\"\'\\]* ]]; then
        printf -v "${outvar}" '%s' "${val}"
    elif [[ "${val}" != *\"* ]]; then
        printf -v "${outvar}" '"%s"' "${val}"
    elif [[ "${val}" != *\'* ]]; then
        printf -v "${outvar}" "'%s'" "${val}"
    else
        return 1
    fi
}

_config_cmd_set() {
    local cfg_dir="${1:?missing config dir}"
    shift
    (($# >= 2 && $# % 2 == 0)) ||
        die "Usage: gcm config set <KEY> <VALUE> [<KEY> <VALUE>...]"

    local -a order=()
    local -A vals=() lines=() seen=()
    local key="" val="" formatted=""
    while (($# > 0)); do
        key="$1"
        val="${2-}"
        shift 2
        [[ "${key}" =~ ${_GCM_CONFIG_KEYS_RE} ]] ||
            die "Disallowed config key '${key}'."
        if [[ "${val}" == *$'\n'* || "${val}" == *$'\r'* ]]; then
            die "Control characters are not allowed in value for '${key}'."
        fi
        formatted=""
        _config_format_env_val "${val}" formatted ||
            die "Value for '${key}' cannot contain both single and" \
                "double quotes."
        if [[ -z "${vals[${key}]+x}" ]]; then
            order+=("${key}")
        fi
        vals["${key}"]="${val}"
        lines["${key}"]="${key}=${formatted}"
    done

    local tmp_dir tmp_trap=""
    gcm_mktemp_dir tmp_dir tmp_trap
    local staged="${tmp_dir}/config.env"
    local src="${cfg_dir}/config.env"
    local line="" trimmed="" lkey=""
    if [[ -f "${src}" ]]; then
        [[ -r "${src}" ]] || die "Cannot read config file '${src}'."
        while IFS= read -r line || [[ -n "${line}" ]]; do
            line="${line%$'\r'}"
            trim_ws "${line}" trimmed
            if [[ -n "${trimmed}" && "${trimmed}" != \#* &&
                "${trimmed}" == *=* ]]; then
                lkey="${trimmed%%=*}"
                trim_ws "${lkey}" lkey
                if [[ -n "${lines[${lkey}]+x}" ]]; then
                    if [[ -z "${seen[${lkey}]:-}" ]]; then
                        printf '%s\n' "${lines[${lkey}]}" >>"${staged}"
                        seen["${lkey}"]=1
                    fi
                    continue
                fi
            fi
            printf '%s\n' "${line}" >>"${staged}"
        done <"${src}"
    fi
    for key in "${order[@]}"; do
        if [[ -z "${seen[${key}]:-}" ]]; then
            printf '%s\n' "${lines[${key}]}" >>"${staged}"
        fi
    done

    local rc=0
    (
        gcm_init_traps
        local _k
        for _k in "${!_GCM_CONFIG_DEFAULTS[@]}"; do
            printf -v "${_k}" '%s' ""
        done
        config_set_defaults
        parse_env_allowlist "${staged}" "${_GCM_CONFIG_KEYS_RE}"
        for _k in "${order[@]}"; do
            [[ "${!_k:-}" == "${vals[${_k}]}" ]] ||
                die "Failed to round-trip '${_k}' in config.env."
        done
        config_validate
    ) &
    wait "$!" || rc=$?
    if ((rc != 0)); then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return "${rc}"
    fi

    if ((${GCM_DRY_RUN:-0} == 1)); then
        local IFS=' '
        log_info "Dry-run: would set ${order[*]} in ${src}"
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return 0
    fi
    write_file_atomic "${src}" "0640" <"${staged}"
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}

_config_cmd_excludes() {
    local cfg_dir="${1:?missing config dir}"
    local action="${2:-}"
    shift 2 2>/dev/null || shift $#
    local excl_f="${cfg_dir}/excludes.cidr"

    case "${action}" in
    list)
        (($# == 0)) || die "Usage: gcm config excludes list"
        config_load_excludes "${excl_f}"
        local cidr
        for cidr in "${GCM_EXCLUDES_V4[@]}" "${GCM_EXCLUDES_V6[@]}"; do
            [[ -n "${cidr}" ]] && printf '%s\n' "${cidr}"
        done
        ;;
    add)
        (($# == 1)) || die "Usage: gcm config excludes add <CIDR>"
        local cidr="$1"
        if [[ "${cidr}" == *[$'\r\n\t #']* ]] ||
            ! is_valid_cidr "${cidr}"; then
            die "Invalid CIDR '${cidr}'."
        fi
        local tmp_dir tmp_trap=""
        gcm_mktemp_dir tmp_dir tmp_trap
        local staged="${tmp_dir}/excludes.cidr"
        local found=0 line="" entry=""
        if [[ -f "${excl_f}" ]]; then
            [[ -r "${excl_f}" ]] || die "Cannot read excludes '${excl_f}'."
            while IFS= read -r line || [[ -n "${line}" ]]; do
                line="${line%$'\r'}"
                entry="${line%%#*}"
                trim_ws "${entry}" entry
                [[ "${entry}" == "${cidr}" ]] && found=1
                printf '%s\n' "${line}" >>"${staged}"
            done <"${excl_f}"
        fi
        if ((found == 0)); then
            printf '%s\n' "${cidr}" >>"${staged}"
        fi
        local rc=0
        (
            gcm_init_traps
            config_load_excludes "${staged}"
        ) &
        wait "$!" || rc=$?
        if ((rc != 0)); then
            gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
            return "${rc}"
        fi
        if ((found == 1)); then
            gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
            return 0
        fi
        if ((${GCM_DRY_RUN:-0} == 1)); then
            log_info "Dry-run: would add ${cidr} to ${excl_f}"
            gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
            return 0
        fi
        write_file_atomic "${excl_f}" "0640" <"${staged}"
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        ;;
    del)
        (($# == 1)) || die "Usage: gcm config excludes del <CIDR>"
        local cidr="$1"
        if [[ "${cidr}" == *[$'\r\n\t #']* ]] ||
            ! is_valid_cidr "${cidr}"; then
            die "Invalid CIDR '${cidr}'."
        fi
        [[ -f "${excl_f}" ]] || return 0
        [[ -r "${excl_f}" ]] || die "Cannot read excludes '${excl_f}'."
        local tmp_dir tmp_trap=""
        gcm_mktemp_dir tmp_dir tmp_trap
        local staged="${tmp_dir}/excludes.cidr"
        : >"${staged}"
        local removed=0 line="" entry=""
        while IFS= read -r line || [[ -n "${line}" ]]; do
            line="${line%$'\r'}"
            entry="${line%%#*}"
            trim_ws "${entry}" entry
            if [[ "${entry}" == "${cidr}" ]]; then
                removed=1
                continue
            fi
            printf '%s\n' "${line}" >>"${staged}"
        done <"${excl_f}"
        if ((removed == 0)); then
            gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
            return 0
        fi
        local rc=0
        (
            gcm_init_traps
            config_load_excludes "${staged}"
        ) &
        wait "$!" || rc=$?
        if ((rc != 0)); then
            gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
            return "${rc}"
        fi
        if ((${GCM_DRY_RUN:-0} == 1)); then
            log_info "Dry-run: would remove ${cidr} from ${excl_f}"
            gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
            return 0
        fi
        write_file_atomic "${excl_f}" "0640" <"${staged}"
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        ;;
    *)
        die "Usage: gcm config excludes <list|add <CIDR>|del <CIDR>>"
        ;;
    esac
}

_config_cmd_boot_lock() {
    local cfg_dir="${1:?missing config dir}"
    local mode="${2:?missing boot-lock mode}"
    case "${mode}" in
    on)
        if ((${GCM_DRY_RUN:-0} == 1)); then
            log_info "Dry-run: would enable ${cfg_dir}/boot_killswitch"
        else
            write_file_atomic "${cfg_dir}/boot_killswitch" "0644" $'1\n'
        fi
        ;;
    off)
        if ((${GCM_DRY_RUN:-0} == 1)); then
            log_info "Dry-run: would disable ${cfg_dir}/boot_killswitch"
        else
            force_remove "${cfg_dir}/boot_killswitch"
        fi
        ;;
    *)
        die "Usage: gcm config boot-lock <on|off>"
        ;;
    esac
}

config_cmd_android() {
    case "${1:-}" in
    -h | --help | help)
        _config_usage
        return 0
        ;;
    "")
        _config_usage >&2
        return 2
        ;;
    esac
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    local cfg_dir="${GCM_CONFIG_DIR:-$(gcm_default_config_dir)}"
    local _cca_run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    local subcmd="$1"
    shift

    case "${subcmd}" in
    show)
        (($# == 0)) || die "Usage: gcm config show"
        config_load "${cfg_dir}"
        local -a keys=()
        mapfile -t keys < <(
            printf '%s\n' "${!_GCM_CONFIG_DEFAULTS[@]}" | LC_ALL=C sort
        )
        local k
        for k in "${keys[@]}"; do
            printf '%s=%s\n' "${k}" "${!k:-}"
        done
        local -a all_ex=("${GCM_EXCLUDES_V4[@]}" "${GCM_EXCLUDES_V6[@]}")
        local ex_csv=""
        if ((${#all_ex[@]} > 0)); then
            local IFS=','
            ex_csv="${all_ex[*]}"
        fi
        if gcm_is_android; then
            local bk=0 en=0 bk_raw=""
            if [[ -r "${cfg_dir}/boot_killswitch" ]]; then
                IFS= read -r bk_raw <"${cfg_dir}/boot_killswitch" || true
                trim_ws "${bk_raw}" bk_raw
                [[ "${bk_raw}" == "1" ]] && bk=1
            fi
            [[ -e "${cfg_dir}/enabled" ]] && en=1
            printf '# boot_killswitch=%d\n' "${bk}"
            printf '# enabled=%d\n' "${en}"
        fi
        printf '# excludes=%s\n' "${ex_csv}"
        ;;
    get)
        (($# == 1)) || die "Usage: gcm config get <KEY>"
        local key="$1"
        [[ "${key}" =~ ${_GCM_CONFIG_KEYS_RE} ]] ||
            die "Unknown config key '${key}'."
        config_load "${cfg_dir}"
        printf '%s\n' "${!key:-}"
        ;;
    set)
        (($# >= 2 && $# % 2 == 0)) ||
            die "Usage: gcm config set <KEY> <VALUE> [<KEY> <VALUE>...]"
        with_flock "${_cca_run_dir}/config.lock" \
            _config_cmd_set "${cfg_dir}" "$@"
        ;;
    boot-lock)
        gcm_is_android ||
            die "gcm config boot-lock is Android-only; on Linux" \
                "manage gcm-boot-killswitch.service."
        (($# == 1)) || die "Usage: gcm config boot-lock <on|off>"
        with_flock "${_cca_run_dir}/config.lock" \
            _config_cmd_boot_lock "${cfg_dir}" "$1"
        ;;
    excludes)
        case "${1:-}" in
        add | del)
            with_flock "${_cca_run_dir}/config.lock" \
                _config_cmd_excludes "${cfg_dir}" "$@"
            ;;
        *)
            _config_cmd_excludes "${cfg_dir}" "$@"
            ;;
        esac
        ;;
    *)
        die "Unknown config command '${subcmd}'; run 'gcm config --help'."
        ;;
    esac
}
