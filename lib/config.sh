# shellcheck shell=bash
# Strict configuration, allowlist parsing, and state file helpers.

[[ -n "${_GCM_CONFIG_LOADED:-}" ]] && return 0
readonly _GCM_CONFIG_LOADED=1

_GCM_CONFIG_KEYS_RE='^(ALLOW_LAN_BYPASS|HANDSHAKE_STALE_SEC|'
_GCM_CONFIG_KEYS_RE+='HANDSHAKE_WAIT_SEC|MARK_INET|MARK_P2P|'
_GCM_CONFIG_KEYS_RE+='P2P_DIRECT_WAN|P2P_SUBNET|TABLE_INET|TABLE_P2P|'
_GCM_CONFIG_KEYS_RE+='WS_AWG_I1|WS_AWG_I2|WS_AWG_I3|WS_AWG_I4|WS_AWG_I5|'
_GCM_CONFIG_KEYS_RE+='WS_AWG_JC|WS_AWG_JMAX|WS_AWG_JMIN|WS_AWG_PRESET|'
_GCM_CONFIG_KEYS_RE+='WS_INET_ENABLED|WS_LOCATION|WS_P2P_ENABLED|'
_GCM_CONFIG_KEYS_RE+='WS_P2P_LOCATION|WS_PORT|WS_PROTOCOL)$'
readonly _GCM_CONFIG_KEYS_RE

_GCM_APP_KEYS_RE='^(APP_ALLOW_P2P|APP_LOCAL_PORTS|APP_SLOT|'
_GCM_APP_KEYS_RE+='WS_LOCATION|WS_PORT)$'
readonly _GCM_APP_KEYS_RE

_GCM_AUTH_KEYS_RE='^(DEVICE_ID_INET|SESSION_AUTH_HASH|WS_IS_PREMIUM)$'
readonly _GCM_AUTH_KEYS_RE

_GCM_P2P_KEYS_RE='^(CONTROL_URL|P2P_ASSIGNED_IP|P2P_DEVICE_ID)$'
readonly _GCM_P2P_KEYS_RE

declare -a GCM_EXCLUDES_V4=()
declare -a GCM_EXCLUDES_V6=()

config_set_defaults() {
    ALLOW_LAN_BYPASS="${ALLOW_LAN_BYPASS:-1}"
    HANDSHAKE_STALE_SEC="${HANDSHAKE_STALE_SEC:-180}"
    HANDSHAKE_WAIT_SEC="${HANDSHAKE_WAIT_SEC:-15}"
    MARK_INET="${MARK_INET:-0x51801}"
    MARK_P2P="${MARK_P2P:-0x51802}"
    P2P_DIRECT_WAN="${P2P_DIRECT_WAN:-0}"
    P2P_SUBNET="${P2P_SUBNET:-198.19.240.0/24}"
    TABLE_INET="${TABLE_INET:-51801}"
    TABLE_P2P="${TABLE_P2P:-51802}"
    WS_AWG_I1="${WS_AWG_I1:-}"
    WS_AWG_I2="${WS_AWG_I2:-}"
    WS_AWG_I3="${WS_AWG_I3:-}"
    WS_AWG_I4="${WS_AWG_I4:-}"
    WS_AWG_I5="${WS_AWG_I5:-}"
    WS_AWG_JC="${WS_AWG_JC:-}"
    WS_AWG_JMAX="${WS_AWG_JMAX:-}"
    WS_AWG_JMIN="${WS_AWG_JMIN:-}"
    WS_AWG_PRESET="${WS_AWG_PRESET:-}"
    WS_INET_ENABLED="${WS_INET_ENABLED:-1}"
    WS_LOCATION="${WS_LOCATION:-}"
    WS_P2P_ENABLED="${WS_P2P_ENABLED:-0}"
    WS_P2P_LOCATION="${WS_P2P_LOCATION:-}"
    WS_PORT="${WS_PORT:-}"
    WS_PROTOCOL="${WS_PROTOCOL:-wireguard}"
}

_trim_ws() {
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
    local file_path="${1:?missing env file path}"
    local allowed_re="${2:?missing allowed keys regex}"
    local lineno=0
    local line=""

    [[ -f "${file_path}" ]] || return 0
    [[ -r "${file_path}" ]] || die "Cannot read env file: ${file_path}"

    while IFS= read -r line || [[ -n "${line}" ]]; do
        lineno=$((lineno + 1))
        line="${line%$'\r'}"
        local trimmed
        _trim_ws "${line}" trimmed
        if [[ -z "${trimmed}" || "${trimmed}" == \#* ]]; then
            continue
        fi
        if [[ "${trimmed}" != *=* ]]; then
            die "${file_path}:${lineno}: expected KEY=VALUE"
        fi
        local key="${trimmed%%=*}"
        local raw_val="${trimmed#*=}"
        _trim_ws "${key}" key
        if [[ "${key}" == "MARK_API" ]]; then
            log_warn "${file_path}:${lineno}: deprecated key '${key}' ignored"
            continue
        fi
        if [[ "${allowed_re}" == "${_GCM_APP_KEYS_RE}" &&
            "${key}" =~ ^(WS_PROTOCOL|WS_AWG_.+)$ ]]; then
            die "${file_path}:${lineno}: '${key}' is global-only;" \
                "configure it in config.env instead."
        fi
        if [[ ! "${key}" =~ ${allowed_re} ]]; then
            die "${file_path}:${lineno}: disallowed key '${key}'"
        fi
        _trim_ws "${raw_val}" raw_val
        local val
        _strip_matching_quotes "${raw_val}" val
        printf -v "${key}" '%s' "${val}"
    done <"${file_path}"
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

_validate_p2p_subnet() {
    local subnet="${1:-}"
    is_valid_cidr "${subnet}" || return 1
    [[ "${subnet}" != *:* ]] || return 1
    local addr="${subnet%/*}"
    local prefix="${subnet#*/}"
    ((10#${prefix} >= 15 && 10#${prefix} <= 29)) || return 1
    local ip_int
    ipv4_to_int "${addr}" ip_int || return 1
    local rfc2544_base
    ipv4_to_int "198.18.0.0" rfc2544_base
    local rfc2544_mask=$((0xFFFE0000))
    (((ip_int & rfc2544_mask) == rfc2544_base))
}

_validate_dns_upstream_entry() {
    local entry="${1:-}"
    [[ -n "${entry}" && ! "${entry}" =~ [[:space:]\"\;\\] ]] || return 1
    [[ "${entry}" == *#* && "${entry}" == *@* ]] || return 1
    local hostport="${entry%%#*}"
    local sni="${entry#*#}"
    is_valid_dns_domain "${sni,,}" || return 1
    [[ "${hostport}" == *@* ]] || return 1
    local ip="${hostport%%@*}"
    local port="${hostport#*@}"
    ip="${ip#[}"
    ip="${ip%]}"
    is_valid_port "${port}" || return 1
    local _u
    if [[ "${ip}" == *:* ]]; then
        ipv6_expand_bytes "${ip}" _u || return 1
    else
        is_valid_ipv4 "${ip}" || return 1
    fi
}

_validate_dns_upstreams() {
    local raw="${1:-}"
    [[ -n "${raw}" ]] || return 1
    local normalized="${raw//,/ }"
    local -a specs=()
    IFS=' ' read -r -a specs <<<"${normalized}"
    local s count=0
    for s in "${specs[@]}"; do
        [[ -n "${s}" ]] || continue
        _validate_dns_upstream_entry "${s}" || return 1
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
    _validate_p2p_subnet "${P2P_SUBNET}" ||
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

    # All GCM fwmarks share the 0x51800/0xfff00 domain matched in nftables.
    local mask=0xfff00 domain=0x51800
    (((m_inet & mask) == domain)) ||
        die "MARK_INET '${MARK_INET}' must sit under 0x51800/0xfff00."
    (((m_p2p & mask) == domain)) ||
        die "MARK_P2P '${MARK_P2P}' must sit under 0x51800/0xfff00."
    if ((m_inet >= 0x51811 && m_inet <= 0x5184f)) ||
        ((m_p2p >= 0x51811 && m_p2p <= 0x5184f)); then
        die "MARK_INET and MARK_P2P cannot overlap app slots 0x51811..0x5184f."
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

    local lineno=0
    local line=""
    while IFS= read -r line || [[ -n "${line}" ]]; do
        lineno=$((lineno + 1))
        line="${line%$'\r'}"
        line="${line%%#*}"
        _trim_ws "${line}" line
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
            # Forbid overlapping Windscribe internal DNS 10.255.255.0/24.
            if ((ex_start <= 0x0AFFFFFF && ex_end >= 0x0AFFFF00)); then
                die "${file_path}:${lineno}: CIDR '${line}' overlaps" \
                    "10.255.255.0/24"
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
    ALLOW_LAN_BYPASS=""
    HANDSHAKE_STALE_SEC=""
    HANDSHAKE_WAIT_SEC=""
    MARK_INET=""
    MARK_P2P=""
    P2P_DIRECT_WAN=""
    P2P_SUBNET=""
    TABLE_INET=""
    TABLE_P2P=""
    WS_AWG_I1=""
    WS_AWG_I2=""
    WS_AWG_I3=""
    WS_AWG_I4=""
    WS_AWG_I5=""
    WS_AWG_JC=""
    WS_AWG_JMAX=""
    WS_AWG_JMIN=""
    WS_AWG_PRESET=""
    WS_INET_ENABLED=""
    WS_LOCATION=""
    WS_P2P_ENABLED=""
    WS_P2P_LOCATION=""
    WS_PORT=""
    WS_PROTOCOL=""

    config_set_defaults
    parse_env_allowlist "${config_dir}/config.env" "${_GCM_CONFIG_KEYS_RE}"
    config_validate
    config_load_excludes "${config_dir}/excludes.cidr"
}

config_load_app() {
    local app_conf="${1:?missing app config path}"
    [[ -r "${app_conf}" ]] || die "Missing app config '${app_conf}'."
    APP_ALLOW_P2P="1"
    APP_LOCAL_PORTS=""
    APP_SLOT=""
    WS_LOCATION=""
    WS_PORT=""

    parse_env_allowlist "${app_conf}" "${_GCM_APP_KEYS_RE}"
    [[ "${APP_ALLOW_P2P}" =~ ^[01]$ ]] ||
        die "${app_conf}: invalid APP_ALLOW_P2P '${APP_ALLOW_P2P}'."
    [[ "${APP_SLOT}" =~ ^[0-9]+$ ]] &&
        ((10#${APP_SLOT} >= 1 && 10#${APP_SLOT} <= 63)) ||
        die "${app_conf}: APP_SLOT must be an integer in 1..63."
    if [[ -n "${WS_PORT}" ]] && ! is_valid_port "${WS_PORT}"; then
        die "${app_conf}: invalid WS_PORT '${WS_PORT}'."
    fi
    if [[ -n "${APP_LOCAL_PORTS}" ]]; then
        local -a ports=() norm_ports=()
        local -A seen_ports=()
        IFS=',' read -r -a ports <<<"${APP_LOCAL_PORTS}"
        local p
        for p in "${ports[@]}"; do
            _trim_ws "${p}" p
            is_valid_port "${p}" ||
                die "${app_conf}: invalid APP_LOCAL_PORTS entry '${p}'."
            if [[ -z "${seen_ports[${p}]:-}" ]]; then
                seen_ports["${p}"]=1
                norm_ports+=("${p}")
            fi
        done
        ((${#norm_ports[@]} > 0)) ||
            die "${app_conf}: APP_LOCAL_PORTS cannot be empty."
        local joined=""
        printf -v joined '%s,' "${norm_ports[@]}"
        APP_LOCAL_PORTS="${joined%,}"
    fi
}

config_load_auth() {
    local config_dir="${1:?missing config dir}"
    SESSION_AUTH_HASH=""
    DEVICE_ID_INET=""
    WS_IS_PREMIUM="0"
    parse_env_allowlist "${config_dir}/auth.env" "${_GCM_AUTH_KEYS_RE}"
    if [[ -n "${SESSION_AUTH_HASH}" ]] &&
        ! is_valid_ws_token "${SESSION_AUTH_HASH}"; then
        die "Invalid SESSION_AUTH_HASH in ${config_dir}/auth.env"
    fi
    [[ "${WS_IS_PREMIUM:-0}" =~ ^[01]$ ]] ||
        die "Invalid WS_IS_PREMIUM in ${config_dir}/auth.env"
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
        [[ ! "${CONTROL_URL}" =~ ^https?://[^[:space:]\"]+$ ]]; then
        die "Invalid CONTROL_URL in ${config_dir}/p2p.env"
    fi
    if [[ -n "${P2P_DEVICE_ID}" ]] &&
        ! is_valid_hostname_label "${P2P_DEVICE_ID}"; then
        die "Invalid P2P_DEVICE_ID in ${config_dir}/p2p.env"
    fi
}

_sanitize_host_label() {
    local _sh_out="${1:?missing outvar}"
    local _sh_raw="${HOSTNAME:-}"
    if [[ -z "${_sh_raw}" && -r /proc/sys/kernel/hostname ]]; then
        IFS= read -r _sh_raw </proc/sys/kernel/hostname || true
    fi
    _sh_raw="${_sh_raw:-linux}"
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
    _sanitize_host_label host_tag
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
