# shellcheck shell=bash
# Windscribe REST API client and HashedCIDR IP derivation.

[[ -n "${_GCM_WS_API_LOADED:-}" ]] && return 0
readonly _GCM_WS_API_LOADED=1

readonly WS_APP_VER="2.26.4"
readonly WS_PLATFORM="linux_deb_x64_cli"
readonly WS_SIG_TOKEN="if_you_copy_this_you_might_die_a_painful_death"

_ws_api_base() {
    printf '%s' "${WS_API_BASE:-https://api.windscribe.com}"
}

ws_http_call() {
    local method="${1:?missing method}"
    local endpoint="${2:?missing endpoint}"
    local auth_token="${3:-0}"
    local out_body="${4:?missing output file}"
    shift 4

    [[ -n "${auth_token}" ]] || auth_token="0"
    local base_url="${WS_API_BASE:-https://api.windscribe.com}"
    local ua="Windscribe/${WS_APP_VER} (${WS_PLATFORM})"

    local -a curl_args=(
        --max-time 20
        --output "${out_body}"
        --request "${method}"
        --show-error
        --silent
        --write-out '%{http_code}'
    )
    if [[ "${method}" == "GET" || "${method}" == "DELETE" ]]; then
        curl_args+=(--get)
    fi
    if [[ -n "${WS_CURL_CA_FILE:-}" ]]; then
        curl_args+=(--cacert "${WS_CURL_CA_FILE}")
    fi
    if [[ -n "${WS_CURL_INTERFACE:-}" ]]; then
        curl_args+=(--interface "${WS_CURL_INTERFACE}")
    fi
    if [[ -n "${WS_CURL_RESOLVE:-}" ]]; then
        curl_args+=(--resolve "${WS_CURL_RESOLVE}")
    fi

    curl \
        --config <(
            printf 'url = "%s/%s"\n' "${base_url}" "${endpoint}"
            printf 'user-agent = "%s"\n' "${ua}"
            printf 'header = "Authorization: Bearer %s"\n' "${auth_token}"
        ) \
        "${curl_args[@]}" \
        --data-urlencode "platform=${WS_PLATFORM}" \
        --data-urlencode "app_version=${WS_APP_VER}" \
        "$@"
}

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
        die "Invalid IPv4 HashedCIDR: ${cidr}"
    local hash_u32=$((16#${digest_hex:0:8}))
    local host_bits=$((32 - 10#${prefix}))
    local host_mask
    if ((host_bits == 32)); then
        host_mask=4294967295
    else
        host_mask=$(((1 << host_bits) - 1))
    fi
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
        die "Invalid IPv6 HashedCIDRv6: ${cidr}"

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
    is_valid_cidr "${cidr}" || die "Invalid HashedCIDR value: ${cidr}"
    local digest_hex
    _ws_sha256_pubkey_hex "${wg_pubkey}" digest_hex
    if [[ "${cidr}" == *:* ]]; then
        _derive_ipv6_from_hex "${digest_hex}" "${cidr}"
    else
        _derive_ipv4_from_hex "${digest_hex}" "${cidr}"
    fi
}

_ws_tty_prompt() {
    local prompt="$1"
    local silent="$2"
    local -n _tty_out="$3"
    local use_tty=0
    if [[ -t 0 && "${GCM_FORCE_STDIN:-0}" != "1" ]] &&
        [[ -r /dev/tty && -w /dev/tty ]]; then
        use_tty=1
    fi
    if ((use_tty == 1)); then
        printf '%s' "${prompt}" >/dev/tty
        if ((silent == 1)); then
            IFS= read -rs _tty_out </dev/tty
            printf '\n' >/dev/tty
        else
            IFS= read -r _tty_out </dev/tty
        fi
    else
        printf '%s' "${prompt}" >&2
        if ((silent == 1)); then
            IFS= read -rs _tty_out
            printf '\n' >&2
        else
            IFS= read -r _tty_out
        fi
    fi
}

ws_wg_init() {
    local session_hash="${1:?missing session hash}"
    local wg_pubkey="${2:?missing wg pubkey}"
    local device_id="${3:?missing device id}"
    local force_init="${4:-0}"
    local out_file="${5:?missing output file}"

    is_valid_b64_key "${wg_pubkey}" ||
        die "Invalid WireGuard pubkey for WgConfigs/init"

    local -a extra=(
        --data-urlencode "wg_pubkey=${wg_pubkey}"
        --data-urlencode "device_id=${device_id}"
    )
    if ((force_init == 1)); then
        extra+=(--data-urlencode "force_init=1")
    fi

    local attempt
    for attempt in 1 2; do
        local http_code
        http_code="$(ws_http_call POST "WgConfigs/init" "${session_hash}" \
            "${out_file}" "${extra[@]}")"
        local err_code
        err_code="$(jq -r '.errorCode // 0' "${out_file}" 2>/dev/null ||
            printf 'parse_err')"
        if [[ "${err_code}" == "parse_err" ]]; then
            die "WgConfigs/init invalid JSON (HTTP ${http_code})"
        fi
        if [[ "${err_code}" == "0" ]]; then
            jq --exit-status '
                (.data.config.PresharedKey // "") != "" and
                ((.data.config.HashedCIDR // []) | length) > 0 and
                (.data.config.AllowedIPs // "") != ""
            ' "${out_file}" >/dev/null ||
                die "WgConfigs/init response missing required config fields"
            return 0
        fi
        if [[ "${err_code}" == "1310" && "${attempt}" -eq 1 ]]; then
            log_warn "WgConfigs/init returned 1310; retrying once..."
            sleep "${WS_RETRY_SLEEP_SEC:-1}"
            continue
        fi
        if [[ "${err_code}" == "1313" ]]; then
            die "Windscribe WG key limit (1313); re-login with --force-init"
        fi
        if [[ "${err_code}" == "701" ]]; then
            die "Windscribe session rejected (701); run gcm login"
        fi
        local msg
        msg="$(jq -r '.errorMessage // "unknown error"' "${out_file}")"
        die "WgConfigs/init failed (${err_code}): ${msg}"
    done
}

ws_select_node() {
    local session_hash="${1:?missing session hash}"
    local location_filter="${2:-}"
    local srv_override="${3:-}"
    local require_p2p="${4:-0}"
    local is_prem="${5:-0}"
    local port_override="${6:-}"
    local out_file="${7:?missing out file}"

    local tmp_dir
    tmp_dir="$(gcm_mktemp_dir)"
    local pmap_f="${tmp_dir}/portmap.json"
    local locs_f="${tmp_dir}/locs.json"
    local srvs_f="${tmp_dir}/srvs.json"

    ws_http_call GET "PortMap" "${session_hash}" "${pmap_f}" \
        --data-urlencode "version=6" >/dev/null
    ws_http_call GET "Inventory/locations" "${session_hash}" \
        "${locs_f}" >/dev/null
    ws_http_call GET "Inventory/servers" "${session_hash}" \
        "${srvs_f}" >/dev/null

    local f
    for f in "${pmap_f}" "${locs_f}" "${srvs_f}"; do
        local ec
        ec="$(jq -r '.errorCode // 0' "${f}" 2>/dev/null || printf 'bad')"
        if [[ "${ec}" == "bad" ]]; then
            die "Invalid JSON returned from ${f##*/}"
        fi
        if [[ "${ec}" == "701" ]]; then
            die "Windscribe session expired (701); run gcm login"
        fi
        if [[ "${ec}" != "0" ]]; then
            local em
            em="$(jq -r '.errorMessage // "error"' "${f}")"
            die "Inventory fetch failed on ${f##*/} (${ec}): ${em}"
        fi
    done

    jq \
        --arg loc_f "${location_filter}" \
        --arg srv_ovr "${srv_override}" \
        --arg port_ovr "${port_override}" \
        --argjson req_p2p "${require_p2p}" \
        --argjson is_prem "${is_prem}" \
        --null-input \
        --slurpfile pmap_a "${pmap_f}" \
        --slurpfile locs_a "${locs_f}" \
        --slurpfile srvs_a "${srvs_f}" '
        ($pmap_a[0].data.portmap[] | select(.heading == "WireGuard")) as $wg |
        ($wg.use // "") as $use |
        (if $port_ovr != "" then ($port_ovr | tonumber)
         else ($wg.ports[0] | tonumber) end) as $port |
        ($loc_f | ascii_downcase) as $lf |
        [
          $locs_a[0].data.locations[] as $l |
          $l.datacenters[] as $d |
          select(
            ($d.status == 1) and
            ($req_p2p == 0 or ($d.p2p // 0) != 0) and
            ($is_prem == 1 or ($d.premium // 0) == 0) and
            (($d.wg_pubkey // "") != "")
          ) |
          ($srvs_a[0].data.servers[] |
            select(
              .dc_id == $d.id and
              ((.fd // 0) == 0) and
              ((.[$use] // "") != "") and
              ($srv_ovr == "" or .host == $srv_ovr) and
              ($srv_ovr != "" or $lf == "" or
                (($l.country_code // "" | ascii_downcase) == $lf) or
                (($l.short_name // "" | ascii_downcase) == $lf) or
                (($l.name // "" | ascii_downcase) == $lf) or
                (($d.city // "" | ascii_downcase) == $lf) or
                (($d.iata // "" | ascii_downcase) == $lf))
            )
          ) as $s |
          {
            host: $s.host,
            endpoint_ip: $s[$use],
            port: $port,
            wg_pubkey: $d.wg_pubkey,
            srv_ipv6: ($s.ipv6 // 0),
            country_code: $l.country_code,
            city: $d.city,
            net_load: ($s.net_load // 100),
            weight: ($s.weight // 0)
          }
        ]
        | sort_by(.net_load, -.weight, .host)
        | .[0] // empty
        | del(.net_load, .weight)
    ' >"${out_file}"

    if [[ ! -s "${out_file}" ]]; then
        die "No eligible Windscribe WireGuard server matched filter"
    fi
}

ws_myip() {
    local tmp_dir
    tmp_dir="$(gcm_mktemp_dir)"
    local body="${tmp_dir}/myip.json"
    ws_http_call GET "MyIp" "0" "${body}" "$@" >/dev/null
    local ip
    ip="$(jq -r '.data.user_ip // empty' "${body}")"
    is_valid_ipv4 "${ip}" || die "Failed to obtain valid MyIp user_ip"
    printf '%s\n' "${ip}"
}

_ensure_local_wg_key() {
    local priv_path="$1"
    local pub_path="$2"
    if [[ ! -r "${priv_path}" ]]; then
        local priv
        priv="$(wg genkey)"
        write_secret_file "${priv_path}" "0600" "${priv}"$'\n'
        local pub
        pub="$(printf '%s' "${priv}" | wg pubkey)"
        write_secret_file "${pub_path}" "0644" "${pub}"$'\n'
    elif [[ ! -r "${pub_path}" ]]; then
        local pub
        pub="$(wg pubkey <"${priv_path}")"
        write_secret_file "${pub_path}" "0644" "${pub}"$'\n'
    fi
}

ws_login_interactive() {
    local config_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local username="${3:-}"
    local force_init="${4:-0}"

    if [[ -z "${username}" ]]; then
        _ws_tty_prompt "Windscribe username: " 0 username
    fi
    [[ -n "${username}" ]] || die "Username cannot be empty"
    local password=""
    _ws_tty_prompt "Windscribe password: " 1 password
    [[ -n "${password}" ]] || die "Password cannot be empty"

    local tmp_dir
    tmp_dir="$(gcm_mktemp_dir)"
    local auth_f="${tmp_dir}/auth_token.json"
    local sess_f="${tmp_dir}/session.json"
    local two_fa=""
    while true; do
        ws_http_call POST "AuthToken/login" "0" "${auth_f}" \
            --data-urlencode "username=${username}" \
            --data-urlencode "captcha_type=ascii" >/dev/null

        local ec
        ec="$(jq -r '.errorCode // 0' "${auth_f}")"
        if [[ "${ec}" == "502" ]]; then
            die "Windscribe rejected username (502)"
        elif [[ "${ec}" == "707" ]]; then
            die "Windscribe rate limit reached (707); retry later"
        elif [[ "${ec}" != "0" ]]; then
            local msg
            msg="$(jq -r '.errorMessage // "unknown error"' "${auth_f}")"
            die "AuthToken/login failed (${ec}): ${msg}"
        fi

        local sec_token ascii_b64 captcha_sol=""
        sec_token="$(jq -r '.data.token // empty' "${auth_f}")"
        [[ -n "${sec_token}" ]] || die "AuthToken/login returned empty token"
        ascii_b64="$(jq -r '.data.captcha.ascii_art // empty' "${auth_f}")"
        if [[ -n "${ascii_b64}" ]]; then
            printf '%s' "${ascii_b64}" | base64 --decode | strip_ansi >&2
            printf '\n' >&2
            _ws_tty_prompt "CAPTCHA solution: " 0 captcha_sol
        fi

        local sec_sig
        sec_sig="$(printf '%s%s' "${sec_token}" "${WS_SIG_TOKEN}" |
            openssl dgst -sha256 -r)"
        sec_sig="${sec_sig%% *}"

        local -a params=(
            --data-urlencode "username=${username}"
            --data-urlencode "password=${password}"
            --data-urlencode "session_type_id=3"
            --data-urlencode "secure_token=${sec_token}"
            --data-urlencode "secure_token_sig=${sec_sig}"
        )
        if [[ -n "${captcha_sol}" ]]; then
            params+=(
                --data-urlencode "captcha_solution=${captcha_sol}"
                --data-urlencode "captcha_trail[x][0]=0.000"
                --data-urlencode "captcha_trail[y][0]=0.000"
            )
        fi
        if [[ -n "${two_fa}" ]]; then
            params+=(--data-urlencode "2fa_code=${two_fa}")
        fi

        ws_http_call POST "Session" "0" "${sess_f}" "${params[@]}" >/dev/null
        ec="$(jq -r '.errorCode // 0' "${sess_f}")"
        if [[ "${ec}" == "0" ]]; then
            break
        fi
        if [[ "${ec}" == "1340" || "${ec}" == "1341" ]]; then
            if [[ "${ec}" == "1341" ]]; then
                log_warn "Invalid 2FA code (1341); try again."
            fi
            _ws_tty_prompt "2FA code (${ec}): " 0 two_fa
            [[ -n "${two_fa}" ]] || die "Empty 2FA code"
            continue
        fi
        if [[ "${ec}" == "702" ]]; then
            die "Invalid Windscribe credentials (702)"
        elif [[ "${ec}" == "703" || "${ec}" == "706" ]]; then
            local msg
            msg="$(jq -r '.errorMessage // "account disabled"' "${sess_f}")"
            die "Windscribe login blocked (${ec}): ${msg}"
        elif [[ "${ec}" == "707" ]]; then
            die "Windscribe rate limit reached (707)"
        elif [[ "${ec}" == "708" ]]; then
            die "Security token expired (708); retry login"
        fi
        local msg
        msg="$(jq -r '.errorMessage // "login failed"' "${sess_f}")"
        die "Session login failed (${ec}): ${msg}"
    done
    unset password

    config_load_auth "${config_dir}"
    SESSION_AUTH_HASH="$(jq -r '.data.session_auth_hash // empty' "${sess_f}")"
    WS_IS_PREMIUM="$(jq -r '.data.is_premium // 0' "${sess_f}")"
    [[ -n "${SESSION_AUTH_HASH}" ]] || die "Empty session_auth_hash"
    config_ensure_device_ids

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run login succeeded (is_premium=${WS_IS_PREMIUM})."
        return 0
    fi

    config_write_auth_env "${config_dir}"
    _ensure_local_wg_key "${config_dir}/wg_inet.key" \
        "${config_dir}/wg_inet.pub"
    if ((WS_P2P_ENABLED == 1)); then
        _ensure_local_wg_key "${config_dir}/wg_p2p_transport.key" \
            "${config_dir}/wg_p2p_transport.pub"
    fi

    local pub_inet wg_init_f="${tmp_dir}/wg_init.json" psk_inet
    pub_inet="$(<"${config_dir}/wg_inet.pub")"
    ws_wg_init "${SESSION_AUTH_HASH}" "${pub_inet}" "${DEVICE_ID_INET}" \
        "${force_init}" "${wg_init_f}"
    psk_inet="$(jq -r '.data.config.PresharedKey' "${wg_init_f}")"
    write_file_atomic "${config_dir}/wg_inet.psk" "0600" "${psk_inet}"$'\n'

    if ((WS_P2P_ENABLED == 1)); then
        local pub_p2p wg_p2p_f="${tmp_dir}/wg_p2p_init.json" psk_p2p
        pub_p2p="$(<"${config_dir}/wg_p2p_transport.pub")"
        ws_wg_init "${SESSION_AUTH_HASH}" "${pub_p2p}" "${DEVICE_ID_P2P}" \
            "${force_init}" "${wg_p2p_f}"
        psk_p2p="$(jq -r '.data.config.PresharedKey' "${wg_p2p_f}")"
        write_file_atomic "${config_dir}/wg_p2p_transport.psk" \
            "0600" "${psk_p2p}"$'\n'
    fi

    create_directory "${state_dir}"
    log_info "Login OK (is_premium=${WS_IS_PREMIUM}, dir=${config_dir})."
}

ws_logout_session() {
    local config_dir="${1:?missing config dir}"
    local purge_keys="${2:-0}"

    config_load_auth "${config_dir}"
    if [[ -n "${SESSION_AUTH_HASH}" ]]; then
        if ((GCM_DRY_RUN == 1)); then
            log_info "Dry-run: would call DELETE Session"
        else
            local tmp_dir body
            tmp_dir="$(gcm_mktemp_dir)"
            body="${tmp_dir}/logout.json"
            ws_http_call DELETE "Session" "${SESSION_AUTH_HASH}" \
                "${body}" >/dev/null || true
        fi
    fi

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would remove ${config_dir}/auth.env"
        return 0
    fi

    force_remove "${config_dir}/auth.env"
    if ((purge_keys == 1)); then
        force_remove \
            "${config_dir}/wg_inet.key" "${config_dir}/wg_inet.psk" \
            "${config_dir}/wg_inet.pub" "${config_dir}/wg_p2p_transport.key" \
            "${config_dir}/wg_p2p_transport.psk" \
            "${config_dir}/wg_p2p_transport.pub" "${config_dir}/wg_p2p.key" \
            "${config_dir}/wg_p2p.pub"
    fi
    log_info "Windscribe session cleared from ${config_dir}."
}
