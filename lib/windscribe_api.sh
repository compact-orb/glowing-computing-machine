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
    local base_url
    base_url="$(_ws_api_base)"
    [[ "${base_url}" != *[$'\r\n"']* ]] || die "Invalid WS_API_BASE."
    [[ "${endpoint}" != *[$'\r\n"']* ]] || die "Invalid API endpoint."
    is_valid_ws_token "${auth_token}" || die "Invalid auth token format."
    local ua="Windscribe/${WS_APP_VER} (${WS_PLATFORM})"

    local -a curl_args=(
        --connect-timeout 10
        --max-time 20
        --output "${out_body}"
        --request "${method}"
        --show-error
        --silent
        --url "${base_url}/${endpoint}"
        --user-agent "${ua}"
        --write-out '%{http_code}'
    )
    curl_tls_args "${base_url}" curl_args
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

    local -a secret_kv=()
    while (($# > 0)); do
        if [[ "$1" == "--secret-urlencode" && $# -ge 2 ]]; then
            secret_kv+=("$2")
            shift 2
        else
            curl_args+=("$1")
            shift
        fi
    done

    local auth_esc kv kv_esc
    curl_config_escape "${auth_token}" auth_esc
    local -a escaped_kv=()
    for kv in "${secret_kv[@]}"; do
        curl_config_escape "${kv}" kv_esc
        escaped_kv+=("${kv_esc}")
    done
    curl \
        --config <(
            printf 'header = "Authorization: Bearer %s"\n' "${auth_esc}"
            for kv_esc in "${escaped_kv[@]}"; do
                printf 'data-urlencode = "%s"\n' "${kv_esc}"
            done
        ) \
        "${curl_args[@]}" \
        --data-urlencode "platform=${WS_PLATFORM}" \
        --data-urlencode "app_version=${WS_APP_VER}"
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
    local host_mask
    host_mask="$(ipv4_host_mask "${prefix}")"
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
        die "Invalid WireGuard public key for WgConfigs/init."

    local -a extra=(
        --data-urlencode "wg_pubkey=${wg_pubkey}"
        --data-urlencode "device_id=${device_id}"
    )
    if ((force_init == 1)); then
        extra+=(--data-urlencode "force_init=1")
    fi

    local attempt
    for attempt in 1 2; do
        local http_code="" rc=0
        http_code="$(ws_http_call POST "WgConfigs/init" "${session_hash}" \
            "${out_file}" "${extra[@]}")" || rc=$?
        if ((rc != 0)); then
            die "WgConfigs/init request failed (curl exit ${rc}," \
                "HTTP ${http_code:-000}); check connectivity."
        fi
        local err_code
        err_code="$(jq -r '.errorCode // 0' "${out_file}" 2>/dev/null ||
            printf 'parse_err')"
        if [[ "${err_code}" == "parse_err" ]]; then
            die "WgConfigs/init returned invalid JSON (HTTP ${http_code});" \
                "check connectivity and retry."
        fi
        if [[ "${err_code}" == "0" ]]; then
            jq --exit-status '
                (.data.config.PresharedKey // "") != "" and
                ((.data.config.HashedCIDR // []) | length) > 0 and
                (.data.config.AllowedIPs // "") != ""
            ' "${out_file}" >/dev/null ||
                die "WgConfigs/init response missing required config fields."
            local psk_chk
            psk_chk="$(jq -r '.data.config.PresharedKey' "${out_file}")"
            is_valid_b64_key "${psk_chk}" ||
                die "Invalid PresharedKey from WgConfigs/init."
            return 0
        fi
        if [[ "${err_code}" == "1310" && "${attempt}" -eq 1 ]]; then
            log_warn "WgConfigs/init returned 1310; retrying once..."
            sleep "${WS_RETRY_SLEEP_SEC:-1}"
            continue
        fi
        if [[ "${err_code}" == "1313" ]]; then
            die "Windscribe WireGuard key limit reached (1313);" \
                "run 'gcm login --force-init'."
        fi
        if [[ "${err_code}" == "701" ]]; then
            die "Windscribe session rejected (701);" \
                "run 'gcm login' to re-authenticate."
        fi
        local msg
        msg="$(jq -r '.errorMessage // "unknown error"' "${out_file}")"
        die "WgConfigs/init failed (${err_code}): ${msg}"
    done
}

_ws_check_api_json() {
    local f="$1"
    local ec
    ec="$(jq -r '.errorCode // 0' "${f}" 2>/dev/null || printf 'bad')"
    [[ "${ec}" != "bad" ]] || die "Invalid JSON returned from ${f##*/}"
    if [[ "${ec}" == "701" ]]; then
        die "Windscribe session expired (701);" \
            "run 'gcm login' to re-authenticate."
    fi
    if [[ "${ec}" != "0" ]]; then
        local em
        em="$(jq -r '.errorMessage // "error"' "${f}")"
        die "Inventory fetch failed on ${f##*/} (${ec}): ${em}"
    fi
}

_ws_fetch_inventory() {
    local session_hash="$1"
    local pmap_f="$2"
    local locs_f="$3"
    local srvs_f="$4"
    local rc=0 hc=""

    hc="$(ws_http_call GET "PortMap" "${session_hash}" "${pmap_f}" \
        --data-urlencode "version=6")" || rc=$?
    ((rc == 0)) ||
        die "PortMap request failed (curl exit ${rc}, HTTP ${hc:-000})."
    hc="$(ws_http_call GET "Inventory/locations" "${session_hash}" \
        "${locs_f}")" || rc=$?
    ((rc == 0)) ||
        die "Inventory/locations failed (curl exit ${rc}, HTTP ${hc:-000})."
    hc="$(ws_http_call GET "Inventory/servers" "${session_hash}" \
        "${srvs_f}")" || rc=$?
    ((rc == 0)) ||
        die "Inventory/servers failed (curl exit ${rc}, HTTP ${hc:-000})."

    local f
    for f in "${pmap_f}" "${locs_f}" "${srvs_f}"; do
        _ws_check_api_json "${f}"
    done
}

ws_select_node() {
    local session_hash="${1:?missing session hash}"
    local location_filter="${2:-}"
    local require_p2p="${3:-0}"
    local is_prem="${4:-0}"
    local port_override="${5:-}"
    local out_file="${6:?missing out file}"

    local tmp_dir
    gcm_mktemp_dir tmp_dir
    local pmap_f="${tmp_dir}/portmap.json"
    local locs_f="${tmp_dir}/locs.json"
    local srvs_f="${tmp_dir}/srvs.json"
    _ws_fetch_inventory "${session_hash}" "${pmap_f}" "${locs_f}" "${srvs_f}"

    jq \
        --arg loc_f "${location_filter}" \
        --arg port_ovr "${port_override}" \
        --argjson is_prem "${is_prem}" \
        --argjson req_p2p "${require_p2p}" \
        --null-input \
        --slurpfile locs_a "${locs_f}" \
        --slurpfile pmap_a "${pmap_f}" \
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
              ($lf == "" or
                ((.host // "" | ascii_downcase) == $lf) or
                ((.ip // "" | ascii_downcase) == $lf) or
                ((.[$use] // "" | ascii_downcase) == $lf) or
                (($d.nick // "" | ascii_downcase) == $lf) or
                (($d.city // "" | ascii_downcase) == $lf) or
                (($d.iata // "" | ascii_downcase) == $lf) or
                (($l.country_code // "" | ascii_downcase) == $lf) or
                (($l.short_name // "" | ascii_downcase) == $lf) or
                (($l.name // "" | ascii_downcase) == $lf))
            )
          ) as $s |
          {
            host: $s.host,
            endpoint_ip: $s[$use],
            port: $port,
            wg_pubkey: $d.wg_pubkey,
            srv_ipv6: (if ($s.ipv6 // 0) == 1 then 1 else 0 end),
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
        die "No eligible Windscribe WireGuard server matched filter;" \
            "check WS_LOCATION or WS_P2P_LOCATION."
    fi
    local sel_ip sel_port sel_pub sel_host sel_sv6
    sel_host="$(jq -r '.host // empty' "${out_file}")"
    sel_ip="$(jq -r '.endpoint_ip // empty' "${out_file}")"
    sel_port="$(jq -r '.port // empty' "${out_file}")"
    sel_pub="$(jq -r '.wg_pubkey // empty' "${out_file}")"
    sel_sv6="$(jq -r '.srv_ipv6 // 0' "${out_file}")"
    [[ "${sel_host}" =~ ^[A-Za-z0-9._-]+$ ]] ||
        die "Invalid server host from API: ${sel_host}"
    is_valid_ipv4 "${sel_ip}" || die "Invalid endpoint_ip from API: ${sel_ip}"
    is_valid_port "${sel_port}" || die "Invalid port from API: ${sel_port}"
    is_valid_b64_key "${sel_pub}" || die "Invalid wg_pubkey from API."
    [[ "${sel_sv6}" =~ ^[01]$ ]] ||
        die "Invalid srv_ipv6 from API: ${sel_sv6}"
    force_remove "${tmp_dir}"
    gcm_pop_trap
}

ws_myip() {
    local tmp_dir
    gcm_mktemp_dir tmp_dir
    local body="${tmp_dir}/myip.json"
    local rc=0 hc=""
    hc="$(ws_http_call GET "MyIp" "0" "${body}" "$@")" || rc=$?
    ((rc == 0)) || die "MyIp request failed (curl exit ${rc}, HTTP ${hc:-000})."
    local ip
    ip="$(jq -r '.data.user_ip // empty' "${body}")"
    is_valid_ipv4 "${ip}" ||
        die "Failed to obtain valid public IP from Windscribe MyIp."
    force_remove "${tmp_dir}"
    gcm_pop_trap
    printf '%s\n' "${ip}"
}

ws_list_locations() {
    local cfg_dir="${1:?missing config dir}"
    local req_p2p="${2:-0}"
    local loc_filter="${3:-}"

    config_load_auth "${cfg_dir}"
    [[ -n "${SESSION_AUTH_HASH}" ]] || die "Not logged in; run 'gcm login'."

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would query Windscribe Inventory/locations"
        return 0
    fi

    local tmp_dir pmap_f locs_f srvs_f
    gcm_mktemp_dir tmp_dir
    pmap_f="${tmp_dir}/portmap.json"
    locs_f="${tmp_dir}/locations.json"
    srvs_f="${tmp_dir}/servers.json"
    _ws_fetch_inventory "${SESSION_AUTH_HASH}" "${pmap_f}" "${locs_f}" \
        "${srvs_f}"

    jq -r \
        --arg loc_f "${loc_filter}" \
        --argjson is_prem "${WS_IS_PREMIUM:-0}" \
        --argjson req_p2p "${req_p2p}" \
        --null-input \
        --slurpfile locs_a "${locs_f}" \
        --slurpfile pmap_a "${pmap_f}" \
        --slurpfile srvs_a "${srvs_f}" '
        ($pmap_a[0].data.portmap[] | select(.heading == "WireGuard")) as $wg |
        ($wg.use // "") as $use |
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
              ($lf == "" or
                ((.host // "" | ascii_downcase) == $lf) or
                ((.ip // "" | ascii_downcase) == $lf) or
                ((.[$use] // "" | ascii_downcase) == $lf) or
                (($d.nick // "" | ascii_downcase) == $lf) or
                (($d.city // "" | ascii_downcase) == $lf) or
                (($d.iata // "" | ascii_downcase) == $lf) or
                (($l.country_code // "" | ascii_downcase) == $lf) or
                (($l.short_name // "" | ascii_downcase) == $lf) or
                (($l.name // "" | ascii_downcase) == $lf))
            )
          ) as $s |
          {
            cc: ($l.country_code // "-"),
            city: ($d.city // "-"),
            nick: ($d.nick // "-"),
            host: ($s.host // "-"),
            ping_ip: ($s.ip // "-"),
            wg_ip: ($s[$use] // "-"),
            load: ($s.net_load // 100),
            p2p: (if ($d.p2p // 0) != 0 then "yes" else "no" end)
          }
        ]
        | sort_by(.cc, .city, .nick, .load, .host)
        | .[]
        | [.cc, .city, .nick, .host, .ping_ip, .wg_ip, .load, .p2p]
        | @tsv
    ' | awk -F '\t' '
        BEGIN {
            fmt = "%-4s %-16s %-16s %-28s %-16s %-16s %-5s %s\n"
            printf fmt, "CC", "CITY", "NICK", "HOST", "PING_IP",
                "WG_IP", "LOAD", "P2P"
        }
        { printf fmt, $1, $2, $3, $4, $5, $6, $7, $8 }
    '

    force_remove "${tmp_dir}"
    gcm_pop_trap
}

ws_login_interactive() {
    local config_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local username="${3:-}"
    local force_init="${4:-0}"

    if [[ -z "${username}" ]]; then
        _ws_tty_prompt "Windscribe username: " 0 username
    fi
    [[ -n "${username}" ]] || die "Username cannot be empty."
    local password=""
    _ws_tty_prompt "Windscribe password: " 1 password
    [[ -n "${password}" ]] || die "Password cannot be empty."

    local tmp_dir
    gcm_mktemp_dir tmp_dir
    local auth_f="${tmp_dir}/auth_token.json"
    local sess_f="${tmp_dir}/session.json"
    local two_fa="" tries_708=0
    while true; do
        local rc=0 hc=""
        hc="$(ws_http_call POST "AuthToken/login" "0" "${auth_f}" \
            --data-urlencode "username=${username}" \
            --data-urlencode "captcha_type=ascii")" || rc=$?
        ((rc == 0)) ||
            die "AuthToken/login failed (curl exit ${rc}, HTTP ${hc:-000})."

        local ec
        ec="$(jq -r '.errorCode // 0' "${auth_f}" 2>/dev/null ||
            printf 'parse_err')"
        [[ "${ec}" != "parse_err" ]] ||
            die "AuthToken/login returned non-JSON HTTP ${hc:-000}."
        if [[ "${ec}" == "502" ]]; then
            die "Windscribe rejected username (502); verify your username."
        elif [[ "${ec}" == "707" ]]; then
            die "Windscribe rate limit reached (707); retry later."
        elif [[ "${ec}" != "0" ]]; then
            local msg
            msg="$(jq -r '.errorMessage // "unknown error"' "${auth_f}")"
            die "AuthToken/login failed (${ec}): ${msg}"
        fi

        local sec_token ascii_b64 captcha_sol=""
        sec_token="$(jq -r '.data.token // empty' "${auth_f}")"
        [[ -n "${sec_token}" ]] || die "AuthToken/login returned empty token."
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
            --secret-urlencode "password=${password}"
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
            params+=(--secret-urlencode "2fa_code=${two_fa}")
        fi

        rc=0
        hc="$(ws_http_call POST "Session" "0" "${sess_f}" "${params[@]}")" ||
            rc=$?
        ((rc == 0)) ||
            die "Session login failed (curl exit ${rc}, HTTP ${hc:-000})."
        ec="$(jq -r '.errorCode // 0' "${sess_f}" 2>/dev/null ||
            printf 'parse_err')"
        [[ "${ec}" != "parse_err" ]] ||
            die "Session login returned non-JSON HTTP ${hc:-000}."
        if [[ "${ec}" == "0" ]]; then
            break
        fi
        if [[ "${ec}" == "1340" || "${ec}" == "1341" ]]; then
            if [[ "${ec}" == "1341" ]]; then
                log_warn "Invalid 2FA code (1341); try again."
            fi
            _ws_tty_prompt "2FA code (${ec}): " 0 two_fa
            [[ -n "${two_fa}" ]] || die "2FA code cannot be empty."
            continue
        fi
        if [[ "${ec}" == "702" ]]; then
            die "Invalid Windscribe credentials (702); check username/password."
        elif [[ "${ec}" == "703" || "${ec}" == "706" ]]; then
            local msg
            msg="$(jq -r '.errorMessage // "account disabled"' "${sess_f}")"
            die "Windscribe login blocked (${ec}): ${msg}"
        elif [[ "${ec}" == "707" ]]; then
            die "Windscribe rate limit reached (707); retry later."
        elif [[ "${ec}" == "708" ]]; then
            tries_708=$((tries_708 + 1))
            if ((tries_708 < 2)); then
                log_warn "Security token expired (708); refreshing token."
                continue
            fi
            die "Security token expired (708); re-run 'gcm login'."
        fi
        local msg
        msg="$(jq -r '.errorMessage // "login failed"' "${sess_f}")"
        die "Session login failed (${ec}): ${msg}"
    done
    unset password

    config_load_auth "${config_dir}"
    SESSION_AUTH_HASH="$(jq -r '.data.session_auth_hash // empty' "${sess_f}")"
    WS_IS_PREMIUM="$(jq -r '.data.is_premium // 0' "${sess_f}")"
    is_valid_ws_token "${SESSION_AUTH_HASH}" ||
        die "Invalid or empty session_auth_hash from Windscribe Session."
    [[ "${WS_IS_PREMIUM}" =~ ^[01]$ ]] ||
        die "Invalid is_premium value from Windscribe Session."
    config_ensure_device_ids

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run login succeeded (is_premium=${WS_IS_PREMIUM})."
        force_remove "${tmp_dir}"
        gcm_pop_trap
        return 0
    fi

    _ws_init_and_save_psk() {
        local slot="$1" dev_id="$2" init_json="$3"
        local pub psk
        pub="$(<"${config_dir}/${slot}.pub")"
        ws_wg_init "${SESSION_AUTH_HASH}" "${pub}" "${dev_id}" \
            "${force_init}" "${init_json}"
        psk="$(jq -r '.data.config.PresharedKey' "${init_json}")"
        is_valid_b64_key "${psk}" ||
            die "Invalid PresharedKey from WgConfigs/init."
        write_file_atomic "${config_dir}/${slot}.psk" "0600" "${psk}"$'\n'
    }

    ensure_wg_keypair "${config_dir}/wg_inet.key" \
        "${config_dir}/wg_inet.pub"
    _ws_init_and_save_psk "wg_inet" "${DEVICE_ID_INET}" \
        "${tmp_dir}/wg_init.json"

    if ((WS_P2P_ENABLED == 1)); then
        ensure_wg_keypair "${config_dir}/wg_p2p_transport.key" \
            "${config_dir}/wg_p2p_transport.pub"
        _ws_init_and_save_psk "wg_p2p_transport" "${DEVICE_ID_P2P}" \
            "${tmp_dir}/wg_p2p_init.json"
    fi

    config_write_auth_env "${config_dir}"
    create_directory "${state_dir}"
    force_remove "${tmp_dir}"
    gcm_pop_trap
    log_info "Login succeeded (is_premium=${WS_IS_PREMIUM}, dir=${config_dir})."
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
            gcm_mktemp_dir tmp_dir
            body="${tmp_dir}/logout.json"
            ws_http_call DELETE "Session" "${SESSION_AUTH_HASH}" \
                "${body}" >/dev/null || true
            force_remove "${tmp_dir}"
            gcm_pop_trap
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
            "${config_dir}/wg_p2p_transport.pub"
    fi
    log_info "Windscribe session cleared from ${config_dir}."
}
