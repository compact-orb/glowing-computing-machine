# shellcheck shell=bash
# Windscribe REST API client and HashedCIDR IP derivation.

[[ -n "${_GCM_WS_API_LOADED:-}" ]] && return 0
readonly _GCM_WS_API_LOADED=1

readonly WS_APP_VER="2.26.4"
readonly WS_AWG_VER="2.0.0"
readonly WS_PLATFORM="linux_deb_x64_cli"
# Upstream Windscribe public API signing salt for secure_token_sig.
readonly WS_SIG_TOKEN="if_you_copy_this_you_might_die_a_painful_death"

_ws_extract_err_field() {
    local file="$1"
    local expr="$2"
    local fallback="$3"
    local raw=""
    if ! raw="$(jq -r "(${expr}) | tostring" "${file}" 2>/dev/null)"; then
        printf '%s' "${fallback}"
        return 0
    fi
    if [[ -z "${raw}" ]]; then
        printf '%s' "${fallback}"
        return 0
    fi
    sanitize_log_value "${raw}" 256
}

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

    local conn_to="${WS_CURL_CONNECT_TIMEOUT:-10}"
    local max_to="${WS_CURL_MAX_TIME:-20}"
    [[ "${conn_to}" =~ ^[1-9][0-9]*$ ]] || conn_to=10
    [[ "${max_to}" =~ ^[1-9][0-9]*$ ]] || max_to=20

    local -a curl_args=(
        --connect-timeout "${conn_to}"
        --max-time "${max_to}"
        --output "${out_body}"
        --request "${method}"
        --show-error
        --silent
        --url "${base_url}/${endpoint}"
        --user-agent "${ua}"
        --write-out '%{http_code}'
    )
    curl_common_args curl_args "${base_url}"
    if [[ "${method}" == "GET" || "${method}" == "DELETE" ]]; then
        curl_args+=(--get)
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

    local -a curl_cfg=()
    curl_append_config_entry curl_cfg header \
        "Authorization: Bearer ${auth_token}"
    local kv
    for kv in "${secret_kv[@]}"; do
        curl_append_config_entry curl_cfg data-urlencode "${kv}"
    done
    local -a ns_prefix=()
    if [[ -n "${WS_NETNS:-}" ]]; then
        ns_prefix=(nsenter --net="/run/netns/${WS_NETNS}" --)
    fi
    "${ns_prefix[@]}" curl \
        --config <(printf '%s\n' "${curl_cfg[@]}") \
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

_ws_login_cmd_for_dir() {
    local dir="${1:-}"
    dir="${dir%/}"
    case "${dir}" in
    p2p | */p2p)
        printf 'gcm p2p login\n'
        ;;
    apps.d/* | */apps.d/*)
        local app_name="${dir##*apps.d/}"
        app_name="${app_name%%/*}"
        if [[ -n "${app_name}" ]]; then
            printf 'gcm app login %s\n' "${app_name}"
        else
            printf 'gcm login\n'
        fi
        ;;
    *)
        printf 'gcm login\n'
        ;;
    esac
}

ws_wg_init() {
    local session_hash="${1:?missing session hash}"
    local wg_pubkey="${2:?missing wg pubkey}"
    local device_id="${3:?missing device id}"
    local force_init="${4:-0}"
    local out_file="${5:?missing output file}"
    local login_cmd="${6:-gcm login}"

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
        err_code="$(_ws_extract_err_field "${out_file}" \
            '.errorCode // 0' 'parse_err')"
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
                "run '${login_cmd} --force-init'."
        fi
        if [[ "${err_code}" == "701" ]]; then
            die "Windscribe session rejected (701);" \
                "run '${login_cmd}' to re-authenticate."
        fi
        local msg
        msg="$(_ws_extract_err_field "${out_file}" \
            '.errorMessage // "unknown error"' 'unknown error')"
        die "WgConfigs/init failed (${err_code}): ${msg}"
    done
}

_ws_check_api_json() {
    local f="$1"
    local endpoint="${2:-${f##*/}}"
    local login_cmd="${3:-gcm login}"
    local ec
    ec="$(_ws_extract_err_field "${f}" '.errorCode // 0' 'bad')"
    [[ "${ec}" != "bad" ]] || die "Invalid JSON returned from ${endpoint}"
    if [[ "${ec}" == "701" ]]; then
        die "Windscribe session expired (701);" \
            "run '${login_cmd}' to re-authenticate."
    fi
    if [[ "${ec}" != "0" ]]; then
        local em
        em="$(_ws_extract_err_field "${f}" '.errorMessage // "error"' 'error')"
        die "Inventory fetch failed on ${endpoint} (${ec}): ${em}"
    fi
}

_ws_fetch_inventory() {
    local session_hash="$1"
    local pmap_f="$2"
    local locs_f="$3"
    local srvs_f="$4"
    local login_cmd="${5:-gcm login}"

    local pmap_hc_f="${pmap_f}.hc"
    local locs_hc_f="${locs_f}.hc"
    local srvs_hc_f="${srvs_f}.hc"
    local pmap_pid="" locs_pid="" srvs_pid=""
    local pmap_rc=0 locs_rc=0 srvs_rc=0
    local pmap_hc="" locs_hc="" srvs_hc=""

    ws_http_call GET "PortMap" "${session_hash}" "${pmap_f}" \
        --data-urlencode "version=6" >"${pmap_hc_f}" &
    pmap_pid=$!
    ws_http_call GET "Inventory/locations" "${session_hash}" \
        "${locs_f}" >"${locs_hc_f}" &
    locs_pid=$!
    ws_http_call GET "Inventory/servers" "${session_hash}" \
        "${srvs_f}" >"${srvs_hc_f}" &
    srvs_pid=$!

    wait "${pmap_pid}" || pmap_rc=$?
    wait "${locs_pid}" || locs_rc=$?
    wait "${srvs_pid}" || srvs_rc=$?

    if [[ -r "${pmap_hc_f}" ]]; then
        pmap_hc="$(<"${pmap_hc_f}")"
    fi
    if [[ -r "${locs_hc_f}" ]]; then
        locs_hc="$(<"${locs_hc_f}")"
    fi
    if [[ -r "${srvs_hc_f}" ]]; then
        srvs_hc="$(<"${srvs_hc_f}")"
    fi
    force_remove "${pmap_hc_f}" "${locs_hc_f}" "${srvs_hc_f}"

    ((pmap_rc == 0)) ||
        die "PortMap request failed" \
            "(curl exit ${pmap_rc}, HTTP ${pmap_hc:-000})."
    ((locs_rc == 0)) ||
        die "Inventory/locations failed" \
            "(curl exit ${locs_rc}, HTTP ${locs_hc:-000})."
    ((srvs_rc == 0)) ||
        die "Inventory/servers failed" \
            "(curl exit ${srvs_rc}, HTTP ${srvs_hc:-000})."

    _ws_check_api_json "${pmap_f}" "PortMap" "${login_cmd}"
    _ws_check_api_json "${locs_f}" "Inventory/locations" "${login_cmd}"
    _ws_check_api_json "${srvs_f}" "Inventory/servers" "${login_cmd}"
}

ws_fetch_inventory_dir() {
    local session_hash="${1:?missing session hash}"
    local inv_dir="${2:?missing inventory dir}"
    local login_cmd="${3:-gcm login}"
    create_directory "${inv_dir}"
    _ws_fetch_inventory "${session_hash}" \
        "${inv_dir}/portmap.json" \
        "${inv_dir}/locs.json" \
        "${inv_dir}/srvs.json" \
        "${login_cmd}"
}

ws_select_node() {
    local session_hash="${1:?missing session hash}"
    local location_filter="${2:-}"
    local require_p2p="${3:-0}"
    local is_prem="${4:-0}"
    local port_override="${5:-}"
    local out_file="${6:?missing out file}"
    local inv_dir="${7:-}"
    local login_cmd="${8:-gcm login}"

    local tmp_dir="" tmp_trap="" pmap_f="" locs_f="" srvs_f=""
    if [[ -n "${inv_dir}" ]]; then
        pmap_f="${inv_dir}/portmap.json"
        locs_f="${inv_dir}/locs.json"
        srvs_f="${inv_dir}/srvs.json"
        [[ -r "${pmap_f}" && -r "${locs_f}" && -r "${srvs_f}" ]] ||
            die "Pre-fetched inventory directory missing required JSON files."
    else
        gcm_mktemp_dir tmp_dir tmp_trap
        pmap_f="${tmp_dir}/portmap.json"
        locs_f="${tmp_dir}/locs.json"
        srvs_f="${tmp_dir}/srvs.json"
        _ws_fetch_inventory "${session_hash}" "${pmap_f}" "${locs_f}" \
            "${srvs_f}" "${login_cmd}"
    fi

    local sel_ip="" sel_port="" sel_pub="" sel_host="" sel_sv6="" node_json=""
    local jq_ok=0 sel_rc=0
    : >"${out_file}"
    if {
        IFS= read -r -d '' sel_host &&
            IFS= read -r -d '' sel_ip &&
            IFS= read -r -d '' sel_port &&
            IFS= read -r -d '' sel_pub &&
            IFS= read -r -d '' sel_sv6 &&
            IFS= read -r -d '' node_json
    } < <(
        jq -rj \
            --arg loc_f "${location_filter}" \
            --arg port_ovr "${port_override}" \
            --argjson is_prem "${is_prem}" \
            --argjson req_p2p "${require_p2p}" \
            --null-input \
            --slurpfile locs_a "${locs_f}" \
            --slurpfile pmap_a "${pmap_f}" \
            --slurpfile srvs_a "${srvs_f}" '
            ($pmap_a[0].data.portmap[] |
              select(.heading == "WireGuard")) as $wg |
            ($wg.use // "") as $use |
            (if $port_ovr != "" then ($port_ovr | tonumber? // $port_ovr)
             else ($wg.ports[0] | tonumber? // .) end) as $port |
            ($loc_f | ascii_downcase) as $lf |
            ($lf | length) as $lflen |
            (reduce (
              $locs_a[0].data.locations[] as $l |
              ($lf == "" or
                (($l.country_code // "") |
                  length == $lflen and ascii_downcase == $lf) or
                (($l.short_name // "") |
                  length == $lflen and ascii_downcase == $lf) or
                (($l.name // "") |
                  length == $lflen and ascii_downcase == $lf)
              ) as $loc_match |
              $l.datacenters[] |
              select(
                .id != null and
                (.status == 1) and
                ($req_p2p == 0 or (.p2p // 0) != 0) and
                ($is_prem == 1 or (.premium // 0) == 0) and
                ((.wg_pubkey // "") != "")
              ) |
              {
                id: .id,
                city: .city,
                wg_pubkey: .wg_pubkey,
                country_code: $l.country_code,
                dc_match: ($loc_match or
                  ((.nick // "") |
                    length == $lflen and ascii_downcase == $lf) or
                  ((.city // "") |
                    length == $lflen and ascii_downcase == $lf) or
                  ((.iata // "") |
                    length == $lflen and ascii_downcase == $lf))
              }
            ) as $d ({}; .[($d.id | tostring)] = $d)) as $dc_by_id |
            (reduce (
              $srvs_a[0].data.servers[] |
              select(
                .dc_id != null and
                ((.fd // 0) == 0) and
                ((.[$use] // "") != "")
              ) |
              ($dc_by_id[(.dc_id | tostring)] // null) as $d |
              select(
                $d != null and
                .dc_id == $d.id and
                ($d.dc_match or
                  ((.host // "") |
                    length == $lflen and ascii_downcase == $lf) or
                  ((.ip // "") |
                    length == $lflen and ascii_downcase == $lf) or
                  ((.[$use] // "") |
                    length == $lflen and ascii_downcase == $lf))
              ) |
              {
                k: [(.net_load // 100), -(.weight // 0), .host],
                s: .,
                d: $d
              }
            ) as $c (null;
              if . == null or $c.k < .k then $c else . end
            )) as $best |
            if $best == null then empty
            else
              {
                host: $best.s.host,
                endpoint_ip: $best.s[$use],
                port: $port,
                wg_pubkey: $best.d.wg_pubkey,
                srv_ipv6: (if ($best.s.ipv6 // 0) == 1 then 1 else 0 end),
                amneziawg_config_id: (
                  $srvs_a[0].data.amneziawg_config_id // ""
                ),
                country_code: $best.d.country_code,
                city: $best.d.city
              } |
              (.host // "" | tostring) + "\u0000" +
              (.endpoint_ip // "" | tostring) + "\u0000" +
              (.port // "" | tostring) + "\u0000" +
              (.wg_pubkey // "" | tostring) + "\u0000" +
              (.srv_ipv6 // 0 | tostring) + "\u0000" +
              tojson + "\u0000"
            end
        '
    ); then
        jq_ok=1
    fi
    wait "$!" || sel_rc=$?
    ((sel_rc == 0)) || return "${sel_rc}"

    if ((jq_ok == 0)) || [[ -z "${node_json}" ]]; then
        die "No eligible Windscribe WireGuard server matched filter;" \
            "check WS_LOCATION or WS_P2P_LOCATION."
    fi
    printf '%s\n' "${node_json}" >"${out_file}"
    [[ "${sel_host}" =~ ^[A-Za-z0-9._-]+$ ]] ||
        die "Invalid server host from API:" \
            "$(sanitize_log_value "${sel_host}")"
    is_valid_ipv4 "${sel_ip}" ||
        die "Invalid endpoint_ip from API:" \
            "$(sanitize_log_value "${sel_ip}")"
    is_valid_port "${sel_port}" ||
        die "Invalid port from API: $(sanitize_log_value "${sel_port}")"
    is_valid_b64_key "${sel_pub}" || die "Invalid wg_pubkey from API."
    [[ "${sel_sv6}" =~ ^[01]$ ]] ||
        die "Invalid srv_ipv6 from API: $(sanitize_log_value "${sel_sv6}")"
    if [[ -n "${tmp_dir}" ]]; then
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
    fi
}

_ws_is_valid_awg_h() {
    local val="${1-}"
    [[ "${val}" =~ ^[0-9]{1,10}(-[0-9]{1,10})?$ ]] || return 1
    local lo="${val%%-*}" hi="${val#*-}"
    ((10#${lo} <= 4294967295 && 10#${hi} <= 4294967295)) || return 1
    ((10#${lo} <= 10#${hi}))
}

_ws_awg_static_fallback_json() {
    local i1=""
    i1+="<b 0xc6000000010843290a47ba8ba2ed000044d0e3efd9326adb60561baa3bc"
    i1+="4b52471b2d459ddcc9a508dffddc97e4d40d811d3de7bc98cf06ea85902361ca"
    i1+="3ae66b2a99c7de96f0ace4ba4710658aefde6dec6837bc1a48f47bbd63c6e60f"
    i1+="f494d3e1bea5f13927922401c40b0f4570d26be6806b506a9ff5f75ca86fae5f"
    i1+="8175d4b6bfd418df9b922cdff8e60b06decfe66f2b07da61a47b5c8b32fa999d"
    i1+="8feac21c8878b6e15ee03b8388b2afd9ffd3b46753b0284907b10747e526eebf"
    i1+="287ff08735929c4c5e4784a5e2ad3dd8ac8200d0e99ad1219e54060ddc72813e"
    i1+="8a3e2291ac713c5f3251c5d748fd68782a2e8eb0c021e437a79aafb253efae3e"
    i1+="e72e1051b647c45b676d3b9e474d4f60c7bf7d328106cb94f67eaf2c991cd704"
    i1+="3371debbf2b4159b8f80f5da0e1b18f4da35fca0a88026b375f1082731d1cbbe"
    i1+="9ba3ae2bfefec250ee328ded7f8330d4cda38f74a7fe10b58ace936fc83cfcb3"
    i1+="e1ebed520f7559549a8f20568a248e16949611057a3dd9952bae9b7be518c2b5"
    i1+="b2568b8582c165c73a6e8f9b042ec9702704a94dd99893421310d43ffc9caf00"
    i1+="3ff5fc7bcd718f3fa99d663a8bbad6b595ec1d4cf3c0ed1668d0541c4e5b7e5d"
    i1+="ed40c6628eb64b29f514424d08d8522ddf7b856e9b820441907177a3dbd9b958"
    i1+="172173be8c45c8c7b1816fe4d24927f9b12778153fc118194786c6cf49bc5cf0"
    i1+="9177f73be27917a239592f9acd9a21150abbd1ca93b1e305dc64d9883429a032"
    i1+="c3179e0639592c248cbacec00c90bfb5d5eaf8920bf80c47085a490ead8d0af4"
    i1+="5f6754e8ae5692f86be02c480ca2a1e6156dccf1bcb5c911c05e3c3a946ca234"
    i1+="61669c57d287dcfa9dd187fc6a58394f0b2878c07e1d8cb6be41725d49c118e9"
    i1+="ddbe1ae6e5d1a04b36ad98a24f0378deea84febb60b22dc81d8377fb3f21069d"
    i1+="83e90b9eba2b6b0ea95acf5fd0482a00d064a9b73e0b3732fde45404e22349a5"
    i1+="14151381fc6095a8204234359c28765e360a57eb222418b11be704651e4da1b5"
    i1+="2b135d31ba63a7f06a0f7b8b6177f9bd02fb517877a1340e59d8dbe52ea8135b"
    i1+="c80b2aa1959539803a31720ac949c7bf0785c2e413e8b83dd4fd40d8a63fbd83"
    i1+="2ecb727d0c0df04ce10dac6a7d6d75e264aaf856e7485cc2c4e1749f169e5ad4"
    i1+="de6f89a2333e362910dd0d962e3bf59a353df5760fd15956fe32e40f863ea020"
    i1+="e9709aa9a9ebeffc885e64231dc6fc384bc6a9e7e5c64c0eaf39f9f14a136588"
    i1+="83ee8dd94737cb3a8c2f7020bfacb80f0122866635873e248e22b5a5abc84d50"
    i1+="7e1720d3fb5f827d75c1d39235a361a217eb0587d1639b0b31aef1fe91958220"
    i1+="fcf934c2517dea2f1afe51cd63ac31b5f9323a427c36a5442f8a89b7494f1592"
    i1+="666f62be0d8cf67fdf5ef38fafc55b7b4f569a105dfa9925f0a41913c6ee1306"
    i1+="4d4b83f9ee1c3231c402d68a624e2388e357144be99197dcafb92118d9a9ec6f"
    i1+="e832771e12448a146fb5b9620a4718070b368aab646b03cce41ec4d5d9a9c880"
    i1+="a9cff06aba991cc0845030abbac87c67255f0373eb38444a51d0958e57c7a330"
    i1+="42697465c84abe6791cb8f28e484c4cd04f10791ad911b0dcc217f66cb3aa5fc"
    i1+="dbb1e2be88139c4ac2652e469122408feba59ad04f66eb8ab8c80aaf10c2ec1f"
    i1+="80b5be111d3ccc832df2395a947e335e7908fda5dcdaa14a61f0fa7156c94b1c"
    i1+="96e5c191d850e341adc2e22c8f69fcfa5c3e403eadc933f18be3734bc345def4"
    i1+="f40ea3e12>"
    jq --null-input \
        --arg ver "${WS_AWG_VER}" \
        --arg i1 "${i1}" \
        '{
            awg_version: $ver,
            fetched_at: 0,
            params: [{
                id: "fallback",
                title: "Z - API Blocked",
                countries: [],
                jc: 0, jmin: 0, jmax: 0,
                s1: 29, s2: 87, s3: 0, s4: 0,
                h1: "97329410", h2: "907372093",
                h3: "1342305062", h4: "1802786097",
                i1: $i1, i2: "", i3: "", i4: "", i5: ""
            }]
        }'
}

_ws_fa_fail() {
    local errvar="$1"
    local msg="$2"
    if [[ -n "${errvar}" ]]; then
        printf -v "${errvar}" '%s' "${msg}"
    fi
    return 1
}

ws_fetch_awg_params() {
    local _fa_tok="${1:-}"
    local _fa_out="${2:?missing output file}"
    local _fa_errvar="${3:-}"
    if ! is_valid_ws_token "${_fa_tok}"; then
        _ws_fa_fail "${_fa_errvar}" "invalid session token"
        return 1
    fi
    local tmp_dir tmp_trap="" raw_f
    if ! gcm_mktemp_dir tmp_dir tmp_trap; then
        _ws_fa_fail "${_fa_errvar}" "failed to create temp directory"
        return 1
    fi
    raw_f="${tmp_dir}/awg_raw.json"
    local rc=0 hc=""
    hc="$(ws_http_call GET "UnblockParams/amneziawg" "${_fa_tok}" "${raw_f}" \
        --data-urlencode "amneziawg_version=${WS_AWG_VER}")" || rc=$?
    if ((rc != 0)); then
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
        _ws_fa_fail "${_fa_errvar}" "curl exit ${rc}, HTTP ${hc:-000}"
        return 1
    fi
    local ec
    ec="$(_ws_extract_err_field "${raw_f}" '.errorCode // 0' 'parse_err')"
    if [[ "${ec}" == "parse_err" ]]; then
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
        _ws_fa_fail "${_fa_errvar}" "invalid JSON (HTTP ${hc:-000})"
        return 1
    fi
    if [[ "${ec}" != "0" ]]; then
        local em
        em="$(_ws_extract_err_field "${raw_f}" \
            '.errorMessage // "error"' 'error')"
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
        _ws_fa_fail "${_fa_errvar}" "API error ${ec}: ${em}"
        return 1
    fi

    local now_s
    printf -v now_s '%(%s)T' -1
    local parsed_f="${tmp_dir}/parsed.json"
    if ! jq '
        def valid_ascii:
            . == "" or (
                (utf8bytelength <= 4096) and
                test("\\A[\u0020-\u007e]+\\z")
            );
        def check_fields:
            [
                "id", "title", "h1", "h2", "h3", "h4",
                "i1", "i2", "i3", "i4", "i5"
            ];
        reduce (
            (if (.data? | type == "object") and
                (.data.params? | type == "array")
             then .data.params else [] end)[] |
            select(
                (type == "object") and
                (.id | type == "string") and
                (.title | type == "string")
            ) |
            {
                id: .id,
                title: .title,
                countries: (if (.countries | type == "array")
                            then [.countries[] | tostring] else [] end),
                jc: ((.Jc // 0) | tonumber? // 0),
                jmin: ((.Jmin // 0) | tonumber? // 0),
                jmax: ((.Jmax // 0) | tonumber? // 0),
                s1: ((.S1 // 0) | tonumber? // 0),
                s2: ((.S2 // 0) | tonumber? // 0),
                s3: ((.S3 // 0) | tonumber? // 0),
                s4: ((.S4 // 0) | tonumber? // 0),
                h1: (.H1 // "" | tostring),
                h2: (.H2 // "" | tostring),
                h3: (.H3 // "" | tostring),
                h4: (.H4 // "" | tostring),
                i1: (.I1 // "" | tostring),
                i2: (.I2 // "" | tostring),
                i3: (.I3 // "" | tostring),
                i4: (.I4 // "" | tostring),
                i5: (.I5 // "" | tostring)
            }
        ) as $p (
            {params: [], warnings: []};
            ((check_fields |
                map(select(($p[.] | valid_ascii) | not)) | .[0]) //
                (if ($p.countries | all(valid_ascii)) then null
                 else "countries" end)) as $bad |
            if $bad == null then
                .params += [$p]
            elif ($bad == "id" or $bad == "title") then
                .warnings += [
                    "Dropping AWG preset" +
                    " (non-printable \($bad | ascii_upcase))."
                ]
            else
                .warnings += [
                    "Dropping AWG preset \u0027\($p.title)\u0027" +
                    " (non-printable \($bad | ascii_upcase))."
                ]
            end
        )
    ' "${raw_f}" >"${parsed_f}" 2>/dev/null; then
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
        _ws_fa_fail "${_fa_errvar}" "no valid AmneziaWG presets returned"
        return 1
    fi

    local count=0 warn_msg
    {
        IFS= read -r count || count=0
        while IFS= read -r warn_msg; do
            if [[ -n "${warn_msg}" ]]; then
                log_warn "${warn_msg}"
            fi
        done
    } < <(jq -r '(.params | length), .warnings[]' "${parsed_f}" 2>/dev/null ||
        true)

    if ! [[ "${count}" =~ ^[0-9]+$ ]] || ((count < 1)); then
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
        _ws_fa_fail "${_fa_errvar}" "no valid AmneziaWG presets returned"
        return 1
    fi

    if ! jq \
        --arg ver "${WS_AWG_VER}" \
        --argjson ts "${now_s}" \
        '{awg_version: $ver, fetched_at: $ts, params: .params}' \
        "${parsed_f}" >"${_fa_out}"; then
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
        _ws_fa_fail "${_fa_errvar}" "failed to write normalized presets"
        return 1
    fi

    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
    if [[ -n "${_fa_errvar}" ]]; then
        printf -v "${_fa_errvar}" '%s' ""
    fi
    return 0
}

_ws_awg_cache_valid() {
    local cache_file="${1:?missing cache file}"
    [[ -r "${cache_file}" ]] || return 1
    jq --exit-status \
        '(.params | type == "array") and ((.params | length) >= 1)' \
        "${cache_file}" >/dev/null 2>&1
}

_ws_awg_cache_is_fresh() {
    local cache_file="${1:?missing cache file}"
    _ws_awg_cache_valid "${cache_file}" || return 1
    local now_s fetched_at age
    printf -v now_s '%(%s)T' -1
    fetched_at="$(jq -r '.fetched_at // 0' "${cache_file}" 2>/dev/null ||
        printf '0')"
    [[ "${fetched_at}" =~ ^[0-9]+$ ]] && ((fetched_at > 0)) || return 1
    age=$((now_s - fetched_at))
    ((age >= 0 && age < 300))
}

ws_prefetch_awg_presets() {
    local sess_tok="${1:?missing session hash}"
    local state_dir="${2:?missing state dir}"
    local out_presets="${3:?missing out presets}"
    local out_meta="${4:?missing out meta}"
    local allow_reuse="${5:-1}"
    local cache_file="${state_dir}/awg_presets.json"
    local lock_file="${state_dir}/awg_presets.lock"

    # Strict leaf lock: never acquire another lock inside awg_presets.lock.
    with_flock "${lock_file}" _ws_awg_load_presets_locked \
        "${sess_tok}" "${cache_file}" "${out_presets}" "${out_meta}" \
        "${allow_reuse}"
}

ws_prefetch_tunnel_api() {
    local session_hash="${1:?missing session hash}"
    local inv_dir="${2:?missing inventory dir}"
    local wg_pubkey="${3:?missing wg pubkey}"
    local device_id="${4:?missing device id}"
    local init_out="${5:?missing init output file}"
    local state_dir="${6:-}"
    local awg_presets_out="${7:-}"
    local awg_meta_out="${8:-}"
    local extra_pid="${9:-}"
    local login_cmd="${10:-gcm login}"

    local inv_pid="" init_pid="" awg_pid=""
    local inv_rc=0 init_rc=0 awg_rc=0 extra_rc=0

    (
        gcm_init_traps
        ws_fetch_inventory_dir "${session_hash}" "${inv_dir}" "${login_cmd}"
    ) &
    inv_pid=$!

    (
        gcm_init_traps
        ws_wg_init "${session_hash}" "${wg_pubkey}" "${device_id}" 0 \
            "${init_out}" "${login_cmd}"
    ) &
    init_pid=$!

    if [[ -n "${state_dir}" && -n "${awg_presets_out}" &&
        -n "${awg_meta_out}" ]] &&
        ! _ws_awg_cache_is_fresh "${state_dir}/awg_presets.json"; then
        (
            gcm_init_traps
            ws_prefetch_awg_presets "${session_hash}" "${state_dir}" \
                "${awg_presets_out}" "${awg_meta_out}" 1
        ) &
        awg_pid=$!
    fi

    wait "${inv_pid}" || inv_rc=$?
    wait "${init_pid}" || init_rc=$?
    if [[ -n "${awg_pid}" ]]; then
        wait "${awg_pid}" || awg_rc=$?
    fi
    if [[ -n "${extra_pid}" ]]; then
        wait "${extra_pid}" || extra_rc=$?
    fi

    ((inv_rc == 0)) || return "${inv_rc}"
    ((init_rc == 0)) || return "${init_rc}"
    ((awg_rc == 0)) || return "${awg_rc}"
    ((extra_rc == 0)) || return "${extra_rc}"
}

_ws_awg_load_presets_locked() {
    local sess_tok="$1"
    local cache_file="$2"
    local out_presets="$3"
    local meta_out="$4"
    local allow_reuse="$5"
    local now_s fetch_err="" source="api"
    printf -v now_s '%(%s)T' -1

    if ((allow_reuse == 1)) && _ws_awg_cache_valid "${cache_file}"; then
        local fetched_at age
        fetched_at="$(jq -r '.fetched_at // 0' "${cache_file}" 2>/dev/null ||
            printf '0')"
        if [[ "${fetched_at}" =~ ^[0-9]+$ ]] && ((fetched_at > 0)); then
            age=$((now_s - fetched_at))
            if ((age >= 0 && age < 300)); then
                copy_file "${cache_file}" "${out_presets}"
                printf 'cache\n\n' >"${meta_out}"
                return 0
            fi
        fi
    fi

    local fresh_tmp="${out_presets}.fresh"
    if ws_fetch_awg_params "${sess_tok}" "${fresh_tmp}" fetch_err; then
        write_file_atomic "${cache_file}" "0600" <"${fresh_tmp}"
        mv --force -- "${fresh_tmp}" "${out_presets}"
        printf 'api\n\n' >"${meta_out}"
        return 0
    fi
    force_remove "${fresh_tmp}"
    fetch_err="${fetch_err//$'\n'/ }"

    if _ws_awg_cache_valid "${cache_file}"; then
        source="cache"
        log_warn "UnblockParams/amneziawg fetch failed (${fetch_err});" \
            "using cached presets."
        copy_file "${cache_file}" "${out_presets}"
        printf '%s\n%s\n' "${source}" "${fetch_err}" >"${meta_out}"
        return 0
    fi

    source="fallback"
    log_warn "UnblockParams/amneziawg fetch failed (${fetch_err}) and no" \
        "valid cache exists; using static 'Z - API Blocked' fallback."
    _ws_awg_static_fallback_json >"${out_presets}"
    printf '%s\n%s\n' "${source}" "${fetch_err}" >"${meta_out}"
    return 0
}

ws_resolve_awg_preset() {
    local sess_tok="${1:?missing session hash}"
    local state_dir="${2:?missing state dir}"
    local preset_sel="${3:-}"
    local config_id_hint="${4:-}"
    local out_json="${5:?missing out json}"
    local allow_reuse="${6:-1}"
    local pre_presets="${7:-}"
    local pre_meta="${8:-}"

    local tmp_dir tmp_trap="" presets_f meta_f
    gcm_mktemp_dir tmp_dir tmp_trap
    if [[ -n "${pre_presets}" && -r "${pre_presets}" &&
        -n "${pre_meta}" && -r "${pre_meta}" ]]; then
        presets_f="${pre_presets}"
        meta_f="${pre_meta}"
    else
        presets_f="${tmp_dir}/presets.json"
        meta_f="${tmp_dir}/meta.txt"
        ws_prefetch_awg_presets "${sess_tok}" "${state_dir}" \
            "${presets_f}" "${meta_f}" "${allow_reuse}"
    fi

    local source="" fetch_err=""
    {
        IFS= read -r source || true
        IFS= read -r fetch_err || true
    } <"${meta_f}"

    local use_sel=0
    if [[ -n "${preset_sel}" && "${source}" != "fallback" ]]; then
        use_sel=1
    elif [[ -n "${preset_sel}" && "${source}" == "fallback" ]]; then
        log_warn "Ignoring WS_AWG_PRESET='${preset_sel}' while using" \
            "static fallback."
    fi

    local fields_f="${tmp_dir}/fields.nul"
    jq -j \
        --arg use_sel "${use_sel}" \
        --arg sel "${preset_sel}" \
        --arg hint "${config_id_hint}" '
        (.params) as $ps |
        (if $use_sel == "1" then
            [$ps[] | select(.id == $sel)][0] //
            [$ps[] | select(.title == $sel)][0] //
            [$ps[] | select((.title | ascii_downcase) ==
                ($sel | ascii_downcase))][0] //
            empty
         else
            (if $hint != "" then [$ps[] | select(.id == $hint)][0]
             else null end)
            // $ps[0] // empty
         end) |
        [
            (.id // ""),
            (.title // ""),
            (.jc // 0),
            (.jmin // 0),
            (.jmax // 0),
            (.s1 // 0),
            (.s2 // 0),
            (.s3 // 0),
            (.s4 // 0),
            (.h1 // ""),
            (.h2 // ""),
            (.h3 // ""),
            (.h4 // ""),
            (.i1 // ""),
            (.i2 // ""),
            (.i3 // ""),
            (.i4 // ""),
            (.i5 // "")
        ] | map(
            tostring |
            if contains("\u0000") then
                error("NUL byte in AWG field")
            else . end
        ) | .[] | . + "\u0000"
    ' "${presets_f}" >"${fields_f}" ||
        die "Failed to parse AmneziaWG preset data."
    if [[ ! -s "${fields_f}" ]]; then
        if ((use_sel == 1)); then
            local avail
            avail="$(jq -r '.params | map("\(.id): \(.title)") | join(", ")' \
                "${presets_f}")"
            die "Unknown WS_AWG_PRESET '${preset_sel}'. Available: ${avail}"
        fi
        die "No AmneziaWG preset available."
    fi

    local -a ovr_keys=()
    local jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4 i1 i2 i3 i4 i5 pid ptitle
    {
        IFS= read -r -d '' pid &&
            IFS= read -r -d '' ptitle &&
            IFS= read -r -d '' jc &&
            IFS= read -r -d '' jmin &&
            IFS= read -r -d '' jmax &&
            IFS= read -r -d '' s1 &&
            IFS= read -r -d '' s2 &&
            IFS= read -r -d '' s3 &&
            IFS= read -r -d '' s4 &&
            IFS= read -r -d '' h1 &&
            IFS= read -r -d '' h2 &&
            IFS= read -r -d '' h3 &&
            IFS= read -r -d '' h4 &&
            IFS= read -r -d '' i1 &&
            IFS= read -r -d '' i2 &&
            IFS= read -r -d '' i3 &&
            IFS= read -r -d '' i4 &&
            IFS= read -r -d '' i5
    } <"${fields_f}" || die "Failed to read AmneziaWG preset fields."

    if [[ -n "${WS_AWG_JC:-}" ]]; then
        jc="${WS_AWG_JC}"
        ovr_keys+=("WS_AWG_JC")
    fi
    if [[ -n "${WS_AWG_JMIN:-}" ]]; then
        jmin="${WS_AWG_JMIN}"
        ovr_keys+=("WS_AWG_JMIN")
    fi
    if [[ -n "${WS_AWG_JMAX:-}" ]]; then
        jmax="${WS_AWG_JMAX}"
        ovr_keys+=("WS_AWG_JMAX")
    fi
    local _idx _ok
    for _idx in 1 2 3 4 5; do
        _ok="WS_AWG_I${_idx}"
        if [[ -n "${!_ok:-}" ]]; then
            printf -v "i${_idx}" '%s' "${!_ok}"
            ovr_keys+=("${_ok}")
        fi
    done

    [[ "${jc}" =~ ^[0-9]+$ ]] && ((10#${jc} >= 0 && 10#${jc} <= 128)) ||
        die "Invalid merged AWG Jc '${jc}' (expected 0..128)."
    [[ "${jmin}" =~ ^[0-9]+$ ]] && ((10#${jmin} >= 0 && 10#${jmin} <= 1280)) ||
        die "Invalid merged AWG Jmin '${jmin}' (expected 0..1280)."
    [[ "${jmax}" =~ ^[0-9]+$ ]] && ((10#${jmax} >= 0 && 10#${jmax} <= 1280)) ||
        die "Invalid merged AWG Jmax '${jmax}' (expected 0..1280)."
    ((10#${jmin} <= 10#${jmax})) ||
        die "Invalid merged AWG Jmin/Jmax (${jmin} > ${jmax})."
    local _sk _sv
    for _sk in s1 s2 s3 s4; do
        _sv="${!_sk}"
        [[ "${_sv}" =~ ^[0-9]+$ ]] && ((10#${_sv} >= 0 && 10#${_sv} <= 1132)) ||
            die "Invalid AWG ${_sk^^} '${_sv}' (expected 0..1132)."
    done
    for _sk in h1 h2 h3 h4; do
        _sv="${!_sk}"
        if [[ -n "${_sv}" ]] && ! _ws_is_valid_awg_h "${_sv}"; then
            die "Invalid AWG ${_sk^^} '${_sv}' (expected uint32 or range)."
        fi
    done
    for _sk in i1 i2 i3 i4 i5; do
        _sv="${!_sk}"
        if [[ -n "${_sv}" ]] &&
            ! is_printable_single_line_ascii "${_sv}" 4096; then
            die "Invalid AWG ${_sk^^} (must be printable single-line ASCII)."
        fi
    done
    if ((10#${jc} == 0 && 10#${jmin} == 0 && 10#${jmax} == 0 && \
        10#${s1} == 0 && 10#${s2} == 0 && 10#${s3} == 0 && 10#${s4} == 0)) &&
            [[ -z "${h1}${h2}${h3}${h4}${i1}${i2}${i3}${i4}${i5}" ]]; then
        die "Merged AmneziaWG preset has no active obfuscation parameters."
    fi

    local cfg_hash
    cfg_hash="$(config_awg_fingerprint)"
    jq --null-input \
        --arg id "${pid}" \
        --arg title "${ptitle}" \
        --arg source "${source}" \
        --arg fetch_error "${fetch_err}" \
        --arg ver "${WS_AWG_VER}" \
        --argjson jc "$((10#${jc}))" \
        --argjson jmin "$((10#${jmin}))" \
        --argjson jmax "$((10#${jmax}))" \
        --argjson s1 "$((10#${s1}))" \
        --argjson s2 "$((10#${s2}))" \
        --argjson s3 "$((10#${s3}))" \
        --argjson s4 "$((10#${s4}))" \
        --arg h1 "${h1}" --arg h2 "${h2}" --arg h3 "${h3}" --arg h4 "${h4}" \
        --arg i1 "${i1}" --arg i2 "${i2}" --arg i3 "${i3}" --arg i4 "${i4}" \
        --arg i5 "${i5}" \
        --arg config_hash "${cfg_hash}" \
        '{
            id: $id, title: $title, source: $source,
            fetch_error: $fetch_error, awg_version: $ver,
            jc: $jc, jmin: $jmin, jmax: $jmax,
            s1: $s1, s2: $s2, s3: $s3, s4: $s4,
            h1: $h1, h2: $h2, h3: $h3, h4: $h4,
            i1: $i1, i2: $i2, i3: $i3, i4: $i4, i5: $i5,
            overrides: $ARGS.positional, config_hash: $config_hash
        }' --args "${ovr_keys[@]}" >"${out_json}"
    set_permissions 0600 "${out_json}"
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
}

ws_list_awg_presets() {
    local cfg_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would query Windscribe UnblockParams/amneziawg"
        return 0
    fi

    if [[ -r "${cfg_dir}/auth.env" ]]; then
        config_load_auth "${cfg_dir}"
    elif [[ -r "${cfg_dir}/p2p/auth.env" ]]; then
        config_load_auth "${cfg_dir}/p2p"
    else
        die "Not logged in; run 'gcm login' or 'gcm p2p login'."
    fi
    [[ -n "${SESSION_AUTH_HASH}" ]] ||
        die "Not logged in; run 'gcm login' or 'gcm p2p login'."

    local tmp_dir tmp_trap="" presets_f fetch_err=""
    gcm_mktemp_dir tmp_dir tmp_trap
    presets_f="${tmp_dir}/presets.json"
    if ! ws_fetch_awg_params "${SESSION_AUTH_HASH}" "${presets_f}" \
        fetch_err; then
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
        die "Failed to fetch AmneziaWG presets (${fetch_err})."
    fi
    with_flock "${state_dir}/awg_presets.lock" \
        write_file_atomic "${state_dir}/awg_presets.json" "0600" \
        <"${presets_f}"

    jq -r '
        .params[] |
        [
            (.id // "" | tostring),
            (.title // "" | tostring),
            (if (.countries | type == "array") and ((.countries | length) > 0)
             then (
                 [.countries[] | tostring | select(. != "")] |
                 if length > 0 then join(",") else "-" end
             )
             else "-" end),
            (.jc | tostring),
            "\(.s1)/\(.s2)/\(.s3)/\(.s4)",
            ([.i1, .i2, .i3, .i4, .i5] | map(select(. != "")) | length |
             tostring)
        ] | @tsv
    ' "${presets_f}" | strip_ansi | awk -F '\t' '
        BEGIN {
            fmt = "%-10s %-26s %-14s %-4s %-15s %s\n"
            printf fmt, "ID", "TITLE", "COUNTRIES", "JC", "S1/S2/S3/S4", "I_CNT"
        }
        { printf fmt, $1, $2, $3, $4, $5, $6 }
    '

    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
        local eff_f="${tmp_dir}/effective.json"
        ws_resolve_awg_preset "${SESSION_AUTH_HASH}" "${state_dir}" \
            "${WS_AWG_PRESET:-}" "" "${eff_f}" 1
        jq -r '
            "Effective: title=\(.title // "")" +
            " id=\(.id // "")" +
            " source=\(.source // "")" +
            " jc=\(.jc) jmin=\(.jmin) jmax=\(.jmax)" +
            " s=\(.s1)/\(.s2)/\(.s3)/\(.s4)" +
            " overrides=\(if (.overrides | type == "array") and
                ((.overrides | length) > 0)
                then ([.overrides[] | tostring] | join(","))
                else "none" end)"
        ' "${eff_f}" | strip_ansi
    fi
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
}

ws_myip() {
    local tmp_dir tmp_trap=""
    gcm_mktemp_dir tmp_dir tmp_trap
    local body="${tmp_dir}/myip.json"
    local rc=0 hc=""
    hc="$(ws_http_call GET "MyIp" "0" "${body}" "$@")" || rc=$?
    ((rc == 0)) || die "MyIp request failed (curl exit ${rc}, HTTP ${hc:-000})."
    local ip
    ip="$(jq -r '.data.user_ip // empty' "${body}")"
    is_valid_ipv4 "${ip}" ||
        die "Failed to obtain valid public IP from Windscribe MyIp."
    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
    printf '%s\n' "${ip}"
}

ws_list_locations() {
    local cfg_dir="${1:?missing config dir}"
    local req_p2p="${2:-0}"
    local loc_filter="${3:-}"

    local login_cmd=""
    if [[ -r "${cfg_dir}/auth.env" ]]; then
        config_load_auth "${cfg_dir}"
        login_cmd="$(_ws_login_cmd_for_dir "${cfg_dir}")"
    elif [[ -r "${cfg_dir}/p2p/auth.env" ]]; then
        config_load_auth "${cfg_dir}/p2p"
        login_cmd="gcm p2p login"
    else
        die "Not logged in; run 'gcm login' or 'gcm p2p login'."
    fi
    [[ -n "${SESSION_AUTH_HASH}" ]] ||
        die "Not logged in; run 'gcm login' or 'gcm p2p login'."

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would query Windscribe Inventory/locations"
        return 0
    fi

    local tmp_dir tmp_trap="" pmap_f locs_f srvs_f
    gcm_mktemp_dir tmp_dir tmp_trap
    pmap_f="${tmp_dir}/portmap.json"
    locs_f="${tmp_dir}/locations.json"
    srvs_f="${tmp_dir}/servers.json"
    _ws_fetch_inventory "${SESSION_AUTH_HASH}" "${pmap_f}" "${locs_f}" \
        "${srvs_f}" "${login_cmd}"

    jq -r \
        --arg loc_f "${loc_filter}" \
        --argjson is_prem "${WS_IS_PREMIUM:-0}" \
        --argjson req_p2p "${req_p2p}" \
        --null-input \
        --slurpfile locs_a "${locs_f}" \
        --slurpfile pmap_a "${pmap_f}" \
        --slurpfile srvs_a "${srvs_f}" '
        def clean_field:
            if . == null then "-"
            else (tostring | if . == "" then "-" else . end) end;
        ($pmap_a[0].data.portmap[] | select(.heading == "WireGuard")) as $wg |
        ($wg.use // "") as $use |
        ($loc_f | ascii_downcase) as $lf |
        ($lf | length) as $lflen |
        (reduce (
          $locs_a[0].data.locations[] as $l |
          ($lf == "" or
            (($l.country_code // "") |
              length == $lflen and ascii_downcase == $lf) or
            (($l.short_name // "") |
              length == $lflen and ascii_downcase == $lf) or
            (($l.name // "") |
              length == $lflen and ascii_downcase == $lf)
          ) as $loc_match |
          $l.datacenters[] |
          select(
            .id != null and
            (.status == 1) and
            ($req_p2p == 0 or (.p2p // 0) != 0) and
            ($is_prem == 1 or (.premium // 0) == 0) and
            ((.wg_pubkey // "") != "")
          ) |
          {
            id: .id,
            cc: $l.country_code,
            city: .city,
            nick: .nick,
            p2p: (if (.p2p // 0) != 0 then "yes" else "no" end),
            dc_match: ($loc_match or
              ((.nick // "") |
                length == $lflen and ascii_downcase == $lf) or
              ((.city // "") |
                length == $lflen and ascii_downcase == $lf) or
              ((.iata // "") |
                length == $lflen and ascii_downcase == $lf))
          }
        ) as $d ({}; .[($d.id | tostring)] = $d)) as $dc_by_id |
        [
          $srvs_a[0].data.servers[] |
          select(
            .dc_id != null and
            ((.fd // 0) == 0) and
            ((.[$use] // "") != "")
          ) |
          ($dc_by_id[(.dc_id | tostring)] // null) as $d |
          select(
            $d != null and
            .dc_id == $d.id and
            ($d.dc_match or
              ((.host // "") |
                length == $lflen and ascii_downcase == $lf) or
              ((.ip // "") |
                length == $lflen and ascii_downcase == $lf) or
              ((.[$use] // "") |
                length == $lflen and ascii_downcase == $lf))
          ) |
          {
            cc: ($d.cc | clean_field),
            city: ($d.city | clean_field),
            nick: ($d.nick | clean_field),
            host: (.host | clean_field),
            ping_ip: (.ip | clean_field),
            wg_ip: (.[$use] | clean_field),
            load: (((.net_load // 100) | tonumber?) // 100),
            p2p: $d.p2p
          }
        ]
        | sort_by(.cc, .city, .nick, .load, .host)
        | .[]
        | [.cc, .city, .nick, .host, .ping_ip, .wg_ip, .load, .p2p]
        | @tsv
    ' | strip_ansi --utf8 | awk -F '\t' '
        BEGIN {
            fmt = "%-4s %-16s %-16s %-28s %-16s %-16s %-5s %s\n"
            printf fmt, "CC", "CITY", "NICK", "HOST", "PING_IP",
                "WG_IP", "LOAD", "P2P"
        }
        {
            for (i = 1; i <= 8; i++) {
                if ($i == "") {
                    $i = "-"
                }
            }
            printf fmt, $1, $2, $3, $4, $5, $6, $7, $8
        }
    '

    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
}

_ws_run_with_locks() {
    if (($# == 0)); then
        return 0
    fi
    if [[ "$1" == "--" ]]; then
        shift
        "$@"
        return $?
    fi
    local lock_file="$1"
    shift
    with_flock "${lock_file}" _ws_run_with_locks "$@"
}

_ws_login_commit() {
    local config_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local stage_dir="${3:?missing stage dir}"
    commit_wg_keypair "${config_dir}/wg_inet.key" \
        "${config_dir}/wg_inet.pub" "${stage_dir}" "0644"
    write_file_atomic "${config_dir}/wg_inet.psk" "0600" \
        <"${stage_dir}/wg_inet.psk"
    write_file_atomic "${config_dir}/auth.env" "0600" \
        <"${stage_dir}/auth.env"
    create_directory "${state_dir}"
}

ws_login_interactive() {
    local config_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local username="${3:-}"
    local force_init="${4:-0}"
    shift 4 2>/dev/null || shift $#
    local -a commit_locks=("$@")
    local login_cmd
    login_cmd="$(_ws_login_cmd_for_dir "${config_dir}")"

    if [[ -z "${username}" ]]; then
        _ws_tty_prompt "Windscribe username: " 0 username
    fi
    [[ -n "${username}" ]] || die "Username cannot be empty."
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would authenticate '${username}' into" \
            "${config_dir}."
        return 0
    fi
    local password=""
    _ws_tty_prompt "Windscribe password: " 1 password
    [[ -n "${password}" ]] || die "Password cannot be empty."

    local tmp_dir tmp_trap=""
    gcm_mktemp_dir tmp_dir tmp_trap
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
        ec="$(_ws_extract_err_field "${auth_f}" '.errorCode // 0' 'parse_err')"
        [[ "${ec}" != "parse_err" ]] ||
            die "AuthToken/login returned non-JSON HTTP ${hc:-000}."
        if [[ "${ec}" == "502" ]]; then
            die "Windscribe rejected username (502); verify your username."
        elif [[ "${ec}" == "707" ]]; then
            die "Windscribe rate limit reached (707); retry later."
        elif [[ "${ec}" != "0" ]]; then
            local msg
            msg="$(_ws_extract_err_field "${auth_f}" \
                '.errorMessage // "unknown error"' 'unknown error')"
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
        ec="$(_ws_extract_err_field "${sess_f}" '.errorCode // 0' 'parse_err')"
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
            msg="$(_ws_extract_err_field "${sess_f}" \
                '.errorMessage // "account disabled"' 'account disabled')"
            die "Windscribe login blocked (${ec}): ${msg}"
        elif [[ "${ec}" == "707" ]]; then
            die "Windscribe rate limit reached (707); retry later."
        elif [[ "${ec}" == "708" ]]; then
            tries_708=$((tries_708 + 1))
            if ((tries_708 < 2)); then
                log_warn "Security token expired (708); refreshing token."
                continue
            fi
            die "Security token expired (708); re-run '${login_cmd}'."
        fi
        local msg
        msg="$(_ws_extract_err_field "${sess_f}" \
            '.errorMessage // "login failed"' 'login failed')"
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

    local stage_dir="${tmp_dir}/stage"
    local pub="" psk=""
    stage_wg_keypair "${config_dir}/wg_inet.key" \
        "${config_dir}/wg_inet.pub" "${stage_dir}" "0644" pub

    ws_wg_init "${SESSION_AUTH_HASH}" "${pub}" "${DEVICE_ID_INET}" \
        "${force_init}" "${tmp_dir}/wg_init.json" "${login_cmd}"
    psk="$(jq -r '.data.config.PresharedKey' "${tmp_dir}/wg_init.json")"
    is_valid_b64_key "${psk}" ||
        die "Invalid PresharedKey from WgConfigs/init."
    write_file_atomic "${stage_dir}/wg_inet.psk" "0600" "${psk}"$'\n'
    config_write_auth_env "${stage_dir}"

    _ws_run_with_locks "${commit_locks[@]}" -- \
        _ws_login_commit "${config_dir}" "${state_dir}" "${stage_dir}"

    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"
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
            local tmp_dir tmp_trap="" body rc=0 hc=""
            gcm_mktemp_dir tmp_dir tmp_trap
            body="${tmp_dir}/logout.json"
            hc="$(ws_http_call DELETE "Session" "${SESSION_AUTH_HASH}" \
                "${body}")" || rc=$?
            if ((rc != 0)); then
                log_warn "DELETE Session failed (curl exit ${rc}," \
                    "HTTP ${hc:-000}); clearing local auth anyway."
            elif [[ "${hc:-}" != "200" ]]; then
                local ec em
                ec="$(_ws_extract_err_field "${body}" \
                    '.errorCode // "unknown"' 'unknown')"
                em="$(_ws_extract_err_field "${body}" \
                    '.errorMessage // ""' '')"
                log_warn "DELETE Session returned HTTP ${hc:-000}" \
                    "(errorCode=${ec}${em:+, ${em}}); clearing local auth."
            else
                local ec
                ec="$(_ws_extract_err_field "${body}" \
                    '.errorCode // 0' 'parse_err')"
                if [[ "${ec}" != "0" ]]; then
                    local em
                    em="$(_ws_extract_err_field "${body}" \
                        '.errorMessage // ""' '')"
                    log_warn "DELETE Session rejected (errorCode=${ec}" \
                        "${em:+, ${em}}); clearing local auth anyway."
                fi
            fi
            force_remove "${tmp_dir}"
            gcm_disarm_trap "${tmp_trap}"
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
            "${config_dir}/wg_inet.pub"
    fi
    log_info "Windscribe session cleared from ${config_dir}."
}

ws_cmd_login() {
    local usage="${1:?missing usage}"
    local force_desc="${2:?missing force-init description}"
    local cfg_dir="${3:?missing config dir}"
    local state_dir="${4:?missing state dir}"
    local lock_state_dir="${5:?missing lock state dir}"
    local prep_mode="${6:-config}"
    shift 6

    local force_init=0 username=""
    cli_reset
    cli_set_help "${usage}"
    cli_define_flag "force_init" "-f|--force-init" "${force_desc}" 0
    cli_define_option "username" "-u|--username" \
        "Windscribe account username" 0 ""
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq openssl base64 wg
    if [[ "${prep_mode}" == "config" ]]; then
        config_load "${cfg_dir}"
    elif [[ "${prep_mode}" == "private_dirs" ]] &&
        ((${GCM_DRY_RUN:-0} == 0)); then
        create_directory "${cfg_dir}" "${state_dir}"
        set_permissions 0700 "${cfg_dir}" "${state_dir}"
    fi
    local rec_lock="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
    ws_login_interactive "${cfg_dir}" "${state_dir}" "${username}" \
        "${force_init}" "${rec_lock}" "${lock_state_dir}/state.lock"
}

ws_cmd_logout() {
    local usage="${1:?missing usage}"
    local purge_desc="${2:?missing purge-keys description}"
    local cfg_dir="${3:?missing config dir}"
    local lock_state_dir="${4:?missing lock state dir}"
    shift 4

    local purge_keys=0
    cli_reset
    cli_set_help "${usage}"
    cli_define_flag "purge_keys" "-p|--purge-keys" "${purge_desc}" 0
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq
    local rec_lock="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
    with_flock "${rec_lock}" \
        with_flock "${lock_state_dir}/state.lock" \
        ws_logout_session "${cfg_dir}" "${purge_keys}"
}
