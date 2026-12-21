# shellcheck shell=bash
# Control-plane enrollment, endpoint updates, and SSE peer sync client.

[[ -n "${_GCM_P2P_CONTROL_LOADED:-}" ]] && return 0
readonly _GCM_P2P_CONTROL_LOADED=1

_p2p_read_secret_file() {
    local _pr_path="${1:?missing secret file path}"
    local _pr_out="${2:?missing outvar}"
    [[ -r "${_pr_path}" ]] ||
        die "Cannot read secret file '${_pr_path}'; check path/permissions."
    local _pr_val
    _pr_val="$(<"${_pr_path}")"
    while [[ "${_pr_val}" == *$'\r' || "${_pr_val}" == *$'\n' ]]; do
        _pr_val="${_pr_val%?}"
    done
    [[ -n "${_pr_val}" ]] ||
        die "Secret file '${_pr_path}' is empty; populate it and retry."
    printf -v "${_pr_out}" '%s' "${_pr_val}"
}

_p2p_is_valid_unicast_ipv4() {
    local ip_str="${1:-}"
    local ip_int
    ipv4_to_int "${ip_str}" ip_int || return 1
    local first=$(((ip_int >> 24) & 255))
    if ((first == 0 || first == 127 || first >= 224)); then
        return 1
    fi
    if (((ip_int & 0xFFFF0000) == 0xA9FE0000)); then
        return 1
    fi
    return 0
}

_p2p_ip_in_subnet() {
    local ip_str="${1:?missing ip}"
    local cidr="${2:?missing cidr}"
    local net_str="${cidr%/*}"
    local prefix="${cidr#*/}"
    [[ "${cidr}" == */* && "${prefix}" =~ ^[0-9]+$ ]] || return 1
    ((10#${prefix} >= 0 && 10#${prefix} <= 32)) || return 1
    local ip_int net_int
    ipv4_to_int "${ip_str}" ip_int || return 1
    ipv4_to_int "${net_str}" net_int || return 1
    local host_mask
    ipv4_host_mask "${prefix}" host_mask
    local mask=$(((~host_mask) & 0xFFFFFFFF))
    (((ip_int & mask) == (net_int & mask)))
}

_p2p_is_valid_device_id() {
    is_valid_hostname_label "${1:-}"
}

_p2p_write_env() {
    local cfg_dir="${1:?missing config dir}"
    local content
    printf -v content '%s\n%s\n%s\n' \
        "CONTROL_URL=${CONTROL_URL}" \
        "P2P_ASSIGNED_IP=${P2P_ASSIGNED_IP}" \
        "P2P_DEVICE_ID=${P2P_DEVICE_ID}"
    write_file_atomic "${cfg_dir}/p2p.env" "0640" "${content}"
}

_p2p_parse_http_code() {
    local _ph_file="${1:?missing header file}"
    local _ph_out="${2:?missing outvar}"
    local _ph_code=0 _ph_line=""
    if [[ -r "${_ph_file}" ]]; then
        while IFS= read -r _ph_line || [[ -n "${_ph_line}" ]]; do
            _ph_line="${_ph_line%$'\r'}"
            if [[ "${_ph_line}" == HTTP/* ]]; then
                local _ph_proto _ph_rest
                IFS=' ' read -r _ph_proto _ph_rest <<<"${_ph_line}"
                _ph_rest="${_ph_rest%% *}"
                if [[ "${_ph_rest}" =~ ^[0-9]+$ ]]; then
                    _ph_code=$((10#${_ph_rest}))
                else
                    _ph_code=0
                fi
            fi
        done <"${_ph_file}"
    fi
    printf -v "${_ph_out}" '%s' "${_ph_code}"
}

_p2p_parse_req_id() {
    local _pq_file="${1:?missing header file}"
    local _pq_fb="${2:-}"
    local _pq_out="${3:?missing outvar}"
    local _pq_rid="" _pq_line=""
    if [[ -r "${_pq_file}" ]]; then
        while IFS= read -r _pq_line || [[ -n "${_pq_line}" ]]; do
            _pq_line="${_pq_line%$'\r'}"
            if [[ "${_pq_line,,}" == x-request-id:* ]]; then
                local _pq_val="${_pq_line#*:}"
                _pq_val="${_pq_val#"${_pq_val%%[![:space:]]*}"}"
                _pq_val="${_pq_val//[^A-Za-z0-9._-]/}"
                _pq_rid="${_pq_val:0:64}"
            fi
        done <"${_pq_file}"
    fi
    printf -v "${_pq_out}" '%s' "${_pq_rid:-${_pq_fb}}"
}

_p2p_ephemeral_range() {
    local _er_lo=32768 _er_hi=60999
    if [[ -r /proc/sys/net/ipv4/ip_local_port_range ]]; then
        local _er_a="" _er_b=""
        local IFS=$' \t'
        read -r _er_a _er_b </proc/sys/net/ipv4/ip_local_port_range || true
        if [[ "${_er_a}" =~ ^[0-9]+$ && "${_er_b}" =~ ^[0-9]+$ ]] &&
            ((10#${_er_a} <= 10#${_er_b})); then
            _er_lo=$((10#${_er_a}))
            _er_hi=$((10#${_er_b}))
        fi
    fi
    printf '%d %d\n' "${_er_lo}" "${_er_hi}"
}

_p2p_port_reserved_kernel() {
    local _pr_port="$1"
    [[ -r /proc/sys/net/ipv4/ip_local_reserved_ports ]] || return 1
    local _pr_raw=""
    IFS= read -r _pr_raw </proc/sys/net/ipv4/ip_local_reserved_ports || true
    [[ -n "${_pr_raw}" ]] || return 1
    local -a _pr_toks=()
    local IFS=','
    read -r -a _pr_toks <<<"${_pr_raw}"
    local _pr_t
    for _pr_t in "${_pr_toks[@]}"; do
        _trim_ws "${_pr_t}" _pr_t
        [[ -n "${_pr_t}" ]] || continue
        if [[ "${_pr_t}" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            if ((_pr_port >= 10#${BASH_REMATCH[1]} && \
                _pr_port <= 10#${BASH_REMATCH[2]})); then
                return 0
            fi
        elif [[ "${_pr_t}" =~ ^[0-9]+$ ]] &&
            ((_pr_port == 10#${_pr_t})); then
            return 0
        fi
    done
    return 1
}

_p2p_port_in_use() {
    local _pu_port=$((10#${1:?missing port}))
    _p2p_port_reserved_kernel "${_pu_port}" && return 0
    if command -v ss >/dev/null 2>&1; then
        local _pu_out
        _pu_out="$(ss -Huln 2>/dev/null || true)"
        if printf '%s\n' "${_pu_out}" |
            awk -v p="${_pu_port}" '
                {
                    n = split($4, a, ":")
                    if (a[n] == p) { found = 1; exit }
                }
                END { exit(found ? 0 : 1) }
            '; then
            return 0
        fi
        return 1
    fi
    local _pu_hex
    printf -v _pu_hex '%04X' "${_pu_port}"
    local _pu_f
    for _pu_f in /proc/net/udp /proc/net/udp6; do
        [[ -r "${_pu_f}" ]] || continue
        if awk -v hp=":${_pu_hex}" '
            NR > 1 {
                if (substr($2, length($2) - 4) == hp) { found = 1; exit }
            }
            END { exit(found ? 0 : 1) }
        ' "${_pu_f}"; then
            return 0
        fi
    done
    return 1
}

p2p_pick_random_port() {
    local _pk_excl="${1:-0}"
    [[ "${_pk_excl}" =~ ^[0-9]+$ ]] || _pk_excl=0
    local _pk_lo=32768 _pk_hi=60999
    local IFS=' '
    read -r _pk_lo _pk_hi < <(_p2p_ephemeral_range)

    # Avoid colliding with kernel ephemeral ports (ip_local_port_range) and
    # privileged ports (<1024): sample [10000, lo-1] and [hi+1, 65535],
    # falling back to [1024, lo-1] if fewer than 1000 ports remain.
    local _pk_len_low=$((_pk_lo - 10000))
    local _pk_len_high=$((65535 - _pk_hi))
    ((_pk_len_low < 0)) && _pk_len_low=0
    ((_pk_len_high < 0)) && _pk_len_high=0
    local _pk_base_low=10000
    if ((_pk_len_low + _pk_len_high < 1000)); then
        _pk_base_low=1024
        _pk_len_low=$((_pk_lo - 1024))
        ((_pk_len_low < 0)) && _pk_len_low=0
    fi
    local _pk_total=$((_pk_len_low + _pk_len_high))
    ((_pk_total > 0)) || die "No unreserved UDP port range available."

    local _pk_try _pk_hex _pk_off _pk_port
    for ((_pk_try = 0; _pk_try < 64; _pk_try++)); do
        _pk_hex="$(openssl rand -hex 2)" ||
            die "Failed to draw random bytes via openssl."
        _pk_off=$((16#${_pk_hex} % _pk_total))
        if ((_pk_off < _pk_len_low)); then
            _pk_port=$((_pk_base_low + _pk_off))
        else
            _pk_port=$((_pk_hi + 1 + (_pk_off - _pk_len_low)))
        fi
        ((_pk_port == 10#${_pk_excl})) && continue
        _p2p_port_in_use "${_pk_port}" && continue
        printf '%d\n' "${_pk_port}"
        return 0
    done
    die "Unable to pick an unused random UDP port after 64 attempts."
}

p2p_ensure_direct_port() {
    local _ed_state_dir="${1:?missing state dir}"
    local _ed_path="${_ed_state_dir}/p2p_port"
    if [[ -r "${_ed_path}" ]]; then
        local _ed_val=""
        IFS= read -r _ed_val <"${_ed_path}" || true
        _ed_val="${_ed_val//[$'\r\n\t ']/}"
        if is_valid_port "${_ed_val}" && ((10#${_ed_val} >= 1024)); then
            printf '%d\n' "$((10#${_ed_val}))"
            return 0
        fi
    fi
    local _ed_new
    _ed_new="$(p2p_pick_random_port 0)"
    write_file_atomic "${_ed_path}" "0600" "${_ed_new}"$'\n'
    log_info "Selected random direct-WAN P2P UDP port ${_ed_new}" \
        "(saved to ${_ed_path})." >&2
    printf '%d\n' "${_ed_new}"
}

_p2p_curl_common_args() {
    local -n _out_args="$1"
    local _p2p_url="${2:-}"
    _out_args=()
    if [[ -n "${_p2p_url}" ]]; then
        curl_tls_args "${_p2p_url}" _out_args
    fi
    if ((${GCM_CURL_FORCE_IPV4:-0} == 1)); then
        _out_args+=(--ipv4)
    fi
    if [[ -n "${WS_CURL_CA_FILE:-}" ]]; then
        _out_args+=(--cacert "${WS_CURL_CA_FILE}")
    fi
    if [[ -n "${GCM_CURL_INTERFACE:-}" ]]; then
        _out_args+=(--interface "${GCM_CURL_INTERFACE}")
    fi
    if [[ -n "${GCM_CURL_RESOLVE:-}" ]]; then
        _out_args+=(--resolve "${GCM_CURL_RESOLVE}")
    fi
}

_p2p_sanitize_err_stream() {
    local max_len="${1:-256}"
    local cleaned
    cleaned="$(strip_ansi | tr '\n\t' '  ' | tr -s ' ')"
    cleaned="${cleaned# }"
    cleaned="${cleaned% }"
    if ((${#cleaned} > max_len)); then
        cleaned="${cleaned:0:max_len}..."
    fi
    printf '%s' "${cleaned}"
}

_p2p_extract_http_error() {
    local resp_file="$1"
    local expr="$2"
    local fallback="${3:-}"
    local raw_fallback="${4:-0}"
    local out=""
    if out="$(jq -r "${expr}" "${resp_file}" 2>/dev/null)"; then
        out="$(printf '%s' "${out:0:2048}" | _p2p_sanitize_err_stream 256)"
    elif [[ "${raw_fallback}" == "1" && -r "${resp_file}" ]]; then
        out="$(head -c 512 "${resp_file}" | _p2p_sanitize_err_stream 256)"
    fi
    if [[ -z "${out}" ]]; then
        printf '%s' "${fallback}"
    else
        printf '%s' "${out}"
    fi
}

_p2p_die_http_error() {
    local action="$1"
    local http_code="$2"
    local srv_req_id="$3"
    local resp_file="$4"
    local err_msg
    err_msg="$(_p2p_extract_http_error "${resp_file}" \
        '.message // .error // empty' 'unknown error' 1)"
    die "${action} failed (HTTP ${http_code}, id=${srv_req_id}): ${err_msg}"
}

_p2p_http_post() {
    local url="${1:?missing url}"
    local control_secret="${2:?missing control secret}"
    local bearer="${3:?missing bearer}"
    local payload="${4:?missing payload}"
    local out_body="${5:?missing body file}"
    local out_hdrs="${6:?missing hdr file}"
    local req_id="${7:?missing req id}"

    [[ "${url}" =~ ^https?://[^[:space:]\"\\]+$ ]] ||
        die "Invalid URL '${url}'."
    local ctrl_esc bearer_esc rid_esc
    curl_config_escape "${control_secret}" ctrl_esc
    curl_config_escape "${bearer}" bearer_esc
    curl_config_escape "${req_id}" rid_esc

    local -a extra_args=()
    _p2p_curl_common_args extra_args "${url}"

    curl \
        --config <(
            printf 'url = "%s"\n' "${url}"
            printf 'header = "X-Control-Secret: %s"\n' "${ctrl_esc}"
            printf 'header = "Authorization: Bearer %s"\n' "${bearer_esc}"
            printf 'header = "X-Request-Id: %s"\n' "${rid_esc}"
            printf 'header = "Content-Type: application/json"\n'
        ) \
        "${extra_args[@]}" \
        --connect-timeout 10 \
        --data-binary '@-' \
        --dump-header "${out_hdrs}" \
        --max-time 20 \
        --output "${out_body}" \
        --request POST \
        --show-error \
        --silent <<<"${payload}" || return 1
}

_p2p_validate_and_filter_snapshot() {
    local raw_json="${1:?missing raw json}"
    local own_pub="${2:-}"
    local p2p_subnet="${3:?missing p2p subnet}"

    local net_str="${p2p_subnet%/*}"
    local prefix="${p2p_subnet#*/}"
    [[ "${p2p_subnet}" == */* && "${prefix}" =~ ^[0-9]+$ ]] || return 1
    ((10#${prefix} >= 0 && 10#${prefix} <= 32)) || return 1
    local net_int host_mask host_size
    ipv4_to_int "${net_str}" net_int || return 1
    ipv4_host_mask "${prefix}" host_mask
    host_size=$((host_mask + 1))

    local jq_out
    jq_out="$(
        jq -e -r -s \
            --arg own "${own_pub}" \
            --argjson net_int "${net_int}" \
            --argjson host_size "${host_size}" '
            def parse_ipv4:
                if (type == "string") and test(
                    "\\A(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}\\z"
                ) then
                    (split(".") | map(tonumber)) as $o |
                    if ($o | all(. <= 255)) then $o else null end
                else null end;
            def ipv4_int:
                (.[0] * 16777216) + (.[1] * 65536) + (.[2] * 256) + .[3];
            def is_unicast:
                .[0] != 0 and .[0] != 127 and .[0] < 224 and
                ((.[0] == 169 and .[1] == 254) | not);
            def valid_port:
                if type == "number" then
                    (floor == .) and . >= 1 and . <= 65535
                elif type == "string" then
                    test("\\A[0-9]+\\z") and
                    (tonumber | . >= 1 and . <= 65535)
                else false end;
            def valid_peer:
                type == "object" and
                (.device_id | type == "string" and test(
                    "\\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\z"
                )) and
                (.wg_p2p_pubkey | type == "string" and test(
                    "\\A[A-Za-z0-9+/]{43}=\\z"
                )) and
                ((.assigned_ip | parse_ipv4) as $ai |
                    $ai != null and
                    ((($ai | ipv4_int) / $host_size) | floor) ==
                    (($net_int / $host_size) | floor)) and
                (
                    ((.endpoint_ip == null or .endpoint_ip == "") and
                     (.endpoint_port == null or .endpoint_port == "")) or
                    ((.endpoint_ip | parse_ipv4) as $ei |
                        $ei != null and ($ei | is_unicast) and
                        (.endpoint_port | valid_port))
                );
            select(length == 1) | .[0] |
            select(
                type == "object" and
                .schema_version == 1 and
                (.revision | type) == "number" and
                (.revision | floor) == .revision and
                .revision >= 0 and
                (.revision | tostring | test("\\A[0-9]+\\z")) and
                (.p2p_port == null or (
                    (.p2p_port | type) == "number" and
                    (.p2p_port | floor) == .p2p_port and
                    .p2p_port >= 1 and
                    .p2p_port <= 65535
                )) and
                (.dns == null or (
                    (.dns | type) == "object" and
                    (.dns.domain == null or (
                        (.dns.domain | type) == "string" and
                        (.dns.domain | test("[\\r\\n]") | not)
                    )) and
                    (.dns.upstreams == null or (
                        (.dns.upstreams | type) == "array" and
                        all(.dns.upstreams[];
                            type == "string" and length > 0 and
                            (test("[\\r\\n]") | not))
                    ))
                )) and
                (.peers | type) == "array" and
                all(.peers[]; type == "object")
            ) |
            {
                schema_version: 1,
                revision: .revision,
                dns: (.dns // null),
                p2p_port: (.p2p_port // null),
                peers: [.peers[] | select((.wg_p2p_pubkey // "") != $own)]
            } |
            select(all(.peers[]; valid_peer)) |
            tojson,
            (.dns.domain // ""),
            ((.dns.upstreams // [])[])
        ' <<<"${raw_json}" 2>/dev/null
    )" || return 1

    local filtered="" dns_dom="" up_entry=""
    {
        IFS= read -r filtered || return 1
        [[ -n "${filtered}" ]] || return 1
        IFS= read -r dns_dom || true
        if [[ -n "${dns_dom}" ]]; then
            is_valid_dns_domain "${dns_dom}" || return 1
        fi
        while IFS= read -r up_entry; do
            [[ -n "${up_entry}" ]] || continue
            _validate_dns_upstream_entry "${up_entry}" || return 1
        done
    } <<<"${jq_out}"

    printf '%s\n' "${filtered}"
}

_p2p_write_sync_state() {
    local run_dir="${1:?missing run dir}"
    local revision="${2:-0}"
    local status="${3:-backoff}"
    local http_code="${4:-0}"
    local req_id="${5:-}"
    [[ "${revision}" =~ ^[0-9]+$ ]] || revision=0
    [[ "${http_code}" =~ ^[0-9]+$ ]] || http_code=0
    status="${status//[^A-Za-z0-9_-]/}"
    req_id="${req_id//[^A-Za-z0-9._-]/}"
    req_id="${req_id:0:64}"
    local state_json fmt
    fmt='{"schema_version":1,"revision":%d,"status":"%s",'
    fmt+='"http_code":%d,"request_id":"%s"}\n'
    printf -v state_json "${fmt}" \
        "$((10#${revision}))" "${status}" "$((10#${http_code}))" "${req_id}"
    write_file_atomic "${run_dir}/state.json" "0644" "${state_json}"
}

_p2p_seed_sync_dirs() {
    local snap_json="${1:?missing snapshot json}"
    local revision="${2:?missing revision}"
    local state_dir="${GCM_SYNC_STATE_DIR:-/var/lib/gcm-sync}"
    local run_dir="${GCM_SYNC_RUN_DIR:-/run/gcm-sync}"

    if [[ -n "${GCM_SYNC_STATE_DIR:-}" || -d "${state_dir}" ]]; then
        write_file_atomic "${state_dir}/peers.json" "0644" "${snap_json}"$'\n'
        write_file_atomic "${state_dir}/last_event_id" "0644" \
            "${revision}"$'\n'
    fi
    if [[ -n "${GCM_SYNC_RUN_DIR:-}" || -d "${run_dir}" ]]; then
        write_file_atomic "${run_dir}/peers.json" "0644" "${snap_json}"$'\n'
    fi
}

p2p_register_device() {
    local cfg_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local control_url="${3:?missing control url}"
    local device_id="${4:-}"

    control_url="${control_url%/}"
    [[ "${control_url}" =~ ^https?://[^[:space:]\"\\]+$ ]] ||
        die "Invalid --control-url '${control_url}'; expected" \
            "http:// or https:// URL."

    config_load "${cfg_dir}"
    config_load_p2p "${cfg_dir}"

    if [[ -z "${device_id}" ]]; then
        _sanitize_host_label device_id
    fi
    _p2p_is_valid_device_id "${device_id}" ||
        die "Invalid --device-id '${device_id}'; use 1..63 lowercase" \
            "[a-z0-9-] characters."

    if ((WS_INET_ENABLED == 1)) &&
        [[ "${GCM_P2P_REQUIRE_INET:-1}" == "1" ]] &&
        ((${GCM_DRY_RUN:-0} == 0)); then
        if ! ip link show dev ws-inet >/dev/null 2>&1; then
            die "ws-inet is not active; run 'gcm connect' first."
        fi
    fi

    local bootstrap_secret control_secret
    _p2p_read_secret_file "${cfg_dir}/bootstrap.secret" bootstrap_secret
    _p2p_read_secret_file "${cfg_dir}/control.secret" control_secret

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would register ${device_id} at" \
            "${control_url}/v1/register"
        return 0
    fi

    local tmp_dir tmp_trap="" stage_dir resp_file hdr_file req_id
    gcm_mktemp_dir tmp_dir tmp_trap
    stage_dir="${tmp_dir}/stage"
    create_directory "${stage_dir}"

    local key_file="${cfg_dir}/wg_p2p.key"
    local pub_file="${cfg_dir}/wg_p2p.pub"
    local wg_pub=""
    if [[ ! -r "${key_file}" ]]; then
        ensure_wg_keypair "${stage_dir}/wg_p2p.key" \
            "${stage_dir}/wg_p2p.pub" "0600"
        wg_pub="$(<"${stage_dir}/wg_p2p.pub")"
    elif [[ ! -r "${pub_file}" ]]; then
        wg_pub="$(wg pubkey <"${key_file}")"
        write_secret_file "${stage_dir}/wg_p2p.pub" "0600" "${wg_pub}"$'\n'
    else
        wg_pub="$(<"${pub_file}")"
    fi
    wg_pub="${wg_pub//[$'\r\n ']/}"
    is_valid_b64_key "${wg_pub}" ||
        die "Invalid WireGuard public key in '${pub_file}'."

    local ep_mode="epf"
    local GCM_CURL_FORCE_IPV4=0
    if [[ "$(gcm_runtime_mode)" == "direct_wan" ]]; then
        ep_mode="direct"
        GCM_CURL_FORCE_IPV4=1
    fi

    local payload
    payload="$(
        jq -n -c \
            --arg did "${device_id}" \
            --arg pub "${wg_pub}" \
            --arg emode "${ep_mode}" \
            '{
                schema_version: 1,
                device_id: $did,
                wg_p2p_pubkey: $pub,
                endpoint_mode: $emode,
                endpoint_ip: null,
                endpoint_port: null
            }'
    )"

    resp_file="${tmp_dir}/register.json"
    hdr_file="${tmp_dir}/register.hdr"
    generate_uuid req_id

    _p2p_http_post "${control_url}/v1/register" "${control_secret}" \
        "${bootstrap_secret}" "${payload}" "${resp_file}" "${hdr_file}" \
        "${req_id}" ||
        die "POST ${control_url}/v1/register failed;" \
            "check connectivity and URL."

    local http_code srv_req_id
    _p2p_parse_http_code "${hdr_file}" http_code
    _p2p_parse_req_id "${hdr_file}" "${req_id}" srv_req_id
    if [[ "${http_code}" != "200" ]]; then
        _p2p_die_http_error "Registration" "${http_code}" "${srv_req_id}" \
            "${resp_file}"
    fi

    local assigned_ip bearer_tok rev
    assigned_ip="$(jq -r '.assigned_ip // empty' "${resp_file}")"
    bearer_tok="$(jq -r '.bearer_token // empty' "${resp_file}")"
    rev="$(jq -r '.revision // empty' "${resp_file}")"

    is_valid_ipv4 "${assigned_ip}" &&
        _p2p_ip_in_subnet "${assigned_ip}" "${P2P_SUBNET}" ||
        die "Server returned assigned_ip outside ${P2P_SUBNET}:" \
            "$(sanitize_log_value "${assigned_ip}")"
    [[ "${bearer_tok}" =~ ^[A-Za-z0-9._~+/=-]+$ &&
        "${rev}" =~ ^[0-9]+$ ]] ||
        die "Malformed registration response (invalid bearer_token/revision)."

    local raw_snap filtered_snap
    raw_snap="$(
        jq -c '{schema_version: 1, revision: .revision,
            dns: (.dns // null), p2p_port: (.p2p_port // null),
            peers: .peers}' "${resp_file}"
    )"
    filtered_snap="$(
        _p2p_validate_and_filter_snapshot "${raw_snap}" "${wg_pub}" \
            "${P2P_SUBNET}"
    )" || die "Registration peer snapshot failed validation."

    _p2p_register_commit() {
        if [[ -r "${stage_dir}/wg_p2p.key" ]]; then
            write_file_atomic "${key_file}" "0600" \
                <"${stage_dir}/wg_p2p.key"
        fi
        if [[ -r "${stage_dir}/wg_p2p.pub" ]]; then
            write_file_atomic "${pub_file}" "0600" \
                <"${stage_dir}/wg_p2p.pub"
        fi
        write_secret_file "${cfg_dir}/p2p.token" "0600" "${bearer_tok}"

        CONTROL_URL="${control_url}"
        P2P_ASSIGNED_IP="${assigned_ip}"
        P2P_DEVICE_ID="${device_id}"
        _p2p_write_env "${cfg_dir}"

        force_remove "${state_dir}/p2p_endpoint"
        if command -v systemctl >/dev/null 2>&1 &&
            systemctl is-active --quiet gcm-sync.service 2>/dev/null; then
            systemctl stop gcm-sync.service ||
                log_warn "Failed to stop gcm-sync.service before seeding peers."
        fi
        _p2p_seed_sync_dirs "${filtered_snap}" "${rev}"
    }
    with_flock "${state_dir}/state.lock" _p2p_register_commit

    force_remove "${tmp_dir}"
    gcm_disarm_trap "${tmp_trap}"

    if command -v systemctl >/dev/null 2>&1 &&
        systemctl is-active --quiet gcm-tunnel.service 2>/dev/null; then
        systemctl restart gcm-sync.service ||
            log_warn "Failed to restart gcm-sync.service;" \
                "check 'systemctl status gcm-sync.service'."
        systemctl start --no-block gcm-reconcile.service 2>/dev/null || true
    fi
    if compgen -G "${GCM_APPS_RUN_DIR:-/run/gcm/apps}/*.json" >/dev/null &&
        declare -F _app_sync_root_nft >/dev/null 2>&1; then
        with_flock "${GCM_APPS_LOCK:-/run/gcm/apps.lock}" \
            _app_sync_root_nft "${cfg_dir}"
    fi

    log_info "Registered ${device_id} (${assigned_ip}, rev=${rev}," \
        "req=${srv_req_id})"
}

p2p_publish_endpoint() {
    local _pe_cfg_dir="${1:?missing config dir}"
    local _pe_ep_ip="${2:-}"
    local _pe_ep_port="${3:?missing endpoint port}"
    local _pe_mode="${4:-epf}"
    local _pe_out_ip="${5:-}"
    local GCM_CURL_FORCE_IPV4=0

    is_valid_port "${_pe_ep_port}" || {
        log_warn "Skipping P2P endpoint publish: invalid port" \
            "'${_pe_ep_port}'."
        return 1
    }
    if [[ "${_pe_mode}" == "direct" ]]; then
        GCM_CURL_FORCE_IPV4=1
    elif [[ "${_pe_mode}" == "epf" ]]; then
        _p2p_is_valid_unicast_ipv4 "${_pe_ep_ip}" || {
            log_warn "Skipping P2P endpoint publish: invalid IP" \
                "'${_pe_ep_ip}'."
            return 1
        }
    else
        log_warn "Skipping P2P endpoint publish: invalid mode '${_pe_mode}'."
        return 1
    fi

    config_load_p2p "${_pe_cfg_dir}"
    if [[ -z "${P2P_DEVICE_ID}" || -z "${CONTROL_URL}" ]] ||
        [[ ! -r "${_pe_cfg_dir}/control.secret" ]] ||
        [[ ! -r "${_pe_cfg_dir}/p2p.token" ]]; then
        return 1
    fi

    local _pe_ctrl_sec _pe_tok
    _p2p_read_secret_file "${_pe_cfg_dir}/control.secret" _pe_ctrl_sec
    _p2p_read_secret_file "${_pe_cfg_dir}/p2p.token" _pe_tok

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would POST mode=${_pe_mode}" \
            "${_pe_ep_ip:-auto}:${_pe_ep_port} to ${CONTROL_URL}/v1/endpoint"
        if [[ -n "${_pe_out_ip}" ]]; then
            printf -v "${_pe_out_ip}" '%s' "${_pe_ep_ip:-198.51.100.1}"
        fi
        return 0
    fi

    local _pe_payload
    if [[ "${_pe_mode}" == "direct" ]]; then
        _pe_payload="$(
            jq -n -c \
                --arg did "${P2P_DEVICE_ID}" \
                --argjson eport "${_pe_ep_port}" \
                '{
                    schema_version: 1,
                    device_id: $did,
                    endpoint_mode: "direct",
                    endpoint_ip: null,
                    endpoint_port: $eport
                }'
        )"
    else
        _pe_payload="$(
            jq -n -c \
                --arg did "${P2P_DEVICE_ID}" \
                --arg eip "${_pe_ep_ip}" \
                --argjson eport "${_pe_ep_port}" \
                '{
                    schema_version: 1,
                    device_id: $did,
                    endpoint_mode: "epf",
                    endpoint_ip: $eip,
                    endpoint_port: $eport
                }'
        )"
    fi

    local _pe_tmp _pe_trap="" _pe_resp _pe_hdr _pe_req_id
    gcm_mktemp_dir _pe_tmp _pe_trap
    _pe_resp="${_pe_tmp}/endpoint.json"
    _pe_hdr="${_pe_tmp}/endpoint.hdr"
    generate_uuid _pe_req_id

    local _pe_url="${CONTROL_URL%/}/v1/endpoint"
    if ! _p2p_http_post "${_pe_url}" "${_pe_ctrl_sec}" "${_pe_tok}" \
        "${_pe_payload}" "${_pe_resp}" "${_pe_hdr}" "${_pe_req_id}"; then
        log_warn "POST ${_pe_url} failed; will retry."
        force_remove "${_pe_tmp}"
        gcm_disarm_trap "${_pe_trap}"
        return 1
    fi

    local _pe_hc _pe_srid _pe_rev _pe_res_ip
    _p2p_parse_http_code "${_pe_hdr}" _pe_hc
    _p2p_parse_req_id "${_pe_hdr}" "${_pe_req_id}" _pe_srid
    if [[ "${_pe_hc}" != "200" ]]; then
        local _pe_ecode _pe_emsg
        _pe_ecode="$(_p2p_extract_http_error "${_pe_resp}" \
            '.error // empty' 'unknown')"
        _pe_emsg="$(_p2p_extract_http_error "${_pe_resp}" \
            '.message // empty' '')"
        log_warn "Endpoint update returned HTTP ${_pe_hc}" \
            "(error=${_pe_ecode}, req=${_pe_srid}${_pe_emsg:+, ${_pe_emsg}})."
        force_remove "${_pe_tmp}"
        gcm_disarm_trap "${_pe_trap}"
        return 1
    fi
    _pe_rev="$(jq -r '.revision // 0' "${_pe_resp}" 2>/dev/null || printf '0')"
    _pe_res_ip="$(jq -r '.endpoint_ip // empty' "${_pe_resp}" 2>/dev/null ||
        printf '')"
    if [[ ! "${_pe_rev}" =~ ^[0-9]+$ ]]; then
        log_warn "Endpoint response has invalid revision (req=${_pe_srid})."
        force_remove "${_pe_tmp}"
        gcm_disarm_trap "${_pe_trap}"
        return 1
    fi
    if [[ "${_pe_mode}" == "direct" ]]; then
        if ! _p2p_is_valid_unicast_ipv4 "${_pe_res_ip}"; then
            log_warn "Direct endpoint response missing valid endpoint_ip" \
                "(req=${_pe_srid})."
            force_remove "${_pe_tmp}"
            gcm_disarm_trap "${_pe_trap}"
            return 1
        fi
    else
        _pe_res_ip="${_pe_res_ip:-${_pe_ep_ip}}"
        if ! _p2p_is_valid_unicast_ipv4 "${_pe_res_ip}"; then
            log_warn "EPF endpoint response missing valid endpoint_ip" \
                "(req=${_pe_srid})."
            force_remove "${_pe_tmp}"
            gcm_disarm_trap "${_pe_trap}"
            return 1
        fi
    fi
    force_remove "${_pe_tmp}"
    gcm_disarm_trap "${_pe_trap}"

    if [[ -n "${_pe_out_ip}" ]]; then
        printf -v "${_pe_out_ip}" '%s' "${_pe_res_ip}"
    fi
    log_info "Published P2P endpoint (${_pe_mode})" \
        "${_pe_res_ip}:${_pe_ep_port} (rev=${_pe_rev}, req=${_pe_srid})"
}

_p2p_resolve_sync_cred() {
    local cred_name="$1"
    local cfg_fallback="$2"
    local outvar="${3:?missing outvar}"
    if [[ -n "${CREDENTIALS_DIRECTORY:-}" ]] &&
        [[ -r "${CREDENTIALS_DIRECTORY}/${cred_name}" ]]; then
        printf -v "${outvar}" '%s' "${CREDENTIALS_DIRECTORY}/${cred_name}"
        return 0
    fi
    printf -v "${outvar}" '%s' "${cfg_fallback}"
}

_p2p_backoff_sleep() {
    local base_sec="${1:?missing base delay}"
    local max_ms=$((base_sec * 1250))
    local min_ms=$((base_sec * 750))
    local span=$((max_ms - min_ms + 1))
    local wait_ms=$((min_ms + (RANDOM % span)))
    local whole=$((wait_ms / 1000))
    local frac=$((wait_ms % 1000))
    local dur
    printf -v dur '%d.%03d' "${whole}" "${frac}"
    sleep "${dur}"
}

p2p_sync_loop() {
    local LC_ALL=C
    local cfg_dir="${1:?missing config dir}"
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would run SSE sync loop for ${cfg_dir}"
        return 0
    fi
    local def_state="${STATE_DIRECTORY:-/var/lib/gcm-sync}"
    local state_dir="${GCM_SYNC_STATE_DIR:-${def_state}}"
    local run_dir="${GCM_SYNC_RUN_DIR:-${RUNTIME_DIRECTORY:-/run/gcm-sync}}"

    local ctrl_p tok_p cfg_env_p p2p_env_p pub_p
    _p2p_resolve_sync_cred "control_secret" "${cfg_dir}/control.secret" ctrl_p
    _p2p_resolve_sync_cred "p2p_token" "${cfg_dir}/p2p.token" tok_p
    _p2p_resolve_sync_cred "config_env" "${cfg_dir}/config.env" cfg_env_p
    _p2p_resolve_sync_cred "p2p_env" "${cfg_dir}/p2p.env" p2p_env_p
    _p2p_resolve_sync_cred "wg_p2p_pub" "${cfg_dir}/wg_p2p.pub" pub_p

    local control_secret bearer_tok own_pub
    _p2p_read_secret_file "${ctrl_p}" control_secret
    _p2p_read_secret_file "${tok_p}" bearer_tok
    own_pub="$(<"${pub_p}")"
    own_pub="${own_pub//[$'\r\n ']/}"
    is_valid_b64_key "${own_pub}" || die "Invalid wg_p2p_pub credential."

    config_set_defaults
    parse_env_allowlist "${cfg_env_p}" "${_GCM_CONFIG_KEYS_RE}"
    _validate_p2p_subnet "${P2P_SUBNET}" ||
        die "Invalid P2P_SUBNET in config.env: ${P2P_SUBNET}"

    CONTROL_URL=""
    P2P_DEVICE_ID=""
    P2P_ASSIGNED_IP=""
    parse_env_allowlist "${p2p_env_p}" "${_GCM_P2P_KEYS_RE}"
    [[ -n "${CONTROL_URL}" ]] || die "Missing CONTROL_URL in p2p.env."

    create_directory "${state_dir}" "${run_dir}"

    local last_rev=0
    if [[ -r "${state_dir}/peers.json" ]]; then
        local cached
        cached="$(<"${state_dir}/peers.json")"
        if _p2p_validate_and_filter_snapshot "${cached}" "${own_pub}" \
            "${P2P_SUBNET}" >/dev/null 2>&1; then
            write_file_atomic "${run_dir}/peers.json" "0644" "${cached}"$'\n'
            last_rev="$(jq -r '.revision // 0' "${state_dir}/peers.json")"
        fi
    fi
    if [[ -r "${run_dir}/peers.json" ]] &&
        [[ -r "${state_dir}/last_event_id" ]]; then
        local file_rev
        file_rev="$(<"${state_dir}/last_event_id")"
        file_rev="${file_rev//[$'\r\n ']/}"
        if [[ "${file_rev}" =~ ^[0-9]+$ ]]; then
            last_rev="${file_rev}"
        fi
    fi

    local delay_sec=2
    local max_sse_bytes=262144
    # Allow +16 bytes for the SSE field prefix (e.g. "data: ") and CR.
    local max_line_bytes=$((max_sse_bytes + 16))
    # Read +1 byte as a truncation sentinel for the > max_line_bytes check.
    local read_limit=$((max_line_bytes + 1))
    local events_url="${CONTROL_URL%/}/v1/events"
    [[ "${events_url}" =~ ^https?://[^[:space:]\"\\]+$ ]] ||
        die "Invalid CONTROL_URL '${CONTROL_URL}'."
    local ctrl_esc bearer_esc
    curl_config_escape "${control_secret}" ctrl_esc
    curl_config_escape "${bearer_tok}" bearer_esc
    local -a extra_args=()
    _p2p_curl_common_args extra_args "${events_url}"

    while true; do
        local tmp_dir tmp_trap="" curl_trap="" fifo hdr_file req_id rid_esc
        gcm_mktemp_dir tmp_dir tmp_trap
        fifo="${tmp_dir}/sse.fifo"
        hdr_file="${tmp_dir}/sse.hdr"
        generate_uuid req_id
        curl_config_escape "${req_id}" rid_esc
        mkfifo --mode=0600 "${fifo}"

        local -a curl_cfg=(
            "url = \"${events_url}\""
            "header = \"X-Control-Secret: ${ctrl_esc}\""
            "header = \"Authorization: Bearer ${bearer_esc}\""
            "header = \"X-Request-Id: ${rid_esc}\""
            "header = \"Accept: text/event-stream\""
        )
        if [[ "${last_rev}" =~ ^[0-9]+$ ]] && ((last_rev > 0)); then
            curl_cfg+=("header = \"Last-Event-ID: ${last_rev}\"")
        fi

        local curl_pid=""
        curl \
            --config <(printf '%s\n' "${curl_cfg[@]}") \
            "${extra_args[@]}" \
            --connect-timeout 15 \
            --dump-header "${hdr_file}" \
            --no-buffer \
            --show-error \
            --silent \
            --speed-limit 1 \
            --speed-time 45 >"${fifo}" &
        curl_pid="$!"
        [[ "${curl_pid}" =~ ^[0-9]+$ ]] || die "Invalid curl PID '${curl_pid}'."
        gcm_push_trap "kill ${curl_pid} 2>/dev/null || true" curl_trap

        local sse_fd
        exec {sse_fd}<"${fifo}"

        local ev_id="" ev_name="" ev_data="" line="" got_ok=0 err_body=""
        local ev_data_len=0 prev_delay_sec="${delay_sec}"
        local srv_req_id="${req_id}"
        while IFS= read -r -n "${read_limit}" line <&"${sse_fd}" ||
            [[ -n "${line}" ]]; do
            if ((${#line} > max_line_bytes)); then
                log_warn "SSE line exceeded ${max_line_bytes} bytes" \
                    "(id=${srv_req_id}); resetting stream"
                ev_id=""
                ev_name=""
                ev_data=""
                ev_data_len=0
                delay_sec="${prev_delay_sec}"
                kill "${curl_pid}" 2>/dev/null || true
                break
            fi
            line="${line%$'\r'}"
            if ((got_ok == 0)); then
                local hc
                _p2p_parse_http_code "${hdr_file}" hc
                if [[ "${hc}" == "200" ]]; then
                    got_ok=1
                    _p2p_parse_req_id "${hdr_file}" "${req_id}" srv_req_id
                    delay_sec=2
                    _p2p_write_sync_state "${run_dir}" "${last_rev}" "ok" \
                        200 "${srv_req_id}"
                elif [[ "${hc}" != "0" ]]; then
                    if ((${#err_body} < 4096)); then
                        local remain=$((4096 - ${#err_body}))
                        err_body+="${line:0:${remain}}"
                    fi
                    continue
                fi
            fi

            if [[ -z "${line}" ]]; then
                if [[ -n "${ev_data}" ]] &&
                    [[ "${ev_name}" == "snapshot" || -z "${ev_name}" ]]; then
                    local clean_snap
                    if clean_snap="$(
                        _p2p_validate_and_filter_snapshot "${ev_data}" \
                            "${own_pub}" "${P2P_SUBNET}"
                    )"; then
                        local new_rev
                        new_rev="$(jq -r '.revision' <<<"${clean_snap}")"
                        if ((new_rev == last_rev)); then
                            log_debug "Snapshot rev=${new_rev} unchanged"
                        else
                            last_rev="${new_rev}"
                            GCM_SYNC_STATE_DIR="${state_dir}" \
                                GCM_SYNC_RUN_DIR="${run_dir}" \
                                _p2p_seed_sync_dirs "${clean_snap}" "${new_rev}"
                            _p2p_write_sync_state "${run_dir}" "${new_rev}" \
                                "ok" 200 "${srv_req_id}"
                            delay_sec=2
                            prev_delay_sec=2
                            log_debug "Applied snapshot rev=${new_rev}"
                        fi
                    else
                        log_warn "Rejected invalid snapshot payload"
                    fi
                fi
                ev_id=""
                ev_name=""
                ev_data=""
                ev_data_len=0
                continue
            fi

            if [[ "${line}" == :* ]]; then
                continue
            elif [[ "${line}" == id:* ]]; then
                ev_id="${line#id:}"
                ev_id="${ev_id# }"
            elif [[ "${line}" == event:* ]]; then
                ev_name="${line#event:}"
                ev_name="${ev_name# }"
            elif [[ "${line}" == data:* ]]; then
                local chunk="${line#data:}"
                chunk="${chunk# }"
                local add_len=${#chunk}
                if [[ -n "${ev_data}" ]]; then
                    add_len=$((add_len + 1))
                fi
                if ((ev_data_len + add_len > max_sse_bytes)); then
                    log_warn "SSE event exceeded ${max_sse_bytes} bytes" \
                        "(id=${srv_req_id}); resetting stream"
                    ev_id=""
                    ev_name=""
                    ev_data=""
                    ev_data_len=0
                    delay_sec="${prev_delay_sec}"
                    kill "${curl_pid}" 2>/dev/null || true
                    break
                fi
                if [[ -n "${ev_data}" ]]; then
                    ev_data+=$'\n'"${chunk}"
                else
                    ev_data="${chunk}"
                fi
                ev_data_len=$((ev_data_len + add_len))
            fi
        done

        exec {sse_fd}<&-
        wait "${curl_pid}" 2>/dev/null || true
        gcm_disarm_trap "${curl_trap}"

        local exit_code srv_rid
        _p2p_parse_http_code "${hdr_file}" exit_code
        _p2p_parse_req_id "${hdr_file}" "${req_id}" srv_rid
        if [[ "${exit_code}" == "401" ]] ||
            [[ "${exit_code}" == "403" &&
                "${err_body}" == *'"device_revoked"'* ]]; then
            log_error "SSE auth rejected (HTTP ${exit_code}, id=${srv_rid});" \
                "re-register via 'gcm p2p register'."
            _p2p_write_sync_state "${run_dir}" "${last_rev}" "auth_error" \
                "${exit_code}" "${srv_rid}"
            force_remove "${tmp_dir}"
            gcm_disarm_trap "${tmp_trap}"
            return 78
        else
            log_warn "SSE disconnected (HTTP ${exit_code}, id=${srv_rid});" \
                "retrying in ~${delay_sec}s"
            _p2p_write_sync_state "${run_dir}" "${last_rev}" "backoff" \
                "${exit_code:-0}" "${srv_rid}"
        fi

        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"

        _p2p_backoff_sleep "${delay_sec}"
        delay_sec=$((delay_sec * 2))
        ((delay_sec > 60)) && delay_sec=60
    done
}

_p2p_usage() {
    printf '%s\n' \
        'Usage: gcm p2p <action> [options]' \
        '' \
        'Actions:' \
        '  login             Authenticate Windscribe account for ws-p2p' \
        '  logout            Revoke ws-p2p Windscribe session' \
        '  refresh-endpoint  Force re-publish P2P endpoint to control server' \
        '  register          Enroll wg-p2p key and get bearer token' \
        '  rotate-port       Rotate direct-WAN P2P UDP port and re-publish' \
        '  sync              Stream /v1/events SSE snapshots to peers.json' \
        '  unregister        Unregister device from P2P mesh and clean state'
}

_p2p_cmd_login() {
    local force_init=0 username=""
    cli_reset
    cli_set_help "Usage: gcm p2p login [options]"
    cli_define_flag "force_init" "-f|--force-init" \
        "Force replacement of existing P2P WireGuard key slot" 0
    cli_define_option "username" "-u|--username" \
        "Windscribe account username" 0 ""
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq openssl base64 wg
    local p2p_cfg="${GCM_CONFIG_DIR}/p2p"
    local p2p_st="${GCM_STATE_DIR}/p2p"
    if ((${GCM_DRY_RUN:-0} == 0)); then
        create_directory "${p2p_cfg}" "${p2p_st}"
        set_permissions 0700 "${p2p_cfg}" "${p2p_st}"
    fi
    local rec_lock="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
    ws_login_interactive "${p2p_cfg}" "${p2p_st}" "${username}" \
        "${force_init}" "${rec_lock}" "${GCM_STATE_DIR}/state.lock"
}

_p2p_cmd_logout() {
    local purge_keys=0
    cli_reset
    cli_set_help "Usage: gcm p2p logout [options]"
    cli_define_flag "purge_keys" "-p|--purge-keys" \
        "Remove P2P WireGuard keys in addition to auth.env" 0
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq
    local rec_lock="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
    with_flock "${rec_lock}" \
        with_flock "${GCM_STATE_DIR}/state.lock" \
        ws_logout_session "${GCM_CONFIG_DIR}/p2p" "${purge_keys}"
}

_p2p_cmd_register() {
    local control_url="" device_id=""
    cli_reset
    cli_set_help "Usage: gcm p2p register [options]" \
        "Reads /etc/gcm/{bootstrap,control}.secret (0600)."
    cli_define_option "control_url" "-u|--control-url" \
        "Control-plane base URL" 1
    cli_define_option "device_id" "-d|--device-id" \
        "Unique P2P device ID / DNS label (defaults to local hostname)" 0 ""
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq openssl wg ip
    p2p_register_device "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${control_url}" "${device_id}"
}

_p2p_unregister_impl() {
    local cfg_dir="$1"
    local state_dir="$2"
    local local_only="$3"
    local sync_state_dir="${GCM_SYNC_STATE_DIR:-/var/lib/gcm-sync}"
    local sync_run_dir="${GCM_SYNC_RUN_DIR:-/run/gcm-sync}"

    config_load "${cfg_dir}"
    config_load_p2p "${cfg_dir}"
    local dev_label="${P2P_DEVICE_ID:-<device_id>}"

    if ((local_only == 0)); then
        if [[ -z "${CONTROL_URL}" || ! -r "${cfg_dir}/p2p.token" ]]; then
            die "Missing CONTROL_URL or p2p.token;" \
                "re-run with '--local-only' for offline cleanup."
        fi
        local ctrl_sec bearer_tok
        _p2p_read_secret_file "${cfg_dir}/control.secret" ctrl_sec
        _p2p_read_secret_file "${cfg_dir}/p2p.token" bearer_tok
        local GCM_CURL_FORCE_IPV4=0
        if [[ "$(gcm_runtime_mode)" == "direct_wan" ]]; then
            GCM_CURL_FORCE_IPV4=1
        fi
        local tmp_dir tmp_trap="" resp_f hdr_f req_id
        gcm_mktemp_dir tmp_dir tmp_trap
        resp_f="${tmp_dir}/unreg.json"
        hdr_f="${tmp_dir}/unreg.hdr"
        generate_uuid req_id
        local url="${CONTROL_URL%/}/v1/unregister"
        if ! _p2p_http_post "${url}" "${ctrl_sec}" "${bearer_tok}" '{}' \
            "${resp_f}" "${hdr_f}" "${req_id}"; then
            force_remove "${tmp_dir}"
            gcm_disarm_trap "${tmp_trap}"
            die "POST ${url} failed; local credentials preserved." \
                "Use '--local-only' for offline cleanup."
        fi
        local hc srid
        _p2p_parse_http_code "${hdr_f}" hc
        _p2p_parse_req_id "${hdr_f}" "${req_id}" srid
        if [[ "${hc}" == "200" ]]; then
            log_info "Unregistered ${dev_label} from control plane" \
                "(req=${srid})."
        elif [[ "${hc}" == "401" ]]; then
            log_warn "Device ${dev_label} was already removed server-side" \
                "(HTTP 401, req=${srid}); cleaning local state."
        else
            local em
            em="$(_p2p_extract_http_error "${resp_f}" \
                '.message // .error // empty' 'error')"
            force_remove "${tmp_dir}"
            gcm_disarm_trap "${tmp_trap}"
            die "Unregister rejected (HTTP ${hc}, req=${srid}): ${em}." \
                "Local credentials preserved."
        fi
        force_remove "${tmp_dir}"
        gcm_disarm_trap "${tmp_trap}"
    else
        log_warn "Local-only unregister: remove '${dev_label}' on the" \
            "control server via 'sudo -u gcm-control gcm-control --db" \
            "/var/lib/gcm-control/control.db --remove ${dev_label}'."
    fi

    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop gcm-sync.service 2>/dev/null || true
    fi
    if _wg_link_exists "${GCM_IF_P2P:-wg-p2p}"; then
        _run_ip link delete dev "${GCM_IF_P2P:-wg-p2p}" || true
    fi
    _run_ip -4 route flush table "${TABLE_P2P}" 2>/dev/null || true

    local -a cleaned=(
        "${cfg_dir}/p2p.env"
        "${cfg_dir}/p2p.token"
        "${cfg_dir}/wg_p2p.key"
        "${cfg_dir}/wg_p2p.pub"
        "${state_dir}/p2p_endpoint"
        "${state_dir}/p2p_port"
        "${state_dir}/p2p_sync_meta.json"
        "${sync_state_dir}/peers.json"
        "${sync_state_dir}/last_event_id"
        "${sync_run_dir}/peers.json"
        "${sync_run_dir}/state.json"
    )
    force_remove "${cleaned[@]}"

    if _wg_link_exists "${GCM_IF_INET:-ws-inet}"; then
        local tjson="" has_v6=0 i_dns="" i_v4="" i_v6=""
        local api_port="443"
        local -a api_ips=()
        if tjson="$(tunnels_state_read "${state_dir}" 2>/dev/null)"; then
            i_v4="$(jq -r '.ws_inet.ipv4 // empty' <<<"${tjson}")"
            i_v6="$(jq -r '.ws_inet.ipv6 // empty' <<<"${tjson}")"
            [[ -n "${i_v6}" ]] && has_v6=1
            i_dns="$(jq -r '.ws_inet.dns // empty' <<<"${tjson}")"
            mapfile -t api_ips < <(
                jq -r '.api_ips[]? // empty' <<<"${tjson}" 2>/dev/null || true
            )
        fi
        if declare -F rules_install >/dev/null 2>&1; then
            rules_install 0 "${has_v6}"
        fi
        if [[ -n "${i_v4}" ]] && ((${#api_ips[@]} > 0)) &&
            declare -F fw_apply_ruleset >/dev/null 2>&1; then
            if declare -F _api_host_and_port >/dev/null 2>&1; then
                local _api_host=""
                IFS='|' read -r _api_host api_port < <(_api_host_and_port)
            fi
            fw_apply_ruleset "${i_v4}" "${i_v6}" "" "${api_port}" \
                "${api_ips[@]}"
        elif [[ -n "${i_dns}" ]]; then
            fw_sync_dns_guard "${has_v6}"
            log_warn "Run 'gcm reconcile' to drop stale wg-p2p firewall rules."
        fi
        if [[ -n "${i_dns}" ]]; then
            dns_apply "${GCM_IF_INET:-ws-inet}" "${i_dns}" "${has_v6}" ""
        fi
    else
        if declare -F _del_rules_for_prefs >/dev/null 2>&1; then
            _del_rules_for_prefs 100 101
        fi
        dns_revert "${GCM_IF_P2P:-wg-p2p}" || true
        if command -v systemctl >/dev/null 2>&1; then
            systemctl stop gcm-unbound.service 2>/dev/null || true
        fi
        force_remove "${GCM_UNBOUND_CONF:-/run/gcm/unbound.conf}"
    fi
    if compgen -G "${GCM_APPS_RUN_DIR:-/run/gcm/apps}/*.json" >/dev/null &&
        declare -F _app_sync_root_nft >/dev/null 2>&1; then
        _app_sync_root_nft "${cfg_dir}"
    fi
    local IFS=' '
    log_info "Cleaned local P2P state: ${cleaned[*]}"
}

_p2p_cmd_unregister() {
    local local_only=0
    cli_reset
    cli_set_help "Usage: gcm p2p unregister [options]"
    cli_define_flag "local_only" "--local-only" \
        "Skip server POST /v1/unregister and clean local state only" 0
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would unregister P2P device" \
            "(local_only=${local_only})."
        return 0
    fi
    require_commands curl jq ip nft openssl
    local rec_lock="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
    local apps_lock="${GCM_APPS_LOCK:-/run/gcm/apps.lock}"
    with_flock "${rec_lock}" \
        with_flock "${GCM_STATE_DIR}/state.lock" \
        with_flock "${apps_lock}" \
        _p2p_unregister_impl "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${local_only}"
}

_p2p_rotate_port_impl() {
    local cfg_dir="$1"
    local state_dir="$2"
    config_load "${cfg_dir}"
    ((P2P_DIRECT_WAN == 1)) ||
        die "'gcm p2p rotate-port' requires P2P_DIRECT_WAN=1."
    local old_port=0
    if [[ -r "${state_dir}/p2p_port" ]]; then
        IFS= read -r old_port <"${state_dir}/p2p_port" || true
        old_port="${old_port//[$'\r\n\t ']/}"
        is_valid_port "${old_port}" || old_port=0
    fi
    local new_port
    new_port="$(p2p_pick_random_port "${old_port}")"
    local p2p_up=0
    if _wg_link_exists "${GCM_IF_P2P:-wg-p2p}"; then
        _run_wg set "${GCM_IF_P2P:-wg-p2p}" listen-port "${new_port}"
        p2p_up=1
    fi
    write_file_atomic "${state_dir}/p2p_port" "0600" "${new_port}"$'\n'
    force_remove "${state_dir}/p2p_endpoint"
    if ((p2p_up == 0)); then
        log_info "Rotated direct-WAN P2P UDP port: ${old_port} -> ${new_port}" \
            "(publish deferred until ${GCM_IF_P2P:-wg-p2p} is up)."
        return 0
    fi
    local peers_f=""
    peers_f="$(find_peers_json || true)"
    if ! _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1; then
        die "Rotated port ${old_port} -> ${new_port}, but endpoint publish" \
            "failed; run 'gcm p2p refresh-endpoint' to retry."
    fi
    log_info "Rotated direct-WAN P2P UDP port: ${old_port} -> ${new_port}"
}

_p2p_cmd_rotate_port() {
    cli_reset
    cli_set_help "Usage: gcm p2p rotate-port"
    cli_parse "$@"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would rotate direct-WAN P2P UDP port."
        return 0
    fi
    require_commands curl jq openssl wg ip
    local rec_lock="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
    with_flock "${rec_lock}" \
        with_flock "${GCM_STATE_DIR}/state.lock" \
        _p2p_rotate_port_impl "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}"
}

_p2p_refresh_endpoint_impl() {
    local cfg_dir="$1"
    local state_dir="$2"
    config_load "${cfg_dir}"
    _wg_link_exists "${GCM_IF_P2P:-wg-p2p}" ||
        die "${GCM_IF_P2P:-wg-p2p} is not up; cannot refresh endpoint."
    local peers_f=""
    peers_f="$(find_peers_json || true)"
    _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 1
}

_p2p_cmd_refresh_endpoint() {
    cli_reset
    cli_set_help "Usage: gcm p2p refresh-endpoint"
    cli_parse "$@"
    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would refresh and publish P2P endpoint."
        return 0
    fi
    require_commands curl jq ip nft openssl
    local rec_lock="${GCM_RECONCILE_LOCK:-/run/gcm/reconcile.lock}"
    with_flock "${rec_lock}" \
        with_flock "${GCM_STATE_DIR}/state.lock" \
        _p2p_refresh_endpoint_impl "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}"
}

_p2p_cmd_sync() {
    cli_reset
    cli_set_help "Usage: gcm p2p sync [options]"
    cli_parse "$@"
    require_commands curl jq openssl
    p2p_sync_loop "${GCM_CONFIG_DIR}"
}

gcm_cmd_p2p() {
    if (($# == 0)); then
        _p2p_usage >&2
        return 2
    fi
    local action="$1"
    shift
    case "${action}" in
    login) _p2p_cmd_login "$@" ;;
    logout) _p2p_cmd_logout "$@" ;;
    refresh-endpoint) _p2p_cmd_refresh_endpoint "$@" ;;
    register) _p2p_cmd_register "$@" ;;
    rotate-port) _p2p_cmd_rotate_port "$@" ;;
    sync) _p2p_cmd_sync "$@" ;;
    unregister) _p2p_cmd_unregister "$@" ;;
    -h | --help | help) _p2p_usage ;;
    *) die "Unknown p2p action '${action}'. Run 'gcm p2p --help'." ;;
    esac
}
