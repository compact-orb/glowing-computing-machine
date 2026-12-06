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
    local ip_int net_int
    ipv4_to_int "${ip_str}" ip_int || return 1
    ipv4_to_int "${net_str}" net_int || return 1
    local host_mask
    host_mask="$(ipv4_host_mask "${prefix}")"
    local mask=$(((~host_mask) & 0xFFFFFFFF))
    (((ip_int & mask) == (net_int & mask)))
}

_p2p_is_valid_device_id() {
    local dev_id="${1:-}"
    [[ -n "${dev_id}" ]] && ((${#dev_id} <= 64)) &&
        [[ "${dev_id}" =~ ^[A-Za-z0-9._-]+$ ]]
}

_p2p_write_env() {
    local cfg_dir="${1:?missing config dir}"
    local content
    printf -v content '%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
        "CONTROL_URL=${CONTROL_URL}" \
        "P2P_ASSIGNED_IP=${P2P_ASSIGNED_IP}" \
        "P2P_DEVICE_ID=${P2P_DEVICE_ID}" \
        "P2P_ENDPOINT_IP=${P2P_ENDPOINT_IP}" \
        "P2P_ENDPOINT_PORT=${P2P_ENDPOINT_PORT}" \
        "P2P_HOSTNAME=${P2P_HOSTNAME}" \
        "P2P_LISTEN_PORT=${P2P_LISTEN_PORT}"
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

_p2p_curl_common_args() {
    local -n _out_args="$1"
    local _p2p_url="${2:-}"
    _out_args=()
    if [[ -n "${_p2p_url}" ]]; then
        curl_tls_args "${_p2p_url}" _out_args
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

_p2p_die_http_error() {
    local action="$1"
    local http_code="$2"
    local srv_req_id="$3"
    local resp_file="$4"
    local err_msg
    err_msg="$(jq -r '.message // .error // "unknown error"' \
        "${resp_file}" 2>/dev/null || printf '%s' "$(<"${resp_file}")")"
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

    local filtered
    filtered="$(
        jq -c --arg own "${own_pub}" '
            select(
                type == "object" and
                .schema_version == 1 and
                (.revision | type) == "number" and
                (.revision | floor) == .revision and
                .revision >= 0 and
                (.revision | tostring | test("^[0-9]+$")) and
                (.peers | type) == "array"
            ) |
            {
                schema_version: 1,
                revision: .revision,
                dns: (.dns // null),
                peers: [.peers[] | select((.wg_p2p_pubkey // "") != $own)]
            }
        ' <<<"${raw_json}" 2>/dev/null
    )" || return 1
    [[ -n "${filtered}" ]] || return 1

    local dns_dom
    dns_dom="$(jq -r '.dns.domain // empty' <<<"${filtered}" 2>/dev/null)" ||
        return 1
    if [[ -n "${dns_dom}" ]]; then
        is_valid_dns_domain "${dns_dom}" || return 1
    fi
    local ups_lines up_entry
    ups_lines="$(
        jq -r '(.dns.upstreams // [])[]? // empty' <<<"${filtered}" \
            2>/dev/null
    )" || return 1
    while IFS= read -r up_entry; do
        [[ -n "${up_entry}" ]] || continue
        _validate_dns_upstream_entry "${up_entry}" || return 1
    done <<<"${ups_lines}"

    local peer_count rows
    peer_count="$(jq -r '.peers | length' <<<"${filtered}" 2>/dev/null)" ||
        return 1
    if ((peer_count > 0)); then
        rows="$(
            jq -r '
                .peers[] |
                [
                    (.device_id // ""),
                    (.hostname // ""),
                    (.wg_p2p_pubkey // ""),
                    (.assigned_ip // ""),
                    (.endpoint_ip // ""),
                    ((.endpoint_port // "") | tostring)
                ] |
                if any(.[]; test("[|\\r\\n]")) then
                    error("delimiter")
                else
                    join("|")
                end
            ' <<<"${filtered}" 2>/dev/null
        )" || return 1

        local did phost pub aip ep_ip ep_port
        while IFS='|' read -r did phost pub aip ep_ip ep_port; do
            [[ -n "${did}${phost}${pub}${aip}${ep_ip}${ep_port}" ]] || continue
            _p2p_is_valid_device_id "${did}" || return 1
            if [[ -n "${phost}" ]]; then
                is_valid_hostname_label "${phost}" || return 1
            fi
            is_valid_b64_key "${pub}" || return 1
            [[ "${aip}" != */* ]] || return 1
            is_valid_ipv4 "${aip}" || return 1
            _p2p_ip_in_subnet "${aip}" "${p2p_subnet}" || return 1
            if [[ -n "${ep_ip}" || -n "${ep_port}" ]]; then
                [[ -n "${ep_ip}" && -n "${ep_port}" ]] || return 1
                _p2p_is_valid_unicast_ipv4 "${ep_ip}" || return 1
                is_valid_port "${ep_port}" || return 1
            fi
        done <<<"${rows}"
    fi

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
    local device_id="${4:?missing device id}"
    local bootstrap_file="${5:?missing bootstrap secret file}"
    local control_file="${6:-}"
    local req_hostname="${7:-}"

    control_url="${control_url%/}"
    [[ "${control_url}" =~ ^https?://[^[:space:]\"\\]+$ ]] ||
        die "Invalid --control-url '${control_url}'; expected" \
            "http:// or https:// URL."
    _p2p_is_valid_device_id "${device_id}" ||
        die "Invalid --device-id '${device_id}'; use 1..64 characters" \
            "matching [A-Za-z0-9._-]."

    config_load "${cfg_dir}"
    config_load_p2p "${cfg_dir}"

    if [[ -z "${req_hostname}" ]]; then
        _sanitize_host_label req_hostname
        req_hostname="${req_hostname,,}"
        req_hostname="${req_hostname//_/-}"
    fi
    is_valid_hostname_label "${req_hostname}" ||
        die "Invalid --hostname '${req_hostname}'; use 1..63 lowercase" \
            "[a-z0-9-] characters."

    if ((WS_INET_ENABLED == 1)) &&
        [[ "${GCM_P2P_REQUIRE_INET:-1}" == "1" ]] &&
        ((${GCM_DRY_RUN:-0} == 0)); then
        if ! ip link show dev ws-inet >/dev/null 2>&1; then
            die "ws-inet is not active; run 'gcm connect' first."
        fi
    fi

    if [[ -z "${control_file}" ]]; then
        control_file="${cfg_dir}/control.secret"
    fi
    local bootstrap_secret control_secret
    _p2p_read_secret_file "${bootstrap_file}" bootstrap_secret
    _p2p_read_secret_file "${control_file}" control_secret

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would register ${device_id} (${req_hostname}) at" \
            "${control_url}/v1/register"
        return 0
    fi

    local key_file="${cfg_dir}/wg_p2p.key"
    local pub_file="${cfg_dir}/wg_p2p.pub"
    ensure_wg_keypair "${key_file}" "${pub_file}" "0600"

    local wg_pub
    wg_pub="$(<"${pub_file}")"
    wg_pub="${wg_pub//[$'\r\n ']/}"
    is_valid_b64_key "${wg_pub}" ||
        die "Invalid WireGuard public key in '${pub_file}'."

    local ep_ip_json="null" ep_port_json="null"
    if _p2p_is_valid_unicast_ipv4 "${P2P_ENDPOINT_IP:-}" &&
        is_valid_port "${P2P_ENDPOINT_PORT:-}"; then
        ep_ip_json="\"${P2P_ENDPOINT_IP}\""
        ep_port_json="${P2P_ENDPOINT_PORT}"
    fi

    local payload
    payload="$(
        jq -n -c \
            --arg did "${device_id}" \
            --arg hname "${req_hostname}" \
            --arg pub "${wg_pub}" \
            --argjson eip "${ep_ip_json}" \
            --argjson eport "${ep_port_json}" \
            '{
                schema_version: 1,
                device_id: $did,
                hostname: $hname,
                wg_p2p_pubkey: $pub,
                endpoint_ip: $eip,
                endpoint_port: $eport
            }'
    )"

    local tmp_dir resp_file hdr_file req_id
    gcm_mktemp_dir tmp_dir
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
        die "Server returned assigned_ip outside ${P2P_SUBNET}: ${assigned_ip}"
    [[ "${bearer_tok}" =~ ^[A-Za-z0-9._~+/=-]+$ &&
        "${rev}" =~ ^[0-9]+$ ]] ||
        die "Malformed registration response (invalid bearer_token/revision)."

    local raw_snap filtered_snap
    raw_snap="$(
        jq -c '{schema_version: 1, revision: .revision,
            dns: (.dns // null), peers: .peers}' "${resp_file}"
    )"
    filtered_snap="$(
        _p2p_validate_and_filter_snapshot "${raw_snap}" "${wg_pub}" \
            "${P2P_SUBNET}"
    )" || die "Registration peer snapshot failed validation."

    write_secret_file "${cfg_dir}/control.secret" "0600" "${control_secret}"
    write_secret_file "${cfg_dir}/p2p.token" "0600" "${bearer_tok}"

    CONTROL_URL="${control_url}"
    P2P_ASSIGNED_IP="${assigned_ip}"
    P2P_DEVICE_ID="${device_id}"
    P2P_HOSTNAME="${req_hostname}"
    _p2p_write_env "${cfg_dir}"

    write_file_atomic "${state_dir}/peers.json" "0644" "${filtered_snap}"$'\n'
    _p2p_seed_sync_dirs "${filtered_snap}" "${rev}"
    force_remove "${tmp_dir}"
    gcm_pop_trap

    if command -v systemctl >/dev/null 2>&1 &&
        systemctl is-active --quiet gcm-tunnel.service 2>/dev/null; then
        systemctl restart gcm-sync.service ||
            log_warn "Failed to restart gcm-sync.service;" \
                "check 'systemctl status gcm-sync.service'."
        systemctl start gcm-reconcile.service 2>/dev/null || true
    fi

    log_info "Registered ${device_id} (${assigned_ip}, rev=${rev}," \
        "req=${srv_req_id})"
}

p2p_set_endpoint() {
    local cfg_dir="${1:?missing config dir}"
    local ep_ip="${2:?missing endpoint ip}"
    local ep_port="${3:-}"
    local listen_port="${4:-}"

    config_load "${cfg_dir}"
    config_load_p2p "${cfg_dir}"
    [[ -n "${P2P_DEVICE_ID}" && -n "${CONTROL_URL}" ]] ||
        die "Device not registered; run 'gcm p2p register' first."

    if [[ "${ep_ip}" == "none" ]]; then
        [[ -z "${ep_port}" ]] ||
            die "--port cannot be used with '--ip none'."
        if [[ -n "${listen_port}" ]]; then
            is_valid_port "${listen_port}" ||
                die "Invalid --listen-port '${listen_port}';" \
                    "must be in 1..65535."
        fi
        if ((${GCM_DRY_RUN:-0} == 1)); then
            log_info "Dry-run: would clear local P2P endpoint"
            return 0
        fi
        P2P_ENDPOINT_IP=""
        P2P_ENDPOINT_PORT=""
        P2P_LISTEN_PORT="${listen_port}"
        _p2p_write_env "${cfg_dir}"
        if ip link show dev wg-p2p >/dev/null 2>&1; then
            wg set wg-p2p listen-port "${listen_port:-0}"
        fi
        log_info "Cleared local P2P endpoint settings."
        return 0
    fi

    _p2p_is_valid_unicast_ipv4 "${ep_ip}" ||
        die "Invalid unicast IPv4 address for --ip '${ep_ip}'."
    is_valid_port "${ep_port}" ||
        die "Invalid --port '${ep_port}'; must be an integer in 1..65535."
    [[ -n "${listen_port}" ]] || listen_port="${ep_port}"
    is_valid_port "${listen_port}" ||
        die "Invalid --listen-port '${listen_port}'; must be in 1..65535."

    local control_secret bearer_tok
    _p2p_read_secret_file "${cfg_dir}/control.secret" control_secret
    _p2p_read_secret_file "${cfg_dir}/p2p.token" bearer_tok

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would set wg-p2p ListenPort=${listen_port} and" \
            "POST ${ep_ip}:${ep_port} to ${CONTROL_URL}/v1/endpoint"
        return 0
    fi

    local payload
    payload="$(
        jq -n -c \
            --arg did "${P2P_DEVICE_ID}" \
            --arg eip "${ep_ip}" \
            --argjson eport "${ep_port}" \
            '{
                schema_version: 1,
                device_id: $did,
                endpoint_ip: $eip,
                endpoint_port: $eport
            }'
    )"

    local tmp_dir resp_file hdr_file req_id
    gcm_mktemp_dir tmp_dir
    resp_file="${tmp_dir}/endpoint.json"
    hdr_file="${tmp_dir}/endpoint.hdr"
    generate_uuid req_id

    _p2p_http_post "${CONTROL_URL%/}/v1/endpoint" "${control_secret}" \
        "${bearer_tok}" "${payload}" "${resp_file}" "${hdr_file}" "${req_id}" ||
        die "POST ${CONTROL_URL%/}/v1/endpoint failed; check connectivity."

    local http_code srv_req_id rev
    _p2p_parse_http_code "${hdr_file}" http_code
    _p2p_parse_req_id "${hdr_file}" "${req_id}" srv_req_id
    if [[ "${http_code}" != "200" ]]; then
        _p2p_die_http_error "Endpoint update" "${http_code}" "${srv_req_id}" \
            "${resp_file}"
    fi
    rev="$(jq -r '.revision // 0' "${resp_file}" 2>/dev/null || printf '0')"

    if ip link show dev wg-p2p >/dev/null 2>&1; then
        wg set wg-p2p listen-port "${listen_port}"
    fi

    P2P_ENDPOINT_IP="${ep_ip}"
    P2P_ENDPOINT_PORT="${ep_port}"
    P2P_LISTEN_PORT="${listen_port}"
    _p2p_write_env "${cfg_dir}"
    force_remove "${tmp_dir}"
    gcm_pop_trap

    log_info "Updated endpoint ${ep_ip}:${ep_port} (listen=${listen_port}," \
        "rev=${rev}, req=${srv_req_id})"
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
    local cfg_dir="${1:?missing config dir}"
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
    P2P_LISTEN_PORT=""
    P2P_ENDPOINT_IP=""
    P2P_ENDPOINT_PORT=""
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
    if [[ -r "${state_dir}/last_event_id" ]]; then
        local file_rev
        file_rev="$(<"${state_dir}/last_event_id")"
        file_rev="${file_rev//[$'\r\n ']/}"
        if [[ "${file_rev}" =~ ^[0-9]+$ ]]; then
            last_rev="${file_rev}"
        fi
    fi

    local delay_sec=2
    local events_url="${CONTROL_URL%/}/v1/events"
    [[ "${events_url}" =~ ^https?://[^[:space:]\"\\]+$ ]] ||
        die "Invalid CONTROL_URL '${CONTROL_URL}'."
    local ctrl_esc bearer_esc
    curl_config_escape "${control_secret}" ctrl_esc
    curl_config_escape "${bearer_tok}" bearer_esc
    local -a extra_args=()
    _p2p_curl_common_args extra_args "${events_url}"

    while true; do
        local tmp_dir fifo hdr_file req_id rid_esc
        gcm_mktemp_dir tmp_dir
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
        gcm_push_trap "kill ${curl_pid} 2>/dev/null || true"

        local sse_fd
        exec {sse_fd}<"${fifo}"

        local ev_id="" ev_name="" ev_data="" line="" got_ok=0
        local srv_req_id="${req_id}"
        while IFS= read -r line <&"${sse_fd}"; do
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
                        if ((new_rev < last_rev)); then
                            log_warn "Ignoring stale snapshot rev=${new_rev}" \
                                "(last=${last_rev})"
                        else
                            last_rev="${new_rev}"
                            GCM_SYNC_STATE_DIR="${state_dir}" \
                                GCM_SYNC_RUN_DIR="${run_dir}" \
                                _p2p_seed_sync_dirs "${clean_snap}" "${new_rev}"
                            _p2p_write_sync_state "${run_dir}" "${new_rev}" \
                                "ok" 200 "${srv_req_id}"
                            delay_sec=2
                            log_debug "Applied snapshot rev=${new_rev}"
                        fi
                    else
                        log_warn "Rejected invalid snapshot payload"
                    fi
                fi
                ev_id=""
                ev_name=""
                ev_data=""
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
                if [[ -n "${ev_data}" ]]; then
                    ev_data+=$'\n'"${chunk}"
                else
                    ev_data="${chunk}"
                fi
            fi
        done

        exec {sse_fd}<&-
        wait "${curl_pid}" 2>/dev/null || true
        gcm_pop_trap

        local exit_code srv_rid
        _p2p_parse_http_code "${hdr_file}" exit_code
        _p2p_parse_req_id "${hdr_file}" "${req_id}" srv_rid
        if [[ "${exit_code}" == "403" ]]; then
            log_error "SSE auth rejected (HTTP 403, id=${srv_rid})"
            _p2p_write_sync_state "${run_dir}" "${last_rev}" "auth_error" \
                403 "${srv_rid}"
        else
            log_warn "SSE disconnected (HTTP ${exit_code}, id=${srv_rid});" \
                "retrying in ~${delay_sec}s"
            _p2p_write_sync_state "${run_dir}" "${last_rev}" "backoff" \
                "${exit_code:-0}" "${srv_rid}"
        fi

        force_remove "${tmp_dir}"
        gcm_pop_trap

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
        '  register      Enroll wg-p2p key and get bearer token' \
        '  set-endpoint  Update ListenPort and publish P2P endpoint' \
        '  sync          Stream /v1/events SSE snapshots to peers.json'
}

_p2p_cmd_register() {
    local bootstrap_file="" control_url="" device_id="" control_file=""
    local p2p_hostname=""
    cli_reset
    cli_set_help "Usage: gcm p2p register [options]"
    cli_define_option "bootstrap_file" "-b|--bootstrap-secret-file" \
        "Path to bootstrap secret file" 1
    cli_define_option "control_url" "-u|--control-url" \
        "Control-plane base URL" 1
    cli_define_option "device_id" "-d|--device-id" \
        "Unique P2P device identifier" 1
    cli_define_option "control_file" "-e|--control-secret-file" \
        "Path to control secret file" 0 ""
    cli_define_option "p2p_hostname" "-H|--hostname" \
        "Internal P2P DNS hostname label" 0 ""
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq openssl wg ip
    with_flock "${GCM_STATE_DIR}/state.lock" \
        p2p_register_device "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${control_url}" "${device_id}" "${bootstrap_file}" "${control_file}" \
        "${p2p_hostname}"
}

_p2p_cmd_set_endpoint() {
    local ep_ip="" ep_port="" listen_port=""
    cli_reset
    cli_set_help "Usage: gcm p2p set-endpoint [options]"
    cli_define_option "ep_ip" "-i|--ip" \
        "Public unicast IPv4 endpoint or 'none' to clear" 1
    cli_define_option "listen_port" "-l|--listen-port" \
        "Local WireGuard listen port (1..65535)" 0 ""
    cli_define_option "ep_port" "-p|--port" \
        "Public endpoint port (1..65535; needed unless --ip none)" 0 ""
    cli_parse "$@"

    if [[ "${ep_ip}" != "none" ]]; then
        [[ -n "${ep_port}" ]] || die "Missing --port for --ip '${ep_ip}'."
    fi

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq wg ip
    with_flock "${GCM_STATE_DIR}/state.lock" \
        p2p_set_endpoint "${GCM_CONFIG_DIR}" "${ep_ip}" \
        "${ep_port}" "${listen_port}"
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
    register) _p2p_cmd_register "$@" ;;
    set-endpoint) _p2p_cmd_set_endpoint "$@" ;;
    sync) _p2p_cmd_sync "$@" ;;
    -h | --help | help) _p2p_usage ;;
    *) die "Unknown p2p action '${action}'. Run 'gcm p2p --help'." ;;
    esac
}
