# shellcheck shell=bash
# Control-plane enrollment, endpoint updates, and SSE peer sync client.

[[ -n "${_GCM_P2P_CONTROL_LOADED:-}" ]] && return 0
readonly _GCM_P2P_CONTROL_LOADED=1

_p2p_read_secret_file() {
    local path="${1:?missing secret file path}"
    [[ -r "${path}" ]] || die "Cannot read secret file: ${path}"
    local val
    val="$(cat "${path}")"
    while [[ -n "${val}" ]] &&
        [[ "${val: -1}" == $'\n' || "${val: -1}" == $'\r' ]]; do
        val="${val%?}"
    done
    [[ -n "${val}" ]] || die "Secret file is empty: ${path}"
    printf '%s' "${val}"
}

_p2p_is_valid_unicast_ipv4() {
    local ip_str="${1:-}"
    local ip_int
    ip_int="$(ipv4_to_int "${ip_str}")" || return 1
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
    ip_int="$(ipv4_to_int "${ip_str}")" || return 1
    net_int="$(ipv4_to_int "${net_str}")" || return 1
    local host_bits=$((32 - 10#${prefix}))
    local host_mask=$(((1 << host_bits) - 1))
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
    content="$(
        printf 'CDN_URL=%s\n' "${CDN_URL}"
        printf 'P2P_DEVICE_ID=%s\n' "${P2P_DEVICE_ID}"
        printf 'P2P_ASSIGNED_IP=%s\n' "${P2P_ASSIGNED_IP}"
        printf 'P2P_LISTEN_PORT=%s\n' "${P2P_LISTEN_PORT}"
        printf 'P2P_ENDPOINT_IP=%s\n' "${P2P_ENDPOINT_IP}"
        printf 'P2P_ENDPOINT_PORT=%s\n' "${P2P_ENDPOINT_PORT}"
    )"
    printf '%s\n' "${content}" | write_file_atomic "${cfg_dir}/p2p.env" "0640"
}

_p2p_parse_http_code() {
    local hdr_file="${1:?missing header file}"
    [[ -r "${hdr_file}" ]] || {
        printf '0'
        return 0
    }
    local code
    code="$(awk '/^HTTP\//{c=$2} END{print c+0}' "${hdr_file}" 2>/dev/null)"
    printf '%s' "${code:-0}"
}

_p2p_parse_req_id() {
    local hdr_file="${1:?missing header file}"
    local fallback="${2:-}"
    [[ -r "${hdr_file}" ]] || {
        printf '%s' "${fallback}"
        return 0
    }
    local rid
    rid="$(
        awk '
            BEGIN{IGNORECASE=1}
            /^x-request-id:/{
                sub(/^[^:]*:[[:space:]]*/, "");
                gsub(/[^A-Za-z0-9._-]/, "");
                val=substr($0, 1, 64)
            }
            END{print val}
        ' "${hdr_file}" 2>/dev/null
    )"
    printf '%s' "${rid:-${fallback}}"
}

_p2p_curl_common_args() {
    local -n _out_args="$1"
    _out_args=()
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

_p2p_http_post() {
    local url="${1:?missing url}"
    local edge_secret="${2:?missing edge secret}"
    local bearer="${3:?missing bearer}"
    local payload="${4:?missing payload}"
    local out_body="${5:?missing body file}"
    local out_hdrs="${6:?missing hdr file}"
    local req_id="${7:?missing req id}"

    local -a extra_args=()
    _p2p_curl_common_args extra_args

    curl \
        --config <(
            printf 'url = "%s"\n' "${url}"
            printf 'header = "X-Edge-Secret: %s"\n' "${edge_secret}"
            printf 'header = "Authorization: Bearer %s"\n' "${bearer}"
            printf 'header = "X-Request-Id: %s"\n' "${req_id}"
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
                (.peers | type) == "array"
            ) |
            {
                schema_version: 1,
                revision: .revision,
                peers: [.peers[] | select((.wg_p2p_pubkey // "") != $own)]
            }
        ' <<<"${raw_json}" 2>/dev/null
    )" || return 1
    [[ -n "${filtered}" ]] || return 1

    local rows
    rows="$(
        jq -r '
            .peers[] |
            [
                (.device_id // ""),
                (.wg_p2p_pubkey // ""),
                (.assigned_ip // ""),
                (.endpoint_ip // ""),
                ((.endpoint_port // "") | tostring)
            ] | join("|")
        ' <<<"${filtered}" 2>/dev/null
    )" || return 1

    local did pub aip ep_ip ep_port
    while IFS='|' read -r did pub aip ep_ip ep_port; do
        [[ -n "${did}${pub}${aip}${ep_ip}${ep_port}" ]] || continue
        _p2p_is_valid_device_id "${did}" || return 1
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

    printf '%s\n' "${filtered}"
}

_p2p_write_sync_state() {
    local run_dir="${1:?missing run dir}"
    local revision="${2:-0}"
    local status="${3:-backoff}"
    local http_code="${4:-0}"
    local req_id="${5:-}"
    local state_json
    state_json="$(
        jq -n -c \
            --argjson rev "${revision}" \
            --arg st "${status}" \
            --argjson code "${http_code}" \
            --arg rid "${req_id}" \
            '{
                schema_version: 1,
                revision: $rev,
                status: $st,
                http_code: $code,
                request_id: $rid
            }'
    )"
    printf '%s\n' "${state_json}" |
        write_file_atomic "${run_dir}/state.json" "0644"
}

_p2p_seed_sync_dirs() {
    local snap_json="${1:?missing snapshot json}"
    local revision="${2:?missing revision}"
    local state_dir="${GCM_SYNC_STATE_DIR:-/var/lib/gcm-sync}"
    local run_dir="${GCM_SYNC_RUN_DIR:-/run/gcm-sync}"

    if [[ -n "${GCM_SYNC_STATE_DIR:-}" || -d "${state_dir}" ]]; then
        printf '%s\n' "${snap_json}" |
            write_file_atomic "${state_dir}/peers.json" "0644"
        printf '%s\n' "${revision}" |
            write_file_atomic "${state_dir}/last_event_id" "0644"
    fi
    if [[ -n "${GCM_SYNC_RUN_DIR:-}" || -d "${run_dir}" ]]; then
        printf '%s\n' "${snap_json}" |
            write_file_atomic "${run_dir}/peers.json" "0644"
    fi
}

p2p_register_device() {
    local cfg_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local cdn_url="${3:?missing cdn url}"
    local device_id="${4:?missing device id}"
    local bootstrap_file="${5:?missing bootstrap secret file}"
    local edge_file="${6:-}"

    cdn_url="${cdn_url%/}"
    [[ "${cdn_url}" =~ ^https?://[^[:space:]]+$ ]] ||
        die "Invalid --cdn-url: ${cdn_url}"
    _p2p_is_valid_device_id "${device_id}" ||
        die "Invalid --device-id: ${device_id}"

    if [[ "${GCM_P2P_REQUIRE_INET:-1}" == "1" ]] &&
        ((${GCM_DRY_RUN:-0} == 0)); then
        if ! ip link show dev ws-inet >/dev/null 2>&1; then
            die "ws-inet is not active; run 'gcm connect' first."
        fi
    fi

    if [[ -z "${edge_file}" ]]; then
        edge_file="${cfg_dir}/edge.secret"
    fi
    local bootstrap_secret edge_secret
    bootstrap_secret="$(_p2p_read_secret_file "${bootstrap_file}")"
    edge_secret="$(_p2p_read_secret_file "${edge_file}")"

    config_load "${cfg_dir}"
    config_load_p2p "${cfg_dir}"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would register ${device_id} at" \
            "${cdn_url}/v1/register"
        return 0
    fi

    local key_file="${cfg_dir}/wg_p2p.key"
    local pub_file="${cfg_dir}/wg_p2p.pub"
    if [[ ! -r "${key_file}" ]]; then
        local priv pub
        priv="$(wg genkey)"
        pub="$(printf '%s' "${priv}" | wg pubkey)"
        write_secret_file "${key_file}" "0600" "${priv}"$'\n'
        write_secret_file "${pub_file}" "0600" "${pub}"$'\n'
    elif [[ ! -r "${pub_file}" ]]; then
        local pub
        pub="$(wg pubkey <"${key_file}")"
        write_secret_file "${pub_file}" "0600" "${pub}"$'\n'
    fi

    local wg_pub
    wg_pub="$(tr --delete '\r\n ' <"${pub_file}")"
    is_valid_b64_key "${wg_pub}" || die "Invalid wg_p2p.pub key"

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
            --arg pub "${wg_pub}" \
            --argjson eip "${ep_ip_json}" \
            --argjson eport "${ep_port_json}" \
            '{
                schema_version: 1,
                device_id: $did,
                wg_p2p_pubkey: $pub,
                endpoint_ip: $eip,
                endpoint_port: $eport
            }'
    )"

    local tmp_dir resp_file hdr_file req_id
    tmp_dir="$(gcm_mktemp_dir)"
    resp_file="${tmp_dir}/register.json"
    hdr_file="${tmp_dir}/register.hdr"
    req_id="$(generate_uuid)"

    _p2p_http_post "${cdn_url}/v1/register" "${edge_secret}" \
        "${bootstrap_secret}" "${payload}" "${resp_file}" "${hdr_file}" \
        "${req_id}" || die "POST ${cdn_url}/v1/register failed"

    local http_code srv_req_id
    http_code="$(_p2p_parse_http_code "${hdr_file}")"
    srv_req_id="$(_p2p_parse_req_id "${hdr_file}" "${req_id}")"
    if [[ "${http_code}" != "200" ]]; then
        local err_msg
        err_msg="$(jq -r '.message // .error // "unknown error"' \
            "${resp_file}" 2>/dev/null || cat "${resp_file}")"
        die "Registration failed (HTTP ${http_code}, id=${srv_req_id}):" \
            "${err_msg}"
    fi

    local assigned_ip bearer_tok rev
    assigned_ip="$(jq -r '.assigned_ip // empty' "${resp_file}")"
    bearer_tok="$(jq -r '.bearer_token // empty' "${resp_file}")"
    rev="$(jq -r '.revision // empty' "${resp_file}")"

    is_valid_ipv4 "${assigned_ip}" &&
        _p2p_ip_in_subnet "${assigned_ip}" "${P2P_SUBNET}" ||
        die "Server returned assigned_ip outside ${P2P_SUBNET}: ${assigned_ip}"
    [[ -n "${bearer_tok}" && "${rev}" =~ ^[0-9]+$ ]] ||
        die "Malformed registration response"

    local raw_snap filtered_snap
    raw_snap="$(
        jq -c '{schema_version: 1, revision: .revision, peers: .peers}' \
            "${resp_file}"
    )"
    filtered_snap="$(
        _p2p_validate_and_filter_snapshot "${raw_snap}" "${wg_pub}" \
            "${P2P_SUBNET}"
    )" || die "Registration peer snapshot failed validation"

    write_secret_file "${cfg_dir}/edge.secret" "0600" "${edge_secret}"
    write_secret_file "${cfg_dir}/p2p.token" "0600" "${bearer_tok}"

    CDN_URL="${cdn_url}"
    P2P_DEVICE_ID="${device_id}"
    P2P_ASSIGNED_IP="${assigned_ip}"
    _p2p_write_env "${cfg_dir}"

    printf '%s\n' "${filtered_snap}" |
        write_file_atomic "${state_dir}/peers.json" "0644"
    _p2p_seed_sync_dirs "${filtered_snap}" "${rev}"

    if command -v systemctl >/dev/null 2>&1 &&
        systemctl is-active --quiet gcm-tunnel.service 2>/dev/null; then
        systemctl restart gcm-sync.service ||
            log_warn "Failed to restart gcm-sync.service"
        systemctl try-restart gcm-reconcile.service || true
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
    [[ -n "${P2P_DEVICE_ID}" && -n "${CDN_URL}" ]] ||
        die "Device not registered; run 'gcm p2p register' first."

    if [[ "${ep_ip}" == "none" ]]; then
        [[ -z "${ep_port}" ]] ||
            die "--port cannot be specified with --ip none"
        if [[ -n "${listen_port}" ]]; then
            is_valid_port "${listen_port}" ||
                die "Invalid --listen-port: ${listen_port}"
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
        die "Invalid unicast IPv4 --ip: ${ep_ip}"
    is_valid_port "${ep_port}" ||
        die "Invalid --port (1..65535): ${ep_port}"
    [[ -n "${listen_port}" ]] || listen_port="${ep_port}"
    is_valid_port "${listen_port}" ||
        die "Invalid --listen-port (1..65535): ${listen_port}"

    local edge_secret bearer_tok
    edge_secret="$(_p2p_read_secret_file "${cfg_dir}/edge.secret")"
    bearer_tok="$(_p2p_read_secret_file "${cfg_dir}/p2p.token")"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would set wg-p2p ListenPort=${listen_port} and" \
            "POST ${ep_ip}:${ep_port} to ${CDN_URL}/v1/endpoint"
        return 0
    fi

    if ip link show dev wg-p2p >/dev/null 2>&1; then
        wg set wg-p2p listen-port "${listen_port}"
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
    tmp_dir="$(gcm_mktemp_dir)"
    resp_file="${tmp_dir}/endpoint.json"
    hdr_file="${tmp_dir}/endpoint.hdr"
    req_id="$(generate_uuid)"

    _p2p_http_post "${CDN_URL%/}/v1/endpoint" "${edge_secret}" "${bearer_tok}" \
        "${payload}" "${resp_file}" "${hdr_file}" "${req_id}" ||
        die "POST ${CDN_URL%/}/v1/endpoint failed"

    local http_code srv_req_id rev
    http_code="$(_p2p_parse_http_code "${hdr_file}")"
    srv_req_id="$(_p2p_parse_req_id "${hdr_file}" "${req_id}")"
    if [[ "${http_code}" != "200" ]]; then
        local err_msg
        err_msg="$(jq -r '.message // .error // "unknown error"' \
            "${resp_file}" 2>/dev/null || cat "${resp_file}")"
        die "Endpoint update failed (HTTP ${http_code}, id=${srv_req_id}):" \
            "${err_msg}"
    fi
    rev="$(jq -r '.revision // 0' "${resp_file}" 2>/dev/null || printf '0')"

    P2P_ENDPOINT_IP="${ep_ip}"
    P2P_ENDPOINT_PORT="${ep_port}"
    P2P_LISTEN_PORT="${listen_port}"
    _p2p_write_env "${cfg_dir}"

    log_info "Updated endpoint ${ep_ip}:${ep_port} (listen=${listen_port}," \
        "rev=${rev}, req=${srv_req_id})"
}

_p2p_resolve_sync_cred() {
    local cred_name="$1"
    local cfg_fallback="$2"
    if [[ -n "${CREDENTIALS_DIRECTORY:-}" ]] &&
        [[ -r "${CREDENTIALS_DIRECTORY}/${cred_name}" ]]; then
        printf '%s' "${CREDENTIALS_DIRECTORY}/${cred_name}"
        return 0
    fi
    printf '%s' "${cfg_fallback}"
}

_p2p_backoff_sleep() {
    local base_sec="${1:?missing base delay}"
    local max_ms=$((base_sec * 1250))
    local min_ms=$((base_sec * 750))
    local span=$((max_ms - min_ms + 1))
    local wait_ms=$((min_ms + (RANDOM % span)))
    local whole=$((wait_ms / 1000))
    local frac=$((wait_ms % 1000))
    sleep "$(printf '%d.%03d' "${whole}" "${frac}")"
}

p2p_sync_loop() {
    local cfg_dir="${1:?missing config dir}"
    local def_state="${STATE_DIRECTORY:-/var/lib/gcm-sync}"
    local state_dir="${GCM_SYNC_STATE_DIR:-${def_state}}"
    local run_dir="${GCM_SYNC_RUN_DIR:-${RUNTIME_DIRECTORY:-/run/gcm-sync}}"

    local edge_p tok_p cfg_env_p p2p_env_p pub_p
    edge_p="$(_p2p_resolve_sync_cred "edge_secret" "${cfg_dir}/edge.secret")"
    tok_p="$(_p2p_resolve_sync_cred "p2p_token" "${cfg_dir}/p2p.token")"
    cfg_env_p="$(_p2p_resolve_sync_cred "config_env" "${cfg_dir}/config.env")"
    p2p_env_p="$(_p2p_resolve_sync_cred "p2p_env" "${cfg_dir}/p2p.env")"
    pub_p="$(_p2p_resolve_sync_cred "wg_p2p_pub" "${cfg_dir}/wg_p2p.pub")"

    local edge_secret bearer_tok own_pub
    edge_secret="$(_p2p_read_secret_file "${edge_p}")"
    bearer_tok="$(_p2p_read_secret_file "${tok_p}")"
    own_pub="$(tr --delete '\r\n ' <"${pub_p}")"
    is_valid_b64_key "${own_pub}" || die "Invalid wg_p2p_pub credential"

    config_set_defaults
    parse_env_allowlist "${cfg_env_p}" "${_GCM_CONFIG_KEYS_RE}"
    _validate_p2p_subnet "${P2P_SUBNET}" ||
        die "Invalid P2P_SUBNET in config.env: ${P2P_SUBNET}"

    CDN_URL=""
    P2P_DEVICE_ID=""
    P2P_ASSIGNED_IP=""
    P2P_LISTEN_PORT=""
    P2P_ENDPOINT_IP=""
    P2P_ENDPOINT_PORT=""
    parse_env_allowlist "${p2p_env_p}" "${_GCM_P2P_KEYS_RE}"
    [[ -n "${CDN_URL}" ]] || die "Missing CDN_URL in p2p.env"

    mkdir --parents "${state_dir}" "${run_dir}"

    local last_rev=0
    if [[ -r "${state_dir}/peers.json" ]]; then
        local cached
        cached="$(cat "${state_dir}/peers.json")"
        if _p2p_validate_and_filter_snapshot "${cached}" "${own_pub}" \
            "${P2P_SUBNET}" >/dev/null 2>&1; then
            printf '%s\n' "${cached}" |
                write_file_atomic "${run_dir}/peers.json" "0644"
            last_rev="$(jq -r '.revision // 0' "${state_dir}/peers.json")"
        fi
    fi
    if [[ -r "${state_dir}/last_event_id" ]]; then
        local file_rev
        file_rev="$(tr --delete '\r\n ' <"${state_dir}/last_event_id")"
        if [[ "${file_rev}" =~ ^[0-9]+$ ]]; then
            last_rev="${file_rev}"
        fi
    fi

    local delay_sec=2
    local events_url="${CDN_URL%/}/v1/events"
    local -a extra_args=()
    _p2p_curl_common_args extra_args

    while true; do
        local tmp_dir fifo hdr_file req_id
        tmp_dir="$(gcm_mktemp_dir)"
        fifo="${tmp_dir}/sse.fifo"
        hdr_file="${tmp_dir}/sse.hdr"
        req_id="$(generate_uuid)"
        mkfifo --mode=0600 "${fifo}"

        local -a curl_cfg=(
            "url = \"${events_url}\""
            "header = \"X-Edge-Secret: ${edge_secret}\""
            "header = \"Authorization: Bearer ${bearer_tok}\""
            "header = \"X-Request-Id: ${req_id}\""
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
        gcm_push_trap "kill ${curl_pid} 2>/dev/null || true"

        local sse_fd
        exec {sse_fd}<"${fifo}"

        local ev_id="" ev_name="" ev_data="" line="" got_ok=0
        local srv_req_id="${req_id}"
        while IFS= read -r line <&"${sse_fd}"; do
            line="${line%$'\r'}"
            if ((got_ok == 0)); then
                local hc
                hc="$(_p2p_parse_http_code "${hdr_file}")"
                if [[ "${hc}" == "200" ]]; then
                    got_ok=1
                    srv_req_id="$(_p2p_parse_req_id "${hdr_file}" "${req_id}")"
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
                        last_rev="${new_rev}"
                        printf '%s\n' "${clean_snap}" |
                            write_file_atomic "${state_dir}/peers.json" "0644"
                        printf '%s\n' "${clean_snap}" |
                            write_file_atomic "${run_dir}/peers.json" "0644"
                        printf '%s\n' "${new_rev}" |
                            write_file_atomic "${state_dir}/last_event_id" \
                                "0644"
                        _p2p_write_sync_state "${run_dir}" "${new_rev}" \
                            "ok" 200 "${srv_req_id}"
                        delay_sec=2
                        log_debug "Applied snapshot rev=${new_rev}"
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

        eval "exec ${sse_fd}<&-"
        wait "${curl_pid}" 2>/dev/null || true
        gcm_pop_trap

        local exit_code srv_rid
        exit_code="$(_p2p_parse_http_code "${hdr_file}")"
        srv_rid="$(_p2p_parse_req_id "${hdr_file}" "${req_id}")"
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

        rm --force --recursive "${tmp_dir}"
        gcm_pop_trap

        _p2p_backoff_sleep "${delay_sec}"
        delay_sec=$((delay_sec * 2))
        ((delay_sec > 60)) && delay_sec=60
    done
}

_p2p_usage() {
    cat <<'EOF'
Usage: gcm p2p <action> [options]

Actions:
  register      Enroll host wg-p2p key and obtain control bearer token
  set-endpoint  Update local ListenPort and publish Windscribe EPF endpoint
  sync          Stream GET /v1/events SSE snapshots into peers.json
EOF
}

_p2p_cmd_register() {
    local bootstrap_file="" cdn_url="" device_id="" edge_file=""
    while (($# > 0)); do
        case "$1" in
        --bootstrap-secret-file)
            (($# >= 2)) || die "--bootstrap-secret-file requires an argument"
            bootstrap_file="$2"
            shift 2
            ;;
        --cdn-url)
            (($# >= 2)) || die "--cdn-url requires an argument"
            cdn_url="$2"
            shift 2
            ;;
        --device-id)
            (($# >= 2)) || die "--device-id requires an argument"
            device_id="$2"
            shift 2
            ;;
        --edge-secret-file)
            (($# >= 2)) || die "--edge-secret-file requires an argument"
            edge_file="$2"
            shift 2
            ;;
        --help)
            printf 'Usage: gcm p2p register --bootstrap-secret-file <p> '
            printf '%s\n' \
                '--cdn-url <u> --device-id <id> [--edge-secret-file <p>]'
            return 0
            ;;
        *) die "Unknown p2p register option: $1" ;;
        esac
    done

    [[ -n "${cdn_url}" ]] || die "Missing --cdn-url"
    [[ -n "${device_id}" ]] || die "Missing --device-id"
    [[ -n "${bootstrap_file}" ]] || die "Missing --bootstrap-secret-file"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq openssl wg ip
    with_flock "${GCM_STATE_DIR}/state.lock" \
        p2p_register_device "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${cdn_url}" "${device_id}" "${bootstrap_file}" "${edge_file}"
}

_p2p_cmd_set_endpoint() {
    local ep_ip="" ep_port="" listen_port=""
    while (($# > 0)); do
        case "$1" in
        --help)
            printf 'Usage: gcm p2p set-endpoint --ip <ipv4|none> '
            printf '[--listen-port <1..65535>] [--port <1..65535>]\n'
            return 0
            ;;
        --ip)
            (($# >= 2)) || die "--ip requires an argument"
            ep_ip="$2"
            shift 2
            ;;
        --listen-port)
            (($# >= 2)) || die "--listen-port requires an argument"
            listen_port="$2"
            shift 2
            ;;
        --port)
            (($# >= 2)) || die "--port requires an argument"
            ep_port="$2"
            shift 2
            ;;
        *) die "Unknown p2p set-endpoint option: $1" ;;
        esac
    done

    [[ -n "${ep_ip}" ]] || die "Missing --ip"
    if [[ "${ep_ip}" != "none" ]]; then
        [[ -n "${ep_port}" ]] || die "Missing --port"
    fi

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq wg ip
    with_flock "${GCM_STATE_DIR}/state.lock" \
        p2p_set_endpoint "${GCM_CONFIG_DIR}" "${ep_ip}" \
        "${ep_port}" "${listen_port}"
}

_p2p_cmd_sync() {
    while (($# > 0)); do
        case "$1" in
        --help)
            printf 'Usage: gcm p2p sync\n'
            return 0
            ;;
        *) die "Unknown p2p sync option: $1" ;;
        esac
    done
    require_commands curl jq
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
    --help | help) _p2p_usage ;;
    *) die "Unknown p2p action: ${action}" ;;
    esac
}
