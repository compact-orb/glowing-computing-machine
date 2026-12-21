# shellcheck shell=bash
# Standalone P2P SSE peer sync client and shared snapshot/HTTP helpers.

[[ -n "${_GCM_P2P_SYNC_LOADED:-}" ]] && return 0
readonly _GCM_P2P_SYNC_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_p2ps_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_p2ps_self%/*}"
    unset _gcm_p2ps_self
fi
if [[ -z "${_GCM_COMMON_LOADED:-}" ]]; then
    # shellcheck source=../lib/common.sh
    source "${GCM_LIB_DIR}/common.sh"
fi
if [[ -z "${_GCM_CONFIG_LOADED:-}" ]]; then
    # shellcheck source=../lib/config.sh
    source "${GCM_LIB_DIR}/config.sh"
fi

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

_p2p_cleanup_tmp() {
    local dir="${1:-}"
    local trap_handle="${2:-}"
    if [[ -n "${dir}" ]]; then
        force_remove "${dir}"
    fi
    if [[ -n "${trap_handle}" ]]; then
        gcm_disarm_trap "${trap_handle}"
    fi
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
    # shellcheck disable=SC2034
    P2P_DEVICE_ID=""
    # shellcheck disable=SC2034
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
            _p2p_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
            return 78
        else
            log_warn "SSE disconnected (HTTP ${exit_code}, id=${srv_rid});" \
                "retrying in ~${delay_sec}s"
            _p2p_write_sync_state "${run_dir}" "${last_rev}" "backoff" \
                "${exit_code:-0}" "${srv_rid}"
        fi

        _p2p_cleanup_tmp "${tmp_dir}" "${tmp_trap}"

        _p2p_backoff_sleep "${delay_sec}"
        delay_sec=$((delay_sec * 2))
        ((delay_sec > 60)) && delay_sec=60
    done
}

_p2p_cmd_sync() {
    cli_reset
    cli_set_help "Usage: gcm p2p sync [options]"
    cli_parse "$@"
    require_commands curl jq openssl
    p2p_sync_loop "${GCM_CONFIG_DIR}"
}
