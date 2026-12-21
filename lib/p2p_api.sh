# shellcheck shell=bash
# P2P validation, direct-WAN UDP port selection, HTTP JSON POST, and endpoint
# publishing helpers shared by p2p_endpoint.sh and p2p_lifecycle.sh.

[[ -n "${_GCM_P2P_API_LOADED:-}" ]] && return 0
readonly _GCM_P2P_API_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="${BASH_SOURCE[0]}"
    if [[ "${_gcm_self}" == /*/* && ! -L "${_gcm_self}" &&
        "${_gcm_self}" != */../* && "${_gcm_self}" != */.. &&
        "${_gcm_self}" != */./* && "${_gcm_self}" != */. &&
        ! -L "${_gcm_self%/*}" ]]; then
        GCM_LIB_DIR="${_gcm_self%/*}"
    else
        _gcm_self="$(realpath "${_gcm_self}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
    fi
    unset _gcm_self
fi
if [[ -z "${_GCM_COMMON_LOADED:-}" ]]; then
    # shellcheck source=../lib/common.sh
    source "${GCM_LIB_DIR}/common.sh"
fi
if [[ -z "${_GCM_CONFIG_LOADED:-}" ]]; then
    # shellcheck source=../lib/config.sh
    source "${GCM_LIB_DIR}/config.sh"
fi
if [[ -z "${_GCM_P2P_SYNC_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_sync.sh
    source "${GCM_LIB_DIR}/p2p_sync.sh"
fi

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

_p2p_extract_http_error() {
    local -n _pehe_out="${1:?missing result assoc var}"
    local _pehe_file="${2:?missing resp file}"

    _pehe_out["err_code"]="unknown"
    _pehe_out["err_msg"]=""
    _pehe_out["err_detail"]="unknown error"
    _pehe_out["err_json"]="error"

    local -A _pehe_kv=()
    if jq_read_kv_map _pehe_kv \
        'if . == null then
            {error: "", message: "", detail: ""}
        elif type == "object" then
            {
                error: ((.error // "") | tostring),
                message: ((.message // "") | tostring),
                detail: ((.message // .error // "") | tostring)
            }
        else error("not object") end' "${_pehe_file}" 2>/dev/null; then
        local _pehe_e="${_pehe_kv["error"]:-}"
        local _pehe_m="${_pehe_kv["message"]:-}"
        local _pehe_d="${_pehe_kv["detail"]:-}"
        if [[ -n "${_pehe_e}" ]]; then
            _pehe_out["err_code"]="$(sanitize_log_value "${_pehe_e}" 256)"
        fi
        if [[ -n "${_pehe_m}" ]]; then
            _pehe_out["err_msg"]="$(sanitize_log_value "${_pehe_m}" 256)"
        fi
        if [[ -n "${_pehe_d}" ]]; then
            local _pehe_sd
            _pehe_sd="$(sanitize_log_value "${_pehe_d}" 256)"
            _pehe_out["err_detail"]="${_pehe_sd}"
            _pehe_out["err_json"]="${_pehe_sd}"
        fi
        return 0
    fi
    if [[ -r "${_pehe_file}" ]]; then
        local _pehe_raw=""
        _pehe_raw="$(head --bytes=512 "${_pehe_file}" 2>/dev/null || true)"
        if [[ -n "${_pehe_raw}" ]]; then
            _pehe_out["err_detail"]="$(sanitize_log_value "${_pehe_raw}" 256)"
        fi
    fi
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
    local -a curl_cfg=()
    curl_append_config_entry curl_cfg url "${url}"
    curl_append_config_entry curl_cfg header \
        "X-Control-Secret: ${control_secret}"
    curl_append_config_entry curl_cfg header "Authorization: Bearer ${bearer}"
    curl_append_config_entry curl_cfg header "X-Request-Id: ${req_id}"
    curl_append_config_entry curl_cfg header "Content-Type: application/json"

    local -a extra_args=()
    curl_common_args extra_args "${url}"

    curl \
        --config <(printf '%s\n' "${curl_cfg[@]}") \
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

_p2p_post_json() {
    local -n _pj_res="${1:?missing result assoc var}"
    local _pj_url="${2:?missing url}"
    local _pj_ctrl="${3:?missing control secret}"
    local _pj_bearer="${4:?missing bearer}"
    local _pj_payload="${5:?missing payload}"

    _pj_res["http_code"]="0"
    _pj_res["req_id"]=""
    _pj_res["body"]=""
    _pj_res["err_code"]="unknown"
    _pj_res["err_msg"]=""
    _pj_res["err_detail"]="unknown error"
    _pj_res["err_json"]="error"

    local _pj_tmp="" _pj_trap="" _pj_resp="" _pj_hdr="" _pj_req_id=""
    gcm_mktemp_dir _pj_tmp _pj_trap
    _pj_resp="${_pj_tmp}/resp.json"
    _pj_hdr="${_pj_tmp}/resp.hdr"
    generate_uuid _pj_req_id

    local _pj_rc=0 _pj_hc="0" _pj_srid="${_pj_req_id}" _pj_body=""
    _p2p_http_post "${_pj_url}" "${_pj_ctrl}" "${_pj_bearer}" "${_pj_payload}" \
        "${_pj_resp}" "${_pj_hdr}" "${_pj_req_id}" || _pj_rc=$?
    if ((_pj_rc == 0)); then
        _p2p_parse_http_code "${_pj_hdr}" _pj_hc
        _p2p_parse_req_id "${_pj_hdr}" "${_pj_req_id}" _pj_srid
        if [[ -r "${_pj_resp}" ]]; then
            if [[ "${_pj_hc}" == "200" ]]; then
                _pj_body="$(<"${_pj_resp}")"
            else
                _p2p_extract_http_error _pj_res "${_pj_resp}"
            fi
        fi
    fi

    _p2p_cleanup_tmp "${_pj_tmp}" "${_pj_trap}"

    _pj_res["http_code"]="${_pj_hc}"
    _pj_res["req_id"]="${_pj_srid}"
    _pj_res["body"]="${_pj_body}"
    return "${_pj_rc}"
}

_p2p_build_endpoint_payload() {
    local _bep_did="${1:?missing device id}"
    local _bep_mode="${2:?missing mode}"
    local _bep_ip="${3:-}"
    local _bep_port="${4:?missing port}"
    jq -n -c \
        --arg did "${_bep_did}" \
        --arg mode "${_bep_mode}" \
        --arg eip "${_bep_ip}" \
        --argjson eport "${_bep_port}" \
        '{
            schema_version: 1,
            device_id: $did,
            endpoint_mode: $mode,
            endpoint_ip: (if $mode == "direct" then null else $eip end),
            endpoint_port: $eport
        }'
}

_p2p_parse_endpoint_response() {
    local _per_body="${1:-}"
    local _per_mode="${2:?missing mode}"
    local _per_ep_ip="${3:-}"
    local _per_srid="${4:?missing req id}"
    local _per_rev_var="${5:?missing rev outvar}"
    local _per_ip_var="${6:?missing ip outvar}"

    local -A _per_kv=()
    if ! jq_read_kv_map _per_kv \
        'if type == "object" then
            {
                revision: ((.revision // 0) | tostring),
                endpoint_ip: ((.endpoint_ip // "") | tostring)
            }
        else error("expected object") end' <<<"${_per_body}" 2>/dev/null; then
        _per_kv["revision"]="0"
        _per_kv["endpoint_ip"]=""
    fi
    local _per_rev="${_per_kv["revision"]:-0}"
    local _per_res_ip="${_per_kv["endpoint_ip"]:-}"
    if [[ ! "${_per_rev}" =~ ^[0-9]+$ ]]; then
        log_warn "Endpoint response has invalid revision (req=${_per_srid})."
        return 1
    fi
    if [[ "${_per_mode}" == "direct" ]]; then
        if ! _p2p_is_valid_unicast_ipv4 "${_per_res_ip}"; then
            log_warn "Direct endpoint response missing valid endpoint_ip" \
                "(req=${_per_srid})."
            return 1
        fi
    else
        _per_res_ip="${_per_res_ip:-${_per_ep_ip}}"
        if ! _p2p_is_valid_unicast_ipv4 "${_per_res_ip}"; then
            log_warn "EPF endpoint response missing valid endpoint_ip" \
                "(req=${_per_srid})."
            return 1
        fi
    fi
    printf -v "${_per_rev_var}" '%s' "${_per_rev}"
    printf -v "${_per_ip_var}" '%s' "${_per_res_ip}"
}

p2p_publish_endpoint() {
    local _pe_cfg_dir="${1:?missing config dir}"
    local _pe_ep_ip="${2:-}"
    local _pe_ep_port="${3:?missing endpoint port}"
    local _pe_mode="${4:-epf}"
    local _pe_out_ip="${5:-}"
    # shellcheck disable=SC2034
    local GCM_CURL_FORCE_IPV4=0

    is_valid_port "${_pe_ep_port}" || {
        log_warn "Skipping P2P endpoint publish: invalid port" \
            "'${_pe_ep_port}'."
        return 1
    }
    if [[ "${_pe_mode}" == "direct" ]]; then
        # shellcheck disable=SC2034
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
    _pe_payload="$(
        _p2p_build_endpoint_payload "${P2P_DEVICE_ID}" "${_pe_mode}" \
            "${_pe_ep_ip}" "${_pe_ep_port}"
    )"
    local _pe_url="${CONTROL_URL%/}/v1/endpoint"
    local -A _pe_res=()
    if ! _p2p_post_json _pe_res "${_pe_url}" "${_pe_ctrl_sec}" "${_pe_tok}" \
        "${_pe_payload}"; then
        log_warn "POST ${_pe_url} failed; will retry."
        return 1
    fi

    local _pe_hc="${_pe_res["http_code"]}"
    local _pe_srid="${_pe_res["req_id"]}"
    if [[ "${_pe_hc}" != "200" ]]; then
        local _pe_ecode="${_pe_res["err_code"]}"
        local _pe_emsg="${_pe_res["err_msg"]}"
        log_warn "Endpoint update returned HTTP ${_pe_hc}" \
            "(error=${_pe_ecode}, req=${_pe_srid}${_pe_emsg:+, ${_pe_emsg}})."
        return 1
    fi
    local _pe_rev="" _pe_res_ip=""
    _p2p_parse_endpoint_response "${_pe_res["body"]}" "${_pe_mode}" \
        "${_pe_ep_ip}" "${_pe_srid}" _pe_rev _pe_res_ip || return 1

    if [[ -n "${_pe_out_ip}" ]]; then
        printf -v "${_pe_out_ip}" '%s' "${_pe_res_ip}"
    fi
    log_info "Published P2P endpoint (${_pe_mode})" \
        "${_pe_res_ip}:${_pe_ep_port} (rev=${_pe_rev}, req=${_pe_srid})"
}

_p2p_build_register_payload() {
    local did="${1:?missing device id}"
    local pub="${2:?missing wg pubkey}"
    local emode="${3:?missing endpoint mode}"
    jq -n -c \
        --arg did "${did}" \
        --arg pub "${pub}" \
        --arg emode "${emode}" \
        '{
            schema_version: 1,
            device_id: $did,
            wg_p2p_pubkey: $pub,
            endpoint_mode: $emode,
            endpoint_ip: null,
            endpoint_port: null
        }'
}

_p2p_register_parse_response() {
    local _rpr_body="${1:?missing response body}"
    local _rpr_pub="${2:?missing wg pubkey}"
    local -n _rpr_out="${3:?missing out assoc var}"
    _rpr_out=()

    local -A _rpr_kv=()
    jq_read_kv_map _rpr_kv \
        'if type == "object" then
            {
                assigned_ip: ((.assigned_ip // "") | tostring),
                bearer_token: ((.bearer_token // "") | tostring),
                revision: ((.revision // "") | tostring),
                raw_snap: ({
                    schema_version: 1,
                    revision: .revision,
                    dns: (.dns // null),
                    p2p_port: (.p2p_port // null),
                    peers: .peers
                } | tojson)
            }
        else error("expected object") end' <<<"${_rpr_body}" ||
        die "Malformed registration response (invalid JSON)."

    local _rpr_ip="${_rpr_kv["assigned_ip"]:-}"
    local _rpr_tok="${_rpr_kv["bearer_token"]:-}"
    local _rpr_rev="${_rpr_kv["revision"]:-}"
    is_valid_ipv4 "${_rpr_ip}" &&
        _p2p_ip_in_subnet "${_rpr_ip}" "${P2P_SUBNET}" ||
        die "Server returned assigned_ip outside ${P2P_SUBNET}:" \
            "$(sanitize_log_value "${_rpr_ip}")"
    [[ "${_rpr_tok}" =~ ^[A-Za-z0-9._~+/=-]+$ &&
        "${_rpr_rev}" =~ ^[0-9]+$ ]] ||
        die "Malformed registration response (invalid bearer_token/revision)."

    local _rpr_filtered=""
    _rpr_filtered="$(
        _p2p_validate_and_filter_snapshot "${_rpr_kv["raw_snap"]}" \
            "${_rpr_pub}" "${P2P_SUBNET}"
    )" || die "Registration peer snapshot failed validation."

    _rpr_out["assigned_ip"]="${_rpr_ip}"
    _rpr_out["bearer_token"]="${_rpr_tok}"
    _rpr_out["revision"]="${_rpr_rev}"
    _rpr_out["filtered_snap"]="${_rpr_filtered}"
}

_p2p_unregister_remote() {
    local cfg_dir="${1:?missing config dir}"
    local dev_label="${2:?missing device label}"

    if [[ -z "${CONTROL_URL}" || ! -r "${cfg_dir}/p2p.token" ]]; then
        die "Missing CONTROL_URL or p2p.token;" \
            "re-run with '--local-only' for offline cleanup."
    fi
    local ctrl_sec bearer_tok
    _p2p_read_secret_file "${cfg_dir}/control.secret" ctrl_sec
    _p2p_read_secret_file "${cfg_dir}/p2p.token" bearer_tok
    # shellcheck disable=SC2034
    local GCM_CURL_FORCE_IPV4=0
    if [[ "$(gcm_runtime_mode)" == "direct_wan" ]]; then
        # shellcheck disable=SC2034
        GCM_CURL_FORCE_IPV4=1
    fi

    local url="${CONTROL_URL%/}/v1/unregister"
    local -A res=()
    if ! _p2p_post_json res "${url}" "${ctrl_sec}" "${bearer_tok}" '{}'; then
        die "POST ${url} failed; local credentials preserved." \
            "Use '--local-only' for offline cleanup."
    fi
    local hc="${res["http_code"]}"
    local srid="${res["req_id"]}"
    if [[ "${hc}" == "200" ]]; then
        log_info "Unregistered ${dev_label} from control plane (req=${srid})."
    elif [[ "${hc}" == "401" ]]; then
        log_warn "Device ${dev_label} was already removed server-side" \
            "(HTTP 401, req=${srid}); cleaning local state."
    else
        die "Unregister rejected (HTTP ${hc}, req=${srid}):" \
            "${res["err_json"]}. Local credentials preserved."
    fi
}
