# shellcheck shell=bash
# P2P enrollment, endpoint publishing, port rotation, and host teardown.

[[ -n "${_GCM_P2P_LIFECYCLE_LOADED:-}" ]] && return 0
readonly _GCM_P2P_LIFECYCLE_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_p2pl_self="$(realpath "${BASH_SOURCE[0]}")"
    GCM_LIB_DIR="${_gcm_p2pl_self%/*}"
    unset _gcm_p2pl_self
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
if [[ -z "${_GCM_WS_API_LOADED:-}" ]]; then
    # shellcheck source=../lib/windscribe_api.sh
    source "${GCM_LIB_DIR}/windscribe_api.sh"
fi
if [[ -z "${_GCM_WG_LINK_LOADED:-}" ]]; then
    # shellcheck source=../lib/wg_link.sh
    source "${GCM_LIB_DIR}/wg_link.sh"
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

_p2p_write_env() {
    local cfg_dir="${1:?missing config dir}"
    local content
    printf -v content '%s\n%s\n%s\n' \
        "CONTROL_URL=${CONTROL_URL}" \
        "P2P_ASSIGNED_IP=${P2P_ASSIGNED_IP}" \
        "P2P_DEVICE_ID=${P2P_DEVICE_ID}"
    write_file_atomic "${cfg_dir}/p2p.env" "0640" "${content}"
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

_p2p_sync_apps_root_nft() {
    local cfg_dir="$1"
    local use_lock="${2:-0}"
    compgen -G "${GCM_APPS_RUN_DIR:-/run/gcm/apps}/*.json" >/dev/null ||
        return 0
    if [[ -z "${_GCM_APPS_PF_LOADED:-}" ]] &&
        ! declare -F _app_sync_root_nft >/dev/null 2>&1; then
        # shellcheck source=../lib/apps_pf.sh
        source "${GCM_LIB_DIR}/apps_pf.sh"
    fi
    if ((use_lock == 1)); then
        with_flock "${GCM_APPS_LOCK:-/run/gcm/apps.lock}" \
            _app_sync_root_nft "${cfg_dir}"
    else
        _app_sync_root_nft "${cfg_dir}"
    fi
}

_p2p_ensure_reconciler() {
    if [[ -z "${_GCM_RECONCILER_LOADED:-}" ]] &&
        ! declare -F _p2p_sync_endpoint >/dev/null 2>&1; then
        # shellcheck source=../lib/reconciler.sh
        source "${GCM_LIB_DIR}/reconciler.sh"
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
    # shellcheck disable=SC2034
    local GCM_CURL_FORCE_IPV4=0
    if [[ "$(gcm_runtime_mode)" == "direct_wan" ]]; then
        ep_mode="direct"
        # shellcheck disable=SC2034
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

    _p2p_cleanup_tmp "${tmp_dir}" "${tmp_trap}"

    if command -v systemctl >/dev/null 2>&1 &&
        systemctl is-active --quiet gcm-tunnel.service 2>/dev/null; then
        systemctl restart gcm-sync.service ||
            log_warn "Failed to restart gcm-sync.service;" \
                "check 'systemctl status gcm-sync.service'."
        systemctl start --no-block gcm-reconcile.service 2>/dev/null || true
    fi
    _p2p_sync_apps_root_nft "${cfg_dir}" 1

    log_info "Registered ${device_id} (${assigned_ip}, rev=${rev}," \
        "req=${srv_req_id})"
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
        _p2p_cleanup_tmp "${_pe_tmp}" "${_pe_trap}"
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
        _p2p_cleanup_tmp "${_pe_tmp}" "${_pe_trap}"
        return 1
    fi
    _pe_rev="$(jq -r '.revision // 0' "${_pe_resp}" 2>/dev/null || printf '0')"
    _pe_res_ip="$(jq -r '.endpoint_ip // empty' "${_pe_resp}" 2>/dev/null ||
        printf '')"
    if [[ ! "${_pe_rev}" =~ ^[0-9]+$ ]]; then
        log_warn "Endpoint response has invalid revision (req=${_pe_srid})."
        _p2p_cleanup_tmp "${_pe_tmp}" "${_pe_trap}"
        return 1
    fi
    if [[ "${_pe_mode}" == "direct" ]]; then
        if ! _p2p_is_valid_unicast_ipv4 "${_pe_res_ip}"; then
            log_warn "Direct endpoint response missing valid endpoint_ip" \
                "(req=${_pe_srid})."
            _p2p_cleanup_tmp "${_pe_tmp}" "${_pe_trap}"
            return 1
        fi
    else
        _pe_res_ip="${_pe_res_ip:-${_pe_ep_ip}}"
        if ! _p2p_is_valid_unicast_ipv4 "${_pe_res_ip}"; then
            log_warn "EPF endpoint response missing valid endpoint_ip" \
                "(req=${_pe_srid})."
            _p2p_cleanup_tmp "${_pe_tmp}" "${_pe_trap}"
            return 1
        fi
    fi
    _p2p_cleanup_tmp "${_pe_tmp}" "${_pe_trap}"

    if [[ -n "${_pe_out_ip}" ]]; then
        printf -v "${_pe_out_ip}" '%s' "${_pe_res_ip}"
    fi
    log_info "Published P2P endpoint (${_pe_mode})" \
        "${_pe_res_ip}:${_pe_ep_port} (rev=${_pe_rev}, req=${_pe_srid})"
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
        # shellcheck disable=SC2034
        local GCM_CURL_FORCE_IPV4=0
        if [[ "$(gcm_runtime_mode)" == "direct_wan" ]]; then
            # shellcheck disable=SC2034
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
            _p2p_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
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
            _p2p_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
            die "Unregister rejected (HTTP ${hc}, req=${srid}): ${em}." \
                "Local credentials preserved."
        fi
        _p2p_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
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
        rules_install 0 "${has_v6}"
        if [[ -n "${i_v4}" ]] && ((${#api_ips[@]} > 0)); then
            local _api_host=""
            IFS='|' read -r _api_host api_port < <(_api_host_and_port)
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
        _del_rules_for_prefs 100 101
        dns_revert "${GCM_IF_P2P:-wg-p2p}" || true
        if command -v systemctl >/dev/null 2>&1; then
            systemctl stop gcm-unbound.service 2>/dev/null || true
        fi
        force_remove "${GCM_UNBOUND_CONF:-/run/gcm/unbound.conf}"
    fi
    _p2p_sync_apps_root_nft "${cfg_dir}" 0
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
    _p2p_ensure_reconciler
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
    _p2p_ensure_reconciler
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
