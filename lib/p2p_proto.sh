# shellcheck shell=bash
# Shared P2P protocol helpers: secret reading, HTTP header parsing, snapshot
# validation, and sync directory seeding.

[[ -n "${_GCM_P2P_PROTO_LOADED:-}" ]] && return 0
readonly _GCM_P2P_PROTO_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    if [[ ! -L "${BASH_SOURCE[0]}" &&
        -r "${BASH_SOURCE[0]%/*}/lib_dir.sh" ]]; then
        # shellcheck source=../lib/lib_dir.sh
        source "${BASH_SOURCE[0]%/*}/lib_dir.sh"
    else
        _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
        unset _gcm_self
    fi
fi
if [[ -z "${_GCM_COMMON_LOADED:-}" ]]; then
    # shellcheck source=../lib/common.sh
    source "${GCM_LIB_DIR}/common.sh"
fi
if [[ -z "${_GCM_CONFIG_LOADED:-}" ]]; then
    # shellcheck source=../lib/config.sh
    source "${GCM_LIB_DIR}/config.sh"
fi

p2p_read_secret_file() {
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

p2p_parse_http_code() {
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

p2p_parse_req_id() {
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

readonly _P2P_JQ_VALIDATE_SNAPSHOT="${_GCM_JQ_VALIDATE_DEFS}"'
    def valid_peer:
        type == "object" and
        (.device_id | valid_hostname_label) and
        (.wg_p2p_pubkey | valid_b64_key) and
        ((if (.assigned_ip | type) == "string" then
            (.assigned_ip | rtrimstr("/32"))
        else null end | parse_ipv4) as $ai |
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
            (.p2p_port | valid_port)
        )) and
        (.dns == null or (
            (.dns | type) == "object" and
            (.dns.domain == null or .dns.domain == "" or
                (.dns.domain | valid_dns_domain)) and
            (.dns.upstreams == null or (
                (.dns.upstreams | type) == "array" and
                all(.dns.upstreams[]; valid_dns_upstream)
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
    tojson
'

p2p_validate_and_filter_snapshot() {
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

    jq -e -r -s \
        --arg own "${own_pub}" \
        --argjson net_int "${net_int}" \
        --argjson host_size "${host_size}" \
        "${_P2P_JQ_VALIDATE_SNAPSHOT}" <<<"${raw_json}" 2>/dev/null || return 1
}

p2p_seed_sync_dirs() {
    local snap_json="${1:?missing snapshot json}"
    local revision="${2:?missing revision}"
    local def_state def_run
    def_state="$(gcm_default_sync_state_dir)"
    def_run="$(gcm_default_sync_run_dir)"
    local state_dir="${GCM_SYNC_STATE_DIR:-${def_state}}"
    local run_dir="${GCM_SYNC_RUN_DIR:-${def_run}}"

    if gcm_is_android ||
        [[ -n "${GCM_SYNC_STATE_DIR:-}" || -d "${state_dir}" ]]; then
        write_file_atomic "${state_dir}/peers.json" "0644" "${snap_json}"$'\n'
        write_file_atomic "${state_dir}/last_event_id" "0644" \
            "${revision}"$'\n'
    fi
    if gcm_is_android ||
        [[ -n "${GCM_SYNC_RUN_DIR:-}" || -d "${run_dir}" ]]; then
        write_file_atomic "${run_dir}/peers.json" "0644" "${snap_json}"$'\n'
    fi
}

p2p_notify_android_supervisor() {
    gcm_is_android || return 0
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    local sup_pid=""
    if gcm_pidfile_matches "${run_dir}/supervisor.pid" "gcm" sup_pid; then
        kill -USR1 "${sup_pid}" 2>/dev/null || true
    fi
}
