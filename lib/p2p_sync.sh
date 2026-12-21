# shellcheck shell=bash
# Standalone P2P SSE peer sync client and shared snapshot/HTTP helpers.

[[ -n "${_GCM_P2P_SYNC_LOADED:-}" ]] && return 0
readonly _GCM_P2P_SYNC_LOADED=1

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

# DNS/IPv6 helpers mirror lib/validate.sh (is_valid_dns_domain,
# ipv6_expand_bytes, is_valid_port) and lib/config.sh
# (_validate_dns_upstream_entry); keep in sync when DNS rules change.
readonly _P2P_JQ_VALIDATE_SNAPSHOT='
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
            (sub("\\A0+"; "") |
                length > 0 and length <= 5 and
                (tonumber | . >= 1 and . <= 65535))
        else false end;
    def valid_dns_domain:
        (type == "string") and
        (length >= 1 and length <= 253) and
        test(
            "\\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?" +
            "(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\\z"
        ) and
        (. != "local") and (endswith(".local") | not);
    def valid_ipv6:
        (type == "string") and (length > 0) and
        (contains(":::") | not) and (contains(".") | not) and
        (split("::") as $parts |
            if ($parts | length) == 1 then
                ($parts[0] | split(":")) as $g |
                ($g | length) == 8 and
                all($g[]; test("\\A[0-9a-fA-F]{1,4}\\z"))
            elif ($parts | length) == 2 then
                (if $parts[0] == "" then []
                    else ($parts[0] | split(":")) end) as $lp |
                (if $parts[1] == "" then []
                    else ($parts[1] | split(":")) end) as $rp |
                (($lp | length) + ($rp | length) <= 7) and
                all($lp[]; test("\\A[0-9a-fA-F]{1,4}\\z")) and
                all($rp[]; test("\\A[0-9a-fA-F]{1,4}\\z"))
            else false end);
    def valid_dns_upstream:
        (type == "string") and (length > 0) and
        (test("[\\s\"\\\\;]") | not) and
        (index("#") as $hi |
            if $hi == null then false
            else
                (.[0:$hi]) as $hp |
                (.[$hi + 1:]) as $sni |
                ($sni | ascii_downcase | valid_dns_domain) and
                (($hp | index("@")) as $ai |
                    if $ai == null then false
                    else
                        ($hp[0:$ai] | ltrimstr("[") | rtrimstr("]")) as $ip |
                        ($hp[$ai + 1:]) as $port |
                        ($port | valid_port) and
                        (if ($ip | contains(":")) then ($ip | valid_ipv6)
                            else (($ip | parse_ipv4) != null) end)
                    end)
            end);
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

    jq -e -r -s \
        --arg own "${own_pub}" \
        --argjson net_int "${net_int}" \
        --argjson host_size "${host_size}" \
        "${_P2P_JQ_VALIDATE_SNAPSHOT}" <<<"${raw_json}" 2>/dev/null || return 1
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
    gcm_interruptible_sleep "${dur}"
}

_p2p_sync_load_config() {
    local _lc_cfg_dir="${1:?missing config dir}"
    local _lc_out_ctrl="${2:?missing control secret outvar}"
    local _lc_out_bearer="${3:?missing bearer outvar}"
    local _lc_out_pub="${4:?missing pubkey outvar}"
    local _lc_out_url="${5:?missing events url outvar}"

    local _lc_ctrl_p _lc_tok_p _lc_cfg_p _lc_p2p_p _lc_pub_p
    _p2p_resolve_sync_cred "control_secret" \
        "${_lc_cfg_dir}/control.secret" _lc_ctrl_p
    _p2p_resolve_sync_cred "p2p_token" "${_lc_cfg_dir}/p2p.token" _lc_tok_p
    _p2p_resolve_sync_cred "config_env" "${_lc_cfg_dir}/config.env" _lc_cfg_p
    _p2p_resolve_sync_cred "p2p_env" "${_lc_cfg_dir}/p2p.env" _lc_p2p_p
    _p2p_resolve_sync_cred "wg_p2p_pub" "${_lc_cfg_dir}/wg_p2p.pub" _lc_pub_p

    local _lc_ctrl_sec _lc_bearer _lc_pub
    _p2p_read_secret_file "${_lc_ctrl_p}" _lc_ctrl_sec
    _p2p_read_secret_file "${_lc_tok_p}" _lc_bearer
    _lc_pub="$(<"${_lc_pub_p}")"
    _lc_pub="${_lc_pub//[$'\r\n ']/}"
    is_valid_b64_key "${_lc_pub}" || die "Invalid wg_p2p_pub credential."

    config_set_defaults
    parse_env_allowlist "${_lc_cfg_p}" "${_GCM_CONFIG_KEYS_RE}"
    _validate_p2p_subnet "${P2P_SUBNET}" ||
        die "Invalid P2P_SUBNET in config.env: ${P2P_SUBNET}"

    CONTROL_URL=""
    # shellcheck disable=SC2034
    P2P_DEVICE_ID=""
    # shellcheck disable=SC2034
    P2P_ASSIGNED_IP=""
    parse_env_allowlist "${_lc_p2p_p}" "${_GCM_P2P_KEYS_RE}"
    [[ -n "${CONTROL_URL}" ]] || die "Missing CONTROL_URL in p2p.env."

    local _lc_url="${CONTROL_URL%/}/v1/events"
    [[ "${_lc_url}" =~ ^https?://[^[:space:]\"\\]+$ ]] ||
        die "Invalid CONTROL_URL '${CONTROL_URL}'."

    printf -v "${_lc_out_ctrl}" '%s' "${_lc_ctrl_sec}"
    printf -v "${_lc_out_bearer}" '%s' "${_lc_bearer}"
    printf -v "${_lc_out_pub}" '%s' "${_lc_pub}"
    printf -v "${_lc_out_url}" '%s' "${_lc_url}"
}

_p2p_sync_bootstrap_cache() {
    local _bc_state_dir="${1:?missing state dir}"
    local _bc_run_dir="${2:?missing run dir}"
    local _bc_own_pub="${3:?missing pubkey}"
    local _bc_subnet="${4:?missing p2p subnet}"
    local _bc_out_rev="${5:?missing last_rev outvar}"

    local _bc_rev=0
    if [[ -r "${_bc_state_dir}/peers.json" ]]; then
        local _bc_cached
        _bc_cached="$(<"${_bc_state_dir}/peers.json")"
        if _p2p_validate_and_filter_snapshot "${_bc_cached}" "${_bc_own_pub}" \
            "${_bc_subnet}" >/dev/null 2>&1; then
            write_file_atomic "${_bc_run_dir}/peers.json" "0644" \
                "${_bc_cached}"$'\n'
            _bc_rev="$(jq -r '.revision // 0' "${_bc_state_dir}/peers.json")"
        fi
    fi
    if [[ -r "${_bc_run_dir}/peers.json" ]] &&
        [[ -r "${_bc_state_dir}/last_event_id" ]]; then
        local _bc_file_rev
        _bc_file_rev="$(<"${_bc_state_dir}/last_event_id")"
        _bc_file_rev="${_bc_file_rev//[$'\r\n ']/}"
        if [[ "${_bc_file_rev}" =~ ^[0-9]+$ ]]; then
            _bc_rev="${_bc_file_rev}"
        fi
    fi
    printf -v "${_bc_out_rev}" '%s' "${_bc_rev}"
}

_p2p_sync_reset_overflow() {
    local _ro_kind="${1:?missing overflow kind}"
    local _ro_limit="${2:?missing byte limit}"
    local _ro_req_id="${3:-}"
    local _ro_pid="${4:-}"
    local _ro_prev_delay="${5:?missing prev delay}"
    local -n _ro_delay_sec="$6"

    log_warn "SSE ${_ro_kind} exceeded ${_ro_limit} bytes" \
        "(id=${_ro_req_id}); resetting stream"
    _ro_delay_sec="${_ro_prev_delay}"
    if [[ -n "${_ro_pid}" ]]; then
        kill "${_ro_pid}" 2>/dev/null || true
    fi
}

_p2p_sync_apply_snapshot() {
    local _as_data="${1:?missing snapshot data}"
    local _as_pub="${2:?missing pubkey}"
    local _as_subnet="${3:?missing p2p subnet}"
    local _as_state_dir="${4:?missing state dir}"
    local _as_run_dir="${5:?missing run dir}"
    local _as_req_id="${6:-}"
    local -n _as_last_rev="$7"
    local -n _as_delay_sec="$8"
    local -n _as_prev_delay="$9"

    local _as_clean
    if _as_clean="$(
        _p2p_validate_and_filter_snapshot "${_as_data}" \
            "${_as_pub}" "${_as_subnet}"
    )"; then
        local _as_new_rev
        _as_new_rev="$(jq -r '.revision' <<<"${_as_clean}")"
        if ((_as_new_rev == _as_last_rev)); then
            log_debug "Snapshot rev=${_as_new_rev} unchanged"
        else
            _as_last_rev="${_as_new_rev}"
            GCM_SYNC_STATE_DIR="${_as_state_dir}" \
                GCM_SYNC_RUN_DIR="${_as_run_dir}" \
                _p2p_seed_sync_dirs "${_as_clean}" "${_as_new_rev}"
            _p2p_write_sync_state "${_as_run_dir}" "${_as_new_rev}" \
                "ok" 200 "${_as_req_id}"
            _as_delay_sec=2
            _as_prev_delay=2
            log_debug "Applied snapshot rev=${_as_new_rev}"
        fi
    else
        log_warn "Rejected invalid snapshot payload"
    fi
}

readonly _P2P_JQ_CHUNK_MAWK='
. as $s | ($s | length) as $n |
if $n <= 1000 then "E" + $s
else range(0; $n; 1000) as $i |
    (if $i + 1000 < $n then "C" else "E" end) + $s[$i:$i+1000]
end
'

readonly _P2P_AWK_SSE_FRAME='
function parse_http_code(    line, parts, code) {
    code = 0
    while ((getline line < hdr_file) > 0) {
        sub(/\r$/, "", line)
        if (substr(line, 1, 5) == "HTTP/") {
            split(line, parts, " ")
            if (parts[2] ~ /^[0-9]+$/) {
                code = parts[2] + 0
            } else {
                code = 0
            }
        }
    }
    close(hdr_file)
    return code
}
BEGIN {
    got_ok = 0
    http_code = 0
    err_body = ""
    err_max = 4096
    ev_id = ""
    ev_name = ""
    ev_data = ""
    ev_len = 0
    seq = 0
    raw_line = ""
}
{
    if (chunked) {
        tag = substr($0, 1, 1)
        raw_line = raw_line substr($0, 2)
        if (tag == "C") {
            if (length(raw_line) > max_line) {
                print "OVERFLOW_LINE"
                fflush()
                exit 0
            }
            next
        }
        line = raw_line
        raw_line = ""
    } else {
        line = $0
    }
    if (length(line) > max_line) {
        print "OVERFLOW_LINE"
        fflush()
        exit 0
    }
    sub(/\r$/, "", line)
    if (!got_ok) {
        if (http_code < 200) {
            http_code = parse_http_code()
        }
        if (http_code == 200) {
            got_ok = 1
            print "OK"
            fflush()
        } else if (http_code != 0) {
            if (length(err_body) < err_max) {
                rem = err_max - length(err_body)
                err_body = err_body substr(line, 1, rem)
            }
            next
        }
    }
    if (line == "") {
        if (ev_data != "" && (ev_name == "snapshot" || ev_name == "")) {
            seq++
            ev_path = tmp_dir "/ev." seq ".json"
            printf "%s", ev_data > ev_path
            close(ev_path)
            print "EVENT " seq
            fflush()
        }
        ev_id = ""
        ev_name = ""
        ev_data = ""
        ev_len = 0
        next
    }
    if (substr(line, 1, 1) == ":") {
        next
    } else if (substr(line, 1, 3) == "id:") {
        ev_id = substr(line, 4)
        if (substr(ev_id, 1, 1) == " ") {
            ev_id = substr(ev_id, 2)
        }
    } else if (substr(line, 1, 6) == "event:") {
        ev_name = substr(line, 7)
        if (substr(ev_name, 1, 1) == " ") {
            ev_name = substr(ev_name, 2)
        }
    } else if (substr(line, 1, 5) == "data:") {
        chunk = substr(line, 6)
        if (substr(chunk, 1, 1) == " ") {
            chunk = substr(chunk, 2)
        }
        add_len = length(chunk)
        if (ev_data != "") {
            add_len++
        }
        if (ev_len + add_len > max_bytes) {
            print "OVERFLOW_EVENT"
            fflush()
            exit 0
        }
        if (ev_data != "") {
            ev_data = ev_data "\n" chunk
        } else {
            ev_data = chunk
        }
        ev_len += add_len
    }
}
END {
    if (err_body != "") {
        err_path = tmp_dir "/err.body"
        printf "%s", err_body > err_path
        close(err_path)
    }
}
'

_p2p_sync_consume_stream() {
    local _cs_fd="${1:?missing sse fd}"
    local _cs_hdr="${2:?missing header file}"
    local _cs_req_id="${3:?missing req id}"
    local _cs_pid="${4:?missing pipe pid}"
    local _cs_pub="${5:?missing pubkey}"
    local _cs_subnet="${6:?missing p2p subnet}"
    local _cs_state_dir="${7:?missing state dir}"
    local _cs_run_dir="${8:?missing run dir}"
    local _cs_max_bytes="${9:?missing max sse bytes}"
    local _cs_tmp_dir="${10:?missing tmp dir}"
    local -n _cs_last_rev="${11}"
    local -n _cs_delay_sec="${12}"
    local -n _cs_err_body="${13}"

    local _cs_max_line=$((_cs_max_bytes + 16))
    local _cs_ev_data="" _cs_ctrl="" _cs_prev_delay="${_cs_delay_sec}"
    local _cs_srv_rid="${_cs_req_id}"
    _cs_err_body=""

    while IFS= read -r _cs_ctrl <&"${_cs_fd}"; do
        if [[ "${_cs_ctrl}" == "OK" ]]; then
            _p2p_parse_req_id "${_cs_hdr}" "${_cs_req_id}" _cs_srv_rid
            _cs_delay_sec=2
            _p2p_write_sync_state "${_cs_run_dir}" "${_cs_last_rev}" \
                "ok" 200 "${_cs_srv_rid}"
        elif [[ "${_cs_ctrl}" == EVENT\ * ]]; then
            local _cs_seq="${_cs_ctrl#EVENT }"
            if [[ "${_cs_seq}" =~ ^[0-9]+$ ]]; then
                local _cs_ev_file="${_cs_tmp_dir}/ev.${_cs_seq}.json"
                if [[ -r "${_cs_ev_file}" ]]; then
                    _cs_ev_data="$(<"${_cs_ev_file}")"
                    rm -f -- "${_cs_ev_file}"
                    _p2p_sync_apply_snapshot "${_cs_ev_data}" "${_cs_pub}" \
                        "${_cs_subnet}" "${_cs_state_dir}" "${_cs_run_dir}" \
                        "${_cs_srv_rid}" _cs_last_rev _cs_delay_sec \
                        _cs_prev_delay
                    _cs_ev_data=""
                fi
            fi
        elif [[ "${_cs_ctrl}" == "OVERFLOW_LINE" ]]; then
            _p2p_sync_reset_overflow "line" "${_cs_max_line}" \
                "${_cs_srv_rid}" "${_cs_pid}" "${_cs_prev_delay}" \
                _cs_delay_sec
            break
        elif [[ "${_cs_ctrl}" == "OVERFLOW_EVENT" ]]; then
            _p2p_sync_reset_overflow "event" "${_cs_max_bytes}" \
                "${_cs_srv_rid}" "${_cs_pid}" "${_cs_prev_delay}" \
                _cs_delay_sec
            break
        fi
    done

    local _cs_err_file="${_cs_tmp_dir}/err.body"
    if [[ -r "${_cs_err_file}" ]]; then
        _cs_err_body="$(<"${_cs_err_file}")"
        rm -f -- "${_cs_err_file}"
    fi
}

_p2p_sync_handle_disconnect() {
    local hdr_file="${1:?missing header file}"
    local req_id="${2:?missing req id}"
    local run_dir="${3:?missing run dir}"
    local last_rev="${4:?missing last rev}"
    local delay_sec="${5:?missing delay sec}"
    local err_body="${6:-}"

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
        return 78
    fi
    log_warn "SSE disconnected (HTTP ${exit_code}, id=${srv_rid});" \
        "retrying in ~${delay_sec}s"
    _p2p_write_sync_state "${run_dir}" "${last_rev}" "backoff" \
        "${exit_code:-0}" "${srv_rid}"
    return 0
}

_p2p_sse_detect_awk() {
    local _da_out_bin="${1:?missing awk_bin outvar}"
    local _da_out_opts="${2:?missing awk_opts outvar}"
    local _da_out_chunked="${3:?missing awk_chunked outvar}"
    local _da_force="${4:-${GCM_P2P_SSE_FORCE_CHUNKED:-0}}"

    local _da_bin="awk"
    local _da_opts=""
    local _da_chunked=0

    if ((_da_force == 1)); then
        _da_chunked=1
        if command -v mawk >/dev/null 2>&1; then
            _da_bin="mawk"
            _da_opts="-W interactive"
        elif [[ "$(awk -W version 2>&1 || true)" == mawk* ]]; then
            _da_opts="-W interactive"
        fi
    elif [[ "$(awk -W version 2>&1 || true)" == mawk* ]]; then
        if command -v gawk >/dev/null 2>&1; then
            _da_bin="gawk"
        else
            _da_opts="-W interactive"
            _da_chunked=1
        fi
    fi

    printf -v "${_da_out_bin}" '%s' "${_da_bin}"
    printf -v "${_da_out_opts}" '%s' "${_da_opts}"
    printf -v "${_da_out_chunked}" '%s' "${_da_chunked}"
}

_p2p_sse_run_pipeline() {
    local _sp_tmp_dir="${1:?missing tmp dir}"
    local _sp_hdr="${2:?missing header file}"
    local _sp_max_bytes="${3:?missing max sse bytes}"
    local _sp_awk_bin="${4:?missing awk bin}"
    local _sp_awk_opts_str="${5:-}"
    local _sp_chunked="${6:?missing awk chunked flag}"
    local _sp_out_fifo="${7:?missing out fifo var}"
    local _sp_out_pid="${8:?missing out pid var}"
    shift 8

    local -a _sp_src_cmd=()
    if [[ "${1:-}" == "--file" ]]; then
        local _sp_in_file="${2:?missing input file}"
        [[ -r "${_sp_in_file}" ]] ||
            die "Cannot read SSE input file '${_sp_in_file}'."
        _sp_src_cmd=(cat -- "${_sp_in_file}")
    else
        if [[ "${1:-}" == "--" ]]; then
            shift
        fi
        (($# > 0)) || die "Missing SSE upstream producer command."
        _sp_src_cmd=("$@")
    fi

    local -a _sp_awk_opts=()
    if [[ -n "${_sp_awk_opts_str}" ]]; then
        IFS=' ' read -r -a _sp_awk_opts <<<"${_sp_awk_opts_str}"
    fi
    local _sp_max_line=$((_sp_max_bytes + 16))
    local _sp_fold_width=$((_sp_max_line + 1))
    local _sp_fifo="${_sp_tmp_dir}/sse.fifo"
    local _sp_raw="${_sp_tmp_dir}/raw.fifo"
    local _sp_fold="${_sp_tmp_dir}/fold.fifo"
    local _sp_chunk=""
    mkfifo --mode=0600 "${_sp_fifo}" "${_sp_raw}" "${_sp_fold}"
    if ((_sp_chunked == 1)); then
        _sp_chunk="${_sp_tmp_dir}/chunk.fifo"
        mkfifo --mode=0600 "${_sp_chunk}"
    fi

    local _sp_pid=""
    (
        _p_src=""
        _p_fold=""
        _p_jq=""
        _p_awk=""
        _p_stop() {
            local _pid
            for _pid in "${_p_src}" "${_p_fold}" "${_p_jq}" \
                "${_p_awk}"; do
                if [[ -n "${_pid}" ]]; then
                    kill "${_pid}" 2>/dev/null || true
                fi
            done
        }
        trap '_p_stop; wait 2>/dev/null || true; exit 143' TERM
        trap '_p_stop; wait 2>/dev/null || true; exit 130' INT
        trap '_p_stop' EXIT

        "${_sp_src_cmd[@]}" >"${_sp_raw}" &
        _p_src="$!"
        LC_ALL=C stdbuf -oL fold -b -w "${_sp_fold_width}" \
            <"${_sp_raw}" >"${_sp_fold}" &
        _p_fold="$!"
        _p_awk_in="${_sp_fold}"
        if ((_sp_chunked == 1)); then
            jq -R -r --unbuffered "${_P2P_JQ_CHUNK_MAWK}" \
                <"${_sp_fold}" >"${_sp_chunk}" &
            _p_jq="$!"
            _p_awk_in="${_sp_chunk}"
        fi
        LC_ALL=C "${_sp_awk_bin}" "${_sp_awk_opts[@]}" \
            -v chunked="${_sp_chunked}" \
            -v hdr_file="${_sp_hdr}" \
            -v tmp_dir="${_sp_tmp_dir}" \
            -v max_bytes="${_sp_max_bytes}" \
            -v max_line="${_sp_max_line}" \
            "${_P2P_AWK_SSE_FRAME}" <"${_p_awk_in}" >"${_sp_fifo}" &
        _p_awk="$!"

        if [[ -n "${GCM_P2P_SSE_PIDS_FILE:-}" ]]; then
            printf '%s %s %s %s\n' "${_p_src}" "${_p_fold}" \
                "${_p_jq}" "${_p_awk}" >"${GCM_P2P_SSE_PIDS_FILE}"
        fi

        wait "${_p_awk}" 2>/dev/null || true
        _p_stop
        _waits=("${_p_src}" "${_p_fold}")
        if [[ -n "${_p_jq}" ]]; then
            _waits+=("${_p_jq}")
        fi
        wait "${_waits[@]}" 2>/dev/null || true
    ) &
    _sp_pid="$!"
    [[ "${_sp_pid}" =~ ^[0-9]+$ ]] ||
        die "Invalid SSE pipeline PID '${_sp_pid}'."
    printf -v "${_sp_out_fifo}" '%s' "${_sp_fifo}"
    printf -v "${_sp_out_pid}" '%s' "${_sp_pid}"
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

    local control_secret="" bearer_tok="" own_pub="" events_url=""
    _p2p_sync_load_config "${cfg_dir}" control_secret bearer_tok own_pub \
        events_url
    create_directory "${state_dir}" "${run_dir}"

    local last_rev=0
    _p2p_sync_bootstrap_cache "${state_dir}" "${run_dir}" "${own_pub}" \
        "${P2P_SUBNET}" last_rev

    local delay_sec=2
    local max_sse_bytes=262144
    local awk_bin="" awk_opts="" awk_chunked=0
    _p2p_sse_detect_awk awk_bin awk_opts awk_chunked
    local -a base_cfg=()
    curl_append_config_entry base_cfg url "${events_url}"
    curl_append_config_entry base_cfg header \
        "X-Control-Secret: ${control_secret}"
    curl_append_config_entry base_cfg header \
        "Authorization: Bearer ${bearer_tok}"
    curl_append_config_entry base_cfg header "Accept: text/event-stream"
    local -a extra_args=()
    curl_common_args extra_args "${events_url}"

    while true; do
        local tmp_dir tmp_trap="" pipe_trap="" fifo="" hdr_file req_id
        gcm_mktemp_dir tmp_dir tmp_trap
        hdr_file="${tmp_dir}/sse.hdr"
        generate_uuid req_id

        local -a curl_cfg=("${base_cfg[@]}")
        curl_append_config_entry curl_cfg header "X-Request-Id: ${req_id}"
        if [[ "${last_rev}" =~ ^[0-9]+$ ]] && ((last_rev > 0)); then
            curl_append_config_entry curl_cfg header \
                "Last-Event-ID: ${last_rev}"
        fi

        _p2p_sync_curl() {
            curl \
                --config <(printf '%s\n' "${curl_cfg[@]}") \
                "${extra_args[@]}" \
                --connect-timeout 15 \
                --dump-header "${hdr_file}" \
                --no-buffer \
                --show-error \
                --silent \
                --speed-limit 1 \
                --speed-time 45
        }
        local pipe_pid=""
        _p2p_sse_run_pipeline "${tmp_dir}" "${hdr_file}" "${max_sse_bytes}" \
            "${awk_bin}" "${awk_opts}" "${awk_chunked}" fifo pipe_pid \
            -- _p2p_sync_curl
        local pipe_cleanup="kill ${pipe_pid} 2>/dev/null || true; "
        pipe_cleanup+="wait ${pipe_pid} 2>/dev/null || true"
        gcm_push_trap "${pipe_cleanup}" pipe_trap

        local sse_fd err_body=""
        exec {sse_fd}<"${fifo}"
        _p2p_sync_consume_stream "${sse_fd}" "${hdr_file}" "${req_id}" \
            "${pipe_pid}" "${own_pub}" "${P2P_SUBNET}" "${state_dir}" \
            "${run_dir}" "${max_sse_bytes}" "${tmp_dir}" \
            last_rev delay_sec err_body
        exec {sse_fd}<&-
        wait "${pipe_pid}" 2>/dev/null || true
        gcm_disarm_trap "${pipe_trap}"

        local disc_rc=0
        _p2p_sync_handle_disconnect "${hdr_file}" "${req_id}" "${run_dir}" \
            "${last_rev}" "${delay_sec}" "${err_body}" || disc_rc=$?
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        if ((disc_rc != 0)); then
            return "${disc_rc}"
        fi

        _p2p_backoff_sleep "${delay_sec}"
        delay_sec=$((delay_sec * 2))
        ((delay_sec > 60)) && delay_sec=60
    done
}

_p2p_cmd_sync() {
    cli_reset
    cli_set_help "Usage: gcm p2p sync [options]"
    cli_parse "$@"
    require_commands awk curl fold jq openssl stdbuf
    p2p_sync_loop "${GCM_CONFIG_DIR}"
}
