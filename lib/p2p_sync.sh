# shellcheck shell=bash
# Standalone P2P SSE peer sync and p2p_sync_once snapshot polling client.

[[ -n "${_GCM_P2P_SYNC_LOADED:-}" ]] && return 0
readonly _GCM_P2P_SYNC_LOADED=1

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
if [[ -z "${_GCM_P2P_PROTO_LOADED:-}" ]]; then
    # shellcheck source=../lib/p2p_proto.sh
    source "${GCM_LIB_DIR}/p2p_proto.sh"
fi

readonly _P2P_SYNC_MAX_BYTES=262144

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
    p2p_read_secret_file "${_lc_ctrl_p}" _lc_ctrl_sec
    p2p_read_secret_file "${_lc_tok_p}" _lc_bearer
    _lc_pub="$(<"${_lc_pub_p}")"
    _lc_pub="${_lc_pub//[$'\r\n ']/}"
    is_valid_b64_key "${_lc_pub}" || die "Invalid wg_p2p_pub credential."

    config_set_defaults
    parse_env_allowlist "${_lc_cfg_p}" "${_GCM_CONFIG_KEYS_RE}"
    validate_p2p_subnet "${P2P_SUBNET}" ||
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

    local _bc_file_rev="" _bc_has_file_rev=0
    if [[ -r "${_bc_state_dir}/last_event_id" ]]; then
        _bc_file_rev="$(<"${_bc_state_dir}/last_event_id")"
        _bc_file_rev="${_bc_file_rev//[$'\r\n ']/}"
        if [[ "${_bc_file_rev}" =~ ^[0-9]+$ ]]; then
            _bc_has_file_rev=1
        fi
    fi

    local _bc_run_p="${_bc_run_dir}/peers.json"
    local _bc_st_p="${_bc_state_dir}/peers.json"
    # Warm-cache fast path: reuse ${run_dir}/peers.json when state is not
    # newer; safe because p2p_seed_sync_dirs validates and writes it
    # atomically and tmpfs wipes reset it across reboots.
    if ((_bc_has_file_rev == 1)) &&
        [[ -r "${_bc_run_p}" && -s "${_bc_run_p}" ]] &&
        { [[ ! -r "${_bc_st_p}" ]] ||
            [[ ! "${_bc_st_p}" -nt "${_bc_run_p}" ]]; }; then
        printf -v "${_bc_out_rev}" '%s' "${_bc_file_rev}"
        return 0
    fi

    local _bc_rev=0
    if [[ -r "${_bc_state_dir}/peers.json" ]]; then
        local _bc_cached
        _bc_cached="$(<"${_bc_state_dir}/peers.json")"
        if p2p_validate_and_filter_snapshot "${_bc_cached}" "${_bc_own_pub}" \
            "${_bc_subnet}" >/dev/null 2>&1; then
            write_file_atomic "${_bc_run_dir}/peers.json" "0644" \
                "${_bc_cached}"$'\n'
            if ((_bc_has_file_rev == 0)); then
                _bc_rev="$(jq -r '.revision // 0' \
                    "${_bc_state_dir}/peers.json")"
            fi
        fi
    fi
    if ((_bc_has_file_rev == 1)) && [[ -r "${_bc_run_dir}/peers.json" ]]; then
        _bc_rev="${_bc_file_rev}"
    fi
    printf -v "${_bc_out_rev}" '%s' "${_bc_rev}"
}

_p2p_sync_init_session() {
    local _is_cfg_dir="${1:?missing config dir}"
    local _is_out_state="${2:?missing state dir outvar}"
    local _is_out_run="${3:?missing run dir outvar}"
    local _is_out_ctrl="${4:?missing control secret outvar}"
    local _is_out_bearer="${5:?missing bearer outvar}"
    local _is_out_pub="${6:?missing pubkey outvar}"
    local _is_out_url="${7:?missing events url outvar}"
    local _is_out_rev="${8:?missing last_rev outvar}"

    local _is_def_state_d="" _is_def_run_d=""
    _is_def_state_d="$(gcm_default_sync_state_dir)"
    _is_def_run_d="$(gcm_default_sync_run_dir)"
    local _is_def_state="${STATE_DIRECTORY:-${_is_def_state_d}}"
    local _is_state_dir="${GCM_SYNC_STATE_DIR:-${_is_def_state}}"
    local _is_def_run="${RUNTIME_DIRECTORY:-${_is_def_run_d}}"
    local _is_run_dir="${GCM_SYNC_RUN_DIR:-${_is_def_run}}"

    local _is_ctrl="" _is_tok="" _is_pub="" _is_url=""
    _p2p_sync_load_config "${_is_cfg_dir}" _is_ctrl _is_tok _is_pub _is_url
    create_directory "${_is_state_dir}" "${_is_run_dir}"

    local _is_rev=0
    _p2p_sync_bootstrap_cache "${_is_state_dir}" "${_is_run_dir}" \
        "${_is_pub}" "${P2P_SUBNET}" _is_rev

    printf -v "${_is_out_state}" '%s' "${_is_state_dir}"
    printf -v "${_is_out_run}" '%s' "${_is_run_dir}"
    printf -v "${_is_out_ctrl}" '%s' "${_is_ctrl}"
    printf -v "${_is_out_bearer}" '%s' "${_is_tok}"
    printf -v "${_is_out_pub}" '%s' "${_is_pub}"
    printf -v "${_is_out_url}" '%s' "${_is_url}"
    printf -v "${_is_out_rev}" '%s' "${_is_rev}"
}

_p2p_sync_build_curl_base() {
    local _cb_cfg_arr="${1:?missing curl cfg array}"
    local _cb_extra_arr="${2:?missing curl extra array}"
    local _cb_url="${3:?missing url}"
    local _cb_ctrl="${4:?missing control secret}"
    local _cb_tok="${5:?missing bearer token}"
    local _cb_accept="${6:?missing accept header}"

    curl_append_config_entry "${_cb_cfg_arr}" url "${_cb_url}"
    curl_append_config_entry "${_cb_cfg_arr}" header \
        "X-Control-Secret: ${_cb_ctrl}"
    curl_append_config_entry "${_cb_cfg_arr}" header \
        "Authorization: Bearer ${_cb_tok}"
    curl_append_config_entry "${_cb_cfg_arr}" header \
        "Accept: ${_cb_accept}"
    curl_common_args "${_cb_extra_arr}" "${_cb_url}"
}

_p2p_sync_is_auth_error() {
    local http_code="${1:-}"
    local err_body="${2:-}"
    [[ "${http_code}" == "401" ]] ||
        [[ "${http_code}" == "403" &&
            "${err_body}" == *'"device_revoked"'* ]]
}

_p2p_sync_once_fail() {
    local run_dir="${1:?missing run dir}"
    local last_rev="${2:-0}"
    local http_code="${3:-0}"
    local req_id="${4:-}"
    shift 4
    _p2p_write_sync_state "${run_dir}" "${last_rev}" \
        "backoff" "${http_code:-0}" "${req_id}"
    log_warn "$@"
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
        gcm_terminate_pids "${_ro_pid}"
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
    local _as_delay_var="${8:-}"
    local _as_prev_var="${9:-}"

    local _as_clean
    if _as_clean="$(
        p2p_validate_and_filter_snapshot "${_as_data}" \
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
                p2p_seed_sync_dirs "${_as_clean}" "${_as_new_rev}"
            if ((${GCM_P2P_NO_NOTIFY:-0} == 0)); then
                p2p_notify_android_supervisor
            fi
            log_debug "Applied snapshot rev=${_as_new_rev}"
        fi
        _p2p_write_sync_state "${_as_run_dir}" "${_as_new_rev}" \
            "ok" 200 "${_as_req_id}"
        if [[ -n "${_as_delay_var}" ]]; then
            printf -v "${_as_delay_var}" '%s' "2"
        fi
        if [[ -n "${_as_prev_var}" ]]; then
            printf -v "${_as_prev_var}" '%s' "2"
        fi
        return 0
    fi
    return 1
}

# mawk -W interactive caps interactive input buffer size and cannot safely
# read long SSE lines directly. Split each line into 1000-byte C (continue)
# and E (end) records so _P2P_AWK_SSE_FRAME can reassemble them incrementally.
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
            p2p_parse_req_id "${_cs_hdr}" "${_cs_req_id}" _cs_srv_rid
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
                    if ! _p2p_sync_apply_snapshot "${_cs_ev_data}" \
                        "${_cs_pub}" "${_cs_subnet}" "${_cs_state_dir}" \
                        "${_cs_run_dir}" "${_cs_srv_rid}" _cs_last_rev \
                        _cs_delay_sec _cs_prev_delay; then
                        log_warn "Rejected invalid snapshot payload" \
                            "(id=${_cs_srv_rid})"
                    fi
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
    p2p_parse_http_code "${hdr_file}" exit_code
    p2p_parse_req_id "${hdr_file}" "${req_id}" srv_rid
    if _p2p_sync_is_auth_error "${exit_code}" "${err_body}"; then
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

    # Prefer gawk when awk is mawk; otherwise fall back to mawk -W interactive
    # with 1000-byte chunking (or force chunked mode when _da_force=1).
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
    # Bound SSE memory: _sp_max_line adds +16 bytes of headroom for SSE field
    # prefixes (e.g. "data: ") and CR, and _sp_fold_width adds +1 as an
    # overflow sentinel so oversized lines wrap at _sp_max_line + 1 bytes and
    # trigger OVERFLOW_LINE in awk.
    local _sp_max_line=$((_sp_max_bytes + 16))
    local _sp_fold_width=$((_sp_max_line + 1))
    # Prefer GNU coreutils where co-installed: Rust uutils fold (Ubuntu 26.04+)
    # ignores LD_PRELOAD libstdbuf.so and buffers newline-free streams to EOF.
    local _sp_stdbuf_bin="stdbuf"
    if command -v gnustdbuf >/dev/null 2>&1; then
        _sp_stdbuf_bin="gnustdbuf"
    fi
    local _sp_fold_bin="fold"
    if command -v gnufold >/dev/null 2>&1; then
        _sp_fold_bin="gnufold"
    fi
    local _sp_fifo="${_sp_tmp_dir}/sse.fifo"
    mkfifo --mode=0600 "${_sp_fifo}"

    local _sp_pid=""
    (
        # Bounded streaming pipeline: LC_ALL=C stdbuf -oL fold caps each
        # line at _sp_fold_width (_sp_max_line + 1) bytes so oversized lines
        # trip OVERFLOW_LINE without unbounded buffering. When falling back
        # to mawk -W interactive (_sp_chunked=1), jq splits lines into
        # 1000-byte C/E records before _P2P_AWK_SSE_FRAME frames events.
        if ((_sp_chunked == 1)); then
            "${_sp_src_cmd[@]}" |
                LC_ALL=C "${_sp_stdbuf_bin}" -oL \
                    "${_sp_fold_bin}" -b -w "${_sp_fold_width}" |
                jq -R -r --unbuffered "${_P2P_JQ_CHUNK_MAWK}" |
                LC_ALL=C "${_sp_awk_bin}" "${_sp_awk_opts[@]}" \
                    -v chunked=1 \
                    -v hdr_file="${_sp_hdr}" \
                    -v tmp_dir="${_sp_tmp_dir}" \
                    -v max_bytes="${_sp_max_bytes}" \
                    -v max_line="${_sp_max_line}" \
                    "${_P2P_AWK_SSE_FRAME}"
        else
            "${_sp_src_cmd[@]}" |
                LC_ALL=C "${_sp_stdbuf_bin}" -oL \
                    "${_sp_fold_bin}" -b -w "${_sp_fold_width}" |
                LC_ALL=C "${_sp_awk_bin}" "${_sp_awk_opts[@]}" \
                    -v chunked=0 \
                    -v hdr_file="${_sp_hdr}" \
                    -v tmp_dir="${_sp_tmp_dir}" \
                    -v max_bytes="${_sp_max_bytes}" \
                    -v max_line="${_sp_max_line}" \
                    "${_P2P_AWK_SSE_FRAME}"
        fi
    ) >"${_sp_fifo}" &
    _sp_pid="$!"
    [[ "${_sp_pid}" =~ ^[0-9]+$ ]] ||
        die "Invalid SSE pipeline PID '${_sp_pid}'."
    printf -v "${_sp_out_fifo}" '%s' "${_sp_fifo}"
    printf -v "${_sp_out_pid}" '%s' "${_sp_pid}"
}

_p2p_sync_stop_pipe() {
    local pid="${1:-}"
    [[ -n "${pid}" ]] || return 0
    gcm_terminate_pids "${pid}"
}

p2p_sync_loop() {
    local LC_ALL=C
    local cfg_dir="${1:?missing config dir}"
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would run SSE sync loop for ${cfg_dir}"
        return 0
    fi
    local state_dir="" run_dir="" control_secret="" bearer_tok=""
    local own_pub="" events_url="" last_rev=0
    _p2p_sync_init_session "${cfg_dir}" state_dir run_dir control_secret \
        bearer_tok own_pub events_url last_rev

    local delay_sec=2
    local max_sse_bytes="${_P2P_SYNC_MAX_BYTES}"
    local awk_bin="" awk_opts="" awk_chunked=0
    _p2p_sse_detect_awk awk_bin awk_opts awk_chunked
    local -a base_cfg=() extra_args=()
    _p2p_sync_build_curl_base base_cfg extra_args "${events_url}" \
        "${control_secret}" "${bearer_tok}" "text/event-stream"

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
                --speed-time "${P2P_SSE_IDLE_TIMEOUT_SEC:-75}"
        }
        local pipe_pid=""
        _p2p_sse_run_pipeline "${tmp_dir}" "${hdr_file}" "${max_sse_bytes}" \
            "${awk_bin}" "${awk_opts}" "${awk_chunked}" fifo pipe_pid \
            -- _p2p_sync_curl
        gcm_push_trap "_p2p_sync_stop_pipe ${pipe_pid}" pipe_trap

        local sse_fd err_body=""
        exec {sse_fd}<"${fifo}"
        _p2p_sync_consume_stream "${sse_fd}" "${hdr_file}" "${req_id}" \
            "${pipe_pid}" "${own_pub}" "${P2P_SUBNET}" "${state_dir}" \
            "${run_dir}" "${max_sse_bytes}" "${tmp_dir}" \
            last_rev delay_sec err_body
        exec {sse_fd}<&-
        _p2p_sync_stop_pipe "${pipe_pid}"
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

p2p_sync_once() {
    local LC_ALL=C
    local cfg_dir="${1:?missing config dir}"
    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would fetch single P2P snapshot for ${cfg_dir}"
        return 0
    fi
    local state_dir="" run_dir="" control_secret="" bearer_tok=""
    local own_pub="" events_url="" last_rev=0
    _p2p_sync_init_session "${cfg_dir}" state_dir run_dir control_secret \
        bearer_tok own_pub events_url last_rev

    local snap_url="${events_url%/v1/events}/v1/snapshot"
    local req_id=""
    generate_uuid req_id

    local -a curl_cfg=() extra_args=()
    _p2p_sync_build_curl_base curl_cfg extra_args "${snap_url}" \
        "${control_secret}" "${bearer_tok}" "application/json"
    curl_append_config_entry curl_cfg header "X-Request-Id: ${req_id}"
    if [[ "${last_rev}" =~ ^[0-9]+$ ]] && ((last_rev > 0)); then
        curl_append_config_entry curl_cfg header \
            "If-None-Match: \"${last_rev}\""
    fi

    local tmp_dir="" tmp_trap="" body_file="" http_code="000" curl_rc=0
    gcm_mktemp_dir tmp_dir tmp_trap
    body_file="${tmp_dir}/snapshot.json"
    http_code="$(
        curl \
            --config <(printf '%s\n' "${curl_cfg[@]}") \
            "${extra_args[@]}" \
            --connect-timeout 15 \
            --max-filesize "${_P2P_SYNC_MAX_BYTES}" \
            --max-time 30 \
            --output "${body_file}" \
            --show-error \
            --silent \
            --write-out '%{http_code}'
    )" || curl_rc=$?

    local rc=0 err_body=""
    if ((curl_rc != 0)); then
        _p2p_sync_once_fail "${run_dir}" "${last_rev}" "${http_code:-0}" \
            "${req_id}" "Snapshot sync failed (HTTP ${http_code:-000}," \
            "curl=${curl_rc}, id=${req_id})."
        rc=1
    elif [[ "${http_code}" == "304" ]]; then
        _p2p_write_sync_state "${run_dir}" "${last_rev}" "ok" 304 "${req_id}"
        log_debug "Snapshot rev=${last_rev} not modified (304 id=${req_id})"
    elif [[ "${http_code}" == "200" ]]; then
        local body_bytes=0 payload=""
        body_bytes="$(wc -c <"${body_file}")"
        body_bytes="${body_bytes//[^0-9]/}"
        if ((${body_bytes:-0} > _P2P_SYNC_MAX_BYTES)); then
            _p2p_sync_once_fail "${run_dir}" "${last_rev}" 200 "${req_id}" \
                "Snapshot payload exceeded ${_P2P_SYNC_MAX_BYTES} bytes" \
                "(id=${req_id})"
            rc=1
        else
            payload="$(<"${body_file}")"
            if ! _p2p_sync_apply_snapshot "${payload}" "${own_pub}" \
                "${P2P_SUBNET}" "${state_dir}" "${run_dir}" "${req_id}" \
                last_rev; then
                _p2p_sync_once_fail "${run_dir}" "${last_rev}" 200 \
                    "${req_id}" \
                    "Snapshot sync rejected invalid payload (id=${req_id})."
                rc=1
            fi
        fi
    else
        if [[ -r "${body_file}" ]]; then
            IFS= read -r -N 4096 err_body <"${body_file}" || true
        fi
        if _p2p_sync_is_auth_error "${http_code}" "${err_body}"; then
            _p2p_write_sync_state "${run_dir}" "${last_rev}" \
                "auth_error" "${http_code}" "${req_id}"
            log_error "Snapshot sync auth rejected (HTTP ${http_code}," \
                "id=${req_id}); run 'gcm p2p register' to re-authenticate."
            rc=78
        else
            _p2p_sync_once_fail "${run_dir}" "${last_rev}" "${http_code:-0}" \
                "${req_id}" "Snapshot sync failed (HTTP ${http_code:-000}," \
                "curl=${curl_rc}, id=${req_id})."
            rc=1
        fi
    fi
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
    return "${rc}"
}

p2p_cmd_sync() {
    local once=0
    cli_reset
    cli_set_help "Usage: gcm p2p sync [options]"
    cli_define_flag "once" "--once" \
        "Fetch a single /v1/snapshot and exit" 0
    cli_parse "$@"
    if ((once == 1)); then
        require_commands curl jq
        p2p_sync_once "${GCM_CONFIG_DIR}"
        return $?
    fi
    require_commands awk curl fold jq openssl stdbuf
    p2p_sync_loop "${GCM_CONFIG_DIR}"
}
