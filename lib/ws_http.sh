# shellcheck shell=bash
# Windscribe REST API HTTP transport, error extraction, and core endpoints.

[[ -n "${_GCM_WS_HTTP_LOADED:-}" ]] && return 0
readonly _GCM_WS_HTTP_LOADED=1

readonly WS_APP_VER="2.26.4"
readonly WS_PLATFORM="linux_deb_x64_cli"
readonly _WS_JQ_STRIP_CTRL='
    def strip_ctrl:
        tostring
        | gsub("(\u001b\\]|\u009d)[^\u0007\u001b\u009c]*" +
            "(\u0007|\u001b\\\\|\u009c)"; "")
        | gsub("(\u001b\\[|\u009b)[0-?]*[ -/]*[@-~]"; "")
        | gsub("(\u001b[PX^_]|[\u0090\u0098\u009e\u009f])" +
            "[^\u001b\u009c]*(\u001b\\\\|\u009c)"; "")
        | gsub("\u001b[@-Z\\\\-_]"; "")
        | gsub("[\u0000-\u001f\u007f-\u009f]"; "");
'

_ws_extract_err_field() {
    local file="$1"
    local expr="$2"
    local fallback="$3"
    jq -r "${_WS_JQ_STRIP_CTRL} (${expr}) | strip_ctrl" \
        "${file}" 2>/dev/null || printf '%s' "${fallback}"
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
    curl_tls_args "${base_url}" curl_args
    if [[ "${method}" == "GET" || "${method}" == "DELETE" ]]; then
        curl_args+=(--get)
    fi
    if [[ -n "${WS_CURL_CA_FILE:-}" ]]; then
        curl_args+=(--cacert "${WS_CURL_CA_FILE}")
    fi
    if [[ -n "${WS_CURL_INTERFACE:-}" ]]; then
        curl_args+=(--interface "${WS_CURL_INTERFACE}")
    fi
    if [[ -n "${WS_CURL_RESOLVE:-}" ]]; then
        curl_args+=(--resolve "${WS_CURL_RESOLVE}")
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

    local auth_esc kv kv_esc
    curl_config_escape "${auth_token}" auth_esc
    local -a escaped_kv=()
    for kv in "${secret_kv[@]}"; do
        curl_config_escape "${kv}" kv_esc
        escaped_kv+=("${kv_esc}")
    done
    local -a ns_prefix=()
    if [[ -n "${WS_NETNS:-}" ]]; then
        ns_prefix=(nsenter --net="/run/netns/${WS_NETNS}" --)
    fi
    "${ns_prefix[@]}" curl \
        --config <(
            printf 'header = "Authorization: Bearer %s"\n' "${auth_esc}"
            for kv_esc in "${escaped_kv[@]}"; do
                printf 'data-urlencode = "%s"\n' "${kv_esc}"
            done
        ) \
        "${curl_args[@]}" \
        --data-urlencode "platform=${WS_PLATFORM}" \
        --data-urlencode "app_version=${WS_APP_VER}"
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
        em="$(_ws_extract_err_field "${f}" \
            '.errorMessage // "error"' 'error')"
        die "Inventory fetch failed on ${endpoint} (${ec}): ${em}"
    fi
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
