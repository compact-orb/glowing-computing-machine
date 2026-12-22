# shellcheck shell=bash
# Windscribe interactive login, session commit, and logout helpers.

[[ -n "${_GCM_WS_AUTH_LOADED:-}" ]] && return 0
readonly _GCM_WS_AUTH_LOADED=1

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
if [[ -z "${_GCM_CONFIG_LOADED:-}" ]]; then
    # shellcheck source=../lib/config.sh
    source "${GCM_LIB_DIR}/config.sh"
fi
if [[ -z "${_GCM_WS_HTTP_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_http.sh
    source "${GCM_LIB_DIR}/ws_http.sh"
fi

# Upstream Windscribe public API signing salt for secure_token_sig.
readonly WS_SIG_TOKEN="if_you_copy_this_you_might_die_a_painful_death"

_ws_tty_prompt() {
    local prompt="$1"
    local silent="$2"
    local -n _tty_out="$3"
    local use_tty=0
    if [[ -t 0 && "${GCM_FORCE_STDIN:-0}" != "1" ]] &&
        [[ -r /dev/tty && -w /dev/tty ]]; then
        use_tty=1
    fi
    if ((use_tty == 1)); then
        printf '%s' "${prompt}" >/dev/tty
        if ((silent == 1)); then
            IFS= read -rs _tty_out </dev/tty
            printf '\n' >/dev/tty
        else
            IFS= read -r _tty_out </dev/tty
        fi
    else
        printf '%s' "${prompt}" >&2
        if ((silent == 1)); then
            IFS= read -rs _tty_out
            printf '\n' >&2
        else
            IFS= read -r _tty_out
        fi
    fi
}

_ws_run_with_locks() {
    if (($# == 0)); then
        return 0
    fi
    if [[ "$1" == "--" ]]; then
        shift
        "$@"
        return $?
    fi
    local lock_file="$1"
    shift
    with_flock "${lock_file}" _ws_run_with_locks "$@"
}

_ws_login_commit() {
    local config_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local stage_dir="${3:?missing stage dir}"
    commit_wg_keypair "${config_dir}/wg_inet.key" \
        "${config_dir}/wg_inet.pub" "${stage_dir}" "0644"
    write_file_atomic "${config_dir}/wg_inet.psk" "0600" \
        <"${stage_dir}/wg_inet.psk"
    write_file_atomic "${config_dir}/auth.env" "0600" \
        <"${stage_dir}/auth.env"
    create_directory "${state_dir}"
}

_ws_request_auth_token() {
    local _at_user="${1:?missing username}"
    local _at_file="${2:?missing auth file}"
    local -n _at_tok="${3:?missing token outvar}"
    local -n _at_cap="${4:?missing captcha outvar}"
    _at_tok=""
    _at_cap=""

    local rc=0 hc=""
    hc="$(ws_http_call POST "AuthToken/login" "0" "${_at_file}" \
        --data-urlencode "username=${_at_user}" \
        --data-urlencode "captcha_type=ascii")" || rc=$?
    ((rc == 0)) ||
        die "AuthToken/login failed (curl exit ${rc}, HTTP ${hc:-000})."

    local ec
    ec="$(_ws_extract_err_field "${_at_file}" '.errorCode // 0' 'parse_err')"
    [[ "${ec}" != "parse_err" ]] ||
        die "AuthToken/login returned non-JSON HTTP ${hc:-000}."
    if [[ "${ec}" == "502" ]]; then
        die "Windscribe rejected username (502); verify your username."
    elif [[ "${ec}" == "707" ]]; then
        die "Windscribe rate limit reached (707); retry later."
    elif [[ "${ec}" != "0" ]]; then
        local msg
        msg="$(_ws_extract_err_field "${_at_file}" \
            '.errorMessage // "unknown error"' 'unknown error')"
        die "AuthToken/login failed (${ec}): ${msg}"
    fi

    _at_tok="$(jq -r '.data.token // empty' "${_at_file}")"
    [[ -n "${_at_tok}" ]] || die "AuthToken/login returned empty token."
    local ascii_b64=""
    ascii_b64="$(jq -r '.data.captcha.ascii_art // empty' "${_at_file}")"
    if [[ -n "${ascii_b64}" ]]; then
        printf '%s' "${ascii_b64}" | base64 --decode | strip_ansi >&2
        printf '\n' >&2
        _ws_tty_prompt "CAPTCHA solution: " 0 _at_cap
    fi
}

_ws_session_login_loop() {
    local username="${1:?missing username}"
    local password="${2:?missing password}"
    local auth_f="${3:?missing auth file}"
    local sess_f="${4:?missing session file}"
    local login_cmd="${5:?missing login cmd}"

    local two_fa="" tries_708=0
    while true; do
        local sec_token="" captcha_sol=""
        _ws_request_auth_token "${username}" "${auth_f}" \
            sec_token captcha_sol

        local sec_sig
        sec_sig="$(printf '%s%s' "${sec_token}" "${WS_SIG_TOKEN}" |
            openssl dgst -sha256 -r)"
        sec_sig="${sec_sig%% *}"

        local -a params=(
            --data-urlencode "username=${username}"
            --secret-urlencode "password=${password}"
            --data-urlencode "session_type_id=3"
            --data-urlencode "secure_token=${sec_token}"
            --data-urlencode "secure_token_sig=${sec_sig}"
        )
        if [[ -n "${captcha_sol}" ]]; then
            params+=(
                --data-urlencode "captcha_solution=${captcha_sol}"
                --data-urlencode "captcha_trail[x][0]=0.000"
                --data-urlencode "captcha_trail[y][0]=0.000"
            )
        fi
        if [[ -n "${two_fa}" ]]; then
            params+=(--secret-urlencode "2fa_code=${two_fa}")
        fi

        local rc=0 hc="" ec=""
        hc="$(ws_http_call POST "Session" "0" "${sess_f}" "${params[@]}")" ||
            rc=$?
        ((rc == 0)) ||
            die "Session login failed (curl exit ${rc}, HTTP ${hc:-000})."
        ec="$(_ws_extract_err_field "${sess_f}" '.errorCode // 0' 'parse_err')"
        [[ "${ec}" != "parse_err" ]] ||
            die "Session login returned non-JSON HTTP ${hc:-000}."
        if [[ "${ec}" == "0" ]]; then
            break
        fi
        if [[ "${ec}" == "1340" || "${ec}" == "1341" ]]; then
            if [[ "${ec}" == "1341" ]]; then
                log_warn "Invalid 2FA code (1341); try again."
            fi
            _ws_tty_prompt "2FA code (${ec}): " 0 two_fa
            [[ -n "${two_fa}" ]] || die "2FA code cannot be empty."
            continue
        fi
        if [[ "${ec}" == "702" ]]; then
            die "Invalid Windscribe credentials (702); check username/password."
        elif [[ "${ec}" == "703" || "${ec}" == "706" ]]; then
            local msg
            msg="$(_ws_extract_err_field "${sess_f}" \
                '.errorMessage // "account disabled"' 'account disabled')"
            die "Windscribe login blocked (${ec}): ${msg}"
        elif [[ "${ec}" == "707" ]]; then
            die "Windscribe rate limit reached (707); retry later."
        elif [[ "${ec}" == "708" ]]; then
            tries_708=$((tries_708 + 1))
            if ((tries_708 < 2)); then
                log_warn "Security token expired (708); refreshing token."
                continue
            fi
            die "Security token expired (708); re-run '${login_cmd}'."
        fi
        local msg
        msg="$(_ws_extract_err_field "${sess_f}" \
            '.errorMessage // "login failed"' 'login failed')"
        die "Session login failed (${ec}): ${msg}"
    done
}

_ws_stage_login_artifacts() {
    local config_dir="${1:?missing config dir}"
    local tmp_dir="${2:?missing tmp dir}"
    local stage_dir="${3:?missing stage dir}"
    local sess_f="${4:?missing session file}"
    local force_init="${5:-0}"
    local login_cmd="${6:?missing login cmd}"

    config_load_auth "${config_dir}"
    SESSION_AUTH_HASH="$(jq -r '.data.session_auth_hash // empty' "${sess_f}")"
    WS_IS_PREMIUM="$(jq -r '.data.is_premium // 0' "${sess_f}")"
    is_valid_ws_token "${SESSION_AUTH_HASH}" ||
        die "Invalid or empty session_auth_hash from Windscribe Session."
    [[ "${WS_IS_PREMIUM}" =~ ^[01]$ ]] ||
        die "Invalid is_premium value from Windscribe Session."
    config_ensure_device_ids

    local pub="" psk=""
    stage_wg_keypair "${config_dir}/wg_inet.key" \
        "${config_dir}/wg_inet.pub" "${stage_dir}" "0644" pub

    ws_wg_init "${SESSION_AUTH_HASH}" "${pub}" "${DEVICE_ID_INET}" \
        "${force_init}" "${tmp_dir}/wg_init.json" "${login_cmd}"
    psk="$(jq -r '.data.config.PresharedKey' "${tmp_dir}/wg_init.json")"
    is_valid_b64_key "${psk}" ||
        die "Invalid PresharedKey from WgConfigs/init."
    write_file_atomic "${stage_dir}/wg_inet.psk" "0600" "${psk}"$'\n'
    config_write_auth_env "${stage_dir}"
}

ws_login_interactive() {
    local config_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"
    local username="${3:-}"
    local force_init="${4:-0}"
    shift 4 2>/dev/null || shift $#
    local -a commit_locks=("$@")
    local login_cmd
    login_cmd="$(_ws_login_cmd_for_dir "${config_dir}")"

    if [[ -z "${username}" ]]; then
        _ws_tty_prompt "Windscribe username: " 0 username
    fi
    [[ -n "${username}" ]] || die "Username cannot be empty."
    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would authenticate '${username}' into" \
            "${config_dir}."
        return 0
    fi
    local password=""
    _ws_tty_prompt "Windscribe password: " 1 password
    [[ -n "${password}" ]] || die "Password cannot be empty."

    local tmp_dir tmp_trap=""
    gcm_mktemp_dir tmp_dir tmp_trap
    local auth_f="${tmp_dir}/auth_token.json"
    local sess_f="${tmp_dir}/session.json"
    _ws_session_login_loop "${username}" "${password}" "${auth_f}" \
        "${sess_f}" "${login_cmd}"
    unset password

    local stage_dir="${tmp_dir}/stage"
    _ws_stage_login_artifacts "${config_dir}" "${tmp_dir}" "${stage_dir}" \
        "${sess_f}" "${force_init}" "${login_cmd}"

    _ws_run_with_locks "${commit_locks[@]}" -- \
        _ws_login_commit "${config_dir}" "${state_dir}" "${stage_dir}"

    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
    log_info "Login succeeded (is_premium=${WS_IS_PREMIUM}, dir=${config_dir})."
}

_ws_logout_local_cleanup() {
    local config_dir="${1:?missing config dir}"
    local purge_keys="${2:-0}"
    local _wlc_tok_out="${3:?missing token outvar}"

    local -A auth=()
    config_load_auth "${config_dir}" auth
    printf -v "${_wlc_tok_out}" '%s' "${auth["SESSION_AUTH_HASH"]:-}"

    force_remove "${config_dir}/auth.env"
    if ((purge_keys == 1)); then
        force_remove \
            "${config_dir}/wg_inet.key" "${config_dir}/wg_inet.psk" \
            "${config_dir}/wg_inet.pub"
    fi
}

_ws_logout_revoke_remote() {
    local session_hash="${1:-}"
    [[ -n "${session_hash}" ]] || return 0

    local tmp_dir tmp_trap="" body rc=0 hc=""
    gcm_mktemp_dir tmp_dir tmp_trap
    body="${tmp_dir}/logout.json"
    hc="$(ws_http_call DELETE "Session" "${session_hash}" "${body}")" || rc=$?
    if ((rc != 0)); then
        log_warn "DELETE Session failed (curl exit ${rc}," \
            "HTTP ${hc:-000}); local auth already cleared."
    elif [[ "${hc:-}" != "200" ]]; then
        local ec em
        ec="$(_ws_extract_err_field "${body}" \
            '.errorCode // "unknown"' 'unknown')"
        em="$(_ws_extract_err_field "${body}" \
            '.errorMessage // ""' '')"
        log_warn "DELETE Session returned HTTP ${hc:-000}" \
            "(errorCode=${ec}${em:+, ${em}}); local auth already cleared."
    else
        local ec
        ec="$(_ws_extract_err_field "${body}" \
            '.errorCode // 0' 'parse_err')"
        if [[ "${ec}" != "0" ]]; then
            local em
            em="$(_ws_extract_err_field "${body}" \
                '.errorMessage // ""' '')"
            log_warn "DELETE Session rejected" \
                "(errorCode=${ec}${em:+, ${em}});" \
                "local auth already cleared."
        fi
    fi
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}

ws_logout_session() {
    local config_dir="${1:?missing config dir}"
    local purge_keys="${2:-0}"
    shift 2 2>/dev/null || shift $#
    local -a cleanup_locks=("$@")

    if ((GCM_DRY_RUN == 1)); then
        local -A auth=()
        config_load_auth "${config_dir}" auth
        if [[ -n "${auth["SESSION_AUTH_HASH"]:-}" ]]; then
            log_info "Dry-run: would call DELETE Session"
        fi
        log_info "Dry-run: would remove ${config_dir}/auth.env"
        if ((purge_keys == 1)); then
            log_info "Dry-run: would remove ${config_dir}/wg_inet.key"
            log_info "Dry-run: would remove ${config_dir}/wg_inet.psk"
            log_info "Dry-run: would remove ${config_dir}/wg_inet.pub"
        fi
        return 0
    fi

    # Clear local credentials under locks first so global locks are never
    # held across Windscribe HTTPS revocation I/O.
    local session_hash=""
    _ws_run_with_locks "${cleanup_locks[@]}" -- \
        _ws_logout_local_cleanup "${config_dir}" "${purge_keys}" session_hash
    _ws_logout_revoke_remote "${session_hash}"
    log_info "Windscribe session cleared from ${config_dir}."
}

ws_cmd_login() {
    local usage="${1:?missing usage}"
    local force_desc="${2:?missing force-init description}"
    local cfg_dir="${3:?missing config dir}"
    local state_dir="${4:?missing state dir}"
    local lock_state_dir="${5:?missing lock state dir}"
    local prep_mode="${6:-config}"
    shift 6

    local force_init=0 username=""
    cli_reset
    cli_set_help "${usage}"
    cli_define_flag "force_init" "-f|--force-init" "${force_desc}" 0
    cli_define_option "username" "-u|--username" \
        "Windscribe account username" 0 ""
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq openssl base64 wg
    if [[ "${prep_mode}" == "config" ]]; then
        config_load "${cfg_dir}"
    elif [[ "${prep_mode}" == "private_dirs" ]] &&
        ((${GCM_DRY_RUN:-0} == 0)); then
        create_directory "${cfg_dir}" "${state_dir}"
        set_permissions 0700 "${cfg_dir}" "${state_dir}"
    fi
    local rec_lock=""
    gcm_reconcile_lock_path rec_lock
    ws_login_interactive "${cfg_dir}" "${state_dir}" "${username}" \
        "${force_init}" "${rec_lock}" "${lock_state_dir}/state.lock"
}

ws_cmd_logout() {
    local usage="${1:?missing usage}"
    local purge_desc="${2:?missing purge-keys description}"
    local cfg_dir="${3:?missing config dir}"
    local lock_state_dir="${4:?missing lock state dir}"
    shift 4

    local purge_keys=0
    cli_reset
    cli_set_help "${usage}"
    cli_define_flag "purge_keys" "-p|--purge-keys" "${purge_desc}" 0
    cli_parse "$@"

    ((${GCM_DRY_RUN:-0} == 1)) || require_root
    require_commands curl jq
    local rec_lock=""
    gcm_reconcile_lock_path rec_lock
    ws_logout_session "${cfg_dir}" "${purge_keys}" \
        "${rec_lock}" "${lock_state_dir}/state.lock"
}
