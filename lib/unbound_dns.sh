# shellcheck shell=bash
# Unbound DoT and internal P2P DNS configuration via systemd-resolved.

[[ -n "${_GCM_UNBOUND_DNS_LOADED:-}" ]] && return 0
readonly _GCM_UNBOUND_DNS_LOADED=1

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
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi

readonly GCM_UNBOUND_ADDR="127.0.53.1"
if [[ -z "${GCM_UNBOUND_CONF:-}" || -z "${GCM_UPLINK_LINKS_FILE:-}" ]]; then
    _gcm_ub_run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    : "${GCM_UNBOUND_CONF:=${_gcm_ub_run_dir}/unbound.conf}"
    : "${GCM_UPLINK_LINKS_FILE:=${_gcm_ub_run_dir}/uplink_dns_links}"
    unset _gcm_ub_run_dir
fi
readonly GCM_UNBOUND_CONF GCM_UPLINK_LINKS_FILE

dns_effective_policy() {
    local _dep_peers="${1:-}"
    local _dep_out_mode="${2:?missing mode var}"
    local _dep_out_dom="${3:?missing dom var}"
    local _dep_out_ups="${4:?missing ups var}"
    local _dep_mode="robert"
    local _dep_dom="gcm.internal"
    local _dep_ups=""

    if [[ -n "${_dep_peers}" && -r "${_dep_peers}" ]]; then
        local _dep_srv_dom="" _dep_srv_ups=""
        {
            IFS= read -r _dep_srv_dom || true
            IFS= read -r _dep_srv_ups || true
        } < <(
            jq -r '(.dns.domain // ""), ((.dns.upstreams // []) | join(","))' \
                "${_dep_peers}" 2>/dev/null || true
        )
        if [[ -n "${_dep_srv_dom}" ]]; then
            is_valid_dns_domain "${_dep_srv_dom}" ||
                die "Invalid .dns.domain" \
                    "'$(sanitize_log_value "${_dep_srv_dom}")'" \
                    "in ${_dep_peers}"
            _dep_dom="${_dep_srv_dom}"
        fi
        if [[ -n "${_dep_srv_ups}" ]]; then
            validate_dns_upstreams "${_dep_srv_ups}" ||
                die "Invalid .dns.upstreams" \
                    "'$(sanitize_log_value "${_dep_srv_ups}")'" \
                    "in ${_dep_peers}"
            _dep_mode="dot"
            _dep_ups="${_dep_srv_ups}"
        fi
    fi

    printf -v "${_dep_out_mode}" '%s' "${_dep_mode}"
    printf -v "${_dep_out_dom}" '%s' "${_dep_dom}"
    printf -v "${_dep_out_ups}" '%s' "${_dep_ups}"
}

_dns_parse_upstreams() {
    local _dpu_raw="${1:-}"
    local _dpu_has_v6="${2:-1}"
    local _dpu_v4_name="${3:-}"
    local _dpu_v6_name="${4:-}"
    local _dpu_specs_name="${5:-}"
    if [[ -n "${_dpu_v4_name}" ]]; then
        local -n _dpu_v4="${_dpu_v4_name}"
        _dpu_v4=()
    fi
    if [[ -n "${_dpu_v6_name}" ]]; then
        local -n _dpu_v6="${_dpu_v6_name}"
        _dpu_v6=()
    fi
    if [[ -n "${_dpu_specs_name}" ]]; then
        local -n _dpu_specs="${_dpu_specs_name}"
        _dpu_specs=()
    fi
    [[ -n "${_dpu_raw}" ]] || return 0

    local _dpu_norm="${_dpu_raw//,/ }"
    local -a _dpu_entries=()
    IFS=' ' read -r -a _dpu_entries <<<"${_dpu_norm}"
    local _dpu_e _dpu_hp _dpu_ip _dpu_u _dpu_bracketed
    for _dpu_e in "${_dpu_entries[@]}"; do
        [[ -n "${_dpu_e}" ]] || continue
        validate_dns_upstream_entry "${_dpu_e}" || continue
        _dpu_hp="${_dpu_e%%#*}"
        _dpu_ip="${_dpu_hp%%@*}"
        _dpu_bracketed=0
        if [[ "${_dpu_ip}" == "["?*"]" ]]; then
            _dpu_ip="${_dpu_ip:1:${#_dpu_ip}-2}"
            _dpu_bracketed=1
        fi
        if ((_dpu_bracketed == 1)) || [[ "${_dpu_ip}" == *:* ]]; then
            ipv6_expand_bytes "${_dpu_ip}" _dpu_u || continue
            if [[ -n "${_dpu_v6_name}" ]]; then
                _dpu_v6+=("${_dpu_ip}")
            fi
            if ((_dpu_has_v6 == 1)) && [[ -n "${_dpu_specs_name}" ]]; then
                _dpu_specs+=("${_dpu_e}")
            fi
        elif is_valid_ipv4 "${_dpu_ip}"; then
            if [[ -n "${_dpu_v4_name}" ]]; then
                _dpu_v4+=("${_dpu_ip}")
            fi
            if [[ -n "${_dpu_specs_name}" ]]; then
                _dpu_specs+=("${_dpu_e}")
            fi
        fi
    done
}

dns_upstream_ips() {
    local _dui_v4_name="${1:?missing v4 out}"
    local _dui_v6_name="${2:?missing v6 out}"
    local _dui_peers="${3:-}"
    local -n _dui_v4="${_dui_v4_name}"
    local -n _dui_v6="${_dui_v6_name}"
    # shellcheck disable=SC2034
    _dui_v4=()
    # shellcheck disable=SC2034
    _dui_v6=()

    local _dui_mode="" _dui_dom="" _dui_raw="${4:-}"
    if (($# >= 4)); then
        [[ -n "${_dui_raw}" ]] || return 0
    else
        dns_effective_policy "${_dui_peers}" _dui_mode _dui_dom _dui_raw
        [[ "${_dui_mode}" == "dot" && -n "${_dui_raw}" ]] || return 0
    fi
    _dns_parse_upstreams "${_dui_raw}" 1 "${_dui_v4_name}" "${_dui_v6_name}"
}

_unbound_emit_robert_forward_zone() {
    local robert_dns="$1"
    ((${WS_INET_ENABLED:-1} == 1)) || return 0
    printf '%s\n' \
        'forward-zone:' \
        '    name: "."' \
        '    forward-tls-upstream: no' \
        "    forward-addr: ${robert_dns}@53"
}

_unbound_render_conf() {
    local mode="$1"
    local domain="$2"
    local upstreams_csv="$3"
    local has_v6="${4:-0}"
    local robert_dns="${5:-${GCM_ROBERT_DNS_DEFAULT}}"
    local cfg_dir="${6:-${GCM_CONFIG_DIR:-/etc/gcm}}"
    local peers_f="${7:-}"
    local pidfile="${8-}"
    local ca_bundle="${9-/etc/ssl/certs/ca-certificates.crt}"

    local do_ip6="no"
    ((has_v6 == 1)) && do_ip6="yes"

    printf '%s\n' \
        'server:' \
        '    access-control: 127.0.0.0/8 allow' \
        '    access-control: ::1 allow' \
        '    chroot: ""' \
        "    do-ip6: ${do_ip6}" \
        '    do-not-query-localhost: no' \
        '    hide-identity: yes' \
        '    hide-version: yes' \
        "    interface: ${GCM_UNBOUND_ADDR}" \
        '    module-config: "iterator"' \
        "    pidfile: \"${pidfile}\"" \
        '    port: 53' \
        '    qname-minimisation: yes'
    if gcm_is_android; then
        printf '    directory: "%s"\n' \
            "${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    fi
    if [[ -n "${ca_bundle}" ]]; then
        printf '    tls-cert-bundle: "%s"\n' "${ca_bundle}"
    fi
    printf '%s\n' \
        '    username: ""' \
        "    local-zone: \"${domain}.\" static"

    if [[ -r "${cfg_dir}/p2p.env" ]]; then
        config_load_p2p "${cfg_dir}"
        if is_valid_ipv4 "${P2P_ASSIGNED_IP:-}"; then
            local self_host="${P2P_DEVICE_ID:-}"
            if is_valid_hostname_label "${self_host}"; then
                printf '    local-data: "%s.%s. 60 IN A %s"\n' \
                    "${self_host}" "${domain}" "${P2P_ASSIGNED_IP}"
            fi
        fi
    fi

    if [[ -n "${peers_f}" && -r "${peers_f}" ]]; then
        # Uses _GCM_JQ_VALIDATE_DEFS (lib/validate.sh) for valid_hostname_label
        # and parse_ipv4; their Oniguruma \A/\z anchors (not ^/$) prevent
        # newline injection into unbound.conf local-data directives.
        jq -r --arg dom "${domain}" "${_GCM_JQ_VALIDATE_DEFS}"'
            objects | .peers | arrays[] | objects |
            .device_id as $h |
            (if (.assigned_ip | type) == "string" then
                (.assigned_ip | rtrimstr("/32"))
            else null end) as $ip |
            select(
                ($h | valid_hostname_label) and
                (($ip | parse_ipv4) != null)
            ) |
            "    local-data: \"\($h).\($dom). 60 IN A \($ip)\""
        ' "${peers_f}" 2>/dev/null || true
    fi

    local -a addrs=()
    if [[ "${mode}" == "dot" && -n "${upstreams_csv}" ]]; then
        _dns_parse_upstreams "${upstreams_csv}" "${has_v6}" "" "" addrs
    fi
    if ((${#addrs[@]} > 0)); then
        printf '%s\n' \
            'forward-zone:' \
            '    name: "."' \
            '    forward-tls-upstream: yes'
        local spec
        for spec in "${addrs[@]}"; do
            printf '    forward-addr: %s\n' "${spec}"
        done
    else
        _unbound_emit_robert_forward_zone "${robert_dns}"
    fi
}

dns_require_resolved() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    ((${GCM_SKIP_RESOLVECTL:-0} == 1)) && return 0
    gcm_is_android && return 0
    require_commands resolvectl systemctl
    systemctl is-active --quiet systemd-resolved.service 2>/dev/null ||
        die "systemd-resolved.service is inactive; enable it before gcm."
    local rc_path="${GCM_RESOLV_CONF:-/etc/resolv.conf}"
    if ! grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.53\b' \
        "${rc_path}" 2>/dev/null; then
        die "${rc_path} must point to 127.0.0.53" \
            "(systemd-resolved stub)."
    fi
}

_unbound_wait_listen() {
    local max_tries="${GCM_UNBOUND_WAIT_TRIES:-30}"
    local interval="${GCM_UNBOUND_WAIT_INTERVAL:-0.1}"
    local i
    for ((i = 0; i < max_tries; i++)); do
        if ss --listening --numeric --udp 2>/dev/null |
            grep -F "${GCM_UNBOUND_ADDR}:53" >/dev/null; then
            return 0
        fi
        sleep "${interval}"
    done
    return 1
}

_unbound_ensure_listening() {
    local allow_restart="${1:-0}"
    if _unbound_wait_listen; then
        return 0
    fi
    if ((allow_restart == 1)); then
        log_warn "gcm-unbound.service did not bind ${GCM_UNBOUND_ADDR}:53;" \
            "restarting."
        systemctl restart gcm-unbound.service || return 1
        if _unbound_wait_listen; then
            return 0
        fi
    fi
    log_error "gcm-unbound.service failed to bind ${GCM_UNBOUND_ADDR}:53."
    return 1
}

_dns_active_uplinks() {
    local LC_ALL=C
    local raw="" line ifname
    local -a uplinks=()
    raw="$(ip -o link show up 2>/dev/null || true)"
    while IFS= read -r line; do
        [[ "${line}" == *": "* ]] || continue
        ifname="${line#*: }"
        ifname="${ifname%%: *}"
        ifname="${ifname%%@*}"
        case "${ifname}" in
        "" | lo | "${GCM_IF_INET}" | "${GCM_IF_WSP2P}" | \
            "${GCM_IF_P2P}" | vp_*)
            continue
            ;;
        esac
        uplinks+=("${ifname}")
    done <<<"${raw}"
    local i j key
    for ((i = 1; i < ${#uplinks[@]}; i++)); do
        key="${uplinks[i]}"
        j=$((i - 1))
        while ((j >= 0)) && [[ "${uplinks[j]}" > "${key}" ]]; do
            uplinks[j + 1]="${uplinks[j]}"
            j=$((j - 1))
        done
        uplinks[j + 1]="${key}"
    done
    if ((${#uplinks[@]} > 0)); then
        printf '%s\n' "${uplinks[@]}"
    fi
}

_dns_set_uplinks_default_route() {
    local allow="$1"
    if [[ "${allow}" == "no" ]]; then
        local -a uplinks=()
        mapfile -t uplinks < <(_dns_active_uplinks)
        local body="" u
        for u in "${uplinks[@]}"; do
            [[ -n "${u}" ]] || continue
            resolvectl default-route "${u}" no 2>/dev/null || true
            body+="${u}"$'\n'
        done
        create_directory "${GCM_RUN_DIR:-$(gcm_default_run_dir)}" || return 1
        write_file_atomic "${GCM_UPLINK_LINKS_FILE}" "0644" "${body}" ||
            return 1
    elif [[ -r "${GCM_UPLINK_LINKS_FILE}" ]]; then
        local u=""
        while IFS= read -r u || [[ -n "${u}" ]]; do
            [[ -n "${u}" ]] || continue
            resolvectl default-route "${u}" yes 2>/dev/null || true
        done <"${GCM_UPLINK_LINKS_FILE}"
        force_remove "${GCM_UPLINK_LINKS_FILE}"
    fi
}

_dns_resolved_invocation_id() {
    local id=""
    id="$(
        systemctl show --property=InvocationID --value \
            systemd-resolved.service 2>/dev/null || true
    )"
    id="${id//[$'\n\r ']/}"
    if [[ -n "${id}" ]]; then
        printf '%s\n' "${id}"
    fi
}

_unbound_compute_input_fp() {
    local iface="${1:?missing iface}"
    local robert_dns="${2:-${GCM_ROBERT_DNS_DEFAULT}}"
    local has_v6="${3:-0}"
    local cfg_dir="${4:-/etc/gcm}"
    local peers_f="${5:-}"
    local uplinks_list="${6:-}"
    local resolved_id="${7:-}"

    local p2p_env_tag="0:" peers_tag="0:" conf_tag="0:"
    local p2p_env_f="${cfg_dir}/p2p.env"
    if [[ -r "${p2p_env_f}" ]]; then
        p2p_env_tag="1:$(<"${p2p_env_f}")"
    fi
    if [[ -n "${peers_f}" && -r "${peers_f}" ]]; then
        peers_tag="1:$(<"${peers_f}")"
    fi
    if (($# >= 8)); then
        conf_tag="1:${8}"
    elif [[ -r "${GCM_UNBOUND_CONF}" ]]; then
        conf_tag="1:$(<"${GCM_UNBOUND_CONF}")"
    fi
    gcm_fp_hash "${iface}" "${robert_dns}" "${has_v6}" \
        "${WS_INET_ENABLED:-1}" "${uplinks_list}" "${p2p_env_tag}" \
        "${peers_tag}" "${conf_tag}" "${resolved_id}"
}

_unbound_sync_conf_file() {
    local conf_body="${1:?missing conf body}"
    local -n _us_changed="${2:?missing changed outvar}"
    _us_changed=1
    if [[ -r "${GCM_UNBOUND_CONF}" ]] &&
        printf '%s\n' "${conf_body}" | cmp --quiet "${GCM_UNBOUND_CONF}" -; then
        _us_changed=0
        return 0
    fi
    create_directory "${GCM_RUN_DIR:-$(gcm_default_run_dir)}" || return 1
    if command -v unbound-checkconf >/dev/null 2>&1; then
        local chk_dir chk_trap="" chk_f chk_rc=0
        gcm_mktemp_dir chk_dir chk_trap || return 1
        chk_f="${chk_dir}/unbound.conf"
        if ! printf '%s\n' "${conf_body}" >"${chk_f}"; then
            gcm_cleanup_tmp "${chk_dir}" "${chk_trap}"
            return 1
        fi
        unbound-checkconf "${chk_f}" >/dev/null || chk_rc=$?
        gcm_cleanup_tmp "${chk_dir}" "${chk_trap}"
        ((chk_rc == 0)) || return "${chk_rc}"
    fi
    write_file_atomic "${GCM_UNBOUND_CONF}" "0644" "${conf_body}"$'\n' ||
        return 1
}

_unbound_apply_resolvectl() {
    local iface="${1:?missing iface}"
    local domain="${2:?missing domain}"
    log_debug "resolvectl dns ${iface} ${GCM_UNBOUND_ADDR}"
    resolvectl dns "${iface}" "${GCM_UNBOUND_ADDR}" || return 1
    if [[ "${iface}" == "${GCM_IF_P2P}" ]]; then
        resolvectl domain "${iface}" "~${domain}" || return 1
        resolvectl default-route "${iface}" no || return 1
    else
        _dns_set_uplinks_default_route "no" || return 1
        resolvectl domain "${iface}" "~." "${domain}" || return 1
        resolvectl default-route "${iface}" yes || return 1
    fi
    resolvectl dnssec "${iface}" no || return 1
    resolvectl dnsovertls "${iface}" no || return 1
}

unbound_render_conf() {
    _unbound_render_conf "$@"
}

unbound_sync_conf_file() {
    _unbound_sync_conf_file "$@"
}

unbound_wait_listen() {
    _unbound_wait_listen "$@"
}

unbound_dns_apply() {
    if gcm_is_android; then
        if [[ -z "${_GCM_ANDROID_DNS_LOADED:-}" ]]; then
            # shellcheck source=../lib/android_dns.sh
            source "${GCM_LIB_DIR}/android_dns.sh"
        fi
        android_dns_apply "$@"
        return $?
    fi
    local iface="${1:?missing iface}"
    local robert_dns="${2:-${GCM_ROBERT_DNS_DEFAULT}}"
    local has_v6="${3:-0}"
    local peers_f="${4:-}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would configure unbound + resolvectl on ${iface}"
        return 0
    fi

    local cfg_dir="${GCM_CONFIG_DIR:-/etc/gcm}"
    local uplinks_list="" resolved_id=""
    local input_fp="" was_active=0 stored_in_fp="" stored_out_fp=""
    if ((${GCM_SKIP_RESOLVECTL:-0} == 0)); then
        if [[ "${iface}" != "${GCM_IF_P2P}" ]]; then
            uplinks_list="$(_dns_active_uplinks)"
        fi
        resolved_id="$(_dns_resolved_invocation_id)"
        input_fp="$(_unbound_compute_input_fp "${iface}" "${robert_dns}" \
            "${has_v6}" "${cfg_dir}" "${peers_f}" "${uplinks_list}" \
            "${resolved_id}")" || return 1
        if systemctl is-active --quiet gcm-unbound.service 2>/dev/null; then
            was_active=1
        fi
        local fp_path stored_fp=""
        fp_path="$(gcm_fp_path "dns_apply")"
        if ((${GCM_FORCE_REFRESH:-0} == 0)) && [[ -r "${fp_path}" ]]; then
            stored_fp="$(<"${fp_path}")"
            stored_fp="${stored_fp//[$'\n\r ']/}"
            stored_in_fp="${stored_fp%%:*}"
            [[ "${stored_fp}" == *:* ]] && stored_out_fp="${stored_fp#*:}"
        fi
        if ((${GCM_FORCE_REFRESH:-0} == 0 && was_active == 1)) &&
            [[ -n "${resolved_id}" && -r "${GCM_UNBOUND_CONF}" &&
                -n "${stored_in_fp}" &&
                "${stored_in_fp}" == "${input_fp}" ]]; then
            log_debug "DNS inputs unchanged; skipping unbound and resolvectl."
            return 0
        fi
    fi

    local mode="" domain="" upstreams=""
    dns_effective_policy "${peers_f}" mode domain upstreams || return 1

    local conf_body changed=0
    conf_body="$(
        _unbound_render_conf "${mode}" "${domain}" "${upstreams}" \
            "${has_v6}" "${robert_dns}" "${cfg_dir}" "${peers_f}"
    )" || return 1
    _unbound_sync_conf_file "${conf_body}" changed || return 1

    if ((${GCM_SKIP_RESOLVECTL:-0} == 1)); then
        return 0
    fi

    if ((changed == 1 || was_active == 0)); then
        if ((was_active == 1)); then
            systemctl reload-or-restart gcm-unbound.service || return 1
            _unbound_ensure_listening 1 || return 1
        else
            systemctl start gcm-unbound.service || return 1
            _unbound_ensure_listening 0 || return 1
        fi
    fi

    local render_fp
    render_fp="$(gcm_fp_hash "${iface}" "${domain}" "${conf_body}" \
        "${uplinks_list}" "${resolved_id}" "1")" || return 1
    if ((changed == 0 && was_active == 1 && ${GCM_FORCE_REFRESH:-0} == 0)) &&
        [[ -n "${resolved_id}" && -n "${stored_out_fp}" &&
            "${stored_out_fp}" == "${render_fp}" ]]; then
        gcm_fp_write "dns_apply" "${input_fp}:${render_fp}" || return 1
        log_debug "DNS/uplink fingerprint unchanged; skipping resolvectl."
        return 0
    fi

    if ((changed == 0 && was_active == 1)); then
        _unbound_ensure_listening 1 || return 1
    fi

    _unbound_apply_resolvectl "${iface}" "${domain}" || return 1
    if ((changed == 1)); then
        input_fp="$(_unbound_compute_input_fp "${iface}" "${robert_dns}" \
            "${has_v6}" "${cfg_dir}" "${peers_f}" "${uplinks_list}" \
            "${resolved_id}" "${conf_body}")" || return 1
    fi
    if [[ -n "${resolved_id}" ]]; then
        gcm_fp_write "dns_apply" "${input_fp}:${render_fp}" || return 1
    fi
}

unbound_dns_revert() {
    if gcm_is_android; then
        if [[ -z "${_GCM_ANDROID_DNS_LOADED:-}" ]]; then
            # shellcheck source=../lib/android_dns.sh
            source "${GCM_LIB_DIR}/android_dns.sh"
        fi
        android_dns_revert "$@"
        return $?
    fi
    local iface="${1:?missing iface}"
    ((GCM_DRY_RUN == 1)) && return 0
    ((${GCM_SKIP_RESOLVECTL:-0} == 1)) && return 0
    resolvectl revert "${iface}" 2>/dev/null || true
    if [[ "${iface}" != "${GCM_IF_P2P}" ]]; then
        _dns_set_uplinks_default_route "yes"
    fi
    gcm_fp_clear dns_apply
}
