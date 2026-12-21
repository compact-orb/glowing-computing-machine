# shellcheck shell=bash
# Unbound DoT and internal P2P DNS configuration via systemd-resolved.

[[ -n "${_GCM_UNBOUND_DNS_LOADED:-}" ]] && return 0
readonly _GCM_UNBOUND_DNS_LOADED=1

readonly GCM_UNBOUND_ADDR="127.0.53.1"
: "${GCM_UNBOUND_CONF:=${GCM_RUN_DIR:-/run/gcm}/unbound.conf}"
: "${GCM_UPLINK_LINKS_FILE:=${GCM_RUN_DIR:-/run/gcm}/uplink_dns_links}"
readonly GCM_UNBOUND_CONF GCM_UPLINK_LINKS_FILE

_dns_effective_policy() {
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
                die "Invalid .dns.domain '${_dep_srv_dom}' in ${_dep_peers}"
            _dep_dom="${_dep_srv_dom}"
        fi
        if [[ -n "${_dep_srv_ups}" ]]; then
            _validate_dns_upstreams "${_dep_srv_ups}" ||
                die "Invalid .dns.upstreams '${_dep_srv_ups}' in" \
                    "${_dep_peers}"
            _dep_mode="dot"
            _dep_ups="${_dep_srv_ups}"
        fi
    fi

    printf -v "${_dep_out_mode}" '%s' "${_dep_mode}"
    printf -v "${_dep_out_dom}" '%s' "${_dep_dom}"
    printf -v "${_dep_out_ups}" '%s' "${_dep_ups}"
}

dns_upstream_ips() {
    local -n out_v4="$1"
    local -n out_v6="$2"
    local peers_f="${3:-}"
    out_v4=()
    out_v6=()

    local _mode="" _dom="" raw_ups=""
    _dns_effective_policy "${peers_f}" _mode _dom raw_ups
    [[ "${_mode}" == "dot" && -n "${raw_ups}" ]] || return 0

    local normalized="${raw_ups//,/ }"
    local -a entries=()
    IFS=' ' read -r -a entries <<<"${normalized}"
    local e hp ip _u
    for e in "${entries[@]}"; do
        [[ -n "${e}" ]] || continue
        hp="${e%%#*}"
        ip="${hp%%@*}"
        ip="${ip#[}"
        ip="${ip%]}"
        if [[ "${ip}" == *:* ]]; then
            ipv6_expand_bytes "${ip}" _u || continue
            out_v6+=("${ip}")
        elif is_valid_ipv4 "${ip}"; then
            out_v4+=("${ip}")
        fi
    done
}

_unbound_render_conf() {
    local mode="$1"
    local domain="$2"
    local upstreams_csv="$3"
    local has_v6="${4:-0}"
    local robert_dns="${5:-10.255.255.1}"
    local cfg_dir="${6:-${GCM_CONFIG_DIR:-/etc/gcm}}"
    local peers_f="${7:-}"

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
        '    pidfile: ""' \
        '    port: 53' \
        '    qname-minimisation: yes' \
        '    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"' \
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
        local rows
        rows="$(
            jq -r '
                .peers[]? |
                [
                    (.device_id // ""),
                    (.assigned_ip // "")
                ] |
                if any(.[]; test("[|\\r\\n]")) then
                    error("delimiter")
                else
                    join("|")
                end
            ' "${peers_f}" 2>/dev/null || true
        )"
        local phost pip
        while IFS='|' read -r phost pip; do
            is_valid_hostname_label "${phost}" || continue
            is_valid_ipv4 "${pip}" || continue
            printf '    local-data: "%s.%s. 60 IN A %s"\n' \
                "${phost}" "${domain}" "${pip}"
        done <<<"${rows}"
    fi

    if [[ "${mode}" != "dot" || -z "${upstreams_csv}" ]]; then
        if ((${WS_INET_ENABLED:-1} == 1)); then
            printf '%s\n' \
                'forward-zone:' \
                '    name: "."' \
                '    forward-tls-upstream: no' \
                "    forward-addr: ${robert_dns}@53"
        fi
    else
        local normalized="${upstreams_csv//,/ }"
        local -a specs=()
        local -a addrs=()
        IFS=' ' read -r -a specs <<<"${normalized}"
        local spec hp ip
        for spec in "${specs[@]}"; do
            [[ -n "${spec}" ]] || continue
            hp="${spec%%#*}"
            ip="${hp%%@*}"
            ip="${ip#[}"
            ip="${ip%]}"
            if ((has_v6 == 0)) && [[ "${ip}" == *:* ]]; then
                continue
            fi
            addrs+=("${spec}")
        done
        if ((${#addrs[@]} > 0)); then
            printf '%s\n' \
                'forward-zone:' \
                '    name: "."' \
                '    forward-tls-upstream: yes'
            for spec in "${addrs[@]}"; do
                printf '    forward-addr: %s\n' "${spec}"
            done
        elif ((${WS_INET_ENABLED:-1} == 1)); then
            printf '%s\n' \
                'forward-zone:' \
                '    name: "."' \
                '    forward-tls-upstream: no' \
                "    forward-addr: ${robert_dns}@53"
        fi
    fi
}

dns_require_resolved() {
    ((${GCM_DRY_RUN:-0} == 1)) && return 0
    ((${GCM_SKIP_RESOLVECTL:-0} == 1)) && return 0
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
        "" | lo | ws-inet | ws-p2p | wg-p2p | vp_*)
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
        create_directory "${GCM_RUN_DIR:-/run/gcm}"
        write_file_atomic "${GCM_UPLINK_LINKS_FILE}" "0644" "${body}"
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

unbound_dns_apply() {
    local iface="${1:?missing iface}"
    local robert_dns="${2:-10.255.255.1}"
    local has_v6="${3:-0}"
    local peers_f="${4:-}"

    if ((GCM_DRY_RUN == 1)); then
        log_info "Dry-run: would configure unbound + resolvectl on ${iface}"
        return 0
    fi

    local cfg_dir="${GCM_CONFIG_DIR:-/etc/gcm}"
    local uplinks_list="" p2p_env_tag="0:" peers_tag="0:" conf_tag="0:"
    local resolved_id=""
    local input_fp="" was_active=0 stored_in_fp="" stored_out_fp=""
    if ((${GCM_SKIP_RESOLVECTL:-0} == 0)); then
        if [[ "${iface}" != "wg-p2p" ]]; then
            uplinks_list="$(_dns_active_uplinks)"
        fi
        resolved_id="$(_dns_resolved_invocation_id)"
        local p2p_env_f="${cfg_dir}/p2p.env"
        if [[ -r "${p2p_env_f}" ]]; then
            p2p_env_tag="1:$(<"${p2p_env_f}")"
        fi
        if [[ -n "${peers_f}" && -r "${peers_f}" ]]; then
            peers_tag="1:$(<"${peers_f}")"
        fi
        if [[ -r "${GCM_UNBOUND_CONF}" ]]; then
            conf_tag="1:$(<"${GCM_UNBOUND_CONF}")"
        fi
        input_fp="$(_gcm_fp_hash "${iface}" "${robert_dns}" "${has_v6}" \
            "${WS_INET_ENABLED:-1}" "${uplinks_list}" "${p2p_env_tag}" \
            "${peers_tag}" "${conf_tag}" "${resolved_id}")"
        if systemctl is-active --quiet gcm-unbound.service 2>/dev/null; then
            was_active=1
        fi
        local fp_path stored_fp=""
        fp_path="$(_gcm_fp_path "dns_apply")"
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
    _dns_effective_policy "${peers_f}" mode domain upstreams

    local conf_body
    conf_body="$(
        _unbound_render_conf "${mode}" "${domain}" "${upstreams}" \
            "${has_v6}" "${robert_dns}" "${cfg_dir}" "${peers_f}"
    )"
    local changed=1
    if [[ -r "${GCM_UNBOUND_CONF}" ]] &&
        printf '%s\n' "${conf_body}" | cmp --quiet "${GCM_UNBOUND_CONF}" -; then
        changed=0
    fi
    if ((changed == 1)); then
        create_directory "${GCM_RUN_DIR:-/run/gcm}"
        if command -v unbound-checkconf >/dev/null 2>&1; then
            local chk_dir chk_trap="" chk_f
            gcm_mktemp_dir chk_dir chk_trap
            chk_f="${chk_dir}/unbound.conf"
            printf '%s\n' "${conf_body}" >"${chk_f}"
            unbound-checkconf "${chk_f}" >/dev/null
            force_remove "${chk_dir}"
            gcm_disarm_trap "${chk_trap}"
        fi
        write_file_atomic "${GCM_UNBOUND_CONF}" "0644" "${conf_body}"$'\n'
    fi

    if ((${GCM_SKIP_RESOLVECTL:-0} == 1)); then
        return 0
    fi

    if ((changed == 1 || was_active == 0)); then
        if ((was_active == 1)); then
            systemctl reload-or-restart gcm-unbound.service
        else
            systemctl start gcm-unbound.service
        fi
        _unbound_wait_listen ||
            log_warn "gcm-unbound.service did not bind ${GCM_UNBOUND_ADDR}:53."
    fi

    local render_fp
    render_fp="$(_gcm_fp_hash "${iface}" "${domain}" "${conf_body}" \
        "${uplinks_list}" "${resolved_id}" "1")"
    if ((changed == 0 && was_active == 1 && ${GCM_FORCE_REFRESH:-0} == 0)) &&
        [[ -n "${resolved_id}" && -n "${stored_out_fp}" &&
            "${stored_out_fp}" == "${render_fp}" ]]; then
        _gcm_fp_write "dns_apply" "${input_fp}:${render_fp}"
        log_debug "DNS/uplink fingerprint unchanged; skipping resolvectl."
        return 0
    fi

    log_debug "resolvectl dns ${iface} ${GCM_UNBOUND_ADDR}"
    resolvectl dns "${iface}" "${GCM_UNBOUND_ADDR}"
    if [[ "${iface}" == "wg-p2p" ]]; then
        resolvectl domain "${iface}" "~${domain}"
        resolvectl default-route "${iface}" no
    else
        _dns_set_uplinks_default_route "no"
        resolvectl domain "${iface}" "~." "${domain}"
        resolvectl default-route "${iface}" yes
    fi
    resolvectl dnssec "${iface}" no
    resolvectl dnsovertls "${iface}" no
    if ((changed == 1)); then
        conf_tag="1:${conf_body}"
        input_fp="$(_gcm_fp_hash "${iface}" "${robert_dns}" "${has_v6}" \
            "${WS_INET_ENABLED:-1}" "${uplinks_list}" "${p2p_env_tag}" \
            "${peers_tag}" "${conf_tag}" "${resolved_id}")"
    fi
    if [[ -n "${resolved_id}" ]]; then
        _gcm_fp_write "dns_apply" "${input_fp}:${render_fp}"
    fi
}

unbound_dns_revert() {
    local iface="${1:?missing iface}"
    ((GCM_DRY_RUN == 1)) && return 0
    ((${GCM_SKIP_RESOLVECTL:-0} == 1)) && return 0
    resolvectl revert "${iface}" 2>/dev/null || true
    if [[ "${iface}" != "wg-p2p" ]]; then
        _dns_set_uplinks_default_route "yes"
    fi
    _gcm_fp_clear dns_apply
}
