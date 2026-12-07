# shellcheck shell=bash
# Unbound DoT and internal P2P DNS configuration via systemd-resolved.

[[ -n "${_GCM_UNBOUND_DNS_LOADED:-}" ]] && return 0
readonly _GCM_UNBOUND_DNS_LOADED=1

readonly GCM_UNBOUND_ADDR="127.0.53.1"
readonly GCM_UNBOUND_CONF="/run/gcm/unbound.conf"

_dns_effective_policy() {
    local _dep_peers="${1:-}"
    local _dep_out_mode="${2:?missing mode var}"
    local _dep_out_dom="${3:?missing dom var}"
    local _dep_out_ups="${4:?missing ups var}"
    local _dep_mode="robert"
    local _dep_dom="gcm.internal"
    local _dep_ups=""

    if [[ -n "${_dep_peers}" && -r "${_dep_peers}" ]]; then
        local _dep_srv_dom _dep_srv_ups
        _dep_srv_dom="$(
            jq -r '.dns.domain // empty' "${_dep_peers}" 2>/dev/null || true
        )"
        _dep_srv_ups="$(
            jq -r '(.dns.upstreams // []) | join(",")' "${_dep_peers}" \
                2>/dev/null || true
        )"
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

    printf '%s\n' 'forward-zone:' '    name: "."'
    if [[ "${mode}" != "dot" || -z "${upstreams_csv}" ]]; then
        printf '%s\n' \
            '    forward-tls-upstream: no' \
            "    forward-addr: ${robert_dns}@53"
    else
        printf '    forward-tls-upstream: yes\n'
        local normalized="${upstreams_csv//,/ }"
        local -a specs=()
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
            printf '    forward-addr: %s\n' "${spec}"
        done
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

    local mode="" domain="" upstreams=""
    _dns_effective_policy "${peers_f}" mode domain upstreams

    local conf_body
    conf_body="$(
        _unbound_render_conf "${mode}" "${domain}" "${upstreams}" \
            "${has_v6}" "${robert_dns}" "${GCM_CONFIG_DIR:-/etc/gcm}" \
            "${peers_f}"
    )"
    local changed=1
    if [[ -r "${GCM_UNBOUND_CONF}" ]] &&
        printf '%s\n' "${conf_body}" | cmp --quiet "${GCM_UNBOUND_CONF}" -; then
        changed=0
    fi
    if ((changed == 1)); then
        create_directory /run/gcm
        write_file_atomic "${GCM_UNBOUND_CONF}" "0644" "${conf_body}"$'\n'
    fi

    if ((${GCM_SKIP_RESOLVECTL:-0} == 1)); then
        return 0
    fi

    if ((changed == 1)) && command -v unbound-checkconf >/dev/null 2>&1; then
        unbound-checkconf "${GCM_UNBOUND_CONF}" >/dev/null
    fi
    if ((changed == 1)) ||
        ! systemctl is-active --quiet gcm-unbound.service 2>/dev/null; then
        systemctl reload-or-restart gcm-unbound.service
    fi

    log_debug "resolvectl dns ${iface} ${GCM_UNBOUND_ADDR}"
    resolvectl dns "${iface}" "${GCM_UNBOUND_ADDR}"
    if [[ "${iface}" == "wg-p2p" ]]; then
        resolvectl domain "${iface}" "~${domain}"
        resolvectl default-route "${iface}" no
    else
        resolvectl domain "${iface}" "~." "${domain}"
        resolvectl default-route "${iface}" yes
    fi
    resolvectl dnssec "${iface}" no
    resolvectl dnsovertls "${iface}" no
}

unbound_dns_revert() {
    local iface="${1:?missing iface}"
    ((GCM_DRY_RUN == 1)) && return 0
    ((${GCM_SKIP_RESOLVECTL:-0} == 1)) && return 0
    resolvectl revert "${iface}" 2>/dev/null || true
}
