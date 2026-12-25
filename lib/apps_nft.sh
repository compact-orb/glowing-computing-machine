# shellcheck shell=bash
# Root and per-app namespace nftables rendering (inet gcm_apps / inet gcm_app).

[[ -n "${_GCM_APPS_NFT_LOADED:-}" ]] && return 0
readonly _GCM_APPS_NFT_LOADED=1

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
if [[ -z "${_GCM_APPS_STATE_LOADED:-}" ]]; then
    # shellcheck source=../lib/apps_state.sh
    source "${GCM_LIB_DIR}/apps_state.sh"
fi

readonly GCM_APPS_NFT_TABLE="inet gcm_apps"

_app_nft_append_root_header() {
    local -n _anrh_batch="${1:?missing batch var}"
    _anrh_batch+="add table ${GCM_APPS_NFT_TABLE}"$'\n'
    _anrh_batch+="add chain ${GCM_APPS_NFT_TABLE} forward"
    _anrh_batch+=" { type filter hook forward priority -12; policy accept; }"
    _anrh_batch+=$'\n'
    _anrh_batch+="flush chain ${GCM_APPS_NFT_TABLE} forward"$'\n'
    _anrh_batch+="add chain ${GCM_APPS_NFT_TABLE} nat_pre"
    _anrh_batch+=" { type nat hook prerouting priority -100; }"$'\n'
    _anrh_batch+="flush chain ${GCM_APPS_NFT_TABLE} nat_pre"$'\n'
    _anrh_batch+="add chain ${GCM_APPS_NFT_TABLE} nat_out"
    _anrh_batch+=" { type nat hook output priority -100; }"$'\n'
    _anrh_batch+="flush chain ${GCM_APPS_NFT_TABLE} nat_out"$'\n'
    _anrh_batch+="add chain ${GCM_APPS_NFT_TABLE} nat_post"
    _anrh_batch+=" { type nat hook postrouting priority 100; }"$'\n'
    _anrh_batch+="flush chain ${GCM_APPS_NFT_TABLE} nat_post"$'\n'
}

_app_nft_append_app_rules() {
    local -n _anar_batch="${1:?missing batch var}"
    local vp_if="$2" app_ip="$3" allow_p2p="$4" ports_csv="$5" p2p_self="$6"

    if [[ "${allow_p2p}" == "1" ]]; then
        _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} forward"
        _anar_batch+=" iifname \"${vp_if}\" oifname \"${GCM_IF_P2P}\""
        _anar_batch+=" ip saddr ${app_ip} ip daddr ${P2P_SUBNET}"
        _anar_batch+=" counter accept"$'\n'
        _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} forward"
        _anar_batch+=" iifname \"${GCM_IF_P2P}\" oifname \"${vp_if}\""
        _anar_batch+=" ip saddr ${P2P_SUBNET} ip daddr ${app_ip}"
        _anar_batch+=" counter accept"$'\n'
        if is_valid_ipv4 "${p2p_self}"; then
            _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} nat_post"
            _anar_batch+=" iifname \"${vp_if}\" oifname \"${GCM_IF_P2P}\""
            _anar_batch+=" ip saddr ${app_ip} ip daddr ${P2P_SUBNET}"
            _anar_batch+=" snat ip to ${p2p_self}"$'\n'
        fi
    fi
    _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} forward"
    _anar_batch+=" iifname \"${vp_if}\" counter drop"$'\n'
    _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} forward"
    _anar_batch+=" oifname \"${vp_if}\" counter drop"$'\n'

    if [[ -n "${ports_csv}" ]]; then
        local -a plist=()
        IFS=',' read -r -a plist <<<"${ports_csv}"
        local port
        for port in "${plist[@]}"; do
            [[ -n "${port}" ]] || continue
            _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} nat_out"
            _anar_batch+=" ip daddr 127.0.0.1 tcp dport ${port}"
            _anar_batch+=" dnat ip to ${app_ip}:${port}"$'\n'
            if [[ "${allow_p2p}" == "1" ]] &&
                is_valid_ipv4 "${p2p_self}"; then
                _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} nat_pre"
                _anar_batch+=" iifname \"${GCM_IF_P2P}\" ip daddr ${p2p_self}"
                _anar_batch+=" tcp dport ${port}"
                _anar_batch+=" dnat ip to ${app_ip}:${port}"$'\n'
                _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} nat_out"
                _anar_batch+=" ip daddr ${p2p_self} tcp dport ${port}"
                _anar_batch+=" dnat ip to ${app_ip}:${port}"$'\n'
            fi
        done
        _anar_batch+="add rule ${GCM_APPS_NFT_TABLE} nat_post"
        _anar_batch+=" oifname \"${vp_if}\" ip saddr != ${P2P_SUBNET}"
        _anar_batch+=" ip daddr ${app_ip} masquerade"$'\n'
    fi
}

_app_sync_root_nft() {
    local cfg_dir="${1:?missing cfg_dir}"
    config_load "${cfg_dir}" || return 1
    config_load_p2p "${cfg_dir}" || return 1
    local p2p_self="${P2P_ASSIGNED_IP:-}"

    local -a state_files=()
    _app_list_state_files state_files
    if ((${#state_files[@]} == 0)); then
        if _run_nft list table "${GCM_APPS_NFT_TABLE}" >/dev/null 2>&1; then
            _run_nft delete table "${GCM_APPS_NFT_TABLE}" || return 1
        fi
        _gcm_fp_clear apps_nft
        return 0
    fi

    local app_hashes fp
    app_hashes="$(openssl dgst -sha256 -r "${state_files[@]}")" || return 1
    fp="$(_gcm_fp_hash "${p2p_self}" "${P2P_SUBNET}" "${app_hashes}")" ||
        return 1
    if _gcm_fp_matches "apps_nft" "${fp}" &&
        _run_nft list table "${GCM_APPS_NFT_TABLE}" >/dev/null 2>&1; then
        log_debug "App nftables fingerprint unchanged; skipping flush."
        return 0
    fi

    local jq_filter
    jq_filter='[(.vp_if // ""), (.app_ip // ""),'
    jq_filter+=' ((.allow_p2p // "") | tostring), (.ports // "")] |'
    jq_filter+=' if any(.[]; test("[|\\r\\n]")) then'
    jq_filter+=' error("delimiter") else join("|") end'
    local batch_out=""
    batch_out="$(jq -r "${jq_filter}" "${state_files[@]}")" || return 1
    local -a app_records=()
    if [[ -n "${batch_out}" ]]; then
        mapfile -t app_records <<<"${batch_out}"
    fi

    local batch=""
    _app_nft_append_root_header batch
    local app_info
    for app_info in "${app_records[@]}"; do
        local vp_if app_ip allow_p2p ports_csv
        IFS='|' read -r vp_if app_ip allow_p2p ports_csv <<<"${app_info}"
        _app_nft_append_app_rules batch "${vp_if}" "${app_ip}" \
            "${allow_p2p}" "${ports_csv}" "${p2p_self}"
    done

    _run_nft -f - <<<"${batch}" || return 1
    _gcm_fp_write "apps_nft" "${fp}"
}

_app_apply_ns_nft() {
    local ns="$1" allow_p2p="$2" host_ip="$3" ports_csv="$4" ws_v4="$5"

    local batch=""
    batch+="add table inet gcm_app"$'\n'
    batch+="add chain inet gcm_app wg_raw_pre"
    batch+=" { type filter hook prerouting priority -300; }"$'\n'
    batch+="flush chain inet gcm_app wg_raw_pre"$'\n'
    batch+="add chain inet gcm_app input"
    batch+=" { type filter hook input priority -10; policy drop; }"$'\n'
    batch+="flush chain inet gcm_app input"$'\n'
    batch+="add chain inet gcm_app output"
    batch+=" { type filter hook output priority -10; policy drop; }"$'\n'
    batch+="flush chain inet gcm_app output"$'\n'
    batch+="add chain inet gcm_app forward"
    batch+=" { type filter hook forward priority -10; policy drop; }"$'\n'
    batch+="flush chain inet gcm_app forward"$'\n'

    # Mitigate CVE-2019-14899 spoofing: drop non-local packets targeting ws_v4
    # that arrive on any interface other than ws-pf.
    batch+="add rule inet gcm_app wg_raw_pre iifname != \"ws-pf\""
    batch+=" ip daddr ${ws_v4} fib saddr type != local counter drop"$'\n'

    batch+="add rule inet gcm_app input iifname \"lo\" counter accept"$'\n'
    batch+="add rule inet gcm_app input ct state established,related"
    batch+=" counter accept"$'\n'
    batch+="add rule inet gcm_app input iifname \"ws-pf\" counter accept"$'\n'
    if ((allow_p2p == 1)); then
        batch+="add rule inet gcm_app input iifname \"vp-host\""
        batch+=" ip saddr ${P2P_SUBNET} counter accept"$'\n'
    fi
    if [[ -n "${ports_csv}" ]]; then
        batch+="add rule inet gcm_app input iifname \"vp-host\""
        batch+=" ip saddr ${host_ip} tcp dport { ${ports_csv} }"
        batch+=" counter accept"$'\n'
    fi

    batch+="add rule inet gcm_app output tcp flags syn"
    batch+=" tcp option maxseg size set rt mtu"$'\n'
    batch+="add rule inet gcm_app output oifname \"lo\" counter accept"$'\n'
    batch+="add rule inet gcm_app output oifname \"ws-pf\" counter accept"$'\n'
    if ((allow_p2p == 1)); then
        batch+="add rule inet gcm_app output oifname \"vp-host\""
        batch+=" ip daddr ${P2P_SUBNET} counter accept"$'\n'
    fi
    batch+="add rule inet gcm_app output oifname \"vp-host\""
    batch+=" ct state established,related counter accept"$'\n'

    _ns_nft "${ns}" -f - <<<"${batch}"
}
