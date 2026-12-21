# shellcheck shell=bash
# Windscribe server inventory fetching, filtering, and node selection.

[[ -n "${_GCM_WS_INVENTORY_LOADED:-}" ]] && return 0
readonly _GCM_WS_INVENTORY_LOADED=1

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

readonly _WS_JQ_INVENTORY_HELPERS='
    def _ws_eq_ci($lf; $lflen):
        (. // "") | length == $lflen and ascii_downcase == $lf;
    def _ws_eligible_servers($use):
        ($loc_f | ascii_downcase) as $lf |
        ($lf | length) as $lflen |
        (reduce (
          $locs_a[0].data.locations[] as $l |
          ($lf == "" or
            ($l.country_code | _ws_eq_ci($lf; $lflen)) or
            ($l.short_name | _ws_eq_ci($lf; $lflen)) or
            ($l.name | _ws_eq_ci($lf; $lflen))
          ) as $loc_match |
          $l.datacenters[] |
          select(
            .id != null and
            (.status == 1) and
            ($req_p2p == 0 or (.p2p // 0) != 0) and
            ($is_prem == 1 or (.premium // 0) == 0) and
            ((.wg_pubkey // "") != "")
          ) |
          {
            id: .id,
            country_code: $l.country_code,
            city: .city,
            nick: .nick,
            p2p: (.p2p // 0),
            wg_pubkey: .wg_pubkey,
            dc_match: ($loc_match or
              (.nick | _ws_eq_ci($lf; $lflen)) or
              (.city | _ws_eq_ci($lf; $lflen)) or
              (.iata | _ws_eq_ci($lf; $lflen)))
          }
        ) as $d ({}; .[($d.id | tostring)] = $d)) as $dc_by_id |
        $srvs_a[0].data.servers[] |
        select(
          .dc_id != null and
          ((.fd // 0) == 0) and
          ((.[$use] // "") != "")
        ) |
        ($dc_by_id[(.dc_id | tostring)] // null) as $d |
        select(
          $d != null and
          .dc_id == $d.id and
          ($d.dc_match or
            (.host | _ws_eq_ci($lf; $lflen)) or
            (.ip | _ws_eq_ci($lf; $lflen)) or
            (.[$use] | _ws_eq_ci($lf; $lflen)))
        ) |
        {s: ., d: $d};
'

readonly _WS_JQ_INVENTORY_OK_EXPR='
    ($pmap_a | length) == 1 and
    ($locs_a | length) == 1 and
    ($srvs_a | length) == 1 and
    (($pmap_a[0].errorCode // 0) | tostring) == "0" and
    (($locs_a[0].errorCode // 0) | tostring) == "0" and
    (($srvs_a[0].errorCode // 0) | tostring) == "0"
'

declare -a _GCM_WS_INV_PIDS=()

_ws_collect_descendants() {
    local -n _wcd_out="${1:?missing out array}"
    shift
    local -a _wcd_queue=("$@")
    local -A _wcd_seen=()
    local _wcd_cur _wcd_f _wcd_line _wcd_child
    local -a _wcd_kids=()
    while ((${#_wcd_queue[@]} > 0)); do
        _wcd_cur="${_wcd_queue[0]}"
        _wcd_queue=("${_wcd_queue[@]:1}")
        [[ "${_wcd_cur}" =~ ^[0-9]+$ ]] || continue
        for _wcd_f in /proc/"${_wcd_cur}"/task/*/children; do
            [[ -r "${_wcd_f}" ]] || continue
            _wcd_line=""
            IFS= read -r _wcd_line <"${_wcd_f}" 2>/dev/null || true
            [[ -n "${_wcd_line}" ]] || continue
            _wcd_kids=()
            IFS=' ' read -r -a _wcd_kids <<<"${_wcd_line}" || true
            for _wcd_child in "${_wcd_kids[@]}"; do
                [[ "${_wcd_child}" =~ ^[0-9]+$ ]] || continue
                [[ -z "${_wcd_seen["${_wcd_child}"]:-}" ]] || continue
                _wcd_seen["${_wcd_child}"]=1
                _wcd_out+=("${_wcd_child}")
                _wcd_queue+=("${_wcd_child}")
            done
        done
    done
}

_ws_terminate_pids() {
    (($# > 0)) || return 0
    local -a _wtp_desc=()
    _ws_collect_descendants _wtp_desc "$@"
    local _wtp_p
    for _wtp_p in "$@"; do
        [[ -n "${_wtp_p}" ]] || continue
        kill -TERM "${_wtp_p}" 2>/dev/null || true
    done
    for _wtp_p in "${_wtp_desc[@]}"; do
        kill -TERM "${_wtp_p}" 2>/dev/null || true
    done
    for _wtp_p in "$@"; do
        [[ -n "${_wtp_p}" ]] || continue
        wait "${_wtp_p}" 2>/dev/null || true
    done
}

_ws_pid_list_remove() {
    local -n _wpr_list="${1:?missing list var}"
    local _wpr_done="${2:?missing pid}"
    local -a _wpr_next=()
    local _wpr_p
    for _wpr_p in "${_wpr_list[@]}"; do
        [[ "${_wpr_p}" == "${_wpr_done}" ]] || _wpr_next+=("${_wpr_p}")
    done
    _wpr_list=("${_wpr_next[@]}")
}

_ws_fetch_inventory_cleanup() {
    ((${#_GCM_WS_INV_PIDS[@]} > 0)) || return 0
    local -a _wfic_pids=("${_GCM_WS_INV_PIDS[@]}")
    _GCM_WS_INV_PIDS=()
    _ws_terminate_pids "${_wfic_pids[@]}"
}

_ws_fetch_inventory_raw() {
    local session_hash="$1"
    local pmap_f="$2"
    local locs_f="$3"
    local srvs_f="$4"

    local pmap_hc_f="${pmap_f}.hc"
    local locs_hc_f="${locs_f}.hc"
    local srvs_hc_f="${srvs_f}.hc"
    local pmap_pid="" locs_pid="" srvs_pid="" inv_trap=""
    local pmap_rc=0 locs_rc=0 srvs_rc=0
    local pmap_hc="" locs_hc="" srvs_hc=""

    _GCM_WS_INV_PIDS=()
    gcm_push_trap "_ws_fetch_inventory_cleanup" inv_trap

    ws_http_call GET "PortMap" "${session_hash}" "${pmap_f}" \
        --data-urlencode "version=6" >"${pmap_hc_f}" &
    pmap_pid=$!
    _GCM_WS_INV_PIDS+=("${pmap_pid}")
    ws_http_call GET "Inventory/locations" "${session_hash}" \
        "${locs_f}" >"${locs_hc_f}" &
    locs_pid=$!
    _GCM_WS_INV_PIDS+=("${locs_pid}")
    ws_http_call GET "Inventory/servers" "${session_hash}" \
        "${srvs_f}" >"${srvs_hc_f}" &
    srvs_pid=$!
    _GCM_WS_INV_PIDS+=("${srvs_pid}")

    wait "${pmap_pid}" || pmap_rc=$?
    _ws_pid_list_remove _GCM_WS_INV_PIDS "${pmap_pid}"
    wait "${locs_pid}" || locs_rc=$?
    _ws_pid_list_remove _GCM_WS_INV_PIDS "${locs_pid}"
    wait "${srvs_pid}" || srvs_rc=$?
    _ws_pid_list_remove _GCM_WS_INV_PIDS "${srvs_pid}"

    _GCM_WS_INV_PIDS=()
    gcm_disarm_trap "${inv_trap}"

    if [[ -r "${pmap_hc_f}" ]]; then
        pmap_hc="$(<"${pmap_hc_f}")"
    fi
    if [[ -r "${locs_hc_f}" ]]; then
        locs_hc="$(<"${locs_hc_f}")"
    fi
    if [[ -r "${srvs_hc_f}" ]]; then
        srvs_hc="$(<"${srvs_hc_f}")"
    fi
    force_remove "${pmap_hc_f}" "${locs_hc_f}" "${srvs_hc_f}"

    ((pmap_rc == 0)) ||
        die "PortMap request failed" \
            "(curl exit ${pmap_rc}, HTTP ${pmap_hc:-000})."
    ((locs_rc == 0)) ||
        die "Inventory/locations failed" \
            "(curl exit ${locs_rc}, HTTP ${locs_hc:-000})."
    ((srvs_rc == 0)) ||
        die "Inventory/servers failed" \
            "(curl exit ${srvs_rc}, HTTP ${srvs_hc:-000})."
}

_ws_diagnose_inventory_files() {
    local pmap_f="$1"
    local locs_f="$2"
    local srvs_f="$3"
    local login_cmd="${4:-gcm login}"
    _ws_check_api_json "${pmap_f}" "PortMap" "${login_cmd}"
    _ws_check_api_json "${locs_f}" "Inventory/locations" "${login_cmd}"
    _ws_check_api_json "${srvs_f}" "Inventory/servers" "${login_cmd}"
}

_ws_validate_inventory_files() {
    local pmap_f="$1"
    local locs_f="$2"
    local srvs_f="$3"
    local login_cmd="${4:-gcm login}"
    if jq --exit-status --null-input \
        --slurpfile locs_a "${locs_f}" \
        --slurpfile pmap_a "${pmap_f}" \
        --slurpfile srvs_a "${srvs_f}" \
        "${_WS_JQ_INVENTORY_OK_EXPR}" >/dev/null 2>&1; then
        return 0
    fi
    _ws_diagnose_inventory_files "${pmap_f}" "${locs_f}" "${srvs_f}" \
        "${login_cmd}"
    die "Inventory validation failed."
}

_ws_fetch_inventory() {
    local session_hash="$1"
    local pmap_f="$2"
    local locs_f="$3"
    local srvs_f="$4"
    local login_cmd="${5:-gcm login}"

    _ws_fetch_inventory_raw "${session_hash}" "${pmap_f}" "${locs_f}" \
        "${srvs_f}"
    _ws_validate_inventory_files "${pmap_f}" "${locs_f}" "${srvs_f}" \
        "${login_cmd}"
}

ws_fetch_inventory_dir() {
    local session_hash="${1:?missing session hash}"
    local inv_dir="${2:?missing inventory dir}"
    local login_cmd="${3:-gcm login}"
    create_directory "${inv_dir}"
    _ws_fetch_inventory "${session_hash}" \
        "${inv_dir}/portmap.json" \
        "${inv_dir}/locs.json" \
        "${inv_dir}/srvs.json" \
        "${login_cmd}"
}

_ws_query_inventory() {
    local jq_flags="$1"
    local pmap_f="$2"
    local locs_f="$3"
    local srvs_f="$4"
    local loc_filter="$5"
    local require_p2p="$6"
    local is_prem="$7"
    local jq_tail="$8"
    local login_cmd="${9:-}"
    if (($# >= 9)); then
        shift 9
    else
        shift 8
    fi

    local jq_guard=""
    if [[ -n "${login_cmd}" ]]; then
        jq_guard="if (${_WS_JQ_INVENTORY_OK_EXPR}) then .
            else error(\"ws_api_err\") end |"
    fi
    local jq_prog="${_WS_JQ_INVENTORY_HELPERS}
        ${jq_guard}
        (\$pmap_a[0].data.portmap[] |
          select(.heading == \"WireGuard\")) as \$wg |
        (\$wg.use // \"\") as \$use |
        ${jq_tail}"

    if [[ -n "${login_cmd}" ]]; then
        local rc=0
        jq "${jq_flags}" \
            --arg loc_f "${loc_filter}" \
            --argjson is_prem "${is_prem}" \
            --argjson req_p2p "${require_p2p}" \
            --null-input \
            --slurpfile locs_a "${locs_f}" \
            --slurpfile pmap_a "${pmap_f}" \
            --slurpfile srvs_a "${srvs_f}" \
            "$@" \
            "${jq_prog}" 2>/dev/null || rc=$?
        if ((rc != 0)); then
            _ws_diagnose_inventory_files "${pmap_f}" "${locs_f}" \
                "${srvs_f}" "${login_cmd}"
            return "${rc}"
        fi
        return 0
    fi

    jq "${jq_flags}" \
        --arg loc_f "${loc_filter}" \
        --argjson is_prem "${is_prem}" \
        --argjson req_p2p "${require_p2p}" \
        --null-input \
        --slurpfile locs_a "${locs_f}" \
        --slurpfile pmap_a "${pmap_f}" \
        --slurpfile srvs_a "${srvs_f}" \
        "$@" \
        "${jq_prog}"
}

_ws_run_node_selection() {
    local _rns_pmap="${1:?missing portmap json}"
    local _rns_locs="${2:?missing locs json}"
    local _rns_srvs="${3:?missing srvs json}"
    local _rns_loc_f="${4:-}"
    local _rns_req_p2p="${5:-0}"
    local _rns_is_prem="${6:-0}"
    local _rns_port_ovr="${7:-}"
    local -n _rns_out="${8:?missing out map}"
    local _rns_login_cmd="${9:-}"
    _rns_out=()

    local _rns_tail='
        (if $port_ovr != "" then ($port_ovr | tonumber? // $port_ovr)
         else ($wg.ports[0] | tonumber? // .) end) as $port |
        (reduce (
          _ws_eligible_servers($use) |
          {
            k: [(.s.net_load // 100), -(.s.weight // 0), .s.host],
            s: .s,
            d: .d
          }
        ) as $c (null;
          if . == null or $c.k < .k then $c else . end
        )) as $best |
        if $best == null then empty
        else
          {
            host: $best.s.host,
            endpoint_ip: $best.s[$use],
            port: $port,
            wg_pubkey: $best.d.wg_pubkey,
            srv_ipv6: (if ($best.s.ipv6 // 0) == 1 then 1 else 0 end),
            amneziawg_config_id: (
              $srvs_a[0].data.amneziawg_config_id // ""
            ),
            country_code: $best.d.country_code,
            city: $best.d.city
          } |
          (.host // "" | tostring) + "\u0000" +
          (.endpoint_ip // "" | tostring) + "\u0000" +
          (.port // "" | tostring) + "\u0000" +
          (.wg_pubkey // "" | tostring) + "\u0000" +
          (.srv_ipv6 // 0 | tostring) + "\u0000" +
          tojson + "\u0000"
        end
    '

    local _rns_host="" _rns_ip="" _rns_port="" _rns_pub=""
    local _rns_sv6="" _rns_json="" _rns_ok=0 _rns_rc=0
    if {
        IFS= read -r -d '' _rns_host &&
            IFS= read -r -d '' _rns_ip &&
            IFS= read -r -d '' _rns_port &&
            IFS= read -r -d '' _rns_pub &&
            IFS= read -r -d '' _rns_sv6 &&
            IFS= read -r -d '' _rns_json
    } < <(
        _ws_query_inventory "-rj" "${_rns_pmap}" "${_rns_locs}" \
            "${_rns_srvs}" "${_rns_loc_f}" "${_rns_req_p2p}" \
            "${_rns_is_prem}" "${_rns_tail}" "${_rns_login_cmd}" \
            --arg port_ovr "${_rns_port_ovr}"
    ); then
        _rns_ok=1
    fi
    wait "$!" || _rns_rc=$?
    ((_rns_rc == 0)) || return "${_rns_rc}"

    if ((_rns_ok == 0)) || [[ -z "${_rns_json}" ]]; then
        die "No eligible Windscribe WireGuard server matched filter;" \
            "check --location, WS_LOCATION, WS_P2P_LOCATION," \
            "or apps.d/<name>.conf."
    fi
    _rns_out["host"]="${_rns_host}"
    _rns_out["ip"]="${_rns_ip}"
    _rns_out["port"]="${_rns_port}"
    _rns_out["pub"]="${_rns_pub}"
    _rns_out["sv6"]="${_rns_sv6}"
    _rns_out["json"]="${_rns_json}"
}

_ws_validate_selected_node() {
    local sel_host="${1:-}"
    local sel_ip="${2:-}"
    local sel_port="${3:-}"
    local sel_pub="${4:-}"
    local sel_sv6="${5:-}"

    [[ "${sel_host}" =~ ^[A-Za-z0-9._-]+$ ]] ||
        die "Invalid server host from API:" \
            "$(sanitize_log_value "${sel_host}")"
    is_valid_ipv4 "${sel_ip}" ||
        die "Invalid endpoint_ip from API:" \
            "$(sanitize_log_value "${sel_ip}")"
    is_valid_port "${sel_port}" ||
        die "Invalid port from API: $(sanitize_log_value "${sel_port}")"
    is_valid_b64_key "${sel_pub}" || die "Invalid wg_pubkey from API."
    [[ "${sel_sv6}" =~ ^[01]$ ]] ||
        die "Invalid srv_ipv6 from API: $(sanitize_log_value "${sel_sv6}")"
}

ws_select_node() {
    local session_hash="${1:?missing session hash}"
    local location_filter="${2:-}"
    local require_p2p="${3:-0}"
    local is_prem="${4:-0}"
    local port_override="${5:-}"
    local out_file="${6:?missing out file}"
    local inv_dir="${7:-}"
    local login_cmd="${8:-gcm login}"

    local tmp_dir="" tmp_trap="" pmap_f="" locs_f="" srvs_f=""
    local sel_login_cmd=""
    if [[ -n "${inv_dir}" ]]; then
        pmap_f="${inv_dir}/portmap.json"
        locs_f="${inv_dir}/locs.json"
        srvs_f="${inv_dir}/srvs.json"
        [[ -r "${pmap_f}" && -r "${locs_f}" && -r "${srvs_f}" ]] ||
            die "Pre-fetched inventory directory missing required JSON files."
    else
        gcm_mktemp_dir tmp_dir tmp_trap
        pmap_f="${tmp_dir}/portmap.json"
        locs_f="${tmp_dir}/locs.json"
        srvs_f="${tmp_dir}/srvs.json"
        _ws_fetch_inventory_raw "${session_hash}" "${pmap_f}" "${locs_f}" \
            "${srvs_f}"
        sel_login_cmd="${login_cmd}"
    fi

    : >"${out_file}"
    local -A sel=()
    local sel_rc=0
    _ws_run_node_selection "${pmap_f}" "${locs_f}" "${srvs_f}" \
        "${location_filter}" "${require_p2p}" "${is_prem}" \
        "${port_override}" sel "${sel_login_cmd}" || sel_rc=$?
    if ((sel_rc != 0)); then
        if [[ -n "${tmp_dir}" ]]; then
            gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        fi
        return "${sel_rc}"
    fi
    printf '%s\n' "${sel[json]}" >"${out_file}"
    _ws_validate_selected_node "${sel[host]}" "${sel[ip]}" "${sel[port]}" \
        "${sel[pub]}" "${sel[sv6]}"
    if [[ -n "${tmp_dir}" ]]; then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
    fi
}

_ws_load_any_auth() {
    local _la_cfg_dir="${1:?missing config dir}"
    local _la_out_name="${2:?missing auth map var}"
    local _la_cmd_var="${3:-}"
    local -n _la_auth="${_la_out_name}"
    local _la_login_cmd=""

    if [[ -r "${_la_cfg_dir}/auth.env" ]]; then
        config_load_auth "${_la_cfg_dir}" "${_la_out_name}"
        if [[ -n "${_la_cmd_var}" ]]; then
            _la_login_cmd="$(_ws_login_cmd_for_dir "${_la_cfg_dir}")"
        fi
    elif [[ -r "${_la_cfg_dir}/p2p/auth.env" ]]; then
        config_load_auth "${_la_cfg_dir}/p2p" "${_la_out_name}"
        _la_login_cmd="gcm p2p login"
    else
        die "Not logged in; run 'gcm login' or 'gcm p2p login'."
    fi
    [[ -n "${_la_auth["SESSION_AUTH_HASH"]:-}" ]] ||
        die "Not logged in; run 'gcm login' or 'gcm p2p login'."
    if [[ -n "${_la_cmd_var}" ]]; then
        printf -v "${_la_cmd_var}" '%s' "${_la_login_cmd}"
    fi
}

ws_list_locations() {
    local cfg_dir="${1:?missing config dir}"
    local req_p2p="${2:-0}"
    local loc_filter="${3:-}"

    local login_cmd=""
    local -A auth=()
    _ws_load_any_auth "${cfg_dir}" auth login_cmd

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would query Windscribe Inventory/locations"
        return 0
    fi

    local tmp_dir tmp_trap="" pmap_f locs_f srvs_f rows_f
    gcm_mktemp_dir tmp_dir tmp_trap
    pmap_f="${tmp_dir}/portmap.json"
    locs_f="${tmp_dir}/locations.json"
    srvs_f="${tmp_dir}/servers.json"
    rows_f="${tmp_dir}/rows.tsv"
    _ws_fetch_inventory_raw "${auth[SESSION_AUTH_HASH]}" "${pmap_f}" \
        "${locs_f}" "${srvs_f}"

    local list_tail='
        def clean_field:
            if . == null then "-"
            else (tostring | if . == "" then "-" else . end) end;
        [
          _ws_eligible_servers($use) |
          {
            cc: (.d.country_code | clean_field),
            city: (.d.city | clean_field),
            nick: (.d.nick | clean_field),
            host: (.s.host | clean_field),
            ping_ip: (.s.ip | clean_field),
            wg_ip: (.s[$use] | clean_field),
            load: (((.s.net_load // 100) | tonumber?) // 100),
            p2p: (if .d.p2p != 0 then "yes" else "no" end)
          }
        ]
        | sort_by(.cc, .city, .nick, .load, .host)
        | .[]
        | [.cc, .city, .nick, .host, .ping_ip, .wg_ip, .load, .p2p]
        | @tsv
    '
    local q_rc=0
    _ws_query_inventory "-r" "${pmap_f}" "${locs_f}" "${srvs_f}" \
        "${loc_filter}" "${req_p2p}" "${auth[WS_IS_PREMIUM]:-0}" \
        "${list_tail}" "${login_cmd}" >"${rows_f}" || q_rc=$?
    if ((q_rc != 0)); then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        return "${q_rc}"
    fi
    strip_ansi --utf8 <"${rows_f}" |
        awk -F '\t' '
            BEGIN {
                fmt = "%-4s %-16s %-16s %-28s %-16s %-16s %-5s %s\n"
                printf fmt, "CC", "CITY", "NICK", "HOST", "PING_IP",
                    "WG_IP", "LOAD", "P2P"
            }
            {
                for (i = 1; i <= 8; i++) {
                    if ($i == "") {
                        $i = "-"
                    }
                }
                printf fmt, $1, $2, $3, $4, $5, $6, $7, $8
            }
        '

    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}
