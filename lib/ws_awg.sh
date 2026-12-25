# shellcheck shell=bash
# Windscribe AmneziaWG preset fetching, caching, resolution, and prefetching.

[[ -n "${_GCM_WS_AWG_LOADED:-}" ]] && return 0
readonly _GCM_WS_AWG_LOADED=1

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
if [[ -z "${_GCM_WS_INVENTORY_LOADED:-}" ]]; then
    # shellcheck source=../lib/ws_inventory.sh
    source "${GCM_LIB_DIR}/ws_inventory.sh"
fi

readonly WS_AWG_VER="2.0.0"

_ws_is_valid_awg_h() {
    local val="${1-}"
    [[ "${val}" =~ ^[0-9]{1,10}(-[0-9]{1,10})?$ ]] || return 1
    local lo="${val%%-*}" hi="${val#*-}"
    ((10#${lo} <= 4294967295 && 10#${hi} <= 4294967295)) || return 1
    ((10#${lo} <= 10#${hi}))
}

_ws_awg_static_fallback_json() {
    local i1=""
    i1+="<b 0xc6000000010843290a47ba8ba2ed000044d0e3efd9326adb60561baa3bc"
    i1+="4b52471b2d459ddcc9a508dffddc97e4d40d811d3de7bc98cf06ea85902361ca"
    i1+="3ae66b2a99c7de96f0ace4ba4710658aefde6dec6837bc1a48f47bbd63c6e60f"
    i1+="f494d3e1bea5f13927922401c40b0f4570d26be6806b506a9ff5f75ca86fae5f"
    i1+="8175d4b6bfd418df9b922cdff8e60b06decfe66f2b07da61a47b5c8b32fa999d"
    i1+="8feac21c8878b6e15ee03b8388b2afd9ffd3b46753b0284907b10747e526eebf"
    i1+="287ff08735929c4c5e4784a5e2ad3dd8ac8200d0e99ad1219e54060ddc72813e"
    i1+="8a3e2291ac713c5f3251c5d748fd68782a2e8eb0c021e437a79aafb253efae3e"
    i1+="e72e1051b647c45b676d3b9e474d4f60c7bf7d328106cb94f67eaf2c991cd704"
    i1+="3371debbf2b4159b8f80f5da0e1b18f4da35fca0a88026b375f1082731d1cbbe"
    i1+="9ba3ae2bfefec250ee328ded7f8330d4cda38f74a7fe10b58ace936fc83cfcb3"
    i1+="e1ebed520f7559549a8f20568a248e16949611057a3dd9952bae9b7be518c2b5"
    i1+="b2568b8582c165c73a6e8f9b042ec9702704a94dd99893421310d43ffc9caf00"
    i1+="3ff5fc7bcd718f3fa99d663a8bbad6b595ec1d4cf3c0ed1668d0541c4e5b7e5d"
    i1+="ed40c6628eb64b29f514424d08d8522ddf7b856e9b820441907177a3dbd9b958"
    i1+="172173be8c45c8c7b1816fe4d24927f9b12778153fc118194786c6cf49bc5cf0"
    i1+="9177f73be27917a239592f9acd9a21150abbd1ca93b1e305dc64d9883429a032"
    i1+="c3179e0639592c248cbacec00c90bfb5d5eaf8920bf80c47085a490ead8d0af4"
    i1+="5f6754e8ae5692f86be02c480ca2a1e6156dccf1bcb5c911c05e3c3a946ca234"
    i1+="61669c57d287dcfa9dd187fc6a58394f0b2878c07e1d8cb6be41725d49c118e9"
    i1+="ddbe1ae6e5d1a04b36ad98a24f0378deea84febb60b22dc81d8377fb3f21069d"
    i1+="83e90b9eba2b6b0ea95acf5fd0482a00d064a9b73e0b3732fde45404e22349a5"
    i1+="14151381fc6095a8204234359c28765e360a57eb222418b11be704651e4da1b5"
    i1+="2b135d31ba63a7f06a0f7b8b6177f9bd02fb517877a1340e59d8dbe52ea8135b"
    i1+="c80b2aa1959539803a31720ac949c7bf0785c2e413e8b83dd4fd40d8a63fbd83"
    i1+="2ecb727d0c0df04ce10dac6a7d6d75e264aaf856e7485cc2c4e1749f169e5ad4"
    i1+="de6f89a2333e362910dd0d962e3bf59a353df5760fd15956fe32e40f863ea020"
    i1+="e9709aa9a9ebeffc885e64231dc6fc384bc6a9e7e5c64c0eaf39f9f14a136588"
    i1+="83ee8dd94737cb3a8c2f7020bfacb80f0122866635873e248e22b5a5abc84d50"
    i1+="7e1720d3fb5f827d75c1d39235a361a217eb0587d1639b0b31aef1fe91958220"
    i1+="fcf934c2517dea2f1afe51cd63ac31b5f9323a427c36a5442f8a89b7494f1592"
    i1+="666f62be0d8cf67fdf5ef38fafc55b7b4f569a105dfa9925f0a41913c6ee1306"
    i1+="4d4b83f9ee1c3231c402d68a624e2388e357144be99197dcafb92118d9a9ec6f"
    i1+="e832771e12448a146fb5b9620a4718070b368aab646b03cce41ec4d5d9a9c880"
    i1+="a9cff06aba991cc0845030abbac87c67255f0373eb38444a51d0958e57c7a330"
    i1+="42697465c84abe6791cb8f28e484c4cd04f10791ad911b0dcc217f66cb3aa5fc"
    i1+="dbb1e2be88139c4ac2652e469122408feba59ad04f66eb8ab8c80aaf10c2ec1f"
    i1+="80b5be111d3ccc832df2395a947e335e7908fda5dcdaa14a61f0fa7156c94b1c"
    i1+="96e5c191d850e341adc2e22c8f69fcfa5c3e403eadc933f18be3734bc345def4"
    i1+="f40ea3e12>"
    jq --null-input \
        --arg ver "${WS_AWG_VER}" \
        --arg i1 "${i1}" \
        '{
            awg_version: $ver,
            fetched_at: 0,
            params: [{
                id: "fallback",
                title: "Z - API Blocked",
                countries: [],
                jc: 0, jmin: 0, jmax: 0,
                s1: 29, s2: 87, s3: 0, s4: 0,
                h1: "97329410", h2: "907372093",
                h3: "1342305062", h4: "1802786097",
                i1: $i1, i2: "", i3: "", i4: "", i5: ""
            }]
        }'
}

_ws_fa_fail() {
    local _fa_ev="$1"
    local _fa_msg="$2"
    if [[ -n "${_fa_ev}" ]]; then
        printf -v "${_fa_ev}" '%s' "${_fa_msg}"
    fi
    return 1
}

_ws_awg_normalize_params_json() {
    local _np_raw="${1:?missing raw json}"
    local _np_out="${2:?missing output file}"
    local _np_errvar="${3:-}"
    # Optional 4th arg (_np_tmp) retained for caller compatibility.
    : "${4:-}"

    local _np_now
    printf -v _np_now '%(%s)T' -1

    local _np_fd="" _np_pid="" _np_rc=0
    local _np_count=0 _np_json="" _np_warn=""
    exec {_np_fd}< <(
        jq -r \
            --arg ver "${WS_AWG_VER}" \
            --argjson ts "${_np_now}" '
            def valid_ascii:
                . == "" or (
                    (utf8bytelength <= 4096) and
                    test("\\A[\u0020-\u007e]+\\z")
                );
            def check_fields:
                [
                    "id", "title", "h1", "h2", "h3", "h4",
                    "i1", "i2", "i3", "i4", "i5"
                ];
            reduce (
                (if (.data? | type == "object") and
                    (.data.params? | type == "array")
                 then .data.params else [] end)[] |
                select(
                    (type == "object") and
                    (.id | type == "string") and
                    (.title | type == "string")
                ) |
                {
                    id: .id,
                    title: .title,
                    countries: (if (.countries | type == "array")
                                then [.countries[] | tostring] else [] end),
                    jc: ((.Jc // 0) | tonumber? // 0),
                    jmin: ((.Jmin // 0) | tonumber? // 0),
                    jmax: ((.Jmax // 0) | tonumber? // 0),
                    s1: ((.S1 // 0) | tonumber? // 0),
                    s2: ((.S2 // 0) | tonumber? // 0),
                    s3: ((.S3 // 0) | tonumber? // 0),
                    s4: ((.S4 // 0) | tonumber? // 0),
                    h1: (.H1 // "" | tostring),
                    h2: (.H2 // "" | tostring),
                    h3: (.H3 // "" | tostring),
                    h4: (.H4 // "" | tostring),
                    i1: (.I1 // "" | tostring),
                    i2: (.I2 // "" | tostring),
                    i3: (.I3 // "" | tostring),
                    i4: (.I4 // "" | tostring),
                    i5: (.I5 // "" | tostring)
                }
            ) as $p (
                {params: [], warnings: []};
                ((check_fields |
                    map(select(($p[.] | valid_ascii) | not)) | .[0]) //
                    (if ($p.countries | all(valid_ascii)) then null
                     else "countries" end)) as $bad |
                if $bad == null then
                    .params += [$p]
                elif ($bad == "id" or $bad == "title") then
                    .warnings += [
                        "Dropping AWG preset" +
                        " (non-printable \($bad | ascii_upcase))."
                    ]
                else
                    .warnings += [
                        "Dropping AWG preset \u0027\($p.title)\u0027" +
                        " (non-printable \($bad | ascii_upcase))."
                    ]
                end
            ) |
            (.params | length),
            ({awg_version: $ver, fetched_at: $ts, params: .params} | tojson),
            .warnings[]
        ' "${_np_raw}" 2>/dev/null
    )
    _np_pid=$!
    if IFS= read -r _np_count <&"${_np_fd}"; then
        IFS= read -r _np_json <&"${_np_fd}" || _np_json=""
        while IFS= read -r _np_warn <&"${_np_fd}"; do
            if [[ -n "${_np_warn}" ]]; then
                log_warn "${_np_warn}"
            fi
        done
    else
        _np_count=0
    fi
    exec {_np_fd}<&-
    wait "${_np_pid}" || _np_rc=$?

    if ((_np_rc != 0)) || ! [[ "${_np_count}" =~ ^[0-9]+$ ]] ||
        ((_np_count < 1)) || [[ -z "${_np_json}" ]]; then
        _ws_fa_fail "${_np_errvar}" "no valid AmneziaWG presets returned"
        return 1
    fi

    if ! printf '%s\n' "${_np_json}" >"${_np_out}"; then
        _ws_fa_fail "${_np_errvar}" "failed to write normalized presets"
        return 1
    fi

    if [[ -n "${_np_errvar}" ]]; then
        printf -v "${_np_errvar}" '%s' ""
    fi
    return 0
}

_ws_fetch_awg_params_work() {
    local _fa_tok="$1"
    local _fa_out="$2"
    local _fa_errvar="$3"
    local _fa_tmp="$4"
    local _fa_raw="${_fa_tmp}/awg_raw.json"
    local _fa_rc=0 _fa_hc=""

    _fa_hc="$(ws_http_call GET "UnblockParams/amneziawg" "${_fa_tok}" \
        "${_fa_raw}" \
        --data-urlencode "amneziawg_version=${WS_AWG_VER}")" || _fa_rc=$?
    if ((_fa_rc != 0)); then
        _ws_fa_fail "${_fa_errvar}" "curl exit ${_fa_rc}, HTTP ${_fa_hc:-000}"
        return 1
    fi

    local _fa_ec
    _fa_ec="$(_ws_extract_err_field "${_fa_raw}" \
        '.errorCode // 0' 'parse_err')"
    if [[ "${_fa_ec}" == "parse_err" ]]; then
        _ws_fa_fail "${_fa_errvar}" "invalid JSON (HTTP ${_fa_hc:-000})"
        return 1
    fi
    if [[ "${_fa_ec}" != "0" ]]; then
        local _fa_em
        _fa_em="$(_ws_extract_err_field "${_fa_raw}" \
            '.errorMessage // "error"' 'error')"
        _ws_fa_fail "${_fa_errvar}" "API error ${_fa_ec}: ${_fa_em}"
        return 1
    fi

    _ws_awg_normalize_params_json "${_fa_raw}" "${_fa_out}" \
        "${_fa_errvar}" "${_fa_tmp}"
}

ws_fetch_awg_params() {
    local _fa_tok="${1:-}"
    local _fa_out="${2:?missing output file}"
    local _fa_errvar="${3:-}"
    if ! is_valid_ws_token "${_fa_tok}"; then
        _ws_fa_fail "${_fa_errvar}" "invalid session token"
        return 1
    fi
    local _fa_tmp="" _fa_trap="" _fa_rc=0
    if ! gcm_mktemp_dir _fa_tmp _fa_trap; then
        _ws_fa_fail "${_fa_errvar}" "failed to create temp directory"
        return 1
    fi
    _ws_fetch_awg_params_work "${_fa_tok}" "${_fa_out}" "${_fa_errvar}" \
        "${_fa_tmp}" || _fa_rc=$?
    gcm_cleanup_tmp "${_fa_tmp}" "${_fa_trap}"
    return "${_fa_rc}"
}

_ws_awg_cache_valid() {
    local cache_file="${1:?missing cache file}"
    [[ -r "${cache_file}" ]] || return 1
    jq --exit-status \
        '(.params | type == "array") and ((.params | length) >= 1)' \
        "${cache_file}" >/dev/null 2>&1
}

_ws_awg_cache_is_fresh() {
    local cache_file="${1:?missing cache file}"
    _ws_awg_cache_valid "${cache_file}" || return 1
    local now_s fetched_at age
    printf -v now_s '%(%s)T' -1
    fetched_at="$(jq -r '.fetched_at // 0' "${cache_file}" 2>/dev/null ||
        printf '0')"
    [[ "${fetched_at}" =~ ^[0-9]+$ ]] && ((fetched_at > 0)) || return 1
    age=$((now_s - fetched_at))
    ((age >= 0 && age < 300))
}

ws_prefetch_awg_presets() {
    local sess_tok="${1:?missing session hash}"
    local state_dir="${2:?missing state dir}"
    local out_presets="${3:?missing out presets}"
    local out_meta="${4:?missing out meta}"
    local allow_reuse="${5:-1}"
    local cache_file="${state_dir}/awg_presets.json"
    local lock_file="${state_dir}/awg_presets.lock"

    # Strict leaf lock: never acquire another lock inside awg_presets.lock.
    with_flock "${lock_file}" _ws_awg_load_presets_locked \
        "${sess_tok}" "${cache_file}" "${out_presets}" "${out_meta}" \
        "${allow_reuse}"
}

declare -ga _GCM_WS_PREFETCH_PIDS=()

_ws_prefetch_tunnel_cleanup() {
    ((${#_GCM_WS_PREFETCH_PIDS[@]} > 0)) || return 0
    local -a _wpt_pids=("${_GCM_WS_PREFETCH_PIDS[@]}")
    _GCM_WS_PREFETCH_PIDS=()
    gcm_terminate_pids "${_wpt_pids[@]}"
}

ws_prefetch_tunnel_api() {
    local session_hash="${1:?missing session hash}"
    local inv_dir="${2:?missing inventory dir}"
    local wg_pubkey="${3:?missing wg pubkey}"
    local device_id="${4:?missing device id}"
    local init_out="${5:?missing init output file}"
    local state_dir="${6:-}"
    local awg_presets_out="${7:-}"
    local awg_meta_out="${8:-}"
    local extra_pid="${9:-}"
    local login_cmd="${10:-gcm login}"

    local inv_pid="" init_pid="" awg_pid="" prefetch_trap=""
    local inv_rc=0 init_rc=0 awg_rc=0 extra_rc=0

    _GCM_WS_PREFETCH_PIDS=()
    if [[ -n "${extra_pid}" ]]; then
        _GCM_WS_PREFETCH_PIDS+=("${extra_pid}")
    fi
    gcm_push_trap "_ws_prefetch_tunnel_cleanup" prefetch_trap

    (
        gcm_init_traps
        ws_fetch_inventory_dir "${session_hash}" "${inv_dir}" "${login_cmd}"
    ) &
    inv_pid=$!
    _GCM_WS_PREFETCH_PIDS+=("${inv_pid}")

    (
        gcm_init_traps
        ws_wg_init "${session_hash}" "${wg_pubkey}" "${device_id}" 0 \
            "${init_out}" "${login_cmd}"
    ) &
    init_pid=$!
    _GCM_WS_PREFETCH_PIDS+=("${init_pid}")

    if [[ -n "${state_dir}" && -n "${awg_presets_out}" &&
        -n "${awg_meta_out}" ]] &&
        ! _ws_awg_cache_is_fresh "${state_dir}/awg_presets.json"; then
        (
            gcm_init_traps
            ws_prefetch_awg_presets "${session_hash}" "${state_dir}" \
                "${awg_presets_out}" "${awg_meta_out}" 1
        ) &
        awg_pid=$!
        _GCM_WS_PREFETCH_PIDS+=("${awg_pid}")
    fi

    wait "${inv_pid}" || inv_rc=$?
    gcm_pid_list_remove _GCM_WS_PREFETCH_PIDS "${inv_pid}"
    wait "${init_pid}" || init_rc=$?
    gcm_pid_list_remove _GCM_WS_PREFETCH_PIDS "${init_pid}"
    if [[ -n "${awg_pid}" ]]; then
        wait "${awg_pid}" || awg_rc=$?
        gcm_pid_list_remove _GCM_WS_PREFETCH_PIDS "${awg_pid}"
    fi
    if [[ -n "${extra_pid}" ]]; then
        wait "${extra_pid}" || extra_rc=$?
        gcm_pid_list_remove _GCM_WS_PREFETCH_PIDS "${extra_pid}"
    fi

    _GCM_WS_PREFETCH_PIDS=()
    gcm_disarm_trap "${prefetch_trap}"

    ((inv_rc == 0)) || return "${inv_rc}"
    ((init_rc == 0)) || return "${init_rc}"
    ((awg_rc == 0)) || return "${awg_rc}"
    ((extra_rc == 0)) || return "${extra_rc}"
}

_ws_awg_load_presets_locked() {
    local sess_tok="$1"
    local cache_file="$2"
    local out_presets="$3"
    local meta_out="$4"
    local allow_reuse="$5"
    local fetch_err="" source="api"

    if ((allow_reuse == 1)) && _ws_awg_cache_is_fresh "${cache_file}"; then
        copy_file "${cache_file}" "${out_presets}"
        printf 'cache\n\n' >"${meta_out}"
        return 0
    fi

    local fresh_tmp="${out_presets}.fresh"
    if ws_fetch_awg_params "${sess_tok}" "${fresh_tmp}" fetch_err; then
        write_file_atomic "${cache_file}" "0600" <"${fresh_tmp}"
        mv --force -- "${fresh_tmp}" "${out_presets}"
        printf 'api\n\n' >"${meta_out}"
        return 0
    fi
    force_remove "${fresh_tmp}"
    fetch_err="${fetch_err//$'\n'/ }"

    if _ws_awg_cache_valid "${cache_file}"; then
        source="cache"
        log_warn "UnblockParams/amneziawg fetch failed (${fetch_err});" \
            "using cached presets."
        copy_file "${cache_file}" "${out_presets}"
        printf '%s\n%s\n' "${source}" "${fetch_err}" >"${meta_out}"
        return 0
    fi

    source="fallback"
    log_warn "UnblockParams/amneziawg fetch failed (${fetch_err}) and no" \
        "valid cache exists; using static 'Z - API Blocked' fallback."
    _ws_awg_static_fallback_json >"${out_presets}"
    printf '%s\n%s\n' "${source}" "${fetch_err}" >"${meta_out}"
    return 0
}

_ws_awg_select_preset_map() {
    local _sp_presets="${1:?missing presets file}"
    local _sp_use_sel="${2:?missing use_sel}"
    local _sp_sel="${3:-}"
    local _sp_hint="${4:-}"
    local -n _sp_out="${5:?missing out map}"

    local _sp_filter='
        (.params) as $ps |
        (if $use_sel == "1" then
            [$ps[] | select(.id == $sel)][0] //
            [$ps[] | select(.title == $sel)][0] //
            [$ps[] | select((.title | ascii_downcase) ==
                ($sel | ascii_downcase))][0] //
            null
         else
            (if $hint != "" then [$ps[] | select(.id == $hint)][0]
             else null end)
            // $ps[0] // null
         end) as $chosen |
        if $chosen == null then
            {__not_found: "1"}
        else
            {
                id: ($chosen.id // ""),
                title: ($chosen.title // ""),
                jc: ($chosen.jc // 0),
                jmin: ($chosen.jmin // 0),
                jmax: ($chosen.jmax // 0),
                s1: ($chosen.s1 // 0),
                s2: ($chosen.s2 // 0),
                s3: ($chosen.s3 // 0),
                s4: ($chosen.s4 // 0),
                h1: ($chosen.h1 // ""),
                h2: ($chosen.h2 // ""),
                h3: ($chosen.h3 // ""),
                h4: ($chosen.h4 // ""),
                i1: ($chosen.i1 // ""),
                i2: ($chosen.i2 // ""),
                i3: ($chosen.i3 // ""),
                i4: ($chosen.i4 // ""),
                i5: ($chosen.i5 // "")
            }
        end
    '
    if ! jq_read_kv_map _sp_out "${_sp_filter}" \
        --arg use_sel "${_sp_use_sel}" \
        --arg sel "${_sp_sel}" \
        --arg hint "${_sp_hint}" \
        "${_sp_presets}"; then
        die "Failed to parse AmneziaWG preset data."
    fi
    if [[ -n "${_sp_out[__not_found]:-}" ]]; then
        if ((_sp_use_sel == 1)); then
            local _sp_avail
            _sp_avail="$(
                jq -r '.params | map("\(.id): \(.title)") | join(", ")' \
                    "${_sp_presets}"
            )"
            die "Unknown WS_AWG_PRESET '${_sp_sel}'. Available: ${_sp_avail}"
        fi
        die "No AmneziaWG preset available."
    fi
}

_ws_awg_apply_env_overrides() {
    local -n _ov_p="${1:?missing preset map}"
    local -n _ov_keys="${2:?missing overrides array}"
    _ov_keys=()

    if [[ -n "${WS_AWG_JC:-}" ]]; then
        _ov_p["jc"]="${WS_AWG_JC}"
        _ov_keys+=("WS_AWG_JC")
    fi
    if [[ -n "${WS_AWG_JMIN:-}" ]]; then
        _ov_p["jmin"]="${WS_AWG_JMIN}"
        _ov_keys+=("WS_AWG_JMIN")
    fi
    if [[ -n "${WS_AWG_JMAX:-}" ]]; then
        _ov_p["jmax"]="${WS_AWG_JMAX}"
        _ov_keys+=("WS_AWG_JMAX")
    fi
    local _ov_idx _ov_k
    for _ov_idx in 1 2 3 4 5; do
        _ov_k="WS_AWG_I${_ov_idx}"
        if [[ -n "${!_ov_k:-}" ]]; then
            _ov_p["i${_ov_idx}"]="${!_ov_k}"
            _ov_keys+=("${_ov_k}")
        fi
    done
}

_ws_awg_validate_merged_preset() {
    local -n _vp_p="${1:?missing preset map}"

    config_validate_awg_params 1 "AWG " \
        "${_vp_p[jc]:-}" "${_vp_p[jmin]:-}" "${_vp_p[jmax]:-}" \
        "${_vp_p[i1]:-}" "${_vp_p[i2]:-}" "${_vp_p[i3]:-}" \
        "${_vp_p[i4]:-}" "${_vp_p[i5]:-}"
    local _vp_k _vp_v
    for _vp_k in s1 s2 s3 s4; do
        _vp_v="${_vp_p[${_vp_k}]:-}"
        [[ "${_vp_v}" =~ ^[0-9]+$ ]] &&
            ((10#${_vp_v} >= 0 && 10#${_vp_v} <= 1132)) ||
            die "Invalid AWG ${_vp_k^^} '${_vp_v}' (expected 0..1132)."
    done
    for _vp_k in h1 h2 h3 h4; do
        _vp_v="${_vp_p[${_vp_k}]:-}"
        if [[ -n "${_vp_v}" ]] && ! _ws_is_valid_awg_h "${_vp_v}"; then
            die "Invalid AWG ${_vp_k^^} '${_vp_v}' (expected uint32 or range)."
        fi
    done
    local _vp_str="${_vp_p[h1]:-}${_vp_p[h2]:-}${_vp_p[h3]:-}${_vp_p[h4]:-}"
    _vp_str+="${_vp_p[i1]:-}${_vp_p[i2]:-}${_vp_p[i3]:-}${_vp_p[i4]:-}"
    _vp_str+="${_vp_p[i5]:-}"
    if ((10#${_vp_p[jc]} == 0 && 10#${_vp_p[jmin]} == 0 && \
        10#${_vp_p[jmax]} == 0 && 10#${_vp_p[s1]} == 0 && \
        10#${_vp_p[s2]} == 0 && 10#${_vp_p[s3]} == 0 && \
        10#${_vp_p[s4]} == 0)) && [[ -z "${_vp_str}" ]]; then
        die "Merged AmneziaWG preset has no active obfuscation parameters."
    fi
}

_ws_awg_write_resolved_json() {
    local -n _wr_p="${1:?missing preset map}"
    local -n _wr_keys="${2:?missing overrides array}"
    local _wr_src="${3:-}"
    local _wr_err="${4:-}"
    local _wr_out="${5:?missing out json}"

    local _wr_hash
    _wr_hash="$(config_awg_fingerprint)"
    jq --null-input \
        --arg id "${_wr_p[id]:-}" \
        --arg title "${_wr_p[title]:-}" \
        --arg source "${_wr_src}" \
        --arg fetch_error "${_wr_err}" \
        --arg ver "${WS_AWG_VER}" \
        --argjson jc "$((10#${_wr_p[jc]}))" \
        --argjson jmin "$((10#${_wr_p[jmin]}))" \
        --argjson jmax "$((10#${_wr_p[jmax]}))" \
        --argjson s1 "$((10#${_wr_p[s1]}))" \
        --argjson s2 "$((10#${_wr_p[s2]}))" \
        --argjson s3 "$((10#${_wr_p[s3]}))" \
        --argjson s4 "$((10#${_wr_p[s4]}))" \
        --arg h1 "${_wr_p[h1]:-}" --arg h2 "${_wr_p[h2]:-}" \
        --arg h3 "${_wr_p[h3]:-}" --arg h4 "${_wr_p[h4]:-}" \
        --arg i1 "${_wr_p[i1]:-}" --arg i2 "${_wr_p[i2]:-}" \
        --arg i3 "${_wr_p[i3]:-}" --arg i4 "${_wr_p[i4]:-}" \
        --arg i5 "${_wr_p[i5]:-}" \
        --arg config_hash "${_wr_hash}" \
        '{
            id: $id, title: $title, source: $source,
            fetch_error: $fetch_error, awg_version: $ver,
            jc: $jc, jmin: $jmin, jmax: $jmax,
            s1: $s1, s2: $s2, s3: $s3, s4: $s4,
            h1: $h1, h2: $h2, h3: $h3, h4: $h4,
            i1: $i1, i2: $i2, i3: $i3, i4: $i4, i5: $i5,
            overrides: $ARGS.positional, config_hash: $config_hash
        }' --args "${_wr_keys[@]}" >"${_wr_out}"
    set_permissions 0600 "${_wr_out}"
}

ws_resolve_awg_preset() {
    local sess_tok="${1:?missing session hash}"
    local state_dir="${2:?missing state dir}"
    local preset_sel="${3:-}"
    local config_id_hint="${4:-}"
    local out_json="${5:?missing out json}"
    local allow_reuse="${6:-1}"
    local pre_presets="${7:-}"
    local pre_meta="${8:-}"

    local tmp_dir tmp_trap="" presets_f meta_f
    gcm_mktemp_dir tmp_dir tmp_trap
    if [[ -n "${pre_presets}" && -r "${pre_presets}" &&
        -n "${pre_meta}" && -r "${pre_meta}" ]]; then
        presets_f="${pre_presets}"
        meta_f="${pre_meta}"
    else
        presets_f="${tmp_dir}/presets.json"
        meta_f="${tmp_dir}/meta.txt"
        ws_prefetch_awg_presets "${sess_tok}" "${state_dir}" \
            "${presets_f}" "${meta_f}" "${allow_reuse}"
    fi

    local source="" fetch_err=""
    {
        IFS= read -r source || true
        IFS= read -r fetch_err || true
    } <"${meta_f}"

    local use_sel=0
    if [[ -n "${preset_sel}" && "${source}" != "fallback" ]]; then
        use_sel=1
    elif [[ -n "${preset_sel}" && "${source}" == "fallback" ]]; then
        log_warn "Ignoring WS_AWG_PRESET='${preset_sel}' while using" \
            "static fallback."
    fi

    # shellcheck disable=SC2034
    local -A preset=()
    # shellcheck disable=SC2034
    local -a ovr_keys=()
    _ws_awg_select_preset_map "${presets_f}" "${use_sel}" \
        "${preset_sel}" "${config_id_hint}" preset
    _ws_awg_apply_env_overrides preset ovr_keys
    _ws_awg_validate_merged_preset preset
    _ws_awg_write_resolved_json preset ovr_keys \
        "${source}" "${fetch_err}" "${out_json}"

    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}

ws_list_awg_presets() {
    local cfg_dir="${1:?missing config dir}"
    local state_dir="${2:?missing state dir}"

    if ((${GCM_DRY_RUN:-0} == 1)); then
        log_info "Dry-run: would query Windscribe UnblockParams/amneziawg"
        return 0
    fi

    local -A auth=()
    _ws_load_any_auth "${cfg_dir}" auth

    local tmp_dir tmp_trap="" presets_f fetch_err=""
    gcm_mktemp_dir tmp_dir tmp_trap
    presets_f="${tmp_dir}/presets.json"
    if ! ws_fetch_awg_params "${auth[SESSION_AUTH_HASH]}" "${presets_f}" \
        fetch_err; then
        gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
        die "Failed to fetch AmneziaWG presets (${fetch_err})."
    fi
    with_flock "${state_dir}/awg_presets.lock" \
        write_file_atomic "${state_dir}/awg_presets.json" "0600" \
        <"${presets_f}"

    jq -r '
        .params[] |
        [
            (.id // "" | tostring),
            (.title // "" | tostring),
            (if (.countries | type == "array") and ((.countries | length) > 0)
             then (
                 [.countries[] | tostring | select(. != "")] |
                 if length > 0 then join(",") else "-" end
             )
             else "-" end),
            (.jc | tostring),
            "\(.s1)/\(.s2)/\(.s3)/\(.s4)",
            ([.i1, .i2, .i3, .i4, .i5] | map(select(. != "")) | length |
             tostring)
        ] | @tsv
    ' "${presets_f}" | strip_ansi | awk -F '\t' '
        BEGIN {
            fmt = "%-10s %-26s %-14s %-4s %-15s %s\n"
            printf fmt, "ID", "TITLE", "COUNTRIES", "JC", "S1/S2/S3/S4", "I_CNT"
        }
        { printf fmt, $1, $2, $3, $4, $5, $6 }
    '

    if [[ "${WS_PROTOCOL:-wireguard}" == "amneziawg" ]]; then
        local eff_f="${tmp_dir}/effective.json"
        ws_resolve_awg_preset "${auth[SESSION_AUTH_HASH]}" "${state_dir}" \
            "${WS_AWG_PRESET:-}" "" "${eff_f}" 1
        jq -r '
            "Effective: title=\(.title // "")" +
            " id=\(.id // "")" +
            " source=\(.source // "")" +
            " jc=\(.jc) jmin=\(.jmin) jmax=\(.jmax)" +
            " s=\(.s1)/\(.s2)/\(.s3)/\(.s4)" +
            " overrides=\(if (.overrides | type == "array") and
                ((.overrides | length) > 0)
                then ([.overrides[] | tostring] | join(","))
                else "none" end)"
        ' "${eff_f}" | strip_ansi
    fi
    gcm_cleanup_tmp "${tmp_dir}" "${tmp_trap}"
}
