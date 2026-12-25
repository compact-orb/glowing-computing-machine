# shellcheck shell=bash
# Per-app namespace helpers, validation, state-file discovery, and collisions.

[[ -n "${_GCM_APPS_STATE_LOADED:-}" ]] && return 0
readonly _GCM_APPS_STATE_LOADED=1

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
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi

if [[ -z "${GCM_APPS_RUN_DIR:-}" ]]; then
    gcm_apps_run_dir_path GCM_APPS_RUN_DIR
fi
readonly GCM_APPS_RUN_DIR

_run_sysctl() {
    log_debug "sysctl $*"
    sysctl "$@"
}

_ns_nft() {
    local ns="${1:?missing netns}"
    shift
    log_debug "netns(${ns}): nft $*"
    nsenter --net="${GCM_NETNS_RUN_DIR:-/run/netns}/${ns}" -- nft "$@"
}

_ns_exists() {
    local ns="${1:?missing netns}"
    nsenter --net="${GCM_NETNS_RUN_DIR:-/run/netns}/${ns}" -- true 2>/dev/null
}

_app_validate_name() {
    local name="${1:-}"
    [[ "${name}" =~ ^[a-z0-9]([a-z0-9_-]{0,30}[a-z0-9])?$ ]] ||
        die "Invalid app name '${name}'; use 1..32 lowercase [a-z0-9_-]," \
            "starting and ending with [a-z0-9]."
}

_app_slot_ips() {
    local slot="$1"
    local out_host="${2:?missing out_host}"
    local out_app="${3:?missing out_app}"
    local oct4=$((10#${slot} * 4))
    printf -v "${out_host}" "${GCM_APP_SUBNET_PREFIX}.%d" $((oct4 + 1))
    printf -v "${out_app}" "${GCM_APP_SUBNET_PREFIX}.%d" $((oct4 + 2))
}

_app_fwmark() {
    local slot="$1"
    local out_mark="${2:?missing out_mark}"
    printf -v "${out_mark}" '0x%x' $((GCM_APP_FWMARK_BASE + 10#${slot}))
}

_app_list_state_files() {
    local -n _alsf_out="${1:?missing out array}"
    _alsf_out=()
    [[ -d "${GCM_APPS_RUN_DIR}" ]] || return 0
    local _alsf_f
    for _alsf_f in "${GCM_APPS_RUN_DIR}/"*.json; do
        [[ -r "${_alsf_f}" ]] && _alsf_out+=("${_alsf_f}")
    done
    if ((${#_alsf_out[@]} > 1)); then
        mapfile -t _alsf_out < <(
            printf '%s\n' "${_alsf_out[@]}" | LC_ALL=C sort
        )
    fi
}

_app_load_run_records() {
    local -n _alrr_out="${1:?missing out array}"
    local _alrr_filter="${2:?missing jq filter}"
    shift 2
    _alrr_out=()
    (($# > 0)) || return 0

    local _alrr_batch="" _alrr_rec="" _alrr_f=""
    if _alrr_batch="$(jq -r "${_alrr_filter}" "$@" 2>/dev/null)"; then
        if [[ -n "${_alrr_batch}" ]]; then
            mapfile -t _alrr_out <<<"${_alrr_batch}"
        fi
    else
        for _alrr_f in "$@"; do
            if _alrr_rec="$(jq -r "${_alrr_filter}" "${_alrr_f}" \
                2>/dev/null)" && [[ -n "${_alrr_rec}" ]]; then
                mapfile -t -O "${#_alrr_out[@]}" _alrr_out <<<"${_alrr_rec}"
            fi
        done
    fi
}

_app_check_collision_entry() {
    local src="$1" app_n="$2" target_name="$3" target_slot="$4"
    local prev_slot="$5" prev_ports="$6"
    local -n _used_map="$7"
    local prev_token="${8:-}" owner_token="${9:-}"

    if [[ "${app_n}" == "${target_name}" ]]; then
        if [[ "${src}" == *.pending ]]; then
            if [[ -n "${owner_token}" &&
                "${prev_token}" == "${owner_token}" ]]; then
                return 0
            fi
            die "App '${target_name}' start already pending in ${src}"
        fi
        return 0
    fi
    if [[ -n "${prev_slot}" ]] &&
        ((10#${prev_slot} == 10#${target_slot})); then
        die "Duplicate APP_SLOT=${target_slot} in ${src}"
    fi
    if [[ -n "${prev_ports}" ]]; then
        local -a plist=()
        local p
        IFS=',' read -r -a plist <<<"${prev_ports}"
        for p in "${plist[@]}"; do
            if [[ -n "${_used_map[${p}]:-}" ]]; then
                die "Duplicate APP_LOCAL_PORTS=${p} in ${src}"
            fi
        done
    fi
}

_app_check_unique_slot() {
    local cfg_dir="$1"
    local target_name="$2"
    local target_slot="$3"
    local target_ports="$4"
    local owner_token="${5:-}"
    local -A used_ports=()
    local p
    if [[ -n "${target_ports}" ]]; then
        local -a tlist=()
        IFS=',' read -r -a tlist <<<"${target_ports}"
        for p in "${tlist[@]}"; do
            # shellcheck disable=SC2034
            [[ -n "${p}" ]] && used_ports["${p}"]=1
        done
    fi

    local f app_n prev_info prev_slot prev_ports
    local -A prev_app=()
    for f in "${cfg_dir}/apps.d/"*.conf; do
        [[ -e "${f}" ]] || continue
        app_n="${f##*/}"
        app_n="${app_n%.conf}"
        config_load_app "${f}" prev_app >/dev/null
        prev_slot="${prev_app[APP_SLOT]:-}"
        prev_ports="${prev_app[APP_LOCAL_PORTS]:-}"
        _app_check_collision_entry "${f}" "${app_n}" "${target_name}" \
            "${target_slot}" "${prev_slot}" "${prev_ports}" used_ports
    done

    if [[ -d "${GCM_APPS_RUN_DIR}" ]]; then
        local -a run_files=()
        for f in "${GCM_APPS_RUN_DIR}/"*.json \
            "${GCM_APPS_RUN_DIR}/"*.pending; do
            [[ -r "${f}" ]] && run_files+=("${f}")
        done
        if ((${#run_files[@]} > 0)); then
            local jq_filter
            jq_filter='[input_filename, (.name // ""),'
            jq_filter+=' (.vp_if // ""), (.ports // ""),'
            jq_filter+=' (.token // "")] | join("|")'
            local -a run_records=()
            _app_load_run_records run_records "${jq_filter}" "${run_files[@]}"
            local src vp_if prev_token
            for prev_info in "${run_records[@]}"; do
                IFS='|' read -r src app_n vp_if prev_ports prev_token \
                    <<<"${prev_info}"
                prev_slot="${vp_if#"${GCM_APP_IF_PREFIX}"}"
                _app_check_collision_entry "${src}" "${app_n}" \
                    "${target_name}" "${target_slot}" "${prev_slot}" \
                    "${prev_ports}" used_ports "${prev_token}" "${owner_token}"
            done
        fi
    fi
}
