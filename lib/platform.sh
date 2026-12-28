# shellcheck shell=bash
# Platform detection, default paths, capability probes, and Android env setup.

[[ -n "${_GCM_PLATFORM_LOADED:-}" ]] && return 0
readonly _GCM_PLATFORM_LOADED=1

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

_GCM_ANDROID_HAS_NETNS_CACHE=""
_GCM_WG_BIN_CACHE_WG=""
_GCM_WG_BIN_CACHE_WG_KEY=""
_GCM_WG_BIN_CACHE_AWG=""
_GCM_WG_BIN_CACHE_AWG_KEY=""

gcm_platform() {
    if [[ -n "${GCM_PLATFORM:-}" ]]; then
        case "${GCM_PLATFORM}" in
        linux | android)
            printf '%s\n' "${GCM_PLATFORM}"
            return 0
            ;;
        *)
            printf 'Unsupported GCM_PLATFORM: %s\n' "${GCM_PLATFORM}" >&2
            return 1
            ;;
        esac
    fi
    if [[ -d /system/bin &&
        (-r /system/build.prop || -n "${ANDROID_ROOT:-}") ]]; then
        printf 'android\n'
    else
        printf 'linux\n'
    fi
}

gcm_is_android() {
    if [[ -n "${GCM_PLATFORM:-}" ]]; then
        [[ "${GCM_PLATFORM}" == "android" ]]
        return $?
    fi
    [[ -d /system/bin &&
        (-r /system/build.prop || -n "${ANDROID_ROOT:-}") ]]
}

gcm_mod_dir() {
    printf '%s\n' "${GCM_MOD_DIR:-/data/adb/modules/gcm}"
}

gcm_default_config_dir() {
    if gcm_is_android; then
        printf '/data/adb/gcm/etc\n'
    else
        printf '/etc/gcm\n'
    fi
}

gcm_default_state_dir() {
    if gcm_is_android; then
        printf '/data/adb/gcm/var\n'
    else
        printf '/var/lib/gcm\n'
    fi
}

gcm_default_run_dir() {
    if gcm_is_android; then
        printf '/data/adb/gcm/run\n'
    else
        printf '/run/gcm\n'
    fi
}

gcm_default_sync_state_dir() {
    if gcm_is_android; then
        printf '/data/adb/gcm/var/sync\n'
    else
        printf '/var/lib/gcm-sync\n'
    fi
}

gcm_default_sync_run_dir() {
    if gcm_is_android; then
        printf '/data/adb/gcm/run/sync\n'
    else
        printf '/run/gcm-sync\n'
    fi
}

gcm_netns_run_dir() {
    if gcm_is_android; then
        local run_dir="${GCM_RUN_DIR:-/data/adb/gcm/run}"
        printf '%s\n' "${GCM_NETNS_RUN_DIR:-${run_dir}/netns}"
    else
        printf '%s\n' "${GCM_NETNS_RUN_DIR:-/run/netns}"
    fi
}

gcm_android_has_netns() {
    if [[ -n "${GCM_ANDROID_HAS_NETNS:-}" ]]; then
        [[ "${GCM_ANDROID_HAS_NETNS}" == "1" ]]
        return $?
    fi
    if ! gcm_is_android; then
        return 0
    fi
    if [[ -n "${_GCM_ANDROID_HAS_NETNS_CACHE}" ]]; then
        [[ "${_GCM_ANDROID_HAS_NETNS_CACHE}" == "1" ]]
        return $?
    fi
    if [[ ! -e /proc/self/ns/net ]]; then
        _GCM_ANDROID_HAS_NETNS_CACHE="0"
        return 1
    fi
    if ((${GCM_DRY_RUN:-0} == 1)); then
        if command -v ip >/dev/null 2>&1; then
            return 0
        fi
        return 1
    fi
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    if [[ ! -d "${run_dir}" ]]; then
        mkdir --parents -- "${run_dir}" 2>/dev/null || true
        chmod 0700 -- "${run_dir}" 2>/dev/null || true
    fi
    local netns_dir
    netns_dir="$(gcm_netns_run_dir)"
    mkdir --parents -- "${netns_dir}" 2>/dev/null || true
    chmod 0700 -- "${netns_dir}" 2>/dev/null || true
    if [[ -z "${GCM_P2P_NS+x}" && -z "${_GCM_NET_EXEC_LOADED:-}" &&
        -r "${GCM_LIB_DIR}/net_exec.sh" ]]; then
        # shellcheck source=../lib/net_exec.sh
        source "${GCM_LIB_DIR}/net_exec.sh"
    fi
    if [[ -n "${GCM_P2P_NS+x}" && -n "${GCM_P2P_NS}" &&
        -e "${netns_dir}/${GCM_P2P_NS}" ]] &&
        nsenter --net="${netns_dir}/${GCM_P2P_NS}" -- true 2>/dev/null; then
        _GCM_ANDROID_HAS_NETNS_CACHE="1"
        return 0
    fi
    local probe="gcm_nschk_${BASHPID}" trap_h=""
    if declare -F gcm_push_trap >/dev/null 2>&1; then
        gcm_push_trap "ip netns del ${probe} >/dev/null 2>&1 || true" trap_h
    fi
    if ip netns add "${probe}" >/dev/null 2>&1; then
        ip netns del "${probe}" >/dev/null 2>&1 || true
        [[ -z "${trap_h}" ]] || gcm_disarm_trap "${trap_h}"
        _GCM_ANDROID_HAS_NETNS_CACHE="1"
        return 0
    fi
    ip netns del "${probe}" >/dev/null 2>&1 || true
    [[ -z "${trap_h}" ]] || gcm_disarm_trap "${trap_h}"
    _GCM_ANDROID_HAS_NETNS_CACHE="0"
    return 1
}

gcm_p2p_netns() {
    local _gpn_out="${1:-}"
    local _gpn_val=""
    if ! gcm_is_android || gcm_android_has_netns; then
        if [[ -z "${GCM_P2P_NS+x}" && -z "${_GCM_NET_EXEC_LOADED:-}" &&
            -r "${GCM_LIB_DIR}/net_exec.sh" ]]; then
            # shellcheck source=../lib/net_exec.sh
            source "${GCM_LIB_DIR}/net_exec.sh"
        fi
        if [[ -n "${GCM_P2P_NS+x}" ]]; then
            _gpn_val="${GCM_P2P_NS}"
        fi
    fi
    if [[ -n "${_gpn_out}" ]]; then
        printf -v "${_gpn_out}" '%s' "${_gpn_val}"
    else
        printf '%s\n' "${_gpn_val}"
    fi
}

gcm_ca_bundle() {
    if [[ -n "${GCM_CA_BUNDLE:-}" && -f "${GCM_CA_BUNDLE}" &&
        -r "${GCM_CA_BUNDLE}" ]]; then
        printf '%s\n' "${GCM_CA_BUNDLE}"
        return 0
    fi
    local mod_dir ca_path
    mod_dir="$(gcm_mod_dir)"
    ca_path="${mod_dir}/etc/ssl/certs/ca-certificates.crt"
    if [[ -f "${ca_path}" && -r "${ca_path}" ]]; then
        printf '%s\n' "${ca_path}"
        return 0
    fi
    return 0
}

gcm_android_init_env() {
    gcm_is_android || return 0
    local run_dir="${GCM_RUN_DIR:-$(gcm_default_run_dir)}"
    local mod_dir
    mod_dir="$(gcm_mod_dir)"

    if [[ -z "${TMPDIR:-}" || "${TMPDIR}" != /* ||
        ! -d "${TMPDIR}" || ! -w "${TMPDIR}" ]] ||
        { ((EUID == 0)) && [[ ! -O "${TMPDIR}" ]]; }; then
        export TMPDIR="${run_dir}/tmp"
        if ((${GCM_DRY_RUN:-0} == 0)); then
            if [[ ! -d "${run_dir}" ]]; then
                mkdir --parents -- "${run_dir}" 2>/dev/null || true
                chmod 0700 -- "${run_dir}" 2>/dev/null || true
            fi
            mkdir --parents -- "${TMPDIR}" 2>/dev/null || true
            chmod 0700 -- "${TMPDIR}" 2>/dev/null || true
        fi
    fi

    local prefix="${mod_dir}/bin:/system/bin:/vendor/bin"
    case "${PATH:-}" in
    "${prefix}" | "${prefix}:"*) ;;
    *)
        export PATH="${prefix}${PATH:+:${PATH}}"
        ;;
    esac

    if [[ -z "${GCM_CURL_CA_FILE:-}" && -z "${WS_CURL_CA_FILE:-}" ]]; then
        local ca_file
        ca_file="$(gcm_ca_bundle)"
        if [[ -n "${ca_file}" ]]; then
            export GCM_CURL_CA_FILE="${ca_file}"
        fi
    fi
}

_gcm_is_termux_path() {
    local p="${1:-}"
    [[ -n "${p}" ]] || return 1
    case "${p}" in
    /data/data/com.termux | /data/data/com.termux/*)
        return 0
        ;;
    esac
    if [[ -n "${GCM_TERMUX_USR:-}" ]]; then
        local tmx="${GCM_TERMUX_USR%/}"
        if [[ -n "${tmx}" &&
            ("${p}" == "${tmx}" || "${p}" == "${tmx}/"*) ]]; then
            return 0
        fi
    fi
    return 1
}

_gcm_stat_root_safe_paths() {
    (($# > 0)) || return 0
    local -a paths=("$@")
    local is_android=0
    gcm_is_android && is_android=1
    local uid gid mode cur seen=0
    while IFS=' ' read -r uid gid mode; do
        [[ "${uid}" =~ ^[0-9]+$ && "${gid}" =~ ^[0-9]+$ &&
            "${mode}" =~ ^[0-7]+$ ]] || return 1
        cur="${paths[seen]:-}"
        if ((is_android == 1)) && [[ "${cur}" == "/data" ]]; then
            # AOSP init.rc creates /data as 0771 system:system (1000:1000).
            [[ "${uid}" == "0" || "${uid}" == "1000" ]] || return 1
            (((8#${mode} & 8#0002) == 0)) || return 1
            if (((8#${mode} & 8#0020) != 0)); then
                [[ "${gid}" == "0" || "${gid}" == "1000" ]] || return 1
            fi
        else
            [[ "${uid}" == "0" ]] || return 1
            (((8#${mode} & 8#0022) == 0)) || return 1
        fi
        seen=$((seen + 1))
    done < <(stat -c '%u %g %a' -- "$@" 2>/dev/null || printf 'ERR\n')
    ((seen == $#))
}

gcm_is_trusted_wg_bin() {
    local path="${1:-}"
    [[ -n "${path}" && -f "${path}" && -x "${path}" && ! -d "${path}" ]] ||
        return 1

    # Reject Termux paths (and symlinks into Termux) before the EUID != 0
    # early return so non-root dry-run and test callers still enforce this.
    if gcm_is_android; then
        if _gcm_is_termux_path "${path}"; then
            return 1
        fi
        if [[ -L "${path}" ]]; then
            local link_res=""
            link_res="$(realpath -e -- "${path}" 2>/dev/null || true)"
            [[ -n "${link_res}" ]] || return 1
            if _gcm_is_termux_path "${link_res}"; then
                return 1
            fi
        fi
    fi

    if ((EUID != 0)); then
        return 0
    fi
    [[ "${path}" == /* ]] || return 1

    local resolved=""
    resolved="$(realpath -e -- "${path}" 2>/dev/null || true)"
    [[ -n "${resolved}" && "${resolved}" == /* ]] || return 1
    if _gcm_is_termux_path "${resolved}"; then
        return 1
    fi
    [[ -f "${resolved}" && -x "${resolved}" && ! -d "${resolved}" &&
        -O "${resolved}" ]] || return 1

    # Walk canonical ancestors first, then original/symlink ancestors if
    # path != resolved, so every parent dir and symlink is root-owned and
    # non-writable.
    local -a check_paths=()
    local cur="${resolved}"
    while true; do
        check_paths+=("${cur}")
        [[ "${cur}" == "/" ]] && break
        cur="${cur%/*}"
        [[ -n "${cur}" ]] || cur="/"
    done
    _gcm_stat_root_safe_paths "${check_paths[@]}" || return 1

    if [[ "${path}" != "${resolved}" ]]; then
        local -a orig_paths=()
        cur="${path}"
        while true; do
            if [[ -L "${cur}" ]]; then
                local luid=""
                luid="$(stat -c '%u' -- "${cur}" 2>/dev/null || true)"
                [[ "${luid}" == "0" ]] || return 1
            else
                orig_paths+=("${cur}")
            fi
            [[ "${cur}" == "/" ]] && break
            [[ "${cur}" == */* ]] || return 1
            cur="${cur%/*}"
            [[ -n "${cur}" ]] || cur="/"
        done
        _gcm_stat_root_safe_paths "${orig_paths[@]}" || return 1
    fi
    return 0
}

gcm_find_wg_bin() {
    local kind="${1:-wg}" bin="wg"
    case "${kind}" in
    wg | wireguard) bin="wg" ;;
    awg | amneziawg) bin="awg" ;;
    *) bin="${kind}" ;;
    esac

    if declare -F "${bin}" >/dev/null 2>&1; then
        printf '%s\n' "${bin}"
        return 0
    fi
    local found=""
    found="$(command -v "${bin}" 2>/dev/null || true)"
    if [[ -n "${found}" ]] && gcm_is_trusted_wg_bin "${found}"; then
        printf '%s\n' "${found}"
        return 0
    fi

    if gcm_is_android; then
        local cand dir mod_dir
        mod_dir="$(gcm_mod_dir)"
        for cand in \
            "${mod_dir}/bin/${bin}" \
            "/system/bin/${bin}" \
            "/vendor/bin/${bin}"; do
            if gcm_is_trusted_wg_bin "${cand}"; then
                printf '%s\n' "${cand}"
                return 0
            fi
        done
        for dir in /data/adb/modules/*; do
            [[ -d "${dir}" ]] || continue
            [[ ! -e "${dir}/disable" && ! -e "${dir}/remove" ]] || continue
            for cand in "${dir}/system/bin/${bin}" "${dir}/bin/${bin}"; do
                if gcm_is_trusted_wg_bin "${cand}"; then
                    printf '%s\n' "${cand}"
                    return 0
                fi
            done
        done
    fi
    return 1
}

gcm_clear_wg_bin_cache() {
    _GCM_WG_BIN_CACHE_WG=""
    _GCM_WG_BIN_CACHE_WG_KEY=""
    _GCM_WG_BIN_CACHE_AWG=""
    _GCM_WG_BIN_CACHE_AWG_KEY=""
}

gcm_resolve_wg_bin() {
    local _grw_kind="${1:-wg}" _grw_out="${2:-}" _grw_bin="wg"
    case "${_grw_kind}" in
    wg | wireguard) _grw_bin="wg" ;;
    awg | amneziawg) _grw_bin="awg" ;;
    *) _grw_bin="${_grw_kind}" ;;
    esac

    if declare -F "${_grw_bin}" >/dev/null 2>&1; then
        if [[ -n "${_grw_out}" ]]; then
            printf -v "${_grw_out}" '%s' "${_grw_bin}"
        else
            printf '%s\n' "${_grw_bin}"
        fi
        return 0
    fi

    local _grw_key="" _grw_cached="" _grw_cached_key=""
    if [[ "${_grw_bin}" == "wg" || "${_grw_bin}" == "awg" ]]; then
        _grw_key="${GCM_PLATFORM:-}|${EUID}|${PATH:-}"
        _grw_key+="|${GCM_MOD_DIR:-}|${GCM_TERMUX_USR:-}"
        if [[ "${_grw_bin}" == "wg" ]]; then
            _grw_cached="${_GCM_WG_BIN_CACHE_WG}"
            _grw_cached_key="${_GCM_WG_BIN_CACHE_WG_KEY}"
        else
            _grw_cached="${_GCM_WG_BIN_CACHE_AWG}"
            _grw_cached_key="${_GCM_WG_BIN_CACHE_AWG_KEY}"
        fi
        if [[ -n "${_grw_cached}" &&
            "${_grw_cached_key}" == "${_grw_key}" ]]; then
            if [[ -f "${_grw_cached}" && -x "${_grw_cached}" &&
                ! -d "${_grw_cached}" ]] &&
                { ((EUID != 0)) || [[ -O "${_grw_cached}" ]]; }; then
                if [[ -n "${_grw_out}" ]]; then
                    printf -v "${_grw_out}" '%s' "${_grw_cached}"
                else
                    printf '%s\n' "${_grw_cached}"
                fi
                return 0
            fi
            if [[ "${_grw_bin}" == "wg" ]]; then
                _GCM_WG_BIN_CACHE_WG=""
                _GCM_WG_BIN_CACHE_WG_KEY=""
            else
                _GCM_WG_BIN_CACHE_AWG=""
                _GCM_WG_BIN_CACHE_AWG_KEY=""
            fi
        fi
    fi

    local _grw_found=""
    _grw_found="$(gcm_find_wg_bin "${_grw_bin}" 2>/dev/null || true)"
    if [[ -z "${_grw_found}" ]]; then
        return 1
    fi
    if [[ "${_grw_found}" != "${_grw_bin}" ]]; then
        if [[ "${_grw_bin}" == "wg" ]]; then
            _GCM_WG_BIN_CACHE_WG="${_grw_found}"
            _GCM_WG_BIN_CACHE_WG_KEY="${_grw_key}"
        elif [[ "${_grw_bin}" == "awg" ]]; then
            _GCM_WG_BIN_CACHE_AWG="${_grw_found}"
            _GCM_WG_BIN_CACHE_AWG_KEY="${_grw_key}"
        fi
    fi
    if [[ -n "${_grw_out}" ]]; then
        printf -v "${_grw_out}" '%s' "${_grw_found}"
    else
        printf '%s\n' "${_grw_found}"
    fi
    return 0
}

gcm_android_probe_wg_kernel() {
    local kind="${1:-wireguard}" mod="wireguard"
    if [[ "${kind}" == "amneziawg" || "${kind}" == "awg" ]]; then
        mod="amneziawg"
    fi
    local sys_mod_dir="${GCM_SYS_MODULE_DIR:-/sys/module}"
    if [[ -d "${sys_mod_dir}/${mod}" ]]; then
        return 0
    fi
    if ((${GCM_DRY_RUN:-0} == 1)); then
        return 1
    fi
    if command -v modprobe >/dev/null 2>&1; then
        modprobe "${mod}" 2>/dev/null || true
        if [[ -d "${sys_mod_dir}/${mod}" ]]; then
            return 0
        fi
    fi
    if command -v ip >/dev/null 2>&1; then
        local probe
        printf -v probe '%s_%x' "${mod:0:3}" "${BASHPID}"
        if ip link add "${probe}" type "${mod}" >/dev/null 2>&1; then
            ip link del "${probe}" >/dev/null 2>&1 || true
            return 0
        fi
    fi
    return 1
}
