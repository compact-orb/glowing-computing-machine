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
    if [[ -n "${found}" && -x "${found}" && ! -d "${found}" ]]; then
        printf '%s\n' "${found}"
        return 0
    fi

    local cand dir
    for cand in "/system/bin/${bin}" "/vendor/bin/${bin}"; do
        if [[ -x "${cand}" && ! -d "${cand}" ]]; then
            printf '%s\n' "${cand}"
            return 0
        fi
    done
    for dir in /data/adb/modules/*; do
        [[ -d "${dir}" ]] || continue
        [[ ! -e "${dir}/disable" && ! -e "${dir}/remove" ]] || continue
        for cand in "${dir}/system/bin/${bin}" "${dir}/bin/${bin}"; do
            if [[ -x "${cand}" && ! -d "${cand}" ]]; then
                printf '%s\n' "${cand}"
                return 0
            fi
        done
    done
    local termux_usr="${GCM_TERMUX_USR:-/data/data/com.termux/files/usr}"
    cand="${termux_usr%/}/bin/${bin}"
    if [[ -x "${cand}" && ! -d "${cand}" ]]; then
        printf '%s\n' "${cand}"
        return 0
    fi
    return 1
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
