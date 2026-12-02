# shellcheck shell=bash
# Shared helpers for glowing-computing-machine.

[[ -n "${_GCM_COMMON_LOADED:-}" ]] && return 0
readonly _GCM_COMMON_LOADED=1

declare -a _GCM_CLEANUP_STACK=()

# === Logging ===

_gcm_log_prefix() {
    printf '%s' "${0##*/}"
}

log_info() {
    local IFS=' '
    local msg="${*}"
    printf '[%s] INFO: %s\n' "$(_gcm_log_prefix)" "${msg}"
}

log_warn() {
    local IFS=' '
    local msg="${*}"
    printf '[%s] WARN: %s\n' "$(_gcm_log_prefix)" "${msg}" >&2
}

log_error() {
    local IFS=' '
    local msg="${*}"
    printf '[%s] ERROR: %s\n' "$(_gcm_log_prefix)" "${msg}" >&2
}

log_debug() {
    if ((${GCM_VERBOSE:-0} == 0)); then
        return 0
    fi
    local IFS=' '
    local msg="${*}"
    printf '[%s] DEBUG: %s\n' "$(_gcm_log_prefix)" "${msg}" >&2
}

die() {
    log_error "$@"
    exit 1
}

redact_secret() {
    local val="${1:-}"
    if [[ -z "${val}" ]]; then
        printf '<unset>'
        return 0
    fi
    local len="${#val}"
    if ((len <= 8)); then
        printf '[REDACTED:%d]' "${len}"
        return 0
    fi
    printf '%s...[REDACTED:%d]' "${val:0:4}" "${len}"
}

# === Trap Stack & Temp Workspaces ===

_gcm_run_traps() {
    local rc="$?"
    local idx
    for ((idx = ${#_GCM_CLEANUP_STACK[@]} - 1; idx >= 0; idx--)); do
        eval "${_GCM_CLEANUP_STACK[${idx}]}" || true
    done
    return "${rc}"
}

_gcm_signal_exit() {
    local code="$1"
    exit "${code}"
}

gcm_init_traps() {
    trap '_gcm_run_traps' EXIT
    trap '_gcm_signal_exit 130' INT
    trap '_gcm_signal_exit 143' TERM
}

gcm_push_trap() {
    local cmd="${1:?missing trap command}"
    _GCM_CLEANUP_STACK+=("${cmd}")
}

gcm_pop_trap() {
    local count="${#_GCM_CLEANUP_STACK[@]}"
    if ((count > 0)); then
        unset "_GCM_CLEANUP_STACK[$((count - 1))]"
    fi
}

gcm_mktemp_dir() {
    local base="/dev/shm"
    if [[ ! -d "${base}" || ! -w "${base}" ]]; then
        base="${TMPDIR:-/tmp}"
    fi
    local dir
    dir="$(
        umask 077
        mktemp --directory "${base}/gcm.XXXXXX"
    )"
    local quoted
    printf -v quoted '%q' "${dir}"
    gcm_push_trap "rm --force --recursive ${quoted}"
    printf '%s\n' "${dir}"
}

# === System & File Helpers ===

require_commands() {
    local missing=()
    local -A seen=()
    local cmd
    for cmd in "$@"; do
        if [[ -v seen["${cmd}"] ]]; then
            continue
        fi
        seen["${cmd}"]=1
        if ! command -v "${cmd}" >/dev/null 2>&1; then
            missing+=("${cmd}")
        fi
    done
    if ((${#missing[@]} > 0)); then
        local IFS=' '
        die "Missing required commands: ${missing[*]}"
    fi
}

require_root() {
    if ((EUID != 0)); then
        die "Root privileges (EUID 0) required for this command."
    fi
}

generate_uuid() {
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        cat /proc/sys/kernel/random/uuid
        return 0
    fi
    local hex
    hex="$(openssl rand -hex 16)"
    printf '%s-%s-4%s-8%s-%s\n' \
        "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" \
        "${hex:17:3}" "${hex:20:12}"
}

strip_ansi() {
    sed --regexp-extended 's/\x1b\[[0-9;?]*[ -/]*[@-~]//g; s/\r//g'
}

write_file_atomic() {
    local dest="${1:?missing destination}"
    local mode="${2:-0600}"
    local parent
    parent="$(dirname "${dest}")"
    mkdir --parents "${parent}"
    local tmp
    tmp="$(
        umask 077
        mktemp "${dest}.tmp.XXXXXX"
    )"
    if ! cat >"${tmp}"; then
        rm --force "${tmp}"
        return 1
    fi
    if ! chmod "${mode}" "${tmp}"; then
        rm --force "${tmp}"
        return 1
    fi
    sync "${tmp}"
    mv --force "${tmp}" "${dest}"
}

write_secret_file() {
    local dest="${1:?missing destination}"
    local mode="${2:?missing mode}"
    local content="${3-}"
    printf '%s' "${content}" | write_file_atomic "${dest}" "${mode}"
}

# === Network & Encoding Validation ===

ipv4_to_int() {
    local ip="${1:-}"
    local ipv4_re='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'
    if [[ ! "${ip}" =~ ${ipv4_re} ]]; then
        return 1
    fi
    local a="${BASH_REMATCH[1]}"
    local b="${BASH_REMATCH[2]}"
    local c="${BASH_REMATCH[3]}"
    local d="${BASH_REMATCH[4]}"
    local o
    for o in "${a}" "${b}" "${c}" "${d}"; do
        if [[ "${o}" =~ ^0[0-9]+$ ]] || ((o > 255)); then
            return 1
        fi
    done
    printf '%u\n' $(((10#${a} << 24) | (10#${b} << 16) | (\
    10#${c} << 8) | 10#${d}))
}

int_to_ipv4() {
    local val="${1:?missing ipv4 int}"
    printf '%d.%d.%d.%d\n' \
        $(((val >> 24) & 255)) \
        $(((val >> 16) & 255)) \
        $(((val >> 8) & 255)) \
        $((val & 255))
}

is_valid_ipv4() {
    ipv4_to_int "${1:-}" >/dev/null
}

is_valid_port() {
    local p="${1:-}"
    [[ "${p}" =~ ^[0-9]+$ ]] && ((10#${p} >= 1 && 10#${p} <= 65535))
}

is_valid_b64_key() {
    local key="${1:-}"
    if [[ ! "${key}" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
        return 1
    fi
    local byte_len
    byte_len="$(
        printf '%s' "${key}" | base64 --decode 2>/dev/null | wc --bytes
    )"
    [[ "${byte_len}" == "32" ]]
}

ipv6_expand_bytes() {
    local addr="${1:-}"
    if [[ -z "${addr}" || "${addr}" == *:::* || "${addr}" == *.* ]]; then
        return 1
    fi
    local left="" right=""
    if [[ "${addr}" == *::* ]]; then
        left="${addr%%::*}"
        right="${addr#*::}"
        if [[ "${right}" == *::* ]]; then
            return 1
        fi
    else
        left="${addr}"
    fi

    local -a lparts=() rparts=()
    if [[ -n "${left}" ]]; then
        local old_ifs="${IFS}"
        IFS=':'
        read -r -a lparts <<<"${left}"
        IFS="${old_ifs}"
        if [[ "${left}" == *: || "${left}" == :* ]]; then
            return 1
        fi
    fi
    if [[ -n "${right}" ]]; then
        local old_ifs="${IFS}"
        IFS=':'
        read -r -a rparts <<<"${right}"
        IFS="${old_ifs}"
        if [[ "${right}" == *: || "${right}" == :* ]]; then
            return 1
        fi
    fi

    local total=$((${#lparts[@]} + ${#rparts[@]}))
    local -a words=()
    if [[ "${addr}" == *::* ]]; then
        if ((total > 7)); then
            return 1
        fi
        local zeros=$((8 - total))
        local p i
        for p in "${lparts[@]}"; do
            [[ "${p}" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            words+=("$((16#${p}))")
        done
        for ((i = 0; i < zeros; i++)); do
            words+=(0)
        done
        for p in "${rparts[@]}"; do
            [[ "${p}" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            words+=("$((16#${p}))")
        done
    else
        if ((total != 8)); then
            return 1
        fi
        local p
        for p in "${lparts[@]}"; do
            [[ "${p}" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            words+=("$((16#${p}))")
        done
    fi

    local -a bytes=()
    local w
    for w in "${words[@]}"; do
        bytes+=($(((w >> 8) & 255)) $((w & 255)))
    done
    local IFS=' '
    printf '%s\n' "${bytes[*]}"
}

is_valid_cidr() {
    local cidr="${1:-}"
    if [[ "${cidr}" != */* ]]; then
        return 1
    fi
    local addr="${cidr%/*}"
    local prefix="${cidr#*/}"
    if [[ ! "${prefix}" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    if [[ "${addr}" == *:* ]]; then
        ((10#${prefix} >= 0 && 10#${prefix} <= 128)) || return 1
        ipv6_expand_bytes "${addr}" >/dev/null
        return $?
    fi
    ((10#${prefix} >= 0 && 10#${prefix} <= 32)) || return 1
    is_valid_ipv4 "${addr}"
}

with_flock() {
    local lock_file="${1:?missing lock path}"
    shift
    if ((${GCM_DRY_RUN:-0} == 1)); then
        "$@"
        return $?
    fi
    mkdir --parents "$(dirname "${lock_file}")"
    local lock_fd
    exec {lock_fd}>"${lock_file}"
    flock "${lock_fd}"
    local rc=0
    "$@" || rc=$?
    flock -u "${lock_fd}" || true
    eval "exec ${lock_fd}>&-"
    return "${rc}"
}
