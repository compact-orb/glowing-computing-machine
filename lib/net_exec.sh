# shellcheck shell=bash
# Shared network wrappers, tunnel, firewall, fwmark, DNS, and app constants.

[[ -n "${_GCM_NET_EXEC_LOADED:-}" ]] && return 0
readonly _GCM_NET_EXEC_LOADED=1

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
if [[ -z "${_GCM_PLATFORM_LOADED:-}" ]]; then
    # shellcheck source=../lib/platform.sh
    source "${GCM_LIB_DIR}/platform.sh"
fi

# shellcheck disable=SC2034
readonly GCM_P2P_NS="ns_p2p"
# shellcheck disable=SC2034
readonly GCM_IF_INET="ws-inet"
# shellcheck disable=SC2034
readonly GCM_IF_WSP2P="ws-p2p"
# shellcheck disable=SC2034
readonly GCM_IF_P2P="wg-p2p"

# shellcheck disable=SC2034
readonly GCM_APP_IF_PREFIX="vp_"
# shellcheck disable=SC2034
readonly GCM_APP_SUBNET="169.254.240.0/22"
# shellcheck disable=SC2034
readonly GCM_APP_SUBNET_PREFIX="169.254.240"

# shellcheck disable=SC2034
readonly GCM_FWMARK_DOMAIN="0x51800"
# shellcheck disable=SC2034
readonly GCM_FWMARK_MASK="0xfff00"
# shellcheck disable=SC2034
readonly GCM_FWMARK_SPEC="${GCM_FWMARK_DOMAIN}/${GCM_FWMARK_MASK}"
# shellcheck disable=SC2034
readonly GCM_FWMARK_INET_DEFAULT="0x51801"
# shellcheck disable=SC2034
readonly GCM_FWMARK_P2P_DEFAULT="0x51802"
# shellcheck disable=SC2034
readonly GCM_APP_SLOT_MIN=1
# shellcheck disable=SC2034
readonly GCM_APP_SLOT_MAX=63
# shellcheck disable=SC2034
readonly GCM_APP_FWMARK_BASE="0x51810"
# shellcheck disable=SC2034
printf -v GCM_APP_FWMARK_MIN '0x%x' \
    $((GCM_APP_FWMARK_BASE + GCM_APP_SLOT_MIN))
# shellcheck disable=SC2034
readonly GCM_APP_FWMARK_MIN
# shellcheck disable=SC2034
printf -v GCM_APP_FWMARK_MAX '0x%x' \
    $((GCM_APP_FWMARK_BASE + GCM_APP_SLOT_MAX))
# shellcheck disable=SC2034
readonly GCM_APP_FWMARK_MAX

# shellcheck disable=SC2034
readonly GCM_ROBERT_DNS_DEFAULT="10.255.255.1"
# shellcheck disable=SC2034
readonly GCM_ROBERT_DNS_SUBNET="10.255.255.0/24"
# shellcheck disable=SC2034
readonly GCM_UNBOUND_ADDR="127.0.53.1"

# shellcheck disable=SC2034
readonly GCM_NFT_TABLE="inet gcm"
# Rule priorities: 50=DNS/10.255.255/24, 100-101=P2P, 200=main non-default,
# 300-301=excludes, 500-501=fwmark bypass, 600=catchall.
# shellcheck disable=SC2034
readonly -a GCM_RULE_PREFS=(50 100 101 200 300 301 500 501 600)

# Android AOSP RouteController / Fwmark.h compatible fwmarks:
# bit 17 (protectedFromVpn) = 1, reserved bits 21..27, netId = 0.
# shellcheck disable=SC2034
readonly GCM_ANDROID_FWMARK_DOMAIN="0x05020000"
# shellcheck disable=SC2034
readonly GCM_ANDROID_FWMARK_MASK="0x0f020000"
_gcm_afw_spec="${GCM_ANDROID_FWMARK_DOMAIN}/${GCM_ANDROID_FWMARK_MASK}"
# shellcheck disable=SC2034
readonly GCM_ANDROID_FWMARK_SPEC="${_gcm_afw_spec}"
unset _gcm_afw_spec
# shellcheck disable=SC2034
readonly GCM_ANDROID_MARK_INET="0x05220000"
# shellcheck disable=SC2034
readonly GCM_ANDROID_MARK_P2P="0x05420000"
# shellcheck disable=SC2034
readonly GCM_ANDROID_MARK_WGP2P_UL="0x05620000"
# shellcheck disable=SC2034
readonly GCM_ANDROID_FWMARK_WGP2P_UL_MASK="0x0fe20000"
_gcm_ul_spec="${GCM_ANDROID_MARK_WGP2P_UL}/${GCM_ANDROID_FWMARK_WGP2P_UL_MASK}"
# shellcheck disable=SC2034
readonly GCM_ANDROID_WGP2P_UL_SPEC="${_gcm_ul_spec}"
unset _gcm_ul_spec
# FCM bypass mark (0x05820000/0x0fe20000): disjoint from tunnel marks
# (0x0522/0x0542/0x0562) while preserving AOSP low-16-bit netId and
# permission bits (bits 0..15, 18..19) and keeping protectedFromVpn set.
# shellcheck disable=SC2034
readonly GCM_ANDROID_MARK_FCM="0x05820000"
# shellcheck disable=SC2034
readonly GCM_ANDROID_FWMARK_FCM_MASK="0x0fe20000"
_gcm_fcm_spec="${GCM_ANDROID_MARK_FCM}/${GCM_ANDROID_FWMARK_FCM_MASK}"
# shellcheck disable=SC2034
readonly GCM_ANDROID_FCM_SPEC="${_gcm_fcm_spec}"
unset _gcm_fcm_spec
# AOSP RouteController / Fwmark.h permission and explicit-netId bits:
# 0xc0000 = PERMISSION_SYSTEM (bit 19) | PERMISSION_NETWORK (bit 18);
# 0xd0000 = explicitlySelected (bit 16) | 0xc0000; 0xdffff masks those
# bits plus the 16-bit netId (bits 0..15).
# shellcheck disable=SC2034
readonly GCM_ANDROID_PERM_SYS_MARK="0xc0000"
# shellcheck disable=SC2034
readonly GCM_ANDROID_PERM_SYS_SPEC="0xc0000/0xc0000"
# shellcheck disable=SC2034
readonly GCM_ANDROID_IMS_MARK_BASE="0xd0000"
# shellcheck disable=SC2034
readonly GCM_ANDROID_IMS_MARK_MASK="0xdffff"
# Android 14+ RouteController local table offset (ROUTE_TABLE_OFFSET_LOCAL).
# shellcheck disable=SC2034
readonly GCM_ANDROID_LOCAL_TABLE_OFFSET=1000000000
# shellcheck disable=SC2034
readonly GCM_TABLE_WSP2P="51803"
# Priorities 490 and 491 route wg-p2p underlay fwmark and ws-p2p output
# traffic via GCM_TABLE_WSP2P (CONFIG_NET_NS=n fallback); 550 bypasses
# verified restricted non-INTERNET IMS/EIMS carrier networks before 600.
# shellcheck disable=SC2034
readonly -a GCM_ANDROID_RULE_PREFS=(
    50 100 101 200 300 301 490 491 500 501 550 600
)

gcm_default_ws_keepalive() {
    local _gnx_val="25"
    gcm_is_android && _gnx_val="0"
    if [[ -n "${1:-}" ]]; then
        printf -v "$1" '%s' "${_gnx_val}"
    else
        printf '%s\n' "${_gnx_val}"
    fi
}

gcm_mark_inet() {
    local _gnx_val="${GCM_FWMARK_INET_DEFAULT}"
    gcm_is_android && _gnx_val="${GCM_ANDROID_MARK_INET}"
    if [[ -n "${1:-}" ]]; then
        printf -v "$1" '%s' "${_gnx_val}"
    else
        printf '%s\n' "${_gnx_val}"
    fi
}

gcm_mark_p2p() {
    local _gnx_val="${GCM_FWMARK_P2P_DEFAULT}"
    gcm_is_android && _gnx_val="${GCM_ANDROID_MARK_P2P}"
    if [[ -n "${1:-}" ]]; then
        printf -v "$1" '%s' "${_gnx_val}"
    else
        printf '%s\n' "${_gnx_val}"
    fi
}

gcm_fwmark_domain() {
    local _gnx_val="${GCM_FWMARK_DOMAIN}"
    gcm_is_android && _gnx_val="${GCM_ANDROID_FWMARK_DOMAIN}"
    if [[ -n "${1:-}" ]]; then
        printf -v "$1" '%s' "${_gnx_val}"
    else
        printf '%s\n' "${_gnx_val}"
    fi
}

gcm_fwmark_mask() {
    local _gnx_val="${GCM_FWMARK_MASK}"
    gcm_is_android && _gnx_val="${GCM_ANDROID_FWMARK_MASK}"
    if [[ -n "${1:-}" ]]; then
        printf -v "$1" '%s' "${_gnx_val}"
    else
        printf '%s\n' "${_gnx_val}"
    fi
}

gcm_fwmark_spec() {
    local _gnx_val="${GCM_FWMARK_SPEC}"
    gcm_is_android && _gnx_val="${GCM_ANDROID_FWMARK_SPEC}"
    if [[ -n "${1:-}" ]]; then
        printf -v "$1" '%s' "${_gnx_val}"
    else
        printf '%s\n' "${_gnx_val}"
    fi
}

wg_exec() {
    local netns_path=""
    if [[ "${1:-}" == "--netns" ]]; then
        netns_path="${2:?missing netns path}"
        shift 2
    fi
    local tool="${1:?missing wg tool}"
    shift
    local bin="${tool}"
    if gcm_is_android || ((EUID == 0)); then
        if declare -F "${tool}" >/dev/null 2>&1; then
            bin="${tool}"
        else
            bin=""
            if ! gcm_resolve_wg_bin "${tool}" bin || [[ -z "${bin}" ]]; then
                if gcm_is_android; then
                    printf 'wg_exec: no trusted %s binary found\n' \
                        "${tool}" >&2
                else
                    local resolved=""
                    resolved="$(command -v "${tool}" 2>/dev/null || true)"
                    if [[ -z "${resolved}" ]]; then
                        printf 'wg_exec: %s not found in PATH\n' \
                            "${tool}" >&2
                    else
                        printf 'wg_exec: untrusted %s binary: %s\n' \
                            "${tool}" "${resolved}" >&2
                    fi
                fi
                return 127
            fi
        fi
    fi
    if [[ -n "${netns_path}" ]]; then
        nsenter --net="${netns_path}" -- "${bin}" "$@"
    else
        "${bin}" "$@"
    fi
}

run_ip() {
    log_debug "ip $*"
    ip "$@"
}

run_nft() {
    log_debug "nft $*"
    nft "$@"
}
