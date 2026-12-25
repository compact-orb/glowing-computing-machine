# shellcheck shell=bash
# Shared network wrappers, tunnel, firewall, fwmark, DNS, and app constants.

[[ -n "${_GCM_NET_EXEC_LOADED:-}" ]] && return 0
readonly _GCM_NET_EXEC_LOADED=1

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
readonly GCM_NFT_TABLE="inet gcm"
# Rule priorities: 50=DNS/10.255.255/24, 100-101=P2P, 200=main non-default,
# 300-301=excludes, 500-501=fwmark bypass, 600=catchall.
# shellcheck disable=SC2034
readonly -a GCM_RULE_PREFS=(50 100 101 200 300 301 500 501 600)

run_ip() {
    log_debug "ip $*"
    ip "$@"
}

run_nft() {
    log_debug "nft $*"
    nft "$@"
}
