#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self

# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/netns_wg.sh
source "${REPO_ROOT}/lib/netns_wg.sh"
# shellcheck source=../lib/windscribe_api.sh
source "${REPO_ROOT}/lib/windscribe_api.sh"

gcm_init_traps

tmp_dir=""
gcm_mktemp_dir tmp_dir

fork_flag="${tmp_dir}/fork_detected"
PARENT_PID="${BASHPID}"
_HM_CALLS=0

_orig_def="$(declare -f ipv4_host_mask)"
eval "_orig_${_orig_def}"
unset _orig_def

ipv4_host_mask() {
    if [[ "${BASHPID}" != "${PARENT_PID}" ]]; then
        printf 'forked: BASHPID=%s PARENT_PID=%s prefix=%s\n' \
            "${BASHPID}" "${PARENT_PID}" "${1:-}" >>"${fork_flag}"
        return 1
    fi
    _HM_CALLS=$((_HM_CALLS + 1))
    _orig_ipv4_host_mask "$@"
}

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%s actual=%s\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

_assert_no_fork() {
    local label="$1"
    if [[ -s "${fork_flag}" ]]; then
        printf 'FAIL [%s]: ipv4_host_mask forked a subshell:\n' "${label}" >&2
        cat "${fork_flag}" >&2
        exit 1
    fi
}

_assert_overlap() {
    local c1="$1" c2="$2" expected="$3" label="$4"
    local rc=0
    if _ipv4_cidrs_overlap "${c1}" "${c2}"; then
        rc=0
    else
        rc=1
    fi
    _assert_eq "${expected}" "${rc}" "${label}"
}

_assert_excludes_die() {
    local content="$1" pattern="$2" label="$3"
    local f="${tmp_dir}/bad_excludes.cidr"
    local err_f="${tmp_dir}/bad_excludes.err"
    printf '%s\n' "${content}" >"${f}"
    local rc=0
    (
        PARENT_PID="${BASHPID}"
        config_load_excludes "${f}"
    ) 2>"${err_f}" || rc=$?
    if ((rc == 0)); then
        printf 'FAIL [%s]: expected failure, got exit 0\n' "${label}" >&2
        exit 1
    fi
    local err_msg
    err_msg="$(<"${err_f}")"
    if [[ "${err_msg}" != *"${pattern}"* ]]; then
        printf 'FAIL [%s]: stderr=%s missing=%s\n' \
            "${label}" "${err_msg}" "${pattern}" >&2
        exit 1
    fi
    _assert_no_fork "${label}"
}

# 1. config_load_excludes on valid IPv4/IPv6 CIDRs, /32, comments, and blanks.
valid_excludes="${tmp_dir}/valid_excludes.cidr"
cat >"${valid_excludes}" <<'EOF'
# Comment line
192.0.2.0/24
198.51.100.7/32   # host route

10.255.254.0/24
192.0.0.0/08
2001:db8::/32
EOF

_HM_CALLS=0
config_load_excludes "${valid_excludes}"
_assert_no_fork "config_load_excludes valid"
_assert_eq "4" "${_HM_CALLS}" "config_load_excludes ipv4_host_mask calls"
_assert_eq "4" "${#GCM_EXCLUDES_V4[@]}" "GCM_EXCLUDES_V4 count"
_assert_eq "1" "${#GCM_EXCLUDES_V6[@]}" "GCM_EXCLUDES_V6 count"
_assert_eq "192.0.2.0/24" "${GCM_EXCLUDES_V4[0]}" "v4[0]"
_assert_eq "198.51.100.7/32" "${GCM_EXCLUDES_V4[1]}" "v4[1]"
_assert_eq "10.255.254.0/24" "${GCM_EXCLUDES_V4[2]}" "v4[2]"
_assert_eq "192.0.0.0/08" "${GCM_EXCLUDES_V4[3]}" "v4[3]"
_assert_eq "2001:db8::/32" "${GCM_EXCLUDES_V6[0]}" "v6[0]"

# 2. config_load_excludes rejects /0, bare IPv4, and 10.255.255.0/24 overlaps.
_assert_excludes_die "0.0.0.0/0" "default-route CIDR" "excludes /0"
_assert_excludes_die "192.0.2.1" "invalid CIDR" "excludes bare IPv4"
_assert_excludes_die "10.255.255.0/24" "overlaps 10.255.255.0/24" \
    "excludes exact DNS CIDR"
_assert_excludes_die "10.255.255.10/32" "overlaps 10.255.255.0/24" \
    "excludes /32 inside DNS CIDR"
_assert_excludes_die "10.255.0.0/16" "overlaps 10.255.255.0/24" \
    "excludes supernet overlapping DNS CIDR"
_assert_excludes_die "10.0.0.0/08" "overlaps 10.255.255.0/24" \
    "excludes leading-zero /08 overlapping DNS CIDR"

# 3. _ipv4_cidrs_overlap on valid CIDRs, /0, /32, bare IPv4, and DNS overlaps.
_HM_CALLS=0
_assert_overlap "192.0.2.0/24" "192.0.2.128/25" 0 "subnet overlap"
_assert_overlap "192.0.2.0/24" "192.0.3.0/24" 1 "disjoint /24"
_assert_overlap "0.0.0.0/0" "198.51.100.1/32" 0 "/0 overlaps everything"
_assert_overlap "198.51.100.1/32" "0.0.0.0/0" 0 "everything overlaps /0"
_assert_overlap "198.51.100.1/32" "198.51.100.1/32" 0 "equal /32"
_assert_overlap "198.51.100.1/32" "198.51.100.2/32" 1 "distinct /32"
_assert_overlap "10.255.255.5" "10.255.255.0/24" 0 "bare IPv4 in DNS CIDR"
_assert_overlap "10.255.255.0/24" "10.255.255.254" 0 "DNS CIDR has bare IPv4"
_assert_overlap "10.255.254.254" "10.255.255.0/24" 1 "bare IPv4 outside DNS"
_assert_overlap "10.255.0.0/16" "10.255.255.0/24" 0 "supernet overlaps DNS"
_assert_overlap "10.0.0.0/08" "10.255.255.0/24" 0 "leading-zero /08 overlap"
_assert_overlap "198.18.0.1" "198.18.0.1" 0 "equal bare IPv4"
_assert_overlap "198.18.0.1" "198.18.0.2" 1 "distinct bare IPv4"
_assert_no_fork "_ipv4_cidrs_overlap"
# 13 overlap checks minus 2 /0 early-returns = 11 ipv4_host_mask calls.
_assert_eq "11" "${_HM_CALLS}" "_ipv4_cidrs_overlap ipv4_host_mask calls"

# 4. _derive_ipv4_from_hex runs ipv4_host_mask in-process without forking.
_HM_CALLS=0
derived_out="${tmp_dir}/derived.out"
_derive_ipv4_from_hex "01020304deadbeef" "10.128.0.0/10" >"${derived_out}"
_assert_no_fork "_derive_ipv4_from_hex"
_assert_eq "1" "${_HM_CALLS}" "_derive_ipv4_from_hex ipv4_host_mask calls"
_assert_eq "10.130.3.4/32" "$(<"${derived_out}")" "_derive_ipv4_from_hex value"

# 5. Direct ipv4_host_mask edge cases (/0, /32, leading-zero prefix).
_HM_CALLS=0
hm_val=""
ipv4_host_mask 0 hm_val
_assert_eq "4294967295" "${hm_val}" "ipv4_host_mask 0 outvar"
ipv4_host_mask 32 hm_val
_assert_eq "0" "${hm_val}" "ipv4_host_mask 32 outvar"
ipv4_host_mask 08 hm_val
_assert_eq "16777215" "${hm_val}" "ipv4_host_mask 08 outvar"
_assert_no_fork "direct ipv4_host_mask"
_assert_eq "3" "${_HM_CALLS}" "direct ipv4_host_mask calls"

printf 'All test_ipv4_host_mask_outvar.sh tests passed.\n'
