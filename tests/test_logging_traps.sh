#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools awk

tmp_dir=""
test_init_sandbox

# Test log_info spacing under IFS=$'\n\t' and ANSI stripping.
log_out="$(log_info "alpha" "beta" "gamma")"
_assert_eq "[${0##*/}] alpha beta gamma" "${log_out}" "log_info space"

dbg_out="$(GCM_VERBOSE=1 log_debug "dbg" "msg" 2>&1 >/dev/null)"
_assert_eq "[${0##*/}] DEBUG: dbg msg" "${dbg_out}" "log_debug stderr"

ansi_raw=$'\033[1;32m1234\033[0m\r\n\033[31mABCD\033[0m'
ansi_clean="$(printf '%s' "${ansi_raw}" | strip_ansi)"
_assert_eq $'1234\nABCD' "${ansi_clean}" "strip_ansi"

ansi_osc_bel="$(printf 'A\033]0;title\007B' | strip_ansi)"
_assert_eq 'AB' "${ansi_osc_bel}" "strip_ansi OSC BEL"

ansi_osc_st="$(printf 'A\033]2;title\033\\B' | strip_ansi)"
_assert_eq 'AB' "${ansi_osc_st}" "strip_ansi OSC ST"

ansi_dcs="$(printf 'A\033Pdcs\033\\\033Xsos\033\\\033^pm\033\\\033_apc\033\\B' |
    strip_ansi)"
_assert_eq 'AB' "${ansi_dcs}" "strip_ansi DCS/SOS/PM/APC"

ansi_esc2="$(printf 'A\0337\0338\033M\033c\033(BB' | strip_ansi)"
_assert_eq 'AB' "${ansi_esc2}" "strip_ansi 2-byte/nF ESC"

ansi_c1="$(printf '\23331mRED\2330m\2350;osc\234\220dcs\234' | strip_ansi)"
_assert_eq 'RED' "${ansi_c1}" "strip_ansi 8-bit C1 sequences"

ansi_unterm="$(printf 'L1\033]0;unterm\nL2\033Pdcs_unterm\nL3\033' |
    strip_ansi)"
_assert_eq $'L1\nL2\nL3' "${ansi_unterm}" "strip_ansi unterminated and raw ESC"

ansi_ctrl="$(printf 'A\000\001\010\177\200\205\377\tB\n  !~#' | strip_ansi)"
_assert_eq $'A\tB\n  !~#' "${ansi_ctrl}" "strip_ansi NUL/BS/DEL/C1/tabs/ASCII"

_assert_eq '<empty>' "$(sanitize_log_value '')" "sanitize_log_value empty"
_assert_eq '0' "$(sanitize_log_value '0')" "sanitize_log_value single ascii"
_assert_eq 'hello world 123' \
    "$(sanitize_log_value 'hello world 123')" \
    "sanitize_log_value multi-word ascii"
_assert_eq '<redacted>' \
    "$(sanitize_log_value '   ')" \
    "sanitize_log_value spaces-only"
_assert_eq '<redacted>' \
    "$(sanitize_log_value $'\t\n ')" \
    "sanitize_log_value whitespace-only"
_assert_eq 'a b c' \
    "$(sanitize_log_value '  a   b  c  ')" \
    "sanitize_log_value trim and collapse spaces"
_assert_eq 'a b c' \
    "$(sanitize_log_value $'a\tb\nc')" \
    "sanitize_log_value tabs and newlines"
_assert_eq '<redacted>' \
    "$(sanitize_log_value $'\x1b]0;gcm-test-title\x07')" \
    "sanitize_log_value OSC-only"
_assert_eq 'bad 1' \
    "$(sanitize_log_value $'bad\n\t\x1b[31m1\x1b[0m')" \
    "sanitize_log_value CSI and whitespace"
_assert_eq 'RED' \
    "$(sanitize_log_value $'\x9b31mRED\x9b0m')" \
    "sanitize_log_value 8-bit C1 CSI"
_assert_eq 'Mnchen' \
    "$(sanitize_log_value $'M\xc3\xbcnchen')" \
    "sanitize_log_value non-ASCII UTF-8 stripped"
_assert_eq '<redacted>' \
    "$(sanitize_log_value $'\xc3\xbc\xc3\xb6')" \
    "sanitize_log_value non-ASCII only"
_assert_eq 'abcde' \
    "$(sanitize_log_value 'abcde' 5)" \
    "sanitize_log_value exact max length"
_assert_eq 'abcde...' \
    "$(sanitize_log_value 'abcdefghij' 5)" \
    "sanitize_log_value truncate"
slv_long="$(printf '%2100s' '' | tr ' ' 'a')"
slv_long_out="$(sanitize_log_value "${slv_long}" 3000)"
_assert_eq "2048" "${#slv_long_out}" "sanitize_log_value >2048 byte input cap"
_assert_eq "aaaaa..." \
    "$(sanitize_log_value "${slv_long}" 5)" \
    "sanitize_log_value >2048 byte truncate"
slv_fast_zero="$(
    strip_ansi() {
        return 99
    }
    PATH="/nonexistent:/nonexistent"
    sanitize_log_value '0'
)"
_assert_eq '0' "${slv_fast_zero}" "sanitize_log_value fast path zero execve"
slv_fast_host="$(
    strip_ansi() {
        return 99
    }
    PATH="/nonexistent:/nonexistent"
    sanitize_log_value 'us-east.windscribe.com'
)"
_assert_eq 'us-east.windscribe.com' "${slv_fast_host}" \
    "sanitize_log_value fast path hostname zero execve"
slv_fast_trunc="$(
    strip_ansi() {
        return 99
    }
    PATH="/nonexistent:/nonexistent"
    sanitize_log_value 'abcdefghij' 5
)"
_assert_eq 'abcde...' "${slv_fast_trunc}" \
    "sanitize_log_value fast path truncate zero execve"

# Test LIFO trap stack cleanup and atomic secret file permissions.
tmp_dir=""
gcm_mktemp_dir tmp_dir
_assert_eq "0" "$([[ -d "${tmp_dir}" ]] && echo 0 || echo 1)" "tmp exists"
write_secret_file "${tmp_dir}/sec.key" "0600" "topsecret"$'\n'
mode="$(stat --format='%a' "${tmp_dir}/sec.key")"
_assert_eq "600" "${mode}" "atomic 0600 mode"

# Test LIFO exit trap inside subshell.
trap_trace="${tmp_dir}/traps.log"
(
    gcm_init_traps
    gcm_push_trap "printf 'first\n' >> '${trap_trace}'"
    gcm_push_trap "printf 'second\n' >> '${trap_trace}'"
    false
) || true
_assert_eq $'second\nfirst' "$(<"${trap_trace}")" "LIFO trap order"

printf 'All test_logging_traps.sh tests passed.\n'
