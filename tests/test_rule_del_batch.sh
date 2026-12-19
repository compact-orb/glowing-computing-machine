#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self

# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
gcm_init_traps

tmp_dir=""
gcm_mktemp_dir tmp_dir

stub_bin="${tmp_dir}/bin"
mock_state="${tmp_dir}/state"
call_log="${tmp_dir}/ip_calls.log"
create_directory "${stub_bin}" "${mock_state}"

export MOCK_IP_LOG="${call_log}"
export MOCK_IP_STATE="${mock_state}"
export GCM_DRY_RUN=0

cat >"${stub_bin}/ip" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

printf 'ip %s\n' "$*" >>"${MOCK_IP_LOG}"

fam="${1:-}"
if [[ "${fam}" != "-4" && "${fam}" != "-6" ]]; then
    exit 1
fi
shift

if [[ "${fam}" == "-6" && -f "${MOCK_IP_STATE}/disable_v6" ]]; then
    printf 'RTNETLINK answers: Address family not supported by protocol\n' >&2
    exit 2
fi

table="${MOCK_IP_STATE}/rules_${fam#-}"
[[ -f "${table}" ]] || : >"${table}"

_del_one_pref() {
    local target="$1"
    local tmp_f="${table}.tmp.$$"
    local line removed=0
    : >"${tmp_f}"
    while IFS= read -r line; do
        if ((removed == 0)) && [[ "${line}" == "${target}:"* ]]; then
            removed=1
            continue
        fi
        printf '%s\n' "${line}" >>"${tmp_f}"
    done <"${table}"
    mv "${tmp_f}" "${table}"
    ((removed == 1))
}

if [[ "${1:-}" == "rule" && "${2:-}" == "list" ]]; then
    cat "${table}"
    if [[ "${fam}" == "-4" && -f "${MOCK_IP_STATE}/drop_on_list" ]]; then
        drop_pref="$(<"${MOCK_IP_STATE}/drop_on_list")"
        _del_one_pref "${drop_pref}" || true
    fi
    exit 0
fi

if [[ "${1:-}" == "rule" && "${2:-}" == "del" && "${3:-}" == "pref" ]]; then
    _del_one_pref "${4:-}"
    exit $?
fi

force=0
if [[ "${1:-}" == "-force" ]]; then
    force=1
    shift
fi

if [[ "${1:-}" == "-batch" && "${2:-}" == "-" ]]; then
    rc=0
    del_re='^rule[[:space:]]+del[[:space:]]+pref[[:space:]]+([0-9]+)$'
    while IFS= read -r cmd; do
        [[ -n "${cmd}" ]] || continue
        if [[ "${cmd}" =~ ${del_re} ]]; then
            if ! _del_one_pref "${BASH_REMATCH[1]}"; then
                rc=1
                if ((force == 0)); then
                    exit 1
                fi
            fi
        else
            rc=1
            if ((force == 0)); then
                exit 1
            fi
        fi
    done
    exit "${rc}"
fi

exit 1
EOF

chmod 0755 "${stub_bin}/ip"
export PATH="${stub_bin}:${PATH}"

# shellcheck source=../lib/routing_fw.sh
source "${REPO_ROOT}/lib/routing_fw.sh"

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%s actual=%s\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

_assert_le() {
    local bound="$1" actual="$2" label="$3"
    if ! ((actual <= bound)); then
        printf 'FAIL [%s]: expected <= %s, actual=%s\n' \
            "${label}" "${bound}" "${actual}" >&2
        exit 1
    fi
}

_count_ip_calls() {
    if [[ ! -f "${call_log}" ]]; then
        printf '0\n'
        return 0
    fi
    wc -l <"${call_log}" | tr -d ' '
}

_reset_mock() {
    : >"${call_log}"
    : >"${mock_state}/rules_4"
    : >"${mock_state}/rules_6"
    rm -f "${mock_state}/disable_v6" "${mock_state}/drop_on_list"
}

_seed_system_rules() {
    local f
    for f in "${mock_state}/rules_4" "${mock_state}/rules_6"; do
        {
            printf '0:\tfrom all lookup local\n'
            printf '32766:\tfrom all lookup main\n'
            printf '32767:\tfrom all lookup default\n'
        } >"${f}"
    done
}

# === Test 1: Empty argument list spawns 0 ip processes ===
_reset_mock
_seed_system_rules
_del_rules_for_prefs
_assert_eq 0 "$(_count_ip_calls)" "empty prefs spawns 0 ip"

# === Test 2: Empty tables (system rules only) spawn <= 2 ip processes ===
_reset_mock
_seed_system_rules
_clear_gcm_rules
_assert_le 2 "$(_count_ip_calls)" "empty table spawns <= 2 ip"
_assert_eq 0 "$(grep -c -- '-batch' "${call_log}" || true)" \
    "empty table skips -batch"
_assert_eq 3 "$(wc -l <"${mock_state}/rules_4" | tr -d ' ')" \
    "empty table preserves v4 system rules"
_assert_eq 3 "$(wc -l <"${mock_state}/rules_6" | tr -d ' ')" \
    "empty table preserves v6 system rules"

# === Test 3: 200 excluded CIDRs across v4/v6 deleted in <= 4 ip spawns ===
_reset_mock
_seed_system_rules
{
    printf '5:\tfrom all lookup main\n'
    printf '50:\tfrom all to 10.255.255.0/24 lookup 51801\n'
    printf '100:\tfrom all to 198.19.240.0/24 lookup 51802\n'
    printf '101:\tfrom all to 198.19.240.0/24 blackhole\n'
    printf '150:\tfrom all lookup main\n'
    printf '200:\tfrom all lookup main suppress_prefixlength 0\n'
    for ((i = 0; i < 200; i++)); do
        printf '300:\tfrom all to 198.51.0.%d lookup main\n' "$((i + 1))"
        printf '301:\tfrom all to 198.51.0.%d blackhole\n' "$((i + 1))"
    done
    printf '500:\tfrom all fwmark 0x51800/0xfff00 lookup main\n'
    printf '5000:\tfrom all lookup main\n'
    printf '600:\tfrom all not fwmark 0x51800/0xfff00 lookup 51801\n'
} >>"${mock_state}/rules_4"

{
    printf '200:\tfrom all lookup main suppress_prefixlength 0\n'
    for ((i = 0; i < 10; i++)); do
        printf '300:\tfrom all to 2001:db8::%x lookup main\n' "$((i + 1))"
        printf '301:\tfrom all to 2001:db8::%x blackhole\n' "$((i + 1))"
    done
    printf '501:\tfrom all fwmark 0x51800/0xfff00 lookup main\n'
    printf '600:\tfrom all not fwmark 0x51800/0xfff00 lookup 51801\n'
} >>"${mock_state}/rules_6"

_clear_gcm_rules
_assert_eq 4 "$(_count_ip_calls)" "200 excludes spawns exactly 4 ip"
_assert_eq 2 "$(grep -c -- '-force -batch -' "${call_log}" || true)" \
    "200 excludes uses -force -batch - for both families"

expected_v4=$'0:\tfrom all lookup local\n'
expected_v4+=$'32766:\tfrom all lookup main\n'
expected_v4+=$'32767:\tfrom all lookup default\n'
expected_v4+=$'5:\tfrom all lookup main\n'
expected_v4+=$'150:\tfrom all lookup main\n'
expected_v4+=$'5000:\tfrom all lookup main'
_assert_eq "${expected_v4}" "$(<"${mock_state}/rules_4")" \
    "v4 keeps system and non-matching prefix rules only"

expected_v6=$'0:\tfrom all lookup local\n'
expected_v6+=$'32766:\tfrom all lookup main\n'
expected_v6+=$'32767:\tfrom all lookup default'
_assert_eq "${expected_v6}" "$(<"${mock_state}/rules_6")" \
    "v6 keeps system rules only"

# === Test 4: Single-family match skips -batch for empty family ===
_reset_mock
_seed_system_rules
{
    printf '50:\tfrom all to 10.255.255.0/24 lookup 51801\n'
    printf '100:\tfrom all to 198.19.240.0/24 lookup 51802\n'
    printf '101:\tfrom all to 198.19.240.0/24 blackhole\n'
    printf '600:\tfrom all not fwmark 0x51800/0xfff00 lookup 51801\n'
} >>"${mock_state}/rules_4"

_del_rules_for_prefs 100 101
_assert_eq 3 "$(_count_ip_calls)" "v4-only match spawns 3 ip"
_assert_eq 1 "$(grep -c -- '^ip -4 -force -batch -$' "${call_log}" || true)" \
    "v4-only match batches v4"
_assert_eq 0 "$(grep -c -- '^ip -6 -force -batch -$' "${call_log}" || true)" \
    "v4-only match skips v6 batch"
_assert_eq 0 "$(grep -cE '^(100|101):' "${mock_state}/rules_4" || true)" \
    "v4 prefs 100 and 101 removed"
_assert_eq 2 "$(grep -cE '^(50|600):' "${mock_state}/rules_4" || true)" \
    "v4 prefs 50 and 600 preserved"

# === Test 5: Disabled IPv6 kernel succeeds silently and cleans IPv4 ===
_reset_mock
_seed_system_rules
: >"${mock_state}/disable_v6"
{
    printf '50:\tfrom all to 10.255.255.0/24 lookup 51801\n'
    printf '200:\tfrom all lookup main suppress_prefixlength 0\n'
    printf '600:\tfrom all not fwmark 0x51800/0xfff00 lookup 51801\n'
} >>"${mock_state}/rules_4"

err_file="${tmp_dir}/v6_disabled.stderr"
rules_suspend_catchall 2>"${err_file}"
_assert_eq "" "$(<"${err_file}")" "disabled IPv6 suppresses stderr"
_assert_eq 3 "$(_count_ip_calls)" "disabled IPv6 spawns 3 ip"
_assert_eq 0 "$(grep -cE '^(50|600):' "${mock_state}/rules_4" || true)" \
    "disabled IPv6 still deletes v4 prefs 50 and 600"
_assert_eq 1 "$(grep -cE '^200:' "${mock_state}/rules_4" || true)" \
    "disabled IPv6 preserves v4 pref 200"

# === Test 6: Concurrent rule removal tolerated via -force -batch - ===
_reset_mock
_seed_system_rules
{
    printf '50:\tfrom all to 10.255.255.0/24 lookup 51801\n'
    printf '600:\tfrom all not fwmark 0x51800/0xfff00 lookup 51801\n'
} >>"${mock_state}/rules_4"
printf '50\n' >"${mock_state}/drop_on_list"

_del_rules_for_prefs 50 600
_assert_eq 3 "$(_count_ip_calls)" "concurrent drop spawns 3 ip"
_assert_eq 0 "$(grep -cE '^(50|600):' "${mock_state}/rules_4" || true)" \
    "concurrent drop still deletes remaining pref 600"

printf 'PASS: batched policy rule deletion tests verified.\n'
