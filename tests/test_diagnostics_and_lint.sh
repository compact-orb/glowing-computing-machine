#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools make python3

test_init_sandbox

# === Test 5: Diagnostics (mode wording, handshake wrapper, strict lint) ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/reconciler.sh
    source "${REPO_ROOT}/lib/reconciler.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    err_f="${tmp_dir}/err.txt"

    # 5a) ws_provision_fetch_tunnel forwards optional login_cmd key.
    fwd_log="${tmp_dir}/fwd.log"
    ws_prefetch_tunnel_api() {
        printf 'prefetch|%s\n' "${10:-}" >>"${fwd_log}"
        create_directory "$2"
        printf '{"init":1}\n' >"$5"
    }
    ws_select_node() {
        printf 'select|%s\n' "${8:-}" >>"${fwd_log}"
        printf '{}\n' >"$6"
    }
    export WS_PROTOCOL="wireguard"
    # shellcheck disable=SC2034
    declare -A fwd_req=(
        [session_hash]="sess"
        [pub_key]="pub"
        [device_id]="dev1"
        [location]="US"
        [require_p2p]="1"
        [ws_port]="443"
        [state_dir]="${tmp_dir}/st"
        [tmp_dir]="${tmp_dir}"
        [node_out]="${tmp_dir}/n.json"
        [init_out]="${tmp_dir}/i.json"
        [inv_dir]="${tmp_dir}/inv"
        [reuse_inv]="0"
        [login_cmd]="gcm app login demo"
    )
    ws_provision_fetch_tunnel fwd_req
    _assert_eq "1" "$(grep -c '^prefetch|gcm app login demo$' "${fwd_log}")" \
        "ws_provision_fetch_tunnel forwards login_cmd to prefetch"
    _assert_eq "1" "$(grep -c '^select|gcm app login demo$' "${fwd_log}")" \
        "ws_provision_fetch_tunnel forwards login_cmd to select_node"

    # 5b) reconcile_inet_only_impl reports actual gcm_runtime_mode.
    cfg_dir="${tmp_dir}/cfg"
    create_directory "${cfg_dir}"
    export GCM_CONFIG_DIR="${cfg_dir}"
    export GCM_STATE_DIR="${tmp_dir}/st"

    printf 'WS_INET_ENABLED=0\nWS_P2P_ENABLED=0\nP2P_DIRECT_WAN=1\n' \
        >"${cfg_dir}/config.env"
    if (reconcile_inet_only_impl) 2>"${err_f}"; then
        printf 'FAIL: expected reconcile_inet_only_impl to fail\n' >&2
        exit 1
    fi
    err_txt="$(<"${err_f}")"
    if [[ "${err_txt}" != *"direct_wan"* ||
        "${err_txt}" == *"P2P-only mode"* ]]; then
        printf 'FAIL [direct_wan mode]: %s\n' "${err_txt}" >&2
        exit 1
    fi

    printf 'WS_INET_ENABLED=0\nWS_P2P_ENABLED=1\n' >"${cfg_dir}/config.env"
    if (reconcile_inet_only_impl) 2>"${err_f}"; then
        printf 'FAIL: expected reconcile_inet_only_impl to fail\n' >&2
        exit 1
    fi
    err_txt="$(<"${err_f}")"
    if [[ "${err_txt}" != *"ws_p2p_only"* ]]; then
        printf 'FAIL [ws_p2p_only mode]: %s\n' "${err_txt}" >&2
        exit 1
    fi

    # 5c) wg_wait_handshake_or_die includes wait duration, context, and hints.
    wg_wait_handshake() { return 1; }
    if (wg_wait_handshake_or_die "ws-p2p" 12 "ns_p2p" "peer" "wireguard" \
        "ws-p2p handshake") 2>"${err_f}"; then
        printf 'FAIL: expected wg_wait_handshake_or_die to fail\n' >&2
        exit 1
    fi
    err_txt="$(<"${err_f}")"
    if [[ "${err_txt}" != *"12s"* ||
        "${err_txt}" != *"ws-p2p handshake"* ||
        "${err_txt}" != *"HANDSHAKE_WAIT_SEC"* ]]; then
        printf 'FAIL [ws-p2p timeout]: %s\n' "${err_txt}" >&2
        exit 1
    fi

    # 5d) tests/lint.sh --require-tools prints ERROR without SKIP prefix.
    mini_bin="${tmp_dir}/mini_bin"
    create_directory "${mini_bin}"
    for cmd in bash env find realpath sort; do
        cmd_p="$(command -v "${cmd}" 2>/dev/null || true)"
        if [[ -n "${cmd_p}" ]]; then
            ln -s "${cmd_p}" "${mini_bin}/${cmd}"
        fi
    done
    py_exe="$(python3 -c 'import sys; print(sys.executable)')"
    ln -s "${py_exe}" "${mini_bin}/python3"

    rc=0
    out_lint="$(PATH="${mini_bin}" "${REPO_ROOT}/tests/lint.sh" \
        --require-tools 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" "lint --require-tools fails without shellcheck"
    if [[ "${out_lint}" != *"ERROR: shellcheck is not installed"* ||
        "${out_lint}" == *"ERROR: SKIP:"* ]]; then
        printf 'FAIL [lint missing shellcheck]: %s\n' "${out_lint}" >&2
        exit 1
    fi

    cat >"${mini_bin}/shellcheck" <<'SH'
#!/usr/bin/env bash
exit 0
SH
    chmod 0755 "${mini_bin}/shellcheck"
    rc=0
    out_lint="$(PATH="${mini_bin}" "${REPO_ROOT}/tests/lint.sh" \
        --require-tools 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" "lint --require-tools fails without shfmt"
    if [[ "${out_lint}" != *"ERROR: shfmt is not installed"* ||
        "${out_lint}" == *"ERROR: SKIP:"* ]]; then
        printf 'FAIL [lint missing shfmt]: %s\n' "${out_lint}" >&2
        exit 1
    fi

    out_skip="$(PATH="${mini_bin}" "${REPO_ROOT}/tests/lint.sh" 2>&1)"
    if [[ "${out_skip}" != *"SKIP: shfmt is not installed"* ]]; then
        printf 'FAIL [lint non-strict skip]: %s\n' "${out_skip}" >&2
        exit 1
    fi

    # 5e) tests/lint.sh rejects Requisite= conflicts and missing After=.
    lint_repo="${tmp_dir}/lint_repo"
    for d in bin lib systemd tests examples control-server/src \
        control-server/tests; do
        create_directory "${lint_repo}/${d}"
    done
    cp "${REPO_ROOT}/tests/lint.sh" "${lint_repo}/tests/lint.sh"
    chmod 0755 "${lint_repo}/tests/lint.sh"

    _run_unit_lint() {
        local unit_body="$1"
        printf '%s\n' "${unit_body}" >"${lint_repo}/systemd/test.service"
        PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1
    }

    for conflict in BindsTo Requires Wants; do
        rc=0
        out_unit="$(_run_unit_lint "$(
            printf '[Unit]\nAfter=foo.service\n%s=foo.service\n' "${conflict}"
            printf 'Requisite=foo.service\n'
        )")" || rc=$?
        _assert_eq "1" "${rc}" "lint rejects Requisite= with ${conflict}="
        exp="Requisite=foo.service conflicts with ${conflict}=foo.service"
        if [[ "${out_unit}" != *"${exp}"* ]]; then
            printf 'FAIL [lint %s conflict]: %s\n' "${conflict}" \
                "${out_unit}" >&2
            exit 1
        fi
    done

    rc=0
    out_unit="$(_run_unit_lint "$(
        printf '[Unit]\nAfter=sleep.target\nRequisite=foo.service\n'
    )")" || rc=$?
    _assert_eq "1" "${rc}" "lint rejects Requisite= missing After="
    exp="Requisite=foo.service requires After=foo.service"
    if [[ "${out_unit}" != *"${exp}"* ]]; then
        printf 'FAIL [lint missing After]: %s\n' "${out_unit}" >&2
        exit 1
    fi

    # Multi-token After=, repeated lines, and empty-assignment resets pass.
    out_unit="$(_run_unit_lint "$(
        printf '[Unit]\nAfter=bar.service\nAfter=foo.service sleep.target\n'
        printf 'BindsTo=foo.service\nBindsTo=\nRequisite=foo.service\n'
    )")"
    if [[ "${out_unit}" != *"lint.sh finished cleanly."* ]]; then
        printf 'FAIL [lint valid Requisite]: %s\n' "${out_unit}" >&2
        exit 1
    fi

    # 5e2) tests/lint.sh rejects fwmark, Robert DNS, and tunnel literals.
    cat >"${lint_repo}/lib/net_exec.sh" <<'SH'
# shellcheck shell=bash
readonly GCM_P2P_NS="ns_p2p"
readonly GCM_IF_INET="ws-inet"
readonly GCM_IF_WSP2P="ws-p2p"
readonly GCM_IF_P2P="wg-p2p"
readonly GCM_FWMARK_DOMAIN="0x51800"
readonly GCM_ROBERT_DNS_DEFAULT="10.255.255.1"
SH
    out_lit="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)"
    if [[ "${out_lit}" != *"lint.sh finished cleanly."* ]]; then
        printf 'FAIL [lint net_exec.sh exempt]: %s\n' "${out_lit}" >&2
        exit 1
    fi

    cat >"${lint_repo}/lib/bad_lit.sh" <<'SH'
# shellcheck shell=bash
# Comment mentioning 0x51800, 10.255.255.1, ws-inet, ws-p2p, wg-p2p, ns_p2p.
log_warn "ws-inet and ws-p2p and wg-p2p in ns_p2p prose are allowed"
die "wg-p2p is down; run 'gcm connect'"
printf '%s\n' \
    '  login  Authenticate Windscribe account for ws-p2p' \
    '  register  Enroll wg-p2p key'
jq -r '"ws-inet: " + (.ws_inet.up | tostring)' <<<'{}'
x="ok"
SH
    out_lit="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)"
    if [[ "${out_lit}" != *"lint.sh finished cleanly."* ]]; then
        printf 'FAIL [lint exempt contexts]: %s\n' "${out_lit}" >&2
        exit 1
    fi

    _assert_lint_rejects() {
        local rel_f="$1" bad_line="$2" exp_msg="$3"
        rm -f "${lint_repo}/lib/bad_lit.sh" "${lint_repo}/bin/gcm"
        printf '# shellcheck shell=bash\n%s\n' "${bad_line}" \
            >"${lint_repo}/${rel_f}"
        local l_rc=0 l_out=""
        l_out="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" ||
            l_rc=$?
        _assert_eq "1" "${l_rc}" "lint rejects ${rel_f}: ${bad_line}"
        if [[ "${l_out}" != *"${exp_msg}"* ]]; then
            printf 'FAIL [lint %s]: %s\n' "${bad_line}" "${l_out}" >&2
            exit 1
        fi
    }

    msg_tun="hardcoded tunnel interface/netns literal"
    msg_fb="redundant tunnel constant fallback"
    _assert_lint_rejects lib/bad_lit.sh 'mark="0x51801"' \
        "hardcoded fwmark literal"
    _assert_lint_rejects lib/bad_lit.sh 'mask="0xfff00"' \
        "hardcoded fwmark literal"
    _assert_lint_rejects lib/bad_lit.sh 'dns="10.255.255.1"' \
        "hardcoded Robert DNS literal"
    _assert_lint_rejects lib/bad_lit.sh 'sub="10.255.255.0/24"' \
        "hardcoded Robert DNS literal"
    _assert_lint_rejects lib/bad_lit.sh '((x == 0x0AFFFF00))' \
        "hardcoded Robert DNS literal"
    _assert_lint_rejects bin/gcm 'mark="0x51810"' \
        "hardcoded fwmark literal"
    _assert_lint_rejects bin/gcm 'dns="10.255.255.1"' \
        "hardcoded Robert DNS literal"
    _assert_lint_rejects lib/bad_lit.sh \
        '_nft_rule t out "oifname \"ws-inet\" accept"' "${msg_tun}"
    _assert_lint_rejects lib/bad_lit.sh \
        "_nft_rule t fwd 'iifname { \"ws-inet\", \"wg-p2p\" } drop'" \
        "${msg_tun}"
    _assert_lint_rejects lib/bad_lit.sh \
        'run_ip -4 route replace default dev ws-inet' "${msg_tun}"
    _assert_lint_rejects lib/bad_lit.sh \
        'run_wg set wg-p2p listen-port 1234' "${msg_tun}"
    _assert_lint_rejects lib/bad_lit.sh \
        'nsenter --net=/run/netns/ns_p2p -- ip link' "${msg_tun}"
    _assert_lint_rejects lib/bad_lit.sh \
        '[[ "${iface}" == "wg-p2p" ]]' "${msg_tun}"
    _assert_lint_rejects lib/bad_lit.sh \
        'case "${ifn}" in ws-inet | ws-p2p) ;; esac' "${msg_tun}"
    _assert_lint_rejects lib/bad_lit.sh \
        '_doctor_check_awg_kind "ws-p2p" "amneziawg" "true" "wg"' "${msg_tun}"
    _assert_lint_rejects lib/bad_lit.sh \
        'x="${GCM_IF_P2P:-wg-p2p}"' "${msg_fb}"
    _assert_lint_rejects lib/bad_lit.sh \
        'die "${GCM_IF_INET:-ws-inet} is down"' "${msg_fb}"
    _assert_lint_rejects bin/gcm 'ip link show dev ws-inet' "${msg_tun}"
    rm -f "${lint_repo}/lib/bad_lit.sh" "${lint_repo}/bin/gcm"

    # 5e3) tests/lint.sh checks control-server/tests/*.{hpp,cpp} newlines & len.
    printf '#pragma once' >"${lint_repo}/control-server/tests/bad_nl.hpp"
    rc=0
    out_cpp="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "lint rejects missing trailing newline in tests/*.hpp"
    if [[ "${out_cpp}" != *"must end with a single trailing newline"* ]]; then
        printf 'FAIL [lint tests/*.hpp missing nl]: %s\n' "${out_cpp}" >&2
        exit 1
    fi

    printf '#pragma once\n\n' >"${lint_repo}/control-server/tests/bad_nl.hpp"
    rc=0
    out_cpp="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "lint rejects extra trailing newline in tests/*.hpp"
    if [[ "${out_cpp}" != *"must end with a single trailing newline"* ]]; then
        printf 'FAIL [lint tests/*.hpp extra nl]: %s\n' "${out_cpp}" >&2
        exit 1
    fi
    rm -f "${lint_repo}/control-server/tests/bad_nl.hpp"

    long_cpp="// $(printf '%78s' '' | tr ' ' 'x')"
    for rel_f in control-server/tests/bad_len.hpp \
        control-server/tests/bad_len.cpp; do
        printf '%s\n' "${long_cpp}" >"${lint_repo}/${rel_f}"
        rc=0
        out_cpp="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" ||
            rc=$?
        _assert_eq "1" "${rc}" "lint rejects >80-col line in ${rel_f}"
        if [[ "${out_cpp}" != *"line length 81 > 80"* ]]; then
            printf 'FAIL [lint %s len]: %s\n' "${rel_f}" "${out_cpp}" >&2
            exit 1
        fi
        rm -f "${lint_repo}/${rel_f}"
    done

    printf '#pragma once\n' >"${lint_repo}/control-server/tests/good.hpp"
    printf 'int ok = 1;\n' >"${lint_repo}/control-server/tests/good.cpp"
    out_cpp="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)"
    if [[ "${out_cpp}" != *"lint.sh finished cleanly."* ]]; then
        printf 'FAIL [lint valid C++ test files]: %s\n' "${out_cpp}" >&2
        exit 1
    fi
    rm -f "${lint_repo}/control-server/tests/good.hpp" \
        "${lint_repo}/control-server/tests/good.cpp"

    # 5e4) tests/lint.sh enforces file-local visibility for private helpers.
    cat >"${lint_repo}/lib/priv_mod.sh" <<'SH'
# shellcheck shell=bash
_priv_helper() {
    printf 'ok\n'
}
pub_caller() {
    _priv_helper
}
SH
    cat >"${lint_repo}/lib/ok_caller.sh" <<'SH'
# shellcheck shell=bash
# Comment mentioning _priv_helper is ignored.
ok_fn() {
    local _GCM_PRIV_VAR="1"
    printf '%s\n' "${_GCM_PRIV_VAR}"
    cat <<'EOF'
_priv_helper inside heredoc is ignored
EOF
    pub_caller # inline comment _priv_helper is ignored
}
SH
    out_priv="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)"
    if [[ "${out_priv}" != *"lint.sh finished cleanly."* ]]; then
        printf 'FAIL [lint valid private visibility]: %s\n' \
            "${out_priv}" >&2
        exit 1
    fi

    msg_priv="cross-module call to private function '_priv_helper'"
    _assert_lint_rejects lib/bad_lit.sh '_priv_helper' "${msg_priv}"
    _assert_lint_rejects lib/bad_lit.sh \
        'declare -F _priv_helper >/dev/null' "${msg_priv}"
    _assert_lint_rejects bin/gcm '_priv_helper' "${msg_priv}"
    rm -f "${lint_repo}/lib/priv_mod.sh" "${lint_repo}/lib/ok_caller.sh" \
        "${lint_repo}/lib/bad_lit.sh" "${lint_repo}/bin/gcm"

    # 5e5) tests/lint.sh lints tests/helpers/*.sh and rejects multiline or
    # variable-stored bash -c test blocks unless explicitly opted out.
    create_directory "${lint_repo}/tests/helpers"
    printf '#!/usr/bin/env bash\nprintf "%%s\\n" "ok"\n' \
        >"${lint_repo}/tests/helpers/ok_helper.sh"
    cat >"${lint_repo}/tests/test_bash_c_ok.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
bash -c 'true | true'
bash -c "echo hi"
# gcm-lint: allow-bash-c
bash -c '
    echo allowed
'
var_ok="echo ok"
bash -c "${var_ok}" # gcm-lint: allow-bash-c
SH
    out_bc="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)"
    if [[ "${out_bc}" != *"lint.sh finished cleanly."* ]]; then
        printf 'FAIL [lint valid bash -c and helpers]: %s\n' "${out_bc}" >&2
        exit 1
    fi

    _assert_lint_rejects tests/test_bash_c_bad.sh \
        "bash -euo pipefail -c '"$'\n'"    echo hidden"$'\n'"'" \
        "multiline bash -c script"
    _assert_lint_rejects tests/test_bash_c_bad.sh \
        'bash -euo pipefail -c "'$'\n''    echo hidden'$'\n''"' \
        "multiline bash -c script"
    _assert_lint_rejects tests/test_bash_c_bad.sh \
        'script="echo hidden"'$'\n''bash -c "${script}"' \
        "variable-stored bash -c script"
    _assert_lint_rejects tests/helpers/bad_helper.sh \
        "$(printf 'x="%81s"' '' | tr ' ' 'a')" \
        "line length 85 > 80"
    rm -rf "${lint_repo}/tests/helpers" \
        "${lint_repo}/tests/test_bash_c_ok.sh" \
        "${lint_repo}/tests/test_bash_c_bad.sh"

    # 5e6) Regression coverage for all 12 first-pass lint checks & edge cases.
    # Valid edge cases: long-line exemption, -- flag stopper, quoted flags,
    # heredoc containing unsorted flags, uppercase 0X in comments.
    cat >"${lint_repo}/lib/edge_ok.sh" <<'SH'
# shellcheck shell=bash
# Uppercase 0X51800 and 0X0AFFFF00 in comments are ignored.
long_ok="123456789012345678901234567890123456789012345678901234567890" # gcm-lint: long-line
curl --alpha --beta -- --zeta --gamma
printf '%s\n' "--zeta --alpha" '--zeta --alpha'
cat <<'EOF'
curl --zeta --alpha
EOF
SH
    out_edge="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)"
    if [[ "${out_edge}" != *"lint.sh finished cleanly."* ]]; then
        printf 'FAIL [lint valid edge cases]: %s\n' "${out_edge}" >&2
        exit 1
    fi
    rm -f "${lint_repo}/lib/edge_ok.sh"

    # Trailing newline (missing and extra) in shell files.
    printf '# shellcheck shell=bash\nx=1' >"${lint_repo}/lib/bad_lit.sh"
    rc=0
    out_nl="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" "lint rejects missing trailing newline in lib/*.sh"
    _assert_contains "${out_nl}" "must end with a single trailing newline" \
        "lint reports missing trailing newline in lib/*.sh"

    printf '# shellcheck shell=bash\nx=1\n\n' >"${lint_repo}/lib/bad_lit.sh"
    rc=0
    out_nl="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" "lint rejects extra trailing newline in lib/*.sh"
    _assert_contains "${out_nl}" "must end with a single trailing newline" \
        "lint reports extra trailing newline in lib/*.sh"
    rm -f "${lint_repo}/lib/bad_lit.sh"

    # Tab character, /run/gcm/*.lock fallback, uppercase 0X fwmark/DNS,
    # unsorted GNU long flags (including path-prefixed command), and
    # unquoted variable-stored bash -c script.
    _assert_lint_rejects lib/bad_lit.sh $'\tx=1' "tab character found"
    _assert_lint_rejects lib/bad_lit.sh 'lk="/run/gcm/state.lock"' \
        "hardcoded /run/gcm/*.lock fallback"
    _assert_lint_rejects lib/bad_lit.sh 'mark="0X51801"' \
        "hardcoded fwmark literal"
    _assert_lint_rejects lib/bad_lit.sh '((x == 0X0AFFFF00))' \
        "hardcoded Robert DNS literal"
    _assert_lint_rejects lib/bad_lit.sh '/usr/bin/curl --zeta --alpha' \
        "unsorted GNU flags for 'curl'"
    _assert_lint_rejects tests/test_bash_c_var.sh \
        'script="echo hi"'$'\n''bash -c $script' \
        "variable-stored bash -c script"
    rm -f "${lint_repo}/lib/bad_lit.sh" "${lint_repo}/tests/test_bash_c_var.sh"

    # 5f) Makefile SHELL_TESTS auto-discovery covers executable tests/*.sh.
    _check_shell_test_discovery() {
        local check_root="$1"
        python3 - "${check_root}" <<'PY'
import os
import pathlib
import subprocess
import sys

repo_root = pathlib.Path(sys.argv[1])
tests_dir = repo_root / "tests"
excluded_exec = {"./tests/lint.sh", "./tests/test_client_e2e_netns.sh"}

env = {
    k: v
    for k, v in os.environ.items()
    if k not in {"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "SHELL_TESTS"}
}
res = subprocess.run(
    [
        "make",
        "--no-print-directory",
        "-C",
        str(repo_root),
        "-f",
        "Makefile",
        "-f",
        "-",
        "__print_shell_tests",
    ],
    input="__print_shell_tests:\n\t@printf '%s\\n' $(SHELL_TESTS)\n",
    text=True,
    capture_output=True,
    check=True,
    env=env,
)
mk_tests = res.stdout.split()

assert mk_tests, "Makefile SHELL_TESTS not found or empty"
assert len(mk_tests) == len(set(mk_tests)), (
    f"Duplicate entries in Makefile SHELL_TESTS: {mk_tests}"
)

non_exec = [
    entry
    for entry in mk_tests
    if not (
        (repo_root / entry).is_file()
        and os.access(repo_root / entry, os.X_OK)
    )
]
assert not non_exec, (
    f"Non-executable or missing entries in Makefile SHELL_TESTS: {non_exec}"
)

disk_tests = sorted(
    f"./tests/{p.name}"
    for p in tests_dir.glob("*.sh")
    if p.is_file()
    and os.access(p, os.X_OK)
    and f"./tests/{p.name}" not in excluded_exec
)

mk_set = set(mk_tests)
disk_set = set(disk_tests)
missing_in_makefile = sorted(disk_set - mk_set)
unexpected_in_makefile = sorted(mk_set - disk_set)
assert not missing_in_makefile and not unexpected_in_makefile, (
    "Makefile SHELL_TESTS vs tests/*.sh disk drift: "
    f"missing_in_makefile={missing_in_makefile}, "
    f"unexpected_in_makefile={unexpected_in_makefile}"
)
PY
    }

    _check_shell_test_discovery "${REPO_ROOT}"

    mk_repo="${tmp_dir}/mk_repo"
    create_directory "${mk_repo}/tests"
    cp "${REPO_ROOT}/Makefile" "${mk_repo}/Makefile"
    for f in lint.sh test_client_e2e_netns.sh test_ok.sh unit_ok.sh; do
        printf '#!/usr/bin/env bash\nexit 0\n' >"${mk_repo}/tests/${f}"
        chmod 0755 "${mk_repo}/tests/${f}"
    done
    for f in test_helpers.sh test_stubs.sh delta_test_helpers.sh; do
        printf '# helper\n' >"${mk_repo}/tests/${f}"
        chmod 0644 "${mk_repo}/tests/${f}"
    done
    _check_shell_test_discovery "${mk_repo}"

    printf '#!/usr/bin/env bash\nexit 0\n' \
        >"${mk_repo}/tests/unmatched_script.sh"
    chmod 0755 "${mk_repo}/tests/unmatched_script.sh"
    rc=0
    out_mk="$(_check_shell_test_discovery "${mk_repo}" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "discovery check rejects unmatched executable script"
    if [[ "${out_mk}" != *"unmatched_script.sh"* ]]; then
        printf 'FAIL [unmatched script]: %s\n' "${out_mk}" >&2
        exit 1
    fi
    rm -f "${mk_repo}/tests/unmatched_script.sh"

    printf '# helper\n' >"${mk_repo}/tests/test_unexcluded_helper.sh"
    chmod 0644 "${mk_repo}/tests/test_unexcluded_helper.sh"
    rc=0
    out_mk="$(_check_shell_test_discovery "${mk_repo}" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "discovery check rejects non-executable helper in SHELL_TESTS"
    if [[ "${out_mk}" != *"test_unexcluded_helper.sh"* ]]; then
        printf 'FAIL [non-exec helper]: %s\n' "${out_mk}" >&2
        exit 1
    fi

    # 5g) control-server/Makefile RUNTIME_SRCS auto-discovery covers src/*.cpp.
    _check_runtime_srcs_discovery() {
        local check_root="$1"
        python3 - "${check_root}" <<'PY'
import os
import pathlib
import subprocess
import sys

repo_root = pathlib.Path(sys.argv[1])
cs_dir = repo_root / "control-server"
src_dir = cs_dir / "src"

env = {
    k: v
    for k, v in os.environ.items()
    if k not in {"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "RUNTIME_SRCS"}
}
res = subprocess.run(
    [
        "make",
        "--no-print-directory",
        "-C",
        str(cs_dir),
        "-f",
        "Makefile",
        "-f",
        "-",
        "__print_runtime_srcs",
    ],
    input="__print_runtime_srcs:\n\t@printf '%s\\n' $(RUNTIME_SRCS)\n",
    text=True,
    capture_output=True,
    check=True,
    env=env,
)
mk_srcs = res.stdout.split()

assert mk_srcs, "control-server/Makefile RUNTIME_SRCS not found or empty"
assert len(mk_srcs) == len(set(mk_srcs)), (
    f"Duplicate entries in RUNTIME_SRCS: {mk_srcs}"
)
assert "src/main.cpp" not in mk_srcs, (
    f"src/main.cpp must be excluded from RUNTIME_SRCS: {mk_srcs}"
)

missing_files = [
    entry for entry in mk_srcs if not (cs_dir / entry).is_file()
]
assert not missing_files, (
    f"Missing files in RUNTIME_SRCS: {missing_files}"
)

disk_srcs = sorted(
    f"src/{p.name}"
    for p in src_dir.glob("*.cpp")
    if p.is_file() and p.name != "main.cpp"
)

mk_set = set(mk_srcs)
disk_set = set(disk_srcs)
missing_in_makefile = sorted(disk_set - mk_set)
unexpected_in_makefile = sorted(mk_set - disk_set)
assert not missing_in_makefile and not unexpected_in_makefile, (
    "control-server/Makefile RUNTIME_SRCS vs src/*.cpp disk drift: "
    f"missing_in_makefile={missing_in_makefile}, "
    f"unexpected_in_makefile={unexpected_in_makefile}"
)
PY
    }

    _check_runtime_srcs_discovery "${REPO_ROOT}"

    cs_mk_repo="${tmp_dir}/cs_mk_repo"
    create_directory "${cs_mk_repo}/control-server/src"
    cp "${REPO_ROOT}/control-server/Makefile" \
        "${cs_mk_repo}/control-server/Makefile"
    for f in main.cpp alpha.cpp beta.cpp alpha.hpp EGM.md; do
        printf '// fixture\n' >"${cs_mk_repo}/control-server/src/${f}"
    done
    _check_runtime_srcs_discovery "${cs_mk_repo}"

    # Negative fixture: stale RUNTIME_SRCS missing a runtime .cpp file.
    sed -e 's|^RUNTIME_SRCS :=.*|RUNTIME_SRCS := src/alpha.cpp|' \
        "${REPO_ROOT}/control-server/Makefile" \
        >"${cs_mk_repo}/control-server/Makefile"
    rc=0
    out_mk="$(_check_runtime_srcs_discovery "${cs_mk_repo}" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "discovery check rejects omitted runtime cpp source"
    if [[ "${out_mk}" != *"src/beta.cpp"* ]]; then
        printf 'FAIL [omitted runtime cpp]: %s\n' "${out_mk}" >&2
        exit 1
    fi

    # Negative fixture: RUNTIME_SRCS accidentally includes src/main.cpp.
    bad_srcs="src/alpha.cpp src/beta.cpp src/main.cpp"
    sed -e "s|^RUNTIME_SRCS :=.*|RUNTIME_SRCS := ${bad_srcs}|" \
        "${REPO_ROOT}/control-server/Makefile" \
        >"${cs_mk_repo}/control-server/Makefile"
    rc=0
    out_mk="$(_check_runtime_srcs_discovery "${cs_mk_repo}" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "discovery check rejects src/main.cpp in RUNTIME_SRCS"
    if [[ "${out_mk}" != *"src/main.cpp"* ]]; then
        printf 'FAIL [main.cpp in RUNTIME_SRCS]: %s\n' "${out_mk}" >&2
        exit 1
    fi

    # 5h) Root Makefile SYSTEMD_UNITS auto-discovery covers systemd units.
    _check_systemd_unit_discovery() {
        local check_root="$1"
        python3 - "${check_root}" <<'PY'
import os
import pathlib
import subprocess
import sys

repo_root = pathlib.Path(sys.argv[1])
systemd_dir = repo_root / "systemd"
non_unit_suffixes = {".conf", ".md", ".sh", ".sysusers"}

env = {
    k: v
    for k, v in os.environ.items()
    if k not in {"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "SYSTEMD_UNITS"}
}
res = subprocess.run(
    [
        "make",
        "--no-print-directory",
        "-C",
        str(repo_root),
        "-f",
        "Makefile",
        "-f",
        "-",
        "__print_systemd_units",
    ],
    input="__print_systemd_units:\n\t@printf '%s\\n' $(SYSTEMD_UNITS)\n",
    text=True,
    capture_output=True,
    check=True,
    env=env,
)
mk_units = res.stdout.split()

assert mk_units, "Makefile SYSTEMD_UNITS not found or empty"
assert len(mk_units) == len(set(mk_units)), (
    f"Duplicate entries in Makefile SYSTEMD_UNITS: {mk_units}"
)

missing_files = [
    entry for entry in mk_units if not (repo_root / entry).is_file()
]
assert not missing_files, (
    f"Missing files in Makefile SYSTEMD_UNITS: {missing_files}"
)

disk_units = sorted(
    f"systemd/{p.name}"
    for p in systemd_dir.iterdir()
    if p.is_file() and p.suffix not in non_unit_suffixes
)

mk_set = set(mk_units)
disk_set = set(disk_units)
missing_in_makefile = sorted(disk_set - mk_set)
unexpected_in_makefile = sorted(mk_set - disk_set)
assert not missing_in_makefile and not unexpected_in_makefile, (
    "Makefile SYSTEMD_UNITS vs systemd/ disk drift: "
    f"missing_in_makefile={missing_in_makefile}, "
    f"unexpected_in_makefile={unexpected_in_makefile}"
)
PY
    }

    _check_systemd_unit_discovery "${REPO_ROOT}"

    unit_mk_repo="${tmp_dir}/unit_mk_repo"
    create_directory "${unit_mk_repo}/systemd"
    cp "${REPO_ROOT}/Makefile" "${unit_mk_repo}/Makefile"
    for f in gcm-ok.service gcm-ok.path gcm-ok.timer \
        90-gcm.conf 90-gcm-dispatcher.sh gcm-control.sysusers EGM.md; do
        printf '# fixture\n' >"${unit_mk_repo}/systemd/${f}"
    done
    _check_systemd_unit_discovery "${unit_mk_repo}"

    # Negative fixture: new systemd unit suffix (.socket) not in SYSTEMD_UNITS.
    printf '[Socket]\n' >"${unit_mk_repo}/systemd/gcm-extra.socket"
    rc=0
    out_mk="$(_check_systemd_unit_discovery "${unit_mk_repo}" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "discovery check rejects unhandled systemd unit suffix"
    if [[ "${out_mk}" != *"gcm-extra.socket"* ]]; then
        printf 'FAIL [unhandled unit suffix]: %s\n' "${out_mk}" >&2
        exit 1
    fi
    rm -f "${unit_mk_repo}/systemd/gcm-extra.socket"

    # Negative fixture: new systemd unit suffix (.target) not in SYSTEMD_UNITS.
    printf '[Unit]\n' >"${unit_mk_repo}/systemd/gcm-extra.target"
    rc=0
    out_mk="$(_check_systemd_unit_discovery "${unit_mk_repo}" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "discovery check rejects unhandled .target unit suffix"
    if [[ "${out_mk}" != *"gcm-extra.target"* ]]; then
        printf 'FAIL [unhandled target suffix]: %s\n' "${out_mk}" >&2
        exit 1
    fi
    rm -f "${unit_mk_repo}/systemd/gcm-extra.target"

    # Negative fixture: stale SYSTEMD_UNITS omitting an existing .service unit.
    python3 - "${REPO_ROOT}/Makefile" "${unit_mk_repo}/Makefile" <<'PY'
import pathlib
import re
import sys

src = pathlib.Path(sys.argv[1]).read_text()
patched = re.sub(
    r"SYSTEMD_UNITS :=.*?(?=\n\n)",
    "SYSTEMD_UNITS := systemd/gcm-ok.path systemd/gcm-ok.timer",
    src,
    count=1,
    flags=re.DOTALL,
)
pathlib.Path(sys.argv[2]).write_text(patched)
PY
    rc=0
    out_mk="$(_check_systemd_unit_discovery "${unit_mk_repo}" 2>&1)" || rc=$?
    _assert_eq "1" "${rc}" \
        "discovery check rejects omitted systemd unit in SYSTEMD_UNITS"
    if [[ "${out_mk}" != *"gcm-ok.service"* ]]; then
        printf 'FAIL [omitted systemd unit]: %s\n' "${out_mk}" >&2
        exit 1
    fi
)

printf 'PASS: diagnostics and lint strict-mode tests verified.\n'
