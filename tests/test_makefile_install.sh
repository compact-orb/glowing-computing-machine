#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

tmp_dir=""
test_init_sandbox

MAKE_BIN="$(command -v make)"

_assert_mode() {
    local path="$1" expected="$2" label="$3"
    local actual=""
    if [[ ! -e "${path}" ]]; then
        printf 'FAIL [%s]: missing path %s\n' "${label}" "${path}" >&2
        exit 1
    fi
    actual="$(stat -c '%a' "${path}")"
    _assert_eq "${expected}" "${actual}" "${label} mode"
}

_assert_missing() {
    local path="$1" label="$2"
    if [[ -e "${path}" ]]; then
        printf 'FAIL [%s]: expected path to be absent: %s\n' \
            "${label}" "${path}" >&2
        exit 1
    fi
}

# Build an isolated staging repo so make install never mutates REPO_ROOT.
stage_repo="${tmp_dir}/stage repo"
create_directory "${stage_repo}/control-server" "${stage_repo}/android"
ln -s "${REPO_ROOT}/Makefile" "${stage_repo}/Makefile"
ln -s "${REPO_ROOT}/bin" "${stage_repo}/bin"
ln -s "${REPO_ROOT}/lib" "${stage_repo}/lib"
ln -s "${REPO_ROOT}/systemd" "${stage_repo}/systemd"
ln -s "${REPO_ROOT}/examples" "${stage_repo}/examples"
printf 'all:\n\t@:\ntest:\n\t@:\n' >"${stage_repo}/control-server/Makefile"
printf 'test-helper:\n\t@:\n' >"${stage_repo}/android/Makefile"
cat >"${stage_repo}/control-server/gcm-control" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 0755 "${stage_repo}/control-server/gcm-control"

destdir="${tmp_dir}/dest dir with spaces"
prefix="/opt/gcm prefix"
bindir="${prefix}/bin"
libdir="${prefix}/lib/gcm"
unitdir="${prefix}/lib/systemd/system"
sysconfdir="/etc/gcm conf"
sysctl_confdir="${sysconfdir}/sysctl.d"
nm_confdir="${sysconfdir}/NetworkManager/conf.d"
nm_dispatcherdir="/usr/lib/NetworkManager/dispatcher.d"
sysusersdir="/usr/lib/sysusers.d"
localstatedir="/var/gcm state"
control_group="gcm-test-group"

_make_staged() {
    "${MAKE_BIN}" -C "${stage_repo}" \
        "DESTDIR=${destdir}" \
        "PREFIX=${prefix}" \
        "SYSCONFDIR=${sysconfdir}" \
        "LOCALSTATEDIR=${localstatedir}" \
        "CONTROL_GROUP=${control_group}" \
        "$@"
}

# === Test 1: Staged install with spaces in DESTDIR and PREFIX ===
_make_staged install >/dev/null

_assert_mode "${destdir}${bindir}" "755" "bindir"
_assert_mode "${destdir}${libdir}" "755" "libdir"
_assert_mode "${destdir}${unitdir}" "755" "unitdir"
_assert_mode "${destdir}${sysconfdir}/gcm" "750" "gcm sysconfdir"
_assert_mode "${destdir}${sysconfdir}/gcm/apps.d" "750" "apps.d"
_assert_mode "${destdir}${sysconfdir}/gcm/p2p" "750" "p2p dir"
_assert_mode "${destdir}${sysconfdir}/gcm-control" "750" "gcm-control dir"
_assert_mode "${destdir}${localstatedir}/lib/gcm" "700" "localstatedir"

_assert_mode "${destdir}${bindir}/gcm" "755" "gcm binary"
_assert_mode "${destdir}${bindir}/gcm-control" "755" "gcm-control binary"
for common_mod in lib_dir.sh common_core.sh validate.sh cli.sh \
    curl_helpers.sh fp_cache.sh wg_keys.sh common.sh net_exec.sh; do
    _assert_mode "${destdir}${libdir}/${common_mod}" "644" \
        "lib/${common_mod}"
done
for ws_mod in ws_http.sh ws_cidr.sh ws_inventory.sh ws_awg.sh ws_auth.sh \
    windscribe_api.sh; do
    _assert_mode "${destdir}${libdir}/${ws_mod}" "644" "lib/${ws_mod}"
done
for app_mod in apps_state.sh apps_nft.sh apps_lifecycle.sh apps_ops.sh \
    apps_pf.sh; do
    _assert_mode "${destdir}${libdir}/${app_mod}" "644" "lib/${app_mod}"
done
for p2p_mod in p2p_proto.sh p2p_sync.sh p2p_api.sh p2p_endpoint.sh \
    p2p_lifecycle.sh p2p_control.sh; do
    _assert_mode "${destdir}${libdir}/${p2p_mod}" "644" "lib/${p2p_mod}"
done
_assert_missing "${destdir}${libdir}/test_helpers.sh" \
    "test_helpers.sh not installed into LIBDIR"
_assert_missing "${destdir}${libdir}/test_stubs.sh" \
    "test_stubs.sh not installed into LIBDIR"
_assert_mode "${destdir}${sysctl_confdir}/90-gcm.conf" "644" "sysctl conf"
_assert_mode \
    "${destdir}${nm_confdir}/90-glowing-computing-machine.conf" \
    "644" "nm conf"
_assert_mode "${destdir}${nm_dispatcherdir}/90-gcm" "755" "nm dispatcher"
_assert_mode "${destdir}${sysusersdir}/gcm-control.conf" "644" "sysusers"
_assert_mode \
    "${destdir}${unitdir}/systemd-resolved.service.d/90-gcm-resolved.conf" \
    "644" "resolved drop-in"
_assert_mode "${destdir}${sysconfdir}/gcm/config.env" "640" "config.env"
_assert_mode "${destdir}${sysconfdir}/gcm/excludes.cidr" "640" "excludes.cidr"

# Verify template substitutions in gcm and all discovered systemd units.
gcm_content="$(<"${destdir}${bindir}/gcm")"
_assert_contains "${gcm_content}" "GCM_LIB_DIR='${libdir}'" \
    "gcm @LIBDIR@ substitution"
_assert_not_contains "${gcm_content}" "@LIBDIR@" "gcm no leftover @LIBDIR@"

mapfile -t units < <(
    find "${REPO_ROOT}/systemd" -maxdepth 1 -type f \
        \( -name '*.service' -o -name '*.path' -o -name '*.timer' \) \
        -printf '%f\n' | LC_ALL=C sort
)
if ((${#units[@]} == 0)); then
    printf 'FAIL [systemd unit discovery]: no units found on disk\n' >&2
    exit 1
fi

installed_units="$(
    find "${destdir}${unitdir}" -maxdepth 1 -type f -printf '%f\n' |
        LC_ALL=C sort
)"
expected_units="$(printf '%s\n' "${units[@]}")"
_assert_eq "${expected_units}" "${installed_units}" \
    "staged install covers every systemd unit on disk"

for u in "${units[@]}"; do
    _assert_mode "${destdir}${unitdir}/${u}" "644" "unit ${u}"
    unit_content="$(<"${destdir}${unitdir}/${u}")"
    _assert_not_contains "${unit_content}" "@BINDIR@" \
        "${u} no leftover @BINDIR@"
    _assert_not_contains "${unit_content}" "@CONTROL_GROUP@" \
        "${u} no leftover @CONTROL_GROUP@"
done

ctl_unit="$(<"${destdir}${unitdir}/gcm-control.service")"
_assert_contains "${ctl_unit}" "ExecStart=${bindir}/gcm-control" \
    "gcm-control.service @BINDIR@ substitution"
_assert_contains "${ctl_unit}" "Group=${control_group}" \
    "gcm-control.service @CONTROL_GROUP@ substitution"

# Verify no temporary files remain in BINDIR or SYSTEMD_UNITDIR.
leftover_tmp="$(
    find "${destdir}${bindir}" "${destdir}${unitdir}" \
        -maxdepth 1 -name '.*.tmp.*'
)"
_assert_eq "" "${leftover_tmp}" "no leftover temp files after install"

# === Test 2: Existing config.env and excludes.cidr are preserved ===
printf 'CUSTOM_SENTINEL=1\n' >"${destdir}${sysconfdir}/gcm/config.env"
printf '198.51.100.0/24\n' >"${destdir}${sysconfdir}/gcm/excludes.cidr"
_make_staged install >/dev/null
_assert_eq "CUSTOM_SENTINEL=1" \
    "$(<"${destdir}${sysconfdir}/gcm/config.env")" \
    "config.env preserved"
_assert_eq "198.51.100.0/24" \
    "$(<"${destdir}${sysconfdir}/gcm/excludes.cidr")" \
    "excludes.cidr preserved"

# === Test 3: Failed chmod cleans up temp file and keeps existing file ===
fail_bin="${tmp_dir}/fail_bin"
create_directory "${fail_bin}"
real_chmod="$(command -v chmod)"
cat >"${fail_bin}/chmod" <<EOF
#!/usr/bin/env bash
for arg in "\$@"; do
    if [[ "\${arg}" == *".gcm.tmp."* ]]; then
        printf 'simulated chmod failure\n' >&2
        exit 1
    fi
done
exec "${real_chmod}" "\$@"
EOF
chmod 0755 "${fail_bin}/chmod"

printf '#!/bin/sh\necho preserved\n' >"${destdir}${bindir}/gcm"
chmod 0755 "${destdir}${bindir}/gcm"

fail_err="${tmp_dir}/fail_chmod.err"
fail_rc=0
PATH="${fail_bin}:${PATH}" _make_staged install \
    >/dev/null 2>"${fail_err}" || fail_rc=$?
if ((fail_rc == 0)); then
    printf 'FAIL [atomic chmod failure]: expected non-zero exit\n' >&2
    exit 1
fi
_assert_contains "$(<"${fail_err}")" "simulated chmod failure" \
    "atomic chmod failure stderr"
_assert_eq "$(printf '#!/bin/sh\necho preserved')" \
    "$(<"${destdir}${bindir}/gcm")" \
    "existing gcm preserved on failed chmod"
leftover_tmp="$(
    find "${destdir}${bindir}" "${destdir}${unitdir}" \
        -maxdepth 1 -name '.*.tmp.*'
)"
_assert_eq "" "${leftover_tmp}" "temp file cleaned up on failed chmod"

# Also verify atomic cleanup when a systemd unit chmod fails.
cat >"${fail_bin}/chmod" <<EOF
#!/usr/bin/env bash
for arg in "\$@"; do
    if [[ "\${arg}" == *".gcm-control.service.tmp."* ]]; then
        printf 'simulated unit chmod failure\n' >&2
        exit 1
    fi
done
exec "${real_chmod}" "\$@"
EOF
chmod 0755 "${fail_bin}/chmod"

printf '[Unit]\nDescription=preserved\n' \
    >"${destdir}${unitdir}/gcm-control.service"
chmod 0644 "${destdir}${unitdir}/gcm-control.service"

unit_fail_err="${tmp_dir}/fail_unit_chmod.err"
unit_fail_rc=0
PATH="${fail_bin}:${PATH}" _make_staged install \
    >/dev/null 2>"${unit_fail_err}" || unit_fail_rc=$?
if ((unit_fail_rc == 0)); then
    printf 'FAIL [atomic unit chmod failure]: expected non-zero exit\n' >&2
    exit 1
fi
_assert_contains "$(<"${unit_fail_err}")" "simulated unit chmod failure" \
    "atomic unit chmod failure stderr"
_assert_eq "$(printf '[Unit]\nDescription=preserved')" \
    "$(<"${destdir}${unitdir}/gcm-control.service")" \
    "existing unit preserved on failed chmod"
leftover_tmp="$(
    find "${destdir}${bindir}" "${destdir}${unitdir}" \
        -maxdepth 1 -name '.*.tmp.*'
)"
_assert_eq "" "${leftover_tmp}" "unit temp file cleaned up on failed chmod"

# Re-install cleanly before testing uninstall.
_make_staged install >/dev/null

# === Test 4: Staged uninstall with spaces in DESTDIR and PREFIX ===
_make_staged uninstall >/dev/null

_assert_missing "${destdir}${bindir}/gcm" "gcm removed"
_assert_missing "${destdir}${bindir}/gcm-control" "gcm-control removed"
_assert_missing "${destdir}${libdir}" "libdir removed"
for u in "${units[@]}"; do
    _assert_missing "${destdir}${unitdir}/${u}" "unit ${u} removed"
done
leftover_units="$(
    find "${destdir}${unitdir}" -maxdepth 1 -type f -printf '%f\n' |
        LC_ALL=C sort
)"
_assert_eq "" "${leftover_units}" "no systemd unit files remain after uninstall"
_assert_missing "${destdir}${sysctl_confdir}/90-gcm.conf" "sysctl removed"
_assert_missing \
    "${destdir}${nm_confdir}/90-glowing-computing-machine.conf" \
    "nm conf removed"
_assert_missing "${destdir}${nm_dispatcherdir}/90-gcm" "dispatcher removed"
_assert_missing "${destdir}${sysusersdir}/gcm-control.conf" "sysusers removed"
_assert_missing \
    "${destdir}${unitdir}/systemd-resolved.service.d/90-gcm-resolved.conf" \
    "resolved drop-in removed"
_assert_eq "CUSTOM_SENTINEL=1" \
    "$(<"${destdir}${sysconfdir}/gcm/config.env")" \
    "config.env kept on uninstall"
_assert_eq "198.51.100.0/24" \
    "$(<"${destdir}${sysconfdir}/gcm/excludes.cidr")" \
    "excludes.cidr kept on uninstall"

# === Test 5: install-reload with missing tools succeeds ===
empty_bin="${tmp_dir}/empty_bin"
create_directory "${empty_bin}"
env "PATH=${empty_bin}" "${MAKE_BIN}" -C "${stage_repo}" \
    "SYSCTL_CONFDIR=${tmp_dir}/sysctl conf" \
    "SYSTEMD_RUNTIME_DIR=${tmp_dir}/no-systemd" \
    install-reload >/dev/null

# === Test 6: install-reload skips inactive systemd, runs active tools ===
mock_bin="${tmp_dir}/mock_bin"
mock_log="${tmp_dir}/reload_calls.log"
create_directory "${mock_bin}"

_write_mock_tool() {
    local name="$1" rc="$2" err_msg="$3"
    cat >"${mock_bin}/${name}" <<EOF
#!/bin/sh
printf '%s %s\n' '${name}' "\$*" >>'${mock_log}'
if [ -n '${err_msg}' ]; then
    printf '%s\n' '${err_msg}' >&2
fi
exit ${rc}
EOF
    chmod 0755 "${mock_bin}/${name}"
}

_write_mock_nmcli() {
    local running_state="$1" reload_rc="$2" reload_err="$3"
    local probe_rc="${4:-0}" probe_err="${5:-}"
    cat >"${mock_bin}/nmcli" <<EOF
#!/bin/sh
printf 'nmcli %s\n' "\$*" >>'${mock_log}'
if [ "\$*" = "-t -f RUNNING general" ]; then
    if [ -n '${running_state}' ]; then
        printf '%s\n' '${running_state}'
    fi
    if [ -n '${probe_err}' ]; then
        printf '%s\n' '${probe_err}' >&2
    fi
    exit ${probe_rc}
fi
if [ -n '${reload_err}' ]; then
    printf '%s\n' '${reload_err}' >&2
fi
exit ${reload_rc}
EOF
    chmod 0755 "${mock_bin}/nmcli"
}

_write_mock_tool systemd-sysusers 0 ""
_write_mock_tool sysctl 0 ""
_write_mock_nmcli running 0 ""
_write_mock_tool systemctl 1 "systemctl should not run without systemd"

reload_sysctl_dir="${tmp_dir}/sysctl dir with spaces"
: >"${mock_log}"
env "PATH=${mock_bin}" "${MAKE_BIN}" -C "${stage_repo}" \
    "SYSCTL_CONFDIR=${reload_sysctl_dir}" \
    "SYSTEMD_RUNTIME_DIR=${tmp_dir}/inactive-systemd" \
    install-reload >/dev/null

calls="$(<"${mock_log}")"
_assert_contains "${calls}" "systemd-sysusers " "sysusers invoked"
_assert_contains "${calls}" \
    "sysctl --load ${reload_sysctl_dir}/90-gcm.conf" \
    "sysctl invoked with quoted path"
_assert_contains "${calls}" "nmcli -t -f RUNNING general" "nmcli probed"
_assert_contains "${calls}" "nmcli general reload" "nmcli invoked"
_assert_not_contains "${calls}" "systemctl" \
    "systemctl skipped when SYSTEMD_RUNTIME_DIR absent"

# === Test 7: install-reload runs systemctl when systemd runtime dir exists ===
active_systemd="${tmp_dir}/active-systemd"
create_directory "${active_systemd}"
_write_mock_tool systemctl 0 ""
: >"${mock_log}"
env "PATH=${mock_bin}" "${MAKE_BIN}" -C "${stage_repo}" \
    "SYSCTL_CONFDIR=${reload_sysctl_dir}" \
    "SYSTEMD_RUNTIME_DIR=${active_systemd}" \
    install-reload >/dev/null
_assert_contains "$(<"${mock_log}")" "systemctl daemon-reload" \
    "systemctl invoked when SYSTEMD_RUNTIME_DIR present"

# === Test 8: install-reload surfaces stderr and fails on tool errors ===
for failing_tool in systemd-sysusers sysctl nmcli systemctl; do
    _write_mock_tool systemd-sysusers 0 ""
    _write_mock_tool sysctl 0 ""
    _write_mock_nmcli running 0 ""
    _write_mock_tool systemctl 0 ""
    if [[ "${failing_tool}" == "nmcli" ]]; then
        _write_mock_nmcli running 1 "boom from nmcli"
    else
        _write_mock_tool "${failing_tool}" 1 "boom from ${failing_tool}"
    fi

    err_file="${tmp_dir}/reload_${failing_tool}.err"
    rc=0
    env "PATH=${mock_bin}" "${MAKE_BIN}" -C "${stage_repo}" \
        "SYSCTL_CONFDIR=${reload_sysctl_dir}" \
        "SYSTEMD_RUNTIME_DIR=${active_systemd}" \
        install-reload >/dev/null 2>"${err_file}" || rc=$?
    if ((rc == 0)); then
        printf 'FAIL [reload %s failure]: expected non-zero exit\n' \
            "${failing_tool}" >&2
        exit 1
    fi
    _assert_contains "$(<"${err_file}")" "boom from ${failing_tool}" \
        "reload ${failing_tool} stderr surfaced"
done

# === Test 9: install-reload skips nmcli reload when NetworkManager inactive ===
_write_mock_tool systemd-sysusers 0 ""
_write_mock_tool sysctl 0 ""
_write_mock_nmcli "not running" 8 "Error: NetworkManager is not running."
_write_mock_tool systemctl 0 ""
: >"${mock_log}"
env "PATH=${mock_bin}" "${MAKE_BIN}" -C "${stage_repo}" \
    "SYSCTL_CONFDIR=${reload_sysctl_dir}" \
    "SYSTEMD_RUNTIME_DIR=${active_systemd}" \
    install-reload >/dev/null
calls="$(<"${mock_log}")"
_assert_contains "${calls}" "nmcli -t -f RUNNING general" \
    "nmcli probed when NetworkManager inactive"
_assert_not_contains "${calls}" "nmcli general reload" \
    "nmcli reload skipped when NetworkManager inactive"
_assert_contains "${calls}" "systemctl daemon-reload" \
    "systemctl daemon-reload runs when NetworkManager inactive"

# Also skip nmcli reload cleanly when the probe itself fails (e.g. no D-Bus).
_write_mock_nmcli "" 8 "Error: NetworkManager is not running." \
    8 "Error: Could not create NMClient object"
: >"${mock_log}"
probe_err_file="${tmp_dir}/reload_nmcli_probe.err"
env "PATH=${mock_bin}" "${MAKE_BIN}" -C "${stage_repo}" \
    "SYSCTL_CONFDIR=${reload_sysctl_dir}" \
    "SYSTEMD_RUNTIME_DIR=${active_systemd}" \
    install-reload >/dev/null 2>"${probe_err_file}"
calls="$(<"${mock_log}")"
_assert_eq "" "$(<"${probe_err_file}")" \
    "nmcli probe stderr suppressed when D-Bus unavailable"
_assert_contains "${calls}" "nmcli -t -f RUNNING general" \
    "nmcli probed when D-Bus unavailable"
_assert_not_contains "${calls}" "nmcli general reload" \
    "nmcli reload skipped when probe fails"
_assert_contains "${calls}" "systemctl daemon-reload" \
    "systemctl daemon-reload runs when probe fails"

# === Test 10: make test handles exit 77 according to REQUIRE_ALL_TESTS ===
test_bin="${tmp_dir}/test_bin"
create_directory "${test_bin}"
cat >"${test_bin}/python3" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 0755 "${test_bin}/python3"

cat >"${stage_repo}/skip_test.sh" <<'EOF'
#!/bin/sh
exit 77
EOF
chmod 0755 "${stage_repo}/skip_test.sh"

cat >"${stage_repo}/fail_test.sh" <<'EOF'
#!/bin/sh
exit 2
EOF
chmod 0755 "${stage_repo}/fail_test.sh"

_make_staged_test() {
    env -u MAKEFLAGS -u REQUIRE_ALL_TESTS "PATH=${test_bin}:${PATH}" \
        "${MAKE_BIN}" -C "${stage_repo}" "$@" test
}

# Default (unset), 0, and empty REQUIRE_ALL_TESTS allow skip (exit 77).
skip_out="${tmp_dir}/skip_default.out"
_make_staged_test "SHELL_TESTS=./skip_test.sh" >"${skip_out}"
_assert_contains "$(<"${skip_out}")" "SKIP (exit 77): ./skip_test.sh" \
    "make test allows exit 77 by default"

skip_zero_out="${tmp_dir}/skip_zero.out"
_make_staged_test "SHELL_TESTS=./skip_test.sh" "REQUIRE_ALL_TESTS=0" \
    >"${skip_zero_out}"
_assert_contains "$(<"${skip_zero_out}")" "SKIP (exit 77): ./skip_test.sh" \
    "make test allows exit 77 when REQUIRE_ALL_TESTS=0"

skip_empty_out="${tmp_dir}/skip_empty.out"
_make_staged_test "SHELL_TESTS=./skip_test.sh" "REQUIRE_ALL_TESTS=" \
    >"${skip_empty_out}"
_assert_contains "$(<"${skip_empty_out}")" "SKIP (exit 77): ./skip_test.sh" \
    "make test allows exit 77 when REQUIRE_ALL_TESTS is empty"

# REQUIRE_ALL_TESTS=1 fails on exit 77 with an error on stderr.
strict_out="${tmp_dir}/skip_strict.out"
strict_err="${tmp_dir}/skip_strict.err"
strict_rc=0
_make_staged_test "SHELL_TESTS=./skip_test.sh" "REQUIRE_ALL_TESTS=1" \
    >"${strict_out}" 2>"${strict_err}" || strict_rc=$?
if ((strict_rc == 0)); then
    printf 'FAIL [REQUIRE_ALL_TESTS=1]: expected non-zero exit\n' >&2
    exit 1
fi
_assert_contains "$(<"${strict_err}")" \
    "ERROR: test skipped (exit 77): ./skip_test.sh" \
    "make test strict skip stderr"
_assert_not_contains "$(<"${strict_out}")" "SKIP (exit 77)" \
    "make test strict skip suppresses SKIP message"

# Non-77 test failures still propagate as failures.
fail_rc=0
_make_staged_test "SHELL_TESTS=./fail_test.sh" >/dev/null 2>&1 || fail_rc=$?
if ((fail_rc == 0)); then
    printf 'FAIL [non-77 failure]: expected non-zero exit\n' >&2
    exit 1
fi

printf 'PASS: Makefile install, reload, uninstall, and test gates verified.\n'
