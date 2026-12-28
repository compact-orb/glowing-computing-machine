#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools cc python3 sh zip

# shellcheck disable=SC2034
tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
# shellcheck disable=SC2034
mock_state="" call_log=""
test_init_sandbox

helper_bin="${tmp_dir}/gcm-android-helper"
cc -std=c11 -O2 -Wall -Wextra -Werror \
    "${REPO_ROOT}/android/src/gcm_android_helper.c" \
    -ldl -o "${helper_bin}"

# === 1. android/pack_module.sh multi-ABI packaging and forbidden checks ===
stage_root="${tmp_dir}/staging"
out_zip="${tmp_dir}/dist/gcm-android-v1.2.3.zip"

for abi in arm64-v8a x86_64; do
    abi_d="${stage_root}/${abi}"
    create_directory "${abi_d}/bin" "${abi_d}/libexec/coreutils" \
        "${abi_d}/etc/ssl/certs"
    printf '#!/bin/sh\necho bash-%s\n' "${abi}" >"${abi_d}/bin/bash"
    cp -f "${helper_bin}" "${abi_d}/bin/gcm-android-helper"
    printf 'abi=%s\n' "${abi}" >"${abi_d}/bin/tool_${abi}"
    chmod 0755 "${abi_d}/bin/bash" "${abi_d}/bin/gcm-android-helper" \
        "${abi_d}/bin/tool_${abi}"
    ln -sf "tool_${abi}" "${abi_d}/bin/tool_alias"
    printf 'stdbuf-%s\n' "${abi}" >"${abi_d}/libexec/coreutils/libstdbuf.so"
    printf 'CERT-%s\n' "${abi}" >"${abi_d}/etc/ssl/certs/ca-certificates.crt"
done

GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${REPO_ROOT}/android/pack_module.sh" \
    --version v1.2.3 --output "${out_zip}" >/dev/null

[[ -s "${out_zip}" ]] || die "pack_module.sh did not produce ${out_zip}"

python3 - "${out_zip}" <<'PY'
import sys
import zipfile

zip_path = sys.argv[1]
with zipfile.ZipFile(zip_path, "r") as zf:
    names = set(zf.namelist())
    prop = zf.read("module.prop").decode("utf-8")
    assert "version=v1.2.3\n" in prop, f"bad version in module.prop: {prop!r}"
    assert "versionCode=10203\n" in prop, f"bad versionCode: {prop!r}"

    gcm_bin = zf.read("bin/gcm").decode("utf-8")
    first_line = gcm_bin.splitlines()[0]
    assert first_line == "#!/data/adb/modules/gcm/bin/bash", (
        f"unexpected bin/gcm shebang: {first_line!r}"
    )
    assert "@LIBDIR@" not in gcm_bin, "bin/gcm still has @LIBDIR@"
    assert "GCM_LIB_DIR='/data/adb/modules/gcm/lib/gcm'" in gcm_bin, (
        "bin/gcm missing substituted GCM_LIB_DIR"
    )

    for req in (
        "lib/gcm/platform.sh",
        "lib/gcm/android_net.sh",
        "lib/gcm/android_fw.sh",
        "lib/gcm/android_dns.sh",
        "lib/gcm/android_supervisor.sh",
        "bin/arm64-v8a/bash",
        "bin/x86_64/bash",
        "libexec/arm64-v8a/coreutils/libstdbuf.so",
        "libexec/x86_64/coreutils/libstdbuf.so",
        "etc/ssl/certs/ca-certificates.crt",
        "customize.sh",
        "post-fs-data.sh",
        "sepolicy.rule",
        "service.sh",
        "action.sh",
        "uninstall.sh",
        "system/bin/gcm",
        "bin/gcm-termux",
        "bin/gcm-termux-install",
        "share/gcm/symlinks.arm64-v8a",
        "share/gcm/symlinks.x86_64",
    ):
        assert req in names, f"missing packaged entry: {req}"

    sepolicy = zf.read("sepolicy.rule").decode("utf-8")
    for ctx in ("su", "magisk"):
        rule = f"allow {ctx} netd_service service_manager find"
        assert rule in sepolicy, f"missing sepolicy rule: {rule}"

    sym_arm = zf.read("share/gcm/symlinks.arm64-v8a").decode("utf-8")
    assert "tool_alias tool_arm64-v8a\n" in sym_arm, (
        f"unexpected symlinks.arm64-v8a: {sym_arm!r}"
    )

    apps_files = [n for n in names if "/apps_" in n]
    assert not apps_files, f"forbidden apps_*.sh packaged: {apps_files}"
PY

for bad_name in wg awg wireguard-go amneziawg-go wireguard.ko \
    gcm-control apps_pf.sh; do
    bad_path="${stage_root}/arm64-v8a/bin/${bad_name}"
    printf 'forbidden\n' >"${bad_path}"
    bad_err="${tmp_dir}/pack_bad.err"
    rc=0
    GCM_ANDROID_STAGING_ROOT="${stage_root}" \
        "${REPO_ROOT}/android/pack_module.sh" \
        --version v1.2.3 --output "${tmp_dir}/bad.zip" \
        >/dev/null 2>"${bad_err}" || rc=$?
    rm -f "${bad_path}" "${tmp_dir}/bad.zip"
    _assert_eq "1" "${rc}" "pack_module rejects forbidden ${bad_name}"
    _assert_contains "$(<"${bad_err}")" "forbidden artifacts" \
        "pack_module error message for ${bad_name}"
done

# Deterministic ZIP: identical SHA-256 across different input file mtimes.
repro_zip_a="${tmp_dir}/dist/repro-a.zip"
repro_zip_b="${tmp_dir}/dist/repro-b.zip"
find "${stage_root}" -exec touch -h -d '@1700000100' {} +
SOURCE_DATE_EPOCH=1700000000 GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${REPO_ROOT}/android/pack_module.sh" \
    --output "${repro_zip_a}" --version v1.2.3 >/dev/null
find "${stage_root}" -exec touch -h -d '@1710000200' {} +
SOURCE_DATE_EPOCH=1700000000 GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${REPO_ROOT}/android/pack_module.sh" \
    --output "${repro_zip_b}" --version v1.2.3 >/dev/null
sha_a="$(sha256sum "${repro_zip_a}" | awk '{print $1}')"
sha_b="$(sha256sum "${repro_zip_b}" | awk '{print $1}')"
_assert_eq "${sha_a}" "${sha_b}" \
    "pack_module produces byte-identical ZIP across different file mtimes"

# === 2. android/module/customize.sh under POSIX sh ===
_extract_zip() {
    local zp="$1" dest="$2"
    create_directory "${dest}"
    python3 - "${zp}" "${dest}" <<'PY'
import os
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "r") as zf:
    for info in zf.infolist():
        zf.extract(info, sys.argv[2])
        mode = info.external_attr >> 16
        if mode:
            os.chmod(os.path.join(sys.argv[2], info.filename), mode & 0o777)
PY
}

_run_customize() {
    local mod_p="$1" arch="$2" api="$3" data_d="$4" tmx_u="$5" out_f="$6"
    # gcm-lint: allow-bash-c
    MODPATH="${mod_p}" ARCH="${arch}" API="${api}" \
        GCM_DATA_DIR="${data_d}" GCM_TERMUX_USR="${tmx_u}" \
        sh -eu -c '
            ui_print() { printf "%s\n" "$*"; }
            abort() { printf "ABORT: %s\n" "$*" >&2; exit 1; }
            set_perm() { chmod "$4" "$1" 2>/dev/null || true; }
            set_perm_recursive() {
                [ -e "$1" ] || return 0
                find "$1" -type d -exec chmod "$4" {} + 2>/dev/null || true
                find "$1" -type f -exec chmod "$5" {} + 2>/dev/null || true
            }
            . "${MODPATH}/customize.sh"
        ' >"${out_f}" 2>&1
}

# Reject API < 30 and unsupported arch.
mod_bad="${tmp_dir}/mod_bad"
_extract_zip "${out_zip}" "${mod_bad}"
rc=0
_run_customize "${mod_bad}" "arm64" "29" "${tmp_dir}/d_bad" \
    "${tmp_dir}/t_bad" "${tmp_dir}/cust_api29.out" || rc=$?
_assert_eq "1" "${rc}" "customize.sh rejects API < 30"
_assert_contains "$(<"${tmp_dir}/cust_api29.out")" \
    "Android 11+ (API >= 30) is required" \
    "customize.sh API < 30 message"

rc=0
_run_customize "${mod_bad}" "armeabi-v7a" "34" "${tmp_dir}/d_bad" \
    "${tmp_dir}/t_bad" "${tmp_dir}/cust_arch.out" || rc=$?
_assert_eq "1" "${rc}" "customize.sh rejects unsupported arch"
_assert_contains "$(<"${tmp_dir}/cust_arch.out")" "Unsupported arch" \
    "customize.sh unsupported arch message"

# arm64 install: flattens arm64-v8a, preserves config.env, installs excludes
# and Termux wrapper, prints wg prerequisite notice when absent.
mod_arm64="${tmp_dir}/mod_arm64"
data_arm64="${tmp_dir}/data_arm64"
tmx_arm64="${tmp_dir}/termux_arm64"
cust_arm64_out="${tmp_dir}/cust_arm64.out"
_extract_zip "${out_zip}" "${mod_arm64}"
# Simulate BusyBox unzip dropping symlinks and stripping execute bits.
rm -f "${mod_arm64}/bin/arm64-v8a/tool_alias"
find "${mod_arm64}" -type f -exec chmod a-x {} +
create_directory "${data_arm64}/etc" "${tmx_arm64}/bin"
printf 'CUSTOM_CFG=1\n' >"${data_arm64}/etc/config.env"

_run_customize "${mod_arm64}" "arm64" "30" "${data_arm64}" "${tmx_arm64}" \
    "${cust_arm64_out}"
_assert_contains "$(<"${mod_arm64}/bin/tool_arm64-v8a")" "abi=arm64-v8a" \
    "arm64 customize stages arm64-v8a bin"
[[ -L "${mod_arm64}/bin/tool_alias" ]] ||
    die "arm64 customize did not restore tool_alias symlink"
_assert_eq "tool_arm64-v8a" "$(readlink "${mod_arm64}/bin/tool_alias")" \
    "arm64 customize restores tool_alias symlink target"
if compgen -G "${mod_arm64}/share/gcm/symlinks.*" >/dev/null; then
    die "arm64 customize left share/gcm/symlinks.* behind"
fi
_assert_eq "stdbuf-arm64-v8a" \
    "$(<"${mod_arm64}/libexec/coreutils/libstdbuf.so")" \
    "arm64 customize stages libstdbuf.so"
[[ ! -e "${mod_arm64}/bin/arm64-v8a" && ! -e "${mod_arm64}/bin/x86_64" &&
    ! -e "${mod_arm64}/libexec/arm64-v8a" &&
    ! -e "${mod_arm64}/libexec/x86_64" ]] ||
    die "arm64 customize left ABI subdirs behind"
_assert_eq "CUSTOM_CFG=1" "$(<"${data_arm64}/etc/config.env")" \
    "customize does not clobber existing config.env"
[[ -s "${data_arm64}/etc/excludes.cidr" ]] ||
    die "customize did not install default excludes.cidr"
[[ -x "${mod_arm64}/bin/gcm-android-helper" ]] ||
    die "customize did not set +x on gcm-android-helper"
[[ -x "${tmx_arm64}/bin/gcm" ]] ||
    die "customize did not install Termux wrapper"
_assert_not_contains "$(<"${cust_arm64_out}")" \
    "Warning: failed to install Termux wrapper" \
    "customize installs Termux wrapper without warning"
_assert_contains "$(<"${cust_arm64_out}")" \
    "root-owned WireGuard binary" \
    "customize prints root-owned wg prerequisite notice"
_assert_not_contains "$(<"${cust_arm64_out}")" \
    "pkg install wireguard-tools" \
    "customize does not recommend Termux wireguard-tools"

# x64 install: flattens x86_64 and removes arm64-v8a.
mod_x64="${tmp_dir}/mod_x64"
_extract_zip "${out_zip}" "${mod_x64}"
_run_customize "${mod_x64}" "x64" "34" "${tmp_dir}/data_x64" \
    "${tmp_dir}/tmx_x64" "${tmp_dir}/cust_x64.out"
_assert_contains "$(<"${mod_x64}/bin/tool_x86_64")" "abi=x86_64" \
    "x64 customize stages x86_64 bin"
[[ ! -e "${mod_x64}/bin/tool_arm64-v8a" &&
    ! -e "${mod_x64}/bin/x86_64" ]] ||
    die "x64 customize left wrong ABI files"

# === 3. android/module/bin/gcm-termux wrapper ===
tmx_mod="${tmp_dir}/tmx_mod"
tmx_log="${tmp_dir}/tmx_exec.log"
su_log="${tmp_dir}/su_calls.log"
create_directory "${tmx_mod}/bin"
printf '# placeholder gcm\n' >"${tmx_mod}/bin/gcm"
cat >"${tmx_mod}/bin/bash" <<EOF
#!/bin/sh
printf 'ENV:%s:%s\n' "\${LD_PRELOAD:-UNSET}" "\${LD_LIBRARY_PATH:-UNSET}" \
    >>'${tmx_log}'
for a in "\$@"; do
    printf 'ARG:%s\n' "\${a}" >>'${tmx_log}'
done
EOF
chmod 0755 "${tmx_mod}/bin/bash"

stub_write su <<EOF
#!/bin/sh
set -eu
if [ "\${1:-}" = "-c" ]; then
    printf '%s\n' "\$2" >>'${su_log}'
    exec sh -c "\$2"
fi
exit 1
EOF

# Unprivileged --help and -h bypass su and unset LD_PRELOAD/LD_LIBRARY_PATH.
for hflag in --help -h; do
    : >"${tmx_log}"
    : >"${su_log}"
    LD_PRELOAD="/bad/preload.so" LD_LIBRARY_PATH="/bad/lib" \
        GCM_MOD_DIR="${tmx_mod}" \
        sh "${REPO_ROOT}/android/module/bin/gcm-termux" "${hflag}"
    _assert_eq "" "$(<"${su_log}")" "gcm-termux ${hflag} runs without su"
    _assert_contains "$(<"${tmx_log}")" "ENV:UNSET:UNSET" \
        "gcm-termux ${hflag} unsets LD_PRELOAD and LD_LIBRARY_PATH"
    _assert_contains "$(<"${tmx_log}")" "ARG:--help" \
        "gcm-termux ${hflag} forwards --help"
done

# Arguments with spaces, single quotes, and $ are safely POSIX-quoted for su.
: >"${tmx_log}"
: >"${su_log}"
LD_PRELOAD="/bad/preload.so" LD_LIBRARY_PATH="/bad/lib" \
    GCM_MOD_DIR="${tmx_mod}" \
    sh "${REPO_ROOT}/android/module/bin/gcm-termux" \
    config set WS_LOCATION "O'Reilly \$HOME space"
_assert_not_contains "$(<"${su_log}")" "\$'" \
    "gcm-termux uses POSIX quoting without Bash \$''"
_assert_contains "$(<"${tmx_log}")" "ENV:UNSET:UNSET" \
    "gcm-termux su invocation unsets LD_PRELOAD and LD_LIBRARY_PATH"
_assert_contains "$(<"${tmx_log}")" "ARG:O'Reilly \$HOME space" \
    "gcm-termux preserves special chars across su -c"

# Empty string and newline arguments survive POSIX quoting across su -c.
: >"${tmx_log}"
: >"${su_log}"
GCM_MOD_DIR="${tmx_mod}" \
    sh "${REPO_ROOT}/android/module/bin/gcm-termux" \
    config set WS_LOCATION "" $'line1\nline2'
exp_tmx_args="ENV:UNSET:UNSET"$'\n'"ARG:${tmx_mod}/bin/gcm"$'\n'
exp_tmx_args+=$'ARG:config\nARG:set\nARG:WS_LOCATION\nARG:\nARG:line1\nline2'
_assert_eq "${exp_tmx_args}" "$(<"${tmx_log}")" \
    "gcm-termux preserves empty and newline args across su -c"

# Unprivileged help and 0-arg fallback when MOD_DIR is unreadable.
missing_mod="${tmp_dir}/missing_tmx_mod"
: >"${su_log}"
zero_err="${tmp_dir}/tmx_zero.err"
zero_rc=0
GCM_MOD_DIR="${missing_mod}" \
    sh "${REPO_ROOT}/android/module/bin/gcm-termux" \
    >/dev/null 2>"${zero_err}" || zero_rc=$?
_assert_eq "2" "${zero_rc}" "gcm-termux 0-arg fallback exits 2"
_assert_contains "$(<"${zero_err}")" "Run 'gcm --help' for subcommands." \
    "gcm-termux 0-arg fallback prints usage hint"
for hcmd in help -h --help; do
    hout="$(
        GCM_MOD_DIR="${missing_mod}" \
            sh "${REPO_ROOT}/android/module/bin/gcm-termux" "${hcmd}"
    )"
    _assert_contains "${hout}" "Subcommands:" \
        "gcm-termux ${hcmd} fallback prints subcommands"
done
_assert_eq "" "$(<"${su_log}")" \
    "gcm-termux fallback paths do not invoke su"

# === 4. post-fs-data.sh, service.sh, action.sh, uninstall.sh ===
rt_mod="${tmp_dir}/rt_mod"
rt_data="${tmp_dir}/rt_data"
rt_tmx="${tmp_dir}/rt_tmx"
rt_log="${tmp_dir}/rt_gcm.log"
create_directory "${rt_mod}/bin" "${rt_data}/etc" "${rt_data}/var" \
    "${rt_data}/run" "${rt_tmx}/bin"
cp -f "${REPO_ROOT}/android/module/post-fs-data.sh" "${rt_mod}/post-fs-data.sh"
cp -f "${REPO_ROOT}/android/module/service.sh" "${rt_mod}/service.sh"
cp -f "${REPO_ROOT}/android/module/action.sh" "${rt_mod}/action.sh"
cp -f "${REPO_ROOT}/android/module/uninstall.sh" "${rt_mod}/uninstall.sh"
cp -f "${REPO_ROOT}/android/module/bin/gcm-termux" "${rt_mod}/bin/gcm-termux"
cp -f "${helper_bin}" "${rt_mod}/bin/gcm-android-helper"
sed '1s|^#!/system/bin/sh$|#!/bin/sh|' \
    "${REPO_ROOT}/android/module/bin/gcm-termux-install" \
    >"${rt_mod}/bin/gcm-termux-install"
chmod 0755 "${rt_mod}/post-fs-data.sh" "${rt_mod}/service.sh" \
    "${rt_mod}/action.sh" "${rt_mod}/uninstall.sh" \
    "${rt_mod}/bin/gcm-termux" "${rt_mod}/bin/gcm-termux-install" \
    "${rt_mod}/bin/gcm-android-helper"

printf '#!/bin/sh\n' >"${rt_mod}/bin/gcm"
cat >"${rt_mod}/bin/bash" <<EOF
#!/bin/sh
set -eu
shift
printf '%s\n' "\$*" >>'${rt_log}'
if [ -f "${mock_state}/fail_disconnect" ]; then
    case "\$*" in
        *" disconnect") exit 1 ;;
    esac
fi
if [ -f "${mock_state}/fail_connect" ]; then
    case "\$*" in
        *" connect") exit 1 ;;
    esac
fi
exit 0
EOF
chmod 0755 "${rt_mod}/bin/bash"

stub_write getprop <<'EOF'
#!/bin/sh
set -eu
cnt=0
if [ -f "${MOCK_STATE_DIR}/gp_cnt" ]; then
    cnt="$(cat "${MOCK_STATE_DIR}/gp_cnt")"
fi
cnt=$((cnt + 1))
printf '%s\n' "${cnt}" >"${MOCK_STATE_DIR}/gp_cnt"
case "${1:-}" in
sys.boot_completed)
    if [ "${cnt}" -ge 3 ]; then
        printf '1\n'
    else
        printf '0\n'
    fi
    ;;
init.svc.netd)
    if [ "${cnt}" -ge 3 ]; then
        printf 'running\n'
    else
        printf 'stopped\n'
    fi
    ;;
esac
EOF

_run_rt() {
    (
        unset GCM_CONFIG_DIR GCM_STATE_DIR GCM_RUN_DIR
        exec "$@"
    )
}

# 4a) post-fs-data.sh: cleans run_dir and runs --boot-lock only when =1.
: >"${rt_data}/run/stale_file"
: >"${rt_log}"
GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/post-fs-data.sh"
[[ ! -e "${rt_data}/run/stale_file" && -d "${rt_data}/run/sync" &&
    -d "${rt_data}/run/netns" ]] ||
    die "post-fs-data.sh did not reset run subdirs"
_assert_eq "" "$(<"${rt_log}")" \
    "post-fs-data.sh skips boot-lock when boot_killswitch absent"

printf '1\n' >"${rt_data}/etc/boot_killswitch"
GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/post-fs-data.sh"
_assert_contains "$(<"${rt_log}")" "reconcile --boot-lock" \
    "post-fs-data.sh runs reconcile --boot-lock when boot_killswitch=1"

# 4b) service.sh: waits for boot+netd, refreshes Termux, honors enabled.
: >"${rt_log}"
rm -f "${mock_state}/gp_cnt" "${rt_data}/etc/enabled" "${rt_tmx}/bin/gcm"
GCM_DATA_DIR="${rt_data}" GCM_TERMUX_USR="${rt_tmx}" \
    _run_rt sh "${rt_mod}/service.sh"
[[ -x "${rt_tmx}/bin/gcm" ]] ||
    die "service.sh did not refresh Termux wrapper"
_assert_eq "" "$(<"${rt_log}")" \
    "service.sh skips connect when enabled absent"

: >"${rt_log}"
rm -f "${mock_state}/gp_cnt"
printf '1\n' >"${rt_data}/etc/enabled"
GCM_DATA_DIR="${rt_data}" GCM_TERMUX_USR="${rt_tmx}" \
    _run_rt sh "${rt_mod}/service.sh"
_assert_contains "$(<"${rt_log}")" \
    "-c ${rt_data}/etc -s ${rt_data}/var connect" \
    "service.sh runs connect when enabled exists"

# 4c) action.sh: toggles connect/disconnect based on live supervisor.pid.
: >"${rt_log}"
rm -f "${rt_data}/run/supervisor.pid"
GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/action.sh" >/dev/null
_assert_contains "$(<"${rt_log}")" "connect" \
    "action.sh starts gcm when supervisor.pid absent"
_assert_contains "$(<"${rt_log}")" "status" \
    "action.sh prints status after connect"

: >"${rt_log}"
rm -f "${rt_data}/run/supervisor.pid"
: >"${mock_state}/fail_connect"
if GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/action.sh" >/dev/null; then
    die "action.sh exited 0 when gcm connect failed"
fi
rm -f "${mock_state}/fail_connect"
_assert_contains "$(<"${rt_log}")" "connect" \
    "action.sh invoked connect on failing connect test"
_assert_contains "$(<"${rt_log}")" "status" \
    "action.sh still prints status when gcm connect fails"

: >"${rt_log}"
printf '0\n' >"${rt_data}/run/supervisor.pid"
GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/action.sh" >/dev/null
_assert_contains "$(<"${rt_log}")" "connect" \
    "action.sh rejects pid=0 and starts gcm"
_assert_not_contains "$(<"${rt_log}")" "disconnect" \
    "action.sh must not disconnect on pid=0"

# 4e) gcm-termux-install replaces pre-existing symlink safely via renameat.
sym_tgt="${rt_tmx}/target_marker"
printf 'DO_NOT_OVERWRITE\n' >"${sym_tgt}"
ln -sf "${sym_tgt}" "${rt_tmx}/bin/gcm"
GCM_TERMUX_USR="${rt_tmx}" sh "${rt_mod}/bin/gcm-termux-install" \
    "${rt_mod}/bin/gcm-termux"
_assert_eq "DO_NOT_OVERWRITE" "$(<"${sym_tgt}")" \
    "gcm-termux-install does not clobber pre-existing symlink target"
[[ ! -L "${rt_tmx}/bin/gcm" && -f "${rt_tmx}/bin/gcm" ]] ||
    die "gcm-termux-install did not replace symlink with regular file"
_assert_eq "755" "$(_mode_of "${rt_tmx}/bin/gcm")" \
    "gcm-termux-install installs TERMUX_BIN/gcm with mode 0755"
cmp -s "${rt_mod}/bin/gcm-termux" "${rt_tmx}/bin/gcm" ||
    die "gcm-termux-install content mismatch"

# gcm-termux-install rejects symlinked parent (files), TERMUX_USR, or BIN.
real_files="${tmp_dir}/real_tmx_files"
sym_files="${tmp_dir}/sym_tmx_files"
create_directory "${real_files}/usr/bin"
printf 'KEEP_PARENT_SYM\n' >"${real_files}/usr/bin/gcm"
ln -s "${real_files}" "${sym_files}"
if GCM_TERMUX_USR="${sym_files}/usr" sh "${rt_mod}/bin/gcm-termux-install" \
    "${rt_mod}/bin/gcm-termux" 2>/dev/null; then
    die "gcm-termux-install accepted symlinked parent files dir"
fi
_assert_eq "KEEP_PARENT_SYM" "$(<"${real_files}/usr/bin/gcm")" \
    "gcm-termux-install leaves target untouched on symlinked parent dir"

sym_tmx_usr="${tmp_dir}/sym_tmx_usr"
ln -s "${rt_tmx}" "${sym_tmx_usr}"
if GCM_TERMUX_USR="${sym_tmx_usr}" sh "${rt_mod}/bin/gcm-termux-install" \
    "${rt_mod}/bin/gcm-termux" 2>/dev/null; then
    die "gcm-termux-install accepted symlinked TERMUX_USR"
fi
if GCM_TERMUX_USR="${sym_tmx_usr}//" sh "${rt_mod}/bin/gcm-termux-install" \
    "${rt_mod}/bin/gcm-termux" 2>/dev/null; then
    die "gcm-termux-install accepted symlinked TERMUX_USR with trailing slashes"
fi
real_tmx_bin="${tmp_dir}/real_tmx_bin"
sym_bin_usr="${tmp_dir}/sym_bin_usr"
create_directory "${real_tmx_bin}" "${sym_bin_usr}"
printf 'KEEP_WRAPPER\n' >"${real_tmx_bin}/gcm"
ln -s "${real_tmx_bin}" "${sym_bin_usr}/bin"
if GCM_TERMUX_USR="${sym_bin_usr}" sh "${rt_mod}/bin/gcm-termux-install" \
    "${rt_mod}/bin/gcm-termux" 2>/dev/null; then
    die "gcm-termux-install accepted symlinked TERMUX_BIN"
fi
_assert_eq "KEEP_WRAPPER" "$(<"${real_tmx_bin}/gcm")" \
    "gcm-termux-install leaves target untouched on symlinked TERMUX_BIN"

# Missing Termux directory returns exit 0 for both install and uninstall.
missing_tmx="${tmp_dir}/no_such_termux/files/usr"
GCM_TERMUX_USR="${missing_tmx}" sh "${rt_mod}/bin/gcm-termux-install" \
    "${rt_mod}/bin/gcm-termux"
"${helper_bin}" termux-uninstall "${missing_tmx}"

# Root-owned directory (/usr/local or /usr) is rejected by helper.
if "${helper_bin}" termux-install "${rt_mod}/bin/gcm-termux" \
    "/usr/local" 2>/dev/null; then
    die "gcm-android-helper termux-install accepted root-owned /usr/local"
fi
if "${helper_bin}" termux-uninstall "/usr/local" 2>/dev/null; then
    die "gcm-android-helper termux-uninstall accepted root-owned /usr/local"
fi

# Missing or non-executable gcm-android-helper fails closed with stderr.
no_helper_mod="${tmp_dir}/no_helper_mod"
create_directory "${no_helper_mod}/bin"
cp -f "${rt_mod}/bin/gcm-termux" "${no_helper_mod}/bin/gcm-termux"
cp -f "${rt_mod}/bin/gcm-termux-install" \
    "${no_helper_mod}/bin/gcm-termux-install"
no_helper_err="${tmp_dir}/no_helper.err"
rc=0
GCM_TERMUX_USR="${rt_tmx}" sh "${no_helper_mod}/bin/gcm-termux-install" \
    "${no_helper_mod}/bin/gcm-termux" >/dev/null 2>"${no_helper_err}" || rc=$?
_assert_eq "1" "${rc}" \
    "gcm-termux-install exits 1 when gcm-android-helper is missing"
_assert_contains "$(<"${no_helper_err}")" \
    "${no_helper_mod}/bin/gcm-android-helper" \
    "gcm-termux-install reports missing gcm-android-helper path on stderr"

printf '#!/bin/sh\nexit 0\n' >"${no_helper_mod}/bin/gcm-android-helper"
chmod 0644 "${no_helper_mod}/bin/gcm-android-helper"
rc=0
GCM_TERMUX_USR="${rt_tmx}" sh "${no_helper_mod}/bin/gcm-termux-install" \
    "${no_helper_mod}/bin/gcm-termux" >/dev/null 2>"${no_helper_err}" || rc=$?
_assert_eq "1" "${rc}" \
    "gcm-termux-install exits 1 when gcm-android-helper is non-executable"
_assert_contains "$(<"${no_helper_err}")" \
    "${no_helper_mod}/bin/gcm-android-helper" \
    "gcm-termux-install reports non-executable helper path on stderr"

# gcm-termux-install fails cleanly if TERMUX_BIN/gcm is an existing directory.
dir_tmx="${tmp_dir}/dir_tmx"
create_directory "${dir_tmx}/bin/gcm"
if GCM_TERMUX_USR="${dir_tmx}" sh "${rt_mod}/bin/gcm-termux-install" \
    "${rt_mod}/bin/gcm-termux" 2>/dev/null; then
    die "gcm-termux-install succeeded when TERMUX_BIN/gcm is a directory"
fi
[[ -d "${dir_tmx}/bin/gcm" ]] ||
    die "gcm-termux-install removed existing directory TERMUX_BIN/gcm"
if compgen -G "${dir_tmx}/bin/.gcm.tmp.*" >/dev/null; then
    die "gcm-termux-install left temp file after directory failure"
fi

sup_mock="${tmp_dir}/gcm_action_sup.sh"
cat >"${sup_mock}" <<'EOF'
#!/bin/sh
while true; do
    sleep 5
done
EOF
chmod 0755 "${sup_mock}"
sh "${sup_mock}" &
sup_pid="$!"
gcm_push_trap "gcm_terminate_pids ${sup_pid}"
printf '%s\n' "${sup_pid}" >"${rt_data}/run/supervisor.pid"
sleep 0.1

: >"${rt_log}"
GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/action.sh" >/dev/null
_assert_contains "$(<"${rt_log}")" "disconnect" \
    "action.sh stops gcm when supervisor.pid is live"
_assert_contains "$(<"${rt_log}")" "status" \
    "action.sh prints status after disconnect"

: >"${rt_log}"
: >"${mock_state}/fail_disconnect"
if GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/action.sh" >/dev/null; then
    die "action.sh exited 0 when gcm disconnect failed"
fi
rm -f "${mock_state}/fail_disconnect"
_assert_contains "$(<"${rt_log}")" "disconnect" \
    "action.sh invoked disconnect on failing disconnect test"
_assert_contains "$(<"${rt_log}")" "status" \
    "action.sh still prints status when gcm disconnect fails"

# 4d) uninstall.sh: falls back to disconnect --system, removes wrapper+run,
# preserves config and state.
printf 'KEEP_CFG=1\n' >"${rt_data}/etc/config.env"
printf '{"keep":1}\n' >"${rt_data}/var/tunnels.json"
: >"${rt_data}/run/runtime_marker"
: >"${rt_log}"
: >"${mock_state}/fail_disconnect"
GCM_DATA_DIR="${rt_data}" GCM_TERMUX_USR="${rt_tmx}" \
    _run_rt sh "${rt_mod}/uninstall.sh"
_assert_contains "$(<"${rt_log}")" "disconnect --system" \
    "uninstall.sh falls back to disconnect --system"
[[ ! -e "${rt_tmx}/bin/gcm" && ! -e "${rt_data}/run" ]] ||
    die "uninstall.sh did not remove Termux wrapper or run dir"
_assert_eq "KEEP_CFG=1" "$(<"${rt_data}/etc/config.env")" \
    "uninstall.sh preserves config.env"
_assert_eq '{"keep":1}' "$(<"${rt_data}/var/tunnels.json")" \
    "uninstall.sh preserves tunnels.json"

# uninstall.sh refuses to unlink gcm through symlinked parent, BIN, or USR//.
GCM_DATA_DIR="${rt_data}" GCM_TERMUX_USR="${sym_files}/usr" \
    _run_rt sh "${rt_mod}/uninstall.sh"
_assert_eq "KEEP_PARENT_SYM" "$(<"${real_files}/usr/bin/gcm")" \
    "uninstall.sh does not unlink through symlinked parent files dir"
GCM_DATA_DIR="${rt_data}" GCM_TERMUX_USR="${sym_bin_usr}" \
    _run_rt sh "${rt_mod}/uninstall.sh"
_assert_eq "KEEP_WRAPPER" "$(<"${real_tmx_bin}/gcm")" \
    "uninstall.sh does not unlink through symlinked TERMUX_BIN"
printf 'KEEP_SYM_USR\n' >"${rt_tmx}/bin/gcm"
GCM_DATA_DIR="${rt_data}" GCM_TERMUX_USR="${sym_tmx_usr}//" \
    _run_rt sh "${rt_mod}/uninstall.sh"
_assert_eq "KEEP_SYM_USR" "$(<"${rt_tmx}/bin/gcm")" \
    "uninstall.sh does not unlink through symlinked TERMUX_USR with slashes"

# uninstall.sh does not fall back to shell rm if gcm-android-helper is missing.
cp -f "${rt_mod}/uninstall.sh" "${no_helper_mod}/uninstall.sh"
printf 'KEEP_NO_HELPER\n' >"${rt_tmx}/bin/gcm"
GCM_DATA_DIR="${rt_data}" GCM_TERMUX_USR="${rt_tmx}" \
    _run_rt sh "${no_helper_mod}/uninstall.sh"
_assert_eq "KEEP_NO_HELPER" "$(<"${rt_tmx}/bin/gcm")" \
    "uninstall.sh leaves Termux wrapper untouched when helper is missing"

printf 'All test_android_module_pack.sh tests passed.\n'
