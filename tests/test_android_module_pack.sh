#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools python3 sh tar zip

# shellcheck disable=SC2034
tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
# shellcheck disable=SC2034
mock_state="" call_log=""
test_init_sandbox

# === 1. android/pack_module.sh multi-ABI packaging and forbidden checks ===
stage_root="${tmp_dir}/staging"
out_zip="${tmp_dir}/dist/gcm-android-v1.2.3.zip"

for abi in arm64-v8a x86_64; do
    abi_d="${stage_root}/${abi}"
    create_directory "${abi_d}/bin" "${abi_d}/libexec/coreutils" \
        "${abi_d}/etc/ssl/certs"
    printf '#!/bin/sh\necho bash-%s\n' "${abi}" >"${abi_d}/bin/bash"
    printf '#!/bin/sh\necho wg-%s\n' "${abi}" >"${abi_d}/bin/wg"
    printf '#!/bin/sh\necho awg-%s\n' "${abi}" >"${abi_d}/bin/awg"
    printf '#!/bin/sh\necho helper-%s\n' "${abi}" \
        >"${abi_d}/bin/gcm-android-helper"
    printf 'abi=%s\n' "${abi}" >"${abi_d}/bin/tool_${abi}"
    chmod 0755 "${abi_d}/bin/bash" "${abi_d}/bin/wg" "${abi_d}/bin/awg" \
        "${abi_d}/bin/gcm-android-helper" "${abi_d}/bin/tool_${abi}"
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
        "lib/gcm/android_net_connectivity.awk",
        "lib/gcm/android_net_discover.sh",
        "lib/gcm/android_net.sh",
        "lib/gcm/android_fw_rules.sh",
        "lib/gcm/android_fw.sh",
        "lib/gcm/android_dns_phys.sh",
        "lib/gcm/android_dns.sh",
        "lib/gcm/android_supervisor_sync.sh",
        "lib/gcm/android_supervisor.sh",
        "bin/arm64-v8a/bash",
        "bin/arm64-v8a/wg",
        "bin/arm64-v8a/awg",
        "bin/x86_64/bash",
        "bin/x86_64/wg",
        "bin/x86_64/awg",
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
        "share/gcm/symlinks.arm64-v8a",
        "share/gcm/symlinks.x86_64",
    ):
        assert req in names, f"missing packaged entry: {req}"

    for absent in ("bin/gcm-termux", "bin/gcm-termux-install"):
        assert absent not in names, f"unexpected Termux entry: {absent}"

    sepolicy = zf.read("sepolicy.rule").decode("utf-8")
    for ctx in ("su", "magisk"):
        rule = f"allow {ctx} netd_service service_manager find"
        assert rule in sepolicy, f"missing sepolicy rule: {rule}"

    sym_arm = zf.read("share/gcm/symlinks.arm64-v8a").decode("utf-8")
    assert "tool_alias tool_arm64-v8a\n" in sym_arm, (
        f"unexpected symlinks.arm64-v8a: {sym_arm!r}"
    )

    cfg_text = zf.read("share/gcm/config.env.example").decode("utf-8")
    cfg_lines = cfg_text.splitlines()
    assert "WS_KEEPALIVE_SEC=0" in cfg_lines, (
        "packaged config.env.example missing WS_KEEPALIVE_SEC=0"
    )
    assert "P2P_SYNC_MODE=poll" in cfg_lines, (
        "packaged config.env.example missing P2P_SYNC_MODE=poll"
    )
    assert "WS_KEEPALIVE_SEC=25" not in cfg_lines, (
        "packaged config.env.example kept Linux WS_KEEPALIVE_SEC=25"
    )
    assert "P2P_SYNC_MODE=sse" not in cfg_lines, (
        "packaged config.env.example kept Linux P2P_SYNC_MODE=sse"
    )

    apps_files = [n for n in names if "/apps_" in n]
    assert not apps_files, f"forbidden apps_*.sh packaged: {apps_files}"
PY

# Missing required staged wg/awg fails packaging.
for req_bin in wg awg; do
    mv -f "${stage_root}/arm64-v8a/bin/${req_bin}" \
        "${tmp_dir}/saved_${req_bin}"
    miss_err="${tmp_dir}/pack_miss_${req_bin}.err"
    rc=0
    GCM_ANDROID_STAGING_ROOT="${stage_root}" \
        "${REPO_ROOT}/android/pack_module.sh" \
        --output "${tmp_dir}/miss.zip" --version v1.2.3 \
        >/dev/null 2>"${miss_err}" || rc=$?
    mv -f "${tmp_dir}/saved_${req_bin}" \
        "${stage_root}/arm64-v8a/bin/${req_bin}"
    rm -f "${tmp_dir}/miss.zip"
    _assert_eq "1" "${rc}" "pack_module requires staged ${req_bin}"
    _assert_contains "$(<"${miss_err}")" "missing staged artifact" \
        "pack_module missing ${req_bin} diagnostic"
done

for bad_name in wireguard-go amneziawg-go wireguard.ko \
    gcm-control apps_pf.sh; do
    bad_path="${stage_root}/arm64-v8a/bin/${bad_name}"
    printf 'forbidden\n' >"${bad_path}"
    bad_err="${tmp_dir}/pack_bad.err"
    rc=0
    GCM_ANDROID_STAGING_ROOT="${stage_root}" \
        "${REPO_ROOT}/android/pack_module.sh" \
        --output "${tmp_dir}/bad.zip" --version v1.2.3 \
        >/dev/null 2>"${bad_err}" || rc=$?
    rm -f "${bad_path}" "${tmp_dir}/bad.zip"
    _assert_eq "1" "${rc}" "pack_module rejects forbidden ${bad_name}"
    _assert_contains "$(<"${bad_err}")" "forbidden artifacts" \
        "pack_module error message for ${bad_name}"
done

# Version derivation: tag, post-tag describe, untagged short hash, non-git fail.
_setup_fake_repo() {
    local dst="$1"
    create_directory "${dst}/android" "${dst}/bin" "${dst}/lib" \
        "${dst}/examples"
    cp -a "${REPO_ROOT}/android/pack_module.sh" "${dst}/android/pack_module.sh"
    cp -a "${REPO_ROOT}/android/module" "${dst}/android/module"
    cp -a "${REPO_ROOT}/bin/gcm" "${dst}/bin/gcm"
    cp -a "${REPO_ROOT}/lib/platform.sh" "${dst}/lib/platform.sh"
    cp -a "${REPO_ROOT}/examples/config.env.example" \
        "${dst}/examples/config.env.example"
    cp -a "${REPO_ROOT}/examples/excludes.cidr.example" \
        "${dst}/examples/excludes.cidr.example"
}

nongit_repo="${tmp_dir}/nongit_repo"
_setup_fake_repo "${nongit_repo}"
nongit_err="${tmp_dir}/nongit.err"
rc=0
GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${nongit_repo}/android/pack_module.sh" \
    --output "${tmp_dir}/nongit.zip" >/dev/null 2>"${nongit_err}" || rc=$?
_assert_eq "1" "${rc}" "pack_module fails outside git repo without --version"
_assert_contains "$(<"${nongit_err}")" "unable to determine version from git" \
    "pack_module non-git version error message"

# Config drift guards: missing key, duplicated key, and stale Linux default.
drift_miss_repo="${tmp_dir}/drift_miss_repo"
_setup_fake_repo "${drift_miss_repo}"
grep -v '^WS_KEEPALIVE_SEC=' "${drift_miss_repo}/examples/config.env.example" \
    >"${drift_miss_repo}/examples/config.env.example.tmp"
mv -f "${drift_miss_repo}/examples/config.env.example.tmp" \
    "${drift_miss_repo}/examples/config.env.example"
drift_miss_err="${tmp_dir}/drift_miss.err"
rc=0
GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${drift_miss_repo}/android/pack_module.sh" \
    --output "${tmp_dir}/drift_miss.zip" --version v1.2.3 \
    >/dev/null 2>"${drift_miss_err}" || rc=$?
_assert_eq "1" "${rc}" "pack_module fails with exit 1 on missing required key"
exp_miss_msg="ERROR: expected 1 'WS_KEEPALIVE_SEC=0' in Android "
exp_miss_msg+="config.env.example, got 0"
_assert_contains "$(<"${drift_miss_err}")" "${exp_miss_msg}" \
    "pack_module reports missing required key drift"
_assert_not_contains "$(<"${drift_miss_err}")" "command not found" \
    "pack_module missing-key drift guard does not call undefined die"

drift_dup_repo="${tmp_dir}/drift_dup_repo"
_setup_fake_repo "${drift_dup_repo}"
printf 'P2P_SYNC_MODE=sse\n' >>"${drift_dup_repo}/examples/config.env.example"
drift_dup_err="${tmp_dir}/drift_dup.err"
rc=0
GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${drift_dup_repo}/android/pack_module.sh" \
    --output "${tmp_dir}/drift_dup.zip" --version v1.2.3 \
    >/dev/null 2>"${drift_dup_err}" || rc=$?
_assert_eq "1" "${rc}" "pack_module fails with exit 1 on duplicate required key"
exp_dup_msg="ERROR: expected 1 'P2P_SYNC_MODE=poll' in Android "
exp_dup_msg+="config.env.example, got 2"
_assert_contains "$(<"${drift_dup_err}")" "${exp_dup_msg}" \
    "pack_module reports duplicated required key drift"
_assert_not_contains "$(<"${drift_dup_err}")" "command not found" \
    "pack_module duplicate-key drift guard does not call undefined die"

drift_stale_repo="${tmp_dir}/drift_stale_repo"
_setup_fake_repo "${drift_stale_repo}"
stale_sed_bin="${tmp_dir}/stale_sed_bin"
real_sed="$(command -v sed)"
create_directory "${stale_sed_bin}"
cat >"${stale_sed_bin}/sed" <<EOF
#!/bin/sh
'${real_sed}' "\$@"
case "\$*" in
*config.env.example*)
    printf '# stale /etc/gcm/config.env\n'
    ;;
esac
EOF
chmod 0755 "${stale_sed_bin}/sed"
drift_stale_err="${tmp_dir}/drift_stale.err"
rc=0
PATH="${stale_sed_bin}:${PATH}" GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${drift_stale_repo}/android/pack_module.sh" \
    --output "${tmp_dir}/drift_stale.zip" --version v1.2.3 \
    >/dev/null 2>"${drift_stale_err}" || rc=$?
_assert_eq "1" "${rc}" "pack_module fails with exit 1 on stale Linux default"
_assert_contains "$(<"${drift_stale_err}")" \
    "ERROR: stale Linux default remained in Android config.env.example" \
    "pack_module reports stale Linux default drift"
_assert_not_contains "$(<"${drift_stale_err}")" "command not found" \
    "pack_module stale-default drift guard does not call undefined die"

# Non-semver --version defaults versionCode to 1; explicit --version-code wins.
hash_zip="${tmp_dir}/dist/hash.zip"
GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${REPO_ROOT}/android/pack_module.sh" \
    --output "${hash_zip}" --version deadbeef >/dev/null
hash_prop="$(python3 -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    print(z.read("module.prop").decode())' "${hash_zip}")"
_assert_contains "${hash_prop}" "version=deadbeef" \
    "non-semver version written to module.prop"
_assert_contains "${hash_prop}" "versionCode=1" \
    "non-semver version defaults versionCode to 1"

ov_zip="${tmp_dir}/dist/override.zip"
GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${REPO_ROOT}/android/pack_module.sh" \
    --output "${ov_zip}" --version deadbeef --version-code 42 >/dev/null
ov_prop="$(python3 -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    print(z.read("module.prop").decode())' "${ov_zip}")"
_assert_contains "${ov_prop}" "versionCode=42" \
    "explicit --version-code overrides derived versionCode"

# v0.0.0 clamps derived versionCode to 1 instead of failing with 0.
v0_zip="${tmp_dir}/dist/v0.zip"
GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${REPO_ROOT}/android/pack_module.sh" \
    --output "${v0_zip}" --version v0.0.0 >/dev/null
v0_prop="$(python3 -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    print(z.read("module.prop").decode())' "${v0_zip}")"
_assert_contains "${v0_prop}" "version=v0.0.0" \
    "v0.0.0 version written to module.prop"
_assert_contains "${v0_prop}" "versionCode=1" \
    "v0.0.0 clamps derived versionCode to 1"

# Reject '/' in --version and empty --version / --version-code arguments.
slash_err="${tmp_dir}/slash_ver.err"
rc=0
GCM_ANDROID_STAGING_ROOT="${stage_root}" \
    "${REPO_ROOT}/android/pack_module.sh" \
    --output "${tmp_dir}/slash.zip" --version "v1/sub" \
    >/dev/null 2>"${slash_err}" || rc=$?
_assert_eq "1" "${rc}" "pack_module rejects '/' in --version"
_assert_contains "$(<"${slash_err}")" "invalid characters in version" \
    "pack_module reports invalid version characters for '/'"

for empty_opt in --version --version-code; do
    empty_err="${tmp_dir}/empty_${empty_opt#--}.err"
    rc=0
    GCM_ANDROID_STAGING_ROOT="${stage_root}" \
        "${REPO_ROOT}/android/pack_module.sh" \
        --output "${tmp_dir}/empty.zip" "${empty_opt}" "" \
        >/dev/null 2>"${empty_err}" || rc=$?
    _assert_eq "1" "${rc}" "pack_module rejects empty ${empty_opt}"
    _assert_contains "$(<"${empty_err}")" "Missing argument for ${empty_opt}" \
        "pack_module reports missing argument for empty ${empty_opt}"
done

if command -v git >/dev/null 2>&1; then
    (
        export GIT_CONFIG_GLOBAL=/dev/null
        export GIT_CONFIG_SYSTEM=/dev/null
        git_repo="${tmp_dir}/git_ver_repo"
        _setup_fake_repo "${git_repo}"
        git -C "${git_repo}" init -q
        git -C "${git_repo}" config user.email "test@example.com"
        git -C "${git_repo}" config user.name "Test"
        git -C "${git_repo}" add -A
        git -C "${git_repo}" commit -q -m "initial"
        short_sha="$(git -C "${git_repo}" rev-parse --short HEAD)"

        untag_out="$(
            GCM_ANDROID_STAGING_ROOT="${stage_root}" \
                "${git_repo}/android/pack_module.sh"
        )"
        _assert_contains "${untag_out}" \
            "version=${short_sha}, versionCode=1" \
            "untagged git repo derives short commit hash and versionCode=1"
        [[ -s "${git_repo}/dist/gcm-android-${short_sha}.zip" ]] ||
            die "untagged git repo did not write short-hash zip"

        git -C "${git_repo}" tag v0.5.0
        tag_out="$(
            GCM_ANDROID_STAGING_ROOT="${stage_root}" \
                "${git_repo}/android/pack_module.sh"
        )"
        _assert_contains "${tag_out}" "version=v0.5.0, versionCode=500" \
            "tagged git repo derives tag version and semver versionCode"

        printf '# extra\n' >>"${git_repo}/examples/excludes.cidr.example"
        git -C "${git_repo}" commit -q -am "post-tag"
        post_desc="$(git -C "${git_repo}" describe --tags)"
        post_out="$(
            GCM_ANDROID_STAGING_ROOT="${stage_root}" \
                "${git_repo}/android/pack_module.sh"
        )"
        _assert_contains "${post_out}" "version=${post_desc}, versionCode=500" \
            "post-tag commit derives git describe --tags and versionCode"
    )
fi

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

# Tar round-trip per ABI preserves symlinks and executable file modes.
tar_dir="${tmp_dir}/abi_tars"
tar_stage="${tmp_dir}/tar_staging"
tar_zip="${tmp_dir}/dist/tar-roundtrip.zip"
create_directory "${tar_dir}" "${tar_stage}"
for abi in arm64-v8a x86_64; do
    tar -C "${stage_root}" -cf "${tar_dir}/staging-${abi}.tar" "${abi}"
    tar -C "${tar_stage}" -xf "${tar_dir}/staging-${abi}.tar"
done

GCM_ANDROID_STAGING_ROOT="${tar_stage}" \
    "${REPO_ROOT}/android/pack_module.sh" \
    --output "${tar_zip}" --version v1.2.3 >/dev/null
[[ -s "${tar_zip}" ]] ||
    die "pack_module.sh did not produce tar round-trip ZIP"

python3 - "${tar_zip}" <<'PY'
import stat
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "r") as zf:
    for abi in ("arm64-v8a", "x86_64"):
        sym_entry = f"share/gcm/symlinks.{abi}"
        sym_data = zf.read(sym_entry).decode("utf-8")
        assert f"tool_alias tool_{abi}\n" in sym_data, (
            f"missing symlink in {sym_entry}: {sym_data!r}"
        )
        alias_info = zf.getinfo(f"bin/{abi}/tool_alias")
        assert stat.S_ISLNK(alias_info.external_attr >> 16), (
            f"bin/{abi}/tool_alias is not a symlink in ZIP"
        )
        for exe in (
            f"bin/{abi}/bash",
            f"bin/{abi}/wg",
            f"bin/{abi}/awg",
            f"bin/{abi}/gcm-android-helper",
            f"bin/{abi}/tool_{abi}",
            f"libexec/{abi}/coreutils/libstdbuf.so",
        ):
            mode = stat.S_IMODE(zf.getinfo(exe).external_attr >> 16)
            assert mode == 0o755, f"expected 0755 on {exe}, got {oct(mode)}"

    ca_mode = stat.S_IMODE(
        zf.getinfo("etc/ssl/certs/ca-certificates.crt").external_attr >> 16
    )
    assert ca_mode == 0o644, (
        f"expected 0644 on ca-certificates.crt, got {oct(ca_mode)}"
    )
PY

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
    local mod_p="$1" arch="$2" api="$3" data_d="$4" out_f="$5"
    # gcm-lint: allow-bash-c
    MODPATH="${mod_p}" ARCH="${arch}" API="${api}" \
        GCM_DATA_DIR="${data_d}" \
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
    "${tmp_dir}/cust_api29.out" || rc=$?
_assert_eq "1" "${rc}" "customize.sh rejects API < 30"
_assert_contains "$(<"${tmp_dir}/cust_api29.out")" \
    "Android 11+ (API >= 30) is required" \
    "customize.sh API < 30 message"

rc=0
_run_customize "${mod_bad}" "armeabi-v7a" "34" "${tmp_dir}/d_bad" \
    "${tmp_dir}/cust_arch.out" || rc=$?
_assert_eq "1" "${rc}" "customize.sh rejects unsupported arch"
_assert_contains "$(<"${tmp_dir}/cust_arch.out")" "Unsupported arch" \
    "customize.sh unsupported arch message"

# arm64 install: flattens arm64-v8a (including wg/awg), preserves config.env,
# installs excludes, does not emit obsolete wg CLI notice.
mod_arm64="${tmp_dir}/mod_arm64"
data_arm64="${tmp_dir}/data_arm64"
cust_arm64_out="${tmp_dir}/cust_arm64.out"
_extract_zip "${out_zip}" "${mod_arm64}"
# Simulate BusyBox unzip dropping symlinks and stripping execute bits.
rm -f "${mod_arm64}/bin/arm64-v8a/tool_alias"
find "${mod_arm64}" -type f -exec chmod a-x {} +
create_directory "${data_arm64}/etc"
printf 'WS_LOCATION=JP\nCUSTOM_CFG=1\n' >"${data_arm64}/etc/config.env"

_run_customize "${mod_arm64}" "arm64" "30" "${data_arm64}" \
    "${cust_arm64_out}"
_assert_contains "$(<"${mod_arm64}/bin/tool_arm64-v8a")" "abi=arm64-v8a" \
    "arm64 customize stages arm64-v8a bin"
[[ -x "${mod_arm64}/bin/wg" && -x "${mod_arm64}/bin/awg" ]] ||
    die "arm64 customize did not stage executable wg and awg"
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
arm64_cfg="$(<"${data_arm64}/etc/config.env")"
_assert_contains "${arm64_cfg}" "WS_LOCATION=JP" \
    "2-way upgrade preserves existing user key"
_assert_contains "${arm64_cfg}" "ANDROID_FCM_BYPASS=1" \
    "2-way upgrade adds Android FCM bypass default"
_assert_contains "${arm64_cfg}" "P2P_SYNC_MODE=poll" \
    "2-way upgrade adds Android poll sync default"
_assert_contains "${arm64_cfg}" "WS_KEEPALIVE_SEC=0" \
    "2-way upgrade adds Android keepalive default"
_assert_not_contains "${arm64_cfg}" "CUSTOM_CFG=1" \
    "2-way upgrade drops obsolete key from active config.env"
_assert_contains "$(<"${data_arm64}/etc/config.env.bak")" "CUSTOM_CFG=1" \
    "2-way upgrade backs up pre-merge config.env"
_assert_contains "$(<"${cust_arm64_out}")" \
    "Dropped obsolete config.env key: CUSTOM_CFG" \
    "2-way upgrade logs dropped obsolete key"
cmp -s "${mod_arm64}/share/gcm/config.env.example" \
    "${data_arm64}/var/config.env.dist" ||
    die "2-way upgrade did not save var/config.env.dist baseline"
[[ -s "${data_arm64}/etc/excludes.cidr" ]] ||
    die "customize did not install default excludes.cidr"
[[ -x "${mod_arm64}/bin/gcm-android-helper" ]] ||
    die "customize did not set +x on gcm-android-helper"
_assert_not_contains "$(<"${cust_arm64_out}")" \
    "root-owned WireGuard binary" \
    "customize omits obsolete wg CLI notice"
_assert_not_contains "$(<"${cust_arm64_out}")" \
    "Termux wrapper" \
    "customize does not install Termux wrapper"

# x64 install: flattens x86_64 and removes arm64-v8a.
mod_x64="${tmp_dir}/mod_x64"
_extract_zip "${out_zip}" "${mod_x64}"
_run_customize "${mod_x64}" "x64" "34" "${tmp_dir}/data_x64" \
    "${tmp_dir}/cust_x64.out"
_assert_contains "$(<"${mod_x64}/bin/tool_x86_64")" "abi=x86_64" \
    "x64 customize stages x86_64 bin"
[[ -x "${mod_x64}/bin/wg" && -x "${mod_x64}/bin/awg" ]] ||
    die "x64 customize did not stage executable wg and awg"
[[ ! -e "${mod_x64}/bin/tool_arm64-v8a" &&
    ! -e "${mod_x64}/bin/x86_64" ]] ||
    die "x64 customize left wrong ABI files"

# Fresh install writes Android defaults + baseline dist snapshot, no .bak.
x64_cfg="$(<"${tmp_dir}/data_x64/etc/config.env")"
_assert_contains "${x64_cfg}" "MARK_INET=0x05220000" \
    "fresh Android config.env sets Android MARK_INET"
_assert_contains "${x64_cfg}" "MARK_P2P=0x05420000" \
    "fresh Android config.env sets Android MARK_P2P"
_assert_contains "${x64_cfg}" "ANDROID_FCM_BYPASS=1" \
    "fresh Android config.env enables ANDROID_FCM_BYPASS"
_assert_contains "${x64_cfg}" "P2P_SYNC_MODE=poll" \
    "fresh Android config.env sets P2P_SYNC_MODE=poll"
_assert_contains "${x64_cfg}" "WS_KEEPALIVE_SEC=0" \
    "fresh Android config.env sets WS_KEEPALIVE_SEC=0"
cmp -s "${tmp_dir}/data_x64/etc/config.env" \
    "${tmp_dir}/data_x64/var/config.env.dist" ||
    die "fresh install did not seed matching var/config.env.dist"
[[ ! -e "${tmp_dir}/data_x64/etc/config.env.bak" ]] ||
    die "fresh install unexpectedly created config.env.bak"

# Three-way upgrade: advances untouched defaults, preserves user edits &
# special chars (=, &, \, empty), adds new keys/sections, drops removed keys,
# and is idempotent on re-flash without clobbering config.env.bak.
data_m3="${tmp_dir}/data_merge3"
create_directory "${data_m3}/etc" "${data_m3}/var"
cat >"${data_m3}/var/config.env.dist" <<'EOF'
# Old baseline template
ALLOW_LAN_BYPASS=1
HANDSHAKE_WAIT_SEC=15
P2P_SYNC_MODE=sse
WS_KEEPALIVE_SEC=25
WS_LOCATION=
WS_AWG_I1=
OLD_REMOVED_KEY=legacy
EOF
printf '%s\r\n' \
    "# User edited config" \
    "ALLOW_LAN_BYPASS=0" \
    "HANDSHAKE_WAIT_SEC=15" \
    'P2P_SYNC_MODE="sse"' \
    "WS_KEEPALIVE_SEC=30" \
    "WS_LOCATION=" \
    'WS_AWG_I1=a=b&c\d' \
    "OLD_REMOVED_KEY=custom_old" \
    >"${data_m3}/etc/config.env"

mod_m3="${tmp_dir}/mod_merge3"
_extract_zip "${out_zip}" "${mod_m3}"
_run_customize "${mod_m3}" "arm64" "34" "${data_m3}" "${tmp_dir}/cust_m3.out"

m3_cfg="$(<"${data_m3}/etc/config.env")"
_assert_contains "${m3_cfg}" "ALLOW_LAN_BYPASS=0" \
    "3-way merge preserves modified ALLOW_LAN_BYPASS"
_assert_contains "${m3_cfg}" "P2P_SYNC_MODE=poll" \
    "3-way merge advances quoted untouched P2P_SYNC_MODE default to poll"
_assert_contains "${m3_cfg}" "WS_KEEPALIVE_SEC=30" \
    "3-way merge preserves user-modified WS_KEEPALIVE_SEC"
_assert_contains "${m3_cfg}" $'WS_LOCATION=\n' \
    "3-way merge preserves empty value"
_assert_contains "${m3_cfg}" 'WS_AWG_I1=a=b&c\d' \
    "3-way merge preserves =, &, and backslash verbatim"
_assert_contains "${m3_cfg}" "ANDROID_FCM_BYPASS=1" \
    "3-way merge adds newly introduced key"
_assert_not_contains "${m3_cfg}" "OLD_REMOVED_KEY" \
    "3-way merge drops removed key from active config.env"
_assert_contains "$(<"${data_m3}/etc/config.env.bak")" \
    "OLD_REMOVED_KEY=custom_old" \
    "3-way merge preserves removed key in config.env.bak"
_assert_contains "$(<"${tmp_dir}/cust_m3.out")" \
    "Dropped obsolete config.env key: OLD_REMOVED_KEY" \
    "3-way merge reports dropped removed key"
if compgen -G "${data_m3}/var/.config.env.*" >/dev/null; then
    die "successful 3-way merge left temp files behind in var/"
fi

# Re-flashing same module is a no-op and preserves existing config.env.bak.
bak_before="$(<"${data_m3}/etc/config.env.bak")"
mod_m3b="${tmp_dir}/mod_merge3_reflash"
_extract_zip "${out_zip}" "${mod_m3b}"
_run_customize "${mod_m3b}" "arm64" "34" "${data_m3}" "${tmp_dir}/cust_m3b.out"
_assert_contains "$(<"${tmp_dir}/cust_m3b.out")" \
    "config.env is already up to date." \
    "re-flash detects already up-to-date config.env"
_assert_eq "${m3_cfg}" "$(<"${data_m3}/etc/config.env")" \
    "re-flash leaves config.env unchanged"
_assert_eq "${bak_before}" "$(<"${data_m3}/etc/config.env.bak")" \
    "re-flash does not clobber existing config.env.bak"
cmp -s "${mod_m3b}/share/gcm/config.env.example" \
    "${data_m3}/var/config.env.dist" ||
    die "re-flash altered var/config.env.dist"

# Merged config.env must parse cleanly with lib/config.sh allowlist parser.
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    declare -A parsed_cfg=()
    config_parse_file "${data_m3}/etc/config.env" parsed_cfg
    _assert_eq "0" "${parsed_cfg[ALLOW_LAN_BYPASS]}" \
        "parse_env_allowlist reads merged ALLOW_LAN_BYPASS"
    _assert_eq "poll" "${parsed_cfg[P2P_SYNC_MODE]}" \
        "parse_env_allowlist reads merged P2P_SYNC_MODE"
    _assert_eq "30" "${parsed_cfg[WS_KEEPALIVE_SEC]}" \
        "parse_env_allowlist reads merged WS_KEEPALIVE_SEC"
    _assert_eq "" "${parsed_cfg[WS_LOCATION]}" \
        "parse_env_allowlist reads merged empty WS_LOCATION"
    _assert_eq 'a=b&c\d' "${parsed_cfg[WS_AWG_I1]}" \
        "parse_env_allowlist reads merged WS_AWG_I1 with special chars"
    _assert_eq "1" "${parsed_cfg[ANDROID_FCM_BYPASS]}" \
        "parse_env_allowlist reads merged ANDROID_FCM_BYPASS"
)

# Failing awk must surface stderr via ui_print and abort cleanly without
# touching config.env, .bak, or .dist.
fail_bin="${tmp_dir}/fail_awk_bin"
create_directory "${fail_bin}"
cat >"${fail_bin}/awk" <<'EOF'
#!/bin/sh
printf 'config_merge.awk: failed to read /simulated/config.env\n' >&2
exit 1
EOF
chmod 0755 "${fail_bin}/awk"
mod_afail="${tmp_dir}/mod_awk_fail"
_extract_zip "${out_zip}" "${mod_afail}"
dist_before="$(<"${data_m3}/var/config.env.dist")"
rc=0
PATH="${fail_bin}:${PATH}" _run_customize "${mod_afail}" "arm64" "34" \
    "${data_m3}" "${tmp_dir}/cust_afail.out" || rc=$?
_assert_eq "1" "${rc}" "customize aborts when awk merge fails"
_assert_contains "$(<"${tmp_dir}/cust_afail.out")" \
    "! config_merge.awk: failed to read /simulated/config.env" \
    "customize surfaces config_merge.awk stderr via ui_print"
_assert_contains "$(<"${tmp_dir}/cust_afail.out")" \
    "Failed to merge config.env; existing config untouched." \
    "customize emits abort message after surfacing awk stderr"
_assert_eq "${m3_cfg}" "$(<"${data_m3}/etc/config.env")" \
    "failed awk merge leaves config.env untouched"
_assert_eq "${bak_before}" "$(<"${data_m3}/etc/config.env.bak")" \
    "failed awk merge leaves config.env.bak untouched"
_assert_eq "${dist_before}" "$(<"${data_m3}/var/config.env.dist")" \
    "failed awk merge leaves var/config.env.dist untouched"
if compgen -G "${data_m3}/etc/.config.env.*" >/dev/null ||
    compgen -G "${data_m3}/var/.config.env.*" >/dev/null; then
    die "failed awk merge left temp files behind"
fi

# Symlink at config.env must be rejected instead of followed or replaced.
data_sym="${tmp_dir}/data_sym"
create_directory "${data_sym}/etc"
ln -s "${tmp_dir}/nonexistent_target" "${data_sym}/etc/config.env"
mod_sym="${tmp_dir}/mod_sym"
_extract_zip "${out_zip}" "${mod_sym}"
rc=0
_run_customize "${mod_sym}" "arm64" "34" "${data_sym}" \
    "${tmp_dir}/cust_sym.out" || rc=$?
_assert_eq "1" "${rc}" "customize rejects symlink at config.env"
_assert_contains "$(<"${tmp_dir}/cust_sym.out")" \
    "Refusing to overwrite symlink" \
    "customize reports symlink refusal diagnostic"

# Verify lib/config_merge.awk parity across available POSIX awk engines.
for _awk_flavor in mawk gawk; do
    command -v "${_awk_flavor}" >/dev/null 2>&1 || continue
    _awk_out="${tmp_dir}/merge_${_awk_flavor}.out"
    if [[ "${_awk_flavor}" == "gawk" ]]; then
        GCM_MERGE_USER="${data_m3}/etc/config.env" \
            GCM_MERGE_OLD_DIST="${data_m3}/var/config.env.dist" \
            GCM_MERGE_NEW_DIST="${mod_m3}/share/gcm/config.env.example" \
            gawk --posix -f "${REPO_ROOT}/lib/config_merge.awk" \
            </dev/null >"${_awk_out}"
    else
        GCM_MERGE_USER="${data_m3}/etc/config.env" \
            GCM_MERGE_OLD_DIST="${data_m3}/var/config.env.dist" \
            GCM_MERGE_NEW_DIST="${mod_m3}/share/gcm/config.env.example" \
            mawk -f "${REPO_ROOT}/lib/config_merge.awk" \
            </dev/null >"${_awk_out}"
    fi
    cmp -s "${data_m3}/etc/config.env" "${_awk_out}" ||
        die "config_merge.awk output differed under ${_awk_flavor}"
done

# === 3. android/module/system/bin/gcm wrapper ===
sys_mod="${tmp_dir}/sys_mod"
sys_log="${tmp_dir}/sys_exec.log"
create_directory "${sys_mod}/bin"
printf '# placeholder gcm\n' >"${sys_mod}/bin/gcm"
cat >"${sys_mod}/bin/bash" <<EOF
#!/bin/sh
printf 'ENV:%s:%s:%s:%s:%s:%s:%s\n' "\${LD_PRELOAD:-UNSET}" \
    "\${LD_LIBRARY_PATH:-UNSET}" "\${BASH_ENV:-UNSET}" \
    "\${ANDROID_DNS_MODE:-UNSET}" "\${CURL_CA_BUNDLE:-UNSET}" \
    "\${SSL_CERT_FILE:-UNSET}" "\${SSL_CERT_DIR:-UNSET}" >>'${sys_log}'
for a in "\$@"; do
    printf 'ARG:%s\n' "\${a}" >>'${sys_log}'
done
EOF
chmod 0755 "${sys_mod}/bin/bash"

: >"${sys_log}"
LD_PRELOAD="/bad/preload.so" LD_LIBRARY_PATH="/bad/lib" \
    BASH_ENV="/bad/env.sh" ANDROID_DNS_MODE="local" \
    CURL_CA_BUNDLE="/bad/ca.pem" SSL_CERT_FILE="/bad/cert.pem" \
    SSL_CERT_DIR="/bad/certs" GCM_MOD_DIR="${sys_mod}" \
    sh "${REPO_ROOT}/android/module/system/bin/gcm" \
    config set WS_LOCATION "" $'O\'Reilly\nline2'
exp_sys_args="ENV:UNSET:UNSET:UNSET:UNSET:UNSET:UNSET:UNSET"$'\n'
exp_sys_args+="ARG:${sys_mod}/bin/gcm"$'\n'
exp_sys_args+=$'ARG:config\nARG:set\nARG:WS_LOCATION\nARG:\n'
exp_sys_args+=$'ARG:O\'Reilly\nline2'
_assert_eq "${exp_sys_args}" "$(<"${sys_log}")" \
    "system/bin/gcm strips unsafe env and preserves args verbatim"

# === 4. post-fs-data.sh, service.sh, action.sh, uninstall.sh ===
rt_mod="${tmp_dir}/rt_mod"
rt_data="${tmp_dir}/rt_data"
rt_log="${tmp_dir}/rt_gcm.log"
create_directory "${rt_mod}/bin" "${rt_data}/etc" "${rt_data}/var" \
    "${rt_data}/run"
cp -f "${REPO_ROOT}/android/module/post-fs-data.sh" "${rt_mod}/post-fs-data.sh"
cp -f "${REPO_ROOT}/android/module/service.sh" "${rt_mod}/service.sh"
cp -f "${REPO_ROOT}/android/module/action.sh" "${rt_mod}/action.sh"
cp -f "${REPO_ROOT}/android/module/uninstall.sh" "${rt_mod}/uninstall.sh"
chmod 0755 "${rt_mod}/post-fs-data.sh" "${rt_mod}/service.sh" \
    "${rt_mod}/action.sh" "${rt_mod}/uninstall.sh"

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

# 4b) service.sh: waits for boot+netd and honors enabled.
: >"${rt_log}"
rm -f "${mock_state}/gp_cnt" "${rt_data}/etc/enabled"
GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/service.sh"
_assert_eq "" "$(<"${rt_log}")" \
    "service.sh skips connect when enabled absent"

: >"${rt_log}"
rm -f "${mock_state}/gp_cnt"
printf '1\n' >"${rt_data}/etc/enabled"
GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/service.sh"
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

# 4d) uninstall.sh: falls back to disconnect --system, removes run dir,
# preserves config and state.
printf 'KEEP_CFG=1\n' >"${rt_data}/etc/config.env"
printf '{"keep":1}\n' >"${rt_data}/var/tunnels.json"
: >"${rt_data}/run/runtime_marker"
: >"${rt_log}"
: >"${mock_state}/fail_disconnect"
GCM_DATA_DIR="${rt_data}" _run_rt sh "${rt_mod}/uninstall.sh"
_assert_contains "$(<"${rt_log}")" "disconnect --system" \
    "uninstall.sh falls back to disconnect --system"
[[ ! -e "${rt_data}/run" ]] ||
    die "uninstall.sh did not remove run dir"
_assert_eq "KEEP_CFG=1" "$(<"${rt_data}/etc/config.env")" \
    "uninstall.sh preserves config.env"
_assert_eq '{"keep":1}' "$(<"${rt_data}/var/tunnels.json")" \
    "uninstall.sh preserves tunnels.json"

# === 5. release-android.yml artifact action versions ===
rel_wf="${REPO_ROOT}/.github/workflows/release-android.yml"
rel_wf_txt="$(<"${rel_wf}")"
_assert_contains "${rel_wf_txt}" "actions/upload-artifact@v7" \
    "release-android.yml uses actions/upload-artifact@v7"
_assert_contains "${rel_wf_txt}" "actions/download-artifact@v8" \
    "release-android.yml uses actions/download-artifact@v8"
_assert_eq "2" \
    "$(grep -Fc "uses: actions/download-artifact@v8" "${rel_wf}" || true)" \
    "release-android.yml uses actions/download-artifact@v8 for both ABIs"
_assert_not_contains "${rel_wf_txt}" "actions/upload-artifact@v4" \
    "release-android.yml has no actions/upload-artifact@v4 references"
_assert_not_contains "${rel_wf_txt}" "actions/download-artifact@v4" \
    "release-android.yml has no actions/download-artifact@v4 references"

printf 'All test_android_module_pack.sh tests passed.\n'
