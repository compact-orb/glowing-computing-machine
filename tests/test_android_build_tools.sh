#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools awk make python3 sed

# shellcheck disable=SC2034
tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
test_init_sandbox

# === 1. Docker dispatch even when host ANDROID_NDK_HOME exists ===
fake_ndk="${tmp_dir}/host_ndk"
create_directory "${fake_ndk}"
docker_log="${tmp_dir}/docker.log"
fake_docker="${tmp_dir}/fake_docker"
cat >"${fake_docker}" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>'${docker_log}'
exit 0
EOF
chmod 0755 "${fake_docker}"

ANDROID_NDK_HOME="${fake_ndk}" DOCKER="${fake_docker}" \
    "${REPO_ROOT}/android/build_tools.sh" --no-build-image --helper-only
docker_calls="$(<"${docker_log}")"
_assert_contains "${docker_calls}" "image inspect gcm-android-ndk:" \
    "build_tools inspects pinned NDK image even when host NDK exists"
_assert_contains "${docker_calls}" "--in-container --helper-only" \
    "build_tools re-execs in Docker with --in-container"

# --help documents --in-container and succeeds with missing/invalid manifest.
help_out="$("${REPO_ROOT}/android/build_tools.sh" --help)"
_assert_contains "${help_out}" "--in-container" \
    "build_tools --help documents --in-container"

missing_manifest="${tmp_dir}/no_such_deps.manifest"
help_missing="$(
    GCM_ANDROID_MANIFEST="${missing_manifest}" \
        "${REPO_ROOT}/android/build_tools.sh" --help
)"
_assert_contains "${help_missing}" "--in-container" \
    "build_tools --help succeeds when GCM_ANDROID_MANIFEST is missing"
help_short="$(
    GCM_ANDROID_MANIFEST="${missing_manifest}" \
        "${REPO_ROOT}/android/build_tools.sh" -h
)"
_assert_contains "${help_short}" "--in-container" \
    "build_tools -h succeeds when GCM_ANDROID_MANIFEST is missing"

bad_manifest="${tmp_dir}/bad_deps.manifest"
printf 'PKG broken_line\n' >"${bad_manifest}"
help_bad="$(
    GCM_ANDROID_MANIFEST="${bad_manifest}" \
        "${REPO_ROOT}/android/build_tools.sh" --help
)"
_assert_contains "${help_bad}" "--in-container" \
    "build_tools --help succeeds when GCM_ANDROID_MANIFEST is invalid"
help_bad_short="$(
    GCM_ANDROID_MANIFEST="${bad_manifest}" \
        "${REPO_ROOT}/android/build_tools.sh" -h
)"
_assert_contains "${help_bad_short}" "--in-container" \
    "build_tools -h succeeds when GCM_ANDROID_MANIFEST is invalid"

bad_manifest_err="${tmp_dir}/bad_manifest.err"
rc=0
GCM_ANDROID_MANIFEST="${missing_manifest}" \
    "${REPO_ROOT}/android/build_tools.sh" --verify-only \
    >/dev/null 2>"${bad_manifest_err}" || rc=$?
_assert_eq "1" "${rc}" \
    "build_tools --verify-only fails when GCM_ANDROID_MANIFEST is missing"
_assert_contains "$(<"${bad_manifest_err}")" "missing manifest" \
    "build_tools --verify-only reports missing manifest error"

# Direct --in-container fails cleanly when ANDROID_NDK_HOME is absent.
missing_ndk_err="${tmp_dir}/missing_ndk.err"
rc=0
ANDROID_NDK_HOME="${tmp_dir}/no_such_ndk" \
    "${REPO_ROOT}/android/build_tools.sh" --in-container \
    >/dev/null 2>"${missing_ndk_err}" || rc=$?
_assert_eq "1" "${rc}" "build_tools --in-container fails without NDK dir"
_assert_contains "$(<"${missing_ndk_err}")" "ANDROID_NDK_HOME does not exist" \
    "build_tools --in-container reports missing NDK dir"

# === 2. Manifest loading, Makefile parity, and versioned build stamps ===
(
    # shellcheck source=../android/build_tools.sh
    source "${REPO_ROOT}/android/build_tools.sh"

    _assert_eq "r27d" "${NDK_VER}" "manifest loads NDK_VER"
    _assert_eq "30" "${ANDROID_API}" "manifest loads default ANDROID_API"
    _assert_eq "gcm-android-ndk:r27d" "${IMAGE_NAME}" \
        "IMAGE_NAME derives from manifest NDK_VER"
    _assert_eq "19" "${#PKG_ARCHIVES[@]}" "manifest loads all 19 packages"
    _assert_contains "${PKG_ARCHIVES[wireguard_tools]:-}" "wireguard-tools-" \
        "manifest loads wireguard_tools archive"
    _assert_contains "${PKG_ARCHIVES[amneziawg_tools]:-}" "amneziawg-tools-" \
        "manifest loads amneziawg_tools archive"
    _assert_eq "cacert-2026-12-03.pem" "${CA_BUNDLE_FILE}" \
        "manifest loads pinned CA_BUNDLE_FILE"

    mk_image="$(
        printf '__print_img:\n\t@printf "%%s\\n" "$(IMAGE)"\n' |
            env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL \
                make --no-print-directory -C "${REPO_ROOT}/android" \
                -f Makefile -f - __print_img
    )"
    _assert_eq "${IMAGE_NAME}" "${mk_image}" \
        "android/Makefile IMAGE matches build_tools.sh IMAGE_NAME"

    # build_tools.sh and android/Makefile forward NDK_VER and NDK_SHA256.
    : >"${docker_log}"
    DOCKER="${fake_docker}" "${REPO_ROOT}/android/build_tools.sh" \
        --helper-only
    bt_build_calls="$(<"${docker_log}")"
    _assert_contains "${bt_build_calls}" "--build-arg NDK_VER=${NDK_VER}" \
        "build_tools.sh passes NDK_VER build-arg to docker build"
    _assert_contains "${bt_build_calls}" \
        "--build-arg NDK_SHA256=${NDK_SHA256}" \
        "build_tools.sh passes NDK_SHA256 build-arg to docker build"

    : >"${docker_log}"
    env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL \
        make --no-print-directory -C "${REPO_ROOT}/android" \
        DOCKER="${fake_docker}" image
    mk_build_calls="$(<"${docker_log}")"
    _assert_contains "${mk_build_calls}" "--build-arg NDK_VER=${NDK_VER}" \
        "android/Makefile passes NDK_VER build-arg to docker build"
    _assert_contains "${mk_build_calls}" \
        "--build-arg NDK_SHA256=${NDK_SHA256}" \
        "android/Makefile passes NDK_SHA256 build-arg to docker build"

    # Dockerfile.ndk declares ARG NDK_* before NDK RUN and copies
    # deps.manifest after the NDK RUN layer.
    python3 - "${REPO_ROOT}/android/Dockerfile.ndk" <<'PY'
import pathlib
import sys

lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
arg_ver = next(i for i, l in enumerate(lines, 1) if l.strip() == "ARG NDK_VER")
arg_sha = next(
    i for i, l in enumerate(lines, 1) if l.strip() == "ARG NDK_SHA256"
)
ndk_dl = next(
    i for i, l in enumerate(lines, 1) if "android-ndk-${NDK_VER}-linux.zip" in l
)
copy_manifest = next(
    i
    for i, l in enumerate(lines, 1)
    if l.strip() == "COPY deps.manifest /opt/deps.manifest"
)
pkg_loop = next(
    i for i, l in enumerate(lines, 1) if '$1=="PKG"' in l
)
assert arg_ver < ndk_dl and arg_sha < ndk_dl, (
    f"ARG NDK_* ({arg_ver}, {arg_sha}) must precede NDK RUN ({ndk_dl})"
)
assert ndk_dl < copy_manifest < pkg_loop, (
    f"COPY deps.manifest ({copy_manifest}) must appear after NDK RUN "
    f"({ndk_dl}) and before PKG download ({pkg_loop})"
)
PY

    # Versioned stamp invalidation on package bump and NDK_VER bump.
    BUILD_DIR="${tmp_dir}/stamps"
    create_directory "${BUILD_DIR}"
    if _stamp_done zlib; then
        die "zlib stamp should not exist initially"
    fi
    _mark_done zlib
    _stamp_done zlib || die "zlib stamp should exist after _mark_done"

    orig_zlib="${PKG_ARCHIVES[zlib]}"
    PKG_ARCHIVES[zlib]="zlib-9.9.9.tar.gz"
    if _stamp_done zlib; then
        die "zlib stamp should invalidate when package version changes"
    fi
    PKG_ARCHIVES[zlib]="${orig_zlib}"
    _stamp_done zlib || die "zlib stamp should match after restoring version"

    NDK_VER="r28a"
    if _stamp_done zlib; then
        die "zlib stamp should invalidate when NDK_VER changes"
    fi

    # === 3. _sed_must_change verified patch helper ===
    sed_f="${tmp_dir}/patch_target.txt"
    printf 'hello world\n' >"${sed_f}"
    chmod 0755 "${sed_f}"
    _sed_must_change "${sed_f}" 's/world/android/'
    _assert_eq "hello android" "$(<"${sed_f}")" \
        "_sed_must_change applies matching edit"
    [[ -x "${sed_f}" ]] ||
        die "_sed_must_change did not preserve executable permissions"

    sed_err="${tmp_dir}/sed_noop.err"
    sed_rc=0
    _sed_must_change "${sed_f}" 's/nonexistent/changed/' \
        2>"${sed_err}" || sed_rc=$?
    _assert_eq "1" "${sed_rc}" "_sed_must_change fails on no-op edit"
    _assert_contains "$(<"${sed_err}")" "${sed_f}" \
        "_sed_must_change prints affected filename on no-op"

    miss_rc=0
    _sed_must_change "${tmp_dir}/missing_file.txt" 's/a/b/' \
        2>/dev/null || miss_rc=$?
    _assert_eq "1" "${miss_rc}" "_sed_must_change fails on missing file"

    # === 4. _verify_abi and _verify_elf reject unknown ABIs & bad arch ===
    v_bin="${tmp_dir}/verify_stubs"
    create_directory "${v_bin}"
    cat >"${v_bin}/file" <<'EOF'
#!/usr/bin/env bash
default_out="ELF 64-bit LSB pie executable, ARM aarch64, dynamically linked"
printf '%s\n' "${MOCK_FILE_OUT:-${default_out}}"
EOF
    cat >"${v_bin}/readelf" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "-h" ]]; then
    printf '  Type: DYN (Position-Independent Executable file)\n'
    printf '  [Requesting program interpreter: /system/bin/linker64]\n'
else
    printf ' 0x0000000000000001 (NEEDED) Shared library: [libc.so]\n'
fi
EOF
    chmod 0755 "${v_bin}/file" "${v_bin}/readelf"

    dummy_elf="${tmp_dir}/dummy_elf"
    printf 'elf\n' >"${dummy_elf}"

    empty_arch_rc=0
    PATH="${v_bin}:${PATH}" _verify_elf "${dummy_elf}" "" 0 readelf \
        2>/dev/null || empty_arch_rc=$?
    _assert_eq "1" "${empty_arch_rc}" "_verify_elf rejects empty expect_arch"

    wrong_arch_rc=0
    bad_file_out="ELF 64-bit LSB, x86-64, dynamically linked"
    PATH="${v_bin}:${PATH}" MOCK_FILE_OUT="${bad_file_out}" \
        _verify_elf "${dummy_elf}" "ARM aarch64" 0 readelf \
        2>/dev/null || wrong_arch_rc=$?
    _assert_eq "1" "${wrong_arch_rc}" "_verify_elf rejects wrong architecture"

    PATH="${v_bin}:${PATH}" _verify_elf "${dummy_elf}" "ARM aarch64" 0 readelf
)

# --verify-only rejects unsupported ABI (e.g. armeabi-v7a).
bad_abi_err="${tmp_dir}/bad_abi.err"
abi_rc=0
ANDROID_ABIS="armeabi-v7a" \
    "${REPO_ROOT}/android/build_tools.sh" --verify-only \
    >/dev/null 2>"${bad_abi_err}" || abi_rc=$?
_assert_eq "1" "${abi_rc}" "build_tools --verify-only rejects armeabi-v7a"
_assert_contains "$(<"${bad_abi_err}")" "Unsupported ABI: armeabi-v7a" \
    "build_tools --verify-only prints unsupported ABI error"

# === 5. lint.sh rejects manifest drift and hardcoded Android versions ===
lint_repo="${tmp_dir}/lint_android_repo"
create_directory "${lint_repo}/bin" "${lint_repo}/lib" "${lint_repo}/systemd" \
    "${lint_repo}/tests" "${lint_repo}/examples" "${lint_repo}/android" \
    "${lint_repo}/control-server/src" "${lint_repo}/control-server/tests"
cp "${REPO_ROOT}/tests/lint.sh" "${lint_repo}/tests/lint.sh"
chmod 0755 "${lint_repo}/tests/lint.sh"
cp "${REPO_ROOT}/android/deps.manifest" "${lint_repo}/android/deps.manifest"
cp "${REPO_ROOT}/android/Makefile" "${lint_repo}/android/Makefile"
cp "${REPO_ROOT}/android/Dockerfile.ndk" "${lint_repo}/android/Dockerfile.ndk"
cp "${REPO_ROOT}/android/build_tools.sh" "${lint_repo}/android/build_tools.sh"

mini_bin="${tmp_dir}/lint_mini_bin"
create_directory "${mini_bin}"
for cmd in bash env find realpath sort; do
    cmd_p="$(command -v "${cmd}" 2>/dev/null || true)"
    [[ -n "${cmd_p}" ]] && ln -s "${cmd_p}" "${mini_bin}/${cmd}"
done
py_exe="$(python3 -c 'import sys; print(sys.executable)')"
ln -s "${py_exe}" "${mini_bin}/python3"

# Clean copy passes.
clean_out="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)"
_assert_contains "${clean_out}" "lint.sh finished cleanly." \
    "lint.sh accepts clean android manifest and build files"

# Hardcoded image tag in android/Makefile is rejected.
printf 'IMAGE ?= gcm-android-ndk:r27d\n' >"${lint_repo}/android/Makefile"
drift_rc=0
drift_out="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" ||
    drift_rc=$?
_assert_eq "1" "${drift_rc}" "lint.sh rejects hardcoded NDK tag in Makefile"
_assert_contains "${drift_out}" "hardcoded NDK tag or tarball literal" \
    "lint.sh prints hardcoded NDK tag diagnostic"
cp "${REPO_ROOT}/android/Makefile" "${lint_repo}/android/Makefile"

# Hardcoded tarball in android/Dockerfile.ndk is rejected.
printf 'RUN echo zlib-1.3.1.tar.gz\n' >"${lint_repo}/android/Dockerfile.ndk"
drift_rc=0
drift_out="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" ||
    drift_rc=$?
_assert_eq "1" "${drift_rc}" "lint.sh rejects hardcoded tarball in Dockerfile"
_assert_contains "${drift_out}" "hardcoded NDK tag or tarball literal" \
    "lint.sh prints hardcoded tarball diagnostic"
cp "${REPO_ROOT}/android/Dockerfile.ndk" "${lint_repo}/android/Dockerfile.ndk"

# Invalid SHA-256 length in android/deps.manifest is rejected.
sed 's/^NDK_SHA256=.*/NDK_SHA256=deadbeef/' \
    "${REPO_ROOT}/android/deps.manifest" >"${lint_repo}/android/deps.manifest"
drift_rc=0
drift_out="$(PATH="${mini_bin}" "${lint_repo}/tests/lint.sh" 2>&1)" ||
    drift_rc=$?
_assert_eq "1" "${drift_rc}" "lint.sh rejects short SHA-256 in deps.manifest"
_assert_contains "${drift_out}" "invalid SHA-256 for 'NDK_SHA256'" \
    "lint.sh prints invalid SHA-256 diagnostic"

printf 'PASS: test_android_build_tools.sh tests verified.\n'
