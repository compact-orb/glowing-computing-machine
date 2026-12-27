#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${SCRIPT_DIR}/out"
SRC_CACHE="${ANDROID_SRC_CACHE:-/opt/src}"
ANDROID_API="${ANDROID_API:-30}"
ANDROID_ABIS="${ANDROID_ABIS:-arm64-v8a x86_64}"
IMAGE_NAME="${GCM_NDK_IMAGE:-gcm-android-ndk:r27d}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

HELPER_ONLY=0
NO_BUILD_IMAGE=0
VERIFY_ONLY=0
IN_CONTAINER=0

_usage() {
    cat <<'EOF'
Usage: android/build_tools.sh [options]

Options:
  --helper-only      Build only gcm-android-helper
  --no-build-image   Skip rebuilding the NDK Docker image
  --verify-only      Verify staged tool binaries without rebuilding
  -h, --help         Show this help message
EOF
}

while (($# > 0)); do
    case "$1" in
    --helper-only)
        HELPER_ONLY=1
        ;;
    --no-build-image)
        NO_BUILD_IMAGE=1
        ;;
    --verify-only)
        VERIFY_ONLY=1
        ;;
    --in-container)
        IN_CONTAINER=1
        ;;
    --help | -h)
        _usage
        exit 0
        ;;
    *)
        printf 'Unknown option: %s\n' "$1" >&2
        _usage >&2
        exit 1
        ;;
    esac
    shift
done

_reexec_in_docker() {
    local docker_bin="${DOCKER:-docker}"
    local -a extra_args=()
    ((HELPER_ONLY == 1)) && extra_args+=(--helper-only)
    if ((NO_BUILD_IMAGE == 0)) ||
        ! "${docker_bin}" image inspect "${IMAGE_NAME}" >/dev/null 2>&1; then
        "${docker_bin}" build -t "${IMAGE_NAME}" \
            -f "${SCRIPT_DIR}/Dockerfile.ndk" "${SCRIPT_DIR}"
    fi
    exec "${docker_bin}" run --rm \
        --user "$(id -u):$(id -g)" \
        -e "ANDROID_ABIS=${ANDROID_ABIS}" \
        -e "ANDROID_API=${ANDROID_API}" \
        -e "HOME=/tmp" \
        -e "JOBS=${JOBS}" \
        -v "${REPO_ROOT}:/work" \
        "${IMAGE_NAME}" \
        /work/android/build_tools.sh --in-container "${extra_args[@]}"
}

_setup_abi_env() {
    local abi="$1"
    ABI="${abi}"
    case "${abi}" in
    arm64-v8a)
        TARGET_TRIPLET="aarch64-linux-android"
        SSL_TARGET="android-arm64"
        EXPECT_FILE_RE="ARM aarch64"
        ;;
    x86_64)
        TARGET_TRIPLET="x86_64-linux-android"
        SSL_TARGET="android-x86_64"
        EXPECT_FILE_RE="x86-64"
        ;;
    *)
        printf 'Unsupported ABI: %s\n' "${abi}" >&2
        exit 1
        ;;
    esac

    TOOLCHAIN="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64"
    DEP_DIR="${OUT_DIR}/deps/${abi}"
    BUILD_DIR="${OUT_DIR}/build/${abi}"
    STAGE_DIR="${OUT_DIR}/staging/${abi}"

    mkdir -p "${DEP_DIR}/lib/pkgconfig" "${DEP_DIR}/include" \
        "${BUILD_DIR}" "${STAGE_DIR}/bin" \
        "${STAGE_DIR}/libexec/coreutils" "${STAGE_DIR}/etc/ssl/certs"

    export CC="${TOOLCHAIN}/bin/${TARGET_TRIPLET}${ANDROID_API}-clang"
    export CXX="${TOOLCHAIN}/bin/${TARGET_TRIPLET}${ANDROID_API}-clang++"
    export AR="${TOOLCHAIN}/bin/llvm-ar"
    export RANLIB="${TOOLCHAIN}/bin/llvm-ranlib"
    export STRIP="${TOOLCHAIN}/bin/llvm-strip"
    export NM="${TOOLCHAIN}/bin/llvm-nm"
    export READELF="${TOOLCHAIN}/bin/llvm-readelf"
    export LD="${TOOLCHAIN}/bin/ld.lld"

    export CFLAGS="-O2 -fPIC -ffunction-sections -fdata-sections"
    CFLAGS+=" -D_FORTIFY_SOURCE=2 -fstack-protector-strong"
    CFLAGS+=" -I${DEP_DIR}/include"
    export CXXFLAGS="${CFLAGS}"
    export CPPFLAGS="-I${DEP_DIR}/include"
    export LDFLAGS="-L${DEP_DIR}/lib -Wl,-z,now -Wl,-z,relro"
    LDFLAGS+=" -Wl,--as-needed -Wl,--gc-sections"
    export PKG_CONFIG_LIBDIR="${DEP_DIR}/lib/pkgconfig"
    export PKG_CONFIG_PATH=""
}

_stamp_done() {
    [[ -f "${BUILD_DIR}/.stamp_${1}_api${ANDROID_API}" ]]
}

_mark_done() {
    touch "${BUILD_DIR}/.stamp_${1}_api${ANDROID_API}"
}

_unpack() {
    local pkg="$1"
    local archive="${SRC_CACHE}/$2"
    local work="${BUILD_DIR}/src/${pkg}"
    if [[ ! -f "${archive}" ]]; then
        printf 'Missing source archive: %s\n' "${archive}" >&2
        exit 1
    fi
    rm -rf "${work}"
    mkdir -p "${work}"
    tar -xf "${archive}" -C "${work}" --strip-components=1
    printf '%s\n' "${work}"
}

_remove_shared_deps() {
    rm -f "${DEP_DIR}"/lib/*.so "${DEP_DIR}"/lib/*.so.* 2>/dev/null || true
}

_build_helper() {
    printf '[%s] Building gcm-android-helper...\n' "${ABI}"
    "${CC}" -std=c11 -O2 -Wall -Wextra -Werror \
        -ffunction-sections -fdata-sections \
        -D_FORTIFY_SOURCE=2 -fPIE -fstack-protector-strong -pie \
        -Wl,-z,now -Wl,-z,relro -Wl,--gc-sections \
        "${SCRIPT_DIR}/src/gcm_android_helper.c" \
        -ldl -o "${STAGE_DIR}/bin/gcm-android-helper"
}

_build_zlib() {
    _stamp_done zlib && return 0
    printf '[%s] Building zlib...\n' "${ABI}"
    local src
    src="$(_unpack zlib zlib-1.3.1.tar.gz)"
    (
        cd "${src}"
        CHOST="${TARGET_TRIPLET}" ./configure \
            --prefix="${DEP_DIR}" \
            --static
        make -j"${JOBS}"
        make install
    )
    _remove_shared_deps
    _mark_done zlib
}

_build_openssl() {
    _stamp_done openssl && return 0
    printf '[%s] Building openssl...\n' "${ABI}"
    local src
    src="$(_unpack openssl openssl-3.4.1.tar.gz)"
    (
        cd "${src}"
        export ANDROID_NDK_ROOT="${ANDROID_NDK_HOME}"
        export PATH="${TOOLCHAIN}/bin:${PATH}"
        ./Configure "${SSL_TARGET}" "-D__ANDROID_API__=${ANDROID_API}" \
            --openssldir=/data/adb/modules/gcm/etc/ssl \
            --prefix="${DEP_DIR}" \
            no-comp no-deprecated no-docs no-dtls no-engine no-legacy \
            no-psk no-shared no-srp no-ssl3 no-tests no-tls1 no-tls1_1 \
            no-ts
        make -j"${JOBS}"
        make install_sw
    )
    cp -f "${DEP_DIR}/bin/openssl" "${STAGE_DIR}/bin/openssl"
    _remove_shared_deps
    _mark_done openssl
}

_build_nghttp2() {
    _stamp_done nghttp2 && return 0
    printf '[%s] Building nghttp2...\n' "${ABI}"
    local src
    src="$(_unpack nghttp2 nghttp2-1.65.0.tar.xz)"
    (
        cd "${src}"
        ./configure \
            --disable-shared \
            --enable-lib-only \
            --enable-static \
            --host="${TARGET_TRIPLET}" \
            --prefix="${DEP_DIR}"
        make -j"${JOBS}"
        make install
    )
    _remove_shared_deps
    _mark_done nghttp2
}

_build_curl() {
    _stamp_done curl && return 0
    printf '[%s] Building curl...\n' "${ABI}"
    local src
    src="$(_unpack curl curl-8.12.1.tar.xz)"
    local ca_file="/data/adb/modules/gcm/etc/ssl/certs/ca-certificates.crt"
    (
        cd "${src}"
        LIBS="-ldl" ./configure \
            --disable-ares \
            --disable-ldap \
            --disable-ldaps \
            --disable-shared \
            --enable-static \
            --enable-threaded-resolver \
            --host="${TARGET_TRIPLET}" \
            --prefix="${DEP_DIR}" \
            --with-ca-bundle="${ca_file}" \
            --with-ca-path=/apex/com.android.conscrypt/cacerts \
            --with-nghttp2="${DEP_DIR}" \
            --with-openssl="${DEP_DIR}" \
            --with-zlib="${DEP_DIR}" \
            --without-brotli \
            --without-libidn2 \
            --without-libpsl \
            --without-zstd
        make -j"${JOBS}"
        make install
    )
    cp -f "${DEP_DIR}/bin/curl" "${STAGE_DIR}/bin/curl"
    _remove_shared_deps
    _mark_done curl
}

_build_oniguruma() {
    _stamp_done oniguruma && return 0
    printf '[%s] Building oniguruma...\n' "${ABI}"
    local src
    src="$(_unpack oniguruma onig-6.9.10.tar.gz)"
    (
        cd "${src}"
        ./configure \
            --disable-shared \
            --enable-static \
            --host="${TARGET_TRIPLET}" \
            --prefix="${DEP_DIR}"
        make -j"${JOBS}"
        make install
    )
    _remove_shared_deps
    _mark_done oniguruma
}

_build_jq() {
    _stamp_done jq && return 0
    printf '[%s] Building jq...\n' "${ABI}"
    local src
    src="$(_unpack jq jq-1.7.1.tar.gz)"
    (
        cd "${src}"
        ./configure \
            --disable-docs \
            --disable-shared \
            --disable-valgrind \
            --enable-static \
            --host="${TARGET_TRIPLET}" \
            --prefix="${DEP_DIR}" \
            --with-oniguruma="${DEP_DIR}"
        make -j"${JOBS}"
        make install
    )
    cp -f "${DEP_DIR}/bin/jq" "${STAGE_DIR}/bin/jq"
    _remove_shared_deps
    _mark_done jq
}

_build_bash() {
    _stamp_done bash && return 0
    printf '[%s] Building bash...\n' "${ABI}"
    local src
    src="$(_unpack bash bash-5.2.37.tar.gz)"
    (
        cd "${src}"
        CFLAGS="${CFLAGS} -Wno-implicit-function-declaration" \
            ac_cv_func_eaccess=no \
            ac_cv_func_faccessat=no \
            ac_cv_func_setvbuf_reversed=no \
            bash_cv_func_sigsetjmp=present \
            bash_cv_getcwd_malloc=yes \
            bash_cv_job_control_missing=present \
            bash_cv_sys_named_pipes=present \
            bash_cv_unusable_rtsigs=no \
            ./configure \
            --disable-nls \
            --host="${TARGET_TRIPLET}" \
            --prefix=/data/adb/modules/gcm \
            --without-bash-malloc
        make -j"${JOBS}"
    )
    cp -f "${src}/bash" "${STAGE_DIR}/bin/bash"
    _mark_done bash
}

_build_coreutils() {
    _stamp_done coreutils && return 0
    printf '[%s] Building coreutils...\n' "${ABI}"
    local src dest
    src="$(_unpack coreutils coreutils-9.6.tar.xz)"
    dest="${BUILD_DIR}/dest_coreutils"
    rm -rf "${dest}"
    (
        cd "${src}"
        FORCE_UNSAFE_CONFIGURE=1 ./configure \
            --disable-acl \
            --disable-libcap \
            --disable-nls \
            --disable-xattr \
            --enable-install-program=stdbuf \
            --enable-no-install-program=hostid \
            --enable-single-binary=symlinks \
            --host="${TARGET_TRIPLET}" \
            --libexecdir=/data/adb/modules/gcm/libexec \
            --prefix=/data/adb/modules/gcm \
            --without-gmp \
            --without-openssl \
            --without-selinux
        sed -i '/src\/libsinglebin_hostid\.a/d' Makefile
        make -j"${JOBS}"
        make DESTDIR="${dest}" install
    )
    cp -a "${dest}/data/adb/modules/gcm/bin/." "${STAGE_DIR}/bin/"
    cp -f "${dest}/data/adb/modules/gcm/libexec/coreutils/libstdbuf.so" \
        "${STAGE_DIR}/libexec/coreutils/libstdbuf.so"
    _mark_done coreutils
}

_build_grep() {
    _stamp_done grep && return 0
    printf '[%s] Building grep...\n' "${ABI}"
    local src
    src="$(_unpack grep grep-3.11.tar.xz)"
    (
        cd "${src}"
        ./configure \
            --disable-nls \
            --disable-perl-regexp \
            --host="${TARGET_TRIPLET}" \
            --prefix=/data/adb/modules/gcm
        make -j"${JOBS}"
    )
    cp -f "${src}/src/grep" "${STAGE_DIR}/bin/grep"
    _mark_done grep
}

_build_diffutils() {
    _stamp_done diffutils && return 0
    printf '[%s] Building diffutils (cmp)...\n' "${ABI}"
    local src
    src="$(_unpack diffutils diffutils-3.10.tar.xz)"
    (
        cd "${src}"
        sed -i 's/\btimezone_t\b/gl_timezone_t/g' \
            lib/time.in.h lib/time_rz.c lib/nstrftime.c lib/strftime.h
        gl_cv_func_tzalloc=no ac_cv_type_timezone_t=no \
            ./configure \
            --disable-nls \
            --host="${TARGET_TRIPLET}" \
            --prefix=/data/adb/modules/gcm
        make -j"${JOBS}" -C lib
        make -C src version.h paths.h
        make -j"${JOBS}" -C src cmp
    )
    cp -f "${src}/src/cmp" "${STAGE_DIR}/bin/cmp"
    _mark_done diffutils
}

_build_gawk() {
    _stamp_done gawk && return 0
    printf '[%s] Building gawk...\n' "${ABI}"
    local src
    src="$(_unpack gawk gawk-5.3.1.tar.xz)"
    (
        cd "${src}"
        ax_cv_check_cflags___no_pie=no \
            ./configure \
            --disable-mpfr \
            --disable-nls \
            --disable-pma \
            --host="${TARGET_TRIPLET}" \
            --prefix=/data/adb/modules/gcm \
            --without-readline
        make -j"${JOBS}"
    )
    cp -f "${src}/gawk" "${STAGE_DIR}/bin/gawk"
    ln -sf gawk "${STAGE_DIR}/bin/awk"
    _mark_done gawk
}

_build_libmnl() {
    _stamp_done libmnl && return 0
    printf '[%s] Building libmnl...\n' "${ABI}"
    local src
    src="$(_unpack libmnl libmnl-1.0.5.tar.bz2)"
    (
        cd "${src}"
        ./configure \
            --disable-shared \
            --enable-static \
            --host="${TARGET_TRIPLET}" \
            --prefix="${DEP_DIR}"
        make -j"${JOBS}"
        make install
    )
    _remove_shared_deps
    _mark_done libmnl
}

_build_iproute2() {
    _stamp_done iproute2 && return 0
    printf '[%s] Building iproute2 (ip, ss)...\n' "${ABI}"
    local src
    src="$(_unpack iproute2 iproute2-6.13.0.tar.xz)"
    (
        cd "${src}"
        cat >bionic_compat.h <<'EOF'
#include <string.h>
#ifndef strdupa
#define strdupa(s) ({ \
    const char *_s = (s); \
    size_t _l = strlen(_s) + 1; \
    char *_d = (char *)__builtin_alloca(_l); \
    memcpy(_d, _s, _l); \
    _d; \
})
#endif
static inline char *getpass(const char *prompt)
{
    (void)prompt;
    return (char *)"";
}
EOF
        HOSTCC=gcc PKG_CONFIG=pkg-config ./configure
        rm -f include/uapi/linux/in.h \
            include/uapi/linux/in6.h \
            include/uapi/linux/libc-compat.h
        local u_cast='(const struct in6_addr *)addr->data'
        local a_cast='(const struct in6_addr *)a->data'
        local s_unspec='IN6_IS_ADDR_UNSPECIFIED'
        local s_mcast='IN6_IS_ADDR_MULTICAST'
        sed -i \
            -e "s/${s_unspec}(addr->data)/${s_unspec}(${u_cast})/g" \
            -e "s/${s_mcast}(addr->data)/${s_mcast}(${u_cast})/g" \
            lib/utils.c
        sed -i \
            -e "s/${s_mcast}(a->data)/${s_mcast}(${a_cast})/g" \
            ip/ipaddress.c
        sed -i \
            -e '/^HAVE_ELF/d' \
            -e '/^HAVE_SELINUX/d' \
            -e '/^HAVE_CAP/d' \
            -e '/^HAVE_BERKELEY_DB/d' \
            -e '/^HAVE_TIRPC/d' \
            -e '/^HAVE_XT/d' \
            config.mk
        cat >>config.mk <<'EOF'
HAVE_ELF:=n
HAVE_SELINUX:=n
HAVE_CAP:=n
HAVE_BERKELEY_DB:=n
HAVE_TIRPC:=n
HAVE_XT:=n
EOF
        sed -i 's/^TARGETS=.*/TARGETS=ss/' misc/Makefile
        make -j"${JOBS}" \
            AR="${AR}" \
            CC="${CC}" \
            EXTRA_CFLAGS="${CFLAGS} -include ${src}/bionic_compat.h" \
            HOSTCC=gcc \
            LDFLAGS="${LDFLAGS}" \
            NETNS_RUN_DIR=/data/adb/gcm/run/netns \
            SHARED_LIBS=n \
            SUBDIRS="lib ip misc"
    )
    cp -f "${src}/ip/ip" "${STAGE_DIR}/bin/ip"
    cp -f "${src}/misc/ss" "${STAGE_DIR}/bin/ss"
    _mark_done iproute2
}

_build_util_linux() {
    _stamp_done util_linux && return 0
    printf '[%s] Building util-linux (flock, nsenter)...\n' "${ABI}"
    local src
    src="$(_unpack util_linux util-linux-2.40.4.tar.xz)"
    (
        cd "${src}"
        local sed_expr='/enable_flock=\$ul_default_estate/{'
        sed_expr+='s/\$ul_default_estate/yes/;N;N;N;'
        sed_expr+='s/if test "x\$ul_default_estate" = xno;/if false;/}'
        sed -i "${sed_expr}" configure
        ./configure \
            --disable-all-programs \
            --disable-nls \
            --disable-shared \
            --enable-nsenter \
            --enable-static \
            --host="${TARGET_TRIPLET}" \
            --prefix=/data/adb/modules/gcm \
            --without-audit \
            --without-btrfs \
            --without-cryptsetup \
            --without-libz \
            --without-ncurses \
            --without-python \
            --without-readline \
            --without-selinux \
            --without-systemd \
            --without-tinfo \
            --without-udev
        make -j"${JOBS}" flock nsenter
    )
    cp -f "${src}/flock" "${STAGE_DIR}/bin/flock"
    cp -f "${src}/nsenter" "${STAGE_DIR}/bin/nsenter"
    _mark_done util_linux
}

_build_expat() {
    _stamp_done expat && return 0
    printf '[%s] Building expat...\n' "${ABI}"
    local src
    src="$(_unpack expat expat-2.7.1.tar.xz)"
    (
        cd "${src}"
        ./configure \
            --disable-shared \
            --enable-static \
            --host="${TARGET_TRIPLET}" \
            --prefix="${DEP_DIR}" \
            --without-docbook \
            --without-examples \
            --without-tests
        make -j"${JOBS}"
        make install
    )
    _remove_shared_deps
    _mark_done expat
}

_build_libevent() {
    _stamp_done libevent && return 0
    printf '[%s] Building libevent...\n' "${ABI}"
    local src
    src="$(_unpack libevent libevent-2.1.12-stable.tar.gz)"
    (
        cd "${src}"
        ./configure \
            --disable-libevent-regress \
            --disable-openssl \
            --disable-samples \
            --disable-shared \
            --enable-static \
            --host="${TARGET_TRIPLET}" \
            --prefix="${DEP_DIR}"
        make -j"${JOBS}"
        make install
    )
    _remove_shared_deps
    _mark_done libevent
}

_build_unbound() {
    _stamp_done unbound && return 0
    printf '[%s] Building unbound...\n' "${ABI}"
    local src
    src="$(_unpack unbound unbound-1.22.0.tar.gz)"
    (
        cd "${src}"
        ./configure \
            --disable-dsa \
            --disable-gost \
            --disable-shared \
            --enable-static \
            --host="${TARGET_TRIPLET}" \
            --prefix=/data/adb/modules/gcm \
            --with-libevent="${DEP_DIR}" \
            --with-libexpat="${DEP_DIR}" \
            --with-ssl="${DEP_DIR}"
        make -j"${JOBS}" unbound unbound-checkconf
    )
    cp -f "${src}/unbound" "${STAGE_DIR}/bin/unbound"
    cp -f "${src}/unbound-checkconf" "${STAGE_DIR}/bin/unbound-checkconf"
    _mark_done unbound
}

_install_ca_bundle() {
    local ca_src="/etc/ssl/certs/ca-certificates.crt"
    if [[ ! -r "${ca_src}" ]]; then
        printf 'ERROR: missing CA bundle %s\n' "${ca_src}" >&2
        exit 1
    fi
    cp -f "${ca_src}" "${STAGE_DIR}/etc/ssl/certs/ca-certificates.crt"
    chmod 0644 "${STAGE_DIR}/etc/ssl/certs/ca-certificates.crt"
}

_strip_abi() {
    local f
    for f in "${STAGE_DIR}/bin"/*; do
        [[ -L "${f}" || ! -f "${f}" ]] && continue
        "${STRIP}" --strip-all "${f}"
        chmod 0755 "${f}"
    done
    "${STRIP}" --strip-unneeded \
        "${STAGE_DIR}/libexec/coreutils/libstdbuf.so"
    chmod 0755 "${STAGE_DIR}/libexec/coreutils/libstdbuf.so"
}

_verify_elf() {
    local path="$1"
    local expect_arch="$2"
    local is_so="$3"
    local readelf_bin="$4"
    local f_out d_out h_out needed

    f_out="$(file -b "${path}")"
    if [[ "${f_out}" != *"${expect_arch}"* ]]; then
        printf 'FAIL (%s): unexpected arch in file: %s\n' \
            "${path}" "${f_out}" >&2
        return 1
    fi
    if [[ "${f_out}" == *"statically linked"* ]]; then
        printf 'FAIL (%s): static binary forbidden: %s\n' \
            "${path}" "${f_out}" >&2
        return 1
    fi
    if [[ "${f_out}" != *"dynamically linked"* ]]; then
        printf 'FAIL (%s): expected dynamically linked ELF: %s\n' \
            "${path}" "${f_out}" >&2
        return 1
    fi
    if ((is_so == 0)); then
        h_out="$("${readelf_bin}" -h -l "${path}")"
        if [[ "${h_out}" != *"Type:"*"DYN"* ]]; then
            printf 'FAIL (%s): expected PIE (ET_DYN) executable\n' \
                "${path}" >&2
            return 1
        fi
        if [[ "${h_out}" != *"/system/bin/linker64"* ]]; then
            printf 'FAIL (%s): missing /system/bin/linker64 PT_INTERP\n' \
                "${path}" >&2
            return 1
        fi
    fi

    d_out="$("${readelf_bin}" -d "${path}")"
    while IFS= read -r needed; do
        [[ -n "${needed}" ]] || continue
        case "${needed}" in
        libc.so | libdl.so | libm.so) ;;
        *)
            printf 'FAIL (%s): unexpected DT_NEEDED library: %s\n' \
                "${path}" "${needed}" >&2
            return 1
            ;;
        esac
    done < <(
        printf '%s\n' "${d_out}" |
            sed -n 's/.*(NEEDED).*Shared library: \[\(.*\)\].*/\1/p'
    )
}

_verify_abi() {
    local abi="$1"
    local stage="${OUT_DIR}/staging/${abi}"
    local expect_arch="" readelf_bin="readelf"
    case "${abi}" in
    arm64-v8a) expect_arch="ARM aarch64" ;;
    x86_64) expect_arch="x86-64" ;;
    esac
    local llvm_re="${ANDROID_NDK_HOME:-}/toolchains/llvm/prebuilt/linux-x86_64"
    llvm_re+="/bin/llvm-readelf"
    if [[ -x "${llvm_re}" ]]; then
        readelf_bin="${llvm_re}"
    fi

    local -a req_bins=(
        '[' awk base64 basename bash cat chmod cmp cp curl cut dirname env
        flock fold gawk grep gcm-android-helper head id install ip jq mkdir
        mkfifo mktemp mv nsenter openssl printf realpath rm sleep sort ss
        stat stdbuf sync test tr unbound unbound-checkconf wc
    )
    local b
    for b in "${req_bins[@]}"; do
        if [[ ! -e "${stage}/bin/${b}" ]]; then
            printf 'FAIL (%s): missing bin/%s\n' "${abi}" "${b}" >&2
            return 1
        fi
    done

    local req_files=(
        "libexec/coreutils/libstdbuf.so"
        "etc/ssl/certs/ca-certificates.crt"
    )
    local rf
    for rf in "${req_files[@]}"; do
        if [[ ! -s "${stage}/${rf}" ]]; then
            printf 'FAIL (%s): missing %s\n' "${abi}" "${rf}" >&2
            return 1
        fi
    done

    local -a check_bins=(
        bash cmp coreutils grep gawk jq curl openssl ip ss flock nsenter
        unbound unbound-checkconf gcm-android-helper
    )
    for b in "${check_bins[@]}"; do
        _verify_elf "${stage}/bin/${b}" "${expect_arch}" 0 "${readelf_bin}"
    done
    _verify_elf "${stage}/libexec/coreutils/libstdbuf.so" \
        "${expect_arch}" 1 "${readelf_bin}"

    printf 'PASS (%s): all binaries verified (dynamic Bionic only)\n' "${abi}"
}

main() {
    local -a abi_list=()
    IFS=' ' read -r -a abi_list <<<"${ANDROID_ABIS}"
    if ((VERIFY_ONLY == 1)); then
        local abi
        for abi in "${abi_list[@]}"; do
            _verify_abi "${abi}"
        done
        return 0
    fi

    if ((IN_CONTAINER == 0)) &&
        [[ ! -d "${ANDROID_NDK_HOME:-/opt/android-ndk}" ]]; then
        _reexec_in_docker
    fi

    : "${ANDROID_NDK_HOME:=/opt/android-ndk}"
    local abi
    for abi in "${abi_list[@]}"; do
        _setup_abi_env "${abi}"
        _build_helper
        if ((HELPER_ONLY == 0)); then
            _build_zlib
            _build_openssl
            _build_nghttp2
            _build_curl
            _build_oniguruma
            _build_jq
            _build_bash
            _build_coreutils
            _build_grep
            _build_diffutils
            _build_gawk
            _build_libmnl
            _build_iproute2
            _build_util_linux
            _build_expat
            _build_libevent
            _build_unbound
            _install_ca_bundle
            _strip_abi
            _verify_abi "${abi}"
        else
            "${STRIP}" --strip-all "${STAGE_DIR}/bin/gcm-android-helper"
            _verify_elf "${STAGE_DIR}/bin/gcm-android-helper" \
                "${EXPECT_FILE_RE}" 0 "${READELF}"
        fi
    done
}

main "$@"
