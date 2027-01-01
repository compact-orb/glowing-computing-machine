#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
STAGE_ROOT="${GCM_ANDROID_STAGING_ROOT:-${SCRIPT_DIR}/out/staging}"
ABIS="${ANDROID_ABIS:-arm64-v8a x86_64}"
VERSION=""
VERSION_CODE=""
OUTPUT=""

_usage() {
    cat <<'EOF'
Usage: android/pack_module.sh [options]

Options:
  --abis <list>          Space-separated ABIs (default: "arm64-v8a x86_64")
  --output <path>        Output ZIP path (default: dist/gcm-android-<ver>.zip)
  --version <ver>        Override module version (default: git tag/hash)
  --version-code <num>   Override numeric versionCode
  -h, --help             Show this help message
EOF
}

while (($# > 0)); do
    case "$1" in
    --abis)
        (($# >= 2)) || {
            printf 'Missing argument for %s\n' "$1" >&2
            exit 1
        }
        ABIS="$2"
        shift 2
        ;;
    --output)
        (($# >= 2)) || {
            printf 'Missing argument for %s\n' "$1" >&2
            exit 1
        }
        OUTPUT="$2"
        shift 2
        ;;
    --version)
        (($# >= 2)) && [[ -n "$2" ]] || {
            printf 'Missing argument for %s\n' "$1" >&2
            exit 1
        }
        VERSION="$2"
        shift 2
        ;;
    --version-code)
        (($# >= 2)) && [[ -n "$2" ]] || {
            printf 'Missing argument for %s\n' "$1" >&2
            exit 1
        }
        VERSION_CODE="$2"
        shift 2
        ;;
    -h | --help)
        _usage
        exit 0
        ;;
    *)
        printf 'Unknown option: %s\n' "$1" >&2
        _usage >&2
        exit 1
        ;;
    esac
done

_derive_version() {
    local v=""
    if [[ -e "${REPO_ROOT}/.git" ]] && command -v git >/dev/null 2>&1 &&
        git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
        v="$(git -C "${REPO_ROOT}" describe --tags 2>/dev/null || true)"
        if [[ -z "${v}" ]]; then
            v="$(
                git -C "${REPO_ROOT}" rev-parse --short HEAD \
                    2>/dev/null || true
            )"
        fi
    fi
    if [[ -z "${v}" ]]; then
        printf 'ERROR: unable to determine version from git; ' >&2
        printf 'pass --version.\n' >&2
        return 1
    fi
    printf '%s\n' "${v}"
}

_derive_version_code() {
    local ver="$1"
    if [[ "${ver}" =~ ^v?([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
        local maj="${BASH_REMATCH[1]}"
        local min="${BASH_REMATCH[2]}"
        local pat="${BASH_REMATCH[3]}"
        local code=$((10#${maj} * 10000 + 10#${min} * 100 + 10#${pat}))
        ((code < 1)) && code=1
        printf '%d\n' "${code}"
        return 0
    fi
    printf '1\n'
}

command -v zip >/dev/null 2>&1 || {
    printf 'ERROR: zip is required to package the Android module.\n' >&2
    exit 1
}

if [[ -z "${VERSION}" ]]; then
    VERSION="$(_derive_version)"
fi
if [[ "${VERSION}" == *[$'/|\n\r&\\']* ]]; then
    printf 'ERROR: invalid characters in version "%s"\n' "${VERSION}" >&2
    exit 1
fi
if [[ -z "${VERSION_CODE}" ]]; then
    VERSION_CODE="$(_derive_version_code "${VERSION}")"
fi
if [[ ! "${VERSION_CODE}" =~ ^[1-9][0-9]*$ ]]; then
    printf 'ERROR: invalid versionCode "%s"\n' "${VERSION_CODE}" >&2
    exit 1
fi
if [[ -z "${OUTPUT}" ]]; then
    OUTPUT="${REPO_ROOT}/dist/gcm-android-${VERSION}.zip"
fi

local_abis=()
IFS=' ' read -r -a local_abis <<<"${ABIS}"
((${#local_abis[@]} > 0)) || {
    printf 'ERROR: no ABIs specified.\n' >&2
    exit 1
}

for abi in "${local_abis[@]}"; do
    abi_dir="${STAGE_ROOT}/${abi}"
    for req in \
        "${abi_dir}/bin/bash" \
        "${abi_dir}/bin/wg" \
        "${abi_dir}/bin/awg" \
        "${abi_dir}/bin/gcm-android-helper" \
        "${abi_dir}/libexec/coreutils/libstdbuf.so" \
        "${abi_dir}/etc/ssl/certs/ca-certificates.crt"; do
        if [[ ! -s "${req}" ]]; then
            printf 'ERROR: missing staged artifact %s\n' "${req}" >&2
            printf 'Run "make android-tools" first.\n' >&2
            exit 1
        fi
    done
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT
MOD_DIR="${WORK_DIR}/mod"
mkdir -p "${MOD_DIR}/bin" "${MOD_DIR}/lib/gcm" "${MOD_DIR}/libexec" \
    "${MOD_DIR}/etc/ssl/certs" "${MOD_DIR}/share/gcm"

cp -a "${SCRIPT_DIR}/module/." "${MOD_DIR}/"

sed -e "s|^version=.*|version=${VERSION}|" \
    -e "s|^versionCode=.*|versionCode=${VERSION_CODE}|" \
    "${SCRIPT_DIR}/module/module.prop" >"${MOD_DIR}/module.prop"
chmod 0644 "${MOD_DIR}/module.prop"

sed -e '1s|^#!/usr/bin/env bash$|#!/data/adb/modules/gcm/bin/bash|' \
    -e 's|@LIBDIR@|/data/adb/modules/gcm/lib/gcm|g' \
    "${REPO_ROOT}/bin/gcm" >"${MOD_DIR}/bin/gcm"
chmod 0755 "${MOD_DIR}/bin/gcm"

for f in "${REPO_ROOT}/lib/"*.sh "${REPO_ROOT}/lib/"*.awk; do
    [[ -e "${f}" ]] || continue
    base="${f##*/}"
    case "${base}" in
    apps_*.sh) continue ;;
    esac
    install -m 0644 "${f}" "${MOD_DIR}/lib/gcm/${base}"
done

_cfg_ex="${MOD_DIR}/share/gcm/config.env.example"
sed -e 's|/etc/gcm/config\.env|/data/adb/gcm/etc/config.env|g' \
    -e 's|0x51800/0xfff00|0x05020000/0x0f020000|g' \
    -e 's|^MARK_INET=.*|MARK_INET=0x05220000|' \
    -e 's|^MARK_P2P=.*|MARK_P2P=0x05420000|' \
    -e 's|^#[[:space:]]*ANDROID_FCM_BYPASS=.*|ANDROID_FCM_BYPASS=1|' \
    -e 's|^ANDROID_FCM_BYPASS=.*|ANDROID_FCM_BYPASS=1|' \
    -e 's|^P2P_SYNC_MODE=.*|P2P_SYNC_MODE=poll|' \
    -e 's|^WS_KEEPALIVE_SEC=.*|WS_KEEPALIVE_SEC=0|' \
    "${REPO_ROOT}/examples/config.env.example" >"${_cfg_ex}"
for _req_line in \
    'MARK_INET=0x05220000' \
    'MARK_P2P=0x05420000' \
    'ANDROID_FCM_BYPASS=1' \
    'P2P_SYNC_MODE=poll' \
    'WS_KEEPALIVE_SEC=0'; do
    _cnt="$(grep --count --fixed-strings --line-regexp -- \
        "${_req_line}" "${_cfg_ex}" || true)"
    if [[ "${_cnt}" != "1" ]]; then
        printf 'ERROR: expected 1 %s in Android config.env.example, ' \
            "'${_req_line}'" >&2
        printf 'got %s\n' "${_cnt}" >&2
        exit 1
    fi
done
if grep --extended-regexp --quiet \
    '/etc/gcm/config\.env|0x51800/0xfff00' "${_cfg_ex}"; then
    printf 'ERROR: stale Linux default remained in ' >&2
    printf 'Android config.env.example\n' >&2
    exit 1
fi
chmod 0644 "${_cfg_ex}"
install -m 0644 "${REPO_ROOT}/examples/excludes.cidr.example" \
    "${MOD_DIR}/share/gcm/excludes.cidr.example"

ca_copied=0
for abi in "${local_abis[@]}"; do
    abi_dir="${STAGE_ROOT}/${abi}"
    mkdir -p "${MOD_DIR}/bin/${abi}" "${MOD_DIR}/libexec/${abi}/coreutils"
    cp -a "${abi_dir}/bin/." "${MOD_DIR}/bin/${abi}/"
    sym_file="${MOD_DIR}/share/gcm/symlinks.${abi}"
    : >"${sym_file}"
    while IFS= read -r -d '' sym_path; do
        sym_name="${sym_path##*/}"
        sym_tgt="$(readlink "${sym_path}")"
        printf '%s %s\n' "${sym_name}" "${sym_tgt}" >>"${sym_file}"
    done < <(
        find "${MOD_DIR}/bin/${abi}" -maxdepth 1 -type l -print0 |
            LC_ALL=C sort -z
    )
    chmod 0644 "${sym_file}"
    install -m 0755 "${abi_dir}/libexec/coreutils/libstdbuf.so" \
        "${MOD_DIR}/libexec/${abi}/coreutils/libstdbuf.so"
    if ((ca_copied == 0)); then
        install -m 0644 "${abi_dir}/etc/ssl/certs/ca-certificates.crt" \
            "${MOD_DIR}/etc/ssl/certs/ca-certificates.crt"
        ca_copied=1
    fi
done

chmod 0755 "${MOD_DIR}/post-fs-data.sh" "${MOD_DIR}/service.sh" \
    "${MOD_DIR}/action.sh" "${MOD_DIR}/uninstall.sh" \
    "${MOD_DIR}/system/bin/gcm"
chmod 0644 "${MOD_DIR}/customize.sh" "${MOD_DIR}/sepolicy.rule"

forbidden="$(
    find "${MOD_DIR}" \
        \( -name 'wireguard-go' -o -name 'amneziawg-go' -o -name '*.ko' \
        -o -name 'gcm-control' -o -name 'apps_*.sh' \)
)"
if [[ -n "${forbidden}" ]]; then
    printf 'ERROR: forbidden artifacts in module staging:\n%s\n' \
        "${forbidden}" >&2
    exit 1
fi

_derive_epoch() {
    local ep="${SOURCE_DATE_EPOCH:-}"
    if [[ -z "${ep}" && -e "${REPO_ROOT}/.git" ]] &&
        command -v git >/dev/null 2>&1 &&
        git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
        ep="$(
            git -C "${REPO_ROOT}" log -1 --format=%ct 2>/dev/null || true
        )"
    fi
    ep="${ep:-1700000000}"
    if [[ ! "${ep}" =~ ^[0-9]+$ ]]; then
        printf 'ERROR: invalid SOURCE_DATE_EPOCH "%s"\n' "${ep}" >&2
        exit 1
    fi
    printf '%s\n' "${ep}"
}

out_abs="$(realpath -m "${OUTPUT}")"
mkdir -p "${out_abs%/*}"
tmp_zip="${WORK_DIR}/gcm-android.zip"
epoch="$(_derive_epoch)"
find "${MOD_DIR}" -exec touch -h -d "@${epoch}" {} +
(
    cd "${MOD_DIR}"
    find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort |
        TZ=UTC zip -9 -q -X -y -@ "${tmp_zip}"
)
mv -f "${tmp_zip}" "${out_abs}"
printf 'Packaged %s (version=%s, versionCode=%s)\n' \
    "${out_abs}" "${VERSION}" "${VERSION_CODE}"
