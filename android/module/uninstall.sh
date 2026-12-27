#!/system/bin/sh
# shellcheck shell=sh
unset LD_PRELOAD LD_LIBRARY_PATH BASH_ENV ENV CDPATH GLOBIGNORE IFS PS4
unset SHELLOPTS BASHOPTS 2>/dev/null || true
MODDIR="${0%/*}"
case "${MODDIR}" in
"$0") MODDIR="." ;;
esac
GCM_DATA_DIR="${GCM_DATA_DIR:-/data/adb/gcm}"
GCM_CFG_DIR="${GCM_CONFIG_DIR:-${GCM_DATA_DIR}/etc}"
GCM_STATE_DIR="${GCM_STATE_DIR:-${GCM_DATA_DIR}/var}"
GCM_RUN_DIR="${GCM_RUN_DIR:-${GCM_DATA_DIR}/run}"
TERMUX_USR="${GCM_TERMUX_USR:-/data/data/com.termux/files/usr}"
export GCM_RUN_DIR

PATH="${MODDIR}/bin:/system/bin:/vendor/bin:${PATH:-}"
export PATH

if [ -x "${MODDIR}/bin/bash" ] && [ -r "${MODDIR}/bin/gcm" ]; then
    "${MODDIR}/bin/bash" "${MODDIR}/bin/gcm" \
        -c "${GCM_CFG_DIR}" -s "${GCM_STATE_DIR}" \
        disconnect >/dev/null 2>&1 ||
        "${MODDIR}/bin/bash" "${MODDIR}/bin/gcm" \
            -c "${GCM_CFG_DIR}" -s "${GCM_STATE_DIR}" \
            disconnect --system >/dev/null 2>&1 || true
fi

if [ -x "${MODDIR}/bin/gcm-android-helper" ]; then
    "${MODDIR}/bin/gcm-android-helper" termux-uninstall "${TERMUX_USR}" \
        >/dev/null 2>&1 || true
fi
rm -rf "${GCM_RUN_DIR}" 2>/dev/null || true
