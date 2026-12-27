#!/system/bin/sh
# shellcheck shell=sh
unset LD_PRELOAD LD_LIBRARY_PATH BASH_ENV ENV CDPATH GLOBIGNORE IFS PS4
unset SHELLOPTS BASHOPTS 2>/dev/null || true
umask 077
MODDIR="${0%/*}"
case "${MODDIR}" in
"$0") MODDIR="." ;;
esac
GCM_DATA_DIR="${GCM_DATA_DIR:-/data/adb/gcm}"
GCM_CFG_DIR="${GCM_CONFIG_DIR:-${GCM_DATA_DIR}/etc}"
GCM_STATE_DIR="${GCM_STATE_DIR:-${GCM_DATA_DIR}/var}"
GCM_RUN_DIR="${GCM_RUN_DIR:-${GCM_DATA_DIR}/run}"
export GCM_RUN_DIR

PATH="${MODDIR}/bin:/system/bin:/vendor/bin:${PATH:-}"
export PATH

rm -rf "${GCM_RUN_DIR}" 2>/dev/null || true
mkdir -p "${GCM_RUN_DIR}" "${GCM_RUN_DIR}/sync" "${GCM_RUN_DIR}/netns" \
    2>/dev/null || true
chmod 0700 "${GCM_RUN_DIR}" "${GCM_RUN_DIR}/sync" "${GCM_RUN_DIR}/netns" \
    2>/dev/null || true

BK_FILE="${GCM_CFG_DIR}/boot_killswitch"
if [ -r "${BK_FILE}" ]; then
    IFS= read -r bk_val <"${BK_FILE}" || true
    bk_val="$(printf '%s' "${bk_val}" | tr -d ' \t\r\n')"
    if [ "${bk_val}" = "1" ] &&
        [ -x "${MODDIR}/bin/bash" ] && [ -r "${MODDIR}/bin/gcm" ]; then
        "${MODDIR}/bin/bash" "${MODDIR}/bin/gcm" \
            -c "${GCM_CFG_DIR}" -s "${GCM_STATE_DIR}" \
            reconcile --boot-lock >>"${GCM_RUN_DIR}/boot.log" 2>&1 || true
    fi
fi
