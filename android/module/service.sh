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

i=0
while [ "${i}" -lt 120 ]; do
    boot_ok="$(getprop sys.boot_completed 2>/dev/null || true)"
    netd_ok="$(getprop init.svc.netd 2>/dev/null || true)"
    if [ "${boot_ok}" = "1" ] && [ "${netd_ok}" = "running" ]; then
        break
    fi
    sleep 1
    i=$((i + 1))
done

mkdir -p "${GCM_RUN_DIR}" 2>/dev/null || true
chmod 0700 "${GCM_RUN_DIR}" 2>/dev/null || true

if [ -x "${MODDIR}/bin/gcm-termux-install" ]; then
    "${MODDIR}/bin/gcm-termux-install" "${MODDIR}/bin/gcm-termux" \
        >>"${GCM_RUN_DIR}/boot.log" 2>&1 || true
fi

if [ -e "${GCM_CFG_DIR}/enabled" ] &&
    [ -x "${MODDIR}/bin/bash" ] && [ -r "${MODDIR}/bin/gcm" ]; then
    "${MODDIR}/bin/bash" "${MODDIR}/bin/gcm" \
        -c "${GCM_CFG_DIR}" -s "${GCM_STATE_DIR}" \
        connect >>"${GCM_RUN_DIR}/boot.log" 2>&1 || true
fi
