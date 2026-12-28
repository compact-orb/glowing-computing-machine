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
export GCM_RUN_DIR

PATH="${MODDIR}/bin:/system/bin:/vendor/bin:${PATH:-}"
export PATH

_sup_running() {
    pidf="${GCM_RUN_DIR}/supervisor.pid"
    [ -r "${pidf}" ] || return 1
    IFS= read -r pid <"${pidf}" || true
    pid="$(printf '%s' "${pid}" | tr -d ' \r\n')"
    case "${pid}" in
    "" | 0* | *[!0-9]*) return 1 ;;
    esac
    kill -0 "${pid}" 2>/dev/null || return 1
    [ -r "/proc/${pid}/cmdline" ] || return 1
    cmd="$(tr '\0' ' ' <"/proc/${pid}/cmdline" 2>/dev/null || true)"
    case "${cmd}" in
    *gcm*) return 0 ;;
    *) return 1 ;;
    esac
}

if [ ! -x "${MODDIR}/bin/bash" ] || [ ! -r "${MODDIR}/bin/gcm" ]; then
    echo "ERROR: gcm runtime missing under ${MODDIR}" >&2
    exit 1
fi

rc=0
if _sup_running; then
    echo "Stopping gcm..."
    "${MODDIR}/bin/bash" "${MODDIR}/bin/gcm" \
        -c "${GCM_CFG_DIR}" -s "${GCM_STATE_DIR}" disconnect || rc=$?
else
    echo "Starting gcm..."
    "${MODDIR}/bin/bash" "${MODDIR}/bin/gcm" \
        -c "${GCM_CFG_DIR}" -s "${GCM_STATE_DIR}" connect || rc=$?
fi

"${MODDIR}/bin/bash" "${MODDIR}/bin/gcm" \
    -c "${GCM_CFG_DIR}" -s "${GCM_STATE_DIR}" status || true
exit "${rc}"
