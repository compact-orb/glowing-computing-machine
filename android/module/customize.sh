# shellcheck shell=sh
# shellcheck disable=SC2154
# Magisk / KernelSU / APatch module installer (sourced by BusyBox ash).

if [ -n "${API:-}" ] && [ "${API}" -lt 30 ] 2>/dev/null; then
    abort "! Android 11+ (API >= 30) is required (detected API ${API})."
fi

case "${ARCH:-}" in
arm64 | aarch64)
    GCM_ABI="arm64-v8a"
    ;;
x64 | x86_64)
    GCM_ABI="x86_64"
    ;;
*)
    abort "! Unsupported arch '${ARCH:-unknown}'; need arm64 or x64."
    ;;
esac

if [ ! -d "${MODPATH}/bin/${GCM_ABI}" ]; then
    abort "! Module archive is missing binaries for ABI ${GCM_ABI}."
fi

ui_print "- Staging gcm runtime for ${GCM_ABI}..."
mv -f "${MODPATH}/bin/${GCM_ABI}"/* "${MODPATH}/bin/" ||
    abort "! Failed to stage bin/${GCM_ABI}."

if [ -f "${MODPATH}/libexec/${GCM_ABI}/coreutils/libstdbuf.so" ]; then
    mkdir -p "${MODPATH}/libexec/coreutils" ||
        abort "! Failed to create libexec/coreutils."
    mv -f "${MODPATH}/libexec/${GCM_ABI}/coreutils/libstdbuf.so" \
        "${MODPATH}/libexec/coreutils/libstdbuf.so" ||
        abort "! Failed to stage libstdbuf.so."
fi

rm -rf "${MODPATH}/bin/arm64-v8a" "${MODPATH}/bin/x86_64" \
    "${MODPATH}/libexec/arm64-v8a" "${MODPATH}/libexec/x86_64"

if [ -r "${MODPATH}/share/gcm/symlinks.${GCM_ABI}" ]; then
    while IFS=' ' read -r _lnk _tgt || [ -n "${_lnk}" ]; do
        [ -n "${_lnk}" ] && [ -n "${_tgt}" ] || continue
        if [ ! -L "${MODPATH}/bin/${_lnk}" ]; then
            ln -sf "${_tgt}" "${MODPATH}/bin/${_lnk}" ||
                abort "! Failed to restore symlink bin/${_lnk}."
        fi
    done <"${MODPATH}/share/gcm/symlinks.${GCM_ABI}"
fi
rm -f "${MODPATH}"/share/gcm/symlinks.*

GCM_DATA_DIR="${GCM_DATA_DIR:-/data/adb/gcm}"
GCM_TERMUX_USR="${GCM_TERMUX_USR:-/data/data/com.termux/files/usr}"
export GCM_TERMUX_USR

for _d in "" "/etc" "/var" "/var/sync" "/run" "/run/sync" "/run/netns"; do
    mkdir -p "${GCM_DATA_DIR}${_d}" ||
        abort "! Failed to create ${GCM_DATA_DIR}${_d}."
    chmod 0700 "${GCM_DATA_DIR}${_d}" 2>/dev/null || true
    chown 0:0 "${GCM_DATA_DIR}${_d}" 2>/dev/null || true
done

if [ ! -e "${GCM_DATA_DIR}/etc/config.env" ] &&
    [ -r "${MODPATH}/share/gcm/config.env.example" ]; then
    cp -f "${MODPATH}/share/gcm/config.env.example" \
        "${GCM_DATA_DIR}/etc/config.env" ||
        abort "! Failed to install default config.env."
    chmod 0640 "${GCM_DATA_DIR}/etc/config.env" 2>/dev/null || true
    chown 0:0 "${GCM_DATA_DIR}/etc/config.env" 2>/dev/null || true
fi

if [ ! -e "${GCM_DATA_DIR}/etc/excludes.cidr" ] &&
    [ -r "${MODPATH}/share/gcm/excludes.cidr.example" ]; then
    cp -f "${MODPATH}/share/gcm/excludes.cidr.example" \
        "${GCM_DATA_DIR}/etc/excludes.cidr" ||
        abort "! Failed to install default excludes.cidr."
    chmod 0640 "${GCM_DATA_DIR}/etc/excludes.cidr" 2>/dev/null || true
    chown 0:0 "${GCM_DATA_DIR}/etc/excludes.cidr" 2>/dev/null || true
fi

_gcm_find_wg_tool() {
    _tool="$1"
    for _dir in /system/bin /vendor/bin "${GCM_TERMUX_USR}/bin"; do
        if [ -x "${_dir}/${_tool}" ] && [ ! -d "${_dir}/${_tool}" ]; then
            printf '%s\n' "${_dir}/${_tool}"
            return 0
        fi
    done
    for _mdir in /data/adb/modules/*; do
        [ -d "${_mdir}" ] || continue
        if [ -e "${_mdir}/disable" ] || [ -e "${_mdir}/remove" ]; then
            continue
        fi
        for _sub in system/bin bin; do
            if [ -x "${_mdir}/${_sub}/${_tool}" ] &&
                [ ! -d "${_mdir}/${_sub}/${_tool}" ]; then
                printf '%s\n' "${_mdir}/${_sub}/${_tool}"
                return 0
            fi
        done
    done
    return 1
}

if [ -d /sys/module/wireguard ]; then
    ui_print "- Kernel WireGuard module detected (/sys/module/wireguard)."
elif [ -d /sys/module/amneziawg ]; then
    ui_print "- Kernel AmneziaWG module detected (/sys/module/amneziawg)."
else
    ui_print "! Notice: neither /sys/module/wireguard nor"
    ui_print "  /sys/module/amneziawg is currently loaded."
    ui_print "  Kernel WireGuard/AmneziaWG support from the ROM or a"
    ui_print "  kernel module is required (userspace -go is not bundled)."
fi

_wg_path="$(_gcm_find_wg_tool wg || true)"
_awg_path="$(_gcm_find_wg_tool awg || true)"
if [ -n "${_wg_path}" ]; then
    ui_print "- Found wg CLI: ${_wg_path}"
else
    ui_print "! Notice: 'wg' CLI not found."
    ui_print "  Install wireguard-tools in Termux:"
    ui_print "    pkg install wireguard-tools"
    ui_print "  or install a WireGuard module before running 'gcm connect'."
fi
if [ -n "${_awg_path}" ]; then
    ui_print "- Found awg CLI: ${_awg_path}"
fi

if [ -d "${GCM_TERMUX_USR}/bin" ]; then
    if sh "${MODPATH}/bin/gcm-termux-install" \
        "${MODPATH}/bin/gcm-termux"; then
        ui_print "- Installed Termux wrapper: ${GCM_TERMUX_USR}/bin/gcm"
    else
        ui_print "! Warning: failed to install Termux wrapper."
    fi
fi

set_perm_recursive "${MODPATH}/bin" 0 0 0755 0755 u:object_r:system_file:s0
set_perm_recursive "${MODPATH}/libexec" 0 0 0755 0755 u:object_r:system_file:s0
set_perm_recursive "${MODPATH}/system" 0 0 0755 0755 u:object_r:system_file:s0
set_perm_recursive "${MODPATH}/lib/gcm" 0 0 0755 0644 u:object_r:system_file:s0
set_perm_recursive "${MODPATH}/etc" 0 0 0755 0644 u:object_r:system_file:s0
set_perm_recursive "${MODPATH}/share" 0 0 0755 0644 u:object_r:system_file:s0
set_perm "${MODPATH}/module.prop" 0 0 0644 u:object_r:system_file:s0
set_perm "${MODPATH}/sepolicy.rule" 0 0 0644 u:object_r:system_file:s0
set_perm "${MODPATH}/post-fs-data.sh" 0 0 0755 u:object_r:system_file:s0
set_perm "${MODPATH}/service.sh" 0 0 0755 u:object_r:system_file:s0
set_perm "${MODPATH}/action.sh" 0 0 0755 u:object_r:system_file:s0
set_perm "${MODPATH}/uninstall.sh" 0 0 0755 u:object_r:system_file:s0

if command -v chcon >/dev/null 2>&1; then
    chcon -R u:object_r:system_file:s0 \
        "${MODPATH}/bin" "${MODPATH}/libexec" "${MODPATH}/system" \
        2>/dev/null || true
fi
