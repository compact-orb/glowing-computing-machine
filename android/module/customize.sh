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

for _d in "" "/etc" "/var" "/var/sync" "/run" "/run/sync" "/run/netns"; do
    mkdir -p "${GCM_DATA_DIR}${_d}" ||
        abort "! Failed to create ${GCM_DATA_DIR}${_d}."
    chmod 0700 "${GCM_DATA_DIR}${_d}" 2>/dev/null || true
    chown 0:0 "${GCM_DATA_DIR}${_d}" 2>/dev/null || true
done

_cfg_file="${GCM_DATA_DIR}/etc/config.env"
_cfg_bak="${GCM_DATA_DIR}/etc/config.env.bak"
_cfg_dist_old="${GCM_DATA_DIR}/var/config.env.dist"
_cfg_dist_new="${MODPATH}/share/gcm/config.env.example"
_cfg_merge_awk="${MODPATH}/lib/gcm/config_merge.awk"

if [ -r "${_cfg_dist_new}" ]; then
    if [ -L "${_cfg_file}" ]; then
        abort "! Refusing to overwrite symlink ${_cfg_file}."
    fi
    _old_umask="$(umask)"
    umask 077
    if [ ! -e "${_cfg_file}" ]; then
        _cfg_tmp="${GCM_DATA_DIR}/etc/.config.env.new.$$"
        _cfg_dtmp="${GCM_DATA_DIR}/var/.config.env.dist.$$"
        cp -f "${_cfg_dist_new}" "${_cfg_tmp}" || {
            rm -f "${_cfg_tmp}" "${_cfg_dtmp}"
            abort "! Failed to stage default config.env."
        }
        cp -f "${_cfg_dist_new}" "${_cfg_dtmp}" || {
            rm -f "${_cfg_tmp}" "${_cfg_dtmp}"
            abort "! Failed to stage config.env.dist baseline."
        }
        chown 0:0 "${_cfg_tmp}" "${_cfg_dtmp}" 2>/dev/null || true
        chmod 0640 "${_cfg_tmp}" 2>/dev/null || true
        chmod 0600 "${_cfg_dtmp}" 2>/dev/null || true
        mv -f "${_cfg_dtmp}" "${_cfg_dist_old}" || {
            rm -f "${_cfg_tmp}" "${_cfg_dtmp}"
            abort "! Failed to save config.env.dist baseline."
        }
        mv -f "${_cfg_tmp}" "${_cfg_file}" || {
            rm -f "${_cfg_tmp}"
            abort "! Failed to install default config.env."
        }
    elif [ -r "${_cfg_merge_awk}" ] && command -v awk >/dev/null 2>&1; then
        _cfg_tmp="${GCM_DATA_DIR}/etc/.config.env.merge.$$"
        _cfg_btmp="${GCM_DATA_DIR}/etc/.config.env.bak.$$"
        _cfg_dtmp="${GCM_DATA_DIR}/var/.config.env.dist.$$"
        _cfg_rem="${GCM_DATA_DIR}/var/.config.env.removed.$$"
        _cfg_err="${GCM_DATA_DIR}/var/.config.env.err.$$"
        rm -f "${_cfg_tmp}" "${_cfg_btmp}" "${_cfg_dtmp}" \
            "${_cfg_rem}" "${_cfg_err}"
        _old_dist_arg=""
        if [ -r "${_cfg_dist_old}" ]; then
            _old_dist_arg="${_cfg_dist_old}"
        fi
        if ! GCM_MERGE_USER="${_cfg_file}" \
            GCM_MERGE_OLD_DIST="${_old_dist_arg}" \
            GCM_MERGE_NEW_DIST="${_cfg_dist_new}" \
            GCM_MERGE_REMOVED="${_cfg_rem}" \
            awk -f "${_cfg_merge_awk}" </dev/null \
            >"${_cfg_tmp}" 2>"${_cfg_err}" ||
            [ ! -s "${_cfg_tmp}" ]; then
            if [ -s "${_cfg_err}" ]; then
                while IFS= read -r _el || [ -n "${_el}" ]; do
                    [ -n "${_el}" ] || continue
                    ui_print "! ${_el}"
                done <"${_cfg_err}"
            fi
            rm -f "${_cfg_tmp}" "${_cfg_rem}" "${_cfg_err}"
            abort "! Failed to merge config.env; existing config untouched."
        fi
        rm -f "${_cfg_err}"
        cp -f "${_cfg_dist_new}" "${_cfg_dtmp}" || {
            rm -f "${_cfg_tmp}" "${_cfg_dtmp}" "${_cfg_rem}"
            abort "! Failed to stage config.env.dist baseline."
        }
        chown 0:0 "${_cfg_dtmp}" 2>/dev/null || true
        chmod 0600 "${_cfg_dtmp}" 2>/dev/null || true
        if command -v cmp >/dev/null 2>&1 &&
            cmp -s "${_cfg_file}" "${_cfg_tmp}"; then
            rm -f "${_cfg_tmp}"
            ui_print "- config.env is already up to date."
        else
            cp -f "${_cfg_file}" "${_cfg_btmp}" || {
                rm -f "${_cfg_tmp}" "${_cfg_btmp}" "${_cfg_dtmp}" "${_cfg_rem}"
                abort "! Failed to back up config.env."
            }
            chown 0:0 "${_cfg_btmp}" "${_cfg_tmp}" 2>/dev/null || true
            chmod 0640 "${_cfg_btmp}" "${_cfg_tmp}" 2>/dev/null || true
            mv -f "${_cfg_btmp}" "${_cfg_bak}" || {
                rm -f "${_cfg_tmp}" "${_cfg_btmp}" "${_cfg_dtmp}" "${_cfg_rem}"
                abort "! Failed to commit config.env.bak."
            }
            mv -f "${_cfg_tmp}" "${_cfg_file}" || {
                rm -f "${_cfg_tmp}" "${_cfg_dtmp}" "${_cfg_rem}"
                abort "! Failed to update config.env."
            }
            ui_print "- Updated config.env (backup saved to config.env.bak)."
        fi
        if [ -s "${_cfg_rem}" ]; then
            while IFS= read -r _rk || [ -n "${_rk}" ]; do
                [ -n "${_rk}" ] || continue
                ui_print "! Dropped obsolete config.env key: ${_rk} (in .bak)"
            done <"${_cfg_rem}"
        fi
        rm -f "${_cfg_rem}"
        mv -f "${_cfg_dtmp}" "${_cfg_dist_old}" || {
            rm -f "${_cfg_dtmp}"
            abort "! Failed to update config.env.dist baseline."
        }
    else
        ui_print "! Notice: config merger unavailable; keeping config.env."
    fi
    umask "${_old_umask}"
fi

if [ ! -e "${GCM_DATA_DIR}/etc/excludes.cidr" ] &&
    [ -r "${MODPATH}/share/gcm/excludes.cidr.example" ]; then
    cp -f "${MODPATH}/share/gcm/excludes.cidr.example" \
        "${GCM_DATA_DIR}/etc/excludes.cidr" ||
        abort "! Failed to install default excludes.cidr."
    chmod 0640 "${GCM_DATA_DIR}/etc/excludes.cidr" 2>/dev/null || true
    chown 0:0 "${GCM_DATA_DIR}/etc/excludes.cidr" 2>/dev/null || true
fi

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

set_perm "${MODPATH}" 0 0 0755 u:object_r:system_file:s0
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
