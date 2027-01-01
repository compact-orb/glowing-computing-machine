#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools jq

tmp_dir="" stub_bin="" cfg_dir="" state_dir="" run_dir=""
mock_state="" call_log=""
test_init_sandbox

# === 1. gcm_platform override and default path contracts ===
(
    export GCM_PLATFORM="linux"
    _assert_eq "linux" "$(gcm_platform)" "gcm_platform linux"
    _assert_eq "/etc/gcm" "$(gcm_default_config_dir)" "linux config dir"
    _assert_eq "/var/lib/gcm" "$(gcm_default_state_dir)" "linux state dir"
    _assert_eq "/run/gcm" "$(gcm_default_run_dir)" "linux run dir"
    _assert_eq "/var/lib/gcm-sync" "$(gcm_default_sync_state_dir)" \
        "linux sync state dir"
    _assert_eq "/run/gcm-sync" "$(gcm_default_sync_run_dir)" \
        "linux sync run dir"
    _assert_eq "/run/netns" "$(gcm_netns_run_dir)" "linux netns run dir"
    _assert_eq "ns_p2p" "$(gcm_p2p_netns)" "linux p2p netns"

    export GCM_PLATFORM="android"
    _assert_eq "android" "$(gcm_platform)" "gcm_platform android"
    _assert_eq "/data/adb/gcm/etc" "$(gcm_default_config_dir)" \
        "android config dir"
    _assert_eq "/data/adb/gcm/var" "$(gcm_default_state_dir)" \
        "android state dir"
    _assert_eq "/data/adb/gcm/run" "$(gcm_default_run_dir)" \
        "android run dir"
    _assert_eq "/data/adb/gcm/var/sync" "$(gcm_default_sync_state_dir)" \
        "android sync state dir"
    _assert_eq "/data/adb/gcm/run/sync" "$(gcm_default_sync_run_dir)" \
        "android sync run dir"
    _assert_eq "${run_dir}/netns" "$(gcm_netns_run_dir)" \
        "android netns run dir follows GCM_RUN_DIR"

    export GCM_ANDROID_HAS_NETNS=1
    _assert_eq "ns_p2p" "$(gcm_p2p_netns)" \
        "android CONFIG_NET_NS=y returns ns_p2p"

    export GCM_ANDROID_HAS_NETNS=0
    _assert_eq "" "$(gcm_p2p_netns)" \
        "android CONFIG_NET_NS=n returns empty p2p netns"

    rc=0
    (GCM_PLATFORM="darwin" gcm_platform) 2>/dev/null || rc=$?
    _assert_eq "1" "${rc}" "invalid GCM_PLATFORM rejected"
)

# === 2. gcm_android_has_netns live probe caching ===
(
    export GCM_PLATFORM="android"
    export GCM_DRY_RUN=0
    unset GCM_ANDROID_HAS_NETNS
    _GCM_ANDROID_HAS_NETNS_CACHE=""

    if [[ -e /proc/self/ns/net ]]; then
        stub_write ip <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'ip %s\n' "$*" >>"${MOCK_CALL_LOG}"
if [[ "${1:-}" == "netns" && "${2:-}" == "add" ]]; then
    [[ ! -f "${MOCK_STATE_DIR}/netns_fail" ]]
    exit $?
fi
exit 0
EOF
        _reset_log
        rm -f "${mock_state}/netns_fail"
        gcm_android_has_netns
        _assert_eq "ns_p2p" "$(gcm_p2p_netns)" "probed CONFIG_NET_NS=y"
        _assert_contains "$(<"${call_log}")" "ip netns add gcm_nschk_" \
            "has_netns probes ip netns add"
        _assert_contains "$(<"${call_log}")" "ip netns del gcm_nschk_" \
            "has_netns cleans probe netns"

        # Second call uses cached result without re-probing ip.
        _reset_log
        gcm_android_has_netns
        _assert_eq "" "$(<"${call_log}")" \
            "has_netns caches positive probe"

        _GCM_ANDROID_HAS_NETNS_CACHE=""
        : >"${mock_state}/netns_fail"
        if gcm_android_has_netns; then
            die "Expected gcm_android_has_netns to return 1 on failure"
        fi
        _assert_eq "" "$(gcm_p2p_netns)" "probed CONFIG_NET_NS=n"
    fi
)

# === 3. gcm_android_init_env (TMPDIR fallback, PATH, GCM_CURL_CA_FILE) ===
(
    export GCM_PLATFORM="android"
    export GCM_DRY_RUN=0
    mod_d="${tmp_dir}/mod_ca"
    env_run="${tmp_dir}/env_run"
    create_directory "${mod_d}/etc/ssl/certs" "${env_run}"
    printf 'CERT\n' >"${mod_d}/etc/ssl/certs/ca-certificates.crt"

    export GCM_MOD_DIR="${mod_d}"
    export GCM_RUN_DIR="${env_run}"
    unset GCM_CURL_CA_FILE
    export TMPDIR="${tmp_dir}/missing_tmp"

    gcm_android_init_env
    _assert_eq "${env_run}/tmp" "${TMPDIR}" \
        "android_init_env falls back TMPDIR to run_dir/tmp"
    [[ -d "${env_run}/tmp" ]] || die "TMPDIR fallback dir not created"
    _assert_eq "700" "$(_mode_of "${env_run}/tmp")" \
        "TMPDIR fallback dir mode"
    _assert_eq "${mod_d}/etc/ssl/certs/ca-certificates.crt" \
        "${GCM_CURL_CA_FILE:-}" \
        "android_init_env exports bundled GCM_CURL_CA_FILE"
    _assert_contains "${PATH}" "${mod_d}/bin:/system/bin:/vendor/bin" \
        "android_init_env prepends Android PATH"

    # WS_CURL_CA_FILE is not shadowed by bundled CA auto-export.
    unset GCM_CURL_CA_FILE
    export WS_CURL_CA_FILE="/custom/ws.crt"
    gcm_android_init_env
    _assert_eq "" "${GCM_CURL_CA_FILE:-}" \
        "android_init_env skips GCM_CURL_CA_FILE when WS_CURL_CA_FILE set"
    _assert_eq "/custom/ws.crt" "${WS_CURL_CA_FILE}" \
        "android_init_env preserves WS_CURL_CA_FILE"
    unset WS_CURL_CA_FILE

    # Without CA bundle, GCM_CURL_CA_FILE remains unset.
    rm -f "${mod_d}/etc/ssl/certs/ca-certificates.crt"
    unset GCM_CURL_CA_FILE
    gcm_android_init_env
    _assert_eq "" "${GCM_CURL_CA_FILE:-}" \
        "android_init_env leaves GCM_CURL_CA_FILE empty without bundle"
)

# === 4. curl_common_args CA fallback (--cacert vs --capath) & interface ===
(
    export GCM_PLATFORM="android"
    mod_empty="${tmp_dir}/mod_empty"
    create_directory "${mod_empty}"
    export GCM_MOD_DIR="${mod_empty}"
    unset GCM_CURL_CA_FILE WS_CURL_CA_FILE GCM_CA_BUNDLE
    unset GCM_CURL_INTERFACE WS_CURL_INTERFACE
    unset GCM_CURL_FORCE_IPV4 WS_CURL_FORCE_IPV4
    unset GCM_CURL_RESOLVE WS_CURL_RESOLVE

    export WS_CURL_INTERFACE="ws-p2p"
    declare -a args=()
    curl_common_args args "https://api.windscribe.com/MyIP"
    args_str="$(printf '%s ' "${args[@]}")"
    _assert_contains "${args_str}" "--interface ws-p2p" \
        "curl_common_args honors WS_CURL_INTERFACE"
    _assert_contains "${args_str}" "--capath " \
        "curl_common_args falls back to --capath when CA bundle absent"
    _assert_not_contains "${args_str}" "--cacert" \
        "curl_common_args avoids --cacert when CA bundle absent"

    # Directory in GCM_CURL_CA_FILE uses --capath, never --cacert.
    ca_dir="${tmp_dir}/ca_dir"
    create_directory "${ca_dir}"
    export GCM_CURL_CA_FILE="${ca_dir}"
    args=()
    curl_common_args args "https://api.windscribe.com/Session"
    args_str="$(printf '%s ' "${args[@]}")"
    _assert_contains "${args_str}" "--capath ${ca_dir}" \
        "curl_common_args uses --capath for CA directory"
    _assert_not_contains "${args_str}" "--cacert" \
        "curl_common_args avoids --cacert for CA directory"

    # Readable CA file uses --cacert.
    ca_file="${tmp_dir}/ca.crt"
    printf 'CERT\n' >"${ca_file}"
    export GCM_CURL_CA_FILE="${ca_file}"
    args=()
    curl_common_args args "https://api.windscribe.com/Session"
    args_str="$(printf '%s ' "${args[@]}")"
    _assert_contains "${args_str}" "--cacert ${ca_file}" \
        "curl_common_args uses --cacert for readable CA file"
)

# === 5. Android fwmark constants, trusted wg_exec & lookup caching ===
(
    export GCM_PLATFORM="android"
    # shellcheck source=../lib/net_exec.sh
    source "${REPO_ROOT}/lib/net_exec.sh"

    _assert_eq "0x05220000" "$(gcm_mark_inet)" "android gcm_mark_inet"
    _assert_eq "0x05420000" "$(gcm_mark_p2p)" "android gcm_mark_p2p"
    _assert_eq "0x05020000" "$(gcm_fwmark_domain)" "android gcm_fwmark_domain"
    _assert_eq "0x0f020000" "$(gcm_fwmark_mask)" "android gcm_fwmark_mask"
    _assert_eq "0x05020000/0x0f020000" "$(gcm_fwmark_spec)" \
        "android gcm_fwmark_spec"
    fw_out=""
    gcm_mark_inet fw_out
    _assert_eq "0x05220000" "${fw_out}" "android gcm_mark_inet outvar"
    gcm_mark_p2p fw_out
    _assert_eq "0x05420000" "${fw_out}" "android gcm_mark_p2p outvar"
    gcm_fwmark_domain fw_out
    _assert_eq "0x05020000" "${fw_out}" "android gcm_fwmark_domain outvar"
    gcm_fwmark_mask fw_out
    _assert_eq "0x0f020000" "${fw_out}" "android gcm_fwmark_mask outvar"
    gcm_fwmark_spec fw_out
    _assert_eq "0x05020000/0x0f020000" "${fw_out}" \
        "android gcm_fwmark_spec outvar"

    ld_log="${tmp_dir}/ld_exec.log"
    stub_write nsenter <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'LD=%s ARGS=%s\n' "\${LD_LIBRARY_PATH:-}" "\$*" >>'${ld_log}'
EOF
    stub_write wg <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'WG_LD=%s ARGS=%s\n' "\${LD_LIBRARY_PATH:-}" "\$*" >>'${ld_log}'
EOF

    # 5a) wg_exec never injects Termux LD_LIBRARY_PATH and rejects Termux wg.
    export LD_LIBRARY_PATH="/usr/lib/orig"
    tmx_u="${tmp_dir}/fake_termux/files/usr"
    tmx_canary="${tmp_dir}/termux_wg_canary"
    sym_bin="${tmp_dir}/sym_to_tmx"
    create_directory "${tmx_u}/bin" "${sym_bin}"
    cat >"${tmx_u}/bin/wg" <<EOF
#!/usr/bin/env bash
printf 'EXECUTED\n' >'${tmx_canary}'
exit 0
EOF
    chmod 0755 "${tmx_u}/bin/wg"
    ln -sf "${tmx_u}/bin/wg" "${sym_bin}/wg"
    (
        export GCM_TERMUX_USR="${tmx_u}"
        gcm_clear_wg_bin_cache
        PATH="${tmx_u}/bin"
        if gcm_find_wg_bin wg >/dev/null 2>&1; then
            die "gcm_find_wg_bin accepted Termux wg binary"
        fi
        wg_out="${tmp_dir}/wg_tmx.out"
        wg_err="${tmp_dir}/wg_tmx.err"
        rc=0
        wg_exec wg show ws-inet >"${wg_out}" 2>"${wg_err}" || rc=$?
        _assert_eq "127" "${rc}" "wg_exec rejects Termux-only wg with 127"
        _assert_eq "" "$(<"${wg_out}")" \
            "wg_exec keeps stdout empty when rejecting Termux wg"
        _assert_contains "$(<"${wg_err}")" "no trusted wg binary" \
            "wg_exec writes stderr diagnostic for Termux-only wg"
        [[ ! -e "${tmx_canary}" ]] ||
            die "wg_exec executed untrusted Termux wg canary"

        # Symlink in PATH pointing into Termux is also rejected.
        PATH="${sym_bin}:/usr/bin:/bin"
        if gcm_find_wg_bin wg >/dev/null 2>&1; then
            die "gcm_find_wg_bin accepted symlink to Termux wg"
        fi
    )

    # Non-Termux wg leaves LD_LIBRARY_PATH untouched across direct and netns.
    : >"${ld_log}"
    gcm_clear_wg_bin_cache
    wg_exec wg show ws-inet
    _assert_contains "$(<"${ld_log}")" "WG_LD=/usr/lib/orig ARGS=show ws-inet" \
        "wg_exec leaves LD_LIBRARY_PATH untouched"
    : >"${ld_log}"
    wg_exec --netns "${run_dir}/netns/ns_p2p" wg show wg-p2p
    _assert_contains "$(<"${ld_log}")" "LD=/usr/lib/orig" \
        "wg_exec --netns leaves LD_LIBRARY_PATH untouched"
    _assert_not_contains "$(<"${ld_log}")" "com.termux" \
        "wg_exec --netns never injects Termux LD_LIBRARY_PATH"

    # 5b) EUID == 0 trust enforcement (non-root, writable file/parent, symlink).
    trust_script="${tmp_dir}/check_trusted_wg.sh"
    cat >"${trust_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${REPO_ROOT}/lib/platform.sh"
export GCM_PLATFORM=android
gcm_is_trusted_wg_bin "\$1"
EOF
    chmod 0755 "${trust_script}"
    if ((EUID == 0)) || {
        command -v unshare >/dev/null 2>&1 &&
            unshare -r bash -c '((EUID == 0))' >/dev/null 2>&1
    }; then
        _run_as_root() {
            if ((EUID == 0)); then
                "$@"
            else
                unshare -r "$@"
            fi
        }
        # File inside /tmp (1777 parent) must be rejected when EUID == 0.
        if _run_as_root bash "${trust_script}" "${stub_bin}/wg" \
            2>/dev/null; then
            die "gcm_is_trusted_wg_bin accepted binary under /tmp"
        fi
        # Root non-Android wg_exec reports distinct stderr reasons for missing
        # PATH lookup vs untrusted binary while keeping stdout clean.
        wg_root_script="${tmp_dir}/check_root_wg_exec.sh"
        cat >"${wg_root_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${REPO_ROOT}/lib/net_exec.sh"
export GCM_PLATFORM=linux
PATH="\${1}"
wg_exec wg show ws-inet
EOF
        chmod 0755 "${wg_root_script}"
        create_directory "${tmp_dir}/empty_path"
        root_out="${tmp_dir}/wg_root.out"
        root_err="${tmp_dir}/wg_root.err"
        rc=0
        _run_as_root bash "${wg_root_script}" "${tmp_dir}/empty_path" \
            >"${root_out}" 2>"${root_err}" || rc=$?
        _assert_eq "127" "${rc}" \
            "root wg_exec returns 127 when wg is missing from PATH"
        _assert_eq "" "$(<"${root_out}")" \
            "root wg_exec keeps stdout empty when wg is missing"
        _assert_contains "$(<"${root_err}")" "wg not found in PATH" \
            "root wg_exec reports missing wg in PATH on stderr"
        rc=0
        _run_as_root bash "${wg_root_script}" "${stub_bin}:/usr/bin:/bin" \
            >"${root_out}" 2>"${root_err}" || rc=$?
        _assert_eq "127" "${rc}" \
            "root wg_exec returns 127 when wg binary is untrusted"
        _assert_eq "" "$(<"${root_out}")" \
            "root wg_exec keeps stdout empty when wg is untrusted"
        _assert_contains "$(<"${root_err}")" \
            "untrusted wg binary: ${stub_bin}/wg" \
            "root wg_exec reports untrusted wg path on stderr"
        # Real root accepts /usr/bin/true; userns sees host root as 65534
        # (non-root) and must reject it.
        if [[ -x /usr/bin/true && ! -L /usr/bin/true ]]; then
            if ((EUID == 0)); then
                gcm_is_trusted_wg_bin "/usr/bin/true" ||
                    die "gcm_is_trusted_wg_bin rejected /usr/bin/true"
            else
                if _run_as_root bash "${trust_script}" "/usr/bin/true" \
                    2>/dev/null; then
                    die "gcm_is_trusted_wg_bin accepted non-root /usr/bin/true"
                fi
            fi
        fi
        # Termux path must be rejected when EUID == 0.
        if _run_as_root bash "${trust_script}" \
            "/data/data/com.termux/files/usr/bin/wg" 2>/dev/null; then
            die "gcm_is_trusted_wg_bin accepted /data/data/com.termux path"
        fi
        # Detailed permission & symlink tests in isolated mount+user namespace.
        if command -v unshare >/dev/null 2>&1 &&
            unshare -rm sh -c 'mount -t tmpfs tmpfs /mnt' >/dev/null 2>&1; then
            root_perm_script="${tmp_dir}/check_root_perms.sh"
            cat >"${root_perm_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${REPO_ROOT}/lib/platform.sh"
source "${REPO_ROOT}/lib/net_exec.sh"
export GCM_PLATFORM=android
mount -t tmpfs tmpfs /mnt
chmod 0755 /mnt
mkdir -p /mnt/ok /mnt/wdir /mnt/tools
chmod 0755 /mnt/ok /mnt/tools
chmod 0775 /mnt/wdir
ln -s "\$(command -v realpath)" /mnt/tools/realpath
ln -s "\$(command -v stat)" /mnt/tools/stat
printf '#!/bin/sh\nexit 0\n' >/mnt/ok/wg
printf '#!/bin/sh\nexit 0\n' >/mnt/wdir/wg
chmod 0755 /mnt/ok/wg /mnt/wdir/wg
ln -s /mnt/wdir/wg /mnt/ok/sym_bad
ln -s /mnt/ok/wg /mnt/ok/sym_ok

# In an unprivileged userns, host '/' maps to 65534; normalize '/' to 0 755
# while using real kernel stat for all /mnt tmpfs files and directories.
stat() {
    local fmt="" a=""
    while ((\$# > 0)); do
        case "\$1" in
        -c) fmt="\$2"; shift 2 ;;
        --) shift; break ;;
        *) break ;;
        esac
    done
    for a in "\$@"; do
        if [[ "\${a}" == "/" ]]; then
            if [[ "\${fmt}" == "%u" ]]; then
                printf '0\n'
            elif [[ "\${fmt}" == "%u %g %a" ]]; then
                printf '0 0 755\n'
            else
                printf '0 755\n'
            fi
        else
            command stat -c "\${fmt}" -- "\${a}"
        fi
    done
}

gcm_is_trusted_wg_bin /mnt/ok/wg
gcm_is_trusted_wg_bin /mnt/ok/sym_ok
! gcm_is_trusted_wg_bin /mnt/wdir/wg
! gcm_is_trusted_wg_bin /mnt/ok/sym_bad
chmod 0775 /mnt/ok/wg
! gcm_is_trusted_wg_bin /mnt/ok/wg
chmod 0777 /mnt/ok/wg
! gcm_is_trusted_wg_bin /mnt/ok/wg
chmod 0755 /mnt/ok/wg

# Relative paths must fail closed without hanging when EUID == 0.
(
    cd /mnt/ok
    ! gcm_is_trusted_wg_bin ./wg
    ! gcm_is_trusted_wg_bin wg
    PATH=".:/mnt/tools"
    found="\$(gcm_find_wg_bin wg || true)"
    [[ "\${found}" != "./wg" && "\${found}" != "wg" ]]
    GCM_PLATFORM=linux PATH=".:/mnt/ok:/mnt/tools"
    ! gcm_find_wg_bin wg >/dev/null 2>&1
    gcm_clear_wg_bin_cache
    rc=0
    wg_exec wg show >/dev/null 2>&1 || rc=\$?
    [[ "\${rc}" -eq 127 ]]
)
(
    cd /mnt
    ! gcm_is_trusted_wg_bin ok/wg
    GCM_PLATFORM=linux PATH=".:/mnt/ok:/mnt/tools"
    [[ "\$(gcm_find_wg_bin wg)" == "/mnt/ok/wg" ]]
)
EOF
            chmod 0755 "${root_perm_script}"
            unshare -rm bash "${root_perm_script}" ||
                die "EUID==0 root permission/symlink trust checks failed"
        fi
    fi

    # 5b2) Android /data (0771 system:system 1000:1000) ancestor handling.
    (
        export GCM_PLATFORM="android"
        MOCK_DATA_STAT="1000 1000 771"
        MOCK_ADB_STAT="0 0 700"
        stat() {
            local a=""
            while (($# > 0)); do
                case "$1" in
                -c) shift 2 ;;
                --)
                    shift
                    break
                    ;;
                *) break ;;
                esac
            done
            for a in "$@"; do
                case "${a}" in
                /) printf '0 0 755\n' ;;
                /data) printf '%s\n' "${MOCK_DATA_STAT}" ;;
                /data/adb) printf '%s\n' "${MOCK_ADB_STAT}" ;;
                *) printf '0 0 755\n' ;;
                esac
            done
        }
        _gcm_stat_root_safe_paths \
            / /data /data/adb /data/adb/modules/gcm/bin/wg ||
            die "Android rejected stock /data (1000:1000 0771) ancestor"
        GCM_PLATFORM="linux" _gcm_stat_root_safe_paths / /data &&
            die "Linux accepted non-root /data (1000:1000 0771)"
        MOCK_DATA_STAT="1000 1000 777"
        _gcm_stat_root_safe_paths / /data &&
            die "Android accepted world-writable /data"
        MOCK_DATA_STAT="1000 2000 771"
        _gcm_stat_root_safe_paths / /data &&
            die "Android accepted non-system group-writable /data"
        MOCK_DATA_STAT="2000 2000 755"
        _gcm_stat_root_safe_paths / /data &&
            die "Android accepted non-system owner /data"
        MOCK_DATA_STAT="1000 1000 771"
        MOCK_ADB_STAT="1000 1000 771"
        _gcm_stat_root_safe_paths / /data /data/adb &&
            die "Android accepted non-root /data/adb child"
        true
    )

    # 5c) Proof check: bin/gcm --dry-run status never executes Termux wg canary.
    rm -f "${tmx_canary}"
    GCM_PLATFORM="android" GCM_TERMUX_USR="${tmx_u}" \
        GCM_RUN_DIR="${run_dir}" GCM_MOD_DIR="${tmp_dir}/mod_proof" \
        GCM_ANDROID_HAS_NETNS="0" \
        bash "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${cfg_dir}" -s "${state_dir}" status >/dev/null 2>&1 || true
    [[ ! -e "${tmx_canary}" ]] ||
        die "bin/gcm --dry-run status executed untrusted Termux wg canary"

    # 5d) gcm_resolve_wg_bin caching: 0 re-lookups, < <(...) inheritance,
    #     env invalidation, deleted/chmod invalidation, and function override.
    cache_dir_a="${tmp_dir}/cache_wg_a"
    cache_dir_b="${tmp_dir}/cache_wg_b"
    create_directory "${cache_dir_a}" "${cache_dir_b}"
    cat >"${cache_dir_a}/wg" <<'EOF'
#!/bin/sh
printf 'A:%s\n' "$*"
EOF
    cat >"${cache_dir_b}/wg" <<'EOF'
#!/bin/sh
printf 'B:%s\n' "$*"
EOF
    chmod 0755 "${cache_dir_a}/wg" "${cache_dir_b}/wg"
    (
        export GCM_PLATFORM="android"
        export GCM_MOD_DIR="${tmp_dir}/cache_mod_1"
        _orig_path="${PATH}"
        PATH="${cache_dir_a}"
        gcm_clear_wg_bin_cache
        find_cnt_file="${tmp_dir}/find_cnt"
        printf '0\n' >"${find_cnt_file}"
        _orig_find_wg_bin="$(declare -f gcm_find_wg_bin)"
        eval "_real_${_orig_find_wg_bin}"
        gcm_find_wg_bin() {
            local c
            c="$(<"${find_cnt_file}")"
            printf '%s\n' "$((c + 1))" >"${find_cnt_file}"
            _real_gcm_find_wg_bin "$@"
        }

        # First call misses cache and populates it in parent shell.
        resolved_wg=""
        gcm_resolve_wg_bin wg resolved_wg
        _assert_eq "${cache_dir_a}/wg" "${resolved_wg}" \
            "gcm_resolve_wg_bin resolves wg to cache_dir_a/wg"
        printf '0\n' >"${find_cnt_file}"

        # Subsequent calls in parent and < <(...) hit cache with 0 lookups.
        resolved_wg=""
        gcm_resolve_wg_bin wg resolved_wg
        _assert_eq "${cache_dir_a}/wg" "${resolved_wg}" \
            "gcm_resolve_wg_bin returns cached path on hit"
        _assert_eq "0" "$(<"${find_cnt_file}")" \
            "gcm_resolve_wg_bin cache hit performs zero gcm_find_wg_bin calls"

        sub_line="" sub_out=""
        while IFS= read -r sub_line; do
            sub_out="${sub_line}"
        done < <(wg_exec wg from_procsub)
        _assert_eq "A:from_procsub" "${sub_out}" \
            "wg_exec works inside < <(...) process substitution"
        _assert_eq "0" "$(<"${find_cnt_file}")" \
            "< <(...) inherits warm wg cache with zero gcm_find_wg_bin calls"

        # PATH change invalidates cache.
        PATH="${cache_dir_b}"
        resolved_wg=""
        gcm_resolve_wg_bin wg resolved_wg
        _assert_eq "${cache_dir_b}/wg" "${resolved_wg}" \
            "PATH change invalidates wg cache"
        _assert_eq "1" "$(<"${find_cnt_file}")" \
            "PATH change triggers single re-lookup"

        # GCM_MOD_DIR change invalidates cache.
        export GCM_MOD_DIR="${tmp_dir}/cache_mod_2"
        resolved_wg=""
        gcm_resolve_wg_bin wg resolved_wg
        _assert_eq "2" "$(<"${find_cnt_file}")" \
            "GCM_MOD_DIR change invalidates wg cache"

        # Losing +x invalidates cache and never caches negative lookup.
        PATH="${_orig_path}" chmod 0644 "${cache_dir_b}/wg"
        if gcm_resolve_wg_bin wg resolved_wg; then
            die "gcm_resolve_wg_bin accepted non-executable cached binary"
        fi
        PATH="${_orig_path}" chmod 0755 "${cache_dir_b}/wg"
        resolved_wg=""
        gcm_resolve_wg_bin wg resolved_wg
        _assert_eq "${cache_dir_b}/wg" "${resolved_wg}" \
            "negative lookup is not cached; restored binary resolves"

        # Deleting cached binary invalidates cache.
        PATH="${_orig_path}" rm -f "${cache_dir_b}/wg"
        if gcm_resolve_wg_bin wg resolved_wg; then
            die "gcm_resolve_wg_bin accepted deleted cached binary"
        fi

        # Shell function override always takes precedence over cached binary.
        PATH="${cache_dir_a}"
        gcm_resolve_wg_bin wg resolved_wg
        _assert_eq "${cache_dir_a}/wg" "${resolved_wg}" \
            "cache re-warmed with cache_dir_a/wg"
        wg() { printf 'FN:%s\n' "$*"; }
        resolved_wg=""
        gcm_resolve_wg_bin wg resolved_wg
        _assert_eq "wg" "${resolved_wg}" \
            "shell function override takes precedence over cached binary"
        _assert_eq "FN:hello" "$(wg_exec wg hello)" \
            "wg_exec invokes shell function override over cached binary"
        unset -f wg
    )

    # 5e) Linux EUID == 0 cached gcm_resolve_wg_bin / wg_exec behavior.
    if command -v unshare >/dev/null 2>&1 &&
        unshare -rm sh -c 'mount -t tmpfs tmpfs /mnt' >/dev/null 2>&1; then
        linux_cache_script="${tmp_dir}/check_linux_root_cache.sh"
        cat >"${linux_cache_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${REPO_ROOT}/lib/platform.sh"
source "${REPO_ROOT}/lib/net_exec.sh"
export GCM_PLATFORM=linux
orig_path="\${PATH}"
mount -t tmpfs tmpfs /mnt
chmod 0755 /mnt
mkdir -p /mnt/bin_a /mnt/bin_b /mnt/wdir /mnt/empty /mnt/tools
chmod 0755 /mnt/bin_a /mnt/bin_b /mnt/empty /mnt/tools
chmod 0775 /mnt/wdir
ln -s "\$(command -v realpath)" /mnt/tools/realpath
ln -s "\$(command -v stat)" /mnt/tools/stat
printf '#!/bin/sh\nprintf "A:%%s\\n" "\$*"\n' >/mnt/bin_a/wg
printf '#!/bin/sh\nprintf "B:%%s\\n" "\$*"\n' >/mnt/bin_b/wg
printf '#!/bin/sh\nexit 0\n' >/mnt/wdir/wg
chmod 0755 /mnt/bin_a/wg /mnt/bin_b/wg /mnt/wdir/wg

stat() {
    local fmt="" a=""
    while ((\$# > 0)); do
        case "\$1" in
        -c) fmt="\$2"; shift 2 ;;
        --) shift; break ;;
        *) break ;;
        esac
    done
    for a in "\$@"; do
        if [[ "\${a}" == "/" ]]; then
            if [[ "\${fmt}" == "%u" ]]; then
                printf '0\n'
            elif [[ "\${fmt}" == "%u %g %a" ]]; then
                printf '0 0 755\n'
            else
                printf '0 755\n'
            fi
        else
            command stat -c "\${fmt}" -- "\${a}"
        fi
    done
}

find_cnt=/mnt/find_cnt
trust_cnt=/mnt/trust_cnt
trust_paths=/mnt/trust_paths
printf '0\n' >"\${find_cnt}"
printf '0\n' >"\${trust_cnt}"
: >"\${trust_paths}"

_orig_find="\$(declare -f gcm_find_wg_bin)"
eval "_real_\${_orig_find}"
gcm_find_wg_bin() {
    local c
    c="\$(<"\${find_cnt}")"
    printf '%s\n' "\$((c + 1))" >"\${find_cnt}"
    _real_gcm_find_wg_bin "\$@"
}

_orig_trust="\$(declare -f gcm_is_trusted_wg_bin)"
eval "_real_\${_orig_trust}"
gcm_is_trusted_wg_bin() {
    local c
    c="\$(<"\${trust_cnt}")"
    printf '%s\n' "\$((c + 1))" >"\${trust_cnt}"
    printf '%s\n' "\${1:-}" >>"\${trust_paths}"
    _real_gcm_is_trusted_wg_bin "\$@"
}

# Cold miss runs a single lookup and a single trust check (no duplicate).
PATH="/mnt/bin_a:/mnt/tools"
gcm_clear_wg_bin_cache
out="\$(wg_exec wg cold)"
[[ "\${out}" == "A:cold" ]]
[[ "\$(<"\${find_cnt}")" == "1" ]]
[[ "\$(<"\${trust_cnt}")" == "1" ]]

# Warm cache in parent shell, then verify 0 checks on hits and in < <(...).
res=""
gcm_resolve_wg_bin wg res
[[ "\${res}" == "/mnt/bin_a/wg" ]]
printf '0\n' >"\${find_cnt}"
printf '0\n' >"\${trust_cnt}"

res=""
gcm_resolve_wg_bin wg res
[[ "\${res}" == "/mnt/bin_a/wg" ]]
[[ "\$(wg_exec wg hit)" == "A:hit" ]]
sub_line="" sub_out=""
while IFS= read -r sub_line; do
    sub_out="\${sub_line}"
done < <(wg_exec wg procsub)
[[ "\${sub_out}" == "A:procsub" ]]
[[ "\$(<"\${find_cnt}")" == "0" ]]
[[ "\$(<"\${trust_cnt}")" == "0" ]]

# PATH change invalidates cache.
PATH="/mnt/bin_b:/mnt/tools"
gcm_resolve_wg_bin wg res
[[ "\${res}" == "/mnt/bin_b/wg" ]]
[[ "\$(wg_exec wg from_b)" == "B:from_b" ]]
[[ "\$(<"\${find_cnt}")" == "1" ]]
[[ "\$(<"\${trust_cnt}")" == "1" ]]

# chmod losing +x invalidates cache; restoring +x succeeds.
PATH="\${orig_path}" chmod 0644 /mnt/bin_b/wg
rc=0
wg_exec wg fail_chmod >/dev/null 2>&1 || rc=\$?
[[ "\${rc}" -eq 127 ]]
PATH="\${orig_path}" chmod 0755 /mnt/bin_b/wg
[[ "\$(wg_exec wg ok_chmod)" == "B:ok_chmod" ]]

# Deletion invalidates cache.
PATH="\${orig_path}" rm -f /mnt/bin_b/wg
rc=0
wg_exec wg fail_del >/dev/null 2>&1 || rc=\$?
[[ "\${rc}" -eq 127 ]]

# Ownership change invalidates cache when cached file is no longer EUID-owned.
PATH="/mnt/bin_a:/mnt/tools"
gcm_resolve_wg_bin wg res
[[ "\${res}" == "/mnt/bin_a/wg" ]]
if [[ -x /usr/bin/true && ! -O /usr/bin/true ]]; then
    PATH="\${orig_path}" mount --bind /usr/bin/true /mnt/bin_a/wg
    rc=0
    wg_exec wg fail_owner >/dev/null 2>&1 || rc=\$?
    PATH="\${orig_path}" umount /mnt/bin_a/wg
    [[ "\${rc}" -eq 127 ]]
    [[ "\$(wg_exec wg back_owner)" == "A:back_owner" ]]
fi

# Untrusted paths (writable parent or writable file) are rejected with 127.
PATH="/mnt/wdir:/mnt/tools"
rc=0
wg_exec wg fail_wdir >/dev/null 2>&1 || rc=\$?
[[ "\${rc}" -eq 127 ]]
PATH="/mnt/bin_a:/mnt/tools"
PATH="\${orig_path}" chmod 0775 /mnt/bin_a/wg
gcm_clear_wg_bin_cache
rc=0
wg_exec wg fail_wfile >/dev/null 2>&1 || rc=\$?
PATH="\${orig_path}" chmod 0755 /mnt/bin_a/wg
[[ "\${rc}" -eq 127 ]]

# Strict PATH-only on Linux: no fallback to /system/bin or /vendor/bin.
PATH="/mnt/empty:/mnt/tools"
: >"\${trust_paths}"
! gcm_find_wg_bin wg >/dev/null 2>&1
[[ ! -s "\${trust_paths}" ]]
GCM_PLATFORM=android gcm_find_wg_bin wg >/dev/null 2>&1 || true
PATH="\${orig_path}" grep -qx '/system/bin/wg' "\${trust_paths}"
EOF
        chmod 0755 "${linux_cache_script}"
        unshare -rm bash "${linux_cache_script}" ||
            die "Linux EUID==0 wg cache/trust tests failed"
    fi
)

# === 6. bin/gcm rejects gcm app on Android ===
(
    app_err="${tmp_dir}/app_android.err"
    rc=0
    GCM_PLATFORM=android "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${cfg_dir}" -s "${state_dir}" app status \
        >/dev/null 2>"${app_err}" || rc=$?
    _assert_eq "1" "${rc}" "gcm app exits 1 on Android"
    _assert_contains "$(<"${app_err}")" \
        "gcm app is not supported on Android." \
        "gcm app clear Android rejection message"
)

# === 7. gcm config show/get/set/boot-lock/excludes ===
(
    # shellcheck source=../lib/config_cli.sh
    source "${REPO_ROOT}/lib/config_cli.sh"

    cfg_a="${tmp_dir}/cfg_android"
    create_directory "${cfg_a}"
    cat >"${cfg_a}/config.env" <<'EOF'
# User comment preserved
WS_INET_ENABLED=1
WS_PROTOCOL=wireguard
EOF
    cat >"${cfg_a}/excludes.cidr" <<'EOF'
# Existing comment
192.0.2.0/24
EOF

    # Non-dry-run CLI fails when not root.
    if ((EUID != 0)); then
        rc=0
        GCM_PLATFORM=android "${REPO_ROOT}/bin/gcm" \
            -c "${cfg_a}" -s "${state_dir}" config set WS_LOCATION CA \
            >/dev/null 2>&1 || rc=$?
        _assert_eq "1" "${rc}" "gcm config set requires root without dry-run"
    fi

    # Dry-run CLI works unprivileged.
    show_out="$(
        GCM_PLATFORM=android "${REPO_ROOT}/bin/gcm" --dry-run \
            -c "${cfg_a}" -s "${state_dir}" config show
    )"
    _assert_contains "${show_out}" "WS_INET_ENABLED=1" "config show key"
    _assert_contains "${show_out}" "# boot_killswitch=0" \
        "config show boot_killswitch=0"
    _assert_contains "${show_out}" "# excludes=192.0.2.0/24" \
        "config show excludes"

    get_out="$(
        GCM_PLATFORM=android "${REPO_ROOT}/bin/gcm" --dry-run \
            -c "${cfg_a}" -s "${state_dir}" config get WS_PROTOCOL
    )"
    _assert_eq "wireguard" "${get_out}" "config get WS_PROTOCOL"

    # Test atomic mutations with require_root stubbed.
    export GCM_PLATFORM="android"
    export GCM_CONFIG_DIR="${cfg_a}"
    export GCM_DRY_RUN=0
    require_root() { return 0; }

    gcm_cmd_config set WS_PROTOCOL amneziawg
    gcm_cmd_config set WS_LOCATION "US East"
    _assert_eq "640" "$(_mode_of "${cfg_a}/config.env")" \
        "config set preserves 0640 mode"
    _assert_eq "1" "$(grep -c '^WS_PROTOCOL=' "${cfg_a}/config.env")" \
        "config set replaces key in place without duplicate"
    _assert_contains "$(<"${cfg_a}/config.env")" "# User comment preserved" \
        "config set preserves comments"
    _assert_eq "amneziawg" "$(gcm_cmd_config get WS_PROTOCOL)" \
        "config get after set"
    _assert_eq "US East" "$(gcm_cmd_config get WS_LOCATION)" \
        "config get quoted value after set"

    # Invalid keys, invalid values, and cross-key config_validate failures.
    for bad_args in \
        "BAD_KEY:1" \
        "WS_PROTOCOL:bogus" \
        "WS_INET_ENABLED:maybe" \
        "P2P_DIRECT_WAN:1"; do
        bk="${bad_args%%:*}"
        bv="${bad_args#*:}"
        rc=0
        (gcm_cmd_config set "${bk}" "${bv}") >/dev/null 2>&1 || rc=$?
        _assert_eq "1" "${rc}" "config set rejects ${bk}=${bv}"
    done
    rc=0
    (gcm_cmd_config set WS_LOCATION $'CA\nBAD=1') >/dev/null 2>&1 || rc=$?
    _assert_eq "1" "${rc}" "config set rejects newline injection"
    _assert_eq "amneziawg" "$(gcm_cmd_config get WS_PROTOCOL)" \
        "rejected config set leaves valid config.env intact"

    # Multi-pair atomic set and transition + odd arg count rejection.
    gcm_cmd_config set WS_INET_ENABLED 0 WS_P2P_ENABLED 1
    _assert_eq "640" "$(_mode_of "${cfg_a}/config.env")" \
        "multi-pair config set preserves 0640 mode"
    _assert_eq "0" "$(gcm_cmd_config get WS_INET_ENABLED)" \
        "multi-pair set persists WS_INET_ENABLED=0"
    _assert_eq "1" "$(gcm_cmd_config get WS_P2P_ENABLED)" \
        "multi-pair set persists WS_P2P_ENABLED=1"

    gcm_cmd_config set WS_P2P_ENABLED 0 P2P_DIRECT_WAN 1
    _assert_eq "640" "$(_mode_of "${cfg_a}/config.env")" \
        "atomic transition config set preserves 0640 mode"
    _assert_eq "0" "$(gcm_cmd_config get WS_P2P_ENABLED)" \
        "atomic transition persists WS_P2P_ENABLED=0"
    _assert_eq "1" "$(gcm_cmd_config get P2P_DIRECT_WAN)" \
        "atomic transition persists P2P_DIRECT_WAN=1"
    (
        config_load "${cfg_a}"
        config_validate
    )

    rc=0
    (gcm_cmd_config set WS_LOCATION) >/dev/null 2>&1 || rc=$?
    _assert_eq "1" "${rc}" "config set rejects odd argument count"
    _assert_eq "1" "$(gcm_cmd_config get P2P_DIRECT_WAN)" \
        "odd-arg config set leaves config.env intact"

    # boot-lock on | off + show
    gcm_cmd_config boot-lock on
    _assert_eq "1" "$(<"${cfg_a}/boot_killswitch")" \
        "boot-lock on writes boot_killswitch=1"
    _assert_eq "644" "$(_mode_of "${cfg_a}/boot_killswitch")" \
        "boot_killswitch mode"
    _assert_contains "$(gcm_cmd_config show)" "# boot_killswitch=1" \
        "config show reflects boot_killswitch=1"
    gcm_cmd_config boot-lock off
    [[ ! -e "${cfg_a}/boot_killswitch" ]] ||
        die "boot-lock off did not remove boot_killswitch"

    # excludes list | add | del
    gcm_cmd_config excludes add "198.51.100.0/24"
    gcm_cmd_config excludes add "198.51.100.0/24"
    _assert_eq "1" "$(grep -c '198.51.100.0/24' "${cfg_a}/excludes.cidr")" \
        "excludes add deduplicates existing CIDR"
    ex_list="$(gcm_cmd_config excludes list)"
    _assert_contains "${ex_list}" "192.0.2.0/24" "excludes list keeps old"
    _assert_contains "${ex_list}" "198.51.100.0/24" \
        "excludes list shows added"
    rc=0
    (gcm_cmd_config excludes add "not-a-cidr") >/dev/null 2>&1 || rc=$?
    _assert_eq "1" "${rc}" "excludes add rejects invalid CIDR"
    gcm_cmd_config excludes del "192.0.2.0/24"
    ex_list="$(gcm_cmd_config excludes list)"
    _assert_not_contains "${ex_list}" "192.0.2.0/24" \
        "excludes del removes CIDR"
    _assert_contains "${ex_list}" "198.51.100.0/24" \
        "excludes del keeps remaining CIDR"
    _assert_contains "$(<"${cfg_a}/excludes.cidr")" "# Existing comment" \
        "excludes.cidr comment preserved on disk"

    # Android fwmark validation: zero low 16 bits and no 0x05620000 overlap.
    cfg_fw="${tmp_dir}/cfg_and_fw"
    create_directory "${cfg_fw}"
    for fw_case in \
        "MARK_INET=0x05220001|low 16 bits" \
        "MARK_P2P=0x05420001|low 16 bits" \
        "MARK_INET=0x05620000|underlay mark" \
        "MARK_P2P=0x05620000|underlay mark" \
        "MARK_INET=0x05820000|FCM bypass mark" \
        "MARK_P2P=0x05820000|FCM bypass mark"; do
        fw_line="${fw_case%%|*}"
        fw_exp="${fw_case#*|}"
        printf '%s\n' "${fw_line}" >"${cfg_fw}/config.env"
        fw_err=""
        fw_rc=0
        fw_err="$(config_load "${cfg_fw}" 2>&1)" || fw_rc=$?
        _assert_eq "1" "${fw_rc}" "android fwmark rejects ${fw_line}"
        _assert_contains "${fw_err}" "${fw_exp}" \
            "android fwmark error for ${fw_line}"
    done

    # CONTROL_URL rejects backslash in p2p.env.
    printf 'CONTROL_URL=https://ctl.example.com\\path\n' >"${cfg_fw}/p2p.env"
    cu_err=""
    cu_rc=0
    cu_err="$(config_load_p2p "${cfg_fw}" 2>&1)" || cu_rc=$?
    _assert_eq "1" "${cu_rc}" "CONTROL_URL rejects backslash"
    _assert_contains "${cu_err}" "Invalid CONTROL_URL" \
        "CONTROL_URL backslash error message"
)

# === 8. gcm_p2p_netns outvar, PATH head-anchoring, EUID==0 TMPDIR, wg bin ===
(
    export GCM_PLATFORM="android"
    export GCM_DRY_RUN=0

    # 8a) gcm_p2p_netns <out_var> assigns parent variable without subshell.
    export GCM_ANDROID_HAS_NETNS=1
    p2p_ns=""
    gcm_p2p_netns p2p_ns
    _assert_eq "ns_p2p" "${p2p_ns}" "gcm_p2p_netns outvar when netns=1"

    export GCM_ANDROID_HAS_NETNS=0
    p2p_ns="stale_val"
    gcm_p2p_netns p2p_ns
    _assert_eq "" "${p2p_ns}" "gcm_p2p_netns outvar cleared when netns=0"

    # 8b) gcm_android_init_env head-anchors prefix in PATH without duplicating,
    #     and rejects relative TMPDIR=".".
    mod_h="${tmp_dir}/mod_head"
    run_h="${tmp_dir}/run_head"
    create_directory "${mod_h}/bin" "${run_h}"
    export GCM_MOD_DIR="${mod_h}"
    export GCM_RUN_DIR="${run_h}"
    export TMPDIR="."
    pfx="${mod_h}/bin:/system/bin:/vendor/bin"
    export PATH="/usr/bin:${pfx}"
    gcm_android_init_env
    _assert_eq "${run_h}/tmp" "${TMPDIR}" \
        "gcm_android_init_env rejects relative TMPDIR='.'"
    case "${PATH}" in
    "${pfx}:"*) ;;
    *) die "gcm_android_init_env did not head-anchor PATH: ${PATH}" ;;
    esac
    path_once="${PATH}"
    gcm_android_init_env
    _assert_eq "${path_once}" "${PATH}" \
        "gcm_android_init_env is idempotent when prefix is at PATH head"

    # 8b2) gcm_android_has_netns creates missing GCM_RUN_DIR with mode 0700.
    if [[ -e /proc/self/ns/net ]]; then
        (
            unset GCM_ANDROID_HAS_NETNS
            _GCM_ANDROID_HAS_NETNS_CACHE=""
            run_netns="${tmp_dir}/has_netns_run"
            export GCM_RUN_DIR="${run_netns}"
            ip() { return 0; }
            gcm_android_has_netns
            [[ -d "${run_netns}" ]] ||
                die "gcm_android_has_netns did not create GCM_RUN_DIR"
            _assert_eq "700" "$(_mode_of "${run_netns}")" \
                "gcm_android_has_netns creates GCM_RUN_DIR with mode 0700"
        )
    fi

    # 8c) gcm_android_init_env rejects non-owned TMPDIR when EUID == 0.
    init_script="${tmp_dir}/and_init_euid0.sh"
    cat >"${init_script}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${REPO_ROOT}/lib/platform.sh"
gcm_android_init_env
printf '%s\n' "\${TMPDIR}"
EOF
    chmod 0755 "${init_script}"
    if ((EUID == 0)); then
        bad_tmp="${tmp_dir}/non_owned_tmp"
        create_directory "${bad_tmp}"
        chown 65534:65534 "${bad_tmp}"
        out_tmp="$(
            GCM_PLATFORM=android GCM_DRY_RUN=0 GCM_RUN_DIR="${run_h}" \
                GCM_MOD_DIR="${mod_h}" TMPDIR="${bad_tmp}" \
                bash "${init_script}"
        )"
        _assert_eq "${run_h}/tmp" "${out_tmp}" \
            "gcm_android_init_env rejects non-owned TMPDIR (root)"
    elif command -v unshare >/dev/null 2>&1 &&
        unshare -r bash -c '[[ -d /tmp && -w /tmp && ! -O /tmp ]]' \
            >/dev/null 2>&1; then
        out_tmp="$(
            unshare -r env GCM_PLATFORM=android GCM_DRY_RUN=0 \
                GCM_RUN_DIR="${run_h}" GCM_MOD_DIR="${mod_h}" \
                TMPDIR=/tmp bash "${init_script}"
        )"
        _assert_eq "${run_h}/tmp" "${out_tmp}" \
            "gcm_android_init_env rejects non-owned TMPDIR (userns)"
    fi

    # 8d) gcm_find_wg_bin edge cases: PATH dir ignored, aliases, function, miss.
    wg_probe_bin="${tmp_dir}/wg_probe_bin"
    create_directory "${wg_probe_bin}/wg"
    cat >"${wg_probe_bin}/awg" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    chmod 0755 "${wg_probe_bin}/awg"
    (
        PATH="${wg_probe_bin}"
        if gcm_find_wg_bin wireguard >/dev/null 2>&1; then
            die "gcm_find_wg_bin accepted directory named wg"
        fi
        _assert_eq "${wg_probe_bin}/awg" "$(gcm_find_wg_bin amneziawg)" \
            "gcm_find_wg_bin resolves amneziawg alias to awg"
        wg() { return 0; }
        _assert_eq "wg" "$(gcm_find_wg_bin wireguard)" \
            "gcm_find_wg_bin prefers declared shell function"
        if gcm_find_wg_bin nonexistent_wg_tool >/dev/null 2>&1; then
            die "gcm_find_wg_bin returned 0 for missing tool"
        fi
    )

    # 8e) gcm_find_wg_bin resolves $(gcm_mod_dir)/bin/{wg,awg} outside PATH.
    mod_wg="${tmp_dir}/mod_wg_bundled"
    empty_path="${tmp_dir}/empty_wg_path"
    create_directory "${mod_wg}/bin" "${empty_path}"
    printf '#!/bin/sh\nexit 0\n' >"${mod_wg}/bin/wg"
    printf '#!/bin/sh\nexit 0\n' >"${mod_wg}/bin/awg"
    chmod 0755 "${mod_wg}/bin/wg" "${mod_wg}/bin/awg"
    (
        export GCM_MOD_DIR="${mod_wg}"
        PATH="${empty_path}"
        _assert_eq "${mod_wg}/bin/wg" "$(gcm_find_wg_bin wg)" \
            "gcm_find_wg_bin finds bundled mod_dir/bin/wg outside PATH"
        _assert_eq "${mod_wg}/bin/awg" "$(gcm_find_wg_bin awg)" \
            "gcm_find_wg_bin finds bundled mod_dir/bin/awg outside PATH"
    )
)

# === 9. GCM_SYS_MODULE_DIR override & gcm_pidfile_matches fail-closed ===
(
    export GCM_PLATFORM="android"
    export GCM_DRY_RUN=1
    sys_mod="${tmp_dir}/sys_modules"
    create_directory "${sys_mod}"
    export GCM_SYS_MODULE_DIR="${sys_mod}"
    if gcm_android_probe_wg_kernel amneziawg; then
        die "gcm_android_probe_wg_kernel succeeded without module dir"
    fi
    create_directory "${sys_mod}/amneziawg"
    gcm_android_probe_wg_kernel amneziawg ||
        die "gcm_android_probe_wg_kernel failed with GCM_SYS_MODULE_DIR"

    if [[ -r /proc/self/cmdline ]]; then
        (
            pid_f="${run_dir}/unreadable_cmd.pid"
            bogus_pid="999999999"
            [[ ! -e "/proc/${bogus_pid}/cmdline" ]] || exit 0
            printf '%s\n' "${bogus_pid}" >"${pid_f}"
            kill() { return 0; }
            if gcm_pidfile_matches "${pid_f}" "sleep"; then
                die "gcm_pidfile_matches matched unreadable /proc cmdline"
            fi
        )
    fi
)

printf 'All test_android_platform.sh tests passed.\n'
