#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools jq openssl

tmp_dir=""
test_init_sandbox

# === 1. write_file_atomic under suppressed set -e ===
wf_dir="${tmp_dir}/wf"
wf_dest="${wf_dir}/target.conf"
wf_rb_log="${tmp_dir}/wf_rb.log"
create_directory "${wf_dir}"
printf 'original\n' >"${wf_dest}"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    dest="$2"
    rb_log="$3"
    export GCM_STRICT_TRAPS=1
    source "${repo}/lib/common.sh"
    gcm_init_traps

    # 1a. Failing mv under || rc=$?
    mv() {
        printf "simulated mv error\n" >&2
        return 1
    }
    rc=0
    write_file_atomic "${dest}" "0600" "new-payload" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 11
    unset -f mv

    # 1b. Failing sync under if !
    sync() {
        printf "simulated sync error\n" >&2
        return 1
    }
    if write_file_atomic "${dest}" "0600" "sync-payload" 2>/dev/null; then
        exit 12
    fi
    unset -f sync

    # 1c. Failing mktemp under || rc=$?
    mktemp() { return 1; }
    rc=0
    write_file_atomic "${dest}" "0600" "mktemp-payload" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 13
    unset -f mktemp

    # 1d. Failing create_directory under gcm_run_rollback_step
    create_directory() {
        printf "simulated mkdir error\n" >&2
        return 1
    }
    gcm_run_rollback_step "restore-file" \
        write_file_atomic "${dest}" "0600" "dir-payload" >"${rb_log}" 2>&1
    unset -f create_directory
' _ "${REPO_ROOT}" "${wf_dest}" "${wf_rb_log}"

_assert_eq "original" "$(<"${wf_dest}")" \
    "write_file_atomic preserves existing destination on failure"
if compgen -G "${wf_dest}.tmp.*" >/dev/null; then
    die "write_file_atomic leaked temp file after failure"
fi
_assert_contains "$(<"${wf_rb_log}")" \
    "Rollback step 'restore-file' failed (exit 1): simulated mkdir error" \
    "write_file_atomic rollback warning logged"
printf 'PASS: write_file_atomic propagates errors and cleans temp files.\n'

# === 2. _app_sync_root_nft under suppressed set -e ===
nft_dir="${tmp_dir}/apps_nft"
nft_cfg="${nft_dir}/etc"
nft_run="${nft_dir}/run"
nft_apps="${nft_run}/apps"
create_directory "${nft_cfg}" "${nft_apps}"
cat >"${nft_cfg}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
EOF
cat >"${nft_apps}/demo.json" <<'EOF'
{"vp_if":"vp_demo","app_ip":"10.200.1.2","allow_p2p":0,"ports":"8080"}
EOF

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    cfg="$2"
    run_d="$3"
    apps_d="$4"
    export GCM_RUN_DIR="${run_d}"
    export GCM_APPS_RUN_DIR="${apps_d}"
    export GCM_DRY_RUN=0
    export GCM_FORCE_REFRESH=0
    source "${repo}/lib/common.sh"
    source "${repo}/lib/apps_nft.sh"

    # 2a. Failing _run_nft -f - under || true must not write fp_apps_nft
    _run_nft() {
        if [[ "${1:-}" == "list" ]]; then
            return 1
        fi
        printf "nft busy\n" >&2
        return 1
    }
    rc=0
    _app_sync_root_nft "${cfg}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 21
    _app_sync_root_nft "${cfg}" 2>/dev/null || true
    [[ ! -e "${run_d}/fp_apps_nft" ]] || exit 22

    # 2b. Failing openssl dgst must return non-zero and skip _run_nft -f -
    nft_apply_called=0
    _run_nft() {
        if [[ "${1:-}" == "-f" ]]; then
            nft_apply_called=1
        fi
        return 0
    }
    openssl() { return 1; }
    rc=0
    _app_sync_root_nft "${cfg}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 23
    ((nft_apply_called == 0)) || exit 24
    [[ ! -e "${run_d}/fp_apps_nft" ]] || exit 25
    unset -f openssl

    # 2c. Failing _run_nft delete table must not clear fp_apps_nft
    rm -f "${apps_d}/demo.json"
    printf "sentinel-fp\n" >"${run_d}/fp_apps_nft"
    _run_nft() {
        if [[ "${1:-}" == "list" ]]; then
            return 0
        fi
        if [[ "${1:-}" == "delete" ]]; then
            printf "nft delete failed\n" >&2
            return 1
        fi
        return 0
    }
    rc=0
    _app_sync_root_nft "${cfg}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 26
    _app_sync_root_nft "${cfg}" 2>/dev/null || true
    [[ -f "${run_d}/fp_apps_nft" ]] || exit 27
    [[ "$(<"${run_d}/fp_apps_nft")" == "sentinel-fp" ]] || exit 28
' _ "${REPO_ROOT}" "${nft_cfg}" "${nft_run}" "${nft_apps}"
printf 'PASS: _app_sync_root_nft keeps fp_apps_nft unpoisoned on failure.\n'

# === 3. _unbound_sync_conf_file and unbound_dns_apply ===
dns_dir="${tmp_dir}/dns"
dns_run="${dns_dir}/run"
dns_cfg="${dns_dir}/etc"
dns_tmp="${dns_dir}/tmp"
dns_bin="${dns_dir}/bin"
dns_rb1="${dns_dir}/rb1.log"
dns_rb2="${dns_dir}/rb2.log"
create_directory "${dns_run}" "${dns_cfg}" "${dns_tmp}" "${dns_bin}"
printf 'existing-unbound-conf\n' >"${dns_run}/unbound.conf"

cat >"${dns_bin}/unbound-checkconf" <<'EOF'
#!/usr/bin/env bash
printf 'syntax error in unbound.conf\n' >&2
exit 3
EOF
chmod 0755 "${dns_bin}/unbound-checkconf"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    run_d="$2"
    cfg_d="$3"
    tmp_d="$4"
    bin_d="$5"
    rb1="$6"
    rb2="$7"
    export PATH="${bin_d}:${PATH}"
    export TMPDIR="${tmp_d}"
    export GCM_RUN_DIR="${run_d}"
    export GCM_CONFIG_DIR="${cfg_d}"
    export GCM_UNBOUND_CONF="${run_d}/unbound.conf"
    export GCM_UPLINK_LINKS_FILE="${run_d}/uplink_dns_links"
    export GCM_DRY_RUN=0
    export GCM_SKIP_RESOLVECTL=0
    export GCM_FORCE_REFRESH=0
    export GCM_STRICT_TRAPS=1
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/unbound_dns.sh"
    gcm_init_traps

    # 3a. Failing unbound-checkconf under gcm_run_rollback_step & if !
    changed=0
    gcm_run_rollback_step "dns-conf" \
        _unbound_sync_conf_file "server:" changed >"${rb1}" 2>&1
    if _unbound_sync_conf_file "server:" changed 2>/dev/null; then
        exit 31
    fi
    [[ "$(<"${GCM_UNBOUND_CONF}")" == "existing-unbound-conf" ]] || exit 32
    if compgen -G "${tmp_d}/gcm.*" >/dev/null; then
        exit 33
    fi

    # 3b. Propagate write_file_atomic failure from _unbound_sync_conf_file
    rm -f "${bin_d}/unbound-checkconf"
    hash -r
    (
        write_file_atomic() { return 1; }
        rc=0
        _unbound_sync_conf_file "server:" changed 2>/dev/null || rc=$?
        ((rc != 0)) || exit 34
    )

    # 3c. Failing resolvectl in unbound_dns_apply under gcm_run_rollback_step
    systemctl() {
        case "${1:-}" in
        is-active) return 0 ;;
        show) printf "inv-123\n" ;;
        *) return 0 ;;
        esac
    }
    _unbound_ensure_listening() { return 0; }
    _dns_active_uplinks() { printf "eth0\n"; }
    resolvectl() {
        if [[ "${1:-}" == "domain" ]]; then
            printf "resolved bus error\n" >&2
            return 1
        fi
        return 0
    }
    gcm_run_rollback_step "dns-apply" \
        unbound_dns_apply "ws-inet" "10.255.255.1" "0" "" >"${rb2}" 2>&1
    [[ ! -e "${run_d}/fp_dns_apply" ]] || exit 35

    # 3d. Failing _dns_set_uplinks_default_route under if !
    resolvectl() { return 0; }
    _dns_set_uplinks_default_route() { return 1; }
    if unbound_dns_apply "ws-inet" "10.255.255.1" "0" "" 2>/dev/null; then
        exit 36
    fi
    [[ ! -e "${run_d}/fp_dns_apply" ]] || exit 37
' _ "${REPO_ROOT}" "${dns_run}" "${dns_cfg}" "${dns_tmp}" "${dns_bin}" \
    "${dns_rb1}" "${dns_rb2}"

_assert_contains "$(<"${dns_rb1}")" \
    "Rollback step 'dns-conf' failed (exit 3): syntax error in unbound.conf" \
    "_unbound_sync_conf_file rollback warning logged"
_assert_contains "$(<"${dns_rb2}")" \
    "Rollback step 'dns-apply' failed (exit 1): resolved bus error" \
    "unbound_dns_apply rollback warning logged"
printf 'PASS: unbound_dns propagates checkconf and resolvectl failures.\n'

# === 4. fw_apply_ruleset, fw_teardown, and rules_install ===
fw_dir="${tmp_dir}/fw"
fw_run="${fw_dir}/run"
fw_rb1="${fw_dir}/rb_apply.log"
fw_rb2="${fw_dir}/rb_teardown.log"
fw_rb3="${fw_dir}/rb_rules_route.log"
fw_rb4="${fw_dir}/rb_rules_batch.log"
create_directory "${fw_run}"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    run_d="$2"
    rb1="$3"
    rb2="$4"
    rb3="$5"
    rb4="$6"
    export GCM_RUN_DIR="${run_d}"
    export GCM_DRY_RUN=0
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/routing_fw.sh"
    config_load "${run_d}"

    # 4a. fw_apply_ruleset failing _run_nft -f - under gcm_run_rollback_step
    printf "guard-fp\n" >"${run_d}/fp_dns_guard"
    fw_render_ruleset() { printf "flush ruleset\n"; }
    _run_nft() {
        printf "nft load error\n" >&2
        return 1
    }
    gcm_run_rollback_step "fw-apply" \
        fw_apply_ruleset "10.0.0.2" "" "" 443 >"${rb1}" 2>&1
    [[ -f "${run_d}/fp_dns_guard" ]] || exit 41

    # 4b. fw_apply_ruleset failing fw_render_ruleset even with pipefail off
    fw_render_ruleset() { return 2; }
    _run_nft() {
        cat >/dev/null
        return 0
    }
    set +o pipefail
    rc=0
    fw_apply_ruleset "10.0.0.2" "" "" 443 || rc=$?
    set -o pipefail
    ((rc != 0)) || exit 42
    [[ -f "${run_d}/fp_dns_guard" ]] || exit 43

    # 4c. fw_teardown failing _run_nft delete table under gcm_run_rollback_step
    _run_nft() {
        if [[ "${1:-}" == "list" ]]; then
            return 0
        fi
        printf "nft del error\n" >&2
        return 1
    }
    gcm_run_rollback_step "fw-teardown" fw_teardown >"${rb2}" 2>&1
    [[ -f "${run_d}/fp_dns_guard" ]] || exit 44

    # 4d. rules_install failing IPv4 route must not fall through to IPv6
    v6_called=0
    _clear_gcm_rules() { return 0; }
    _run_ip() {
        if [[ "${1:-}" == "-6" ]]; then
            v6_called=1
            return 0
        fi
        if [[ "${1:-}" == "-4" && "${2:-}" == "route" ]]; then
            printf "ipv4 route error\n" >&2
            return 1
        fi
        return 0
    }
    gcm_run_rollback_step "rules-route" rules_install 0 1 >"${rb3}" 2>&1
    ((v6_called == 0)) || exit 45

    # 4e. rules_install failing IPv4 batch must not fall through to IPv6 batch
    v6_batch_called=0
    _run_ip() {
        if [[ "${1:-}" == "-4" && "${2:-}" == "-batch" ]]; then
            printf "ipv4 batch error\n" >&2
            return 1
        fi
        if [[ "${1:-}" == "-6" && "${2:-}" == "-batch" ]]; then
            v6_batch_called=1
            return 0
        fi
        return 0
    }
    gcm_run_rollback_step "rules-batch" rules_install 0 0 >"${rb4}" 2>&1
    ((v6_batch_called == 0)) || exit 46
' _ "${REPO_ROOT}" "${fw_run}" "${fw_rb1}" "${fw_rb2}" "${fw_rb3}" "${fw_rb4}"

_assert_contains "$(<"${fw_rb1}")" \
    "Rollback step 'fw-apply' failed (exit 1): nft load error" \
    "fw_apply_ruleset rollback warning logged"
_assert_contains "$(<"${fw_rb2}")" \
    "Rollback step 'fw-teardown' failed (exit 1): nft del error" \
    "fw_teardown rollback warning logged"
_assert_contains "$(<"${fw_rb3}")" \
    "Rollback step 'rules-route' failed (exit 1): ipv4 route error" \
    "rules_install route rollback warning logged"
_assert_contains "$(<"${fw_rb4}")" \
    "Rollback step 'rules-batch' failed (exit 1): ipv4 batch error" \
    "rules_install batch rollback warning logged"
printf 'PASS: routing_fw propagates nft/ip failures without cache poison.\n'

# === 5. _apply_outer_wg_link under suppressed set -e ===
wg_dir="${tmp_dir}/wg"
wg_rb="${wg_dir}/rb_wg.log"
create_directory "${wg_dir}"
printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${wg_dir}/priv.key"
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' >"${wg_dir}/psk.key"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    wdir="$2"
    rb_log="$3"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/wg_link.sh"

    # 5a. wireguard branch returns _run_wg set exit status
    _run_wg() {
        printf "wg set failed\n" >&2
        return 7
    }
    rc=0
    _apply_outer_wg_link "ws-inet" "wireguard" "0x51801" \
        "${wdir}/priv.key" "${wdir}/psk.key" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" \
        "198.51.100.1" "443" "0.0.0.0/0" "" 2>/dev/null || rc=$?
    ((rc == 7)) || exit 51

    gcm_run_rollback_step "wg-link" \
        _apply_outer_wg_link "ws-inet" "wireguard" "0x51801" \
        "${wdir}/priv.key" "${wdir}/psk.key" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" \
        "198.51.100.1" "443" "0.0.0.0/0" "" >"${rb_log}" 2>&1

    # 5b. amneziawg branch checks _awg_load_and_validate_params
    mktemp_called=0
    _awg_load_and_validate_params() { return 1; }
    gcm_mktemp_dir() {
        mktemp_called=1
        return 0
    }
    rc=0
    _apply_outer_wg_link "ws-inet" "amneziawg" "0x51801" \
        "${wdir}/priv.key" "${wdir}/psk.key" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" \
        "198.51.100.1" "443" "0.0.0.0/0" "{}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 52
    ((mktemp_called == 0)) || exit 53

    # 5c. amneziawg branch checks gcm_mktemp_dir before writing config
    write_called=0
    _awg_load_and_validate_params() { return 0; }
    gcm_mktemp_dir() { return 1; }
    _awg_write_conf_file() {
        write_called=1
        return 0
    }
    rc=0
    _apply_outer_wg_link "ws-inet" "amneziawg" "0x51801" \
        "${wdir}/priv.key" "${wdir}/psk.key" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=" \
        "198.51.100.1" "443" "0.0.0.0/0" "{}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 54
    ((write_called == 0)) || exit 55
' _ "${REPO_ROOT}" "${wg_dir}" "${wg_rb}"

_assert_contains "$(<"${wg_rb}")" \
    "Rollback step 'wg-link' failed (exit 7): wg set failed" \
    "_apply_outer_wg_link rollback warning logged"
printf 'PASS: _apply_outer_wg_link propagates wg and awg failures.\n'
