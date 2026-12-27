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

(
    export GCM_STRICT_TRAPS=1
    gcm_init_traps

    # 1a. Failing mv under || rc=$?
    mv() {
        printf 'simulated mv error\n' >&2
        return 1
    }
    rc=0
    write_file_atomic "${wf_dest}" "0600" "new-payload" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 11
    unset -f mv

    # 1b. Failing sync under if !
    sync() {
        printf 'simulated sync error\n' >&2
        return 1
    }
    if write_file_atomic "${wf_dest}" "0600" "sync-payload" 2>/dev/null; then
        exit 12
    fi
    unset -f sync

    # 1c. Failing mktemp under || rc=$?
    mktemp() { return 1; }
    rc=0
    write_file_atomic "${wf_dest}" "0600" "mktemp-payload" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 13
    unset -f mktemp

    # 1d. Failing create_directory under gcm_run_rollback_step
    create_directory() {
        printf 'simulated mkdir error\n' >&2
        return 1
    }
    gcm_run_rollback_step "restore-file" \
        write_file_atomic "${wf_dest}" "0600" "dir-payload" >"${wf_rb_log}" 2>&1
    unset -f create_directory
)

_assert_eq "original" "$(<"${wf_dest}")" \
    "write_file_atomic preserves existing destination on failure"
if compgen -G "${wf_dest}.tmp.*" >/dev/null; then
    die "write_file_atomic leaked temp file after failure"
fi
_assert_contains "$(<"${wf_rb_log}")" \
    "Rollback step 'restore-file' failed (exit 1): simulated mkdir error" \
    "write_file_atomic rollback warning logged"
printf 'PASS: write_file_atomic propagates errors and cleans temp files.\n'

# === 2. app_sync_root_nft under suppressed set -e ===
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

(
    export GCM_RUN_DIR="${nft_run}"
    export GCM_APPS_RUN_DIR="${nft_apps}"
    export GCM_DRY_RUN=0
    export GCM_FORCE_REFRESH=0
    # shellcheck source=../lib/apps_nft.sh
    source "${REPO_ROOT}/lib/apps_nft.sh"

    # 2a. Failing run_nft -f - under || true must not write fp_apps_nft
    run_nft() {
        if [[ "${1:-}" == "list" ]]; then
            return 1
        fi
        printf 'nft busy\n' >&2
        return 1
    }
    rc=0
    app_sync_root_nft "${nft_cfg}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 21
    app_sync_root_nft "${nft_cfg}" 2>/dev/null || true
    [[ ! -e "${nft_run}/fp_apps_nft" ]] || exit 22

    # 2b. Failing openssl dgst must return non-zero and skip run_nft -f -
    nft_apply_called=0
    run_nft() {
        if [[ "${1:-}" == "-f" ]]; then
            nft_apply_called=1
        fi
        return 0
    }
    openssl() { return 1; }
    rc=0
    app_sync_root_nft "${nft_cfg}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 23
    ((nft_apply_called == 0)) || exit 24
    [[ ! -e "${nft_run}/fp_apps_nft" ]] || exit 25
    unset -f openssl

    # 2c. Failing run_nft delete table must not clear fp_apps_nft
    rm -f "${nft_apps}/demo.json"
    printf 'sentinel-fp\n' >"${nft_run}/fp_apps_nft"
    run_nft() {
        if [[ "${1:-}" == "list" ]]; then
            return 0
        fi
        if [[ "${1:-}" == "delete" ]]; then
            printf 'nft delete failed\n' >&2
            return 1
        fi
        return 0
    }
    rc=0
    app_sync_root_nft "${nft_cfg}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 26
    app_sync_root_nft "${nft_cfg}" 2>/dev/null || true
    [[ -f "${nft_run}/fp_apps_nft" ]] || exit 27
    [[ "$(<"${nft_run}/fp_apps_nft")" == "sentinel-fp" ]] || exit 28
)
printf 'PASS: app_sync_root_nft keeps fp_apps_nft unpoisoned on failure.\n'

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

(
    export PATH="${dns_bin}:${PATH}"
    export TMPDIR="${dns_tmp}"
    export GCM_RUN_DIR="${dns_run}"
    export GCM_CONFIG_DIR="${dns_cfg}"
    export GCM_UNBOUND_CONF="${dns_run}/unbound.conf"
    export GCM_UPLINK_LINKS_FILE="${dns_run}/uplink_dns_links"
    export GCM_DRY_RUN=0
    export GCM_SKIP_RESOLVECTL=0
    export GCM_FORCE_REFRESH=0
    export GCM_STRICT_TRAPS=1
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/unbound_dns.sh
    source "${REPO_ROOT}/lib/unbound_dns.sh"
    gcm_init_traps

    # 3a. Failing unbound-checkconf under gcm_run_rollback_step & if !
    # shellcheck disable=SC2034
    changed=0
    gcm_run_rollback_step "dns-conf" \
        _unbound_sync_conf_file "server:" changed >"${dns_rb1}" 2>&1
    if _unbound_sync_conf_file "server:" changed 2>/dev/null; then
        exit 31
    fi
    [[ "$(<"${GCM_UNBOUND_CONF}")" == "existing-unbound-conf" ]] || exit 32
    if compgen -G "${dns_tmp}/gcm.*" >/dev/null; then
        exit 33
    fi

    # 3b. Propagate write_file_atomic failure from _unbound_sync_conf_file
    rm -f "${dns_bin}/unbound-checkconf"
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
        show) printf 'inv-123\n' ;;
        *) return 0 ;;
        esac
    }
    _unbound_ensure_listening() { return 0; }
    _dns_active_uplinks() { printf 'eth0\n'; }
    resolvectl() {
        if [[ "${1:-}" == "domain" ]]; then
            printf 'resolved bus error\n' >&2
            return 1
        fi
        return 0
    }
    gcm_run_rollback_step "dns-apply" \
        unbound_dns_apply "ws-inet" "10.255.255.1" "0" "" >"${dns_rb2}" 2>&1
    [[ ! -e "${dns_run}/fp_dns_apply" ]] || exit 35

    # 3d. Failing _dns_set_uplinks_default_route under if !
    resolvectl() { return 0; }
    _dns_set_uplinks_default_route() { return 1; }
    if unbound_dns_apply "ws-inet" "10.255.255.1" "0" "" 2>/dev/null; then
        exit 36
    fi
    [[ ! -e "${dns_run}/fp_dns_apply" ]] || exit 37
)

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

(
    export GCM_RUN_DIR="${fw_run}"
    export GCM_DRY_RUN=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"
    config_load "${fw_run}"

    # 4a. fw_apply_ruleset failing run_nft -f - under gcm_run_rollback_step
    printf 'guard-fp\n' >"${fw_run}/fp_dns_guard"
    fw_render_ruleset() { printf 'flush ruleset\n'; }
    run_nft() {
        printf 'nft load error\n' >&2
        return 1
    }
    gcm_run_rollback_step "fw-apply" \
        fw_apply_ruleset "10.0.0.2" "" "" 443 >"${fw_rb1}" 2>&1
    [[ -f "${fw_run}/fp_dns_guard" ]] || exit 41

    # 4b. fw_apply_ruleset failing fw_render_ruleset even with pipefail off
    fw_render_ruleset() { return 2; }
    run_nft() {
        cat >/dev/null
        return 0
    }
    set +o pipefail
    rc=0
    fw_apply_ruleset "10.0.0.2" "" "" 443 || rc=$?
    set -o pipefail
    ((rc != 0)) || exit 42
    [[ -f "${fw_run}/fp_dns_guard" ]] || exit 43

    # 4c. fw_teardown failing run_nft delete table under gcm_run_rollback_step
    run_nft() {
        if [[ "${1:-}" == "list" ]]; then
            return 0
        fi
        printf 'nft del error\n' >&2
        return 1
    }
    gcm_run_rollback_step "fw-teardown" fw_teardown >"${fw_rb2}" 2>&1
    [[ -f "${fw_run}/fp_dns_guard" ]] || exit 44

    # 4d. rules_install failing IPv4 route must not fall through to IPv6
    v6_called=0
    clear_gcm_rules() { return 0; }
    run_ip() {
        if [[ "${1:-}" == "-6" ]]; then
            v6_called=1
            return 0
        fi
        if [[ "${1:-}" == "-4" && "${2:-}" == "route" ]]; then
            printf 'ipv4 route error\n' >&2
            return 1
        fi
        return 0
    }
    gcm_run_rollback_step "rules-route" rules_install 0 1 >"${fw_rb3}" 2>&1
    ((v6_called == 0)) || exit 45

    # 4e. rules_install failing IPv4 batch must not fall through to IPv6 batch
    v6_batch_called=0
    run_ip() {
        if [[ "${1:-}" == "-4" && "${2:-}" == "-batch" ]]; then
            printf 'ipv4 batch error\n' >&2
            return 1
        fi
        if [[ "${1:-}" == "-6" && "${2:-}" == "-batch" ]]; then
            v6_batch_called=1
            return 0
        fi
        return 0
    }
    gcm_run_rollback_step "rules-batch" rules_install 0 0 >"${fw_rb4}" 2>&1
    ((v6_batch_called == 0)) || exit 46
)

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

# === 5. apply_outer_wg_link under suppressed set -e ===
wg_dir="${tmp_dir}/wg"
wg_rb="${wg_dir}/rb_wg.log"
create_directory "${wg_dir}"
printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${wg_dir}/priv.key"
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\n' >"${wg_dir}/psk.key"

(
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"

    # 5a. wireguard branch returns run_wg set exit status
    run_wg() {
        printf 'wg set failed\n' >&2
        return 7
    }
    rc=0
    apply_outer_wg_link "ws-inet" "wireguard" "0x51801" \
        "${wg_dir}/priv.key" "${wg_dir}/psk.key" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" \
        "198.51.100.1" "443" "0.0.0.0/0" "" 2>/dev/null || rc=$?
    ((rc == 7)) || exit 51

    gcm_run_rollback_step "wg-link" \
        apply_outer_wg_link "ws-inet" "wireguard" "0x51801" \
        "${wg_dir}/priv.key" "${wg_dir}/psk.key" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" \
        "198.51.100.1" "443" "0.0.0.0/0" "" >"${wg_rb}" 2>&1

    # 5b. amneziawg branch checks _awg_load_and_validate_params
    mktemp_called=0
    _awg_load_and_validate_params() { return 1; }
    gcm_mktemp_dir() {
        mktemp_called=1
        return 0
    }
    rc=0
    apply_outer_wg_link "ws-inet" "amneziawg" "0x51801" \
        "${wg_dir}/priv.key" "${wg_dir}/psk.key" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" \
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
    apply_outer_wg_link "ws-inet" "amneziawg" "0x51801" \
        "${wg_dir}/priv.key" "${wg_dir}/psk.key" \
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=" \
        "198.51.100.1" "443" "0.0.0.0/0" "{}" 2>/dev/null || rc=$?
    ((rc != 0)) || exit 54
    ((write_called == 0)) || exit 55
)

_assert_contains "$(<"${wg_rb}")" \
    "Rollback step 'wg-link' failed (exit 7): wg set failed" \
    "apply_outer_wg_link rollback warning logged"
printf 'PASS: apply_outer_wg_link propagates wg and awg failures.\n'

# === 6. teardown_system_impl under suppressed set -e ===
td_dir="${tmp_dir}/teardown"
td_cfg="${td_dir}/etc"
td_state="${td_dir}/state"
td_run="${td_dir}/run"
td_rb1="${td_dir}/rb_cfg.log"
td_rb2="${td_dir}/rb_fw.log"
td_rb3="${td_dir}/rb_dns.log"
td_ok="${td_dir}/ok_td.log"
create_directory "${td_cfg}" "${td_state}" "${td_run}"

(
    export GCM_CONFIG_DIR="${td_cfg}"
    export GCM_STATE_DIR="${td_state}"
    export GCM_RUN_DIR="${td_run}"
    export GCM_UNBOUND_CONF="${td_run}/unbound.conf"
    export GCM_DRY_RUN=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/reconciler.sh
    source "${REPO_ROOT}/lib/reconciler.sh"

    # 6a. Failing config_load returns non-zero without running teardown
    dns_called=0
    config_load() {
        printf 'bad config\n' >&2
        return 1
    }
    dns_revert() {
        dns_called=1
        return 0
    }
    rc=0
    teardown_system_impl 2>/dev/null || rc=$?
    ((rc != 0)) || exit 61
    if teardown_system_impl 2>/dev/null; then
        exit 62
    fi
    gcm_run_rollback_step "teardown-cfg" teardown_system_impl >"${td_rb1}" 2>&1
    ((dns_called == 0)) || exit 63

    # 6b. Failing fw_teardown still removes links/ns and triggers rollback warn
    config_load() { return 0; }
    dns_revert() { return 0; }
    systemctl() { return 0; }
    force_remove() { return 0; }
    gcm_fp_clear() { return 0; }
    rules_teardown() { return 0; }
    fw_teardown() {
        printf 'nft table delete failed\n' >&2
        return 1
    }
    ip_links_del=0
    ip_ns_del=0
    ns_ip_del=0
    run_ip() {
        if [[ "${1:-}" == "link" && "${2:-}" == "del" ]]; then
            ip_links_del=$((ip_links_del + 1))
        elif [[ "${1:-}" == "netns" && "${2:-}" == "del" ]]; then
            ip_ns_del=$((ip_ns_del + 1))
        fi
        return 0
    }
    ns_ip() {
        ns_ip_del=$((ns_ip_del + 1))
        return 0
    }
    gcm_run_rollback_step "teardown init" \
        teardown_system_impl >"${td_rb2}" 2>&1
    ((ip_links_del == 3)) || exit 64
    ((ip_ns_del == 1)) || exit 65
    ((ns_ip_del == 1)) || exit 66

    # 6c. Early dns_revert failure still runs fw_teardown and link cleanup
    fw_called=0
    ip_links_del=0
    ip_ns_del=0
    ns_ip_del=0
    dns_revert() {
        if [[ "${1:-}" == "ws-inet" ]]; then
            printf 'dns revert failed\n' >&2
            return 1
        fi
        return 0
    }
    fw_teardown() {
        fw_called=1
        return 0
    }
    gcm_run_rollback_step "teardown-dns" teardown_system_impl >"${td_rb3}" 2>&1
    ((fw_called == 1)) || exit 67
    ((ip_links_del == 3)) || exit 68
    ((ip_ns_del == 1)) || exit 69

    # 6d. Succeeding teardown returns 0 and logs completion message
    dns_revert() { return 0; }
    teardown_system_impl >"${td_ok}" 2>&1
)

_assert_contains "$(<"${td_rb1}")" \
    "Rollback step 'teardown-cfg' failed (exit 1): bad config" \
    "teardown_system_impl config_load rollback warning logged"
_assert_contains "$(<"${td_rb2}")" \
    "Rollback step 'teardown init' failed (exit 1): nft table delete failed" \
    "teardown_system_impl fw_teardown rollback warning logged"
if grep --fixed-strings --quiet \
    "Tunnel, namespace, policy rules, firewall, and DNS removed." \
    "${td_rb2}"; then
    die "teardown_system_impl logged success despite fw_teardown failure"
fi
_assert_contains "$(<"${td_rb3}")" \
    "Rollback step 'teardown-dns' failed (exit 1): dns revert failed" \
    "teardown_system_impl dns_revert rollback warning logged"
if grep --fixed-strings --quiet \
    "Tunnel, namespace, policy rules, firewall, and DNS removed." \
    "${td_rb3}"; then
    die "teardown_system_impl logged success despite dns_revert failure"
fi
_assert_contains "$(<"${td_ok}")" \
    "Tunnel, namespace, policy rules, firewall, and DNS removed." \
    "teardown_system_impl logs completion on success"
printf 'PASS: teardown_system_impl propagates failures and keeps cleanup.\n'

# === 7. _p2p_sync_endpoint under suppressed set -e ===
ep_dir="${tmp_dir}/p2p_ep"
ep_cfg="${ep_dir}/etc"
ep_state="${ep_dir}/state"
ep_peers="${ep_dir}/peers.json"
create_directory "${ep_cfg}" "${ep_state}"
printf 'ctrl-secret\n' >"${ep_cfg}/control.secret"
printf 'bearer-token\n' >"${ep_cfg}/p2p.token"
printf '1\n' >"${ep_state}/p2p_endpoint.refresh"
printf '{"p2p_port":51820}\n' >"${ep_peers}"

(
    export GCM_DRY_RUN=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/p2p_endpoint.sh
    source "${REPO_ROOT}/lib/p2p_endpoint.sh"

    wg_link_exists() { return 0; }
    gcm_runtime_mode() { printf 'direct_wan\n'; }

    # 7a. Failing config_load_p2p under || rc=$? and if !
    port_called=0
    config_load_p2p() { return 1; }
    p2p_ensure_direct_port() {
        port_called=1
        printf '51820\n'
    }
    rc=0
    _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 2>/dev/null ||
        rc=$?
    ((rc != 0)) || exit 71
    if _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 \
        2>/dev/null; then
        exit 72
    fi
    ((port_called == 0)) || exit 73

    config_load_p2p() {
        # shellcheck disable=SC2034
        CONTROL_URL="https://ctrl.example"
        # shellcheck disable=SC2034
        P2P_DEVICE_ID="dev-1"
        return 0
    }

    # 7b. Failing gcm_runtime_mode under if !
    gcm_runtime_mode() { return 1; }
    if _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 \
        2>/dev/null; then
        exit 74
    fi

    # 7c. Failing p2p_ensure_direct_port under if !
    gcm_runtime_mode() { printf 'direct_wan\n'; }
    pub_called=0
    p2p_ensure_direct_port() { return 1; }
    p2p_publish_endpoint() {
        pub_called=1
        return 0
    }
    if _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 \
        2>/dev/null; then
        exit 75
    fi
    ((pub_called == 0)) || exit 76

    # 7d. Failing _p2p_port_from_peers under if !
    gcm_runtime_mode() { printf 'full_tunnel\n'; }
    _p2p_port_from_peers() { return 1; }
    if _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 \
        2>/dev/null; then
        exit 77
    fi

    # 7e. Failing create_directory under || rc=$? and || true keeps marker
    gcm_runtime_mode() { printf 'direct_wan\n'; }
    p2p_ensure_direct_port() { printf '51820\n'; }
    p2p_publish_endpoint() {
        printf -v "$5" '%s' "198.51.100.10"
        return 0
    }
    create_directory() { return 1; }
    rc=0
    _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 2>/dev/null ||
        rc=$?
    ((rc != 0)) || exit 78
    _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 2>/dev/null ||
        true
    [[ -f "${ep_state}/p2p_endpoint.refresh" ]] || exit 79

    # 7f. Failing write_file_atomic under if ! and || true keeps marker
    create_directory() { return 0; }
    write_file_atomic() { return 1; }
    if _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 \
        2>/dev/null; then
        exit 80
    fi
    _p2p_sync_endpoint "${ep_cfg}" "${ep_state}" "${ep_peers}" 1 2>/dev/null ||
        true
    [[ -f "${ep_state}/p2p_endpoint.refresh" ]] || exit 81
)
printf 'PASS: _p2p_sync_endpoint preserves refresh marker on failures.\n'

# === 8. p2p_post_json under suppressed set -e ===
(
    # shellcheck source=../lib/p2p_api.sh
    source "${REPO_ROOT}/lib/p2p_api.sh"

    http_called=0
    gcm_mktemp_dir() { return 1; }
    _p2p_http_post() {
        http_called=1
        return 0
    }

    declare -A res=()
    rc=0
    p2p_post_json res "https://ctrl.example/v1/endpoint" "sec" "tok" "{}" \
        2>/dev/null || rc=$?
    ((rc == 1)) || exit 81
    ((http_called == 0)) || exit 82
    [[ "${res["http_code"]}" == "0" ]] || exit 83
    [[ "${res["err_code"]}" == "unknown" ]] || exit 84
    [[ "${res["err_detail"]}" == "unknown error" ]] || exit 85
    [[ "${res["err_json"]}" == "error" ]] || exit 86

    if p2p_post_json res "https://ctrl.example/v1/endpoint" "sec" "tok" "{}" \
        2>/dev/null; then
        exit 87
    fi
    ((http_called == 0)) || exit 88
)
printf 'PASS: p2p_post_json fails cleanly when gcm_mktemp_dir fails.\n'

# === 9. with_flock under suppressed set -e and set -u ===
fl_dir="${tmp_dir}/flock"
create_directory "${fl_dir}"

(
    export GCM_DRY_RUN=0

    cmd_called=0
    _marker_cmd() {
        cmd_called=1
        return 0
    }

    # 9a. Failing install_directory under || rc=$?, || true, and if !
    lock_a="${fl_dir}/missing_a/test.lock"
    install_directory() { return 1; }
    rc=0
    with_flock "${lock_a}" _marker_cmd 2>/dev/null || rc=$?
    ((rc == 1)) || exit 91
    with_flock "${lock_a}" _marker_cmd 2>/dev/null || true
    if with_flock "${lock_a}" _marker_cmd 2>/dev/null; then
        exit 92
    fi
    ((cmd_called == 0)) || exit 93
    [[ -z "${_GCM_HELD_LOCKS[${lock_a}]:-}" ]] || exit 94

    # 9b. Failing exec lock open under || rc=$?, || true, and if !
    lock_b="${fl_dir}/missing_b/test.lock"
    install_directory() { return 0; }
    rc=0
    with_flock "${lock_b}" _marker_cmd 2>/dev/null || rc=$?
    ((rc == 1)) || exit 95
    with_flock "${lock_b}" _marker_cmd 2>/dev/null || true
    if with_flock "${lock_b}" _marker_cmd 2>/dev/null; then
        exit 96
    fi
    ((cmd_called == 0)) || exit 97
    [[ -z "${_GCM_HELD_LOCKS[${lock_b}]:-}" ]] || exit 98
)
printf 'PASS: with_flock returns cleanly on lock dir or fd open failure.\n'

# === 10. rules_install_p2p_only under gcm_run_rollback_step ===
p2p_fw_dir="${tmp_dir}/p2p_fw"
p2p_fw_run="${p2p_fw_dir}/run"
p2p_rb1="${p2p_fw_dir}/rb_route.log"
p2p_rb2="${p2p_fw_dir}/rb_batch.log"
create_directory "${p2p_fw_run}"

(
    export GCM_RUN_DIR="${p2p_fw_run}"
    export GCM_DRY_RUN=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"
    config_load "${p2p_fw_run}"

    # 10a. Failing IPv4 route replace must not fall through to batch
    batch_called=0
    clear_gcm_rules() { return 0; }
    run_ip() {
        if [[ "${1:-}" == "-4" && "${2:-}" == "route" &&
            "${3:-}" == "replace" ]]; then
            printf 'p2p route error\n' >&2
            return 1
        fi
        if [[ "${1:-}" == "-4" && "${2:-}" == "-batch" ]]; then
            batch_called=1
            return 0
        fi
        return 0
    }
    gcm_run_rollback_step "p2p-rules-route" \
        rules_install_p2p_only 1 1 >"${p2p_rb1}" 2>&1
    ((batch_called == 0)) || exit 101

    # 10b. Failing IPv4 batch propagates error under gcm_run_rollback_step
    run_ip() {
        if [[ "${1:-}" == "-4" && "${2:-}" == "-batch" ]]; then
            printf 'p2p batch error\n' >&2
            return 1
        fi
        return 0
    }
    gcm_run_rollback_step "p2p-rules-batch" \
        rules_install_p2p_only 1 1 >"${p2p_rb2}" 2>&1
)

_assert_contains "$(<"${p2p_rb1}")" \
    "Rollback step 'p2p-rules-route' failed (exit 1): p2p route error" \
    "rules_install_p2p_only route rollback warning logged"
_assert_contains "$(<"${p2p_rb2}")" \
    "Rollback step 'p2p-rules-batch' failed (exit 1): p2p batch error" \
    "rules_install_p2p_only batch rollback warning logged"
printf 'PASS: rules_install_p2p_only propagates route and batch failures.\n'

# === 11. P2P endpoint helpers under suppressed set -e ===
p2p_h_dir="${tmp_dir}/p2p_helpers"
p2p_h_cfg="${p2p_h_dir}/etc"
p2p_h_state="${p2p_h_dir}/state"
create_directory "${p2p_h_cfg}" "${p2p_h_state}"
printf 'ctrl-secret\n' >"${p2p_h_cfg}/control.secret"
printf 'bearer-token\n' >"${p2p_h_cfg}/p2p.token"

(
    export GCM_DRY_RUN=0
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/p2p_api.sh
    source "${REPO_ROOT}/lib/p2p_api.sh"
    # shellcheck source=../lib/p2p_endpoint.sh
    source "${REPO_ROOT}/lib/p2p_endpoint.sh"

    # 11a. p2p_ensure_direct_port: failing p2p_pick_random_port
    write_called=0
    p2p_pick_random_port() { return 1; }
    write_file_atomic() {
        write_called=1
        return 0
    }
    rc=0
    out=""
    out="$(p2p_ensure_direct_port "${p2p_h_state}" 2>/dev/null)" || rc=$?
    ((rc == 1)) || exit 111
    [[ -z "${out}" ]] || exit 112
    p2p_ensure_direct_port "${p2p_h_state}" >/dev/null 2>&1 || true
    if p2p_ensure_direct_port "${p2p_h_state}" >/dev/null 2>&1; then
        exit 113
    fi
    ((write_called == 0)) || exit 114
    [[ ! -e "${p2p_h_state}/p2p_port" ]] || exit 115

    # 11b. p2p_ensure_direct_port: failing write_file_atomic
    p2p_pick_random_port() { printf '51821\n'; }
    write_file_atomic() { return 1; }
    rc=0
    out=""
    out="$(p2p_ensure_direct_port "${p2p_h_state}" 2>&1)" || rc=$?
    ((rc == 1)) || exit 116
    [[ -z "${out}" ]] || exit 117
    p2p_ensure_direct_port "${p2p_h_state}" >/dev/null 2>&1 || true
    if p2p_ensure_direct_port "${p2p_h_state}" >/dev/null 2>&1; then
        exit 118
    fi
    [[ ! -e "${p2p_h_state}/p2p_port" ]] || exit 119

    # 11c. p2p_publish_endpoint: failing config_load_p2p (stale globals)
    # shellcheck disable=SC2034
    P2P_DEVICE_ID="stale-dev"
    # shellcheck disable=SC2034
    CONTROL_URL="https://stale.example"
    secret_called=0
    post_called=0
    config_load_p2p() { return 1; }
    p2p_read_secret_file() {
        secret_called=1
        printf -v "$2" '%s' "secret"
    }
    p2p_post_json() {
        post_called=1
        return 0
    }
    rc=0
    p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" 2>/dev/null ||
        rc=$?
    ((rc == 1)) || exit 120
    p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" 2>/dev/null || true
    if p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" \
        2>/dev/null; then
        exit 121
    fi
    ((secret_called == 0)) || exit 122
    ((post_called == 0)) || exit 123

    # 11d. p2p_publish_endpoint: failing p2p_read_secret_file (1st & 2nd)
    config_load_p2p() {
        # shellcheck disable=SC2034
        CONTROL_URL="https://ctrl.example"
        # shellcheck disable=SC2034
        P2P_DEVICE_ID="dev-1"
        return 0
    }
    build_called=0
    _p2p_build_endpoint_payload() {
        build_called=1
        printf '{}\n'
    }
    p2p_read_secret_file() { return 1; }
    rc=0
    p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" 2>/dev/null ||
        rc=$?
    ((rc == 1)) || exit 124
    p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" 2>/dev/null || true
    if p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" \
        2>/dev/null; then
        exit 125
    fi
    ((build_called == 0)) || exit 126
    ((post_called == 0)) || exit 127

    p2p_read_secret_file() {
        if [[ "$1" == */control.secret ]]; then
            printf -v "$2" '%s' "ctrl-secret"
            return 0
        fi
        return 1
    }
    rc=0
    p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" 2>/dev/null ||
        rc=$?
    ((rc == 1)) || exit 128
    p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" 2>/dev/null || true
    if p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" \
        2>/dev/null; then
        exit 129
    fi
    ((build_called == 0)) || exit 130
    ((post_called == 0)) || exit 131

    # 11e. p2p_publish_endpoint: failing _p2p_build_endpoint_payload
    p2p_read_secret_file() {
        printf -v "$2" '%s' "secret-val"
        return 0
    }
    _p2p_build_endpoint_payload() { return 1; }
    rc=0
    p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" 2>/dev/null ||
        rc=$?
    ((rc == 1)) || exit 132
    p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" 2>/dev/null || true
    if p2p_publish_endpoint "${p2p_h_cfg}" "" "51820" "direct" \
        2>/dev/null; then
        exit 133
    fi
    ((post_called == 0)) || exit 134

    # 11f. p2p_mark_refresh_pending: failing create_directory
    wg_link_exists() { return 0; }
    write_called=0
    create_directory() { return 1; }
    write_file_atomic() {
        write_called=1
        return 0
    }
    marker="${p2p_h_state}/p2p_endpoint.refresh"
    rc=0
    p2p_mark_refresh_pending "${p2p_h_state}" "${marker}" 2>/dev/null || rc=$?
    ((rc == 1)) || exit 135
    p2p_mark_refresh_pending "${p2p_h_state}" "${marker}" 2>/dev/null || true
    if p2p_mark_refresh_pending "${p2p_h_state}" "${marker}" 2>/dev/null; then
        exit 136
    fi
    ((write_called == 0)) || exit 137
    [[ ! -e "${marker}" ]] || exit 138
)
printf 'PASS: P2P endpoint helpers propagate failures under suppressed -e.\n'

# === 12. fw_sync_dns_guard and wg_apply_peers apply failure ===
apply_dir="${tmp_dir}/apply_guards"
apply_run="${apply_dir}/run"
apply_tmp="${apply_dir}/tmp"
apply_sync_run="${apply_dir}/sync_run"
apply_sync_state="${apply_dir}/sync_state"
create_directory "${apply_run}" "${apply_tmp}" \
    "${apply_sync_run}" "${apply_sync_state}"

wg_key_file="${apply_dir}/wg.key"
printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${wg_key_file}"
chmod 0600 "${wg_key_file}"

wg_peers_file="${apply_dir}/peers.json"
cat >"${wg_peers_file}" <<'EOF'
{
  "peers": [
    {
      "wg_p2p_pubkey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=",
      "assigned_ip": "198.19.240.2",
      "endpoint_ip": "203.0.113.5",
      "endpoint_port": 51820
    }
  ]
}
EOF

(
    export GCM_RUN_DIR="${apply_run}"
    export GCM_SYNC_RUN_DIR="${apply_sync_run}"
    export GCM_SYNC_STATE_DIR="${apply_sync_state}"
    export GCM_DRY_RUN=0
    export TMPDIR="${apply_tmp}"

    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"
    gcm_init_traps
    config_load "${apply_run}"

    # 12a. fw_sync_dns_guard: failing run_nft -f - must not write fp_dns_guard
    nft_apply_log="${apply_dir}/nft_apply.log"
    : >"${nft_apply_log}"
    run_nft() {
        if [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
            return 0
        fi
        if [[ "${1:-}" == "-f" && "${2:-}" == "-" ]]; then
            cat >/dev/null
            printf 'apply\n' >>"${nft_apply_log}"
            return 1
        fi
        return 0
    }
    rc=0
    fw_sync_dns_guard 0 2>/dev/null || rc=$?
    ((rc == 1)) || exit 141
    if fw_sync_dns_guard 0 2>/dev/null; then
        exit 142
    fi
    nft_apply_calls="$(wc -l <"${nft_apply_log}")"
    ((nft_apply_calls == 2)) || exit 143
    [[ ! -e "${apply_run}/fp_dns_guard" ]] || exit 144

    # 12b. wg_apply_peers (setconf failure): rc=1, no fp_wg_peers, no tmp leak
    setconf_calls=0
    run_wg() {
        case "${1:-}" in
        pubkey)
            printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
            return 0
            ;;
        show)
            return 0
            ;;
        setconf)
            setconf_calls=$((setconf_calls + 1))
            return 1
            ;;
        esac
        return 0
    }
    rc=0
    wg_apply_peers wg-p2p "${wg_key_file}" 51820 "" 2>/dev/null || rc=$?
    ((rc == 1)) || exit 145
    if wg_apply_peers wg-p2p "${wg_key_file}" 51820 "" 2>/dev/null; then
        exit 146
    fi
    ((setconf_calls == 2)) || exit 147
    [[ ! -e "${apply_run}/fp_wg_peers" ]] || exit 148
    [[ -z "$(ls -A "${apply_tmp}")" ]] || exit 149

    # 12c. wg_apply_peers (syncconf failure): rc=1, no fp_wg_peers, no tmp leak
    syncconf_calls=0
    run_wg() {
        case "${1:-}" in
        pubkey)
            printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
            return 0
            ;;
        show)
            printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\n'
            return 0
            ;;
        syncconf)
            syncconf_calls=$((syncconf_calls + 1))
            return 1
            ;;
        esac
        return 0
    }
    rc=0
    wg_apply_peers wg-p2p "${wg_key_file}" 51820 "${wg_peers_file}" \
        2>/dev/null || rc=$?
    ((rc == 1)) || exit 150
    if wg_apply_peers wg-p2p "${wg_key_file}" 51820 "${wg_peers_file}" \
        2>/dev/null; then
        exit 151
    fi
    ((syncconf_calls == 2)) || exit 152
    [[ ! -e "${apply_run}/fp_wg_peers" ]] || exit 153
    [[ -z "$(ls -A "${apply_tmp}")" ]] || exit 154
)
printf 'PASS: fw_sync_dns_guard and wg_apply_peers guard failed applies.\n'
