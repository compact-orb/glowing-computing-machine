#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools jq

tmp_dir="" stub_bin="" call_log=""
test_init_sandbox

# === Group 1: fw_apply_boot_lock (lib/routing_fw.sh) ===
(
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"

    fw_apply_ruleset() {
        printf 'fw_apply_ruleset|%s|%s|%s|%s|argc=%d\n' \
            "${1-}" "${2-}" "${3-}" "${4-}" "$#" >>"${call_log}"
    }

    # Early return when GCM_DRY_RUN=1
    _reset_log
    export GCM_DRY_RUN=1
    export WS_INET_ENABLED=1
    fw_apply_boot_lock
    _assert_eq "" "$(<"${call_log}")" "boot_lock dry_run skips ruleset"

    # Early return when WS_INET_ENABLED=0
    _reset_log
    export GCM_DRY_RUN=0
    export WS_INET_ENABLED=0
    fw_apply_boot_lock
    _assert_eq "" "$(<"${call_log}")" "boot_lock ws_inet_disabled skips ruleset"

    # Non-dry-run with WS_INET_ENABLED=1 calls fw_apply_ruleset "" "" "" 443
    _reset_log
    export GCM_DRY_RUN=0
    export WS_INET_ENABLED=1
    fw_apply_boot_lock
    _assert_eq "fw_apply_ruleset||||443|argc=4" "$(<"${call_log}")" \
        "boot_lock active calls fw_apply_ruleset with port 443"

    # Unset WS_INET_ENABLED defaults to 1
    _reset_log
    export GCM_DRY_RUN=0
    unset WS_INET_ENABLED
    fw_apply_boot_lock
    _assert_eq "fw_apply_ruleset||||443|argc=4" "$(<"${call_log}")" \
        "boot_lock unset WS_INET_ENABLED defaults to enabled"
)

# === Group 2: fw_temp_allow_boot_dns (lib/routing_fw.sh) ===
(
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"

    MOCK_HAS_DNS_GUARD=1
    MOCK_HAS_OUTPUT=1

    run_nft() {
        local IFS=' '
        printf 'run_nft %s\n' "$*" >>"${call_log}"
        if [[ "${1:-}" == "list" && "${2:-}" == "chain" ]]; then
            case "${4:-}" in
            dns_guard) ((MOCK_HAS_DNS_GUARD == 1)) ;;
            output) ((MOCK_HAS_OUTPUT == 1)) ;;
            *) return 1 ;;
            esac
            return $?
        fi
        return 0
    }

    gcm_fp_clear() {
        local IFS=' '
        printf 'gcm_fp_clear %s\n' "$*" >>"${call_log}"
    }

    dns_rule='meta l4proto { tcp, udp } th dport 53 counter accept'

    # Early return when GCM_DRY_RUN=1
    _reset_log
    GCM_DRY_RUN=1
    MOCK_HAS_DNS_GUARD=1
    MOCK_HAS_OUTPUT=1
    fw_temp_allow_boot_dns
    _assert_eq "" "$(<"${call_log}")" "temp_boot_dns dry_run is a noop"

    # Both dns_guard and output chains present
    _reset_log
    GCM_DRY_RUN=0
    MOCK_HAS_DNS_GUARD=1
    MOCK_HAS_OUTPUT=1
    fw_temp_allow_boot_dns
    expected_both="run_nft list chain inet gcm dns_guard
run_nft flush chain inet gcm dns_guard
run_nft add rule inet gcm dns_guard ${dns_rule}
run_nft list chain inet gcm output
run_nft insert rule inet gcm output ${dns_rule}
gcm_fp_clear dns_guard"
    _assert_eq "${expected_both}" "$(<"${call_log}")" \
        "temp_boot_dns mutates dns_guard and output and clears fp"

    # Partial table: dns_guard missing, output present
    _reset_log
    GCM_DRY_RUN=0
    MOCK_HAS_DNS_GUARD=0
    MOCK_HAS_OUTPUT=1
    fw_temp_allow_boot_dns
    expected_no_dg="run_nft list chain inet gcm dns_guard
run_nft list chain inet gcm output
run_nft insert rule inet gcm output ${dns_rule}
gcm_fp_clear dns_guard"
    _assert_eq "${expected_no_dg}" "$(<"${call_log}")" \
        "temp_boot_dns missing dns_guard still updates output and clears fp"

    # Partial table: dns_guard present, output missing
    _reset_log
    GCM_DRY_RUN=0
    MOCK_HAS_DNS_GUARD=1
    MOCK_HAS_OUTPUT=0
    fw_temp_allow_boot_dns
    expected_no_out="run_nft list chain inet gcm dns_guard
run_nft flush chain inet gcm dns_guard
run_nft add rule inet gcm dns_guard ${dns_rule}
run_nft list chain inet gcm output
gcm_fp_clear dns_guard"
    _assert_eq "${expected_no_out}" "$(<"${call_log}")" \
        "temp_boot_dns missing output still updates dns_guard and clears fp"

    # Both chains missing: no mutations, still clears dns_guard fingerprint
    _reset_log
    GCM_DRY_RUN=0
    MOCK_HAS_DNS_GUARD=0
    MOCK_HAS_OUTPUT=0
    fw_temp_allow_boot_dns
    expected_none="run_nft list chain inet gcm dns_guard
run_nft list chain inet gcm output
gcm_fp_clear dns_guard"
    _assert_eq "${expected_none}" "$(<"${call_log}")" \
        "temp_boot_dns both chains missing still clears fp"
)

# === Group 3: gcm_cmd_switch (lib/reconcile_cli.sh) ===
(
    # shellcheck source=../lib/reconcile_cli.sh
    source "${REPO_ROOT}/lib/reconcile_cli.sh"

    MOCK_ROOT_FAIL=0

    require_root() {
        printf 'require_root\n' >>"${call_log}"
        if ((MOCK_ROOT_FAIL == 1)); then
            die "Root privileges (EUID 0) required"
        fi
    }

    gcm_cmd_reconcile() {
        local IFS=' '
        printf 'reconcile loc=%s args=%s\n' \
            "${GCM_SWITCH_LOCATION:-}" "$*" >>"${call_log}"
    }

    # -l flag under GCM_DRY_RUN=0 checks root and forwards location
    _reset_log
    GCM_DRY_RUN=0
    MOCK_ROOT_FAIL=0
    gcm_cmd_switch -l US
    expected_short="require_root
reconcile loc=US args=--inet-only"
    _assert_eq "${expected_short}" "$(<"${call_log}")" \
        "switch -l forwards GCM_SWITCH_LOCATION and --inet-only"

    # --location flag under GCM_DRY_RUN=0
    _reset_log
    GCM_DRY_RUN=0
    MOCK_ROOT_FAIL=0
    gcm_cmd_switch --location nl-ams
    expected_long="require_root
reconcile loc=nl-ams args=--inet-only"
    _assert_eq "${expected_long}" "$(<"${call_log}")" \
        "switch --location forwards GCM_SWITCH_LOCATION and --inet-only"

    # --location=<val> under GCM_DRY_RUN=1 skips require_root
    _reset_log
    GCM_DRY_RUN=1
    MOCK_ROOT_FAIL=1
    gcm_cmd_switch --location=ca-tor
    _assert_eq "reconcile loc=ca-tor args=--inet-only" "$(<"${call_log}")" \
        "switch --location= in dry-run skips require_root"

    err_f="${tmp_dir}/switch.err"

    # No flag fails (location is required) without calling reconcile
    _reset_log
    GCM_DRY_RUN=0
    MOCK_ROOT_FAIL=0
    rc=0
    (gcm_cmd_switch) >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq 1 "${rc}" "switch with no flags exits non-zero"
    _assert_contains "$(<"${err_f}")" "Missing required option '--location'" \
        "switch with no flags reports missing --location"
    _assert_eq "" "$(<"${call_log}")" "switch with no flags skips reconcile"

    # Missing -l value fails without calling reconcile
    _reset_log
    rc=0
    (gcm_cmd_switch -l) >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq 1 "${rc}" "switch missing -l value exits non-zero"
    _assert_contains "$(<"${err_f}")" "Option '-l' requires an argument" \
        "switch missing -l value error message"
    _assert_eq "" "$(<"${call_log}")" "switch missing -l skips reconcile"

    # Unknown flag fails without calling reconcile
    _reset_log
    rc=0
    (gcm_cmd_switch --bogus) >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq 1 "${rc}" "switch unknown flag exits non-zero"
    _assert_contains "$(<"${err_f}")" "Unknown option '--bogus'" \
        "switch unknown flag error message"
    _assert_eq "" "$(<"${call_log}")" "switch unknown flag skips reconcile"

    # require_root failure under GCM_DRY_RUN=0 fails before reconcile
    _reset_log
    GCM_DRY_RUN=0
    MOCK_ROOT_FAIL=1
    rc=0
    (gcm_cmd_switch -l US) >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq 1 "${rc}" "switch require_root failure exits non-zero"
    _assert_contains "$(<"${err_f}")" "Root privileges" \
        "switch require_root failure message"
    _assert_eq "require_root" "$(<"${call_log}")" \
        "switch require_root failure stops before reconcile"
)

# === Group 4: gcm_cmd_status and _print_status_human (lib/status_doctor.sh) ===
(
    stub_noop ip
    export PATH="${stub_bin}:${PATH}"

    # shellcheck source=../lib/status_doctor.sh
    source "${REPO_ROOT}/lib/status_doctor.sh"

    MOCK_ROOT_FAIL=0
    MOCK_PAYLOAD=""

    require_root() {
        printf 'require_root\n' >>"${call_log}"
        if ((MOCK_ROOT_FAIL == 1)); then
            die "Root privileges (EUID 0) required"
        fi
    }

    _collect_status_json() {
        printf 'collect_status_json\n' >>"${call_log}"
        printf '%s\n' "${MOCK_PAYLOAD}"
    }

    payload_wg='{
  "schema_version": 1,
  "p2p_mode": "full_tunnel",
  "ws_protocol": "wireguard",
  "ws_inet_enabled": true,
  "ws_inet": {"interface": "ws-inet", "up": true, "kind": "wireguard",
    "mtu": 1420, "listen_port": 51820, "peers": [],
    "host": "us-east.windscribe.com"},
  "ws_p2p": {"interface": "ws-p2p", "up": true, "kind": "wireguard",
    "mtu": 1420, "listen_port": 51821, "peers": []},
  "wg_p2p": {"interface": "wg-p2p", "up": true, "kind": "wireguard",
    "mtu": 1340, "listen_port": 51822, "peers": [{"pubkey": "p1"},
    {"pubkey": "p2"}]},
  "direct_wan": null,
  "awg": {"module_loaded": false, "module_version": null, "active": null},
  "sync": {"schema_version": 1, "status": "ok", "revision": 5,
    "http_code": 200, "request_id": "req-wg"},
  "firewall": {"table_present": true, "api_ips_count": 2,
    "output_drop_packets": 0, "gcm_rule_count": 9, "has_pref600": true},
  "dns": {"mode": "dot", "resolv_conf_stub_127_0_0_53": true,
    "ws_inet_dns": "DNS Servers: 127.0.0.53"}
}'

    # -j emits raw JSON
    _reset_log
    GCM_DRY_RUN=0
    MOCK_ROOT_FAIL=0
    MOCK_PAYLOAD="${payload_wg}"
    out="$(gcm_cmd_status -j)"
    _assert_eq "${payload_wg}" "${out}" "status -j emits raw JSON"
    _assert_eq $'require_root\ncollect_status_json' "$(<"${call_log}")" \
        "status -j checks root and collects JSON"

    # --json emits raw JSON and dry-run skips require_root
    _reset_log
    GCM_DRY_RUN=1
    MOCK_ROOT_FAIL=1
    out="$(gcm_cmd_status --json)"
    _assert_eq "${payload_wg}" "${out}" "status --json emits raw JSON"
    _assert_eq "collect_status_json" "$(<"${call_log}")" \
        "status --json dry-run skips require_root"

    # Default human output delegates to _print_status_human (wireguard)
    _reset_log
    GCM_DRY_RUN=0
    MOCK_ROOT_FAIL=0
    out="$(gcm_cmd_status)"
    expected_wg="mode:    full_tunnel proto=wireguard
ws-inet: up=true kind=wireguard mtu=1420 host=us-east.windscribe.com
ws-p2p:  up=true kind=wireguard mtu=1420
wg-p2p:  up=true mtu=1340 port=51822 peers=2
fw:      table=true rules=9 api_ips=2
dns:     mode=dot stub_127.0.0.53=true
sync:    status=ok rev=5 http=200 req=req-wg"
    _assert_eq "${expected_wg}" "${out}" \
        "status default formats full_tunnel wireguard lines"
    _assert_not_contains "${out}" "direct:" \
        "full_tunnel omits direct line"

    # Unknown flag exits non-zero without collecting status
    err_f="${tmp_dir}/status.err"
    _reset_log
    rc=0
    (gcm_cmd_status --unknown) >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq 1 "${rc}" "status unknown flag exits non-zero"
    _assert_contains "$(<"${err_f}")" "Unknown option '--unknown'" \
        "status unknown flag error message"
    _assert_eq "" "$(<"${call_log}")" "status unknown flag skips collect"

    # require_root failure under GCM_DRY_RUN=0
    _reset_log
    export GCM_DRY_RUN=0
    MOCK_ROOT_FAIL=1
    rc=0
    (gcm_cmd_status) >/dev/null 2>"${err_f}" || rc=$?
    _assert_eq 1 "${rc}" "status require_root failure exits non-zero"
    _assert_eq "require_root" "$(<"${call_log}")" \
        "status require_root failure stops before collect"

    # _print_status_human: full_tunnel + amneziawg
    payload_awg='{
  "schema_version": 1,
  "p2p_mode": "full_tunnel",
  "ws_protocol": "amneziawg",
  "ws_inet_enabled": true,
  "ws_inet": {"interface": "ws-inet", "up": true, "kind": "amneziawg",
    "mtu": 1360, "listen_port": 51820, "peers": [],
    "host": "nl-ams.windscribe.com"},
  "ws_p2p": {"interface": "ws-p2p", "up": true, "kind": "amneziawg",
    "mtu": 1360, "listen_port": 51821, "peers": []},
  "wg_p2p": {"interface": "wg-p2p", "up": true, "kind": "wireguard",
    "mtu": 1280, "listen_port": 51822, "peers": [{"pubkey": "p1"}]},
  "direct_wan": null,
  "awg": {"module_loaded": true, "module_version": "1.0.0",
    "active": {"title": "Preset A", "source": "api"}},
  "sync": {"schema_version": 1, "status": "ok", "revision": 7,
    "http_code": 200, "request_id": "req-awg"},
  "firewall": {"table_present": true, "api_ips_count": 0,
    "output_drop_packets": 0, "gcm_rule_count": 9, "has_pref600": true},
  "dns": {"mode": "dot", "resolv_conf_stub_127_0_0_53": true,
    "ws_inet_dns": "DNS Servers: 127.0.0.53"}
}'
    out="$(_print_status_human "${payload_awg}")"
    awg_hdr="mode:    full_tunnel proto=amneziawg"
    awg_hdr+=" (mod=true preset=Preset A src=api)"
    expected_awg="${awg_hdr}
ws-inet: up=true kind=amneziawg mtu=1360 host=nl-ams.windscribe.com
ws-p2p:  up=true kind=amneziawg mtu=1360
wg-p2p:  up=true mtu=1280 port=51822 peers=1
fw:      table=true rules=9 api_ips=0
dns:     mode=dot stub_127.0.0.53=true
sync:    status=ok rev=7 http=200 req=req-awg"
    _assert_eq "${expected_awg}" "${out}" \
        "_print_status_human formats full_tunnel amneziawg lines"

    # _print_status_human: direct_wan with disabled tunnels
    payload_direct='{
  "schema_version": 1,
  "p2p_mode": "direct_wan",
  "ws_protocol": "wireguard",
  "ws_inet_enabled": false,
  "ws_inet": {"interface": "ws-inet", "up": false, "kind": null,
    "mtu": 0, "listen_port": 0, "peers": [], "host": null},
  "ws_p2p": null,
  "wg_p2p": {"interface": "wg-p2p", "up": true, "kind": "wireguard",
    "mtu": 1420, "listen_port": 44321, "peers": []},
  "direct_wan": {"listen_port": 44321, "endpoint": "203.0.113.10:44321"},
  "awg": {"module_loaded": false, "module_version": null, "active": null},
  "sync": {"schema_version": 1, "status": "ok", "revision": 3,
    "http_code": 200, "request_id": "req-dw"},
  "firewall": {"table_present": false, "api_ips_count": 0,
    "output_drop_packets": 0, "gcm_rule_count": 2, "has_pref600": false},
  "dns": {"mode": "split", "resolv_conf_stub_127_0_0_53": false,
    "ws_inet_dns": ""}
}'
    out="$(_print_status_human "${payload_direct}")"
    expected_direct="mode:    direct_wan proto=wireguard
ws-inet: disabled (direct_wan)
ws-p2p:  disabled
wg-p2p:  up=true mtu=1420 port=44321 peers=0
direct:  port=44321 ep=203.0.113.10:44321
fw:      table=false rules=2 api_ips=0
dns:     mode=split stub_127.0.0.53=false
sync:    status=ok rev=3 http=200 req=req-dw"
    _assert_eq "${expected_direct}" "${out}" \
        "_print_status_human formats direct_wan and disabled tunnels"

    # _print_status_human: null fallbacks ("-" and "0")
    payload_nulls='{
  "schema_version": 1,
  "p2p_mode": "full_tunnel",
  "ws_protocol": "amneziawg",
  "ws_inet_enabled": true,
  "ws_inet": {"interface": "ws-inet", "up": false, "kind": null,
    "mtu": 0, "listen_port": 0, "peers": [], "host": null},
  "ws_p2p": {"interface": "ws-p2p", "up": false, "kind": null,
    "mtu": 0, "listen_port": 0, "peers": []},
  "wg_p2p": {"interface": "wg-p2p", "up": false, "kind": null,
    "mtu": 0, "listen_port": 0, "peers": []},
  "direct_wan": {"listen_port": 44321, "endpoint": null},
  "awg": {"module_loaded": false, "module_version": null, "active": null},
  "sync": {"schema_version": 1, "status": "error", "revision": 0,
    "http_code": null, "request_id": null},
  "firewall": {"table_present": false, "api_ips_count": 0,
    "output_drop_packets": 0, "gcm_rule_count": 0, "has_pref600": false},
  "dns": {"mode": "none", "resolv_conf_stub_127_0_0_53": false,
    "ws_inet_dns": ""}
}'
    out="$(_print_status_human "${payload_nulls}")"
    null_hdr="mode:    full_tunnel proto=amneziawg"
    null_hdr+=" (mod=false preset=- src=-)"
    expected_nulls="${null_hdr}
ws-inet: up=false kind=- mtu=0 host=-
ws-p2p:  up=false kind=- mtu=0
wg-p2p:  up=false mtu=0 port=0 peers=0
direct:  port=44321 ep=-
fw:      table=false rules=0 api_ips=0
dns:     mode=none stub_127.0.0.53=false
sync:    status=error rev=0 http=0 req=-"
    _assert_eq "${expected_nulls}" "${out}" \
        "_print_status_human formats null fallbacks as - and 0"
)

printf 'PASS: boot lock, switch, and status unit tests\n'
