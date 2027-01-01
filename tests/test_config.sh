#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools awk base64 curl flock jq openssl python3

tmp_dir=""
test_init_sandbox

# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"
# shellcheck source=../lib/windscribe_api.sh
source "${REPO_ROOT}/lib/windscribe_api.sh"
# shellcheck source=../lib/routing_fw.sh
source "${REPO_ROOT}/lib/routing_fw.sh"
# shellcheck source=../lib/apps_pf.sh
source "${REPO_ROOT}/lib/apps_pf.sh"

for _iso_path in "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" "${GCM_RUN_DIR}" \
    "${GCM_APPS_RUN_DIR}" "${GCM_UNBOUND_CONF}" "${GCM_UPLINK_LINKS_FILE}" \
    "$(gcm_reconcile_lock_path)"; do
    [[ "${_iso_path}" == "${tmp_dir}/"* ]] || {
        printf 'FAIL [sandbox isolation]: %s outside %s\n' \
            "${_iso_path}" "${tmp_dir}" >&2
        exit 1
    }
done
unset _iso_path

_assert_fails() {
    local label="$1"
    shift
    if ("$@") >/dev/null 2>&1; then
        printf 'FAIL [%s]: expected non-zero exit\n' "${label}" >&2
        exit 1
    fi
}

# Test config.sh strict allowlist parsing and validation.
cfg_dir="${tmp_dir}/cfg"
create_directory "${cfg_dir}"
cat >"${cfg_dir}/config.env" <<'EOF'
# comment
WS_LOCATION="$(echo injected)"
WS_P2P_ENABLED=1
P2P_SUBNET="198.19.240.0/24"
ALLOW_LAN_BYPASS=0
EOF
cat >"${cfg_dir}/excludes.cidr" <<'EOF'
# LAN bypasses
192.168.1.0/24 # home
fd12:3456:789a::/48
EOF
config_load "${cfg_dir}"
_assert_eq '$(echo injected)' "${WS_LOCATION}" "no shell expansion in env"
_assert_eq "1" "${WS_P2P_ENABLED}" "WS_P2P_ENABLED parsed"
_assert_eq "192.168.1.0/24" "${GCM_EXCLUDES_V4[0]}" "v4 exclude parsed"
_assert_eq "fd12:3456:789a::/48" "${GCM_EXCLUDES_V6[0]}" "v6 exclude parsed"

# Disallowed key check.
printf 'EVIL_KEY=1\n' >"${cfg_dir}/bad_key.env"
_assert_fails "disallowed key" \
    parse_env_allowlist "${cfg_dir}/bad_key.env" "${_GCM_CONFIG_KEYS_RE}"

# Out-of-range, host-bit, leading-zero, and overflow P2P_SUBNET checks.
for bad_sub in \
    "10.20.30.0/24" \
    "198.19.240.1/24" \
    "198.18.0.1/15" \
    "198.19.240.0/024" \
    "198.19.240.0/18446744073709551640"; do
    printf 'P2P_SUBNET=%s\n' "${bad_sub}" >"${cfg_dir}/config.env"
    _assert_fails "invalid P2P_SUBNET ${bad_sub}" config_load "${cfg_dir}"
done

# Duplicate fwmark check.
cat >"${cfg_dir}/config.env" <<'EOF'
MARK_INET=0x51801
MARK_P2P=0x51801
EOF
_assert_fails "duplicate fwmark" config_load "${cfg_dir}"

# Mark outside 0x51800/0xfff00 domain check.
cat >"${cfg_dir}/config.env" <<'EOF'
MARK_INET=0x99999
EOF
_assert_fails "mark outside bitmask domain" config_load "${cfg_dir}"
cat >"${cfg_dir}/config.env" <<'EOF'
MARK_INET=0x51811
EOF
_assert_fails "mark overlapping app slot range" config_load "${cfg_dir}"
cat >"${cfg_dir}/config.env" <<'EOF'
MARK_API=0x51804
WS_LOCATION=US
EOF
config_load "${cfg_dir}"
_assert_eq "US" "${WS_LOCATION}" "deprecated MARK_API warns and loads"

# Battery, keepalive, sync mode, and HANDSHAKE_STALE_SEC=0 validation.
for good_cfg in \
    "ANDROID_FCM_BYPASS=0" \
    "ANDROID_FCM_BYPASS=1" \
    "WS_KEEPALIVE_SEC=0" \
    "WS_KEEPALIVE_SEC=025" \
    "WS_KEEPALIVE_SEC=65535" \
    "P2P_KEEPALIVE_SEC=0" \
    "P2P_KEEPALIVE_SEC=065535" \
    "P2P_SYNC_MODE=sse" \
    "P2P_SYNC_MODE=poll" \
    "P2P_POLL_SEC=30" \
    "P2P_POLL_SEC=0300" \
    "P2P_POLL_SEC=86400" \
    "P2P_SSE_IDLE_TIMEOUT_SEC=15" \
    "P2P_SSE_IDLE_TIMEOUT_SEC=075" \
    "P2P_SSE_IDLE_TIMEOUT_SEC=3600" \
    "HANDSHAKE_STALE_SEC=0" \
    "HANDSHAKE_STALE_SEC=010"; do
    printf '%s\n' "${good_cfg}" >"${cfg_dir}/config.env"
    config_load "${cfg_dir}"
done
for bad_cfg in \
    "ANDROID_FCM_BYPASS=2" \
    "ANDROID_FCM_BYPASS=yes" \
    "WS_KEEPALIVE_SEC=65536" \
    "WS_KEEPALIVE_SEC=-1" \
    "WS_KEEPALIVE_SEC=abc" \
    "P2P_KEEPALIVE_SEC=65536" \
    "P2P_KEEPALIVE_SEC=abc" \
    "P2P_SYNC_MODE=push" \
    "P2P_POLL_SEC=29" \
    "P2P_POLL_SEC=86401" \
    "P2P_POLL_SEC=abc" \
    "P2P_SSE_IDLE_TIMEOUT_SEC=14" \
    "P2P_SSE_IDLE_TIMEOUT_SEC=3601" \
    "P2P_SSE_IDLE_TIMEOUT_SEC=abc" \
    "HANDSHAKE_STALE_SEC=9" \
    "HANDSHAKE_STALE_SEC=abc"; do
    printf '%s\n' "${bad_cfg}" >"${cfg_dir}/config.env"
    _assert_fails "invalid ${bad_cfg}" config_load "${cfg_dir}"
done
: >"${cfg_dir}/config.env"
cat >"${cfg_dir}/excludes.cidr" <<'EOF'
0.0.0.0/0
EOF
_assert_fails "default route /0 exclude forbidden" config_load "${cfg_dir}"
cat >"${cfg_dir}/excludes.cidr" <<'EOF'
10.0.0.0/8
EOF
_assert_fails "10.255.255.0/24 overlap exclude forbidden" \
    config_load "${cfg_dir}"
: >"${cfg_dir}/excludes.cidr"
if _parse_mark_u32 "0x100051801" _bad_mark 2>/dev/null; then
    die "Should reject >32-bit hex mark"
fi
if _parse_mark_u32 "4294967296" _bad_mark 2>/dev/null; then
    die "Should reject >32-bit decimal mark"
fi
if validate_dns_upstream_entry "1.1.1.1:853#cloudflare-dns.com"; then
    die "Should reject ip:port#sni upstream syntax"
fi
if validate_dns_upstream_entry \
    "[2606:4700:4700::1111]:853#cloudflare-dns.com"; then
    die "Should reject [ipv6]:port#sni upstream syntax"
fi
validate_dns_upstream_entry "1.1.1.1@853#cloudflare-dns.com" ||
    die "Should accept canonical IPv4@port#sni"
validate_dns_upstream_entry \
    "2606:4700:4700::1111@853#cloudflare-dns.com" ||
    die "Should accept canonical IPv6@port#sni"

# Tab-delimited latest-handshakes edge check (ts == 0 vs positive ts).
hs_lines=$'pubA\t0\npubB\t1700000000'
seen_nonzero=""
while IFS=$'\t' read -r k ts; do
    if ((ts > 0)); then
        seen_nonzero="${k}:${ts}"
    fi
done <<<"${hs_lines}"
_assert_eq "pubB:1700000000" "${seen_nonzero}" "wg show tab + 0 ts"

# CLI surface & cli_parse checks.
"${REPO_ROOT}/bin/gcm" --help >/dev/null
"${REPO_ROOT}/bin/gcm" -h >/dev/null
loc_help="$("${REPO_ROOT}/bin/gcm" locations --help)"
[[ "${loc_help}" == *"IATA"* ]] ||
    die "Expected IATA in gcm locations --help: ${loc_help}"
_assert_fails "unknown global option" "${REPO_ROOT}/bin/gcm" --bogus
_assert_fails "unknown subcommand" "${REPO_ROOT}/bin/gcm" boguscmd
_assert_fails "mutually exclusive reconcile" \
    "${REPO_ROOT}/bin/gcm" --dry-run reconcile --init --delta

cli_reset
cli_define_option "T_OPT" "-o|--opt" "Test option" 1
cli_define_flag "T_FLG" "-f|--flag" "Test flag" 0
cli_parse --stop-on-positional -- -f --opt=hello subcmd --subarg
_assert_eq "1" "${T_FLG}" "cli_parse short flag"
_assert_eq "hello" "${T_OPT}" "cli_parse --opt=val"
_assert_eq "subcmd" "${CLI_REMAINDER[0]}" "cli_parse remainder"
_test_cli_missing_req() {
    cli_reset
    cli_define_option X "-x|--x" "Req" 1
    cli_parse
}
_test_cli_flag_value() {
    cli_reset
    cli_define_flag F "-f|--flag" "Flg"
    cli_parse -f=1
}
_assert_fails "cli_parse missing req" _test_cli_missing_req
_assert_fails "cli_parse flag value" _test_cli_flag_value

# Adversarial validator & nftables injection guards.
_assert_fails "invalid ipv4 octet" is_valid_ipv4 "192.0.2.256"
_assert_fails "invalid port 0" is_valid_port "0"
_assert_fails "invalid port 0000" is_valid_port "0000"
_assert_fails "invalid port 65536" is_valid_port "65536"
_assert_fails "invalid port u64 wrap" is_valid_port "18446744073709552469"
is_valid_port "0853" || die "Should accept leading-zero port 0853"
is_valid_port "00000065535" ||
    die "Should accept leading-zero port 00000065535"
_assert_fails "invalid dns upstream u64 wrap port" \
    validate_dns_upstream_entry \
    "1.1.1.1@18446744073709552469#cloudflare-dns.com"
is_valid_cidr "0.0.0.0/0" || die "Should accept IPv4 /0 CIDR"
is_valid_cidr "::/0" || die "Should accept IPv6 /0 CIDR"
_assert_fails "invalid ipv4 cidr /00" is_valid_cidr "0.0.0.0/00"
_assert_fails "invalid ipv4 cidr /000" is_valid_cidr "0.0.0.0/000"
_assert_fails "invalid ipv4 cidr /024" is_valid_cidr "198.19.240.0/024"
_assert_fails "invalid ipv4 cidr u64 wrap" \
    is_valid_cidr "198.19.240.0/18446744073709551640"
_assert_fails "invalid ipv6 cidr /00" is_valid_cidr "::/00"
_assert_fails "invalid ipv6 cidr /064" is_valid_cidr "2001:db8::/064"
_assert_fails "invalid ipv6 cidr u64 wrap" \
    is_valid_cidr "2001:db8::/18446744073709551680"
"${REPO_ROOT}/bin/gcm" --help >/dev/null

cat >"${cfg_dir}/config.env" <<'EOF'
WS_P2P_ENABLED=0
EOF
printf '192.168.1.5/24\n' >"${cfg_dir}/excludes.cidr"
config_load "${cfg_dir}"
_assert_eq "192.168.1.5/24" "${GCM_EXCLUDES_V4[0]}" \
    "excludes allows host-bit CIDR"
printf '192.168.1.0/024\n' >"${cfg_dir}/excludes.cidr"
_assert_fails "excludes rejects leading-zero CIDR" config_load "${cfg_dir}"
printf '10.0.0.0/8; drop table inet gcm\n' >"${cfg_dir}/excludes.cidr"
_assert_fails "excludes injection" config_load "${cfg_dir}"

: >"${cfg_dir}/excludes.cidr"
config_load "${cfg_dir}"
_assert_fails "nft api_ips newline injection" fw_render_ruleset \
    "10.0.0.2/32" "" "" "443" $'198.51.100.1\ndrop table inet gcm'
_assert_fails "nft api_ips semicolon injection" fw_render_ruleset \
    "10.0.0.2/32" "" "" "443" '198.51.100.1; drop'
for fw_case in \
    "Invalid api_port|10.0.0.2/32|||badport|" \
    "Invalid ws_inet_v4|badcidr|||443|" \
    "Invalid ws_inet_v6||badv6||443|" \
    "Invalid wg_p2p_v4|||badp2p|443|" \
    "Invalid API IP|10.0.0.2/32|||443|badip"; do
    IFS='|' read -r fw_exp fw_v4 fw_v6 fw_p2p fw_port fw_ip <<<"${fw_case}"
    fw_err=""
    fw_rc=0
    fw_err="$(
        fw_render_ruleset "${fw_v4}" "${fw_v6}" "${fw_p2p}" "${fw_port}" \
            "${fw_ip}" 2>&1
    )" || fw_rc=$?
    ((fw_rc != 0)) || die "Expected fw_render_ruleset to fail for ${fw_exp}"
    [[ "${fw_err}" == *"${fw_exp}"* &&
        "${fw_err}" != *"fw_render_ruleset:"* ]] ||
        die "Unexpected fw_render_ruleset error (${fw_exp}): ${fw_err}"
done
nft_out="$(fw_render_ruleset "10.0.0.2/32" "" "" "443" "198.51.100.1")"
[[ "${nft_out}" == *"add chain inet gcm dns_guard"* ]] ||
    die "Missing dns_guard chain"
[[ "${nft_out}" == *"th dport { 53, 853 } counter drop"* ]] ||
    die "Missing DNS leak drop rule"

# P2P-only config, unbound DoT config rendering, & app PF slot validation.
is_valid_ws_token "123456:3:1700000000:abcDEF_+/=-" ||
    die "Should accept colon-delimited Windscribe session token"
_assert_fails "reject space in token" is_valid_ws_token "123:abc def"
is_valid_hostname_label "edge-node-01"
_assert_fails "uppercase hostname" is_valid_hostname_label "BadHost"
is_valid_dns_domain "mesh.example.net"
_assert_fails "reject .local domain" is_valid_dns_domain "mesh.local"

cat >"${cfg_dir}/config.env" <<'EOF'
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
DNS_MODE=dot
EOF
_assert_fails "reject removed DNS_MODE in config.env" config_load "${cfg_dir}"

cat >"${cfg_dir}/config.env" <<'EOF'
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
WS_SERVER_OVERRIDE=us-east.windscribe.com
EOF
_assert_fails "reject removed WS_SERVER_OVERRIDE in config.env" \
    config_load "${cfg_dir}"

cat >"${cfg_dir}/config.env" <<'EOF'
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
EOF
_assert_fails "reject native-IP P2P when both WS tunnels disabled" \
    config_load "${cfg_dir}"

cat >"${cfg_dir}/config.env" <<'EOF'
WS_INET_ENABLED=0
WS_P2P_ENABLED=1
EOF
config_load "${cfg_dir}"
dry_run_bin="${tmp_dir}/dry_run_bin"
dry_run_stubbed=0
for cmd in wg ip nft nsenter sysctl; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        if ((dry_run_stubbed == 0)); then
            create_directory "${dry_run_bin}"
            dry_run_stubbed=1
        fi
        cat >"${dry_run_bin}/${cmd}" <<'SH'
#!/usr/bin/env bash
exit 0
SH
        set_permissions 0755 "${dry_run_bin}/${cmd}"
    fi
done
dry_run_path="${PATH}"
if ((dry_run_stubbed == 1)); then
    dry_run_path="${dry_run_bin}:${PATH}"
fi
PATH="${dry_run_path}" GCM_CONFIG_DIR="${cfg_dir}" GCM_DRY_RUN=1 \
    "${REPO_ROOT}/bin/gcm" --config-dir "${cfg_dir}" \
    --dry-run reconcile --init >/dev/null
if PATH="${dry_run_path}" GCM_CONFIG_DIR="${cfg_dir}" GCM_DRY_RUN=1 \
    "${REPO_ROOT}/bin/gcm" --config-dir "${cfg_dir}" \
    --dry-run switch --location US >/dev/null 2>&1; then
    die "Should refuse switch when WS_INET_ENABLED=0"
fi

eff_mode=""
eff_dom=""
eff_ups=""
dns_effective_policy "" eff_mode eff_dom eff_ups
_assert_eq "robert" "${eff_mode}" "unenrolled dns fallback mode"
_assert_eq "gcm.internal" "${eff_dom}" "unenrolled dns domain"

cat >"${tmp_dir}/peers.json" <<'EOF'
{"schema_version":1,"revision":2,"dns":{"domain":"srv.internal",
"upstreams":["9.9.9.9@853#dns.quad9.net"]},"peers":[{"device_id":"box-2",
"wg_p2p_pubkey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
"assigned_ip":"198.19.240.3","endpoint_ip":null,"endpoint_port":null}]}
EOF
dns_effective_policy "${tmp_dir}/peers.json" eff_mode eff_dom eff_ups
_assert_eq "dot" "${eff_mode}" "enrolled dns policy mode"
_assert_eq "srv.internal" "${eff_dom}" "enrolled dns policy domain"
_assert_eq "9.9.9.9@853#dns.quad9.net" "${eff_ups}" "enrolled dns upstreams"
_test_policy_shadow() {
    local mode="" domain="" upstreams=""
    dns_effective_policy "${tmp_dir}/peers.json" mode domain upstreams
    _assert_eq "dot" "${mode}" "shadow-safe policy mode"
    _assert_eq "srv.internal" "${domain}" "shadow-safe policy domain"
    _assert_eq "9.9.9.9@853#dns.quad9.net" "${upstreams}" \
        "shadow-safe policy upstreams"
}
_test_policy_shadow
ub_conf="$(
    _unbound_render_conf "${eff_mode}" "${eff_dom}" "${eff_ups}" 0 \
        "10.255.255.1" "${cfg_dir}" "${tmp_dir}/peers.json"
)"
[[ "${ub_conf}" == *'local-zone: "srv.internal." static'* ]] ||
    die "Missing unbound local-zone"
[[ "${ub_conf}" == *'box-2.srv.internal. 60 IN A 198.19.240.3'* ]] ||
    die "Missing unbound peer A record"
[[ "${ub_conf}" == *'forward-addr: 9.9.9.9@853#dns.quad9.net'* ]] ||
    die "Missing unbound DoT upstream"

create_directory "${cfg_dir}/apps.d"
cat >"${cfg_dir}/apps.d/qbittorrent.conf" <<'EOF'
APP_SLOT=1
APP_ALLOW_P2P=1
APP_LOCAL_PORTS=8080,9090
EOF
config_load_app "${cfg_dir}/apps.d/qbittorrent.conf"
h_ip=""
a_ip=""
app_slot_ips "${APP_SLOT}" h_ip a_ip
_assert_eq "169.254.240.5" "${h_ip}" "app slot host IP"
_assert_eq "169.254.240.6" "${a_ip}" "app slot app IP"
PATH="${dry_run_path}" GCM_CONFIG_DIR="${cfg_dir}" "${REPO_ROOT}/bin/gcm" \
    --config-dir "${cfg_dir}" --dry-run app up qbittorrent >/dev/null

# F-45: slot and port collisions across apps.d and GCM_APPS_RUN_DIR.
apps_run_d="${tmp_dir}/apps_run"
mkdir --parents -- "${apps_run_d}"
cat >"${cfg_dir}/apps.d/other.conf" <<'EOF'
APP_SLOT=1
APP_LOCAL_PORTS=1080
EOF
_assert_fails "reject duplicate APP_SLOT across apps.d" \
    app_check_unique_slot "${cfg_dir}" "other" 1 "1080"
cat >"${cfg_dir}/apps.d/other.conf" <<'EOF'
APP_SLOT=2
APP_LOCAL_PORTS=8080
EOF
_assert_fails "reject duplicate APP_LOCAL_PORTS across apps.d" \
    app_check_unique_slot "${cfg_dir}" "other" 2 "8080"
rm -f -- "${cfg_dir}/apps.d/other.conf"
printf '{"vp_if":"vp_2","ports":"1080"}\n' \
    >"${apps_run_d}/stale.json"
_apps_run_helper="${REPO_ROOT}/tests/helpers/check_config_apps_run_dir.sh"
_assert_fails "reject duplicate vp_slot in GCM_APPS_RUN_DIR" \
    bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "other" 2 "3000"
_assert_fails "reject duplicate port in GCM_APPS_RUN_DIR" \
    bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "other" 3 "1080"

# Caller APP_* and WS_* variables are preserved across apps.d/*.conf scans.
cat >"${cfg_dir}/apps.d/beta.conf" <<'EOF'
APP_SLOT=5
APP_ALLOW_P2P=0
APP_LOCAL_PORTS=7000
WS_LOCATION=US
WS_PORT=443
EOF
APP_ALLOW_P2P="1"
APP_LOCAL_PORTS="8080,9090"
APP_SLOT="1"
WS_LOCATION="CA"
WS_PORT="1194"
app_check_unique_slot "${cfg_dir}" "qbittorrent" 1 "8080,9090"
_assert_eq "1" "${APP_ALLOW_P2P}" "preserve caller APP_ALLOW_P2P"
_assert_eq "8080,9090" "${APP_LOCAL_PORTS}" "preserve caller APP_LOCAL_PORTS"
_assert_eq "1" "${APP_SLOT}" "preserve caller APP_SLOT"
_assert_eq "CA" "${WS_LOCATION}" "preserve caller WS_LOCATION"
_assert_eq "1194" "${WS_PORT}" "preserve caller WS_PORT"
rm -f -- "${cfg_dir}/apps.d/beta.conf"

# Exact collision messages across .conf, .json, and .pending files.
_assert_fails_msg() {
    local label="$1"
    local expected="$2"
    shift 2
    local out="" rc=0
    out="$("$@" 2>&1)" || rc=$?
    if ((rc == 0)); then
        printf 'FAIL [%s]: expected non-zero exit\n' "${label}" >&2
        exit 1
    fi
    if [[ "${out}" != *"${expected}"* ]]; then
        printf 'FAIL [%s]: expected %q in %q\n' \
            "${label}" "${expected}" "${out}" >&2
        exit 1
    fi
}

_assert_fails_msg "exact .conf slot msg" \
    "Duplicate APP_SLOT=1 in ${cfg_dir}/apps.d/qbittorrent.conf" \
    app_check_unique_slot "${cfg_dir}" "other" 1 "3000"
_assert_fails_msg "exact .conf port msg" \
    "Duplicate APP_LOCAL_PORTS=8080 in ${cfg_dir}/apps.d/qbittorrent.conf" \
    app_check_unique_slot "${cfg_dir}" "other" 3 "8080"

printf '{"name":"inflight","vp_if":"vp_4","ports":"4040"}\n' \
    >"${apps_run_d}/inflight.pending"
_assert_fails_msg "exact .json slot msg" \
    "Duplicate APP_SLOT=2 in ${apps_run_d}/stale.json" \
    bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "other" 2 "3000"
_assert_fails_msg "exact .json port msg" \
    "Duplicate APP_LOCAL_PORTS=1080 in ${apps_run_d}/stale.json" \
    bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "other" 3 "1080"
_assert_fails_msg "exact .pending slot msg" \
    "Duplicate APP_SLOT=4 in ${apps_run_d}/inflight.pending" \
    bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "other" 4 "3000"
_assert_fails_msg "exact .pending port msg" \
    "Duplicate APP_LOCAL_PORTS=4040 in ${apps_run_d}/inflight.pending" \
    bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "other" 3 "4040"

# Malformed JSON falls back to per-file jq without skipping valid files.
printf '{malformed json\n' >"${apps_run_d}/zz_broken.json"
_assert_fails_msg "malformed fallback preserves .json collision" \
    "Duplicate APP_SLOT=2 in ${apps_run_d}/stale.json" \
    bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "other" 2 "3000"
_assert_fails_msg "malformed fallback preserves .pending collision" \
    "Duplicate APP_LOCAL_PORTS=4040 in ${apps_run_d}/inflight.pending" \
    bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "other" 3 "4040"
bash "${_apps_run_helper}" unique_slot "${REPO_ROOT}" \
    "${apps_run_d}" "${cfg_dir}" "fresh" 9 "9999"
rm -f -- "${apps_run_d}/zz_broken.json" "${apps_run_d}/inflight.pending"

# F-19: DoT with only IPv6 upstreams when has_v6=0 falls back to Robert @53.
ub_v6only="$(
    WS_INET_ENABLED=1 _unbound_render_conf "dot" "gcm.internal" \
        "2620:fe::fe@853#dns.quad9.net" 0 "10.255.255.1" "${cfg_dir}" ""
)"
[[ "${ub_v6only}" == *"forward-tls-upstream: no"* ]] ||
    die "F-19 expected TLS disabled on IPv4-only fallback"
[[ "${ub_v6only}" == *"forward-addr: 10.255.255.1@53"* ]] ||
    die "F-19 expected 10.255.255.1@53 fallback"

# Handle-based trap disarming: out-of-order disarm, double-disarm, invalid.
trap_ooo="${tmp_dir}/traps_ooo.log"
trap_err="${tmp_dir}/traps_err.log"
(
    gcm_init_traps
    h1="" h2="" h3="" td="" td_h=""
    gcm_push_trap "printf 'first\n' >> '${trap_ooo}'" h1
    gcm_push_trap "printf 'second\n' >> '${trap_ooo}'" h2
    gcm_mktemp_dir td td_h
    gcm_push_trap "printf 'third\n' >> '${trap_ooo}'" h3
    [[ -n "${h1}" && -n "${h2}" && -n "${h3}" &&
        "${h1}" != "${h2}" && "${h2}" != "${h3}" ]] || exit 9
    # Disarm middle and temp dir out of order; double-disarm is a silent no-op.
    GCM_STRICT_TRAPS=1 gcm_disarm_trap "${h2}"
    GCM_STRICT_TRAPS=1 gcm_disarm_trap "${h2}"
    force_remove "${td}"
    GCM_STRICT_TRAPS=1 gcm_disarm_trap "${td_h}"
    false
) 2>"${trap_err}" || true
_assert_eq $'third\nfirst' "$(<"${trap_ooo}")" "out-of-order disarm LIFO"
_assert_eq "" "$(<"${trap_err}")" "double-disarm emits no warning"

# Unknown and empty trap handles warn and fail under GCM_STRICT_TRAPS=1.
inv_warn="$(gcm_disarm_trap "t_0_999" 2>&1)"
[[ "${inv_warn}" == *"unknown or empty trap handle"* ]] ||
    die "expected warning on unknown handle, got: ${inv_warn}"
emp_warn="$(gcm_disarm_trap "" 2>&1)"
[[ "${emp_warn}" == *"unknown or empty trap handle"* ]] ||
    die "expected warning on empty handle, got: ${emp_warn}"
_test_strict_disarm() {
    # shellcheck disable=SC2034
    GCM_STRICT_TRAPS=1
    gcm_init_traps
    gcm_disarm_trap "$1"
}
_assert_fails "strict unknown handle" _test_strict_disarm "bogus"
_assert_fails "strict empty handle" _test_strict_disarm ""

# Logged rollback runner warns with step, exit code, and stderr, and continues.
rb_trace="${tmp_dir}/rb_trace.log"
rb_stderr="$(
    (
        _rb_fail() {
            printf 'simulated stderr line\n' >&2
            return 42
        }
        _rb_ok() {
            printf 'after-fail\n' >>"${rb_trace}"
            return 0
        }
        gcm_run_rollback_step "mock failing step" _rb_fail
        gcm_run_rollback_step "mock ok step" _rb_ok
    ) 2>&1
)"
[[ "${rb_stderr}" == *"Rollback step 'mock failing step' failed (exit 42)"* &&
    "${rb_stderr}" == *"simulated stderr line"* ]] ||
    die "rollback runner missing warning details: ${rb_stderr}"
[[ "$(<"${rb_trace}")" == *"after-fail"* ]] ||
    die "rollback runner did not continue after failure"

# _recover_cleanup logs failed rollback steps and resets _GCM_RECOVER_CTX.
rec_trace="${tmp_dir}/rec_trace.log"
rec_err="${tmp_dir}/rec_err.log"
(
    # shellcheck source=../lib/netns_wg.sh
    source "${REPO_ROOT}/lib/netns_wg.sh"
    gcm_init_traps
    GCM_STATE_DIR="${tmp_dir}"
    GCM_CONFIG_DIR="${tmp_dir}"
    _recover_restore_ws_inet() { printf 'restore_ws\n' >>"${rec_trace}"; }
    fw_cached_api_ips() { printf '198.51.100.1\n'; }
    fw_apply_ruleset() {
        printf 'nft ruleset boom\n' >&2
        return 7
    }
    rules_install() { printf 'rules_ok\n' >>"${rec_trace}"; }
    find_peers_json() { printf ''; }
    dns_apply() { printf 'dns_ok\n' >>"${rec_trace}"; }
    fw_flush_api_ips() { return 0; }
    export WS_CURL_RESOLVE="api.test:443:198.51.100.1"
    _GCM_RECOVER_CTX['active']=1
    _GCM_RECOVER_CTX['prev_v4']="10.0.0.2/32"
    _GCM_RECOVER_CTX['prev_key']="dummykey"
    _GCM_RECOVER_CTX['set_resolve']=1
    _recover_cleanup
    [[ -z "${WS_CURL_RESOLVE:-}" ]] || exit 11
    [[ "${_GCM_RECOVER_CTX[active]}" == "0" ]] || exit 12
    [[ -z "${_GCM_RECOVER_CTX[prev_v4]}" ]] || exit 13
    [[ -z "${_GCM_RECOVER_CTX[prev_key]}" ]] || exit 14
    [[ "${_GCM_RECOVER_CTX[set_resolve]}" == "0" ]] || exit 15
    # Second invocation must be a clean no-op.
    _recover_cleanup
    [[ "${_GCM_RECOVER_CTX[active]}" == "0" ]] || exit 16
) 2>"${rec_err}"
_assert_eq $'restore_ws\nrules_ok\ndns_ok' "$(<"${rec_trace}")" \
    "_recover_cleanup continues and resets across repeat calls"
rec_err_txt="$(<"${rec_err}")"
[[ "${rec_err_txt}" == *"restore firewall ruleset"*"exit 7"* &&
    "${rec_err_txt}" == *"nft ruleset boom"* ]] ||
    die "_recover_cleanup missing rollback warning: ${rec_err_txt}"

# _app_up_cleanup removes pending marker and resets _GCM_APP_UP_CTX.
app_pend="${tmp_dir}/demo.pending"
printf '{"name":"demo"}\n' >"${app_pend}"
bash "${_apps_run_helper}" app_up_cleanup "${REPO_ROOT}" \
    "${tmp_dir}" "${app_pend}"

# strip_ansi --utf8 preserves UTF-8 while stripping 7-bit/8-bit/UTF-8 C1 ESC.
ansi_utf8="$(
    printf 'M\xc3\xbcnchen\033]0;title\007\xc2\x9b31mZ\xc3\xbcrich\xc2\x9b0m' |
        strip_ansi --utf8
)"
_assert_eq $'M\xc3\xbcnchenZ\xc3\xbcrich' "${ansi_utf8}" "strip_ansi --utf8"

# stage_wg_keypair / commit_wg_keypair: missing key, missing pubkey, existing.
kp_orig_path="${PATH}"
if ! command -v wg >/dev/null 2>&1; then
    wg_stub_bin="${tmp_dir}/wg_stub_bin"
    create_directory "${wg_stub_bin}"
    cat >"${wg_stub_bin}/wg" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
genkey)
    openssl rand -base64 32
    ;;
pubkey)
    tr -d '[:space:]' | openssl dgst -sha256 -binary | base64
    ;;
*)
    exit 1
    ;;
esac
SH
    set_permissions 0755 "${wg_stub_bin}/wg"
    PATH="${wg_stub_bin}:${PATH}"
fi
for kp_case in "wg_inet:0644" "wg_p2p:0600"; do
    kp_name="${kp_case%%:*}"
    kp_mode="${kp_case#*:}"
    kp_dir="${tmp_dir}/kp_${kp_name}"
    kp_stage="${tmp_dir}/kp_stage_${kp_name}"
    kp_priv="${kp_dir}/${kp_name}.key"
    kp_pub="${kp_dir}/${kp_name}.pub"
    create_directory "${kp_dir}"

    # Branch 1: missing private and public key.
    staged_pub=""
    stage_wg_keypair "${kp_priv}" "${kp_pub}" "${kp_stage}" "${kp_mode}" \
        staged_pub
    is_valid_b64_key "${staged_pub}" ||
        die "stage_wg_keypair(${kp_name}) invalid pubkey: ${staged_pub}"
    [[ ! -e "${kp_priv}" && ! -e "${kp_pub}" ]] ||
        die "stage_wg_keypair(${kp_name}) wrote target before commit"
    [[ -r "${kp_stage}/${kp_name}.key" && -r "${kp_stage}/${kp_name}.pub" ]] ||
        die "stage_wg_keypair(${kp_name}) missing staged files"
    commit_wg_keypair "${kp_priv}" "${kp_pub}" "${kp_stage}" "${kp_mode}"
    _assert_eq "600" "$(stat -c '%a' "${kp_priv}")" \
        "commit_wg_keypair ${kp_name} priv mode"
    _assert_eq "${kp_mode#0}" "$(stat -c '%a' "${kp_pub}")" \
        "commit_wg_keypair ${kp_name} pub mode"
    _assert_eq "$(wg pubkey <"${kp_priv}")" "${staged_pub}" \
        "commit_wg_keypair ${kp_name} pub matches priv"

    # Branch 2: existing private key, missing public key.
    orig_priv="$(<"${kp_priv}")"
    rm --force -- "${kp_pub}"
    kp_stage2="${tmp_dir}/kp_stage2_${kp_name}"
    staged_pub2=""
    stage_wg_keypair "${kp_priv}" "${kp_pub}" "${kp_stage2}" "${kp_mode}" \
        staged_pub2
    _assert_eq "${staged_pub}" "${staged_pub2}" \
        "stage_wg_keypair(${kp_name}) derived pub matches"
    [[ ! -e "${kp_stage2}/${kp_name}.key" &&
        -r "${kp_stage2}/${kp_name}.pub" ]] ||
        die "stage_wg_keypair(${kp_name}) should only stage pubkey"
    commit_wg_keypair "${kp_priv}" "${kp_pub}" "${kp_stage2}" "${kp_mode}"
    _assert_eq "${orig_priv}" "$(<"${kp_priv}")" \
        "commit_wg_keypair(${kp_name}) preserved priv"
    _assert_eq "${kp_mode#0}" "$(stat -c '%a' "${kp_pub}")" \
        "commit_wg_keypair(${kp_name}) derived pub mode"

    # Branch 3: existing keypair.
    kp_stage3="${tmp_dir}/kp_stage3_${kp_name}"
    staged_pub3=""
    stage_wg_keypair "${kp_priv}" "${kp_pub}" "${kp_stage3}" "${kp_mode}" \
        staged_pub3
    _assert_eq "${staged_pub}" "${staged_pub3}" \
        "stage_wg_keypair(${kp_name}) reused existing pub"
    [[ ! -e "${kp_stage3}/${kp_name}.key" &&
        ! -e "${kp_stage3}/${kp_name}.pub" ]] ||
        die "stage_wg_keypair(${kp_name}) should stage nothing when both exist"
    commit_wg_keypair "${kp_priv}" "${kp_pub}" "${kp_stage3}" "${kp_mode}"
    _assert_eq "${orig_priv}" "$(<"${kp_priv}")" \
        "commit_wg_keypair(${kp_name}) existing noop"
done
PATH="${kp_orig_path}"

# ws_cmd_login / ws_cmd_logout CLI delegation, lock ordering, and dry-run.
auth_trace="${tmp_dir}/auth_cmd.trace"
auth_base="${tmp_dir}/auth_cli"
(
    export PATH="${dry_run_path}"
    export GCM_CONFIG_DIR="${auth_base}/cfg"
    export GCM_STATE_DIR="${auth_base}/st"
    export GCM_RECONCILE_LOCK="${auth_base}/rec.lock"
    # shellcheck source=../lib/p2p_control.sh
    source "${REPO_ROOT}/lib/p2p_control.sh"
    create_directory "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}"
    require_root() { printf 'root\n' >>"${auth_trace}"; }
    with_flock() {
        printf 'flock:%s\n' "$1" >>"${auth_trace}"
        shift
        "$@"
    }
    ws_login_interactive() {
        printf 'login:%s|%s|%s|%s|%s|%s\n' \
            "$1" "$2" "$3" "$4" "$5" "$6" >>"${auth_trace}"
    }
    ws_logout_session() {
        printf 'logout:%s|%s|%s|%s\n' \
            "$1" "$2" "${3:-}" "${4:-}" >>"${auth_trace}"
    }
    ws_cmd_login "Usage: gcm login [options]" "desc" \
        "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" "${GCM_STATE_DIR}" \
        "config" -u alice -f
    _p2p_cmd_login -u bob
    _p2p_cmd_logout -p
)
exp_login_a="login:${auth_base}/cfg|${auth_base}/st|alice|1"
exp_login_a+="|${auth_base}/rec.lock|${auth_base}/st/state.lock"
exp_login_b="login:${auth_base}/cfg/p2p|${auth_base}/st/p2p|bob|0"
exp_login_b+="|${auth_base}/rec.lock|${auth_base}/st/state.lock"
exp_logout="logout:${auth_base}/cfg/p2p|1"
exp_logout+="|${auth_base}/rec.lock|${auth_base}/st/state.lock"
_assert_eq "$(
    printf '%s\n' \
        "root" \
        "${exp_login_a}" \
        "root" \
        "${exp_login_b}" \
        "root" \
        "${exp_logout}"
)" "$(<"${auth_trace}")" "ws_cmd_login/ws_cmd_logout delegation and lock order"

# bin/gcm dry-run delegation for login, logout, p2p login, and p2p logout.
dry_cfg="${tmp_dir}/dry_cfg"
dry_st="${tmp_dir}/dry_st"
create_directory "${dry_cfg}" "${dry_st}"
gcm_out="$(
    PATH="${dry_run_path}" "${REPO_ROOT}/bin/gcm" -n -c "${dry_cfg}" \
        -s "${dry_st}" login -u alice
)"
[[ "${gcm_out}" == *"Dry-run: would authenticate 'alice'"* ]] ||
    die "bin/gcm -n login unexpected output: ${gcm_out}"
gcm_out="$(
    PATH="${dry_run_path}" "${REPO_ROOT}/bin/gcm" -n -c "${dry_cfg}" \
        -s "${dry_st}" logout
)"
[[ "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/auth.env"* ]] ||
    die "bin/gcm -n logout unexpected output: ${gcm_out}"
[[ "${gcm_out}" != *"wg_inet.key"* && "${gcm_out}" != *"wg_inet.psk"* &&
    "${gcm_out}" != *"wg_inet.pub"* ]] ||
    die "bin/gcm -n logout without -p should not list wg_inet keys: ${gcm_out}"
gcm_out="$(
    PATH="${dry_run_path}" "${REPO_ROOT}/bin/gcm" -n -c "${dry_cfg}" \
        -s "${dry_st}" logout -p
)"
[[ "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/auth.env"* &&
    "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/wg_inet.key"* &&
    "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/wg_inet.psk"* &&
    "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/wg_inet.pub"* ]] ||
    die "bin/gcm -n logout -p unexpected output: ${gcm_out}"
gcm_out="$(
    PATH="${dry_run_path}" "${REPO_ROOT}/bin/gcm" -n -c "${dry_cfg}" \
        -s "${dry_st}" p2p login -u bob
)"
[[ "${gcm_out}" == *"Dry-run: would authenticate 'bob'"*"${dry_cfg}/p2p"* ]] ||
    die "bin/gcm -n p2p login unexpected output: ${gcm_out}"
gcm_out="$(
    PATH="${dry_run_path}" "${REPO_ROOT}/bin/gcm" -n -c "${dry_cfg}" \
        -s "${dry_st}" p2p logout -p
)"
[[ "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/p2p/auth.env"* &&
    "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/p2p/wg_inet.key"* &&
    "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/p2p/wg_inet.psk"* &&
    "${gcm_out}" == *"Dry-run: would remove ${dry_cfg}/p2p/wg_inet.pub"* ]] ||
    die "bin/gcm -n p2p logout -p unexpected output: ${gcm_out}"

# Linux gcm config: boot-lock rejection, show output, excludes idempotency,
# and config.lock serialization across concurrent set invocations.
cfg_linux="${tmp_dir}/cfg_linux"
run_linux="${tmp_dir}/run_linux"
create_directory "${cfg_linux}" "${run_linux}"
printf 'WS_INET_ENABLED=1\nWS_PROTOCOL=wireguard\n' >"${cfg_linux}/config.env"
printf '192.0.2.0/24\n' >"${cfg_linux}/excludes.cidr"

boot_err="${tmp_dir}/linux_boot_lock.err"
boot_rc=0
GCM_PLATFORM=linux "${REPO_ROOT}/bin/gcm" --dry-run -c "${cfg_linux}" \
    -s "${dry_st}" config boot-lock on >/dev/null 2>"${boot_err}" ||
    boot_rc=$?
((boot_rc != 0)) || die "Expected Linux gcm config boot-lock to fail"
_assert_contains "$(<"${boot_err}")" "Android-only" \
    "Linux gcm config boot-lock explains Android-only restriction"

show_linux="$(
    GCM_PLATFORM=linux "${REPO_ROOT}/bin/gcm" --dry-run -c "${cfg_linux}" \
        -s "${dry_st}" config show
)"
_assert_contains "${show_linux}" "# excludes=192.0.2.0/24" \
    "Linux gcm config show includes excludes"
if [[ "${show_linux}" == *"# boot_killswitch="* ||
    "${show_linux}" == *"# enabled="* ]]; then
    die "Linux gcm config show emitted Android-only fields: ${show_linux}"
fi

(
    # shellcheck source=../lib/config_cli.sh
    source "${REPO_ROOT}/lib/config_cli.sh"
    export GCM_PLATFORM="linux"
    export GCM_CONFIG_DIR="${cfg_linux}"
    export GCM_RUN_DIR="${run_linux}"
    export GCM_DRY_RUN=0
    require_root() { return 0; }

    # excludes add is idempotent without duplicating existing CIDRs.
    gcm_cmd_config excludes add "198.51.100.0/24"
    gcm_cmd_config excludes add "198.51.100.0/24"
    _assert_eq "1" "$(grep -c '^198\.51\.100\.0/24$' \
        "${cfg_linux}/excludes.cidr")" \
        "Linux config excludes add is idempotent"

    # config.lock blocks concurrent config set until lock holder releases.
    lock_hold_ready="${tmp_dir}/cfg_lock.ready"
    lock_release="${tmp_dir}/cfg_lock.release"
    (
        exec {cfd}>"${run_linux}/config.lock"
        flock "${cfd}"
        : >"${lock_hold_ready}"
        for ((_i = 0; _i < 100; _i++)); do
            [[ -e "${lock_release}" ]] && break
            sleep 0.02
        done
    ) &
    p_hold="$!"
    for ((_i = 0; _i < 50; _i++)); do
        [[ -e "${lock_hold_ready}" ]] && break
        sleep 0.02
    done
    [[ -e "${lock_hold_ready}" ]] || die "config.lock holder did not acquire"

    gcm_cmd_config set WS_LOCATION CA &
    p_waiter="$!"
    sleep 0.1
    if grep -q '^WS_LOCATION=CA$' "${cfg_linux}/config.env"; then
        die "config set mutated config.env while config.lock was held"
    fi
    : >"${lock_release}"
    wait "${p_hold}"
    wait "${p_waiter}"
    _assert_eq "CA" "$(gcm_cmd_config get WS_LOCATION)" \
        "config set completed after config.lock release"

    # Concurrent config set calls serialize cleanly without clobbering.
    gcm_cmd_config set WS_LOCATION US &
    p_c1="$!"
    gcm_cmd_config set WS_PORT 443 &
    p_c2="$!"
    wait "${p_c1}"
    wait "${p_c2}"
    _assert_eq "US" "$(gcm_cmd_config get WS_LOCATION)" \
        "concurrent config set preserved WS_LOCATION"
    _assert_eq "443" "$(gcm_cmd_config get WS_PORT)" \
        "concurrent config set preserved WS_PORT"

    # Linux config set creates missing GCM_RUN_DIR with mode 0755;
    # Android creates it with mode 0700.
    run_missing="${tmp_dir}/missing_cfg_run"
    GCM_RUN_DIR="${run_missing}" gcm_cmd_config set WS_LOCATION DE
    _assert_eq "755" "$(_mode_of "${run_missing}")" \
        "Linux config set creates missing GCM_RUN_DIR with mode 0755"
    _assert_eq "DE" "$(gcm_cmd_config get WS_LOCATION)" \
        "Linux config set with new GCM_RUN_DIR persists key"

    run_missing_and="${tmp_dir}/missing_cfg_run_android"
    GCM_PLATFORM=android GCM_RUN_DIR="${run_missing_and}" \
        gcm_cmd_config set WS_LOCATION FR
    _assert_eq "700" "$(_mode_of "${run_missing_and}")" \
        "Android config set creates missing GCM_RUN_DIR with mode 0700"
    _assert_eq "FR" "$(gcm_cmd_config get WS_LOCATION)" \
        "Android config set with new GCM_RUN_DIR persists key"
)

printf 'All test_config.sh tests passed.\n'
