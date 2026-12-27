#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools jq

tmp_dir="" stub_bin="" cfg_dir="" run_dir=""
test_init_sandbox

# === Group 1: api_host_and_port, fw_resolve_api_ips, fw_cached_api_ips ===
(
    export GCM_SYNC_RUN_DIR="${tmp_dir}/g1_sync_run"
    export GCM_SYNC_STATE_DIR="${tmp_dir}/g1_sync_state"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"

    # 1a) Default WS_API_BASE
    unset WS_API_BASE
    _assert_eq "api.windscribe.com|443" "$(api_host_and_port)" \
        "default WS_API_BASE host and port"

    # 1b) HTTPS default port with path
    export WS_API_BASE="https://api.example.com/v1/sessions"
    _assert_eq "api.example.com|443" "$(api_host_and_port)" \
        "https default port 443"

    # 1c) HTTP default port with path
    export WS_API_BASE="http://api.example.com/v1/sessions"
    _assert_eq "api.example.com|80" "$(api_host_and_port)" \
        "http default port 80"

    # 1d) Explicit port on hostname and IPv4 literal
    export WS_API_BASE="https://api.example.com:8443/api"
    _assert_eq "api.example.com|8443" "$(api_host_and_port)" \
        "https explicit port"
    export WS_API_BASE="http://127.0.0.1:8080/api"
    _assert_eq "127.0.0.1|8080" "$(api_host_and_port)" \
        "ipv4 explicit port"

    # 1e) Bracketed IPv6 URLs (default 443, default 80, explicit port)
    export WS_API_BASE="https://[2001:db8::1]/v1"
    _assert_eq "2001:db8::1|443" "$(api_host_and_port)" \
        "ipv6 bracketed https default port"
    export WS_API_BASE="http://[2001:db8::1]/v1"
    _assert_eq "2001:db8::1|80" "$(api_host_and_port)" \
        "ipv6 bracketed http default port"
    export WS_API_BASE="https://[::1]:8443/v1"
    _assert_eq "::1|8443" "$(api_host_and_port)" \
        "ipv6 bracketed explicit port"

    # 1f) fw_cached_api_ips: missing, valid, and malformed tunnels.json
    g1_state="${tmp_dir}/g1_state"
    create_directory "${g1_state}"
    _assert_eq "" "$(fw_cached_api_ips "${g1_state}")" \
        "fw_cached_api_ips missing tunnels.json returns empty"

    cat >"${g1_state}/tunnels.json" <<'EOF'
{
  "api_ips": ["198.51.100.1", "198.51.100.2"]
}
EOF
    _assert_eq $'198.51.100.1\n198.51.100.2' \
        "$(fw_cached_api_ips "${g1_state}")" \
        "fw_cached_api_ips reads valid api_ips"

    printf '{not valid json\n' >"${g1_state}/tunnels.json"
    _assert_eq "" "$(fw_cached_api_ips "${g1_state}")" \
        "fw_cached_api_ips swallows malformed json"

    # 1g) fw_resolve_api_ips: IPv4 literal bypasses getent
    getent_called_f="${tmp_dir}/g1_getent_called"
    stub_write getent <<EOF
#!/usr/bin/env bash
set -euo pipefail
: >"${getent_called_f}"
if [[ "\${1:-}" == "ahostsv4" && "\${2:-}" == "dedup.example.com" ]]; then
    printf '198.51.100.10 STREAM dedup.example.com\n'
    printf '198.51.100.10 DGRAM\n'
    printf '198.51.100.20 STREAM\n'
    printf '198.51.100.10 RAW\n'
    printf '198.51.100.20 DGRAM\n'
    exit 0
fi
exit 2
EOF
    export PATH="${stub_bin}:${PATH}"

    rm -f "${getent_called_f}"
    export WS_API_BASE="https://203.0.113.10:8443/v1"
    _assert_eq "203.0.113.10" "$(fw_resolve_api_ips "${g1_state}")" \
        "fw_resolve_api_ips returns IPv4 literal directly"
    [[ ! -e "${getent_called_f}" ]] || {
        printf 'FAIL: getent should not be called for IPv4 literal\n' >&2
        exit 1
    }

    # 1h) fw_resolve_api_ips: getent ahostsv4 deduplication
    export WS_API_BASE="https://dedup.example.com/v1"
    _assert_eq $'198.51.100.10\n198.51.100.20' \
        "$(fw_resolve_api_ips "${g1_state}")" \
        "fw_resolve_api_ips deduplicates getent ahostsv4 output"
    [[ -e "${getent_called_f}" ]] || {
        printf 'FAIL: expected getent stub to be called\n' >&2
        exit 1
    }

    # 1i) fw_resolve_api_ips: falls back to tunnels.json when getent fails
    cat >"${g1_state}/tunnels.json" <<'EOF'
{
  "api_ips": ["203.0.113.42", "203.0.113.43"]
}
EOF
    export WS_API_BASE="https://offline.example.com/v1"
    _assert_eq $'203.0.113.42\n203.0.113.43' \
        "$(fw_resolve_api_ips "${g1_state}")" \
        "fw_resolve_api_ips falls back to tunnels.json cache"
)
printf 'PASS: api_host_and_port, fw_resolve_api_ips, fw_cached_api_ips.\n'

# === Group 2: fw_render_ruleset conditional branches ===
(
    g2_sync_run="${tmp_dir}/g2_sync_run"
    g2_sync_state="${tmp_dir}/g2_sync_state"
    create_directory "${g2_sync_run}" "${g2_sync_state}"
    export GCM_SYNC_RUN_DIR="${g2_sync_run}"
    export GCM_SYNC_STATE_DIR="${g2_sync_state}"

    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"
    config_load "${cfg_dir}"

    # 2a) IPv4-only baseline: no v6, no wg_p2p_v4, no LAN bypass, no excludes,
    #     Robert DNS fallback, custom API port, multiple API IPs
    # shellcheck disable=SC2034
    ALLOW_LAN_BYPASS=0
    # shellcheck disable=SC2034
    GCM_EXCLUDES_V4=()
    # shellcheck disable=SC2034
    GCM_EXCLUDES_V6=()
    rm -f "${g2_sync_run}/peers.json" "${g2_sync_state}/peers.json"

    rs_v4="$(fw_render_ruleset "100.64.0.2/32" "" "" 8443 \
        "198.51.100.1" "198.51.100.2")"

    # Sets and API IP elements
    _assert_contains "${rs_v4}" "add table inet gcm" "v4 table"
    _assert_contains "${rs_v4}" \
        "add element inet gcm api_ips { 198.51.100.1, 198.51.100.2 }" \
        "v4 api_ips elements"
    _assert_not_contains "${rs_v4}" "add element inet gcm excludes_v4" \
        "v4 no excludes_v4 elements"
    _assert_not_contains "${rs_v4}" "add element inet gcm excludes_v6" \
        "v4 no excludes_v6 elements"
    _assert_not_contains "${rs_v4}" "add element inet gcm dns_upstreams_v4" \
        "v4 no dns_upstreams_v4 elements"
    _assert_not_contains "${rs_v4}" "add element inet gcm dns_upstreams_v6" \
        "v4 no dns_upstreams_v6 elements"

    # Chains, forward, and mangle rules
    _assert_contains "${rs_v4}" \
        "add chain inet gcm wg_raw_pre { type filter hook prerouting" \
        "v4 wg_raw_pre chain"
    _assert_contains "${rs_v4}" \
        "add chain inet gcm wg_mangle_post { type filter hook postrouting" \
        "v4 wg_mangle_post chain"
    _assert_contains "${rs_v4}" \
        "add chain inet gcm wg_mangle_pre { type filter hook prerouting" \
        "v4 wg_mangle_pre chain"
    _assert_contains "${rs_v4}" \
        "add chain inet gcm forward { type filter hook forward priority -10;" \
        "v4 forward chain"
    _assert_contains "${rs_v4}" \
        "add rule inet gcm forward tcp flags syn tcp option maxseg size set" \
        "v4 forward mss clamp"
    _assert_contains "${rs_v4}" \
        'add rule inet gcm forward iifname "wg-p2p" oifname "vp_*"' \
        "v4 forward p2p to app"
    _assert_contains "${rs_v4}" \
        'add rule inet gcm forward iifname "vp_*" oifname "wg-p2p"' \
        "v4 forward app to p2p"
    _assert_contains "${rs_v4}" \
        'forward iifname { "ws-inet", "wg-p2p" } counter drop' \
        "v4 forward drop ingress"
    _assert_contains "${rs_v4}" \
        'forward oifname { "ws-inet", "wg-p2p" } counter drop' \
        "v4 forward drop egress"
    _assert_contains "${rs_v4}" \
        "add rule inet gcm wg_mangle_post meta l4proto udp meta mark &" \
        "v4 wg_mangle_post rule"
    _assert_contains "${rs_v4}" "ct mark set meta mark" \
        "v4 wg_mangle_post ct mark set"
    _assert_contains "${rs_v4}" \
        "add rule inet gcm wg_mangle_pre meta l4proto udp ct mark &" \
        "v4 wg_mangle_pre rule"
    _assert_contains "${rs_v4}" "meta mark set ct mark" \
        "v4 wg_mangle_pre meta mark set"

    # wg_raw_pre: ws_inet_v4 only
    _assert_contains "${rs_v4}" \
        'add rule inet gcm wg_raw_pre iifname != "ws-inet" ip daddr' \
        "v4 wg_raw_pre ws_inet_v4 anti-spoof"
    _assert_not_contains "${rs_v4}" "wg_raw_pre iifname != \"ws-inet\" ip6" \
        "v4 no ws_inet_v6 anti-spoof"
    _assert_not_contains "${rs_v4}" 'wg_raw_pre iifname != "wg-p2p"' \
        "v4 no wg_p2p_v4 anti-spoof"

    # dns_guard: Robert fallback + port 53/853 drop
    _assert_contains "${rs_v4}" \
        'dns_guard oifname "ws-inet" ip daddr 10.255.255.0/24' \
        "v4 dns_guard Robert fallback"
    _assert_not_contains "${rs_v4}" "tcp dport 853 counter accept" \
        "v4 dns_guard no DoT accept"
    _assert_contains "${rs_v4}" \
        "add rule inet gcm dns_guard meta l4proto { tcp, udp } th dport" \
        "v4 dns_guard drop rule"
    _assert_contains "${rs_v4}" "th dport { 53, 853 } counter drop" \
        "v4 dns_guard drop 53/853"

    # input/output: IPv4-only, LLMNR/NBNS drop, API port, no LAN bypass
    _assert_contains "${rs_v4}" \
        'add rule inet gcm input iifname "ws-inet" meta nfproto ipv4 counter' \
        "v4 input ipv4 accept"
    _assert_not_contains "${rs_v4}" \
        'add rule inet gcm input iifname "ws-inet" meta nfproto ipv6' \
        "v4 no input ipv6 accept"
    _assert_not_contains "${rs_v4}" "icmpv6 type { 1, 2, 3, 4 }" \
        "v4 no input icmpv6"
    _assert_contains "${rs_v4}" \
        'meta nfproto ipv4 ct state established,related counter accept' \
        "v4 output ipv4-only established"
    _assert_not_contains "${rs_v4}" \
        'add rule inet gcm output oifname "ws-inet" meta nfproto ipv6' \
        "v4 no output ipv6 accept"
    _assert_contains "${rs_v4}" \
        'oifname != "ws-inet" meta l4proto { tcp, udp } th dport' \
        "v4 output LLMNR/NBNS drop prefix"
    _assert_contains "${rs_v4}" "th dport { 137, 138, 5355 } counter drop" \
        "v4 output LLMNR/NBNS ports 137, 138, 5355"
    _assert_contains "${rs_v4}" \
        "meta skuid 0 ip daddr @api_ips tcp dport 8443 counter accept" \
        "v4 output api_port 8443"
    _assert_not_contains "${rs_v4}" "224.0.0.251 udp dport 5353" \
        "v4 no LAN bypass mDNS v4"
    _assert_not_contains "${rs_v4}" "ff02::fb udp dport 5353" \
        "v4 no LAN bypass mDNS v6"

    # 2b) Dual-stack + wg_p2p_v4 + ALLOW_LAN_BYPASS=1 + excludes + DoT (v4+v6)
    # shellcheck disable=SC2034
    ALLOW_LAN_BYPASS=1
    # shellcheck disable=SC2034
    GCM_EXCLUDES_V4=("192.0.2.0/24" "198.51.100.0/24")
    # shellcheck disable=SC2034
    GCM_EXCLUDES_V6=("2001:db8:1::/48")
    cat >"${g2_sync_run}/peers.json" <<'EOF'
{
  "dns": {
    "domain": "mesh.internal",
    "upstreams": [
      "1.1.1.1@853#cloudflare-dns.com",
      "[2606:4700:4700::1111]@853#cloudflare-dns.com"
    ]
  }
}
EOF
    rs_full="$(fw_render_ruleset "100.64.0.2/32" "fd00:1::2/128" \
        "198.19.240.2/32" 443 "203.0.113.1")"

    # Sets with excludes and DoT upstreams
    _assert_contains "${rs_full}" \
        "add element inet gcm excludes_v4 { 192.0.2.0/24, 198.51.100.0/24 }" \
        "full excludes_v4 elements"
    _assert_contains "${rs_full}" \
        "add element inet gcm excludes_v6 { 2001:db8:1::/48 }" \
        "full excludes_v6 elements"
    _assert_contains "${rs_full}" \
        "add element inet gcm dns_upstreams_v4 { 1.1.1.1 }" \
        "full dns_upstreams_v4 element"
    _assert_contains "${rs_full}" \
        "add element inet gcm dns_upstreams_v6 { 2606:4700:4700::1111 }" \
        "full dns_upstreams_v6 element"

    # wg_raw_pre: v4, v6, and wg_p2p_v4 anti-spoof
    _assert_contains "${rs_full}" \
        'wg_raw_pre iifname != "ws-inet" ip daddr 100.64.0.2/32' \
        "full wg_raw_pre ws_inet_v4"
    _assert_contains "${rs_full}" \
        'wg_raw_pre iifname != "ws-inet" ip6 daddr fd00:1::2/128' \
        "full wg_raw_pre ws_inet_v6"
    _assert_contains "${rs_full}" \
        'wg_raw_pre iifname != "wg-p2p" ip daddr 198.19.240.2/32' \
        "full wg_raw_pre wg_p2p_v4"

    # dns_guard: DoT v4 + v6, no Robert fallback
    _assert_contains "${rs_full}" \
        'dns_guard oifname "ws-inet" ip daddr @dns_upstreams_v4 tcp dport 853' \
        "full dns_guard DoT v4"
    _assert_contains "${rs_full}" \
        'oifname "ws-inet" ip6 daddr @dns_upstreams_v6 tcp dport 853' \
        "full dns_guard DoT v6"
    _assert_not_contains "${rs_full}" \
        'dns_guard oifname "ws-inet" ip daddr 10.255.255.0/24' \
        "full dns_guard omits Robert fallback"

    # IPv6 input/output and dual-stack established/related
    _assert_contains "${rs_full}" \
        'add rule inet gcm input iifname "ws-inet" meta nfproto ipv6 counter' \
        "full input ipv6 accept"
    _assert_contains "${rs_full}" \
        'add rule inet gcm input iifname "ws-inet" icmpv6 type { 1, 2, 3, 4 }' \
        "full input icmpv6"
    _assert_contains "${rs_full}" \
        'output oifname { "ws-inet", "wg-p2p" } ct state established,related' \
        "full output dual-stack established"
    _assert_not_contains "${rs_full}" \
        'meta nfproto ipv4 ct state established,related' \
        "full output omits v4-only established"
    _assert_contains "${rs_full}" \
        'add rule inet gcm output oifname "ws-inet" meta nfproto ipv6 counter' \
        "full output ipv6 accept"

    # ALLOW_LAN_BYPASS input and output rules
    _assert_contains "${rs_full}" \
        'input iifname != "ws-inet" ip saddr 10.255.255.0/24 counter drop' \
        "full input LAN bypass drops Robert subnet"
    _assert_contains "${rs_full}" \
        'input iifname != "ws-inet" ip daddr 224.0.0.251 udp dport 5353' \
        "full input LAN bypass mDNS v4"
    _assert_contains "${rs_full}" \
        'input iifname != "ws-inet" ip6 daddr ff02::fb udp dport 5353' \
        "full input LAN bypass mDNS v6"
    _assert_contains "${rs_full}" \
        'input iifname != "ws-inet" ip saddr { 10.0.0.0/8,' \
        "full input LAN bypass RFC1918"
    _assert_contains "${rs_full}" \
        'input iifname != "ws-inet" ip6 saddr { fc00::/7, fe80::/10,' \
        "full input LAN bypass IPv6 private"
    _assert_contains "${rs_full}" \
        'output oifname != "ws-inet" ip daddr 10.255.255.0/24 counter drop' \
        "full output LAN bypass drops Robert subnet"
    _assert_contains "${rs_full}" \
        'output oifname != "ws-inet" ip daddr 224.0.0.251 udp dport 5353' \
        "full output LAN bypass mDNS v4"
    _assert_contains "${rs_full}" \
        'output oifname != "ws-inet" ip6 daddr ff02::fb udp dport 5353' \
        "full output LAN bypass mDNS v6"
    _assert_contains "${rs_full}" \
        'output oifname != "ws-inet" ip daddr { 10.0.0.0/8,' \
        "full output LAN bypass RFC1918"
    _assert_contains "${rs_full}" \
        'output oifname != "ws-inet" ip6 daddr { fc00::/7, fe80::/10,' \
        "full output LAN bypass IPv6 private"

    # 2c) DoT with v4+v6 upstreams when has_v6=0 -> v4 DoT only, no v6 DoT
    rs_dot_v4="$(fw_render_ruleset "100.64.0.2/32" "" "" 443)"
    _assert_contains "${rs_dot_v4}" \
        'dns_guard oifname "ws-inet" ip daddr @dns_upstreams_v4 tcp dport 853' \
        "dot v4-only tunnel emits v4 DoT"
    _assert_not_contains "${rs_dot_v4}" \
        'ip6 daddr @dns_upstreams_v6 tcp dport 853' \
        "dot v4-only tunnel omits v6 DoT"
    _assert_not_contains "${rs_dot_v4}" \
        'dns_guard oifname "ws-inet" ip daddr 10.255.255.0/24' \
        "dot v4-only tunnel omits Robert fallback"

    # 2d) DoT with v6-only upstream when has_v6=0 -> falls back to Robert DNS
    cat >"${g2_sync_run}/peers.json" <<'EOF'
{
  "dns": {
    "domain": "mesh.internal",
    "upstreams": [
      "[2606:4700:4700::1111]@853#cloudflare-dns.com"
    ]
  }
}
EOF
    rs_dot_fb="$(fw_render_ruleset "100.64.0.2/32" "" "" 443)"
    _assert_contains "${rs_dot_fb}" \
        'dns_guard oifname "ws-inet" ip daddr 10.255.255.0/24' \
        "v6-only DoT on v4-only tunnel falls back to Robert DNS"
    _assert_not_contains "${rs_dot_fb}" "tcp dport 853 counter accept" \
        "v6-only DoT on v4-only tunnel omits 853 accept"
)
printf 'PASS: fw_render_ruleset conditional branches.\n'

# === Group 3: rules_install, rules_install_p2p_only, teardown, suspend ===
(
    export GCM_SYNC_RUN_DIR="${tmp_dir}/g3_sync_run"
    export GCM_SYNC_STATE_DIR="${tmp_dir}/g3_sync_state"
    export GCM_RUN_DIR="${run_dir}"
    export GCM_DRY_RUN=0

    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/routing_fw.sh
    source "${REPO_ROOT}/lib/routing_fw.sh"
    config_load "${cfg_dir}"

    ip_log="${tmp_dir}/g3_ip.log"
    nft_log="${tmp_dir}/g3_nft.log"
    nft_body="${tmp_dir}/g3_nft_body.txt"

    run_ip() {
        local IFS=' '
        local fam="${1:-}"
        if [[ "${2:-}" == "rule" && "${3:-}" == "list" ]]; then
            printf '0:\tfrom all lookup local\n'
            printf '50:\tfrom all to 10.255.255.0/24 lookup 51801\n'
            printf '100:\tfrom all to 198.19.240.0/24 lookup 51802\n'
            printf '200:\tfrom all lookup main suppress_prefixlength 0\n'
            printf '500:\tfrom all fwmark 0x51800/0xfff00 lookup main\n'
            printf '600:\tfrom all not fwmark 0x51800/0xfff00 lookup 51801\n'
            printf '32766:\tfrom all lookup main\n'
            return 0
        fi
        if [[ "${2:-}" == "-force" && "${3:-}" == "-batch" ]]; then
            local line=""
            while IFS= read -r line; do
                [[ -n "${line}" ]] || continue
                printf 'del_batch %s: %s\n' "${fam}" "${line}" >>"${ip_log}"
            done
            return 0
        fi
        if [[ "${2:-}" == "-batch" ]]; then
            local line=""
            while IFS= read -r line; do
                [[ -n "${line}" ]] || continue
                printf 'add_batch %s: %s\n' "${fam}" "${line}" >>"${ip_log}"
            done
            return 0
        fi
        printf 'ip %s\n' "$*" >>"${ip_log}"
        return 0
    }

    run_nft() {
        local IFS=' '
        if [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
            return 0
        fi
        if [[ "${1:-}" == "-f" && "${2:-}" == "-" ]]; then
            cat >"${nft_body}"
            printf 'nft -f -\n' >>"${nft_log}"
            return 0
        fi
        printf 'nft %s\n' "$*" >>"${nft_log}"
        return 0
    }

    # 3a) rules_install 1 1 with IPv4 and IPv6 excludes
    : >"${ip_log}"
    # shellcheck disable=SC2034
    GCM_EXCLUDES_V4=("192.0.2.0/24")
    # shellcheck disable=SC2034
    GCM_EXCLUDES_V6=("2001:db8::/32")
    rules_install 1 1
    out_3a="$(<"${ip_log}")"

    _assert_contains "${out_3a}" \
        "ip -4 route replace default dev ws-inet table 51801" \
        "3a v4 default route"
    _assert_contains "${out_3a}" \
        "ip -4 route replace blackhole default metric 10000 table 51801" \
        "3a v4 blackhole route"
    _assert_contains "${out_3a}" \
        "ip -6 route replace default dev ws-inet table 51801" \
        "3a v6 default route"
    _assert_contains "${out_3a}" \
        "ip -6 route replace blackhole default metric 10000 table 51801" \
        "3a v6 blackhole route"
    _assert_contains "${out_3a}" \
        "ip -4 route replace 198.19.240.0/24 dev wg-p2p table 51802" \
        "3a p2p route"
    _assert_contains "${out_3a}" \
        "add_batch -4: rule add to 10.255.255.0/24 lookup 51801 pref 50" \
        "3a v4 pref 50"
    _assert_contains "${out_3a}" \
        "add_batch -4: rule add to 198.19.240.0/24 lookup 51802 pref 100" \
        "3a v4 pref 100"
    _assert_contains "${out_3a}" \
        "add_batch -4: rule add to 198.19.240.0/24 blackhole pref 101" \
        "3a v4 pref 101"
    _assert_contains "${out_3a}" \
        "add_batch -4: rule add suppress_prefixlength 0 lookup main pref 200" \
        "3a v4 pref 200"
    _assert_contains "${out_3a}" \
        "add_batch -4: rule add to 192.0.2.0/24 lookup main pref 300" \
        "3a v4 pref 300"
    _assert_contains "${out_3a}" \
        "add_batch -4: rule add to 192.0.2.0/24 blackhole pref 301" \
        "3a v4 pref 301"
    _assert_contains "${out_3a}" \
        "add_batch -4: rule add fwmark 0x51800/0xfff00 lookup main pref 500" \
        "3a v4 pref 500"
    _assert_contains "${out_3a}" \
        "add_batch -4: rule add not fwmark 0x51800/0xfff00 lookup 51801" \
        "3a v4 pref 600"
    _assert_contains "${out_3a}" \
        "add_batch -6: rule add suppress_prefixlength 0 lookup main pref 200" \
        "3a v6 pref 200"
    _assert_contains "${out_3a}" \
        "add_batch -6: rule add to 2001:db8::/32 lookup main pref 300" \
        "3a v6 pref 300"
    _assert_contains "${out_3a}" \
        "add_batch -6: rule add to 2001:db8::/32 blackhole pref 301" \
        "3a v6 pref 301"
    _assert_contains "${out_3a}" \
        "add_batch -6: rule add fwmark 0x51800/0xfff00 lookup main pref 501" \
        "3a v6 pref 501"
    _assert_contains "${out_3a}" \
        "add_batch -6: rule add not fwmark 0x51800/0xfff00 lookup 51801" \
        "3a v6 pref 600"

    # 3b) rules_install 0 0 without excludes
    : >"${ip_log}"
    # shellcheck disable=SC2034
    GCM_EXCLUDES_V4=()
    # shellcheck disable=SC2034
    GCM_EXCLUDES_V6=()
    rules_install 0 0
    out_3b="$(<"${ip_log}")"

    _assert_contains "${out_3b}" "ip -6 route del default table 51801" \
        "3b deletes v6 default route"
    _assert_contains "${out_3b}" \
        "ip -6 route replace blackhole default metric 10000 table 51801" \
        "3b keeps v6 blackhole route"
    _assert_contains "${out_3b}" "ip -4 route flush table 51802" \
        "3b flushes p2p table"
    _assert_not_contains "${out_3b}" "pref 300" "3b omits pref 300"
    _assert_not_contains "${out_3b}" "pref 301" "3b omits pref 301"
    _assert_contains "${out_3b}" \
        "add_batch -6: rule add not fwmark 0x51800/0xfff00 lookup 51801" \
        "3b keeps v6 catchall pref 600"

    # 3c) rules_install_p2p_only 1 1 (with ws-p2p and wg-p2p)
    : >"${ip_log}"
    rules_install_p2p_only 1 1
    out_3c="$(<"${ip_log}")"

    _assert_contains "${out_3c}" "ip -4 route flush table 51801" \
        "3c flushes v4 inet table"
    _assert_contains "${out_3c}" "ip -6 route flush table 51801" \
        "3c flushes v6 inet table"
    _assert_contains "${out_3c}" \
        "ip -4 route replace 198.19.240.0/24 dev wg-p2p table 51802" \
        "3c installs p2p route"
    _assert_contains "${out_3c}" \
        "add_batch -4: rule add to 198.19.240.0/24 lookup 51802 pref 100" \
        "3c v4 pref 100"
    _assert_contains "${out_3c}" \
        "add_batch -4: rule add to 198.19.240.0/24 blackhole pref 101" \
        "3c v4 pref 101"
    _assert_contains "${out_3c}" \
        "add_batch -4: rule add fwmark 0x51800/0xfff00 lookup main pref 500" \
        "3c v4 pref 500 when has_ws_p2p=1"
    _assert_not_contains "${out_3c}" "add_batch -6:" \
        "3c does not install v6 batch"

    # 3d) rules_install_p2p_only 0 0 (no ws-p2p, no wg-p2p)
    : >"${ip_log}"
    rules_install_p2p_only 0 0
    out_3d="$(<"${ip_log}")"

    _assert_contains "${out_3d}" "ip -4 route flush table 51802" \
        "3d flushes p2p table when has_wg_p2p=0"
    _assert_contains "${out_3d}" "pref 100" "3d installs pref 100"
    _assert_contains "${out_3d}" "pref 101" "3d installs pref 101"
    _assert_not_contains "${out_3d}" "add_batch -4: rule add fwmark" \
        "3d omits pref 500 when has_ws_p2p=0"

    # 3e) rules_teardown clears GCM prefs only and flushes all 3 tables
    : >"${ip_log}"
    rules_teardown
    out_3e="$(<"${ip_log}")"

    _assert_contains "${out_3e}" "del_batch -4: rule del pref 50" \
        "3e deletes v4 pref 50"
    _assert_contains "${out_3e}" "del_batch -4: rule del pref 600" \
        "3e deletes v4 pref 600"
    _assert_contains "${out_3e}" "del_batch -6: rule del pref 200" \
        "3e deletes v6 pref 200"
    _assert_not_contains "${out_3e}" "pref 0" \
        "3e preserves kernel pref 0"
    _assert_not_contains "${out_3e}" "pref 32766" \
        "3e preserves main pref 32766"
    _assert_contains "${out_3e}" "ip -4 route flush table 51801" \
        "3e flushes v4 inet table"
    _assert_contains "${out_3e}" "ip -6 route flush table 51801" \
        "3e flushes v6 inet table"
    _assert_contains "${out_3e}" "ip -4 route flush table 51802" \
        "3e flushes v4 p2p table"

    # 3f) rules_suspend_catchall deletes only prefs 50 and 600
    : >"${ip_log}"
    rules_suspend_catchall
    out_3f="$(<"${ip_log}")"

    _assert_contains "${out_3f}" "del_batch -4: rule del pref 50" \
        "3f deletes v4 pref 50"
    _assert_contains "${out_3f}" "del_batch -4: rule del pref 600" \
        "3f deletes v4 pref 600"
    _assert_contains "${out_3f}" "del_batch -6: rule del pref 50" \
        "3f deletes v6 pref 50"
    _assert_contains "${out_3f}" "del_batch -6: rule del pref 600" \
        "3f deletes v6 pref 600"
    _assert_not_contains "${out_3f}" "pref 100" "3f keeps pref 100"
    _assert_not_contains "${out_3f}" "pref 200" "3f keeps pref 200"
    _assert_not_contains "${out_3f}" "pref 500" "3f keeps pref 500"
    _assert_not_contains "${out_3f}" "pref 32766" "3f keeps pref 32766"

    # 3g) fw_apply_ruleset and fw_teardown happy paths with stubbed run_nft
    : >"${nft_log}"
    printf 'stale\n' >"${run_dir}/fp_dns_guard"
    printf 'stale\n' >"${run_dir}/fp_wg_raw_pre"
    fw_apply_ruleset "100.64.0.2/32" "" "" 443 "198.51.100.1"
    _assert_eq "nft -f -" "$(<"${nft_log}")" \
        "3g fw_apply_ruleset invokes run_nft -f -"
    _assert_contains "$(<"${nft_body}")" "add table inet gcm" \
        "3g fw_apply_ruleset pipes rendered ruleset"
    [[ ! -e "${run_dir}/fp_dns_guard" ]] || exit 1
    [[ ! -e "${run_dir}/fp_wg_raw_pre" ]] || exit 1

    : >"${nft_log}"
    printf 'stale\n' >"${run_dir}/fp_dns_guard"
    printf 'stale\n' >"${run_dir}/fp_wg_raw_pre"
    fw_teardown
    _assert_eq "nft delete table inet gcm" "$(<"${nft_log}")" \
        "3g fw_teardown deletes inet gcm table"
    [[ ! -e "${run_dir}/fp_dns_guard" ]] || exit 1
    [[ ! -e "${run_dir}/fp_wg_raw_pre" ]] || exit 1
)
printf 'PASS: rules_install, rules_install_p2p_only, teardown, suspend.\n'
