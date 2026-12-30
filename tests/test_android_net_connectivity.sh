#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./android_net_test_helpers.sh
source "$(
    dirname "$(realpath "${BASH_SOURCE[0]}")"
)/android_net_test_helpers.sh"

tmp_dir="" mock_state=""
android_test_init_sandbox

_init_connectivity_test_env() {
    export GCM_DRY_RUN=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=0
    export GCM_EXCLUDES_V4=()
    export GCM_EXCLUDES_V6=()
    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=0

    {
        printf '16000: from all fwmark 0x100f9/0x1ffff iif lo lookup wlan0\n'
        printf '17000: from all fwmark 0xc0000/0xc0000 iif lo oif wlan0 '
        printf 'lookup wlan0\n'
        printf '31000: from all fwmark 0x0/0xffff iif lo lookup wlan0\n'
    } >"${mock_state}/ip_rules_4"
    {
        printf '16000: from all fwmark 0x100f9/0x1ffff iif lo lookup 1018\n'
        printf '17000: from all fwmark 0xc0000/0xc0000 iif lo oif wlan0 '
        printf 'lookup 1018\n'
        printf '31000: from all fwmark 0x0/0xffff iif lo lookup 1018\n'
    } >"${mock_state}/ip_rules_6"
}

_assert_connectivity_awk_parity() {
    local label="$1"
    local expect_inet="$2"
    local awk_bin="" awk_out="" ref_out=""

    for awk_bin in awk mawk gawk; do
        if command -v "${awk_bin}" >/dev/null 2>&1; then
            awk_out="$("${awk_bin}" -f \
                "${GCM_LIB_DIR}/android_net_connectivity.awk" \
                "${mock_state}/dumpsys_conn")"
            _assert_contains "${awk_out}" "INET ${expect_inet}" \
                "${awk_bin} ${label} emits INET ${expect_inet}"
            _assert_not_contains "${awk_out}" "IMS " \
                "${awk_bin} ${label} emits no IMS"
            if [[ -z "${ref_out}" ]]; then
                ref_out="${awk_out}"
            else
                _assert_eq "${ref_out}" "${awk_out}" \
                    "${awk_bin} ${label} matches reference output"
            fi
        fi
    done
    if command -v gawk >/dev/null 2>&1; then
        awk_out="$(gawk --posix -f \
            "${GCM_LIB_DIR}/android_net_connectivity.awk" \
            "${mock_state}/dumpsys_conn")"
        _assert_eq "${ref_out}" "${awk_out}" \
            "gawk --posix ${label} matches reference output"
    fi
}

_assert_connectivity_awk_bounded() {
    local label="$1"
    local expect_inet="$2"
    local max_ms="$3"
    local t0=0 t1=0 dt=0 awk_bin=""

    _assert_connectivity_awk_parity "${label}" "${expect_inet}"
    for awk_bin in awk mawk gawk; do
        if command -v "${awk_bin}" >/dev/null 2>&1; then
            t0="$(date +%s%3N)"
            "${awk_bin}" -f \
                "${GCM_LIB_DIR}/android_net_connectivity.awk" \
                "${mock_state}/dumpsys_conn" >/dev/null
            t1="$(date +%s%3N)"
            dt=$((t1 - t0))
            if ((dt > max_ms)); then
                _fail "${awk_bin} ${label} took ${dt}ms (>${max_ms}ms)"
            fi
        fi
    done
}

# Write a dumpsys connectivity fixture from stdin and assert that no IMS
# network is forged and that expect_inet stays in phys_internet_netids.
# Optional mode: --parity or --bounded <max_ms>.
_assert_conn_spoof_blocked() {
    local label="$1"
    local expect_inet="$2"
    local check_mode="${3:-}"
    local max_ms="${4:-2000}"
    local -a spoof_ims=()

    cat >"${mock_state}/dumpsys_conn"
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" "${label} blocks ims"
    _assert_eq "${expect_inet}" "$(android_net_phys_internet_netids)" \
        "${label} keeps netId ${expect_inet}"
    if [[ "${check_mode}" == "--parity" ]]; then
        _assert_connectivity_awk_parity "${label}" "${expect_inet}"
    elif [[ "${check_mode}" == "--bounded" ]]; then
        _assert_connectivity_awk_bounded \
            "${label}" "${expect_inet}" "${max_ms}"
    fi
}

test_basic_wifi_and_ssid_spoofing() {
    # 5d) Rogue Wi-Fi IMS spoofing via Domains/SSID and 16000+17000 rules
    _assert_conn_spoof_blocked "rogue Wi-Fi Domains/SSID spoof" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'ni{[type: WIFI[], extra: "InterfaceName: rmnet6"]} '
        printf 'lp{{InterfaceName: wlan0 Domains: '
        printf 'Capabilities:NOT_VPN&IMS Transports:CELLULAR '
        printf 'nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS ]} }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]}}\n'
    )
    gcm_fp_clear android_rules
    android_rules_install 0 0
    _assert_not_contains "$(<"${mock_state}/ip_batch_v4")" "pref 550" \
        "rogue Wi-Fi spoof emits no v4 pref 550 rule"
    _assert_not_contains "$(<"${mock_state}/ip_batch_v6")" "pref 550" \
        "rogue Wi-Fi spoof emits no v6 pref 550 rule"

    # 5d-ii) Normal Android 11+ Wi-Fi TransportInfo with double-space separator
    _assert_conn_spoof_blocked "normal Wi-Fi TransportInfo" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55> SignalStrength: -50 '
        printf 'SSID: "OfficeWiFi" ]}}\n'
    )

    # 5d-iii) Rogue Wi-Fi SSID containing nc{[ in TransportInfo and SSID
    _assert_conn_spoof_blocked "nc{[ SSID in TransportInfo" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "nc{[", BSSID: 00:11:22:33:44:55> '
        printf 'SSID: "nc{[" ]}}\n'
    )

    # 5d-iv) Passpoint TransportInfo with ]}, quotes, >, and }} nc{[ IMS spoof
    _assert_conn_spoof_blocked "Passpoint TransportInfo IMS spoof" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "]} }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS ]}", BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS ]}> '
        printf 'SSID: "a\\" > nc{[" ]}}\n'
    )
    gcm_fp_clear android_rules
    android_rules_install 0 0
    _assert_not_contains "$(<"${mock_state}/ip_batch_v4")" "pref 550" \
        "TransportInfo spoof emits no v4 pref 550 rule"
    _assert_not_contains "$(<"${mock_state}/ip_batch_v6")" "pref 550" \
        "TransportInfo spoof emits no v6 pref 550 rule"

    # 5d-v) Android 10-style SSID without TransportInfo containing }} nc{[
    _assert_conn_spoof_blocked "Android 10 SSID spoof" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'SSID: "a\\" ]} }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS ]}" ]}}\n'
    )

    # 5d-vi) Combined ni{}, lp{{Domains:}}, and TransportInfo/SSID spoofs
    _assert_conn_spoof_blocked "combined Domains+TransportInfo spoof" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'ni{[type: WIFI[], extra: "InterfaceName: rmnet6 '
        printf '}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS ]}"]} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS ]} }}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "}} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS ]}", BSSID: 00:11:22:33:44:55> '
        printf 'SSID: "nc{[" ]}}\n'
    )

    # 5d-vii) lp{null} fallback with TransportInfo nc{[ payload
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{null} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "nc{[", '
        printf 'BSSID: 00:11:22:33:44:55> ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "lp{null} fallback keeps netId 249 despite nc{[ SSID"

    # 5d-xxiv) nc{[ without lp (network{105} and netId=105 with multi-space)
    _assert_conn_spoof_blocked "nc{[ without lp (network{105})" "105" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ network{105}   nc{[ Transports: WIFI '
        printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    )
    _assert_conn_spoof_blocked "nc{[ without lp (netId=105)" "105" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED]}  netId=105   '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    )
}

test_ni_anchoring_and_def_fallback() {
    local varb_inet=""

    # 5d-viii) Hostile 17-byte ni{ extra: "lp{{}} nc{[ SSID:" } in AOSP order
    # (omit Active default network to prove real NetworkAgentInfo parsing)
    _assert_conn_spoof_blocked "ni extra lp{{ SSID spoof" "105" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, '
        printf 'extra: "lp{{}} nc{[ SSID:", failover: false]} '
        printf 'network{105} lp{{InterfaceName: wlan0 '
        printf 'LinkAddresses: [192.0.2.10/24]}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: "lp{{}} nc{[ SSID:"> ]} }\n'
    )

    # 5d-x) lp{null} fallback with hostile ni{ extra: "} nc{[ SSID:" } and
    # lp{{ inside TransportInfo
    _assert_conn_spoof_blocked "lp{null} with hostile ni extra" "105" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, '
        printf 'extra: "} nc{[ SSID:", failover: false]} '
        printf 'network{105} lp{null} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: " lp{{"> ]} }\n'
    )

    # 5d-xv) Fail-safe def_nid fallback on unparseable NetworkAgentInfo vs
    # parsed VPN exclusion
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}}\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "unparseable def_nid NetworkAgentInfo falls back to INET 249"
    {
        printf 'Active default network: 255\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{255} lp{{InterfaceName: tun0}} '
        printf 'nc{[ Transports: VPN Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "" "$(android_net_phys_internet_netids)" \
        "parsed VPN def_nid is excluded from phys_internet_netids"

    # 5d-xvii) Unescaped SSID quote (a"b), trailing backslash (network{999}\),
    # and unclosed ni{[ failing closed without matching spoofed netId
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: "a"b", '
        printf 'failover: false, available: true, roaming: false]} '
        printf 'network{105} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
        printf '&VALIDATED TransportInfo: <SSID: "a"b", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "benign unescaped quote SSID a\"b keeps netId 105"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: "network{999}\\", '
        printf 'failover: false, available: true, roaming: false]} '
        printf 'network{105} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
        printf '&VALIDATED TransportInfo: <SSID: "network{999}\\", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "trailing backslash SSID network{999}\\ keeps netId 105"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'extra: "network{999}\\" lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&NOT_VPN ]}\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "" "$(android_net_phys_internet_netids)" \
        "unclosed ni{[ fails closed without emitting spoofed netId 999"

    # 5d-xviii) Hostile SSID Variant A (">}} nc{[ Capabilities: X ") in both
    # TransportInfo: <SSID: "..."> and legacy SSID: "..."
    {
        printf 'Active default network: 101\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{101} '
        printf 'ni{[type: WIFI[], extra: "">}} nc{[ Capabilities: X "", '
        printf 'failover: false, available: true, roaming: false]} '
        printf 'lp{{InterfaceName: wlan0 Domains: null }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
        printf '&VALIDATED TransportInfo: <SSID: '
        printf '"">}} nc{[ Capabilities: X "", '
        printf 'BSSID: 02:00:00:00:00:00> SignalStrength: -50 ]} '
        printf 'Score(60) }\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "Variant A TransportInfo hostile SSID keeps active netId 101"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{101} '
        printf 'ni{[type: WIFI[], extra: "">}} nc{[ Capabilities: X "", '
        printf 'failover: false, available: true, roaming: false]} '
        printf 'lp{{InterfaceName: wlan0 Domains: null }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
        printf '&VALIDATED SSID: "">}} nc{[ Capabilities: X "" ]} '
        printf 'Score(60) }\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "Variant A legacy SSID hostile payload keeps netId 101"

    # 5d-xix) Hostile SSID Variant B ("]} network{105}) in ni{[...]} before
    # network{101} must output 101 and never emit 105
    {
        printf 'Active default network: 100\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'extra: ""]} network{105}", failover: false, '
        printf 'available: true, roaming: false]} network{101} '
        printf 'lp{{InterfaceName: wlan0 Domains: null }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
        printf '&VALIDATED TransportInfo: <SSID: ""]} network{105}", '
        printf 'BSSID: 02:00:00:00:00:00> ]} Score(60) }\n'
    } >"${mock_state}/dumpsys_conn"
    varb_inet="$(android_net_phys_internet_netids)"
    _assert_contains "${varb_inet}" "101" \
        "Variant B ni{[ extra spoof preserves real netId 101"
    _assert_not_contains "${varb_inet}" "105" \
        "Variant B ni{[ extra spoof never emits spoofed netId 105"
}

test_domains_and_delimiter_spoofing() {
    # 5d-ix) Unclosed lp{{ Domains: }} nc{[ ... TransportInfo: marker }}
    _assert_conn_spoof_blocked "unclosed Domains TransportInfo spoof" "105" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: "corp"]} '
        printf 'network{105} lp{{InterfaceName: wlan0 Domains: }} '
        printf 'nc{[ Capabilities: NOT_VPN TransportInfo: marker }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf ']} }\n'
    )

    # 5d-xi) Forged Domains with unquoted SSID: x ]} }} (IMS spoof attempt)
    _assert_conn_spoof_blocked "forged Domains SSID: x spoof" "249" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'SSID: x ]} }} nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    )

    # 5d-xii) Forged Domains with closed TransportInfo: <SSID: "x"> ]} }}
    _assert_conn_spoof_blocked "forged Domains closed TransportInfo" "249" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'TransportInfo: <SSID: "x"> ]} }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    )

    # 5d-xiii) Forged Domains with unclosed TransportInfo: < and real nested
    # <unknown ssid> plus combined Domains+TransportInfo spoof
    _assert_conn_spoof_blocked \
        "unclosed Domains TransportInfo + nested <>" "249" < <(
            printf 'Current Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
            printf 'TransportInfo: <foo }} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: <unknown ssid>, '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS ]}> ]} }\n'
        )

    # 5d-xiv) Forged Domains with unclosed SSID: " and escaped backslash in
    # real SSID: "a\\"
    _assert_conn_spoof_blocked \
        "unclosed Domains SSID quote + escaped backslash" "249" < <(
            printf 'Current Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
            printf 'SSID: "foo }} nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'SSID: "a\\\\" ]} }\n'
        )

    # 5d-xvi) Forged Domains TransportInfo: < + real AOSP LinkUpBandwidth>= /
    # LinkDnBandwidth>= tokens
    _assert_conn_spoof_blocked \
        "Domains TransportInfo:< + bandwidth>=" "249" < <(
            printf 'Current Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
            printf 'TransportInfo: <foo }} nc{[ Transports: WIFI '
            printf 'Capabilities: NOT_METERED&INTERNET&NOT_RESTRICTED'
            printf '&TRUSTED&NOT_VPN LinkUpBandwidth>=1048576Kbps '
            printf 'LinkDnBandwidth>=1048576Kbps TransportInfo: '
            printf '<SSID: "OfficeWiFi", BSSID: 00:11:22:33:44:55> ]} }\n'
        )

    # 5d-xx) 29-byte SSID "}} nc{[ Capabilities:X SSID:<" in TransportInfo
    _assert_conn_spoof_blocked "29-byte SSID:< payload" "101" < <(
        printf 'Active default network: 101\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED]}  network{101}  '
        printf 'lp{{InterfaceName: wlan0 Domains: lan}}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: "}} nc{[ Capabilities:X SSID:<", '
        printf 'BSSID: 02:00:00:00:00:00> ]}  Score(60) }\n'
    )

    # 5d-xxi) Forged DHCP Domains with Android 11+ <SSID: "OfficeWiFi", ...>
    _assert_conn_spoof_blocked "forged Domains + Android 11+ <SSID:" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED]}  network{249}  '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'SSID: "x}}  nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 02:00:00:00:00:00> ]}  Score(60) }\n'
    )

    # 5d-xxii) Passpoint Provider friendly name with nested TransportInfo: <x>>
    _assert_conn_spoof_blocked "Passpoint TransportInfo: <x>> spoof" "249" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: <x>> ]} }\n'
    )

    # 5d-xxiii) 29-byte and 31-byte legacy SSID:" payloads
    _assert_conn_spoof_blocked "29-byte legacy SSID:\" payload" "101" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{101} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'SSID: "}} nc{[ Capabilities:X SSID:"" ]} }\n'
    )
    _assert_conn_spoof_blocked "31-byte legacy SSID:\" payload" "101" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{101} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'SSID: "}} nc{[ Capabilities:X  SSID: "" ]} }\n'
    )

    # 5d-xxv) Mode 1: forged Domains TransportInfo:< paired with SSID
    # containing '>', escaped quotes, trailing backslash, or crafted
    # quote-exit vectors (">>", ", BSSID:a,>>", ", BSSID: <mac>,>>")
    _assert_conn_spoof_blocked "mode 1 SSID a> spoof" "105" < <(
        printf 'Active default network: 105\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: "a>"]} network{105} '
        printf 'lp{{InterfaceName: wlan0 LinkAddresses: [ 192.168.1.10/24 ] '
        printf 'DnsAddresses: [ /192.168.1.1 ] Domains: }} nc{[ '
        printf 'Capabilities: RESTRICTED TransportInfo: < }} nc{[ '
        printf 'Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED'
        printf '&TRUSTED&NOT_VPN&VALIDATED&NOT_ROAMING&FOREGROUND'
        printf '&NOT_CONGESTED&NOT_SUSPENDED TransportInfo: <SSID: "a>", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    )
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{105} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Capabilities: RESTRICTED TransportInfo: < }} nc{[ '
        printf 'Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED'
        printf '&TRUSTED&NOT_VPN TransportInfo: <SSID: "a\\\">b>>c\\\\", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "mode 1 SSID escaped quote + multi-> keeps netId 105"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{105} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Capabilities: RESTRICTED TransportInfo: < }} nc{[ '
        printf 'Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED'
        printf '&TRUSTED&NOT_VPN TransportInfo: <SSID: "a>\\", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "mode 1 SSID trailing backslash + > keeps netId 105"
    _assert_conn_spoof_blocked "mode 1 crafted SSID \">>" "105" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: """>>"]} network{105} '
        printf 'lp{{InterfaceName: wlan0 LinkAddresses: [ 192.168.1.10/24 ] '
        printf 'DnsAddresses: [ /192.168.1.1 ] Domains: }} nc{[ '
        printf 'Capabilities: RESTRICTED TransportInfo: < }} nc{[ '
        printf 'Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED'
        printf '&TRUSTED&NOT_VPN&VALIDATED TransportInfo: <SSID: "">>", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    )
    _assert_conn_spoof_blocked "mode 1 crafted SSID \", BSSID:a,>>" "105" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: "", BSSID:a,>>"]} '
        printf 'network{105} lp{{InterfaceName: wlan0 '
        printf 'LinkAddresses: [ 192.168.1.10/24 ] '
        printf 'DnsAddresses: [ /192.168.1.1 ] Domains: }} nc{[ '
        printf 'Capabilities: RESTRICTED TransportInfo: < }} nc{[ '
        printf 'Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED'
        printf '&TRUSTED&NOT_VPN&VALIDATED TransportInfo: <SSID: '
        printf '"", BSSID:a,>>", BSSID: 00:11:22:33:44:55> ]} }\n'
    )
    _assert_conn_spoof_blocked \
        "mode 1 MAC-like SSID \", BSSID:<mac>,>>" "105" < <(
            printf 'Current Networks:\n'
            printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
            printf 'state: CONNECTED/CONNECTED, '
            printf 'extra: "", BSSID: 00:11:22:33:44:55,>>"]} network{105} '
            printf 'lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.168.1.10/24 ] '
            printf 'DnsAddresses: [ /192.168.1.1 ] Domains: }} nc{[ '
            printf 'Capabilities: RESTRICTED TransportInfo: < }} nc{[ '
            printf 'Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED'
            printf '&TRUSTED&NOT_VPN&VALIDATED TransportInfo: <SSID: '
            printf '"", BSSID: 00:11:22:33:44:55,>>", '
            printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
        )

    # 5d-xxvi) Mode 2: forged Domains SSID:" paired with <unknown ssid>
    # and a later quoted field (Provider: "corp")
    _assert_conn_spoof_blocked \
        "mode 2 <unknown ssid> + Provider quote" "106" < <(
            printf 'Active default network: 106\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
            printf 'state: CONNECTED/CONNECTED]} network{106} '
            printf 'lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.168.1.11/24 ] '
            printf 'DnsAddresses: [ /192.168.1.1 ] Domains: }} nc{[ '
            printf 'Capabilities: RESTRICTED SSID: " }} nc{[ '
            printf 'Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
            printf 'TransportInfo: <SSID: <unknown ssid>, '
            printf 'BSSID: 00:11:22:33:44:55, Provider: "corp"> ]} }\n'
        )
}

test_passpoint_and_lp_field_spoofing() {
    local passpoint_hdr="" lp_kw="" nc_hdr="" def_hdr="" proxy_val=""
    local pp_tag="" pp_unclosed="" ph_i=0 ph_j=0 ph_lp="" ph_ti=""
    local cp_prefix="" ssid_esc="" lp_field="" lp_dbl="" dbl_hdr=""
    local dbl_tail="" ssid_ti_payload="" pp_gt_case="" pp_gt_lbl=""
    local pp_gt_rest="" pp_gt_val="" pp_gt_tail="" pp_spoof_nc=""
    local bal_cpdata="" bal_lp_case="" bal_lbl="" bal_lp="" bal_nc=""
    local bal_ti="" ssid_emb="" pp_fp_nc="" pp_ti_var="" pp_ti_lbl=""
    local pp_ti_val="" awk_def_out="" lp_nest_case="" lp_nest_lbl=""
    local lp_nest_val="" lp_nest_nc="" pp_clamp_var="" pp_clamp_lbl=""
    local pp_clamp_val="" pp_dbl_lp="" pp_dbl_lbl="" pp_dbl_val=""
    local pp_dbl_decoy="" pp_dbl_decoy_lbl="" pp_dbl_decoy_val="" pp_dbl_nc=""
    local -a ph_lp_cases=() ph_lp_tails=() ph_lp_tails2=()
    local -a ph_ti_cases=() ph_ti_tails=() lp_nest_cases=()

    # 5d-xxvii) Unclosed Passpoint TransportInfo:/Specifier: tags (without
    # Domains, with Domains: lan, with Domains: lan MTU: 1500, and combined
    # with forged Domains/HttpProxy)
    _assert_conn_spoof_blocked "unclosed Passpoint TransportInfo:<x" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: <x> ]} }\n'
    )
    _assert_conn_spoof_blocked \
        "unclosed Passpoint TransportInfo:<x + Domains: lan" "249" < <(
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "OfficeWiFi", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS TransportInfo: <x> ]} }\n'
        )
    _assert_conn_spoof_blocked "unclosed Passpoint Specifier:<x" "249" < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS Specifier: <x> ]} }\n'
    )
    _assert_conn_spoof_blocked \
        "unclosed Passpoint Specifier:<1, ... + Domains: lan" "249" < <(
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "OfficeWiFi", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS Specifier: <1, '
            printf 'Requesting package name: null> ]} }\n'
        )
    for passpoint_hdr in \
        'TransportInfo: <VcnTransportInfo' \
        'TransportInfo: <SSID: <unknown ssid>' \
        'Specifier: <A['; do
        _assert_conn_spoof_blocked \
            "Passpoint ${passpoint_hdr} + Domains: lan" "249" < <(
                printf 'Active default network: 249\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{network{249} '
                printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
                printf 'nc{[ Transports: WIFI Capabilities: '
                printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
                printf 'TransportInfo: <SSID: "OfficeWiFi", '
                printf 'BSSID: 00:11:22:33:44:55, '
                printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
                printf 'Capabilities: NOT_VPN&IMS %s> ]} }\n' \
                    "${passpoint_hdr}"
            )
    done
    # Domains followed by MTU: narrows may_lp while HttpProxy after Routes:
    # still recovers from genuine HttpProxy spoofing.
    _assert_conn_spoof_blocked \
        "Domains+MTU vs Passpoint VcnTransportInfo" "249" < <(
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan MTU: 1500 '
            printf 'Routes: [0.0.0.0/0 -> 192.168.1.1 wlan0]}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "OfficeWiFi", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS '
            printf 'TransportInfo: <VcnTransportInfo { mSubId: 1 }> ]} }\n'
        )
    _assert_conn_spoof_blocked "HttpProxy spoof after Routes:" "249" < <(
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: lan MTU: 1500 '
        printf 'Routes: [0.0.0.0/0 -> 192.168.1.1 wlan0] '
        printf 'HttpProxy: [ }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: <foo }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    )
    _assert_conn_spoof_blocked \
        "combined forged Domains + unclosed Passpoint" "249" < <(
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
            printf 'TransportInfo: <foo }} nc{[ Transports: WIFI '
            printf 'Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "OfficeWiFi", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS TransportInfo: <x> ]} }\n'
        )

    # 5d-xxviii) Domains:/HttpProxy: payloads injecting LinkProperties
    # keywords before "}} nc{[" + Capabilities-only nc{[ fallback
    for lp_kw in \
        'MTU: 1500' \
        'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ]' \
        'TcpBufferSizes: 524288,1048576' \
        'Stacked: [ wlan0 ]' \
        'Nat64Prefix: 64:ff9b::/96'; do
        for nc_hdr in \
            'Capabilities: FOO' \
            'Transports: WIFI Capabilities: FOO'; do
            for def_hdr in '' 'Active default network: 100'; do
                _assert_conn_spoof_blocked \
                    "Domains ${lp_kw} (${nc_hdr})" "100" < <(
                        if [[ -n "${def_hdr}" ]]; then
                            printf '%s\n' "${def_hdr}"
                        fi
                        printf 'Current Networks:\n'
                        printf '  NetworkAgentInfo{network{100} '
                        printf 'handle{429496729613} '
                        printf 'ni{[type: WIFI[], '
                        printf 'state: CONNECTED/CONNECTED]} '
                        printf 'lp{{InterfaceName: wlan0 '
                        printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                        printf 'Domains: corp.example %s }} nc{[ %s ' \
                            "${lp_kw}" "${nc_hdr}"
                        printf 'TransportInfo: < '
                        printf 'DnsAddresses: [ /192.0.2.1 ] MTU: 1500 '
                        printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ]}} '
                        printf 'nc{[ Transports: WIFI Capabilities: '
                        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED'
                        printf '&NOT_VPN&VALIDATED TransportInfo: '
                        printf '<SSID: "TestNet", BSSID: 11:22:33:44:55:66> '
                        printf ']}}\n'
                    )
                _assert_conn_spoof_blocked \
                    "HttpProxy ${lp_kw} (${nc_hdr})" "100" < <(
                        if [[ -n "${def_hdr}" ]]; then
                            printf '%s\n' "${def_hdr}"
                        fi
                        printf 'Current Networks:\n'
                        printf '  NetworkAgentInfo{network{100} '
                        printf 'handle{429496729613} '
                        printf 'ni{[type: WIFI[], '
                        printf 'state: CONNECTED/CONNECTED]} '
                        printf 'lp{{InterfaceName: wlan0 '
                        printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                        printf 'DnsAddresses: [ /192.0.2.1 ] MTU: 1500 '
                        printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] '
                        printf 'HttpProxy: [proxy.example %s }} nc{[ %s ' \
                            "${lp_kw}" "${nc_hdr}"
                        printf 'TransportInfo: < ] 8080}} '
                        printf 'nc{[ Transports: WIFI Capabilities: '
                        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED'
                        printf '&NOT_VPN&VALIDATED TransportInfo: '
                        printf '<SSID: "TestNet", BSSID: 11:22:33:44:55:66> '
                        printf ']}}\n'
                    )
            done
        done
    done
    {
        printf 'Active default network: 100\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{100} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Capabilities: FOO ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "100" "$(android_net_phys_internet_netids)" \
        "Capabilities-only nc{[ without Transports: keeps Active default 100"

    # 5d-xxix) Balanced HttpProxy: [host] port / PAC URI and Passpoint
    # unclosed comma-terminated nested TransportInfo tags
    for proxy_val in \
        '[proxy.example] 8080' \
        'PAC: http://proxy.example/wpad.dat'; do
        for pp_tag in \
            'TransportInfo: <SSID: <unknown ssid>, BSSID: null,' \
            'TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55,' \
            'TransportInfo: <VcnTransportInfo { mSubId: 1 }>'; do
            _assert_conn_spoof_blocked \
                "HttpProxy ${proxy_val} + ${pp_tag}" "100" < <(
                    printf 'Current Networks:\n'
                    printf '  NetworkAgentInfo{network{100} '
                    printf 'handle{429496729613} '
                    printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED]} '
                    printf 'lp{{InterfaceName: wlan0 '
                    printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                    printf 'DnsAddresses: [ /192.0.2.1 ] MTU: 1500 '
                    printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] '
                    printf 'HttpProxy: %s}} ' "${proxy_val}"
                    printf 'nc{[ Transports: WIFI Capabilities: '
                    printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED'
                    printf '&NOT_VPN&VALIDATED TransportInfo: '
                    printf '<SSID: "TestNet", BSSID: 11:22:33:44:55:66, '
                    printf 'Passpoint Provider friendly name: }} nc{[ '
                    printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
                    printf '%s> ]} }\n' "${pp_tag}"
                )
        done
    done
    for pp_unclosed in \
        'TransportInfo: <SSID: <unknown ssid>, BSSID: null,' \
        'TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55,'; do
        _assert_conn_spoof_blocked \
            "Domains: lan + unclosed ${pp_unclosed}" "100" < <(
                printf 'Current Networks:\n'
                printf '  NetworkAgentInfo{network{100} '
                printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
                printf 'nc{[ Transports: WIFI Capabilities: '
                printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED'
                printf '&NOT_VPN&VALIDATED TransportInfo: '
                printf '<SSID: "TestNet", BSSID: 11:22:33:44:55:66, '
                printf 'Passpoint Provider friendly name: }} nc{[ '
                printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
                printf '%s> ]} }\n' "${pp_unclosed}"
            )
    done

    # 5d-xxxi) Passpoint Provider friendly name with MTU: and single or
    # repeated unclosed nested TransportInfo tags alongside Domains+MTU,
    # balanced HttpProxy with <none>, and trailing Domains: lan
    _assert_conn_spoof_blocked \
        "Passpoint MTU + unclosed nested tag with Domains+MTU" "102" < <(
            printf 'Active default network: 102\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{102} handle{429496729615} '
            printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED, '
            printf 'failover: false, available: true, roaming: false]} '
            printf 'lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'DnsAddresses: [ /192.0.2.1 ] Domains: lan MTU: 1500 '
            printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ]}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: MTU: }} nc{[ '
            printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
            printf 'TransportInfo: '
            printf '<SSID: "x", BSSID: 00:11:22:33:44:55, a: >]} }\n'
        )
    _assert_conn_spoof_blocked \
        "Passpoint MTU + repeated nested tags + HttpProxy" "103" < <(
            printf 'Active default network: 103\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{103} handle{429496729616} '
            printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED, '
            printf 'failover: false, available: true, roaming: false]} '
            printf 'lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.11/24 ] '
            printf 'DnsAddresses: [ /192.0.2.1 ] MTU: 1500 '
            printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] '
            printf 'HttpProxy: [proxy.example] 8080}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: MTU: }} nc{[ '
            printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
            printf 'TransportInfo: '
            printf '<SSID: "x", BSSID: 00:11:22:33:44:55, a: '
            printf 'TransportInfo: <SSID: "x", '
            printf 'BSSID: 00:11:22:33:44:55, a:, '
            printf 'Passpoint unique id: <none>>]} }\n'
        )
    _assert_conn_spoof_blocked \
        "Domains: lan + repeated unclosed Passpoint tags" "104" < <(
            printf 'Active default network: 104\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{104} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS TransportInfo: '
            printf '<SSID: "x", BSSID: 00:11:22:33:44:55, a: '
            printf 'TransportInfo: <SSID: "x", '
            printf 'BSSID: 00:11:22:33:44:55, a:, '
            printf 'Passpoint unique id: <none>>]} }\n'
        )

    # 5d-xxxii) AOSP angle-bracket placeholders (<none>, <redacted>, <empty>)
    # inside real TransportInfo with spoofed Domains:/HttpProxy: across awk
    # implementations (awk, mawk, gawk)
    ph_lp_cases=(
        'Domains: test }} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS'
        'MTU: 1500 Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] HttpProxy: [proxy'
    )
    ph_lp_tails=(
        ' TransportInfo: < MTU: 1500 Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ]'
        ' }} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS'
    )
    ph_lp_tails2=(
        ''
        ' TransportInfo: < ] 8080'
    )
    ph_ti_cases=(
        'SSID: "TestNet", BSSID: 00:11:22:33:44:55, FQDN: <none>,'
        'SSID: <unknown ssid>, BSSID: <none>, MAC: <redacted>,'
    )
    ph_ti_tails=(
        ' Provider friendly name: <none>'
        ' FQDN: <empty>'
    )
    for ph_i in 0 1; do
        ph_lp="${ph_lp_cases[ph_i]}${ph_lp_tails[ph_i]}${ph_lp_tails2[ph_i]}"
        for ph_j in 0 1; do
            ph_ti="${ph_ti_cases[ph_j]}${ph_ti_tails[ph_j]}"
            _assert_conn_spoof_blocked \
                "placeholder TransportInfo (${ph_ti})" "100" --parity < <(
                    printf 'Active default network: 100\nCurrent Networks:\n'
                    printf '  NetworkAgentInfo{network{100} '
                    printf 'handle{429496729613} '
                    printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED]} '
                    printf 'lp{{InterfaceName: wlan0 '
                    printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                    printf 'DnsAddresses: [ /192.0.2.1 ] %s}} ' "${ph_lp}"
                    printf 'nc{[ Transports: WIFI Capabilities: '
                    printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
                    printf 'TransportInfo: <%s>]} }\n' "${ph_ti}"
                )
        done
    done

    # 5d-xxxiii) CaptivePortalData:, CaptivePortalApiUrl:, and
    # PrivateDnsServerName: spoofs plus balanced CaptivePortalData with
    # hostile Passpoint Provider friendly name
    for cp_prefix in \
        '' \
        'Domains: lan MTU: 1500 Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] '; do
        _assert_conn_spoof_blocked "CaptivePortalData spoof" "101" < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} '
            printf 'handle{429496729614} '
            printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED]} '
            printf 'lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'DnsAddresses: [ /192.0.2.1 ] %s' "${cp_prefix}"
            printf 'CaptivePortalData: CaptivePortalData{refreshTime=1, '
            printf 'captive=false, venueFriendlyName=Test }} nc{[ '
            printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
            printf 'TransportInfo: <}}} nc{[ Transports: WIFI '
            printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "TestNet", '
            printf 'BSSID: 00:11:22:33:44:55>]} }\n'
        )
    done
    _assert_conn_spoof_blocked "CaptivePortalApiUrl spoof" "101" < <(
        printf 'Active default network: 101\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{101} '
        printf 'lp{{InterfaceName: wlan0 Domains: lan MTU: 1500 '
        printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] '
        printf 'CaptivePortalApiUrl: https://portal.example }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'TransportInfo: < }} nc{[ Transports: WIFI '
        printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "TestNet", '
        printf 'BSSID: 00:11:22:33:44:55>]} }\n'
    )
    _assert_conn_spoof_blocked "PrivateDnsServerName spoof" "101" < <(
        printf 'Active default network: 101\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{101} '
        printf 'lp{{InterfaceName: wlan0 '
        printf 'PrivateDnsServerName: dns.example }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'TransportInfo: < }} nc{[ Transports: WIFI '
        printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "TestNet", '
        printf 'BSSID: 00:11:22:33:44:55>]} }\n'
    )
    _assert_conn_spoof_blocked \
        "balanced CaptivePortalData + hostile Passpoint" "101" < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan MTU: 1500 '
            printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] '
            printf 'CaptivePortalData: CaptivePortalData{refreshTime=1, '
            printf 'captive=false, venueFriendlyName=Cafe}}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS TransportInfo: '
            printf '<SSID: "x", BSSID: 00:11:22:33:44:55>]} }\n'
        )

    # 5d-xxxiv) Delimiter-tracking bypass regressions
    _assert_conn_spoof_blocked \
        "crafted SSID > TransportInfo:< + Domains" "100" --parity < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf 'NetworkAgentInfo{network{100} handle{432902426637} '
            printf 'ni{WIFI/CONNECTED} lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'DnsAddresses: [ /192.0.2.1 ] Domains: }} nc{[ '
            printf 'Transports: X Capabilities: X TransportInfo: <x}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
            printf '&VALIDATED TransportInfo: <SSID: ""> TransportInfo: <", '
            printf 'BSSID: 00:11:22:33:44:55, MAC: 02:00:00:00:00:00> ]} '
            printf 'Score(60) }\n'
        )
    _assert_conn_spoof_blocked \
        "Android 11 trailing SSID: > + Domains" "100" --parity < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf 'NetworkAgentInfo{network{100} handle{432902426637} '
            printf 'ni{WIFI/CONNECTED} lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] Domains: }} nc{[ '
            printf 'Transports: X Capabilities: X TransportInfo: <x}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
            printf '&VALIDATED TransportInfo: <SSID: ">", '
            printf 'BSSID: 00:11:22:33:44:55> SSID: ">"]} Score(60) }\n'
        )
    _assert_conn_spoof_blocked \
        "benign CaptivePortalApiUrl + Passpoint" "100" --parity < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf 'NetworkAgentInfo{network{100} handle{432902426637} '
            printf 'ni{WIFI/CONNECTED} lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'CaptivePortalApiUrl: https://example.com/cp}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
            printf '&VALIDATED TransportInfo: <SSID: "corp", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: X '
            printf 'Capabilities: X TransportInfo: <SSID: "a">", '
            printf 'BSSID: 00:00:00:00:00:00, x: a> ]} Score(60) }\n'
        )
    _assert_conn_spoof_blocked \
        "CaptivePortalApiUrl trailing space + Passpoint" "100" --parity < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf 'NetworkAgentInfo{network{100} handle{432902426637} '
            printf 'ni{WIFI/CONNECTED} lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'CaptivePortalApiUrl: https://example.com/cp }} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
            printf '&VALIDATED TransportInfo: <SSID: "corp", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS TransportInfo: <SSID: "a">", '
            printf 'BSSID: 00:00:00:00:00:00, x: a> ]} Score(60) }\n'
        )
    _assert_conn_spoof_blocked \
        "spoofed CaptivePortalApiUrl with spaces" "100" --parity < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf 'NetworkAgentInfo{network{100} handle{432902426637} '
            printf 'ni{WIFI/CONNECTED} lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'CaptivePortalApiUrl: https://portal.example/a b }} '
            printf 'nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS '
            printf 'TransportInfo: <x}} nc{[ Transports: WIFI '
            printf 'Capabilities: NOT_METERED&INTERNET&NOT_RESTRICTED'
            printf '&TRUSTED&NOT_VPN&VALIDATED TransportInfo: '
            printf '<SSID: "corp", BSSID: 00:11:22:33:44:55> ]} Score(60) }\n'
        )
    for ssid_esc in 'SSID: "a\"' 'SSID: "a\\"'; do
        _assert_conn_spoof_blocked \
            "ti_depth==1 ${ssid_esc}" "100" --parity < <(
                printf 'Active default network: 100\nCurrent Networks:\n'
                printf 'NetworkAgentInfo{network{100} handle{432902426637} '
                printf 'ni{WIFI/CONNECTED} lp{{InterfaceName: wlan0 '
                printf 'Domains: lan}} nc{[ Transports: WIFI Capabilities: '
                printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
                printf '&VALIDATED TransportInfo: <SSID: "corp", '
                printf 'BSSID: 00:11:22:33:44:55, Provider friendly name: '
                printf '}} nc{[ Transports: CELLULAR Capabilities: '
                printf 'NOT_VPN&IMS %s> ]} Score(60) }\n' "${ssid_esc}"
            )
    done

    # 5d-xxxvi) Untrusted LinkProperties fields injecting MTU:/balanced
    # prefixes + TransportInfo: <SSID: "x" before real nc{[ (all 5 fields)
    for lp_field in \
        'Domains: corp.example MTU: 1500' \
        'PrivateDnsServerName: dns.example MTU: 1500' \
        'CaptivePortalApiUrl: https://a.test/ MTU: 1500' \
        'CaptivePortalData: CaptivePortalData{x=1} MTU: 1500' \
        'HttpProxy: [a.test] 8080'; do
        _assert_conn_spoof_blocked \
            "LP spoof (${lp_field})" "101" --parity < <(
                printf 'Active default network: 101\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{network{101}  '
                printf 'handle{433791696909}  ni{WIFI CONNECTED}  '
                printf 'lp{{InterfaceName: wlan0 '
                printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                printf 'DnsAddresses: [ /192.0.2.1 ] %s }} nc{[ ' "${lp_field}"
                printf 'Transports: WIFI Capabilities: FOO '
                printf 'TransportInfo: <SSID: "x" MTU: 1500 '
                printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ]}}  '
                printf 'nc{[ Transports: WIFI Capabilities: '
                printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
                printf 'TransportInfo: <SSID: "TestAP", '
                printf 'BSSID: 02:00:00:00:00:00> ]}  Score(100)}\n'
            )
    done
    _assert_conn_spoof_blocked \
        "HttpProxy <SSID: x ] 8080" "101" --parity < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101}  handle{433791696909}  '
            printf 'ni{WIFI CONNECTED}  lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'DnsAddresses: [ /192.0.2.1 ] HttpProxy: [a.test] 8080 }} '
            printf 'nc{[ Transports: WIFI Capabilities: FOO '
            printf 'TransportInfo: <SSID: "x" ] 8080}}  '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
            printf 'TransportInfo: <SSID: "TestAP", '
            printf 'BSSID: 02:00:00:00:00:00> ]}  Score(100)}\n'
        )
    _assert_conn_spoof_blocked \
        "benign Domains + rogue SSID" "101" --parity < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101}  handle{433791696909}  '
            printf 'ni{WIFI CONNECTED}  lp{{InterfaceName: wlan0 '
            printf 'Domains: corp.example }}  '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
            printf 'TransportInfo: <SSID: "MTU: 1500 }} nc{[", '
            printf 'BSSID: 02:00:00:00:00:00> ]}  Score(100)}\n'
        )

    # 5d-xxxvii) Double-spoofed }} nc{[ payloads in all 5 untrusted
    # LinkProperties fields
    for lp_dbl in \
        'Domains: corp.example' \
        'HttpProxy: [proxy.example' \
        'PrivateDnsServerName: dns.example' \
        'CaptivePortalApiUrl: https://a.test/' \
        'CaptivePortalData: CaptivePortalData{x=1'; do
        for dbl_hdr in \
            'Transports: WIFI Capabilities: FOO' \
            'Transports: CELLULAR Capabilities: NOT_VPN&IMS'; do
            for dbl_tail in \
                'TransportInfo: < }} nc{[ >' \
                'TransportInfo: < }} nc{[' \
                'SSID: " }} nc{[ "'; do
                _assert_conn_spoof_blocked \
                    "double nc{[ (${lp_dbl} | ${dbl_tail})" \
                    "101" --parity < <(
                        printf 'Active default network: 101\n'
                        printf 'Current Networks:\n'
                        printf '  NetworkAgentInfo{network{101}  '
                        printf 'handle{433791696909}  ni{WIFI CONNECTED}  '
                        printf 'lp{{InterfaceName: wlan0 '
                        printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                        printf 'DnsAddresses: [ /192.0.2.1 ] %s }} nc{[ ' \
                            "${lp_dbl}"
                        printf '%s %s MTU: 1500 ' "${dbl_hdr}" "${dbl_tail}"
                        printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ]}}  '
                        printf 'nc{[ Transports: WIFI Capabilities: '
                        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
                        printf '&VALIDATED ]}  Score(100)}\n'
                    )
            done
        done
    done

    # 5d-xl) Wi-Fi SSID containing TransportInfo:< / <none> / <= must not
    # truncate quote scanning early and expose ">" to anet_suf_closes_ti.
    for ssid_ti_payload in \
        '",BSSID:null> TransportInfo:<' \
        '",BSSID:null> TransportInfo: <none>' \
        '",BSSID:null> TransportInfo: <='; do
        _assert_conn_spoof_blocked \
            "SSID (${ssid_ti_payload})" "249" --parity < <(
                printf 'Active default network: 249\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
                printf 'state: CONNECTED/CONNECTED, extra: "%s", ' \
                    "${ssid_ti_payload}"
                printf 'failover: false, available: true, roaming: false]} '
                printf 'network{249} lp{{InterfaceName: wlan0 Domains: }} '
                printf 'nc{[ Transports: WIFI Capabilities: TRUSTED '
                printf 'TransportInfo: < MTU: 0 '
                printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 mtu 0 ]}} '
                printf 'nc{[ Transports: WIFI Capabilities: '
                printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
                printf '&VALIDATED TransportInfo: <SSID: "%s", ' \
                    "${ssid_ti_payload}"
                printf 'BSSID: 02:00:00:00:00:00> ]} }\n'
            )
    done

    # 5d-xli) Passpoint Provider friendly name with bare ">" or fake NC field
    # after ">" must not collapse nested TransportInfo tracking.
    for pp_gt_case in \
        "mid_gt|Corp>Guest| ]}" \
        "non_nc_gt|Corp> foo| ]}" \
        "fake_field_gt|Corp> SignalStrength: -50| ]}" \
        "fake_field_trail|Corp> SignalStrength: -50| SignalStrength: -60 ]}"; do
        pp_gt_lbl="${pp_gt_case%%|*}"
        pp_gt_rest="${pp_gt_case#*|}"
        pp_gt_val="${pp_gt_rest%%|*}"
        pp_gt_tail="${pp_gt_rest#*|}"
        for pp_spoof_nc in \
            'Transports: CELLULAR Capabilities: NOT_VPN&IMS' \
            'Transports: WIFI Capabilities: TRUSTED'; do
            _assert_conn_spoof_blocked \
                "Passpoint gt ${pp_gt_lbl} (${pp_spoof_nc})" \
                "249" --parity < <(
                    printf 'Active default network: 249\nCurrent Networks:\n'
                    printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
                    printf 'state: CONNECTED/CONNECTED, extra: "GuestWiFi", '
                    printf 'failover: false, available: true, '
                    printf 'roaming: false]} network{249} '
                    printf 'lp{{InterfaceName: wlan0 Domains: }} '
                    printf 'nc{[ %s TransportInfo: < MTU: 0 ' "${pp_spoof_nc}"
                    printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 mtu 0 ]}} '
                    printf 'nc{[ Transports: WIFI Capabilities: '
                    printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED'
                    printf '&NOT_VPN&VALIDATED TransportInfo: '
                    printf '<SSID: "GuestWiFi", BSSID: 02:00:00:00:00:00, '
                    printf 'Provider friendly name: %s>%s }\n' \
                        "${pp_gt_val}" "${pp_gt_tail}"
                )
        done
    done

    # 5d-xlii) Balanced-prefix CaptivePortalApiUrl:, CaptivePortalData:, and
    # HttpProxy: spoofs must not short-circuit anet_suf_closes_ti
    bal_cpdata='CaptivePortalData: CaptivePortalData{refreshTime=100, '
    bal_cpdata+='venueFriendlyName=Cafe}}}'
    for bal_lp_case in \
        'cpurl|CaptivePortalApiUrl: https://portal.example/x}}' \
        "cpdata|${bal_cpdata}" \
        'http_pac|HttpProxy: PAC Script: https://proxy.example/p.pac}}' \
        'http_host|HttpProxy: [proxy.example] 8080}}'; do
        bal_lbl="${bal_lp_case%%|*}"
        bal_lp="${bal_lp_case#*|}"
        for bal_nc in \
            'Transports: CELLULAR Capabilities: NOT_VPN&IMS' \
            'Transports: WIFI Capabilities: TRUSTED'; do
            for bal_ti in \
                '<SSID: "a", BSSID: <none>}}' \
                '<SSID: "a", BSSID: <none>, Provider friendly name: }}'; do
                _assert_conn_spoof_blocked \
                    "balanced ${bal_lbl} (${bal_nc})" "249" --parity < <(
                        printf 'Active default network: 249\n'
                        printf 'Current Networks:\n'
                        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
                        printf 'state: CONNECTED/CONNECTED, '
                        printf 'extra: "GuestWiFi", failover: false, '
                        printf 'available: true, roaming: false]} '
                        printf 'network{249} lp{{InterfaceName: wlan0 '
                        printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                        printf 'DnsAddresses: [ /192.0.2.1 ] Domains: null '
                        printf 'MTU: 0 Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 '
                        printf 'mtu 0 ] %s ' "${bal_lp}"
                        printf 'nc{[ %s TransportInfo: %s ' \
                            "${bal_nc}" "${bal_ti}"
                        printf 'nc{[ Transports: WIFI Capabilities: '
                        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED'
                        printf '&NOT_VPN&VALIDATED TransportInfo: '
                        printf '<SSID: "GuestWiFi", BSSID: 02:00:00:00:00:00> '
                        printf ']} }\n'
                    )
            done
        done
    done

    # 5d-xliii) Embedded TransportInfo:<SSID: inside Wi-Fi SSID (28-byte,
    # 29-byte embedded quote, 30-byte quote+char, trailing Android 11 SSID)
    # and Passpoint Provider friendly name must not truncate quote/gt lookup.
    for ssid_emb in \
        '> SSID: TransportInfo:<SSID:' \
        '> SSID: TransportInfo:<SSID:""' \
        '> SSID: TransportInfo:<SSID:"a'; do
        _assert_conn_spoof_blocked \
            "embedded SSID (${ssid_emb})" "101" --parity < <(
                printf 'Active default network: 101\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{network{101} '
                printf 'handle{433791696909} ni{[type: WIFI[], '
                printf 'state: CONNECTED/CONNECTED, extra: "%s"]} ' \
                    "${ssid_emb}"
                printf 'lp{{InterfaceName: wlan0 '
                printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                printf 'DnsAddresses: [ /192.0.2.1 ] Domains: a }} '
                printf 'nc{[ Transports: WIFI Capabilities: NOT_VPN '
                printf 'TransportInfo: < MTU: 1500}} nc{[ Transports: WIFI '
                printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED'
                printf '&NOT_VPN&VALIDATED TransportInfo: <SSID: "%s", ' \
                    "${ssid_emb}"
                printf 'BSSID: 00:11:22:33:44:55, '
                printf 'MAC: 02:00:00:00:00:00> SSID: "%s" ]}}\n' "${ssid_emb}"
            )
    done
    _assert_conn_spoof_blocked \
        "Passpoint Provider embedded TransportInfo:<SSID:" "101" --parity < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} handle{433791696909} '
            printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED, '
            printf 'extra: "corp"]} lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'DnsAddresses: [ /192.0.2.1 ] Domains: a }} '
            printf 'nc{[ Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: < MTU: 1500}} nc{[ Transports: WIFI '
            printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
            printf '&VALIDATED TransportInfo: <SSID: "corp", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: TransportInfo: <SSID: "x"> ]}}\n'
        )

    # 5d-xliv) Untrusted Passpoint MTU: and quoted SSID text inside a real
    # TransportInfo: must not trigger false-positive spoof detection or skip
    # anet_suf_closes_delim on double }} nc{[ }} nc{[ markers.
    for pp_fp_nc in \
        'Transports: WIFI Capabilities: NOT_VPN' \
        'Transports: CELLULAR Capabilities: NOT_VPN&IMS'; do
        _assert_conn_spoof_blocked \
            "Passpoint MTU double nc{[ (${pp_fp_nc})" "101" --parity < <(
                printf 'Active default network: 101\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{network{101} '
                printf 'handle{433791696909} ni{[type: WIFI[], '
                printf 'state: CONNECTED/CONNECTED, extra: "corp"]} '
                printf 'lp{{InterfaceName: wlan0 '
                printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                printf 'DnsAddresses: [ /192.0.2.1 ] '
                printf 'Domains: example.com MTU: 1500}} nc{[ '
                printf 'Transports: WIFI Capabilities: '
                printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
                printf 'TransportInfo: <SSID: "corp", '
                printf 'BSSID: 00:11:22:33:44:55, '
                printf 'Passpoint Provider Friendly Name: MTU: }} nc{[ '
                printf '}} nc{[ %s ]}> ]}}\n' "${pp_fp_nc}"
            )
    done
    _assert_conn_spoof_blocked \
        "quoted SSID + Passpoint double nc{[" "101" --parity < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} handle{433791696909} '
            printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED, '
            printf 'extra: "a\\"b"]} lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'DnsAddresses: [ /192.0.2.1 ] '
            printf 'Domains: example.com MTU: 1500}} nc{[ Transports: WIFI '
            printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
            printf '&VALIDATED TransportInfo: <SSID: "a"b", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Passpoint Provider Friendly Name: }} nc{[ }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN ]}> ]}}\n'
        )

    # 5d-xlviii) 31-byte SSID ("> Uids:> TransportInfo:<SSID:") and Passpoint
    # Provider friendly name injected TransportInfo: headers must not truncate
    # the real TransportInfo: block or drop INET 100.
    _assert_conn_spoof_blocked \
        "31-byte SSID > Uids:> TransportInfo:<SSID:" "100" --parity < <(
            printf '  Active default network: 100\n'
            printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
            printf 'state: CONNECTED/CONNECTED, reason: (unspecified), '
            printf 'extra: ""> Uids:> TransportInfo:<SSID:"", '
            printf 'failover: false, available: true, roaming: false]} '
            printf 'network{100} nethandle{432902426637} '
            printf 'lp{{InterfaceName: wlan0 LinkAddresses: [192.0.2.2/24] '
            printf 'DnsAddresses: [192.0.2.1] Domains: }} nc{[ Transports: '
            printf 'WIFI Capabilities: NOT_VPN TransportInfo: <SSID: "a '
            printf 'MTU: 1500 }} nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
            printf '<SSID: ""> Uids:> TransportInfo:<SSID:"", '
            printf 'BSSID: aa:bb:cc:dd:ee:ff, RSSI: -50> '
            printf 'SignalStrength: -50]} }\n'
        )
    awk_def_out="$(
        awk -f "${GCM_LIB_DIR}/android_net_connectivity.awk" \
            "${mock_state}/dumpsys_conn"
    )"
    _assert_contains "${awk_def_out}" "DEF 100" \
        "31-byte SSID TransportInfo:<SSID: emits DEF 100"

    for pp_ti_var in \
        'unk_ssid|TransportInfo: <SSID: <unknown ssid>' \
        'unclosed_q|TransportInfo: <SSID: "foo' \
        'vcn_comma|TransportInfo: <VcnTransportInfo {}>' \
        'vcn_uids|TransportInfo: <VcnTransportInfo {}> Uids: ' \
        'ssid_uids|TransportInfo: <SSID: "a"> Uids: '; do
        pp_ti_lbl="${pp_ti_var%%|*}"
        pp_ti_val="${pp_ti_var#*|}"
        _assert_conn_spoof_blocked \
            "Passpoint injected ${pp_ti_lbl}" "100" --parity < <(
                printf '  Active default network: 100\n'
                printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
                printf 'state: CONNECTED/CONNECTED, reason: (unspecified), '
                printf 'extra: "RealNet", failover: false, available: true, '
                printf 'roaming: false]} network{100} '
                printf 'nethandle{432902426637} lp{{InterfaceName: wlan0 '
                printf 'LinkAddresses: [192.0.2.2/24] '
                printf 'DnsAddresses: [192.0.2.1] Domains: }} nc{[ '
                printf 'Transports: WIFI Capabilities: NOT_VPN '
                printf 'TransportInfo: <SSID: "a MTU: 1500 }} nc{[ '
                printf 'Transports: WIFI Capabilities: '
                printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
                printf '<SSID: "RealNet", BSSID: aa:bb:cc:dd:ee:ff, '
                printf 'Provider friendly name: x> Uids: %s, RSSI: -50> ' \
                    "${pp_ti_val}"
                printf 'SignalStrength: -50]} }\n'
            )
        awk_def_out="$(
            awk -f "${GCM_LIB_DIR}/android_net_connectivity.awk" \
                "${mock_state}/dumpsys_conn"
        )"
        _assert_contains "${awk_def_out}" "DEF 100" \
            "Passpoint injected ${pp_ti_lbl} emits DEF 100"
    done

    # 5d-l) Forged nested TransportInfo: inside Passpoint Provider friendly
    # name must not claim the outer WifiInfo ">" under CaptivePortalApiUrl:
    # with "{", Domains: without AFTER_KW, HttpProxy: with trailing AFTER_KW,
    # or CaptivePortalData: with "{" / null + AFTER_KW.
    lp_nest_cases=(
        'cpurl_brace|Domains: lan MTU: 1500 CaptivePortalApiUrl: https://a/{'
        'domains_no_after|Domains: lan'
        'proxy_nat64|HttpProxy: [a.test] 8080 Nat64Prefix: 64:ff9b::/96'
        'proxy_stacked|HttpProxy: PAC Script: https://p.test/a Stacked: [w0]'
        'proxy_null_tcp|HttpProxy: [ProxyProperties.mHost == null] MTU: 1500'
        'cpdata_brace|CaptivePortalData: CaptivePortalData{venue=Cafe{}'
        'cpdata_null_nat64|CaptivePortalData: null Nat64Prefix: 64:ff9b::/96'
    )
    for lp_nest_case in "${lp_nest_cases[@]}"; do
        lp_nest_lbl="${lp_nest_case%%|*}"
        lp_nest_val="${lp_nest_case#*|}"
        for lp_nest_nc in \
            'Transports: WIFI Capabilities: NOT_VPN' \
            'Transports: CELLULAR Capabilities: NOT_VPN&IMS'; do
            _assert_conn_spoof_blocked \
                "nested TI ${lp_nest_lbl} (${lp_nest_nc})" \
                "104" --parity < <(
                    printf 'Active default network: 104\nCurrent Networks:\n'
                    printf '  NetworkAgentInfo{network{104} '
                    printf 'lp{{InterfaceName: wlan0 '
                    printf 'LinkAddresses: [192.0.2.10/24] '
                    printf 'DnsAddresses: [192.0.2.1] %s}} ' \
                        "${lp_nest_val}"
                    printf 'nc{[ Transports: WIFI Capabilities: '
                    printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
                    printf 'TransportInfo: <SSID: "TestNet", '
                    printf 'BSSID: 00:11:22:33:44:55, '
                    printf 'Provider friendly name: }} nc{[ %s ' \
                        "${lp_nest_nc}"
                    printf 'TransportInfo: <SSID: "a", BSSID: <none>, '
                    printf 'Requesting package name: <none>, RSSI: -50> '
                    printf 'SignalStrength: -50]} }\n'
                )
        done
    done

    # 5d-li) Passpoint Provider friendly name containing Transports:/
    # Capabilities:/TransportInfo:<VcnTransportInfo {}> without a valid
    # "}-prefixed nc{[" block boundary must not clamp anet_wifi_close_gt.
    for pp_clamp_var in \
        'plain|' \
        'bare_rbrace|]} ' \
        'bare_nc|nc{[ '; do
        pp_clamp_lbl="${pp_clamp_var%%|*}"
        pp_clamp_val="${pp_clamp_var#*|}"
        pp_clamp_val+="Transports: X Capabilities: X > Uids: "
        pp_clamp_val+="TransportInfo: <VcnTransportInfo {}> Uids:"
        _assert_conn_spoof_blocked \
            "Passpoint VcnTransportInfo clamp ${pp_clamp_lbl}" \
            "100" --parity < <(
                printf 'Active default network: 100\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
                printf 'state: CONNECTED/CONNECTED, extra: "RealNet", '
                printf 'failover: false, available: true, roaming: false]} '
                printf 'network{100} nethandle{432902426637} '
                printf 'lp{{InterfaceName: wlan0 LinkAddresses: [192.0.2.2/24] '
                printf 'DnsAddresses: [192.0.2.1] Domains: }} nc{[ '
                printf 'Transports: WIFI Capabilities: NOT_VPN '
                printf 'TransportInfo: <SSID: "a MTU: 1500 }} nc{[ '
                printf 'Transports: WIFI Capabilities: '
                printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
                printf '<SSID: "RealNet", BSSID: aa:bb:cc:dd:ee:ff, '
                printf 'Provider friendly name: %s, RSSI: -50> ' \
                    "${pp_clamp_val}"
                printf 'SignalStrength: -50]} }\n'
            )
        awk_def_out="$(
            awk -f "${GCM_LIB_DIR}/android_net_connectivity.awk" \
                "${mock_state}/dumpsys_conn"
        )"
        _assert_contains "${awk_def_out}" "DEF 100" \
            "Passpoint clamp ${pp_clamp_lbl} emits DEF 100"
    done

    # 5d-liii) Passpoint Provider friendly name with single-brace "} nc{["
    # or double-brace "}} nc{[" (including "> Uids:" or "> ]}" before and
    # after "}} nc{[") must not clamp the outer Wi-Fi TransportInfo: early
    # and anchor on a spoofed CELLULAR IMS candidate in Domains:.
    for pp_clamp_var in \
        'single_brace|} nc{[ Transports: X Capabilities: X > Uids: ' \
        'double_after|}} nc{[ Transports: X Capabilities: X > Uids: ' \
        'double_before|Cafe > Uids: }} nc{[ Transports: X Capabilities: X ' \
        'double_rb_before|Cafe > ]} }} nc{[ Transports: X Capabilities: X '; do
        pp_clamp_lbl="${pp_clamp_var%%|*}"
        pp_clamp_val="${pp_clamp_var#*|}"
        pp_clamp_val+="TransportInfo: <VcnTransportInfo {}> Uids:"
        _assert_conn_spoof_blocked \
            "Passpoint brace clamp ${pp_clamp_lbl}" \
            "100" --parity < <(
                printf 'Active default network: 100\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
                printf 'state: CONNECTED/CONNECTED, extra: "RealNet", '
                printf 'failover: false, available: true, roaming: false]} '
                printf 'network{100} nethandle{432902426637} '
                printf 'lp{{InterfaceName: wlan0 LinkAddresses: [192.0.2.2/24] '
                printf 'DnsAddresses: [192.0.2.1] Domains: }} nc{[ '
                printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
                printf 'TransportInfo: <SSID: "a MTU: 1500 }} nc{[ '
                printf 'Transports: WIFI Capabilities: '
                printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
                printf '<SSID: "RealNet", BSSID: aa:bb:cc:dd:ee:ff, '
                printf 'Provider friendly name: %s, RSSI: -50> ' \
                    "${pp_clamp_val}"
                printf 'SignalStrength: -50]} }\n'
            )
        awk_def_out="$(
            awk -f "${GCM_LIB_DIR}/android_net_connectivity.awk" \
                "${mock_state}/dumpsys_conn"
        )"
        _assert_contains "${awk_def_out}" "DEF 100" \
            "Passpoint brace clamp ${pp_clamp_lbl} emits DEF 100"
    done

    # 5d-lv) Forged ", BSSID: null, !" and valid-KV ", BSSID: null, X: 1"
    # markers in Passpoint Provider friendly name or Android 10/11 trailing
    # SSID must not poison qb indexing or hijack TransportInfo:/SSID: quote
    # scanning.
    _assert_conn_spoof_blocked \
        "Passpoint forged BSSID bang" "101" --parity < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500}} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_METERED&INTERNET'
            printf '&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
            printf 'TransportInfo: <SSID: "CorpWiFi", '
            printf 'BSSID: aa:bb:cc:dd:ee:ff, MAC: 02:00:00:00:00:00, '
            printf 'RSSI: -50, Provider friendly name: ", BSSID: null, !, '
            printf 'Requesting package name: null> '
            printf 'SignalStrength: -50]} score{60}}\n'
        )
    _assert_conn_spoof_blocked \
        "Android 10/11 trailing SSID forged BSSID bang" "102" --parity < <(
            printf 'Active default network: 102\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{102} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500}} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_METERED&INTERNET'
            printf '&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
            printf 'TransportInfo: <SSID: "",BSSID:null,!> Uids:", '
            printf 'BSSID: aa:bb:cc:dd:ee:ff, MAC: 02:00:00:00:00:00, '
            printf 'RSSI: -50> SignalStrength: -50 '
            printf 'SSID: "",BSSID:null,!> Uids:"]} score{60}}\n'
        )
    _assert_conn_spoof_blocked \
        "Passpoint forged BSSID valid KV" "103" --parity < <(
            printf 'Active default network: 103\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{103} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500}} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_METERED&INTERNET'
            printf '&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
            printf 'TransportInfo: <SSID: "CorpWiFi", '
            printf 'BSSID: aa:bb:cc:dd:ee:ff, MAC: 02:00:00:00:00:00, '
            printf 'RSSI: -50, Provider friendly name: ", BSSID: null, '
            printf 'X: 1, Requesting package name: null> '
            printf 'SignalStrength: -50]} score{60}}\n'
        )
    _assert_conn_spoof_blocked \
        "Android 10/11 trailing SSID forged BSSID valid KV" "104" \
        --parity < <(
            printf 'Active default network: 104\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{104} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500}} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_METERED&INTERNET'
            printf '&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
            printf 'TransportInfo: <SSID: "",BSSID:null,X:1> Uids:", '
            printf 'BSSID: aa:bb:cc:dd:ee:ff, MAC: 02:00:00:00:00:00, '
            printf 'RSSI: -50> SignalStrength: -50 '
            printf 'SSID: "",BSSID:null,X:1> Uids:"]} score{60}}\n'
        )
    _assert_conn_spoof_blocked \
        "standalone trailing SSID forged BSSID valid KV" "105" --parity < <(
            printf 'Active default network: 105\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{105} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500}} nc{[ '
            printf 'Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&NOT_VPN SignalStrength: -50 '
            printf 'SSID: "",BSSID:null,X:1> Uids:"]} score{60}}\n'
        )

    # 5d-lvi) Double "}} nc{[ ... MTU: 0 }} nc{[" inside Passpoint Provider
    # friendly name with trailing PrivateDnsServerName: or unbalanced
    # CaptivePortalData: must keep the real INET nc{[ anchored and block
    # forged NOT_VPN or CELLULAR IMS blocks.
    for pp_dbl_lp in \
        'privdns|UsePrivateDns: true PrivateDnsServerName: dns.example' \
        'cpdata_unbal|CaptivePortalData: CaptivePortalData{venue=Cafe{'; do
        pp_dbl_lbl="${pp_dbl_lp%%|*}"
        pp_dbl_val="${pp_dbl_lp#*|}"
        for pp_dbl_decoy in \
            'mtu_head|MTU: 0' \
            'mtu_ti|TransportInfo: <SSID: "x" MTU: 0'; do
            pp_dbl_decoy_lbl="${pp_dbl_decoy%%|*}"
            pp_dbl_decoy_val="Transports: WIFI Capabilities: "
            pp_dbl_decoy_val+="INTERNET&NOT_RESTRICTED&NOT_VPN "
            pp_dbl_decoy_val+="${pp_dbl_decoy#*|}"
            for pp_dbl_nc in \
                'Transports: WIFI Capabilities: NOT_VPN' \
                'Transports: CELLULAR Capabilities: NOT_VPN&IMS'; do
                _assert_conn_spoof_blocked \
                    "Passpoint dbl nc ${pp_dbl_lbl} ${pp_dbl_decoy_lbl}" \
                    "100" --parity < <(
                        printf 'Active default network: 100\n'
                        printf 'Current Networks:\n'
                        printf '  NetworkAgentInfo{ network{100} '
                        printf 'lp{{InterfaceName: wlan0 '
                        printf 'LinkAddresses: [192.168.1.5/24] '
                        printf 'DnsAddresses: [192.168.1.1] MTU: 0 '
                        printf 'Routes: [0.0.0.0/0 -> 192.168.1.1 wlan0] '
                        printf '%s}} nc{[ Transports: WIFI Capabilities: ' \
                            "${pp_dbl_val}"
                        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
                        printf '&VALIDATED TransportInfo: <SSID: "test", '
                        printf 'BSSID: 00:11:22:33:44:55, '
                        printf 'Provider friendly name: }} nc{[ %s ' \
                            "${pp_dbl_decoy_val}"
                        printf '}} nc{[ %s ]}> SignalStrength: -50 ]} }\n' \
                            "${pp_dbl_nc}"
                    )
                awk_def_out="$(
                    awk -f "${GCM_LIB_DIR}/android_net_connectivity.awk" \
                        "${mock_state}/dumpsys_conn"
                )"
                _assert_contains "${awk_def_out}" "DEF 100" \
                    "Passpoint double nc{[ ${pp_dbl_lbl} emits DEF 100"
            done
        done
    done
}

test_linear_scaling_and_awk_parity() {
    local scale_i=0 scale_rep="" b3_tail=""
    local scale_vcn="" scale_vcn_n="" scale_vcn_c="" scale_spec=""
    local scale_ssid="" lp_tag_case="" tag_lbl="" tag_body=""
    local scale_lp="" scale_m2="" lp_scale_case="" lp_lbl="" lp_rest=""
    local lp_pre="" lp_suf="" scale_ti_vcn="" scale_ti_spec=""
    local scale_ti_ssid="" ti_scale_case="" ti_lbl="" ti_body=""
    local scale_ni_pad="" ni_ws="" ni_mid="" ni_lp="" ni_var_case=""
    local ni_lbl="" ni_rest="" ni_pre="" ni_post="" scale_emb_ti=""
    local scale_pp_notc="" scale_pre_tc="" alt_tc_body="" scale_pp_unk=""
    local scale_ti_hdrs="" scale_long_fld="" scale_long_ws=""
    local scale_ti_spad="" scale_sp_tpad="" ti_spad_chunk="" sp_tpad_chunk=""

    # 5d-xxxv) Large repeated spoof/delimiter inputs (b1, b2, b3 + trailing >)
    for ((scale_i = 0; scale_i < 400; scale_i++)); do
        scale_rep+="}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS ]} "
    done
    _assert_conn_spoof_blocked "b1 repeated Domains nc{[" "249" --parity < <(
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: %s}} ' "${scale_rep}"
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    )

    scale_rep=""
    for ((scale_i = 0; scale_i < 200; scale_i++)); do
        scale_rep+="}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS "
        scale_rep+="TransportInfo: <foo "
    done
    _assert_conn_spoof_blocked \
        "b2 repeated Domains TransportInfo:<" "249" --parity < <(
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: %s}} ' "${scale_rep}"
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "OfficeWiFi", '
            printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
        )

    scale_rep=""
    for ((scale_i = 0; scale_i < 400; scale_i++)); do
        scale_rep+='TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55, a:, '
    done
    for b3_tail in \
        'Passpoint unique id: <none>>' \
        'Passpoint unique id: ok>'; do
        _assert_conn_spoof_blocked "b3 (${b3_tail})" "104" --parity < <(
            printf 'Active default network: 104\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{104} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS %s%s]} }\n' \
                "${scale_rep}" "${b3_tail}"
        )
    done

    # 5d-xxxviii) Linear scaling, timing guard, and AWK parity for repeated
    # VcnTransportInfo {, Specifier: <... [, TransportInfo: <SSID: ",
    # CaptivePortalData{, HttpProxy:, CaptivePortalApiUrl:, and mode == 2
    for ((scale_i = 0; scale_i < 500; scale_i++)); do
        scale_vcn+='TransportInfo: <VcnTransportInfo { '
        scale_vcn_n+='TransportInfo: <VcnTransportInfo { mSubId: 1 '
        scale_vcn_c+='} '
        scale_spec+='Specifier: <WifiNetworkSpecifier [ '
        scale_ssid+='TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55, a:, '
    done
    for lp_tag_case in \
        "vcn_unclosed|${scale_vcn}" \
        "vcn_nested|${scale_vcn_n}${scale_vcn_c}x" \
        "spec_bracket|${scale_spec}" \
        "ssid_quote|${scale_ssid}Passpoint unique id: ok"; do
        tag_lbl="${lp_tag_case%%|*}"
        tag_body="${lp_tag_case#*|}"
        _assert_conn_spoof_blocked \
            "linear ${tag_lbl}" "104" --bounded 2000 < <(
                printf 'Active default network: 104\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{network{104} '
                printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
                printf 'nc{[ Transports: WIFI Capabilities: '
                printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
                printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
                printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
                printf 'Capabilities: NOT_VPN&IMS %s>]} }\n' "${tag_body}"
            )
    done

    # may_lp == 0 fast path: Domains+MTU skips nested lt indexing entirely.
    _assert_conn_spoof_blocked \
        "linear vcn_nested_mtu" "104" --bounded 2000 < <(
            printf 'Active default network: 104\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{104} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan MTU: 1500}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS %s%s>]} }\n' \
                "${scale_vcn_n}" "${scale_vcn_c}"
        )

    for ((scale_i = 0; scale_i < 400; scale_i++)); do
        scale_lp+='}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        scale_lp+='TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55 '
        scale_m2+='}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        scale_m2+='SSID: "x '
    done
    for lp_scale_case in \
        'cpdata|CaptivePortalData: CaptivePortalData{x=1 |}}' \
        'http_proxy|HttpProxy: [proxy.example | ] 8080' \
        'cpurl|CaptivePortalApiUrl: https://portal.example/a b | '; do
        lp_lbl="${lp_scale_case%%|*}"
        lp_rest="${lp_scale_case#*|}"
        lp_pre="${lp_rest%%|*}"
        lp_suf="${lp_rest#*|}"
        _assert_conn_spoof_blocked \
            "linear ${lp_lbl}" "101" --bounded 2000 < <(
                printf 'Active default network: 101\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{network{101} '
                printf 'lp{{InterfaceName: wlan0 %s%s%s}} ' \
                    "${lp_pre}" "${scale_lp}" "${lp_suf}"
                printf 'nc{[ Transports: WIFI Capabilities: '
                printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
                printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55>]} }\n'
            )
    done

    _assert_conn_spoof_blocked \
        "linear mode 2 SSID" "101" --bounded 2000 < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan %s }} ' "${scale_m2}"
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'SSID: "TestNet" ]} }\n'
        )

    # 5d-xxxix) Linear scaling for repeated VcnTransportInfo {}, Specifier: <1>,
    # SSID: "x" 1 suffix walks (ti_dead memoization) and ni{[ ]} padding plus
    # whitespace/netId=/lp{null} parity for has_nid == 0 and has_nid == 1.
    for ((scale_i = 0; scale_i < 400; scale_i++)); do
        scale_ti_vcn+='}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        scale_ti_vcn+='TransportInfo: <VcnTransportInfo {}> '
        scale_ti_spec+='}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        scale_ti_spec+='TransportInfo: < Specifier: <1> '
        scale_ti_ssid+='}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        scale_ti_ssid+='TransportInfo: < SSID: "x" 1 '
    done
    for ti_scale_case in \
        "suf_ti_vcn|${scale_ti_vcn}" \
        "suf_ti_spec|${scale_ti_spec}" \
        "suf_ti_ssid|${scale_ti_ssid}"; do
        ti_lbl="${ti_scale_case%%|*}"
        ti_body="${ti_scale_case#*|}"
        _assert_conn_spoof_blocked \
            "linear ${ti_lbl}" "101" --bounded 2000 < <(
                printf 'Active default network: 101\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{network{101} '
                printf 'lp{{InterfaceName: wlan0 Domains: %s}} ' "${ti_body}"
                printf 'nc{[ Transports: WIFI Capabilities: '
                printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
                printf '<SSID: "TestNet", BSSID: 02:00:00:00:00:00> ]} }\n'
            )
    done

    for ((scale_i = 0; scale_i < 2000; scale_i++)); do
        scale_ni_pad+=']} '
    done
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], extra: "%s"]} ' \
            "${scale_ni_pad}"
        printf 'network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "linear ni_rbracket_pad keeps netId 249"
    _assert_connectivity_awk_bounded "linear ni_rbracket_pad" "249" 2000

    for ((scale_i = 0; scale_i < 120; scale_i++)); do
        ni_ws+=" "
    done
    ni_mid='ni{[type: WIFI[], extra: "x]} y"]}'
    ni_lp='lp{{InterfaceName: wlan0}}'
    for ni_var_case in \
        "has_nid0_net||${ni_ws}network{249} ${ni_lp}" \
        "has_nid0_netid||${ni_ws}netId=249 nethandle{99} lp{null}" \
        "has_nid1_lp|network{249} |${ni_ws}handle{42} ${ni_lp}" \
        "has_nid1_null|network{249} |${ni_ws}lp{null}"; do
        ni_lbl="${ni_var_case%%|*}"
        ni_rest="${ni_var_case#*|}"
        ni_pre="${ni_rest%%|*}"
        ni_post="${ni_rest#*|}"
        {
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{ %s%s%s ' \
                "${ni_pre}" "${ni_mid}" "${ni_post}"
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
        } >"${mock_state}/dumpsys_conn"
        _assert_eq "249" "$(android_net_phys_internet_netids)" \
            "ni parity ${ni_lbl} keeps netId 249"
        _assert_connectivity_awk_parity "ni parity ${ni_lbl}" "249"
    done

    for ((scale_i = 0; scale_i < 400; scale_i++)); do
        scale_emb_ti+=' TransportInfo:<SSID:"x'
    done
    _assert_conn_spoof_blocked \
        "linear embedded SSID TransportInfo:<SSID:" "101" --bounded 2000 < <(
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} handle{433791696909} '
            printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED]} '
            printf 'lp{{InterfaceName: wlan0 Domains: a }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: < MTU: 1500}} nc{[ Transports: WIFI '
            printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "> SSID:%s", ' "${scale_emb_ti}"
            printf 'BSSID: 00:11:22:33:44:55> ]}}\n'
        )

    # 5d-xlv) Linear scaling for trailing Passpoint candidates after last_tc
    # (tc_ready > end_pos ti_dead_notc memoization in anet_ti_walk).
    for ((scale_i = 0; scale_i < 1200; scale_i++)); do
        scale_pp_notc+=' }} nc{[ TransportInfo: <SSID: "x  '
    done
    _assert_conn_spoof_blocked \
        "linear trailing Passpoint no-TC suffix" "249" --bounded 2000 < <(
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "TestNet", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: %s' "${scale_pp_notc}"
            printf '> SignalStrength: -50", '
            printf 'BSSID: 00:11:22:33:44:55, ]} }\n'
        )

    # 5d-xlvi) Linear scaling for pre-readiness candidates before split
    # Transports:/Capabilities: blocks (pos <= tc_ready <= end_pos
    # ti_dead_tc memoization in anet_ti_walk).
    for ((scale_i = 0; scale_i < 1200; scale_i++)); do
        scale_pre_tc+=' }} nc{[ TransportInfo: <SSID: "x  '
    done
    _assert_conn_spoof_blocked \
        "linear pre-tc_ready split TC suffix" "249" --bounded 2000 < <(
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan%s' "${scale_pre_tc}"
            printf '}} nc{[ Transports: WIFI }} nc{[ Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf '> SignalStrength: -50", '
            printf 'BSSID: 00:11:22:33:44:55, ]} }\n'
        )

    # 5d-xlvii) Parity for alternating Transports:/Capabilities: blocks
    # with nested < tags across distinct tc_ready boundaries.
    for ((scale_i = 0; scale_i < 4; scale_i++)); do
        alt_tc_body+=' }} nc{[ TransportInfo: <SSID: "x '
        alt_tc_body+='TransportInfo: <VcnTransportInfo {}> '
        alt_tc_body+=' }} nc{[ Transports: WIFI '
        alt_tc_body+='TransportInfo: <SSID: "y Specifier: <1> '
        alt_tc_body+=' }} nc{[ Capabilities: '
        alt_tc_body+='INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
    done
    _assert_conn_spoof_blocked \
        "alternating TC blocks with nested tags" "249" --parity < <(
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan%s' "${alt_tc_body}"
            printf ' }} nc{[ TransportInfo: <VcnTransportInfo {}> '
            printf 'Specifier: <1> > SignalStrength: -50", '
            printf 'BSSID: 00:11:22:33:44:55, ]} }\n'
        )

    # 5d-xlix) Linear scaling for repeated unclosed TransportInfo headers
    # inside Passpoint Provider friendly name.
    for ((scale_i = 0; scale_i < 600; scale_i++)); do
        scale_pp_unk+=' x> Uids: TransportInfo: <SSID: <unknown ssid>'
    done
    _assert_conn_spoof_blocked \
        "linear Passpoint repeated unclosed TransportInfo" "100" \
        --bounded 2000 < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{100} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500 }} nc{[ '
            printf 'Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
            printf '<SSID: "RealNet", BSSID: aa:bb:cc:dd:ee:ff, '
            printf 'Provider friendly name:%s, RSSI: -50> ' "${scale_pp_unk}"
            printf 'SignalStrength: -50]} }\n'
        )

    # 5d-lii) Linear scaling for repeated TransportInfo: <SSID: " headers
    # sharing a qb terminator with a long field name (Path A) and sharing a
    # qgt_last terminator with long trailing whitespace (Path B).
    for ((scale_i = 0; scale_i < 1200; scale_i++)); do
        scale_ti_hdrs+=' TransportInfo: <SSID: "a'
        scale_long_fld+='AAAAAAAA'
        scale_long_ws+='        '
    done
    _assert_conn_spoof_blocked \
        "linear anet_is_ti_header shared qb memo" "100" \
        --bounded 2000 < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{100} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500 }} nc{[ '
            printf 'Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
            printf '<SSID: "RealNet", BSSID: aa:bb:cc:dd:ee:ff, '
            printf 'Provider friendly name:%s", BSSID: 00:11:22:33:44:55, ' \
                "${scale_ti_hdrs}"
            printf '%s: 1, RSSI: -50> SignalStrength: -50]} }\n' \
                "${scale_long_fld}"
        )
    _assert_conn_spoof_blocked \
        "linear anet_is_ti_header shared qgt_last memo" "100" \
        --bounded 2000 < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{100} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500 }} nc{[ '
            printf 'Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
            printf '<SSID: "RealNet", BSSID: aa:bb:cc:dd:ee:ff, '
            printf 'Provider friendly name:%s"%s>%s]} }\n' \
                "${scale_ti_hdrs}" "${scale_long_ws}" "${scale_long_ws}"
        )

    # 5d-liv) Linear scaling in anet_ensure_lt_idx under mawk/gawk for
    # repeated TransportInfo: with S-padded fields and repeated Specifier:
    # with T-padded fields (N=5000).
    for ((scale_i = 0; scale_i < 10; scale_i++)); do
        ti_spad_chunk+=' TransportInfo: <SSID: "a '
        ti_spad_chunk+='SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS'
        sp_tpad_chunk+=' Specifier: <1> '
        sp_tpad_chunk+='TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT'
    done
    for ((scale_i = 0; scale_i < 500; scale_i++)); do
        scale_ti_spad+="${ti_spad_chunk}"
        scale_sp_tpad+="${sp_tpad_chunk}"
    done
    _assert_conn_spoof_blocked \
        "linear anet_ensure_lt_idx TI + S-padded" "100" \
        --bounded 2000 < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{100} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500 }} nc{[ '
            printf 'Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
            printf '<SSID: "RealNet", BSSID: aa:bb:cc:dd:ee:ff, '
            printf 'Provider friendly name:%s", ' "${scale_ti_spad}"
            printf 'BSSID: 00:11:22:33:44:55, RSSI: -50> '
            printf 'SignalStrength: -50]} }\n'
        )
    _assert_conn_spoof_blocked \
        "linear anet_ensure_lt_idx Specifier + T-padded" "100" \
        --bounded 2000 < <(
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{100} '
            printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
            printf 'Transports: WIFI Capabilities: NOT_VPN '
            printf 'TransportInfo: <SSID: "a MTU: 1500 }} nc{[ '
            printf 'Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&NOT_VPN TransportInfo: '
            printf '<SSID: "RealNet", BSSID: aa:bb:cc:dd:ee:ff, '
            printf 'Provider friendly name: x%s, RSSI: -50> ' \
                "${scale_sp_tpad}"
            printf 'SignalStrength: -50]} }\n'
        )
}

test_missing_parser_fail_closed() {
    local warn_err="${tmp_dir}/awk_fail.err"
    local awk_out=""

    # 5d-xxx) Missing/unreadable AWK parser warns and fails closed
    {
        printf 'Active default network: 249\n'
    } >"${mock_state}/dumpsys_conn"
    awk_out="$(
        GCM_LIB_DIR="${tmp_dir}/missing_lib" \
            android_net_phys_internet_netids 2>"${warn_err}"
    )"
    _assert_eq "" "${awk_out}" \
        "missing android_net_connectivity.awk returns empty output fail-closed"
    _assert_contains "$(<"${warn_err}")" \
        "connectivity parser failed" \
        "missing android_net_connectivity.awk emits log_warn diagnostic"
}

_init_connectivity_test_env
test_basic_wifi_and_ssid_spoofing
test_ni_anchoring_and_def_fallback
test_domains_and_delimiter_spoofing
test_passpoint_and_lp_field_spoofing
test_linear_scaling_and_awk_parity
test_missing_parser_fail_closed

printf 'All test_android_net_connectivity.sh tests passed.\n'
