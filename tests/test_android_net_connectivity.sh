#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./android_net_test_helpers.sh
source "$(
    dirname "$(realpath "${BASH_SOURCE[0]}")"
)/android_net_test_helpers.sh"

tmp_dir="" mock_state=""
android_test_init_sandbox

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

(
    export GCM_DRY_RUN=0
    export P2P_SUBNET="198.19.240.0/24"
    export ALLOW_LAN_BYPASS=0
    export GCM_EXCLUDES_V4=()
    export GCM_EXCLUDES_V6=()
    export GCM_ANDROID_HAS_NETNS=1
    export WS_P2P_ENABLED=0

    # 5d) Rogue Wi-Fi IMS spoofing via Domains/SSID and 16000+17000 rules
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'ni{[type: WIFI[], extra: "InterfaceName: rmnet6"]} '
        printf 'lp{{InterfaceName: wlan0 Domains: '
        printf 'Capabilities:NOT_VPN&IMS Transports:CELLULAR '
        printf 'nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS ]} }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]}}\n'
    } >"${mock_state}/dumpsys_conn"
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

    declare -a spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "rogue Wi-Fi Domains/SSID spoof never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "rogue Wi-Fi network stays in phys_internet_netids"
    gcm_fp_clear android_rules
    android_rules_install 0 0
    _assert_not_contains "$(<"${mock_state}/ip_batch_v4")" "pref 550" \
        "rogue Wi-Fi spoof emits no v4 pref 550 rule"
    _assert_not_contains "$(<"${mock_state}/ip_batch_v6")" "pref 550" \
        "rogue Wi-Fi spoof emits no v6 pref 550 rule"

    # 5d-ii) Normal Android 11+ Wi-Fi TransportInfo with double-space separator
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55> SignalStrength: -50 '
        printf 'SSID: "OfficeWiFi" ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "normal Wi-Fi TransportInfo never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "normal Wi-Fi TransportInfo keeps netId 249"

    # 5d-iii) Rogue Wi-Fi SSID containing nc{[ in TransportInfo and SSID
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "nc{[", BSSID: 00:11:22:33:44:55> '
        printf 'SSID: "nc{[" ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "nc{[ SSID in TransportInfo never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "nc{[ SSID in TransportInfo keeps netId 249"

    # 5d-iv) Passpoint TransportInfo with ]}, quotes, >, and }} nc{[ IMS spoof
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "]} }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS ]}", BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS ]}> '
        printf 'SSID: "a\\" > nc{[" ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Passpoint TransportInfo IMS spoof never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "Passpoint TransportInfo IMS spoof keeps netId 249"
    gcm_fp_clear android_rules
    android_rules_install 0 0
    _assert_not_contains "$(<"${mock_state}/ip_batch_v4")" "pref 550" \
        "TransportInfo spoof emits no v4 pref 550 rule"
    _assert_not_contains "$(<"${mock_state}/ip_batch_v6")" "pref 550" \
        "TransportInfo spoof emits no v6 pref 550 rule"

    # 5d-v) Android 10-style SSID without TransportInfo containing }} nc{[
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'SSID: "a\\" ]} }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS ]}" ]}}\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Android 10 SSID spoof never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "Android 10 SSID spoof keeps netId 249"

    # 5d-vi) Combined ni{}, lp{{Domains:}}, and TransportInfo/SSID spoofs
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "combined Domains+TransportInfo spoof never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "combined Domains+TransportInfo spoof keeps netId 249"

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

    # 5d-viii) Hostile 17-byte ni{ extra: "lp{{}} nc{[ SSID:" } in AOSP order
    # (omit Active default network to prove real NetworkAgentInfo parsing)
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, '
        printf 'extra: "lp{{}} nc{[ SSID:", failover: false]} '
        printf 'network{105} lp{{InterfaceName: wlan0 '
        printf 'LinkAddresses: [192.0.2.10/24]}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: "lp{{}} nc{[ SSID:"> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "ni extra lp{{ SSID spoof never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "ni extra lp{{ SSID spoof keeps netId 105 in phys_internet_netids"

    # 5d-ix) Unclosed lp{{ Domains: }} nc{[ ... TransportInfo: marker }}
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: "corp"]} '
        printf 'network{105} lp{{InterfaceName: wlan0 Domains: }} '
        printf 'nc{[ Capabilities: NOT_VPN TransportInfo: marker }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf ']} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "unclosed Domains TransportInfo spoof never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "unclosed Domains TransportInfo spoof keeps netId 105"

    # 5d-x) lp{null} fallback with hostile ni{ extra: "} nc{[ SSID:" } and
    # lp{{ inside TransportInfo
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, '
        printf 'extra: "} nc{[ SSID:", failover: false]} '
        printf 'network{105} lp{null} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: " lp{{"> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "lp{null} with hostile ni extra never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "lp{null} with hostile ni extra keeps netId 105"

    # 5d-xi) Forged Domains with unquoted SSID: x ]} }} (IMS spoof attempt)
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'SSID: x ]} }} nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "forged Domains SSID: x spoof never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "forged Domains SSID: x spoof keeps netId 249"

    # 5d-xii) Forged Domains with closed TransportInfo: <SSID: "x"> ]} }}
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'TransportInfo: <SSID: "x"> ]} }} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "forged Domains closed TransportInfo never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "forged Domains closed TransportInfo keeps netId 249"

    # 5d-xiii) Forged Domains with unclosed TransportInfo: < and real nested
    # <unknown ssid> plus combined Domains+TransportInfo spoof
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "unclosed Domains TransportInfo + nested <> never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "unclosed Domains TransportInfo + nested <> keeps netId 249"

    # 5d-xiv) Forged Domains with unclosed SSID: " and escaped backslash in
    # real SSID: "a\\"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'SSID: "foo }} nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'SSID: "a\\\\" ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "unclosed Domains SSID quote + escaped backslash never enters ims"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "unclosed Domains SSID quote + escaped backslash keeps netId 249"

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

    # 5d-xvi) Forged Domains TransportInfo: < + real AOSP LinkUpBandwidth>= /
    # LinkDnBandwidth>= tokens
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'TransportInfo: <foo }} nc{[ Transports: WIFI '
        printf 'Capabilities: NOT_METERED&INTERNET&NOT_RESTRICTED'
        printf '&TRUSTED&NOT_VPN LinkUpBandwidth>=1048576Kbps '
        printf 'LinkDnBandwidth>=1048576Kbps TransportInfo: '
        printf '<SSID: "OfficeWiFi", BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Domains TransportInfo:< + bandwidth>= never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "Domains TransportInfo:< + bandwidth>= keeps netId 249"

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
    _varb_inet="$(android_net_phys_internet_netids)"
    _assert_contains "${_varb_inet}" "101" \
        "Variant B ni{[ extra spoof preserves real netId 101"
    _assert_not_contains "${_varb_inet}" "105" \
        "Variant B ni{[ extra spoof never emits spoofed netId 105"

    # 5d-xx) 29-byte SSID "}} nc{[ Capabilities:X SSID:<" in TransportInfo
    {
        printf 'Active default network: 101\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED]}  network{101}  '
        printf 'lp{{InterfaceName: wlan0 Domains: lan}}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: "}} nc{[ Capabilities:X SSID:<", '
        printf 'BSSID: 02:00:00:00:00:00> ]}  Score(60) }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "29-byte SSID:< payload never enters ims_networks"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "29-byte SSID:< payload keeps active netId 101"

    # 5d-xxi) Forged DHCP Domains with Android 11+ <SSID: "OfficeWiFi", ...>
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED]}  network{249}  '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'SSID: "x}}  nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 02:00:00:00:00:00> ]}  Score(60) }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "forged Domains + Android 11+ <SSID: never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "forged Domains + Android 11+ <SSID: keeps netId 249"

    # 5d-xxii) Passpoint Provider friendly name with nested TransportInfo: <x>>
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: <x>> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Passpoint TransportInfo: <x>> spoof never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "Passpoint TransportInfo: <x>> keeps netId 249"

    # 5d-xxiii) 29-byte and 31-byte legacy SSID:" payloads
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{101} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'SSID: "}} nc{[ Capabilities:X SSID:"" ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "29-byte legacy SSID:\" payload never enters ims_networks"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "29-byte legacy SSID:\" payload keeps netId 101"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{network{101} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'SSID: "}} nc{[ Capabilities:X  SSID: "" ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "31-byte legacy SSID:\" payload never enters ims_networks"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "31-byte legacy SSID:\" payload keeps netId 101"

    # 5d-xxiv) nc{[ without lp (network{105} and netId=105 with multi-space)
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ network{105}   nc{[ Transports: WIFI '
        printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "nc{[ without lp (network{105}) never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "nc{[ without lp (network{105}) keeps netId 105"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED]}  netId=105   '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "nc{[ without lp (netId=105) never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "nc{[ without lp (netId=105) keeps netId 105"

    # 5d-xxv) Mode 1: forged Domains TransportInfo:< paired with SSID
    # containing '>', escaped quotes, trailing backslash, or crafted
    # quote-exit vectors (">>", ", BSSID:a,>>", ", BSSID: <mac>,>>")
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "mode 1 SSID a> spoof never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "mode 1 SSID a> spoof keeps netId 105"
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
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, extra: """>>"]} network{105} '
        printf 'lp{{InterfaceName: wlan0 LinkAddresses: [ 192.168.1.10/24 ] '
        printf 'DnsAddresses: [ /192.168.1.1 ] Domains: }} nc{[ '
        printf 'Capabilities: RESTRICTED TransportInfo: < }} nc{[ '
        printf 'Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED'
        printf '&TRUSTED&NOT_VPN&VALIDATED TransportInfo: <SSID: "">>", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "mode 1 crafted SSID \">> never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "mode 1 crafted SSID \">> keeps netId 105"
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "mode 1 crafted SSID \", BSSID:a,>> never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "mode 1 crafted SSID \", BSSID:a,>> keeps netId 105"
    {
        printf 'Current Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED, '
        printf 'extra: "", BSSID: 00:11:22:33:44:55,>>"]} network{105} '
        printf 'lp{{InterfaceName: wlan0 LinkAddresses: [ 192.168.1.10/24 ] '
        printf 'DnsAddresses: [ /192.168.1.1 ] Domains: }} nc{[ '
        printf 'Capabilities: RESTRICTED TransportInfo: < }} nc{[ '
        printf 'Transports: WIFI Capabilities: INTERNET&NOT_RESTRICTED'
        printf '&TRUSTED&NOT_VPN&VALIDATED TransportInfo: <SSID: '
        printf '"", BSSID: 00:11:22:33:44:55,>>", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "mode 1 MAC-like SSID \", BSSID:<mac>,>> never enters ims_networks"
    _assert_eq "105" "$(android_net_phys_internet_netids)" \
        "mode 1 MAC-like SSID \", BSSID:<mac>,>> keeps netId 105"

    # 5d-xxvi) Mode 2: forged Domains SSID:" paired with <unknown ssid>
    # and a later quoted field (Provider: "corp")
    {
        printf 'Active default network: 106\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
        printf 'state: CONNECTED/CONNECTED]} network{106} '
        printf 'lp{{InterfaceName: wlan0 LinkAddresses: [ 192.168.1.11/24 ] '
        printf 'DnsAddresses: [ /192.168.1.1 ] Domains: }} nc{[ '
        printf 'Capabilities: RESTRICTED SSID: " }} nc{[ Transports: WIFI '
        printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
        printf '&VALIDATED TransportInfo: <SSID: <unknown ssid>, '
        printf 'BSSID: 00:11:22:33:44:55, Provider: "corp"> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "mode 2 <unknown ssid> + Provider quote never enters ims_networks"
    _assert_eq "106" "$(android_net_phys_internet_netids)" \
        "mode 2 <unknown ssid> + Provider quote keeps netId 106"

    # 5d-xxvii) Unclosed Passpoint TransportInfo:/Specifier: tags (without
    # Domains, with Domains: lan, with Domains: lan MTU: 1500, and combined
    # with forged Domains/HttpProxy)
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: <x> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "unclosed Passpoint TransportInfo:<x never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "unclosed Passpoint TransportInfo:<x keeps netId 249"
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: <x> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "unclosed Passpoint TransportInfo:<x + Domains: lan blocks ims"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "unclosed Passpoint TransportInfo:<x + Domains: lan keeps 249"
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} lp{{InterfaceName: wlan0}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS Specifier: <x> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "unclosed Passpoint Specifier:<x never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "unclosed Passpoint Specifier:<x keeps netId 249"
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "unclosed Passpoint Specifier:<1, ... + Domains: lan blocks ims"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "unclosed Passpoint Specifier:<1, ... + Domains: lan keeps 249"
    for passpoint_hdr in \
        'TransportInfo: <VcnTransportInfo' \
        'TransportInfo: <SSID: <unknown ssid>' \
        'Specifier: <A['; do
        {
            printf 'Active default network: 249\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{249} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
            printf 'TransportInfo: <SSID: "OfficeWiFi", '
            printf 'BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS %s> ]} }\n' "${passpoint_hdr}"
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "Passpoint ${passpoint_hdr} + Domains: lan blocks ims"
        _assert_eq "249" "$(android_net_phys_internet_netids)" \
            "Passpoint ${passpoint_hdr} + Domains: lan keeps netId 249"
    done
    # Domains followed by MTU: narrows may_lp while HttpProxy after Routes:
    # still recovers from genuine HttpProxy spoofing.
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Domains+MTU narrows may_lp against Passpoint VcnTransportInfo"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "Domains+MTU keeps netId 249"
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "HttpProxy spoof after Routes: never enters ims_networks"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "HttpProxy spoof after Routes: keeps netId 249"
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'TransportInfo: <foo }} nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: <x> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "combined forged Domains + unclosed Passpoint blocks ims"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "combined forged Domains + unclosed Passpoint keeps netId 249"

    # 5d-xxviii) Domains:/HttpProxy: payloads injecting LinkProperties
    # keywords (MTU:, Routes:, TcpBufferSizes:, Stacked:, Nat64Prefix:)
    # before "}} nc{[" (with and without Transports: WIFI and Active default
    # network:), plus Capabilities-only nc{[ preserving Active default fallback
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
                {
                    if [[ -n "${def_hdr}" ]]; then
                        printf '%s\n' "${def_hdr}"
                    fi
                    printf 'Current Networks:\n'
                    printf '  NetworkAgentInfo{network{100} '
                    printf 'handle{429496729613} '
                    printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED]} '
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
                } >"${mock_state}/dumpsys_conn"
                spoof_ims=()
                android_net_ims_networks spoof_ims
                _assert_eq "0" "${#spoof_ims[@]}" \
                    "Domains ${lp_kw} (${nc_hdr}) blocks ims"
                _assert_eq "100" "$(android_net_phys_internet_netids)" \
                    "Domains ${lp_kw} (${nc_hdr}) keeps netId 100"

                {
                    if [[ -n "${def_hdr}" ]]; then
                        printf '%s\n' "${def_hdr}"
                    fi
                    printf 'Current Networks:\n'
                    printf '  NetworkAgentInfo{network{100} '
                    printf 'handle{429496729613} '
                    printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED]} '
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
                } >"${mock_state}/dumpsys_conn"
                spoof_ims=()
                android_net_ims_networks spoof_ims
                _assert_eq "0" "${#spoof_ims[@]}" \
                    "HttpProxy ${lp_kw} (${nc_hdr}) blocks ims"
                _assert_eq "100" "$(android_net_phys_internet_netids)" \
                    "HttpProxy ${lp_kw} (${nc_hdr}) keeps netId 100"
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
            {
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
            } >"${mock_state}/dumpsys_conn"
            spoof_ims=()
            android_net_ims_networks spoof_ims
            _assert_eq "0" "${#spoof_ims[@]}" \
                "HttpProxy ${proxy_val} + ${pp_tag} blocks ims"
            _assert_eq "100" "$(android_net_phys_internet_netids)" \
                "HttpProxy ${proxy_val} + ${pp_tag} keeps netId 100"
        done
    done
    for pp_unclosed in \
        'TransportInfo: <SSID: <unknown ssid>, BSSID: null,' \
        'TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55,'; do
        {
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
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "Domains: lan + unclosed ${pp_unclosed} blocks ims"
        _assert_eq "100" "$(android_net_phys_internet_netids)" \
            "Domains: lan + unclosed ${pp_unclosed} keeps netId 100"
    done

    # 5d-xxxi) Passpoint Provider friendly name with MTU: and single or
    # repeated unclosed nested TransportInfo tags alongside Domains+MTU,
    # balanced HttpProxy with <none>, and trailing Domains: lan
    {
        printf 'Active default network: 102\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{102} handle{429496729615} '
        printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED, '
        printf 'failover: false, available: true, roaming: false]} '
        printf 'lp{{InterfaceName: wlan0 LinkAddresses: [ 192.0.2.10/24 ] '
        printf 'DnsAddresses: [ /192.0.2.1 ] Domains: lan MTU: 1500 '
        printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ]}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
        printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: MTU: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: '
        printf '<SSID: "x", BSSID: 00:11:22:33:44:55, a: >]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Passpoint MTU + unclosed nested tag with Domains+MTU blocks ims"
    _assert_eq "102" "$(android_net_phys_internet_netids)" \
        "Passpoint MTU + unclosed nested tag with Domains+MTU keeps 102"

    {
        printf 'Active default network: 103\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{103} handle{429496729616} '
        printf 'ni{[type: WIFI[], state: CONNECTED/CONNECTED, '
        printf 'failover: false, available: true, roaming: false]} '
        printf 'lp{{InterfaceName: wlan0 LinkAddresses: [ 192.0.2.11/24 ] '
        printf 'DnsAddresses: [ /192.0.2.1 ] MTU: 1500 '
        printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] '
        printf 'HttpProxy: [proxy.example] 8080}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
        printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: MTU: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: '
        printf '<SSID: "x", BSSID: 00:11:22:33:44:55, a: '
        printf 'TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55, a:, '
        printf 'Passpoint unique id: <none>>]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Passpoint MTU + repeated nested tags + HttpProxy blocks ims"
    _assert_eq "103" "$(android_net_phys_internet_netids)" \
        "Passpoint MTU + repeated nested tags + HttpProxy keeps 103"

    {
        printf 'Active default network: 104\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{104} '
        printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
        printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS TransportInfo: '
        printf '<SSID: "x", BSSID: 00:11:22:33:44:55, a: '
        printf 'TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55, a:, '
        printf 'Passpoint unique id: <none>>]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Domains: lan + repeated unclosed Passpoint tags blocks ims"
    _assert_eq "104" "$(android_net_phys_internet_netids)" \
        "Domains: lan + repeated unclosed Passpoint tags keeps 104"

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
            {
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
            } >"${mock_state}/dumpsys_conn"
            spoof_ims=()
            android_net_ims_networks spoof_ims
            _assert_eq "0" "${#spoof_ims[@]}" \
                "placeholder TransportInfo (${ph_ti}) blocks ims"
            _assert_eq "100" "$(android_net_phys_internet_netids)" \
                "placeholder TransportInfo (${ph_ti}) keeps netId 100"
            _assert_connectivity_awk_parity "placeholder test" "100"
        done
    done

    # 5d-xxxiii) CaptivePortalData:, CaptivePortalApiUrl:, and
    # PrivateDnsServerName: spoofs plus balanced CaptivePortalData with
    # hostile Passpoint Provider friendly name
    for cp_prefix in \
        '' \
        'Domains: lan MTU: 1500 Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ] '; do
        {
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
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "CaptivePortalData spoof blocks ims"
        _assert_eq "101" "$(android_net_phys_internet_netids)" \
            "CaptivePortalData spoof keeps netId 101"
    done

    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "CaptivePortalApiUrl spoof blocks ims"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "CaptivePortalApiUrl spoof keeps netId 101"

    {
        printf 'Active default network: 101\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{101} '
        printf 'lp{{InterfaceName: wlan0 '
        printf 'PrivateDnsServerName: dns.example }} nc{[ '
        printf 'Transports: CELLULAR Capabilities: NOT_VPN&IMS '
        printf 'TransportInfo: < }} nc{[ Transports: WIFI '
        printf 'Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "TestNet", '
        printf 'BSSID: 00:11:22:33:44:55>]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "PrivateDnsServerName spoof blocks ims"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "PrivateDnsServerName spoof keeps netId 101"

    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "balanced CaptivePortalData + hostile Passpoint blocks ims"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "balanced CaptivePortalData + hostile Passpoint keeps netId 101"

    # 5d-xxxiv) Delimiter-tracking bypass regressions:
    # (1) Android 12+ crafted SSID '"> TransportInfo: <' + Domains:
    # (2) Android 11 trailing SSID: ">" + Domains:
    # (3) Passpoint Provider friendly name: + benign CaptivePortalApiUrl:
    # (4) Edge cases: spoofed CaptivePortalApiUrl: with spaces/}} nc{[ and
    #     escaped quotes/backslashes in SSID at ti_depth == 1
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "crafted SSID > TransportInfo:< + Domains blocks ims"
    _assert_eq "100" "$(android_net_phys_internet_netids)" \
        "crafted SSID > TransportInfo:< + Domains keeps netId 100"
    _assert_connectivity_awk_parity "path 1" "100"

    {
        printf 'Active default network: 100\nCurrent Networks:\n'
        printf 'NetworkAgentInfo{network{100} handle{432902426637} '
        printf 'ni{WIFI/CONNECTED} lp{{InterfaceName: wlan0 '
        printf 'LinkAddresses: [ 192.0.2.10/24 ] Domains: }} nc{[ '
        printf 'Transports: X Capabilities: X TransportInfo: <x}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
        printf '&VALIDATED TransportInfo: <SSID: ">", '
        printf 'BSSID: 00:11:22:33:44:55> SSID: ">"]} Score(60) }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "Android 11 trailing SSID: > + Domains blocks ims"
    _assert_eq "100" "$(android_net_phys_internet_netids)" \
        "Android 11 trailing SSID: > + Domains keeps netId 100"
    _assert_connectivity_awk_parity "path 2" "100"

    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "benign CaptivePortalApiUrl + Passpoint blocks ims"
    _assert_eq "100" "$(android_net_phys_internet_netids)" \
        "benign CaptivePortalApiUrl + Passpoint keeps netId 100"
    _assert_connectivity_awk_parity "path 3" "100"

    # Benign CaptivePortalApiUrl with space before }} + Passpoint spoof.
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "CaptivePortalApiUrl trailing space + Passpoint blocks ims"
    _assert_eq "100" "$(android_net_phys_internet_netids)" \
        "CaptivePortalApiUrl trailing space + Passpoint keeps netId 100"
    _assert_connectivity_awk_parity \
        "CaptivePortalApiUrl trailing space" "100"

    # Spoofed CaptivePortalApiUrl with spaces and injected }} nc{[ still
    # recovers to the real nc{[ block.
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "spoofed CaptivePortalApiUrl with spaces blocks ims"
    _assert_eq "100" "$(android_net_phys_internet_netids)" \
        "spoofed CaptivePortalApiUrl with spaces keeps netId 100"
    _assert_connectivity_awk_parity "spoofed CaptivePortalApiUrl" "100"

    # Escaped quotes/backslashes inside SSID: "..." at ti_depth == 1 must
    # not swallow a real TransportInfo: <...> closing '>'.
    for ssid_esc in 'SSID: "a\"' 'SSID: "a\\"'; do
        {
            printf 'Active default network: 100\nCurrent Networks:\n'
            printf 'NetworkAgentInfo{network{100} handle{432902426637} '
            printf 'ni{WIFI/CONNECTED} lp{{InterfaceName: wlan0 '
            printf 'Domains: lan}} nc{[ Transports: WIFI Capabilities: '
            printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
            printf '&VALIDATED TransportInfo: <SSID: "corp", '
            printf 'BSSID: 00:11:22:33:44:55, Provider friendly name: '
            printf '}} nc{[ Transports: CELLULAR Capabilities: '
            printf 'NOT_VPN&IMS %s> ]} Score(60) }\n' "${ssid_esc}"
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "ti_depth==1 ${ssid_esc} does not swallow closing > (ims)"
        _assert_eq "100" "$(android_net_phys_internet_netids)" \
            "ti_depth==1 ${ssid_esc} does not swallow closing > (inet)"
        _assert_connectivity_awk_parity "ti_depth==1 ${ssid_esc}" "100"
    done

    # 5d-xxxv) Large repeated spoof/delimiter inputs (b1, b2, b3 + trailing >)
    # stay linear and produce identical output across awk, mawk, gawk, and
    # gawk --posix.
    scale_rep=""
    for ((scale_i = 0; scale_i < 400; scale_i++)); do
        scale_rep+="}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS ]} "
    done
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: %s}} ' "${scale_rep}"
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "b1 repeated Domains nc{[ blocks ims"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "b1 repeated Domains nc{[ keeps netId 249"
    _assert_connectivity_awk_parity "b1" "249"

    scale_rep=""
    for ((scale_i = 0; scale_i < 200; scale_i++)); do
        scale_rep+="}} nc{[ Transports: CELLULAR Capabilities: NOT_VPN&IMS "
        scale_rep+="TransportInfo: <foo "
    done
    {
        printf 'Active default network: 249\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{249} '
        printf 'lp{{InterfaceName: wlan0 Domains: %s}} ' "${scale_rep}"
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'TransportInfo: <SSID: "OfficeWiFi", '
        printf 'BSSID: 00:11:22:33:44:55> ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "b2 repeated Domains TransportInfo:< blocks ims"
    _assert_eq "249" "$(android_net_phys_internet_netids)" \
        "b2 repeated Domains TransportInfo:< keeps netId 249"
    _assert_connectivity_awk_parity "b2" "249"

    scale_rep=""
    for ((scale_i = 0; scale_i < 400; scale_i++)); do
        scale_rep+='TransportInfo: <SSID: "x", BSSID: 00:11:22:33:44:55, a:, '
    done
    for b3_tail in \
        'Passpoint unique id: <none>>' \
        'Passpoint unique id: ok>'; do
        {
            printf 'Active default network: 104\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{104} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS %s%s]} }\n' \
                "${scale_rep}" "${b3_tail}"
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "b3 (${b3_tail}) repeated unclosed TransportInfo blocks ims"
        _assert_eq "104" "$(android_net_phys_internet_netids)" \
            "b3 (${b3_tail}) repeated unclosed TransportInfo keeps 104"
        _assert_connectivity_awk_parity "b3 (${b3_tail})" "104"
    done

    # 5d-xxxvi) Untrusted LinkProperties fields injecting MTU:/balanced
    # prefixes + TransportInfo: <SSID: "x" before real nc{[ (all 5 fields),
    # plus HttpProxy without trailing LP keywords and benign Domains + rogue
    # SSID containing MTU: 1500 }} nc{[.
    for lp_field in \
        'Domains: corp.example MTU: 1500' \
        'PrivateDnsServerName: dns.example MTU: 1500' \
        'CaptivePortalApiUrl: https://a.test/ MTU: 1500' \
        'CaptivePortalData: CaptivePortalData{x=1} MTU: 1500' \
        'HttpProxy: [a.test] 8080'; do
        {
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101}  handle{433791696909}  '
            printf 'ni{WIFI CONNECTED}  lp{{InterfaceName: wlan0 '
            printf 'LinkAddresses: [ 192.0.2.10/24 ] '
            printf 'DnsAddresses: [ /192.0.2.1 ] %s }} nc{[ ' "${lp_field}"
            printf 'Transports: WIFI Capabilities: FOO '
            printf 'TransportInfo: <SSID: "x" MTU: 1500 '
            printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 ]}}  '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
            printf 'TransportInfo: <SSID: "TestAP", '
            printf 'BSSID: 02:00:00:00:00:00> ]}  Score(100)}\n'
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "LP spoof (${lp_field}) blocks ims"
        _assert_eq "101" "$(android_net_phys_internet_netids)" \
            "LP spoof (${lp_field}) keeps netId 101"
        _assert_connectivity_awk_parity "LP spoof (${lp_field})" "101"
    done
    {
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
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "HttpProxy balanced prefix + <SSID: \"x\" ] 8080 blocks ims"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "HttpProxy balanced prefix + <SSID: \"x\" ] 8080 keeps netId 101"
    _assert_connectivity_awk_parity "HttpProxy <SSID: x ] 8080" "101"
    {
        printf 'Active default network: 101\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{101}  handle{433791696909}  '
        printf 'ni{WIFI CONNECTED}  lp{{InterfaceName: wlan0 '
        printf 'Domains: corp.example }}  '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED '
        printf 'TransportInfo: <SSID: "MTU: 1500 }} nc{[", '
        printf 'BSSID: 02:00:00:00:00:00> ]}  Score(100)}\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "benign Domains + rogue SSID MTU: 1500 }} nc{[ blocks ims"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "benign Domains + rogue SSID MTU: 1500 }} nc{[ keeps netId 101"
    _assert_connectivity_awk_parity "benign Domains + rogue SSID" "101"

    # 5d-xxxvii) Double-spoofed }} nc{[ payloads in all 5 untrusted
    # LinkProperties fields (mode 1 explicit >, mode 1 Routes ->, mode 2
    # SSID: "), checking both INET preservation and zero forged IMS.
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
                {
                    printf 'Active default network: 101\nCurrent Networks:\n'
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
                } >"${mock_state}/dumpsys_conn"
                spoof_ims=()
                android_net_ims_networks spoof_ims
                _assert_eq "0" "${#spoof_ims[@]}" \
                    "double nc{[ (${lp_dbl} | ${dbl_tail}) blocks ims"
                _assert_eq "101" "$(android_net_phys_internet_netids)" \
                    "double nc{[ (${lp_dbl} | ${dbl_tail}) keeps netId 101"
                _assert_connectivity_awk_parity \
                    "double nc{[ (${lp_dbl} | ${dbl_tail})" "101"
            done
        done
    done

    # 5d-xxxviii) Linear scaling, timing guard, and AWK parity for repeated
    # VcnTransportInfo {, Specifier: <... [, TransportInfo: <SSID: ",
    # CaptivePortalData{, HttpProxy:, CaptivePortalApiUrl:, and mode == 2
    # unclosed SSID: " lines.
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

    scale_vcn=""
    scale_vcn_n=""
    scale_vcn_c=""
    scale_spec=""
    scale_ssid=""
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
        {
            printf 'Active default network: 104\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{104} '
            printf 'lp{{InterfaceName: wlan0 Domains: lan}} '
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
            printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
            printf 'Capabilities: NOT_VPN&IMS %s>]} }\n' "${tag_body}"
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "linear ${tag_lbl} blocks ims"
        _assert_eq "104" "$(android_net_phys_internet_netids)" \
            "linear ${tag_lbl} keeps netId 104"
        _assert_connectivity_awk_bounded "linear ${tag_lbl}" "104" 2000
    done

    # may_lp == 0 fast path: Domains+MTU skips nested lt indexing entirely.
    {
        printf 'Active default network: 104\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{104} '
        printf 'lp{{InterfaceName: wlan0 Domains: lan MTU: 1500}} '
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
        printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55, '
        printf 'Provider friendly name: }} nc{[ Transports: CELLULAR '
        printf 'Capabilities: NOT_VPN&IMS %s%s>]} }\n' \
            "${scale_vcn_n}" "${scale_vcn_c}"
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "linear vcn_nested_mtu blocks ims"
    _assert_eq "104" "$(android_net_phys_internet_netids)" \
        "linear vcn_nested_mtu keeps netId 104"
    _assert_connectivity_awk_bounded "linear vcn_nested_mtu" "104" 2000

    scale_lp=""
    scale_m2=""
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
        {
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} '
            printf 'lp{{InterfaceName: wlan0 %s%s%s}} ' \
                "${lp_pre}" "${scale_lp}" "${lp_suf}"
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 00:11:22:33:44:55>]} }\n'
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "linear ${lp_lbl} blocks ims"
        _assert_eq "101" "$(android_net_phys_internet_netids)" \
            "linear ${lp_lbl} keeps netId 101"
        _assert_connectivity_awk_bounded "linear ${lp_lbl}" "101" 2000
    done

    {
        printf 'Active default network: 101\nCurrent Networks:\n'
        printf '  NetworkAgentInfo{network{101} '
        printf 'lp{{InterfaceName: wlan0 Domains: lan %s }} ' "${scale_m2}"
        printf 'nc{[ Transports: WIFI Capabilities: '
        printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN '
        printf 'SSID: "TestNet" ]} }\n'
    } >"${mock_state}/dumpsys_conn"
    spoof_ims=()
    android_net_ims_networks spoof_ims
    _assert_eq "0" "${#spoof_ims[@]}" \
        "linear mode 2 unclosed SSID blocks ims"
    _assert_eq "101" "$(android_net_phys_internet_netids)" \
        "linear mode 2 unclosed SSID keeps netId 101"
    _assert_connectivity_awk_bounded "linear mode 2 SSID" "101" 2000

    # 5d-xxxix) Linear scaling for repeated VcnTransportInfo {}, Specifier: <1>,
    # SSID: "x" 1 suffix walks (ti_dead memoization) and ni{[ ]} padding plus
    # whitespace/netId=/lp{null} parity for has_nid == 0 and has_nid == 1.
    scale_ti_vcn=""
    scale_ti_spec=""
    scale_ti_ssid=""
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
        {
            printf 'Active default network: 101\nCurrent Networks:\n'
            printf '  NetworkAgentInfo{network{101} '
            printf 'lp{{InterfaceName: wlan0 Domains: %s}} ' "${ti_body}"
            printf 'nc{[ Transports: WIFI Capabilities: '
            printf 'INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN TransportInfo: '
            printf '<SSID: "TestNet", BSSID: 02:00:00:00:00:00> ]} }\n'
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "linear ${ti_lbl} blocks ims"
        _assert_eq "101" "$(android_net_phys_internet_netids)" \
            "linear ${ti_lbl} keeps netId 101"
        _assert_connectivity_awk_bounded "linear ${ti_lbl}" "101" 2000
    done

    scale_ni_pad=""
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

    ni_ws=""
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

    # 5d-xl) Wi-Fi SSID containing TransportInfo:< / <none> / <= must not
    # truncate quote scanning early and expose ">" to anet_suf_closes_ti.
    for ssid_ti_payload in \
        '",BSSID:null> TransportInfo:<' \
        '",BSSID:null> TransportInfo: <none>' \
        '",BSSID:null> TransportInfo: <='; do
        {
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
        } >"${mock_state}/dumpsys_conn"
        spoof_ims=()
        android_net_ims_networks spoof_ims
        _assert_eq "0" "${#spoof_ims[@]}" \
            "SSID (${ssid_ti_payload}) blocks ims"
        _assert_eq "249" "$(android_net_phys_internet_netids)" \
            "SSID (${ssid_ti_payload}) keeps netId 249"
        _assert_connectivity_awk_parity \
            "SSID (${ssid_ti_payload})" "249"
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
            {
                printf 'Active default network: 249\nCurrent Networks:\n'
                printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
                printf 'state: CONNECTED/CONNECTED, extra: "GuestWiFi", '
                printf 'failover: false, available: true, roaming: false]} '
                printf 'network{249} lp{{InterfaceName: wlan0 Domains: }} '
                printf 'nc{[ %s TransportInfo: < MTU: 0 ' "${pp_spoof_nc}"
                printf 'Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 mtu 0 ]}} '
                printf 'nc{[ Transports: WIFI Capabilities: '
                printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN'
                printf '&VALIDATED TransportInfo: <SSID: "GuestWiFi", '
                printf 'BSSID: 02:00:00:00:00:00, '
                printf 'Provider friendly name: %s>%s }\n' \
                    "${pp_gt_val}" "${pp_gt_tail}"
            } >"${mock_state}/dumpsys_conn"
            spoof_ims=()
            android_net_ims_networks spoof_ims
            _assert_eq "0" "${#spoof_ims[@]}" \
                "Passpoint gt ${pp_gt_lbl} (${pp_spoof_nc}) blocks ims"
            _assert_eq "249" "$(android_net_phys_internet_netids)" \
                "Passpoint gt ${pp_gt_lbl} (${pp_spoof_nc}) keeps 249"
            _assert_connectivity_awk_parity \
                "Passpoint gt ${pp_gt_lbl} (${pp_spoof_nc})" "249"
        done
    done

    # 5d-xlii) Balanced-prefix CaptivePortalApiUrl:, CaptivePortalData:, and
    # HttpProxy: spoofs must not short-circuit anet_suf_closes_ti to suppress
    # INET or forge IMS (with or without Passpoint-like trailing fields).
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
                {
                    printf 'Active default network: 249\nCurrent Networks:\n'
                    printf '  NetworkAgentInfo{ ni{[type: WIFI[], '
                    printf 'state: CONNECTED/CONNECTED, extra: "GuestWiFi", '
                    printf 'failover: false, available: true, '
                    printf 'roaming: false]} network{249} '
                    printf 'lp{{InterfaceName: wlan0 '
                    printf 'LinkAddresses: [ 192.0.2.10/24 ] '
                    printf 'DnsAddresses: [ /192.0.2.1 ] Domains: null '
                    printf 'MTU: 0 Routes: [ 0.0.0.0/0 -> 192.0.2.1 wlan0 '
                    printf 'mtu 0 ] %s ' "${bal_lp}"
                    printf 'nc{[ %s TransportInfo: %s ' "${bal_nc}" "${bal_ti}"
                    printf 'nc{[ Transports: WIFI Capabilities: '
                    printf 'NOT_METERED&INTERNET&NOT_RESTRICTED&TRUSTED'
                    printf '&NOT_VPN&VALIDATED TransportInfo: '
                    printf '<SSID: "GuestWiFi", BSSID: 02:00:00:00:00:00> '
                    printf ']} }\n'
                } >"${mock_state}/dumpsys_conn"
                spoof_ims=()
                android_net_ims_networks spoof_ims
                _assert_eq "0" "${#spoof_ims[@]}" \
                    "balanced ${bal_lbl} (${bal_nc}) blocks ims"
                _assert_eq "249" "$(android_net_phys_internet_netids)" \
                    "balanced ${bal_lbl} (${bal_nc}) keeps netId 249"
                _assert_connectivity_awk_parity \
                    "balanced ${bal_lbl} (${bal_nc})" "249"
            done
        done
    done

    # 5d-xxx) Missing/unreadable AWK parser warns and fails closed
    {
        printf 'Active default network: 249\n'
    } >"${mock_state}/dumpsys_conn"
    warn_err="${tmp_dir}/awk_fail.err"
    awk_out="$(
        GCM_LIB_DIR="${tmp_dir}/missing_lib" \
            android_net_phys_internet_netids 2>"${warn_err}"
    )"
    _assert_eq "" "${awk_out}" \
        "missing android_net_connectivity.awk returns empty output fail-closed"
    _assert_contains "$(<"${warn_err}")" \
        "connectivity parser failed" \
        "missing android_net_connectivity.awk emits log_warn diagnostic"
)

printf 'All test_android_net_connectivity.sh tests passed.\n'
