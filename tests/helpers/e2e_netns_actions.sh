#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

action="${1:?action required}"
shift

case "${action}" in
setup_wg_peer)
    iface="${1:?iface required}"
    key_file="${2:?key file required}"
    peer_pub="${3:?peer pubkey required}"
    psk_file="${4:?psk file required}"
    allowed_ip="${5:?allowed ip required}"
    local_addr="${6:?local addr required}"
    lo_addr="${7:-}"

    ip link add "${iface}" type wireguard
    wg set "${iface}" listen-port 51820 private-key "${key_file}" \
        peer "${peer_pub}" preshared-key "${psk_file}" \
        allowed-ips "${allowed_ip}"
    if [[ -n "${lo_addr}" ]]; then
        ip addr add "${lo_addr}" dev lo
    fi
    ip addr add "${local_addr}" dev "${iface}"
    ip link set "${iface}" up
    ip route add "${allowed_ip}" dev "${iface}"
    ;;
verify_init)
    repo="${1:?repo required}"
    tmp_dir="${2:?tmp_dir required}"
    mapfile -t _peers < <(wg show wg-p2p peers)
    ((${#_peers[@]} == 2))
    mtu_line=$(ip link show dev wg-p2p)
    [[ "${mtu_line}" =~ mtu[[:space:]]+([0-9]+) ]]
    mtu_p2p="${BASH_REMATCH[1]}"
    [[ "${mtu_p2p}" -eq 1290 ]]
    r_dns=$(ip route get 10.255.255.3)
    [[ "${r_dns}" == *"dev ws-inet"* ]]
    r_ex=$(ip route get 172.31.50.1)
    [[ "${r_ex}" == *"dev veth_cli1"* ]]
    api_set=$(nft list set inet gcm api_ips)
    [[ "${api_set}" != *"172.30.0.1"* ]]
    st_j=$("${repo}/bin/gcm" --config-dir "${tmp_dir}/cfg" \
        --state-dir "${tmp_dir}/st" status --json)
    d_before=$(jq -r ".firewall.output_drop_packets" <<<"${st_j}")
    timeout 1 bash -c "echo hi > /dev/udp/172.31.50.1/53" 2>/dev/null || true
    st_j2=$("${repo}/bin/gcm" --config-dir "${tmp_dir}/cfg" \
        --state-dir "${tmp_dir}/st" status --json)
    d_after=$(jq -r ".firewall.output_drop_packets" <<<"${st_j2}")
    ((d_after > d_before))
    jq --exit-status '.schema_version == 1 and .ws_inet.up == true and
        .ws_p2p.up == true and .firewall.api_ips_count == 0' \
        <<<"${st_j2}" >/dev/null
    [[ "${st_j2}" != *"e2e-sess"* ]]
    GCM_SKIP_RESOLVECTL=1 "${repo}/bin/gcm" \
        --config-dir "${tmp_dir}/cfg" \
        --state-dir "${tmp_dir}/st" doctor >/dev/null
    ;;
verify_gw_flip)
    ping -c 1 -W 1 172.31.50.1 >/dev/null
    ip route replace default via 172.30.2.1 dev veth_cli2
    r_ex2=$(ip route get 172.31.50.1)
    [[ "${r_ex2}" == *"via 172.30.2.1"* ]]
    ping -c 1 -W 1 172.31.50.1 >/dev/null
    ip route replace default via 172.30.0.1 dev veth_cli1
    ;;
*)
    printf 'Unknown e2e_netns_actions action: %s\n' "${action}" >&2
    exit 2
    ;;
esac
