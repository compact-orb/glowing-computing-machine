#include "json_codec.hpp"

#include <utility>

namespace gcm {

nlohmann::json peer_to_json(const PeerRecord &p) {
    nlohmann::json obj = {
        {"device_id", p.device_id},
        {"wg_p2p_pubkey", p.wg_p2p_pubkey},
        {"assigned_ip", p.assigned_ip},
        {"endpoint_ip", nullptr},
        {"endpoint_port", nullptr},
    };
    if (p.endpoint_ip.has_value() && p.endpoint_port.has_value()) {
        obj["endpoint_ip"] = *p.endpoint_ip;
        obj["endpoint_port"] = *p.endpoint_port;
    }
    return obj;
}

nlohmann::json peers_to_json(const std::vector<PeerRecord> &peers) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto &p : peers) {
        arr.push_back(peer_to_json(p));
    }
    return arr;
}

nlohmann::json dns_policy_to_json(const DnsPolicy &dns) {
    return {
        {"domain", dns.domain},
        {"upstreams", dns.upstreams},
    };
}

nlohmann::json snapshot_to_json(const Snapshot &s, const DnsPolicy *dns,
                                int p2p_port) {
    nlohmann::json j = {
        {"schema_version", 1},
        {"revision", s.revision},
        {"peers", peers_to_json(s.peers)},
    };
    if (dns != nullptr) {
        j["dns"] = dns_policy_to_json(*dns);
    }
    if (p2p_port > 0) {
        j["p2p_port"] = p2p_port;
    } else {
        j["p2p_port"] = nullptr;
    }
    return j;
}

} // namespace gcm
