#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "config_defaults.hpp"

namespace gcm {

struct PeerRecord {
    std::string device_id;
    std::string wg_p2p_pubkey;
    std::string assigned_ip;
    std::optional<std::string> endpoint_ip;
    std::optional<int> endpoint_port;
};

struct DnsPolicy {
    std::string domain{kDefaultDnsDomain};
    std::vector<std::string> upstreams{kDefaultDnsUpstreams.begin(),
                                       kDefaultDnsUpstreams.end()};
};

struct Snapshot {
    std::int64_t revision = 0;
    std::vector<PeerRecord> peers;
    std::unordered_map<std::string, std::string> active_token_hashes;
};

nlohmann::json peer_to_json(const PeerRecord &p);
nlohmann::json peers_to_json(const std::vector<PeerRecord> &peers);
nlohmann::json dns_policy_to_json(const DnsPolicy &dns);
nlohmann::json snapshot_to_json(const Snapshot &s,
                                const DnsPolicy *dns = nullptr,
                                int p2p_port = 0);

} // namespace gcm
