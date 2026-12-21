#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

namespace gcm {

struct PeerRecord {
    std::string device_id;
    std::string wg_p2p_pubkey;
    std::string assigned_ip;
    std::optional<std::string> endpoint_ip;
    std::optional<int> endpoint_port;
};

struct DnsPolicy {
    std::string domain = "gcm.internal";
    std::vector<std::string> upstreams = {
        "1.1.1.1@853#cloudflare-dns.com",
        "9.9.9.9@853#dns.quad9.net",
    };
};

struct Snapshot {
    std::int64_t revision = 0;
    std::vector<PeerRecord> peers;
    std::unordered_map<std::string, std::string> active_token_hashes;
};

nlohmann::json peer_to_json(const PeerRecord &p);
nlohmann::json dns_policy_to_json(const DnsPolicy &dns);
nlohmann::json snapshot_to_json(const Snapshot &s,
                                const DnsPolicy *dns = nullptr,
                                int p2p_port = 0);

} // namespace gcm
