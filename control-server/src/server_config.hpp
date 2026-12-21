#pragma once

#include <cstddef>
#include <optional>
#include <string_view>

#include "config_defaults.hpp"
#include "crypto.hpp"
#include "json_codec.hpp"

namespace gcm {

bool verify_secret(std::string_view candidate, std::string_view plain_secret,
                   const std::optional<SecretDigest> &prehashed_digest);

struct ServerConfig {
    SecretString control_secret;
    SecretString bootstrap_secret;
    std::optional<SecretDigest> control_secret_digest;
    std::optional<SecretDigest> bootstrap_secret_digest;

    bool prepare_secret_digests();
    bool verify_control_secret(std::string_view candidate) const;
    bool verify_bootstrap_secret(std::string_view candidate) const;

    DnsPolicy dns;
    int p2p_port = kDefaultP2pPort;
    std::size_t max_sse_clients = kDefaultMaxSseClients;
    std::size_t max_sse_queue_bytes = kDefaultMaxSseQueueBytes;
    int ping_interval_sec = kDefaultPingIntervalSec;
    int sse_max_age_sec = kDefaultSseMaxAgeSec;
    int http_write_timeout_ms = kDefaultHttpWriteTimeoutMs;
    double rate_limit_rps = kDefaultRateLimitRps;
    double rate_limit_burst = kDefaultRateLimitBurst;
};

} // namespace gcm
