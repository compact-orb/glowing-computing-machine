#pragma once

#include <cstddef>
#include <optional>
#include <string_view>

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
    int p2p_port = 0;
    std::size_t max_sse_clients = 128;
    std::size_t max_sse_queue_bytes = 256 * 1024;
    int ping_interval_sec = 20;
    int sse_max_age_sec = 0;
    int http_write_timeout_ms = 15000;
    double rate_limit_rps = 10.0;
    double rate_limit_burst = 30.0;
};

} // namespace gcm
