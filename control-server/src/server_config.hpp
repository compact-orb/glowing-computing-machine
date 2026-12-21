#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#include "crypto.hpp"
#include "json_codec.hpp"

namespace gcm {

void cleanse_string(std::string *s);

bool verify_secret(std::string_view candidate, std::string_view plain_secret,
                   const std::optional<Sha256Digest> &prehashed_digest);

struct ServerConfig {
    ServerConfig() = default;
    ~ServerConfig();
    ServerConfig(const ServerConfig &) = default;
    ServerConfig &operator=(const ServerConfig &) = default;
    ServerConfig(ServerConfig &&) noexcept = default;
    ServerConfig &operator=(ServerConfig &&) noexcept = default;

    std::string control_secret;
    std::string bootstrap_secret;
    std::optional<Sha256Digest> control_secret_digest;
    std::optional<Sha256Digest> bootstrap_secret_digest;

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
