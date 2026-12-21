#pragma once

#include <array>
#include <cstddef>
#include <string_view>

namespace gcm {

inline constexpr std::string_view kDefaultDbPath =
    "/var/lib/gcm-control/control.db";
inline constexpr std::string_view kDefaultSocketPath =
    "/run/gcm-control/control.sock";
inline constexpr std::string_view kDefaultSubnetCidr = "198.19.240.0/24";
inline constexpr std::string_view kDefaultDnsDomain = "gcm.internal";
inline constexpr std::array<std::string_view, 2> kDefaultDnsUpstreams = {
    "1.1.1.1@853#cloudflare-dns.com",
    "9.9.9.9@853#dns.quad9.net",
};

inline constexpr std::string_view kDefaultSecretDir = "/etc/gcm-control";
inline constexpr std::string_view kDefaultBootstrapSecretPath =
    "/etc/gcm-control/bootstrap.secret";
inline constexpr std::string_view kDefaultControlSecretPath =
    "/etc/gcm-control/control.secret";

inline constexpr int kDefaultP2pPort = 0;
inline constexpr std::size_t kDefaultMaxSseClients = 128;
inline constexpr std::size_t kDefaultMaxSseQueueBytes = 256 * 1024;
inline constexpr int kDefaultPingIntervalSec = 20;
inline constexpr int kDefaultSseMaxAgeSec = 0;
inline constexpr int kDefaultHttpWriteTimeoutMs = 15000;
inline constexpr double kDefaultRateLimitRps = 10.0;
inline constexpr double kDefaultRateLimitBurst = 30.0;

} // namespace gcm
