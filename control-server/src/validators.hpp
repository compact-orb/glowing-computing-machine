#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace gcm {

enum class EndpointMode { kEpf, kDirect };

std::string_view endpoint_mode_to_string(EndpointMode mode);
std::optional<EndpointMode> parse_endpoint_mode(std::string_view text);

struct SubnetRange {
    std::uint32_t network = 0;
    std::uint32_t netmask = 0;
    std::uint32_t first_host = 0;  // skips .0 network and .1 gateway slot
    std::uint32_t last_host = 0;   // skips broadcast
};

bool parse_ipv4(std::string_view text, std::uint32_t *out = nullptr);
std::string format_ipv4(std::uint32_t ip);
bool is_valid_unicast_ipv4(std::string_view text);
bool is_public_unicast_ipv4(std::string_view text);
bool parse_rfc2544_subnet(std::string_view cidr, SubnetRange *out,
                          std::string *err_msg);
bool is_valid_device_id(std::string_view id);
bool is_valid_dns_domain(std::string_view dom);
bool is_valid_dns_upstream(std::string_view entry);
bool is_valid_wg_pubkey(std::string_view b64);
bool validate_endpoint(const std::optional<std::string> &endpoint_ip,
                       const std::optional<int> &endpoint_port,
                       EndpointMode endpoint_mode,
                       std::string *err_code, std::string *err_msg);
inline constexpr const char *kDeviceMismatchCode = "device_mismatch";
inline constexpr const char *kDeviceMismatchMessage =
    "device_id does not match bearer token";

inline bool has_device_id_mismatch(
    const std::optional<std::string> &req_device_id,
    std::string_view auth_device_id) {
    return req_device_id.has_value() && *req_device_id != auth_device_id;
}

std::string sanitize_request_id(std::string_view raw);

} // namespace gcm
