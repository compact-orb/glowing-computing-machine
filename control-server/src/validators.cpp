#include "validators.hpp"

#include "crypto.hpp"

#include <arpa/inet.h>
#include <openssl/evp.h>

#include <charconv>

namespace gcm {

namespace {

constexpr std::uint32_t kRfc2544Base = 0xC6120000U; // 198.18.0.0
constexpr std::uint32_t kRfc2544Mask = 0xFFFE0000U; // /15

bool is_valid_unicast_ipv4_value(std::uint32_t ip) {
    std::uint32_t first_octet = (ip >> 24) & 0xFFU;
    if (first_octet == 0 || first_octet == 127 || first_octet >= 224) {
        return false;
    }
    if ((ip & 0xFFFF0000U) == 0xA9FE0000U) { // 169.254.0.0/16 link-local
        return false;
    }
    return true;
}

bool is_valid_sni_host(std::string_view host) {
    if (host.empty() || host.size() > 253) {
        return false;
    }
    std::size_t pos = 0;
    while (pos < host.size()) {
        std::size_t dot = host.find('.', pos);
        if (dot == std::string_view::npos) {
            dot = host.size();
        }
        std::size_t len = dot - pos;
        if (len == 0 || len > 63 || host[pos] == '-' ||
            host[dot - 1] == '-') {
            return false;
        }
        for (std::size_t i = pos; i < dot; ++i) {
            unsigned char c = static_cast<unsigned char>(host[i]);
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-';
            if (!ok) {
                return false;
            }
        }
        pos = dot + 1;
        if (pos == host.size()) {
            return false;
        }
    }
    return true;
}

} // namespace

bool validate_endpoint(const std::optional<std::string> &endpoint_ip,
                       const std::optional<int> &endpoint_port,
                       EndpointMode endpoint_mode,
                       std::string *err_code, std::string *err_msg) {
    if (endpoint_ip.has_value() != endpoint_port.has_value()) {
        *err_code = "invalid_endpoint";
        *err_msg = "endpoint_ip and endpoint_port must both be set or null";
        return false;
    }
    if (endpoint_ip.has_value()) {
        bool ip_ok = (endpoint_mode == EndpointMode::kDirect)
                         ? is_public_unicast_ipv4(*endpoint_ip)
                         : is_valid_unicast_ipv4(*endpoint_ip);
        if (!ip_ok || *endpoint_port < 1 || *endpoint_port > 65535) {
            *err_code = "invalid_endpoint";
            *err_msg = (endpoint_mode == EndpointMode::kDirect)
                           ? "Invalid direct-WAN endpoint IP or port"
                           : "Invalid endpoint IP or port";
            return false;
        }
    }
    return true;
}

bool parse_ipv4(std::string_view text, std::uint32_t *out) {
    if (text.empty() || text.size() > 15) {
        return false;
    }
    std::string s(text);
    struct in_addr addr{};
    if (inet_pton(AF_INET, s.c_str(), &addr) != 1) {
        return false;
    }
    std::uint32_t host_ip = ntohl(addr.s_addr);
    if (format_ipv4(host_ip) != text) {
        return false;
    }
    if (out) {
        *out = host_ip;
    }
    return true;
}

std::string format_ipv4(std::uint32_t ip) {
    struct in_addr addr{};
    addr.s_addr = htonl(ip);
    char buf[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
        return {};
    }
    return std::string(buf);
}

std::string_view endpoint_mode_to_string(EndpointMode mode) {
    return (mode == EndpointMode::kDirect) ? "direct" : "epf";
}

std::optional<EndpointMode> parse_endpoint_mode(std::string_view text) {
    if (text == "epf") {
        return EndpointMode::kEpf;
    }
    if (text == "direct") {
        return EndpointMode::kDirect;
    }
    return std::nullopt;
}

bool is_valid_unicast_ipv4(std::string_view text) {
    std::uint32_t ip = 0;
    return parse_ipv4(text, &ip) && is_valid_unicast_ipv4_value(ip);
}

bool is_public_unicast_ipv4(std::string_view text) {
    std::uint32_t ip = 0;
    if (!parse_ipv4(text, &ip) || !is_valid_unicast_ipv4_value(ip)) {
        return false;
    }
    if ((ip & 0xFF000000U) == 0x0A000000U) { // 10.0.0.0/8
        return false;
    }
    if ((ip & 0xFFF00000U) == 0xAC100000U) { // 172.16.0.0/12
        return false;
    }
    if ((ip & 0xFFFF0000U) == 0xC0A80000U) { // 192.168.0.0/16
        return false;
    }
    if ((ip & 0xFFC00000U) == 0x64400000U) { // 100.64.0.0/10 CGNAT
        return false;
    }
    if ((ip & 0xFFFE0000U) == 0xC6120000U) { // 198.18.0.0/15 RFC 2544
        return false;
    }
    if ((ip & 0xFFFFFF00U) == 0xC0000000U) { // 192.0.0.0/24 IETF protocol
        return false;
    }
    return true;
}

bool parse_rfc2544_subnet(std::string_view cidr, SubnetRange *out,
                          std::string *err_msg) {
    auto slash = cidr.find('/');
    if (slash == std::string_view::npos || slash == 0 ||
        slash + 1 >= cidr.size()) {
        if (err_msg) *err_msg = "Subnet must be in IPv4 CIDR notation";
        return false;
    }
    std::uint32_t net = 0;
    if (!parse_ipv4(cidr.substr(0, slash), &net)) {
        if (err_msg) *err_msg = "Invalid IPv4 address in subnet";
        return false;
    }
    int prefix = -1;
    auto psv = cidr.substr(slash + 1);
    auto res = std::from_chars(psv.data(), psv.data() + psv.size(), prefix);
    if (res.ec != std::errc() || res.ptr != psv.data() + psv.size() ||
        prefix < 15 || prefix > 29) {
        if (err_msg) *err_msg = "Subnet prefix must be /15../29";
        return false;
    }
    std::uint32_t host_mask = (1ULL << (32 - prefix)) - 1U;
    std::uint32_t netmask = ~host_mask;
    if ((net & host_mask) != 0) {
        if (err_msg) *err_msg = "Subnet address has host bits set";
        return false;
    }
    if ((net & kRfc2544Mask) != kRfc2544Base) {
        if (err_msg) *err_msg = "Subnet must fall inside 198.18.0.0/15";
        return false;
    }
    if (out) {
        out->network = net;
        out->netmask = netmask;
        out->first_host = net + 2; // Keep .1 unused to avoid gateway clash
        out->last_host = (net | host_mask) - 1;
    }
    return true;
}

bool is_valid_device_id(std::string_view id) {
    if (id.empty() || id.size() > 63 || id.front() == '-' ||
        id.back() == '-') {
        return false;
    }
    for (unsigned char c : id) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool is_valid_dns_domain(std::string_view dom) {
    if (dom.empty() || dom.size() > 253 || dom == "local" ||
        (dom.size() > 6 && dom.substr(dom.size() - 6) == ".local")) {
        return false;
    }
    std::size_t pos = 0;
    while (pos < dom.size()) {
        auto dot = dom.find('.', pos);
        std::string_view lbl =
            (dot == std::string_view::npos)
                ? dom.substr(pos)
                : dom.substr(pos, dot - pos);
        if (!is_valid_device_id(lbl)) {
            return false;
        }
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
        if (pos == dom.size()) {
            return false;
        }
    }
    return true;
}

bool is_valid_dns_upstream(std::string_view entry) {
    if (entry.empty() || entry.size() > 256) {
        return false;
    }
    auto hash = entry.find('#');
    if (hash == std::string_view::npos || hash == 0 ||
        hash + 1 >= entry.size()) {
        return false;
    }
    std::string_view hp = entry.substr(0, hash);
    std::string_view sni = entry.substr(hash + 1);
    if (!is_valid_sni_host(sni)) {
        return false;
    }
    auto at = hp.find('@');
    if (at == std::string_view::npos || at == 0 || at + 1 >= hp.size()) {
        return false;
    }
    std::string_view ip = hp.substr(0, at);
    std::string_view port_sv = hp.substr(at + 1);
    int port = 0;
    auto pr = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(),
                              port);
    if (pr.ec != std::errc() || pr.ptr != port_sv.data() + port_sv.size() ||
        port < 1 || port > 65535) {
        return false;
    }
    if (!ip.empty() && ip.front() == '[' && ip.back() == ']' && ip.size() > 2) {
        ip = ip.substr(1, ip.size() - 2);
    }
    struct in6_addr a6 {};
    std::string ip_str(ip);
    return parse_ipv4(ip) || ::inet_pton(AF_INET6, ip_str.c_str(), &a6) == 1;
}

bool is_valid_wg_pubkey(std::string_view b64) {
    if (b64.size() != 44 || b64[43] != '=') {
        return false;
    }
    // RFC 4648 canonical base64 for 32 bytes requires 2 zero padding bits.
    static constexpr std::string_view kCanonicalLast = "AEIMQUYcgkosw048";
    if (kCanonicalLast.find(b64[42]) == std::string_view::npos) {
        return false;
    }
    for (std::size_t i = 0; i < 43; ++i) {
        unsigned char c = static_cast<unsigned char>(b64[i]);
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '+' || c == '/';
        if (!ok) {
            return false;
        }
    }
    unsigned char out[48] = {};
    int decoded = EVP_DecodeBlock(
        out, reinterpret_cast<const unsigned char *>(b64.data()), 44);
    if (decoded < 0) {
        return false;
    }
    return decoded == 33 || decoded == 32;
}

std::string sanitize_request_id(std::string_view raw) {
    std::string out;
    out.reserve(64);
    for (unsigned char c : raw) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (ok) {
            out.push_back(static_cast<char>(c));
            if (out.size() == 64) {
                break;
            }
        }
    }
    if (out.empty()) {
        return random_hex_token(8);
    }
    return out;
}

} // namespace gcm
