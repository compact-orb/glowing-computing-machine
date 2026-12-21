#include "http_parsing.hpp"

#include <cctype>
#include <charconv>
#include <utility>

namespace gcm {
namespace {

std::pair<std::optional<std::string_view>, std::size_t> read_x_real_ip_header(
    const http::request<http::string_body> &req) {
    const std::size_t count = req.count("X-Real-IP");
    if (count == 0) {
        return {std::nullopt, 0};
    }
    auto it = req.find("X-Real-IP");
    if (it == req.end()) {
        return {std::nullopt, 0};
    }
    return {to_sv(it->value()), count};
}

} // namespace

std::optional<nlohmann::json> parse_json_bounded(std::string_view body) {
    DepthGuardSax sax;
    if (!nlohmann::json::sax_parse(body, &sax,
                                   nlohmann::json::input_format_t::json,
                                   false)) {
        return std::nullopt;
    }
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        return std::nullopt;
    }
    return j;
}

std::optional<HttpError> parse_optional_device_id_body(
    std::string_view body, bool allow_empty_body,
    ParsedOptionalDeviceBody *out) {
    *out = ParsedOptionalDeviceBody{};
    if (allow_empty_body && body.empty()) {
        return std::nullopt;
    }
    auto parsed = parse_json_bounded(body);
    if (!parsed.has_value()) {
        return HttpError{http::status::bad_request, "bad_request",
                         "Body must be a bounded JSON object"};
    }
    const nlohmann::json &j = *parsed;
    if (j.contains("device_id") && !j["device_id"].is_null()) {
        if (!j["device_id"].is_string()) {
            return HttpError{http::status::bad_request, "bad_request",
                             "device_id must be a string"};
        }
        out->device_id = j["device_id"].get<std::string>();
    }
    out->json = std::move(*parsed);
    return std::nullopt;
}

std::string_view to_sv(beast::string_view sv) {
    return std::string_view(sv.data(), sv.size());
}

std::string_view strip_query(std::string_view target) {
    auto q = target.find('?');
    return (q == std::string_view::npos) ? target : target.substr(0, q);
}

std::optional<std::string_view> extract_bearer_token(
    std::string_view auth_header) {
    constexpr std::string_view kPrefix = "Bearer";
    if (auth_header.size() <= kPrefix.size() + 1) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < kPrefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(auth_header[i])) !=
            std::tolower(static_cast<unsigned char>(kPrefix[i]))) {
            return std::nullopt;
        }
    }
    if (auth_header[kPrefix.size()] != ' ') {
        return std::nullopt;
    }
    std::string_view tok = auth_header.substr(kPrefix.size() + 1);
    while (!tok.empty() && tok.front() == ' ') {
        tok.remove_prefix(1);
    }
    if (tok.empty()) {
        return std::nullopt;
    }
    return tok;
}

std::optional<std::string_view> extract_bearer_token(
    const http::request<http::string_body> &req) {
    auto it = req.find(http::field::authorization);
    if (it == req.end()) {
        return std::nullopt;
    }
    return extract_bearer_token(to_sv(it->value()));
}

bool parse_optional_port_int(const nlohmann::json &val, int *out) {
    if (!val.is_number_integer()) {
        return false;
    }
    if (val.is_number_unsigned()) {
        auto u = val.get<std::uint64_t>();
        *out = (u >= 1 && u <= 65535) ? static_cast<int>(u) : 0;
        return true;
    }
    auto s = val.get<std::int64_t>();
    *out = (s >= 1 && s <= 65535) ? static_cast<int>(s) : 0;
    return true;
}

bool parse_nonneg_int64(std::string_view sv, std::int64_t *out) {
    if (sv.empty()) {
        return false;
    }
    for (unsigned char c : sv) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    std::int64_t val = 0;
    auto res = std::from_chars(sv.data(), sv.data() + sv.size(), val);
    if (res.ec != std::errc() || res.ptr != sv.data() + sv.size() || val < 0) {
        return false;
    }
    *out = val;
    return true;
}

bool parse_optional_endpoint_mode(const nlohmann::json &j, EndpointMode *out,
                                  std::string *err_msg) {
    if (!j.contains("endpoint_mode") || j["endpoint_mode"].is_null()) {
        *out = EndpointMode::kEpf;
        return true;
    }
    if (!j["endpoint_mode"].is_string()) {
        *err_msg = "endpoint_mode must be a string";
        return false;
    }
    auto parsed = parse_endpoint_mode(j["endpoint_mode"].get<std::string>());
    if (!parsed.has_value()) {
        *err_msg = "endpoint_mode must be 'epf' or 'direct'";
        return false;
    }
    *out = *parsed;
    return true;
}

std::string_view normalize_x_real_ip(std::string_view raw) {
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) {
        raw.remove_suffix(1);
    }
    constexpr std::string_view kV4Mapped = "::ffff:";
    if (raw.size() > kV4Mapped.size()) {
        bool match = true;
        for (std::size_t i = 0; i < kV4Mapped.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(raw[i])) !=
                kV4Mapped[i]) {
                match = false;
                break;
            }
        }
        if (match) {
            raw.remove_prefix(kV4Mapped.size());
        }
    }
    return raw;
}

bool parse_x_real_ip_ipv4(std::optional<std::string_view> x_real_ip,
                          std::size_t header_count, std::string *out_ip,
                          std::string *err_code, std::string *err_msg) {
    if (header_count > 1) {
        *err_code = "invalid_client_ip";
        *err_msg = "Duplicate X-Real-IP headers";
        return false;
    }
    if (header_count == 0 || !x_real_ip.has_value()) {
        *err_code = "missing_client_ip";
        *err_msg = "Missing X-Real-IP header";
        return false;
    }
    std::string_view raw = normalize_x_real_ip(*x_real_ip);
    if (raw.empty()) {
        *err_code = "missing_client_ip";
        *err_msg = "Empty X-Real-IP header";
        return false;
    }
    if (!parse_ipv4(raw)) {
        *err_code = "non_ipv4_client_ip";
        *err_msg = "Direct-WAN P2P requires an IPv4 client address";
        return false;
    }
    if (!is_public_unicast_ipv4(raw)) {
        *err_code = "non_public_client_ip";
        *err_msg = "Direct-WAN P2P requires a public unicast IPv4 address";
        return false;
    }
    *out_ip = std::string(raw);
    return true;
}

bool parse_x_real_ip_ipv4(std::string_view x_real_ip, std::string *out_ip,
                          std::string *err_code, std::string *err_msg) {
    return parse_x_real_ip_ipv4(std::optional<std::string_view>(x_real_ip), 1,
                                out_ip, err_code, err_msg);
}

bool parse_x_real_ip_ipv4(const http::request<http::string_body> &req,
                          std::string *out_ip, std::string *err_code,
                          std::string *err_msg) {
    auto [hdr, count] = read_x_real_ip_header(req);
    return parse_x_real_ip_ipv4(hdr, count, out_ip, err_code, err_msg);
}

std::optional<std::string_view> extract_rate_limit_ip(
    std::optional<std::string_view> x_real_ip, std::size_t header_count) {
    if (header_count != 1 || !x_real_ip.has_value()) {
        return std::nullopt;
    }
    std::string_view raw = normalize_x_real_ip(*x_real_ip);
    constexpr std::size_t kMaxRateLimitIpBytes = 64;
    if (raw.empty() || raw.size() > kMaxRateLimitIpBytes) {
        return std::nullopt;
    }
    return raw;
}

std::optional<std::string_view> extract_rate_limit_ip(
    const http::request<http::string_body> &req) {
    auto [hdr, count] = read_x_real_ip_header(req);
    return extract_rate_limit_ip(hdr, count);
}

std::optional<HttpError> parse_endpoint_payload(
    const nlohmann::json &j, std::optional<std::string_view> x_real_ip,
    std::size_t x_real_ip_count, bool require_endpoint,
    ParsedEndpointPayload *out) {
    ParsedEndpointPayload result;
    std::string mode_err;
    if (!parse_optional_endpoint_mode(j, &result.mode, &mode_err)) {
        return HttpError{http::status::bad_request, "bad_request",
                         std::move(mode_err)};
    }

    const bool has_ip_key = j.contains("endpoint_ip");
    const bool has_port_key = j.contains("endpoint_port");
    if (has_ip_key && !j["endpoint_ip"].is_null()) {
        if (!j["endpoint_ip"].is_string()) {
            return HttpError{http::status::bad_request, "bad_request",
                             "endpoint_ip must be a string"};
        }
        result.ip = j["endpoint_ip"].get<std::string>();
    }
    if (has_port_key && !j["endpoint_port"].is_null()) {
        int p = 0;
        if (!parse_optional_port_int(j["endpoint_port"], &p)) {
            return HttpError{http::status::bad_request, "bad_request",
                             "endpoint_port must be an integer"};
        }
        result.port = p;
    }

    if (result.mode == EndpointMode::kDirect) {
        if (result.ip.has_value()) {
            return HttpError{
                http::status::unprocessable_entity, "invalid_endpoint",
                "endpoint_ip must be omitted or null in direct mode"};
        }
        if (require_endpoint) {
            if (!result.port.has_value() || *result.port < 1 ||
                *result.port > 65535) {
                return HttpError{
                    http::status::unprocessable_entity, "invalid_endpoint",
                    "Valid endpoint_port is required in direct mode"};
            }
        } else if (result.port.has_value() &&
                   (*result.port < 1 || *result.port > 65535)) {
            return HttpError{http::status::unprocessable_entity,
                             "invalid_endpoint", "Invalid endpoint port"};
        }
        if (result.port.has_value()) {
            std::string ip_val, ip_code, ip_msg;
            if (!parse_x_real_ip_ipv4(x_real_ip, x_real_ip_count, &ip_val,
                                      &ip_code, &ip_msg)) {
                return HttpError{http::status::unprocessable_entity,
                                 std::move(ip_code), std::move(ip_msg)};
            }
            result.ip = std::move(ip_val);
        }
    } else if (require_endpoint) {
        if (!has_ip_key && !has_port_key) {
            return HttpError{http::status::bad_request, "bad_request",
                             "endpoint_ip and endpoint_port are required"};
        }
        if (!result.ip.has_value() || !result.port.has_value()) {
            return HttpError{
                http::status::unprocessable_entity, "invalid_endpoint",
                "endpoint_ip and endpoint_port must be non-null"};
        }
    }

    *out = std::move(result);
    return std::nullopt;
}

std::optional<HttpError> parse_endpoint_payload(
    const nlohmann::json &j, const http::request<http::string_body> &req,
    bool require_endpoint, ParsedEndpointPayload *out) {
    auto [hdr, count] = read_x_real_ip_header(req);
    return parse_endpoint_payload(j, hdr, count, require_endpoint, out);
}

} // namespace gcm
