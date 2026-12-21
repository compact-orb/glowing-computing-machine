#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <nlohmann/json.hpp>

#include "validators.hpp"

namespace gcm {

namespace beast = boost::beast;
namespace http = beast::http;

constexpr int kMaxJsonDepth = 16;

struct HttpError {
    http::status status;
    std::string code;
    std::string message;
};

struct DepthGuardSax : public nlohmann::json::json_sax_t {
    int depth = 0;

    bool check_enter() { return ++depth <= kMaxJsonDepth; }

    bool null() override { return true; }
    bool boolean(bool) override { return true; }
    bool number_integer(number_integer_t) override { return true; }
    bool number_unsigned(number_unsigned_t) override { return true; }
    bool number_float(number_float_t, const string_t &) override {
        return true;
    }
    bool string(string_t &) override { return true; }
    bool binary(binary_t &) override { return true; }
    bool start_object(std::size_t) override { return check_enter(); }
    bool end_object() override {
        --depth;
        return true;
    }
    bool start_array(std::size_t) override { return check_enter(); }
    bool end_array() override {
        --depth;
        return true;
    }
    bool key(string_t &) override { return true; }
    bool parse_error(std::size_t, const std::string &,
                     const nlohmann::json::exception &) override {
        return false;
    }
};

struct ParsedEndpointPayload {
    EndpointMode mode = EndpointMode::kEpf;
    std::optional<std::string> ip;
    std::optional<int> port;
};

struct ParsedOptionalDeviceBody {
    std::optional<nlohmann::json> json;
    std::optional<std::string> device_id;
};

std::optional<nlohmann::json> parse_json_bounded(std::string_view body);
std::optional<HttpError> parse_optional_device_id_body(
    std::string_view body, bool allow_empty_body,
    ParsedOptionalDeviceBody *out);
std::string_view to_sv(beast::string_view sv);
std::string_view strip_query(std::string_view target);

std::optional<std::string_view> extract_bearer_token(
    std::string_view auth_header);
std::optional<std::string_view> extract_bearer_token(
    const http::request<http::string_body> &req);

bool parse_optional_port_int(const nlohmann::json &val, int *out);
bool parse_nonneg_int64(std::string_view sv, std::int64_t *out);
bool parse_optional_endpoint_mode(const nlohmann::json &j, EndpointMode *out,
                                  std::string *err_msg);

std::string_view normalize_x_real_ip(std::string_view raw);

bool parse_x_real_ip_ipv4(std::optional<std::string_view> x_real_ip,
                          std::size_t header_count, std::string *out_ip,
                          std::string *err_code, std::string *err_msg);
bool parse_x_real_ip_ipv4(std::string_view x_real_ip, std::string *out_ip,
                          std::string *err_code, std::string *err_msg);
bool parse_x_real_ip_ipv4(const http::request<http::string_body> &req,
                          std::string *out_ip, std::string *err_code,
                          std::string *err_msg);

std::optional<std::string_view> extract_rate_limit_ip(
    std::optional<std::string_view> x_real_ip, std::size_t header_count = 1);
std::optional<std::string_view> extract_rate_limit_ip(
    const http::request<http::string_body> &req);

std::optional<HttpError> parse_endpoint_payload(
    const nlohmann::json &j, std::optional<std::string_view> x_real_ip,
    std::size_t x_real_ip_count, bool require_endpoint,
    ParsedEndpointPayload *out);
std::optional<HttpError> parse_endpoint_payload(
    const nlohmann::json &j, const http::request<http::string_body> &req,
    bool require_endpoint, ParsedEndpointPayload *out);

} // namespace gcm
