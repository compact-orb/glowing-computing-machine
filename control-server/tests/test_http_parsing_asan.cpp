#include "http_parsing.hpp"
#include "test_common.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

namespace {

std::string make_nested_objects(int depth) {
    std::string s;
    for (int i = 0; i < depth; ++i) {
        s += "{\"a\":";
    }
    s += "1";
    for (int i = 0; i < depth; ++i) {
        s += "}";
    }
    return s;
}

void test_depth_guard_and_parse_json_bounded() {
    auto ok_flat = gcm::parse_json_bounded(R"({"device_id":"node-1","n":42})");
    CHECK(ok_flat.has_value());
    CHECK((*ok_flat)["device_id"] == "node-1");

    // Exact maximum nesting depth (16) succeeds.
    auto ok_max =
        gcm::parse_json_bounded(make_nested_objects(gcm::kMaxJsonDepth));
    CHECK(ok_max.has_value());

    // Depth 17 exceeds kMaxJsonDepth and is rejected.
    auto too_deep =
        gcm::parse_json_bounded(make_nested_objects(gcm::kMaxJsonDepth + 1));
    CHECK(!too_deep.has_value());

    // Nested arrays also count toward depth limit.
    std::string deep_arr = "{\"a\":" + std::string(gcm::kMaxJsonDepth, '[') +
                           "1" + std::string(gcm::kMaxJsonDepth, ']') + "}";
    CHECK(!gcm::parse_json_bounded(deep_arr).has_value());

    // Direct DepthGuardSax check.
    gcm::DepthGuardSax sax;
    CHECK(nlohmann::json::sax_parse(R"({"x":[1,true,null,1.5,"s"]})", &sax,
                                    nlohmann::json::input_format_t::json,
                                    false));
    CHECK(sax.depth == 0);

    // Non-object JSON roots and malformed JSON are rejected.
    CHECK(!gcm::parse_json_bounded("[1,2,3]").has_value());
    CHECK(!gcm::parse_json_bounded("\"hello\"").has_value());
    CHECK(!gcm::parse_json_bounded("123").has_value());
    CHECK(!gcm::parse_json_bounded("null").has_value());
    CHECK(!gcm::parse_json_bounded("{invalid").has_value());
    CHECK(!gcm::parse_json_bounded("").has_value());
}

void test_parse_optional_device_id_body() {
    gcm::ParsedOptionalDeviceBody out;

    // Empty body allowed (e.g. /v1/unregister).
    out.device_id = "stale";
    out.json = nlohmann::json::object();
    auto err = gcm::parse_optional_device_id_body("", true, &out);
    CHECK(!err.has_value());
    CHECK(!out.json.has_value());
    CHECK(!out.device_id.has_value());

    // Empty body disallowed (e.g. /v1/endpoint).
    err = gcm::parse_optional_device_id_body("", false, &out);
    CHECK(err.has_value());
    CHECK(err->status == gcm::http::status::bad_request);
    CHECK(err->code == "bad_request");
    CHECK(err->message == "Body must be a bounded JSON object");
    CHECK(!out.json.has_value());
    CHECK(!out.device_id.has_value());

    // Whitespace-only body is non-empty and rejected even if empty is allowed.
    err = gcm::parse_optional_device_id_body("   ", true, &out);
    CHECK(err.has_value());
    CHECK(err->status == gcm::http::status::bad_request);
    CHECK(err->code == "bad_request");

    // Malformed, non-object, and too-deep JSON are rejected.
    err = gcm::parse_optional_device_id_body("{bad", false, &out);
    CHECK(err.has_value() && err->status == gcm::http::status::bad_request);
    err = gcm::parse_optional_device_id_body("[1,2]", true, &out);
    CHECK(err.has_value() && err->status == gcm::http::status::bad_request);
    err = gcm::parse_optional_device_id_body(
        make_nested_objects(gcm::kMaxJsonDepth + 1), false, &out);
    CHECK(err.has_value() && err->status == gcm::http::status::bad_request);

    // Valid object without device_id.
    err = gcm::parse_optional_device_id_body(R"({"endpoint_port":51820})",
                                             false, &out);
    CHECK(!err.has_value());
    CHECK(out.json.has_value());
    CHECK((*out.json)["endpoint_port"] == 51820);
    CHECK(!out.device_id.has_value());

    // Valid object with null device_id treated as omitted.
    err = gcm::parse_optional_device_id_body(R"({"device_id":null})", true,
                                             &out);
    CHECK(!err.has_value());
    CHECK(out.json.has_value());
    CHECK(!out.device_id.has_value());

    // Valid object with string device_id.
    err = gcm::parse_optional_device_id_body(R"({"device_id":"node-42"})",
                                             false, &out);
    CHECK(!err.has_value());
    CHECK(out.json.has_value());
    CHECK(out.device_id == "node-42");

    // Non-string device_id is rejected.
    for (const char *bad_body :
         {R"({"device_id":123})", R"({"device_id":true})",
          R"({"device_id":[]})", R"({"device_id":{}})"}) {
        err = gcm::parse_optional_device_id_body(bad_body, true, &out);
        CHECK(err.has_value());
        CHECK(err->status == gcm::http::status::bad_request);
        CHECK(err->code == "bad_request");
        CHECK(err->message == "device_id must be a string");
        CHECK(!out.json.has_value());
        CHECK(!out.device_id.has_value());
    }
}

void test_to_sv_and_strip_query() {
    gcm::beast::string_view bsv("hello-world", 11);
    std::string_view sv = gcm::to_sv(bsv);
    CHECK(sv == "hello-world");
    CHECK(sv.data() == bsv.data());
    CHECK(gcm::to_sv(gcm::beast::string_view()).empty());

    CHECK(gcm::strip_query("/v1/events") == "/v1/events");
    CHECK(gcm::strip_query("/v1/events?foo=bar&x=1") == "/v1/events");
    CHECK(gcm::strip_query("/v1/register?") == "/v1/register");
    CHECK(gcm::strip_query("?only=query").empty());
    CHECK(gcm::strip_query("").empty());
}

void test_extract_bearer_token() {
    CHECK(gcm::extract_bearer_token("Bearer secret123") == "secret123");
    CHECK(gcm::extract_bearer_token("bearer abc") == "abc");
    CHECK(gcm::extract_bearer_token("BeArEr   spaced-token") == "spaced-token");
    CHECK(!gcm::extract_bearer_token("").has_value());
    CHECK(!gcm::extract_bearer_token("Bearer").has_value());
    CHECK(!gcm::extract_bearer_token("Bearer ").has_value());
    CHECK(!gcm::extract_bearer_token("Bearer    ").has_value());
    CHECK(!gcm::extract_bearer_token("Bearertoken").has_value());
    CHECK(!gcm::extract_bearer_token("Basic dXNlcjpwYXNz").has_value());
    CHECK(!gcm::extract_bearer_token("Bearer\ttoken").has_value());

    gcm::http::request<gcm::http::string_body> req;
    CHECK(!gcm::extract_bearer_token(req).has_value());
    req.set(gcm::http::field::authorization, "Bearer req-tok");
    CHECK(gcm::extract_bearer_token(req) == "req-tok");
}

void test_parse_optional_port_int() {
    int out = -1;
    CHECK(gcm::parse_optional_port_int(nlohmann::json(1), &out));
    CHECK(out == 1);
    CHECK(gcm::parse_optional_port_int(nlohmann::json(51820), &out));
    CHECK(out == 51820);
    CHECK(gcm::parse_optional_port_int(nlohmann::json(65535), &out));
    CHECK(out == 65535);

    // Out-of-range integers parse as 0 (validated downstream).
    CHECK(gcm::parse_optional_port_int(nlohmann::json(0), &out));
    CHECK(out == 0);
    CHECK(gcm::parse_optional_port_int(nlohmann::json(-5), &out));
    CHECK(out == 0);
    CHECK(gcm::parse_optional_port_int(nlohmann::json(65536), &out));
    CHECK(out == 0);
    CHECK(gcm::parse_optional_port_int(
        nlohmann::json(std::numeric_limits<std::uint64_t>::max()), &out));
    CHECK(out == 0);
    CHECK(gcm::parse_optional_port_int(
        nlohmann::json(std::numeric_limits<std::int64_t>::min()), &out));
    CHECK(out == 0);

    // Non-integers fail.
    CHECK(!gcm::parse_optional_port_int(nlohmann::json("51820"), &out));
    CHECK(!gcm::parse_optional_port_int(nlohmann::json(51820.5), &out));
    CHECK(!gcm::parse_optional_port_int(nlohmann::json(true), &out));
    CHECK(!gcm::parse_optional_port_int(nlohmann::json(nullptr), &out));
    CHECK(!gcm::parse_optional_port_int(nlohmann::json::array(), &out));
}

void test_parse_nonneg_int64() {
    std::int64_t val = -1;
    CHECK(gcm::parse_nonneg_int64("0", &val) && val == 0);
    CHECK(gcm::parse_nonneg_int64("42", &val) && val == 42);
    CHECK(gcm::parse_nonneg_int64("9223372036854775807", &val) &&
          val == std::numeric_limits<std::int64_t>::max());

    CHECK(!gcm::parse_nonneg_int64("", &val));
    CHECK(!gcm::parse_nonneg_int64("-1", &val));
    CHECK(!gcm::parse_nonneg_int64("+1", &val));
    CHECK(!gcm::parse_nonneg_int64(" 1", &val));
    CHECK(!gcm::parse_nonneg_int64("1 ", &val));
    CHECK(!gcm::parse_nonneg_int64("12a", &val));
    CHECK(!gcm::parse_nonneg_int64("9223372036854775808", &val));
}

void test_parse_optional_endpoint_mode() {
    gcm::EndpointMode mode = gcm::EndpointMode::kDirect;
    std::string err;

    CHECK(gcm::parse_optional_endpoint_mode(nlohmann::json::object(), &mode,
                                            &err));
    CHECK(mode == gcm::EndpointMode::kEpf);

    CHECK(gcm::parse_optional_endpoint_mode(
        nlohmann::json{{"endpoint_mode", nullptr}}, &mode, &err));
    CHECK(mode == gcm::EndpointMode::kEpf);

    CHECK(gcm::parse_optional_endpoint_mode(
        nlohmann::json{{"endpoint_mode", "direct"}}, &mode, &err));
    CHECK(mode == gcm::EndpointMode::kDirect);

    CHECK(gcm::parse_optional_endpoint_mode(
        nlohmann::json{{"endpoint_mode", "epf"}}, &mode, &err));
    CHECK(mode == gcm::EndpointMode::kEpf);

    CHECK(!gcm::parse_optional_endpoint_mode(
        nlohmann::json{{"endpoint_mode", 123}}, &mode, &err));
    CHECK(err == "endpoint_mode must be a string");

    CHECK(!gcm::parse_optional_endpoint_mode(
        nlohmann::json{{"endpoint_mode", "relay"}}, &mode, &err));
    CHECK(err == "endpoint_mode must be 'epf' or 'direct'");
}

void test_x_real_ip_normalization_and_validation() {
    // Shared normalization helper.
    CHECK(gcm::normalize_x_real_ip("  \t 198.51.100.5 \t ") == "198.51.100.5");
    CHECK(gcm::normalize_x_real_ip("::ffff:198.51.100.5") == "198.51.100.5");
    CHECK(gcm::normalize_x_real_ip(" \t::FFFF:198.51.100.5\t ") ==
          "198.51.100.5");
    CHECK(gcm::normalize_x_real_ip("::FfFf:203.0.113.9") == "203.0.113.9");
    CHECK(gcm::normalize_x_real_ip("::ffff:") == "::ffff:");
    CHECK(gcm::normalize_x_real_ip("   \t  ").empty());

    // parse_x_real_ip_ipv4 direct overloads.
    std::string ip, code, msg;
    CHECK(gcm::parse_x_real_ip_ipv4(" \t::FFFF:198.51.100.42 ", &ip, &code,
                                    &msg));
    CHECK(ip == "198.51.100.42");

    CHECK(!gcm::parse_x_real_ip_ipv4(std::nullopt, 0, &ip, &code, &msg));
    CHECK(code == "missing_client_ip");

    CHECK(!gcm::parse_x_real_ip_ipv4("   ", &ip, &code, &msg));
    CHECK(code == "missing_client_ip");

    CHECK(!gcm::parse_x_real_ip_ipv4("198.51.100.1", 2, &ip, &code, &msg));
    CHECK(code == "invalid_client_ip");

    CHECK(!gcm::parse_x_real_ip_ipv4("2001:db8::1", &ip, &code, &msg));
    CHECK(code == "non_ipv4_client_ip");

    CHECK(!gcm::parse_x_real_ip_ipv4("::ffff:", &ip, &code, &msg));
    CHECK(code == "non_ipv4_client_ip");

    CHECK(!gcm::parse_x_real_ip_ipv4("198.51.100.1, 198.51.100.2", &ip, &code,
                                     &msg));
    CHECK(code == "non_ipv4_client_ip");

    CHECK(!gcm::parse_x_real_ip_ipv4("10.0.0.1", &ip, &code, &msg));
    CHECK(code == "non_public_client_ip");

    CHECK(!gcm::parse_x_real_ip_ipv4("100.64.0.1", &ip, &code, &msg));
    CHECK(code == "non_public_client_ip");

    CHECK(!gcm::parse_x_real_ip_ipv4("127.0.0.1", &ip, &code, &msg));
    CHECK(code == "non_public_client_ip");

    // http::request wrapper for parse_x_real_ip_ipv4.
    gcm::http::request<gcm::http::string_body> req;
    CHECK(!gcm::parse_x_real_ip_ipv4(req, &ip, &code, &msg));
    CHECK(code == "missing_client_ip");

    req.insert("X-Real-IP", " ::ffff:198.51.100.77 ");
    CHECK(gcm::parse_x_real_ip_ipv4(req, &ip, &code, &msg));
    CHECK(ip == "198.51.100.77");

    req.insert("X-Real-IP", "198.51.100.78");
    CHECK(!gcm::parse_x_real_ip_ipv4(req, &ip, &code, &msg));
    CHECK(code == "invalid_client_ip");

    // extract_rate_limit_ip direct and http::request overloads.
    CHECK(gcm::extract_rate_limit_ip(" \t::FFFF:198.51.100.9\t ") ==
          "198.51.100.9");
    CHECK(gcm::extract_rate_limit_ip("2001:db8::1") == "2001:db8::1");
    CHECK(!gcm::extract_rate_limit_ip(std::nullopt, 0).has_value());
    CHECK(!gcm::extract_rate_limit_ip("198.51.100.9", 2).has_value());
    CHECK(!gcm::extract_rate_limit_ip("   \t ").has_value());
    std::string too_long(65, 'a');
    CHECK(!gcm::extract_rate_limit_ip(too_long).has_value());

    gcm::http::request<gcm::http::string_body> rl_req;
    CHECK(!gcm::extract_rate_limit_ip(rl_req).has_value());
    rl_req.insert("X-Real-IP", "::ffff:198.51.100.10");
    CHECK(gcm::extract_rate_limit_ip(rl_req) == "198.51.100.10");
    rl_req.insert("X-Real-IP", "198.51.100.11");
    CHECK(!gcm::extract_rate_limit_ip(rl_req).has_value());
}

void test_parse_endpoint_payload() {
    gcm::ParsedEndpointPayload out;

    // Register mode (require_endpoint = false): empty EPF body is allowed.
    auto err = gcm::parse_endpoint_payload(nlohmann::json::object(),
                                           std::nullopt, 0, false, &out);
    CHECK(!err.has_value());
    CHECK(out.mode == gcm::EndpointMode::kEpf);
    CHECK(!out.ip.has_value());
    CHECK(!out.port.has_value());

    // Endpoint mode (require_endpoint = true): empty EPF body -> 400.
    err = gcm::parse_endpoint_payload(nlohmann::json::object(), std::nullopt, 0,
                                      true, &out);
    CHECK(err.has_value());
    CHECK(err->status == gcm::http::status::bad_request);
    CHECK(err->code == "bad_request");

    // Endpoint mode: null IP/port -> 422 invalid_endpoint.
    err = gcm::parse_endpoint_payload(
        nlohmann::json{{"endpoint_ip", nullptr}, {"endpoint_port", 51820}},
        std::nullopt, 0, true, &out);
    CHECK(err.has_value());
    CHECK(err->status == gcm::http::status::unprocessable_entity);
    CHECK(err->code == "invalid_endpoint");

    // Direct mode: non-null endpoint_ip rejected in both modes.
    err = gcm::parse_endpoint_payload(
        nlohmann::json{{"endpoint_mode", "direct"},
                       {"endpoint_ip", "198.51.100.1"},
                       {"endpoint_port", 51820}},
        "198.51.100.1", 1, false, &out);
    CHECK(err.has_value());
    CHECK(err->status == gcm::http::status::unprocessable_entity);
    CHECK(err->code == "invalid_endpoint");

    // Direct mode: omitted port allowed in register, rejected in endpoint.
    err = gcm::parse_endpoint_payload(
        nlohmann::json{{"endpoint_mode", "direct"}}, std::nullopt, 0, false,
        &out);
    CHECK(!err.has_value());
    CHECK(out.mode == gcm::EndpointMode::kDirect);
    CHECK(!out.ip.has_value());
    CHECK(!out.port.has_value());

    err = gcm::parse_endpoint_payload(
        nlohmann::json{{"endpoint_mode", "direct"}}, std::nullopt, 0, true,
        &out);
    CHECK(err.has_value());
    CHECK(err->status == gcm::http::status::unprocessable_entity);
    CHECK(err->code == "invalid_endpoint");

    // Direct mode: valid port derives IP from X-Real-IP.
    err = gcm::parse_endpoint_payload(
        nlohmann::json{{"endpoint_mode", "direct"}, {"endpoint_port", 51820}},
        "::ffff:198.51.100.55", 1, true, &out);
    CHECK(!err.has_value());
    CHECK(out.mode == gcm::EndpointMode::kDirect);
    CHECK(out.ip == "198.51.100.55");
    CHECK(out.port == 51820);

    // Direct mode: private X-Real-IP -> 422 non_public_client_ip.
    err = gcm::parse_endpoint_payload(
        nlohmann::json{{"endpoint_mode", "direct"}, {"endpoint_port", 51820}},
        "192.168.1.5", 1, false, &out);
    CHECK(err.has_value());
    CHECK(err->status == gcm::http::status::unprocessable_entity);
    CHECK(err->code == "non_public_client_ip");

    // http::request wrapper.
    gcm::http::request<gcm::http::string_body> req;
    req.insert("X-Real-IP", "203.0.113.8");
    err = gcm::parse_endpoint_payload(
        nlohmann::json{{"endpoint_mode", "direct"}, {"endpoint_port", 51821}},
        req, true, &out);
    CHECK(!err.has_value());
    CHECK(out.ip == "203.0.113.8");
    CHECK(out.port == 51821);
}

} // namespace

int main() {
    test_depth_guard_and_parse_json_bounded();
    test_parse_optional_device_id_body();
    test_to_sv_and_strip_query();
    test_extract_bearer_token();
    test_parse_optional_port_int();
    test_parse_nonneg_int64();
    test_parse_optional_endpoint_mode();
    test_x_real_ip_normalization_and_validation();
    test_parse_endpoint_payload();
    std::cout << "All test_http_parsing_asan checks passed.\n";
    return 0;
}
