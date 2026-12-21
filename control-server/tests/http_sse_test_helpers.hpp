#pragma once

#include "http_session.hpp"
#include "test_common.hpp"

#include <cstddef>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <utility>

namespace gcm::test {

struct ParsedHttpResponse {
    unsigned int status = 0;
    std::string raw_headers;
    std::string body;
    std::string request_id;
    nlohmann::json json_body;
};

inline gcm::ServerConfig make_cfg(
    std::string_view control_secret = "ctrl-secret-test",
    std::string_view bootstrap_secret = "boot-secret-test") {
    gcm::ServerConfig cfg;
    cfg.control_secret.assign(control_secret);
    cfg.bootstrap_secret.assign(bootstrap_secret);
    CHECK(cfg.prepare_secret_digests());
    cfg.max_sse_clients = 128;
    cfg.max_sse_queue_bytes = 2 * 1024 * 1024;
    cfg.ping_interval_sec = 0;
    cfg.sse_max_age_sec = 0;
    cfg.rate_limit_rps = 0.0;
    cfg.rate_limit_burst = 100.0;
    return cfg;
}

inline std::string read_available(gcm::stream_protocol::socket &sock) {
    sock.non_blocking(true);
    std::string out;
    char buf[4096];
    for (;;) {
        gcm::beast::error_code ec;
        std::size_t n = sock.read_some(gcm::asio::buffer(buf), ec);
        if (n > 0) {
            out.append(buf, n);
        }
        if (ec == gcm::asio::error::would_block ||
            ec == gcm::asio::error::try_again ||
            ec == gcm::asio::error::eof ||
            ec == gcm::asio::error::connection_reset) {
            break;
        }
        CHECK(!ec);
    }
    sock.non_blocking(false);
    return out;
}

inline void poll_until_idle(gcm::asio::io_context &ioc, int max_iters = 64) {
    ioc.restart();
    for (int i = 0; i < max_iters && ioc.poll_one() > 0; ++i) {
    }
}

inline ParsedHttpResponse parse_http_response(const std::string &raw) {
    auto sep = raw.find("\r\n\r\n");
    CHECK(sep != std::string::npos);

    ParsedHttpResponse out;
    out.raw_headers = raw.substr(0, sep);
    out.body = raw.substr(sep + 4);

    auto line_end = out.raw_headers.find("\r\n");
    std::string status_line =
        (line_end == std::string::npos) ? out.raw_headers
                                        : out.raw_headers.substr(0, line_end);
    auto sp1 = status_line.find(' ');
    CHECK(sp1 != std::string::npos);
    auto sp2 = status_line.find(' ', sp1 + 1);
    std::string code_str =
        (sp2 == std::string::npos)
            ? status_line.substr(sp1 + 1)
            : status_line.substr(sp1 + 1, sp2 - sp1 - 1);
    out.status = static_cast<unsigned int>(std::stoul(code_str));

    std::size_t pos =
        (line_end == std::string::npos) ? out.raw_headers.size() : line_end + 2;
    while (pos < out.raw_headers.size()) {
        auto next = out.raw_headers.find("\r\n", pos);
        std::string line = (next == std::string::npos)
                               ? out.raw_headers.substr(pos)
                               : out.raw_headers.substr(pos, next - pos);
        if (line.rfind("X-Request-Id:", 0) == 0) {
            std::string val = line.substr(13);
            while (!val.empty() && val.front() == ' ') {
                val.erase(val.begin());
            }
            out.request_id = val;
        }
        if (next == std::string::npos) {
            break;
        }
        pos = next + 2;
    }

    auto j = nlohmann::json::parse(out.body, nullptr, false);
    if (!j.is_discarded()) {
        out.json_body = std::move(j);
    }
    return out;
}

inline std::string run_http_request_raw(gcm::asio::io_context &ioc,
                                        gcm::Store &store, gcm::SseHub &hub,
                                        const gcm::ServerConfig &cfg,
                                        gcm::KeyedRateLimiter &limiter,
                                        const std::string &raw_req) {
    gcm::stream_protocol::socket server_sock(ioc);
    gcm::stream_protocol::socket client_sock(ioc);
    gcm::asio::local::connect_pair(server_sock, client_sock);

    auto router =
        gcm::HttpRouter::create(ioc.get_executor(), store, hub, cfg, limiter);
    auto sess = std::make_shared<gcm::HttpSession>(
        std::move(server_sock), hub, cfg, std::move(router));
    sess->start();

    gcm::asio::write(client_sock, gcm::asio::buffer(raw_req));
    ioc.restart();
    ioc.run();

    return read_available(client_sock);
}

inline ParsedHttpResponse run_http_request(gcm::asio::io_context &ioc,
                                           gcm::Store &store, gcm::SseHub &hub,
                                           const gcm::ServerConfig &cfg,
                                           gcm::KeyedRateLimiter &limiter,
                                           const std::string &raw_req) {
    return parse_http_response(
        run_http_request_raw(ioc, store, hub, cfg, limiter, raw_req));
}

inline std::pair<gcm::stream_protocol::socket, std::string> open_sse_client(
    gcm::asio::io_context &ioc, gcm::Store &store, gcm::SseHub &hub,
    const gcm::ServerConfig &cfg, gcm::KeyedRateLimiter &limiter,
    std::string_view bearer, const std::string &last_event_id = "",
    const std::string &real_ip = "") {
    gcm::stream_protocol::socket server_sock(ioc);
    gcm::stream_protocol::socket client_sock(ioc);
    gcm::asio::local::connect_pair(server_sock, client_sock);

    auto router =
        gcm::HttpRouter::create(ioc.get_executor(), store, hub, cfg, limiter);
    auto sess = std::make_shared<gcm::HttpSession>(
        std::move(server_sock), hub, cfg, std::move(router));
    sess->start();

    std::string req =
        "GET /v1/events HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(bearer) + "\r\n";
    if (!real_ip.empty()) {
        req += "X-Real-IP: " + real_ip + "\r\n";
    }
    if (!last_event_id.empty()) {
        req += "Last-Event-ID: " + last_event_id + "\r\n";
    }
    req += "\r\n";
    gcm::asio::write(client_sock, gcm::asio::buffer(req));

    poll_until_idle(ioc);
    std::string initial = read_available(client_sock);
    return {std::move(client_sock), std::move(initial)};
}

} // namespace gcm::test
