#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include "http_parsing.hpp"
#include "http_router.hpp"
#include "rate_limiter.hpp"
#include "server_config.hpp"
#include "sse_hub.hpp"
#include "store.hpp"

namespace gcm {

class HttpSession : public std::enable_shared_from_this<HttpSession> {
public:
    HttpSession(stream_protocol::socket socket, asio::any_io_executor db_exec,
                Store &store, SseHub &hub, const ServerConfig &cfg,
                KeyedRateLimiter &limiter,
                std::shared_ptr<std::size_t> active_sessions = {});
    ~HttpSession();

    void start();
    void close();
    bool is_closed() const { return closed_; }

private:
    void arm_io_timer(std::chrono::milliseconds timeout);
    void cancel_io_timer();
    void do_read();
    void handle_read_error(const beast::error_code &ec,
                           const std::string &req_id,
                           bool ignore_partial_message);
    void dispatch_request(const http::request<http::string_body> &req,
                          const std::string &req_id);
    void send_json(http::status status, const nlohmann::json &body,
                   const std::string &req_id, bool keep_alive,
                   bool cleanse_body = false);
    void send_payload_too_large(const std::string &req_id);
    void send_error(http::status status, std::string_view code,
                    std::string_view msg, const std::string &req_id,
                    bool keep_alive);

    stream_protocol::socket socket_;
    SseHub &hub_;
    const ServerConfig &cfg_;
    HttpRouter router_;
    asio::steady_timer io_timer_;
    std::uint64_t io_gen_ = 0;
    std::shared_ptr<std::size_t> active_sessions_;
    beast::flat_buffer buffer_;
    std::optional<http::request_parser<http::string_body>> parser_;
    bool closed_ = false;
};

} // namespace gcm
