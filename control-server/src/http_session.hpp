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
#include "rate_limiter.hpp"
#include "server_config.hpp"
#include "sse_hub.hpp"
#include "store.hpp"

namespace gcm {

HttpError store_error_to_http_error(const StoreError &err);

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
    enum class SseUpgradeStatus { kUpgraded, kRejected, kCacheMiss };

    void arm_io_timer(std::chrono::milliseconds timeout);
    void cancel_io_timer();
    void do_read();
    void handle_read_error(const beast::error_code &ec,
                           const std::string &req_id,
                           bool ignore_partial_message);
    void handle_request(http::request<http::string_body> req,
                        const std::string &req_id);
    bool require_method(const http::request<http::string_body> &req,
                        http::verb expected, const std::string &req_id,
                        bool keep_alive);
    void handle_register(const http::request<http::string_body> &req,
                         const std::string &req_id, bool keep_alive);
    void handle_endpoint(const http::request<http::string_body> &req,
                         const std::string &req_id, bool keep_alive);
    void handle_events(const http::request<http::string_body> &req,
                       const std::string &req_id, bool keep_alive);
    void handle_unregister(const http::request<http::string_body> &req,
                           const std::string &req_id, bool keep_alive);
    std::optional<std::string_view> check_sse_capacity(
        const std::string &device_id) const;
    SseUpgradeStatus upgrade_to_sse(AuthResult &auth,
                                    std::int64_t initial_revision,
                                    const std::optional<Snapshot> &snap,
                                    std::optional<std::int64_t> last_event_id,
                                    const std::string &req_id);
    void retry_sse_snapshot(AuthResult auth,
                            std::optional<std::int64_t> last_event_id,
                            const std::string &req_id);
    template <typename AuthFn, typename DbFn, typename IoFn>
    void dispatch_authenticated_db(const http::request<http::string_body> &req,
                                   const std::string &req_id,
                                   bool unauth_keep_alive,
                                   bool check_hub_stopped, AuthFn &&auth_fn,
                                   DbFn &&db_fn, IoFn &&io_fn);
    bool parse_json_object(std::string_view body, nlohmann::json *out,
                           const std::string &req_id, bool keep_alive);
    void send_json(http::status status, const nlohmann::json &body,
                   const std::string &req_id, bool keep_alive,
                   bool cleanse_body = false);
    void send_payload_too_large(const std::string &req_id);
    void send_error(const HttpError &err, const std::string &req_id,
                    bool keep_alive);
    void send_error(http::status status, const std::string &code,
                    const std::string &msg, const std::string &req_id,
                    bool keep_alive);

    stream_protocol::socket socket_;
    asio::any_io_executor db_exec_;
    Store &store_;
    SseHub &hub_;
    const ServerConfig &cfg_;
    KeyedRateLimiter &limiter_;
    asio::steady_timer io_timer_;
    std::uint64_t io_gen_ = 0;
    std::shared_ptr<std::size_t> active_sessions_;
    beast::flat_buffer buffer_;
    std::optional<http::request_parser<http::string_body>> parser_;
    bool closed_ = false;
};

} // namespace gcm
