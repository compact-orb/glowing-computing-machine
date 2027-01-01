#pragma once

#include <memory>
#include <string>
#include <string_view>

#include <boost/asio.hpp>
#include <boost/beast/http.hpp>
#include <nlohmann/json.hpp>

#include "async_db_dispatch.hpp"
#include "rate_limiter.hpp"
#include "server_config.hpp"
#include "sse_hub.hpp"
#include "sse_upgrader.hpp"
#include "store.hpp"

namespace gcm {

class HttpRouter : public std::enable_shared_from_this<HttpRouter> {
private:
    struct PassKey {
        explicit PassKey() = default;
    };

public:
    static std::shared_ptr<HttpRouter> create(asio::any_io_executor db_exec,
                                              Store &store, SseHub &hub,
                                              const ServerConfig &cfg,
                                              KeyedRateLimiter &limiter);

    HttpRouter(PassKey, asio::any_io_executor db_exec, Store &store,
               SseHub &hub, const ServerConfig &cfg,
               KeyedRateLimiter &limiter);

    HttpRouter(const HttpRouter &) = delete;
    HttpRouter &operator=(const HttpRouter &) = delete;
    HttpRouter(HttpRouter &&) = delete;
    HttpRouter &operator=(HttpRouter &&) = delete;

    void handle_request(const http::request<http::string_body> &req,
                        const std::string &req_id,
                        asio::any_io_executor io_exec, CancelCheck is_cancelled,
                        HttpResponseSink respond,
                        SseHandoffCallback sse_handoff) const;

    const SseUpgrader &sse_upgrader() const { return *sse_upgrader_; }

private:
    bool require_method(const http::request<http::string_body> &req,
                        http::verb expected, const std::string &req_id,
                        bool keep_alive, const HttpResponseSink &respond) const;
    bool parse_json_object(std::string_view body, nlohmann::json *out,
                           const std::string &req_id, bool keep_alive,
                           const HttpResponseSink &respond) const;

    void handle_register(const http::request<http::string_body> &req,
                         const std::string &req_id, bool keep_alive,
                         asio::any_io_executor io_exec,
                         CancelCheck is_cancelled,
                         HttpResponseSink respond) const;
    void handle_endpoint(const http::request<http::string_body> &req,
                         const std::string &req_id, bool keep_alive,
                         asio::any_io_executor io_exec,
                         CancelCheck is_cancelled,
                         HttpResponseSink respond) const;
    void handle_snapshot(const http::request<http::string_body> &req,
                         const std::string &req_id, bool keep_alive,
                         asio::any_io_executor io_exec,
                         CancelCheck is_cancelled,
                         HttpResponseSink respond) const;
    void handle_unregister(const http::request<http::string_body> &req,
                           const std::string &req_id, bool keep_alive,
                           asio::any_io_executor io_exec,
                           CancelCheck is_cancelled,
                           HttpResponseSink respond) const;

    asio::any_io_executor db_exec_;
    Store &store_;
    SseHub &hub_;
    const ServerConfig &cfg_;
    KeyedRateLimiter &limiter_;
    std::shared_ptr<SseUpgrader> sse_upgrader_;
};

} // namespace gcm
