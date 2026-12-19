#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include "store.hpp"

namespace gcm {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using stream_protocol = asio::local::stream_protocol;

struct ServerConfig {
    ServerConfig() = default;
    ~ServerConfig();
    ServerConfig(const ServerConfig &) = default;
    ServerConfig &operator=(const ServerConfig &) = default;
    ServerConfig(ServerConfig &&) noexcept = default;
    ServerConfig &operator=(ServerConfig &&) noexcept = default;

    std::string control_secret;
    std::string bootstrap_secret;
    DnsPolicy dns;
    int p2p_port = 0;
    std::size_t max_sse_clients = 128;
    std::size_t max_sse_queue_bytes = 256 * 1024;
    int ping_interval_sec = 20;
    int sse_max_age_sec = 0;
    double rate_limit_rps = 50.0;
    double rate_limit_burst = 100.0;
};

class TokenBucket {
public:
    TokenBucket(double rps, double burst)
        : rps_(rps), burst_(burst), tokens_(burst),
          last_(std::chrono::steady_clock::now()) {}

    bool consume() {
        if (rps_ <= 0.0) {
            return true;
        }
        auto now = std::chrono::steady_clock::now();
        double elapsed = std::chrono::duration<double>(now - last_).count();
        last_ = now;
        tokens_ = std::min(burst_, tokens_ + elapsed * rps_);
        if (tokens_ < 1.0) {
            return false;
        }
        tokens_ -= 1.0;
        return true;
    }

private:
    double rps_;
    double burst_;
    double tokens_;
    std::chrono::steady_clock::time_point last_;
};

using SharedFrame = std::shared_ptr<const std::string>;

const SharedFrame &sse_ping_frame();
const SharedFrame &sse_connected_frame();

class SseSession;

class SseHub {
public:
    SseHub(asio::io_context &ioc, asio::any_io_executor db_exec, Store &store,
           const ServerConfig &cfg);

    bool is_stopped() const { return stopped_; }
    std::size_t client_count() const { return sessions_.size(); }
    std::size_t device_client_count(const std::string &device_id) const;
    void add_session(const std::shared_ptr<SseSession> &sess,
                     std::int64_t initial_revision);
    void remove_session(SseSession *sess);

    std::optional<std::int64_t> cached_revision() const {
        return cached_revision_;
    }
    SharedFrame cached_frame_for_revision(std::int64_t revision) const;
    SharedFrame get_or_cache_snapshot_frame(const Snapshot &snap);
    void note_revision(std::int64_t revision);

    void broadcast_snapshot(const Snapshot &snap);
    void evict_device_sessions(
        const std::string &device_id,
        std::optional<std::string_view> keep_token_hash);
    void sync_from_db();
    void stop_all();

private:
    void arm_poll_timer();

    asio::any_io_executor io_exec_;
    asio::any_io_executor db_exec_;
    Store &store_;
    const ServerConfig &cfg_;
    asio::steady_timer poll_timer_;
    std::int64_t last_seen_revision_ = 0;
    std::optional<std::int64_t> cached_revision_;
    SharedFrame cached_frame_;
    std::set<std::shared_ptr<SseSession>> sessions_;
    bool sync_in_flight_ = false;
    bool sync_pending_ = false;
    bool stopped_ = false;
};

class SseSession : public std::enable_shared_from_this<SseSession> {
public:
    SseSession(stream_protocol::socket socket, asio::any_io_executor db_exec,
               SseHub &hub, Store &store, const ServerConfig &cfg,
               std::string device_id, std::string token_hash,
               std::string request_id,
               std::optional<std::int64_t> last_event_id);

    void start(std::int64_t initial_revision, SharedFrame initial_frame);
    void enqueue_frame(SharedFrame frame);
    void close();
    const std::string &device_id() const { return device_id_; }
    const std::string &token_hash() const { return token_hash_; }

private:
    void schedule_ping();
    void schedule_max_age();
    void do_write();

    stream_protocol::socket socket_;
    asio::any_io_executor db_exec_;
    SseHub &hub_;
    Store &store_;
    const ServerConfig &cfg_;
    std::string device_id_;
    std::string token_hash_;
    std::string request_id_;
    std::optional<std::int64_t> last_event_id_;
    asio::steady_timer ping_timer_;
    asio::steady_timer max_age_timer_;
    std::deque<SharedFrame> write_queue_;
    std::size_t queued_bytes_ = 0;
    bool writing_ = false;
    bool closed_ = false;
};

class HttpSession : public std::enable_shared_from_this<HttpSession> {
public:
    HttpSession(stream_protocol::socket socket, asio::any_io_executor db_exec,
                Store &store, SseHub &hub, const ServerConfig &cfg,
                TokenBucket &limiter,
                std::shared_ptr<std::size_t> active_sessions = {});
    ~HttpSession();

    void start();
    void close();

private:
    void arm_read_timer();
    void cancel_read_timer();
    void do_read();
    void handle_request(http::request<http::string_body> req);
    void handle_register(const http::request<http::string_body> &req,
                         const std::string &req_id, bool keep_alive);
    void handle_endpoint(const http::request<http::string_body> &req,
                         const std::string &req_id, bool keep_alive);
    void handle_events(const http::request<http::string_body> &req,
                       const std::string &req_id, bool keep_alive);
    void handle_unregister(const http::request<http::string_body> &req,
                           const std::string &req_id, bool keep_alive);
    bool parse_json_object(std::string_view body, nlohmann::json *out,
                           const std::string &req_id, bool keep_alive);
    void send_json(http::status status, const nlohmann::json &body,
                   const std::string &req_id, bool keep_alive,
                   bool cleanse_body = false);
    void send_error(http::status status, const std::string &code,
                    const std::string &msg, const std::string &req_id,
                    bool keep_alive);

    stream_protocol::socket socket_;
    asio::any_io_executor db_exec_;
    Store &store_;
    SseHub &hub_;
    const ServerConfig &cfg_;
    TokenBucket &limiter_;
    asio::steady_timer read_timer_;
    std::uint64_t read_gen_ = 0;
    std::shared_ptr<std::size_t> active_sessions_;
    beast::flat_buffer buffer_;
    std::optional<http::request_parser<http::string_body>> parser_;
    bool closed_ = false;
};

} // namespace gcm
