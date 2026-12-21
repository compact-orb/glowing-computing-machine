#pragma once

#include <cstddef>
#include <iosfwd>
#include <memory>
#include <string>
#include <vector>

#include "cli_config.hpp"
#include "http_session.hpp"
#include "rate_limiter.hpp"
#include "server_config.hpp"
#include "sse_hub.hpp"
#include "store.hpp"

namespace gcm {

constexpr std::size_t kMaxHttpSessions = 256;

class Listener : public std::enable_shared_from_this<Listener> {
private:
    struct PassKey {
        explicit PassKey() = default;
    };

public:
    static std::shared_ptr<Listener> create(
        asio::io_context &ioc, stream_protocol::acceptor acceptor, SseHub &hub,
        const ServerConfig &cfg, std::shared_ptr<HttpRouter> router,
        std::size_t max_sessions = kMaxHttpSessions);

    Listener(PassKey, asio::io_context &ioc, stream_protocol::acceptor acceptor,
             SseHub &hub, const ServerConfig &cfg,
             std::shared_ptr<HttpRouter> router,
             std::size_t max_sessions = kMaxHttpSessions);

    Listener(const Listener &) = delete;
    Listener &operator=(const Listener &) = delete;
    Listener(Listener &&) = delete;
    Listener &operator=(Listener &&) = delete;

    void start();
    void stop();

    std::size_t active_session_count() const { return *active_sessions_; }
    bool is_stopping() const { return stopping_; }

private:
    void do_accept();

    stream_protocol::acceptor acceptor_;
    SseHub &hub_;
    const ServerConfig &cfg_;
    std::shared_ptr<HttpRouter> router_;
    asio::steady_timer retry_timer_;
    std::shared_ptr<std::size_t> active_sessions_;
    std::vector<std::weak_ptr<HttpSession>> sessions_;
    std::size_t max_sessions_;
    bool stopping_ = false;
};

class DaemonRuntime {
public:
    DaemonRuntime(Store &store, const ServerConfig &cfg,
                  std::size_t max_sessions = kMaxHttpSessions);
    ~DaemonRuntime() noexcept;

    DaemonRuntime(const DaemonRuntime &) = delete;
    DaemonRuntime &operator=(const DaemonRuntime &) = delete;
    DaemonRuntime(DaemonRuntime &&) = delete;
    DaemonRuntime &operator=(DaemonRuntime &&) = delete;

    bool start(const std::string &socket_path, std::string *err);
    void run();
    void stop();
    void shutdown() noexcept;

    asio::io_context &io_context() { return ioc_; }
    asio::any_io_executor db_executor() { return db_pool_.get_executor(); }
    KeyedRateLimiter &limiter() { return limiter_; }
    SseHub &hub() { return *hub_; }
    std::shared_ptr<SseHub> hub_ptr() const { return hub_; }
    std::shared_ptr<Listener> listener() const { return listener_; }

private:
    Store &store_;
    const ServerConfig &cfg_;
    std::size_t max_sessions_;
    asio::io_context ioc_{1};
    KeyedRateLimiter limiter_;
    std::shared_ptr<SseHub> hub_;
    std::shared_ptr<HttpRouter> router_;
    std::shared_ptr<Listener> listener_;
    // Declared after ioc_, limiter_, hub_, router_, and listener_ so its
    // worker joins before they unwind; trailing scalar/string fields
    // (socket_path_, stopped_, drained_) do not depend on worker teardown.
    asio::thread_pool db_pool_{1};
    std::string socket_path_;
    bool stopped_ = false;
    bool drained_ = false;
};

bool bind_unix_socket(asio::io_context &ioc, const std::string &socket_path,
                      stream_protocol::acceptor *acceptor_out,
                      std::string *err);

bool reload_secrets_from_disk(
    const CliOptions &opts, ServerConfig *cfg, std::ostream &log_os,
    const EnvLookup &env_lookup = default_env_lookup);

void sd_notify_state(const char *state,
                     const EnvLookup &env_lookup = default_env_lookup);

int run_daemon(const CliOptions &opts, Store &store, ServerConfig &cfg);

} // namespace gcm
