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

class Listener {
public:
    Listener(asio::io_context &ioc, asio::any_io_executor db_exec,
             stream_protocol::acceptor acceptor, Store &store, SseHub &hub,
             const ServerConfig &cfg, KeyedRateLimiter &limiter,
             std::size_t max_sessions = kMaxHttpSessions);

    void start();
    void stop();

    std::size_t active_session_count() const { return *active_sessions_; }
    bool is_stopping() const { return stopping_; }

private:
    void do_accept();

    asio::any_io_executor db_exec_;
    stream_protocol::acceptor acceptor_;
    Store &store_;
    SseHub &hub_;
    const ServerConfig &cfg_;
    KeyedRateLimiter &limiter_;
    asio::steady_timer retry_timer_;
    std::shared_ptr<std::size_t> active_sessions_;
    std::vector<std::weak_ptr<HttpSession>> sessions_;
    std::size_t max_sessions_;
    bool stopping_ = false;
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
