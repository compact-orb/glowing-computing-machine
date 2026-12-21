#include "daemon_runtime.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

namespace gcm {

namespace {

class UmaskGuard {
public:
    explicit UmaskGuard(mode_t mask) noexcept : prev_(::umask(mask)) {}
    ~UmaskGuard() { ::umask(prev_); }

    UmaskGuard(const UmaskGuard &) = delete;
    UmaskGuard &operator=(const UmaskGuard &) = delete;

private:
    mode_t prev_;
};

class UnlinkGuard {
public:
    explicit UnlinkGuard(std::string path) noexcept
        : path_(std::move(path)), armed_(true) {}
    ~UnlinkGuard() {
        if (armed_) {
            ::unlink(path_.c_str());
        }
    }

    UnlinkGuard(const UnlinkGuard &) = delete;
    UnlinkGuard &operator=(const UnlinkGuard &) = delete;

    void release() noexcept { armed_ = false; }

private:
    std::string path_;
    bool armed_ = false;
};

class FdGuard {
public:
    explicit FdGuard(int fd) noexcept : fd_(fd) {}
    ~FdGuard() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    FdGuard(const FdGuard &) = delete;
    FdGuard &operator=(const FdGuard &) = delete;

    int get() const noexcept { return fd_; }
    explicit operator bool() const noexcept { return fd_ >= 0; }

private:
    int fd_ = -1;
};

} // namespace

Listener::Listener(asio::io_context &ioc, asio::any_io_executor db_exec,
                   stream_protocol::acceptor acceptor, Store &store,
                   SseHub &hub, const ServerConfig &cfg,
                   KeyedRateLimiter &limiter, std::size_t max_sessions)
    : db_exec_(std::move(db_exec)),
      acceptor_(std::move(acceptor)),
      store_(store),
      hub_(hub),
      cfg_(cfg),
      limiter_(limiter),
      retry_timer_(ioc),
      active_sessions_(std::make_shared<std::size_t>(0)),
      max_sessions_(max_sessions) {}

void Listener::start() { do_accept(); }

void Listener::stop() {
    stopping_ = true;
    retry_timer_.cancel();
    beast::error_code ec;
    acceptor_.close(ec);
    for (const auto &wp : sessions_) {
        if (auto s = wp.lock()) {
            s->close();
        }
    }
    sessions_.clear();
}

void Listener::do_accept() {
    if (stopping_ || !acceptor_.is_open()) {
        return;
    }
    acceptor_.async_accept(
        [this](const beast::error_code &ec, stream_protocol::socket sock) {
            if (ec == asio::error::operation_aborted || stopping_) {
                return;
            }
            if (ec) {
                std::cerr << "Accept error: " << ec.message() << "\n";
                retry_timer_.expires_after(std::chrono::milliseconds(50));
                retry_timer_.async_wait(
                    [this](const beast::error_code &tec) {
                        if (!tec && !stopping_) {
                            do_accept();
                        }
                    });
                return;
            }
            if (*active_sessions_ >= max_sessions_) {
                beast::error_code sec;
                sock.close(sec);
            } else {
                sessions_.erase(
                    std::remove_if(sessions_.begin(), sessions_.end(),
                                   [](const auto &wp) {
                                       return wp.expired();
                                   }),
                    sessions_.end());
                auto sess = std::make_shared<HttpSession>(
                    std::move(sock), db_exec_, store_, hub_, cfg_, limiter_,
                    active_sessions_);
                sessions_.push_back(sess);
                sess->start();
            }
            do_accept();
        });
}

bool bind_unix_socket(asio::io_context &ioc, const std::string &socket_path,
                      stream_protocol::acceptor *acceptor_out,
                      std::string *err) {
    if (::unlink(socket_path.c_str()) != 0 && errno != ENOENT) {
        *err = "Cannot unlink existing socket " + socket_path + ": " +
               std::strerror(errno);
        return false;
    }

    stream_protocol::acceptor acceptor(ioc);
    beast::error_code bec;
    stream_protocol::endpoint ep(socket_path);
    acceptor.open(ep.protocol(), bec);
    if (bec) {
        *err = "Socket open error: " + bec.message();
        return false;
    }
    // Widen startup umask (0077 in main.cpp) to 0027 across bind() so the
    // socket is created group-readable without a TOCTOU window before
    // chmod(0660), then restore the caller's prior umask on all paths to
    // protect SQLite WAL files.
    {
        UmaskGuard umask_guard(0027);
        acceptor.bind(ep, bec);
    }
    if (bec) {
        *err = "Socket bind error (" + socket_path + "): " + bec.message();
        return false;
    }
    UnlinkGuard unlink_guard(socket_path);
    if (::chmod(socket_path.c_str(), 0660) != 0) {
        *err = std::string("Socket chmod error: ") + std::strerror(errno);
        return false;
    }
    acceptor.listen(asio::socket_base::max_listen_connections, bec);
    if (bec) {
        *err = "Socket listen error: " + bec.message();
        return false;
    }
    unlink_guard.release();
    *acceptor_out = std::move(acceptor);
    return true;
}

bool reload_secrets_from_disk(const CliOptions &opts, ServerConfig *cfg,
                              std::ostream &log_os,
                              const EnvLookup &env_lookup) {
    const char *cred_dir = lookup_env(env_lookup, "CREDENTIALS_DIRECTORY");
    if (cred_dir != nullptr && cred_dir[0] != '\0') {
        log_os << "SIGHUP: systemd CREDENTIALS_DIRECTORY is active;"
               << " restart gcm-control.service to reload secrets\n";
        return false;
    }

    ServerConfig next_cfg;
    std::string reload_err;
    if (!load_secrets(opts, &next_cfg, &reload_err)) {
        log_os << "SIGHUP secret reload failed (keeping prior): "
               << reload_err << "\n";
        return false;
    }

    cfg->control_secret = std::move(next_cfg.control_secret);
    cfg->bootstrap_secret = std::move(next_cfg.bootstrap_secret);
    cfg->control_secret_digest = std::move(next_cfg.control_secret_digest);
    cfg->bootstrap_secret_digest = std::move(next_cfg.bootstrap_secret_digest);
    log_os << "Reloaded secrets on SIGHUP\n";
    return true;
}

void sd_notify_state(const char *state, const EnvLookup &env_lookup) {
    if (state == nullptr || state[0] == '\0') {
        return;
    }
    const char *notify_socket = lookup_env(env_lookup, "NOTIFY_SOCKET");
    if (notify_socket == nullptr || notify_socket[0] == '\0') {
        return;
    }
    const char prefix = notify_socket[0];
    if (prefix != '/' && prefix != '@') {
        return;
    }
    const std::size_t path_len = std::strlen(notify_socket);
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path_len < 2 ||
        (prefix == '/' && path_len >= sizeof(addr.sun_path)) ||
        (prefix == '@' && path_len > sizeof(addr.sun_path))) {
        std::cerr << "Warning: ignoring invalid NOTIFY_SOCKET length\n";
        return;
    }
    std::memcpy(addr.sun_path, notify_socket, path_len);
    socklen_t addr_len = 0;
    // Linux abstract socket names are length-delimited and include any
    // trailing NUL byte, which would miss systemd's Type=notify socket;
    // filesystem paths still need the trailing NUL terminator.
    if (prefix == '@') {
        addr.sun_path[0] = '\0';
        addr_len = static_cast<socklen_t>(
            offsetof(struct sockaddr_un, sun_path) + path_len);
    } else {
        addr.sun_path[path_len] = '\0';
        addr_len = static_cast<socklen_t>(
            offsetof(struct sockaddr_un, sun_path) + path_len + 1);
    }
    FdGuard fd(::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!fd) {
        std::cerr << "Warning: NOTIFY_SOCKET socket() failed: "
                  << std::strerror(errno) << "\n";
        return;
    }
    const ssize_t sent = ::sendto(
        fd.get(), state, std::strlen(state), MSG_NOSIGNAL,
        reinterpret_cast<const struct sockaddr *>(&addr), addr_len);
    if (sent < 0) {
        std::cerr << "Warning: NOTIFY_SOCKET sendto(" << state
                  << ") failed: " << std::strerror(errno) << "\n";
    }
}

int run_daemon(const CliOptions &opts, Store &store, ServerConfig &cfg) {
    asio::io_context ioc(1);
    asio::thread_pool db_pool(1);
    asio::signal_set sighup_sig(ioc, SIGHUP);
    asio::signal_set stop_sig(ioc, SIGINT, SIGTERM);

    stream_protocol::acceptor acceptor(ioc);
    std::string err;
    if (!bind_unix_socket(ioc, opts.socket_path, &acceptor, &err)) {
        std::cerr << err << "\n";
        return 1;
    }

    KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
    SseHub hub(ioc, db_pool.get_executor(), store, cfg);
    Listener listener(ioc, db_pool.get_executor(), std::move(acceptor), store,
                      hub, cfg, limiter);
    listener.start();

    std::function<void()> arm_sighup;
    arm_sighup = [&]() {
        sighup_sig.async_wait([&](const beast::error_code &ec, int sig) {
            (void)sig;
            if (ec) {
                return;
            }
            reload_secrets_from_disk(opts, &cfg, std::cerr);
            hub.sync_from_db();
            arm_sighup();
        });
    };
    arm_sighup();

    stop_sig.async_wait([&](const beast::error_code &ec, int sig) {
        (void)sig;
        if (ec) {
            return;
        }
        sd_notify_state("STOPPING=1");
        listener.stop();
        hub.stop_all();
        sighup_sig.cancel();
    });

    sd_notify_state("READY=1");

    // After the first run exits, join db_pool so no worker can post more
    // work, then restart and run ioc again to drain final DB callbacks.
    ioc.run();
    db_pool.join();
    ioc.restart();
    ioc.run();
    ::unlink(opts.socket_path.c_str());
    return 0;
}

} // namespace gcm
