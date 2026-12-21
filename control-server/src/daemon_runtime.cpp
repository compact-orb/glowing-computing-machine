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

std::shared_ptr<Listener> Listener::create(
    asio::io_context &ioc, asio::any_io_executor db_exec,
    stream_protocol::acceptor acceptor, Store &store, SseHub &hub,
    const ServerConfig &cfg, KeyedRateLimiter &limiter,
    std::size_t max_sessions) {
    return std::make_shared<Listener>(PassKey{}, ioc, std::move(db_exec),
                                      std::move(acceptor), store, hub, cfg,
                                      limiter, max_sessions);
}

Listener::Listener(PassKey, asio::io_context &ioc,
                   asio::any_io_executor db_exec,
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
        [weak_self = weak_from_this()](const beast::error_code &ec,
                                       stream_protocol::socket sock) {
            auto self = weak_self.lock();
            if (!self || ec == asio::error::operation_aborted ||
                self->stopping_) {
                return;
            }
            if (ec) {
                std::cerr << "Accept error: " << ec.message() << "\n";
                self->retry_timer_.expires_after(
                    std::chrono::milliseconds(50));
                self->retry_timer_.async_wait(
                    [weak_retry = self->weak_from_this()](
                        const beast::error_code &tec) {
                        auto retry_self = weak_retry.lock();
                        if (retry_self && !tec && !retry_self->stopping_) {
                            retry_self->do_accept();
                        }
                    });
                return;
            }
            if (*self->active_sessions_ >= self->max_sessions_) {
                beast::error_code sec;
                sock.close(sec);
            } else {
                self->sessions_.erase(
                    std::remove_if(self->sessions_.begin(),
                                   self->sessions_.end(),
                                   [](const auto &wp) {
                                       return wp.expired();
                                   }),
                    self->sessions_.end());
                auto sess = std::make_shared<HttpSession>(
                    std::move(sock), self->db_exec_, self->store_, self->hub_,
                    self->cfg_, self->limiter_, self->active_sessions_);
                self->sessions_.push_back(sess);
                sess->start();
            }
            self->do_accept();
        });
}

DaemonRuntime::DaemonRuntime(Store &store, const ServerConfig &cfg,
                             std::size_t max_sessions)
    : store_(store),
      cfg_(cfg),
      max_sessions_(max_sessions),
      limiter_(cfg.rate_limit_rps, cfg.rate_limit_burst) {
    hub_ = SseHub::create(ioc_, db_pool_.get_executor(), store_, cfg_);
}

DaemonRuntime::~DaemonRuntime() noexcept { shutdown(); }

bool DaemonRuntime::start(const std::string &socket_path, std::string *err) {
    if (listener_ || stopped_ || drained_) {
        if (err != nullptr) {
            *err = "DaemonRuntime already started or stopped";
        }
        return false;
    }
    stream_protocol::acceptor acceptor(ioc_);
    if (!bind_unix_socket(ioc_, socket_path, &acceptor, err)) {
        return false;
    }
    socket_path_ = socket_path;
    listener_ = Listener::create(ioc_, db_pool_.get_executor(),
                                 std::move(acceptor), store_, *hub_, cfg_,
                                 limiter_, max_sessions_);
    listener_->start();
    return true;
}

void DaemonRuntime::run() { ioc_.run(); }

void DaemonRuntime::stop() {
    if (stopped_) {
        return;
    }
    stopped_ = true;
    if (listener_) {
        listener_->stop();
    }
    if (hub_) {
        hub_->stop_all();
    }
}

void DaemonRuntime::shutdown() noexcept {
    if (drained_) {
        return;
    }
    drained_ = true;
    try {
        stop();
        // Phase 1: drain pending cancellations on ioc_ before joining db_pool_.
        ioc_.restart();
        ioc_.run();
        // Join db_pool_ so no worker can post further work or touch Store.
        db_pool_.join();
        // Phase 2: drain any final callbacks posted by db_pool_ before exit.
        ioc_.restart();
        ioc_.run();
    } catch (const std::exception &e) {
        std::cerr << "DaemonRuntime shutdown error: " << e.what() << "\n";
        try {
            db_pool_.join();
        } catch (...) {
        }
    } catch (...) {
        std::cerr << "DaemonRuntime shutdown unknown error\n";
        try {
            db_pool_.join();
        } catch (...) {
        }
    }
    if (!socket_path_.empty()) {
        ::unlink(socket_path_.c_str());
        socket_path_.clear();
    }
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
    DaemonRuntime runtime(store, cfg);
    asio::signal_set sighup_sig(runtime.io_context(), SIGHUP);
    asio::signal_set stop_sig(runtime.io_context(), SIGINT, SIGTERM);

    std::string err;
    if (!runtime.start(opts.socket_path, &err)) {
        std::cerr << err << "\n";
        return 1;
    }

    std::function<void()> arm_sighup;
    arm_sighup = [&]() {
        sighup_sig.async_wait([&](const beast::error_code &ec, int sig) {
            (void)sig;
            if (ec) {
                return;
            }
            reload_secrets_from_disk(opts, &cfg, std::cerr);
            runtime.hub().sync_from_db();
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
        runtime.stop();
        sighup_sig.cancel();
    });

    sd_notify_state("READY=1");
    runtime.run();
    runtime.shutdown();
    return 0;
}

} // namespace gcm
