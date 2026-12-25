#include "daemon_runtime.hpp"
#include "http_sse_test_helpers.hpp"
#include "store_test_helpers.hpp"
#include "test_common.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <future>
#include <iostream>
#include <optional>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using gcm::test::StoreFixture;
using gcm::test::make_cfg;
using gcm::test::make_wg_pubkey;
using gcm::test::parse_http_response;
using gcm::test::poll_until_idle;

struct TempWorkspace {
    gcm::test::TempDir tmp{"gcm-runtime-test"};
    const std::string &dir = tmp.path;
    std::string db_path = tmp.path + "/control.db";
    std::string sock_path = tmp.path + "/control.sock";

    std::string write_file(const std::string &name,
                           const std::string &content) const {
        return tmp.write_file(name, content);
    }
};

struct ScopedEnvVar {
    std::string name;
    std::optional<std::string> prev;

    ScopedEnvVar(std::string env_name, const std::optional<std::string> &val)
        : name(std::move(env_name)) {
        if (const char *cur = std::getenv(name.c_str())) {
            prev = std::string(cur);
        }
        if (val.has_value()) {
            CHECK(::setenv(name.c_str(), val->c_str(), 1) == 0);
        } else {
            CHECK(::unsetenv(name.c_str()) == 0);
        }
    }

    ~ScopedEnvVar() {
        if (prev.has_value()) {
            (void)::setenv(name.c_str(), prev->c_str(), 1);
        } else {
            (void)::unsetenv(name.c_str());
        }
    }

    ScopedEnvVar(const ScopedEnvVar &) = delete;
    ScopedEnvVar &operator=(const ScopedEnvVar &) = delete;
};

int count_open_fds() {
    DIR *d = ::opendir("/proc/self/fd");
    CHECK(d != nullptr);
    int count = 0;
    while (struct dirent *ent = ::readdir(d)) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        ++count;
    }
    ::closedir(d);
    return count;
}

std::string recv_dgram_with_timeout(int fd, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    for (;;) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return {};
        }
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now)
                .count());
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, rem_ms);
        if (pr < 0 && errno == EINTR) {
            continue;
        }
        CHECK(pr > 0);
        char buf[128]{};
        ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        CHECK(n > 0);
        return std::string(buf, static_cast<std::size_t>(n));
    }
}

std::string send_unix_http_request(const std::string &sock_path,
                                   const std::string &req) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    CHECK(sock_path.size() < sizeof(addr.sun_path));
    std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);
    while (::connect(fd, reinterpret_cast<const struct sockaddr *>(&addr),
                     sizeof(addr)) != 0) {
        CHECK(errno == EINTR);
    }

    std::size_t off = 0;
    while (off < req.size()) {
        ssize_t n =
            ::send(fd, req.data() + off, req.size() - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        CHECK(n > 0);
        off += static_cast<std::size_t>(n);
    }

    std::string resp;
    char buf[4096];
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        auto now = std::chrono::steady_clock::now();
        CHECK(now < deadline);
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now)
                .count());
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, rem_ms);
        if (pr < 0 && errno == EINTR) {
            continue;
        }
        CHECK(pr > 0);
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0 || (n < 0 && errno == ECONNRESET)) {
            break;
        }
        CHECK(n > 0);
        resp.append(buf, static_cast<std::size_t>(n));
    }
    CHECK(::close(fd) == 0);
    return resp;
}

bool read_fd_until_contains(int fd, std::string *buf, const std::string &needle,
                            int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    char tmp[4096];
    while (buf->find(needle) == std::string::npos) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now)
                .count());
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, rem_ms);
        if (pr < 0 && errno == EINTR) {
            continue;
        }
        if (pr <= 0) {
            return false;
        }
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        buf->append(tmp, static_cast<std::size_t>(n));
    }
    return true;
}

bool wait_for_fd_eof(int fd, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    char tmp[256];
    for (;;) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now)
                .count());
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, rem_ms);
        if (pr < 0 && errno == EINTR) {
            continue;
        }
        if (pr <= 0) {
            return false;
        }
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0 || (n < 0 && errno == ECONNRESET)) {
            return true;
        }
        CHECK(n > 0);
    }
}

void test_bind_unix_socket_permissions_and_cleanup() {
    TempWorkspace ws;
    gcm::asio::io_context ioc(1);

    // Create a stale file at sock_path to verify unlink-before-bind.
    ws.write_file("control.sock", "stale");

    // Set a non-0077 initial mask to verify caller umask restoration.
    const mode_t initial_mask = 0022;
    const mode_t saved_mask = ::umask(initial_mask);

    gcm::stream_protocol::acceptor acceptor(ioc);
    std::string err;
    CHECK(gcm::bind_unix_socket(ioc, ws.sock_path, &acceptor, &err));
    CHECK(acceptor.is_open());

    struct stat st{};
    CHECK(::stat(ws.sock_path.c_str(), &st) == 0);
    CHECK((st.st_mode & 0777) == 0660);

    // Verify umask was restored to caller's prior mask (not hardcoded 0077).
    CHECK(::umask(initial_mask) == initial_mask);

    gcm::beast::error_code ec;
    acceptor.close(ec);
    CHECK(::unlink(ws.sock_path.c_str()) == 0);

    // Invalid parent directory fails cleanly and still restores prior umask.
    const mode_t fail_mask = 0026;
    ::umask(fail_mask);
    gcm::stream_protocol::acceptor bad_acc(ioc);
    CHECK(!gcm::bind_unix_socket(ioc, ws.dir + "/no-such-dir/control.sock",
                                 &bad_acc, &err));
    CHECK(err.find("Socket bind error") != std::string::npos);
    CHECK(::umask(saved_mask) == fail_mask);
}

void test_listener_request_and_clean_shutdown() {
    const int base_fds = count_open_fds();
    std::string sock_path;

    {
        StoreFixture fx("gcm-runtime-req");
        sock_path = fx.dir() + "/control.sock";

        gcm::ServerConfig cfg =
            make_cfg("ctrl-secret-runtime", "boot-secret-runtime");
        gcm::DaemonRuntime runtime(fx.store, cfg);
        std::string err;
        CHECK(runtime.start(sock_path, &err));

        // Connect a client over the Unix socket and send a request missing
        // X-Control-Secret; expect 403 forbidden.
        gcm::stream_protocol::socket client(runtime.io_context());
        client.connect(gcm::stream_protocol::endpoint(sock_path));
        const std::string req =
            "GET /v1/events HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: close\r\n\r\n";
        gcm::asio::write(client, gcm::asio::buffer(req));

        // Drive io_context until client receives the 403 response.
        std::string resp;
        char buf[1024];
        client.non_blocking(true);
        for (int i = 0; i < 100; ++i) {
            runtime.io_context().poll();
            gcm::beast::error_code rec;
            std::size_t n = client.read_some(gcm::asio::buffer(buf), rec);
            if (n > 0) {
                resp.append(buf, n);
            }
            if (rec == gcm::asio::error::eof) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        client.close();
        CHECK(resp.find("403 Forbidden") != std::string::npos);

        runtime.shutdown();
        CHECK(runtime.listener()->is_stopping());
        CHECK(runtime.listener()->active_session_count() == 0);
    }

    struct stat st{};
    CHECK(::stat(sock_path.c_str(), &st) != 0);
    CHECK(count_open_fds() == base_fds);
}

void test_listener_session_cap(std::size_t cap) {
    const int base_fds = count_open_fds();
    std::string sock_path;

    {
        StoreFixture fx("gcm-runtime-cap");
        sock_path = fx.dir() + "/control.sock";

        gcm::ServerConfig cfg =
            make_cfg("ctrl-secret-runtime", "boot-secret-runtime");
        gcm::DaemonRuntime runtime(fx.store, cfg, cap);
        std::string err;
        CHECK(runtime.start(sock_path, &err));

        std::vector<gcm::stream_protocol::socket> clients;
        clients.reserve(cap);
        for (std::size_t i = 0; i < cap; ++i) {
            gcm::stream_protocol::socket c(runtime.io_context());
            c.connect(gcm::stream_protocol::endpoint(sock_path));
            clients.push_back(std::move(c));
            poll_until_idle(runtime.io_context());
        }
        for (int i = 0;
             i < 100 && runtime.listener()->active_session_count() < cap; ++i) {
            runtime.io_context().poll();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(runtime.listener()->active_session_count() == cap);

        // One extra connection beyond the cap must be closed immediately.
        gcm::stream_protocol::socket extra(runtime.io_context());
        extra.connect(gcm::stream_protocol::endpoint(sock_path));
        poll_until_idle(runtime.io_context());

        extra.non_blocking(true);
        char byte = 0;
        bool saw_eof = false;
        for (int i = 0; i < 100; ++i) {
            runtime.io_context().poll();
            gcm::beast::error_code rec;
            std::size_t n = extra.read_some(gcm::asio::buffer(&byte, 1), rec);
            if (n == 0 && (rec == gcm::asio::error::eof ||
                           rec == gcm::asio::error::connection_reset)) {
                saw_eof = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(saw_eof);
        CHECK(runtime.listener()->active_session_count() == cap);
        extra.close();

        // Stop runtime: all active sessions close and drain cleanly via RAII.
        runtime.stop();
        for (auto &c : clients) {
            gcm::beast::error_code cec;
            c.close(cec);
        }
        clients.clear();

        runtime.shutdown();
        CHECK(runtime.listener()->active_session_count() == 0);
    }

    struct stat st{};
    CHECK(::stat(sock_path.c_str(), &st) != 0);
    CHECK(count_open_fds() == base_fds);
}

void test_daemon_runtime_exception_unwinding_and_mid_sync_teardown() {
    TempWorkspace ws;
    const int base_fds = count_open_fds();
    bool caught = false;
    std::thread unblocker;

    try {
        gcm::SubnetRange subnet{};
        std::string err;
        CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

        gcm::Store store;
        CHECK(store.open(ws.db_path, subnet, &err, 5000, true));

        auto reg = store.register_device(
            "dev-unwind", gcm::test::make_wg_pubkey(42),
            std::string("198.51.100.42"), 51820);
        CHECK(reg.ok);

        gcm::ServerConfig cfg = make_cfg();
        gcm::DaemonRuntime runtime(store, cfg);
        CHECK(runtime.start(ws.sock_path, &err));

        // Open a real SSE connection through Listener over the Unix socket.
        gcm::stream_protocol::socket sse_client(runtime.io_context());
        sse_client.connect(gcm::stream_protocol::endpoint(ws.sock_path));
        const std::string req =
            "GET /v1/events HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: " +
            std::string(cfg.control_secret.view()) +
            "\r\n"
            "Authorization: Bearer " +
            std::string(reg.bearer_token.view()) + "\r\n\r\n";
        gcm::asio::write(sse_client, gcm::asio::buffer(req));

        for (int i = 0; i < 200 && runtime.hub().client_count() == 0; ++i) {
            runtime.io_context().poll();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(runtime.hub().client_count() == 1);

        // Pause the real db_pool(1) worker, queue sync_from_db(), and throw
        // so ~DaemonRuntime() must stop Listener/SseHub and wait for the
        // active worker to finish before Store and ServerConfig unwind.
        auto worker_started = std::make_shared<std::promise<void>>();
        auto release_worker = std::make_shared<std::promise<void>>();
        auto release_future = release_worker->get_future().share();
        gcm::asio::post(runtime.db_executor(),
                        [worker_started, release_future]() {
                            worker_started->set_value();
                            release_future.wait();
                        });
        worker_started->get_future().wait();

        runtime.hub().sync_from_db();

        unblocker = std::thread([release_worker]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            release_worker->set_value();
        });

        throw std::runtime_error("simulated daemon failure");
    } catch (const std::runtime_error &e) {
        CHECK(std::string(e.what()) == "simulated daemon failure");
        caught = true;
    }

    if (unblocker.joinable()) {
        unblocker.join();
    }

    CHECK(caught);
    struct stat st{};
    CHECK(::stat(ws.sock_path.c_str(), &st) != 0);
    CHECK(count_open_fds() == base_fds);
}

void test_listener_weak_from_this_destroyed_before_accept_callback() {
    TempWorkspace ws;
    const int base_fds = count_open_fds();

    {
        gcm::SubnetRange subnet{};
        std::string err;
        CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

        gcm::Store store;
        CHECK(store.open(ws.db_path, subnet, &err, 5000, true));

        gcm::ServerConfig cfg = make_cfg();
        gcm::asio::io_context ioc(1);
        gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
        auto hub = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);

        gcm::stream_protocol::acceptor acceptor(ioc);
        CHECK(gcm::bind_unix_socket(ioc, ws.sock_path, &acceptor, &err));

        auto router = gcm::HttpRouter::create(ioc.get_executor(), store, *hub,
                                              cfg, limiter);
        auto listener = gcm::Listener::create(
            ioc, std::move(acceptor), *hub, cfg, std::move(router));
        std::weak_ptr<gcm::Listener> weak_listener = listener;
        listener->start();

        // Stop and drop the strong reference before ioc runs the cancelled
        // async_accept completion handler.
        listener->stop();
        listener.reset();
        CHECK(weak_listener.expired());

        ioc.run();
        hub->stop_all();
        CHECK(::unlink(ws.sock_path.c_str()) == 0);
    }

    CHECK(count_open_fds() == base_fds);
}

void test_reload_secrets_from_disk() {
    TempWorkspace ws;
    gcm::CliOptions opts;
    opts.control_secret_file = ws.write_file("control.secret", "ctrl-v1\n");
    opts.bootstrap_secret_file = ws.write_file("bootstrap.secret", "boot-v1\n");

    gcm::ServerConfig cfg;
    std::string err;
    CHECK(gcm::load_secrets(opts, &cfg, &err));
    CHECK(cfg.verify_control_secret("ctrl-v1"));
    CHECK(cfg.verify_bootstrap_secret("boot-v1"));

    // With CREDENTIALS_DIRECTORY set, SIGHUP reload is skipped.
    {
        std::ostringstream log;
        auto cred_env = [](const char *name) -> const char * {
            return std::string(name) == "CREDENTIALS_DIRECTORY"
                       ? "/run/cred/gcm"
                       : nullptr;
        };
        CHECK(!gcm::reload_secrets_from_disk(opts, &cfg, log, cred_env));
        CHECK(log.str().find("CREDENTIALS_DIRECTORY is active") !=
              std::string::npos);
        CHECK(cfg.verify_control_secret("ctrl-v1"));
    }

    // Update files on disk and reload with no CREDENTIALS_DIRECTORY.
    ws.write_file("control.secret", "ctrl-v2\n");
    ws.write_file("bootstrap.secret", "boot-v2\n");
    auto empty_env = [](const char *) -> const char * { return nullptr; };
    {
        std::ostringstream log;
        CHECK(gcm::reload_secrets_from_disk(opts, &cfg, log, empty_env));
        CHECK(log.str().find("Reloaded secrets on SIGHUP") !=
              std::string::npos);
        CHECK(cfg.verify_control_secret("ctrl-v2"));
        CHECK(!cfg.verify_control_secret("ctrl-v1"));
        CHECK(cfg.verify_bootstrap_secret("boot-v2"));
        CHECK(!cfg.verify_bootstrap_secret("boot-v1"));
    }

    // On failure (missing secret), prior secrets are preserved.
    opts.control_secret_file = ws.dir + "/missing.secret";
    {
        std::ostringstream log;
        CHECK(!gcm::reload_secrets_from_disk(opts, &cfg, log, empty_env));
        CHECK(log.str().find("keeping prior") != std::string::npos);
        CHECK(cfg.verify_control_secret("ctrl-v2"));
        CHECK(cfg.verify_bootstrap_secret("boot-v2"));
    }
}

void test_sd_notify_state() {
    TempWorkspace ws;
    const int base_fds = count_open_fds();

    auto make_notify_env = [](const std::string &val) -> gcm::EnvLookup {
        return [val](const char *name) -> const char * {
            return std::strcmp(name, "NOTIFY_SOCKET") == 0 ? val.c_str()
                                                           : nullptr;
        };
    };
    auto unset_env = [](const char *) -> const char * { return nullptr; };

    // Null/empty state and unset/empty NOTIFY_SOCKET are no-ops.
    gcm::sd_notify_state(nullptr, unset_env);
    gcm::sd_notify_state("", unset_env);
    gcm::sd_notify_state("READY=1", unset_env);
    gcm::sd_notify_state("READY=1", make_notify_env(""));
    CHECK(count_open_fds() == base_fds);

    // Invalid prefix, too-short, oversized, and nonexistent socket paths.
    gcm::sd_notify_state("READY=1", make_notify_env("relative/notify.sock"));
    gcm::sd_notify_state("READY=1", make_notify_env("/"));
    gcm::sd_notify_state("READY=1", make_notify_env("@"));
    gcm::sd_notify_state(
        "READY=1",
        make_notify_env("/" + std::string(sizeof(sockaddr_un::sun_path), 'a')));
    gcm::sd_notify_state(
        "READY=1",
        make_notify_env(
            "@" + std::string(sizeof(sockaddr_un::sun_path) + 1, 'a')));
    gcm::sd_notify_state("READY=1",
                         make_notify_env(ws.dir + "/nonexistent-notify.sock"));
    CHECK(count_open_fds() == base_fds);

    // Filesystem AF_UNIX SOCK_DGRAM delivery.
    {
        const std::string notify_path = ws.dir + "/notify.sock";
        int srv_fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        CHECK(srv_fd >= 0);

        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        CHECK(notify_path.size() < sizeof(addr.sun_path));
        std::memcpy(addr.sun_path, notify_path.c_str(), notify_path.size() + 1);
        const socklen_t addr_len = static_cast<socklen_t>(
            offsetof(struct sockaddr_un, sun_path) + notify_path.size() + 1);
        CHECK(::bind(srv_fd, reinterpret_cast<const struct sockaddr *>(&addr),
                     addr_len) == 0);

        const int fds_with_srv = count_open_fds();
        CHECK(fds_with_srv == base_fds + 1);

        auto notify_env = make_notify_env(notify_path);
        gcm::sd_notify_state("READY=1", notify_env);
        CHECK(count_open_fds() == fds_with_srv);

        char buf[64]{};
        ssize_t n = ::recv(srv_fd, buf, sizeof(buf), MSG_DONTWAIT);
        CHECK(n == 7);
        CHECK(std::string(buf, static_cast<std::size_t>(n)) == "READY=1");

        gcm::sd_notify_state("STOPPING=1", notify_env);
        CHECK(count_open_fds() == fds_with_srv);

        n = ::recv(srv_fd, buf, sizeof(buf), MSG_DONTWAIT);
        CHECK(n == 10);
        CHECK(std::string(buf, static_cast<std::size_t>(n)) == "STOPPING=1");

        CHECK(::close(srv_fd) == 0);
    }
    CHECK(count_open_fds() == base_fds);

    // Linux abstract (@) AF_UNIX SOCK_DGRAM delivery.
    {
        const std::string abs_name =
            "gcm-notify-test-" + std::to_string(::getpid());
        const std::string notify_val = "@" + abs_name;
        int srv_fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        CHECK(srv_fd >= 0);

        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        CHECK(notify_val.size() <= sizeof(addr.sun_path));
        addr.sun_path[0] = '\0';
        std::memcpy(addr.sun_path + 1, abs_name.data(), abs_name.size());
        const socklen_t addr_len = static_cast<socklen_t>(
            offsetof(struct sockaddr_un, sun_path) + notify_val.size());
        CHECK(::bind(srv_fd, reinterpret_cast<const struct sockaddr *>(&addr),
                     addr_len) == 0);

        const int fds_with_srv = count_open_fds();
        CHECK(fds_with_srv == base_fds + 1);

        gcm::sd_notify_state("READY=1", make_notify_env(notify_val));
        CHECK(count_open_fds() == fds_with_srv);

        char buf[64]{};
        ssize_t n = ::recv(srv_fd, buf, sizeof(buf), MSG_DONTWAIT);
        CHECK(n == 7);
        CHECK(std::string(buf, static_cast<std::size_t>(n)) == "READY=1");

        CHECK(::close(srv_fd) == 0);
    }
    CHECK(count_open_fds() == base_fds);
}

void test_run_daemon_sighup_and_sigterm() {
    const int base_fds = count_open_fds();
    std::string sock_path;

    {
        StoreFixture fx("gcm-run-daemon");
        sock_path = fx.dir() + "/control.sock";
        const std::string notify_path = fx.dir() + "/notify.sock";

        auto write_secret = [&](const std::string &name,
                                const std::string &val) {
            std::string full = fx.dir() + "/" + name;
            std::ofstream ofs(full, std::ios::binary | std::ios::trunc);
            CHECK(ofs.is_open());
            ofs << val << "\n";
            ofs.close();
            CHECK(ofs.good());
            return full;
        };

        gcm::CliOptions opts;
        opts.db_path = fx.db_path();
        opts.socket_path = sock_path;
        opts.control_secret_file = write_secret("control.secret", "ctrl-v1");
        opts.bootstrap_secret_file =
            write_secret("bootstrap.secret", "boot-v1");

        gcm::ServerConfig cfg = make_cfg();
        std::string err;
        CHECK(gcm::load_secrets(opts, &cfg, &err));

        // Bind failure path returns 1 without leaving a socket behind.
        {
            gcm::CliOptions bad_opts = opts;
            bad_opts.socket_path = fx.dir() + "/missing-dir/control.sock";
            CHECK(gcm::run_daemon(bad_opts, fx.store, cfg) == 1);
        }

        // Bind NOTIFY_SOCKET datagram receiver for deterministic readiness.
        int notify_fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        CHECK(notify_fd >= 0);
        struct sockaddr_un naddr{};
        naddr.sun_family = AF_UNIX;
        CHECK(notify_path.size() < sizeof(naddr.sun_path));
        std::memcpy(naddr.sun_path, notify_path.c_str(),
                    notify_path.size() + 1);
        const socklen_t nlen = static_cast<socklen_t>(
            offsetof(struct sockaddr_un, sun_path) + notify_path.size() + 1);
        CHECK(::bind(notify_fd,
                     reinterpret_cast<const struct sockaddr *>(&naddr),
                     nlen) == 0);

        ScopedEnvVar guard_notify("NOTIFY_SOCKET", notify_path);
        ScopedEnvVar guard_cred("CREDENTIALS_DIRECTORY", std::nullopt);

        int daemon_rc = -1;
        std::thread daemon_thread([&]() {
            daemon_rc = gcm::run_daemon(opts, fx.store, cfg);
        });

        // Wait deterministically until signal handlers and listener are armed.
        CHECK(recv_dgram_with_timeout(notify_fd, 5000) == "READY=1");

        // Register dev-1 over Unix socket using v1 secrets.
        auto make_reg_req = [&](const std::string &ctrl,
                                const std::string &boot,
                                const std::string &dev_id,
                                const std::string &pk) {
            std::string body =
                R"({"device_id":")" + dev_id + R"(","wg_p2p_pubkey":")" + pk +
                R"("})";
            return "POST /v1/register HTTP/1.1\r\n"
                   "Host: localhost\r\n"
                   "Connection: close\r\n"
                   "X-Control-Secret: " + ctrl + "\r\n"
                   "Authorization: Bearer " + boot + "\r\n"
                   "Content-Type: application/json\r\n"
                   "Content-Length: " + std::to_string(body.size()) +
                   "\r\n\r\n" + body;
        };

        auto reg1 = parse_http_response(send_unix_http_request(
            sock_path,
            make_reg_req("ctrl-v1", "boot-v1", "dev-1", make_wg_pubkey(301))));
        CHECK(reg1.status == 200);
        const std::string tok1 = reg1.json_body["bearer_token"];
        CHECK(!tok1.empty());

        // Open a live SSE stream for dev-1.
        int sse_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(sse_fd >= 0);
        struct sockaddr_un saddr{};
        saddr.sun_family = AF_UNIX;
        CHECK(sock_path.size() < sizeof(saddr.sun_path));
        std::memcpy(saddr.sun_path, sock_path.c_str(), sock_path.size() + 1);
        while (::connect(sse_fd,
                         reinterpret_cast<const struct sockaddr *>(&saddr),
                         sizeof(saddr)) != 0) {
            CHECK(errno == EINTR);
        }
        const std::string sse_req =
            "GET /v1/events HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: ctrl-v1\r\n"
            "Authorization: Bearer " + tok1 + "\r\n\r\n";
        std::size_t off = 0;
        while (off < sse_req.size()) {
            ssize_t n = ::send(sse_fd, sse_req.data() + off,
                               sse_req.size() - off, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) {
                continue;
            }
            CHECK(n > 0);
            off += static_cast<std::size_t>(n);
        }
        std::string sse_buf;
        CHECK(read_fd_until_contains(sse_fd, &sse_buf, "event: snapshot\n",
                                     5000));
        CHECK(sse_buf.find("HTTP/1.1 200 OK\r\n") == 0);

        // Rotate secrets on disk and perform an out-of-process DB mutation via
        // a separate Store connection, then signal SIGHUP.
        write_secret("control.secret", "ctrl-v2");
        write_secret("bootstrap.secret", "boot-v2");
        {
            gcm::Store ext_store;
            CHECK(ext_store.open(fx.db_path(), fx.subnet, &err));
            auto ext_reg = ext_store.register_device(
                "dev-ext", make_wg_pubkey(302), std::string("198.51.100.90"),
                51820);
            CHECK(ext_reg.ok);
        }

        CHECK(::kill(::getpid(), SIGHUP) == 0);

        // SIGHUP triggers hub.sync_from_db(), pushing dev-ext to SSE stream.
        CHECK(read_fd_until_contains(sse_fd, &sse_buf, "dev-ext", 5000));

        // SIGHUP also reloaded secrets: v1 is rejected, v2 succeeds.
        auto old_sec_resp = parse_http_response(send_unix_http_request(
            sock_path,
            make_reg_req("ctrl-v1", "boot-v2", "dev-2", make_wg_pubkey(303))));
        CHECK(old_sec_resp.status == 403);

        auto new_sec_resp = parse_http_response(send_unix_http_request(
            sock_path,
            make_reg_req("ctrl-v2", "boot-v2", "dev-2", make_wg_pubkey(303))));
        CHECK(new_sec_resp.status == 200);

        // Signal SIGTERM: daemon notifies STOPPING=1, closes SSE stream, drains
        // db_pool + io_context in two phases, and unlinks the Unix socket.
        CHECK(::kill(::getpid(), SIGTERM) == 0);
        CHECK(recv_dgram_with_timeout(notify_fd, 5000) == "STOPPING=1");
        CHECK(wait_for_fd_eof(sse_fd, 5000));

        daemon_thread.join();
        CHECK(daemon_rc == 0);
        CHECK(cfg.verify_control_secret("ctrl-v2"));
        CHECK(cfg.verify_bootstrap_secret("boot-v2"));

        struct stat st{};
        CHECK(::stat(sock_path.c_str(), &st) != 0);

        CHECK(::close(sse_fd) == 0);
        CHECK(::close(notify_fd) == 0);
    }

    CHECK(count_open_fds() == base_fds);
}

} // namespace

int main() {
    test_bind_unix_socket_permissions_and_cleanup();
    test_listener_request_and_clean_shutdown();
    test_listener_session_cap(3);

    // Also verify kMaxHttpSessions (256) directly when RLIMIT_NOFILE permits.
    CHECK(gcm::kMaxHttpSessions == 256);
    struct rlimit rl{};
    if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur >= 768) {
        test_listener_session_cap(gcm::kMaxHttpSessions);
    }

    test_reload_secrets_from_disk();
    test_sd_notify_state();
    test_daemon_runtime_exception_unwinding_and_mid_sync_teardown();
    test_listener_weak_from_this_destroyed_before_accept_callback();
    test_run_daemon_sighup_and_sigterm();
    std::cout << "test_daemon_runtime_asan: ALL PASSED\n";
    return 0;
}
