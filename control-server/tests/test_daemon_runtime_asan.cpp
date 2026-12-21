#include "daemon_runtime.hpp"
#include "test_common.hpp"

#include <chrono>
#include <cstddef>
#include <cstring>
#include <dirent.h>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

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

gcm::ServerConfig make_cfg() {
    gcm::ServerConfig cfg;
    cfg.control_secret.assign("ctrl-secret-runtime");
    cfg.bootstrap_secret.assign("boot-secret-runtime");
    CHECK(cfg.prepare_secret_digests());
    cfg.max_sse_clients = 32;
    cfg.max_sse_queue_bytes = 64 * 1024;
    cfg.ping_interval_sec = 0;
    cfg.sse_max_age_sec = 0;
    cfg.rate_limit_rps = 0.0;
    cfg.rate_limit_burst = 100.0;
    return cfg;
}

void pump_ioc(gcm::asio::io_context &ioc, int max_iters = 50) {
    for (int i = 0; i < max_iters; ++i) {
        if (ioc.poll() == 0) {
            break;
        }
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

    // Verify umask was restored to the caller's prior mask (not hardcoded 0077).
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
        gcm::asio::thread_pool db_pool(1);

        gcm::stream_protocol::acceptor acceptor(ioc);
        CHECK(gcm::bind_unix_socket(ioc, ws.sock_path, &acceptor, &err));

        gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
        gcm::SseHub hub(ioc, db_pool.get_executor(), store, cfg);
        gcm::Listener listener(ioc, db_pool.get_executor(), std::move(acceptor),
                               store, hub, cfg, limiter);
        listener.start();

        // Connect a client over the Unix socket and send a request missing
        // X-Control-Secret; expect 403 forbidden.
        gcm::stream_protocol::socket client(ioc);
        client.connect(gcm::stream_protocol::endpoint(ws.sock_path));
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
            ioc.poll();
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

        listener.stop();
        CHECK(listener.is_stopping());
        hub.stop_all();

        // Two-phase drain matching run_daemon().
        ioc.run();
        db_pool.join();
        ioc.restart();
        ioc.run();
        CHECK(listener.active_session_count() == 0);
        CHECK(::unlink(ws.sock_path.c_str()) == 0);
    }

    struct stat st{};
    CHECK(::stat(ws.sock_path.c_str(), &st) != 0);
    CHECK(count_open_fds() == base_fds);
}

void test_listener_session_cap(std::size_t cap) {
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
        gcm::asio::thread_pool db_pool(1);

        gcm::stream_protocol::acceptor acceptor(ioc);
        CHECK(gcm::bind_unix_socket(ioc, ws.sock_path, &acceptor, &err));

        gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
        gcm::SseHub hub(ioc, db_pool.get_executor(), store, cfg);
        gcm::Listener listener(ioc, db_pool.get_executor(), std::move(acceptor),
                               store, hub, cfg, limiter, cap);
        listener.start();

        std::vector<gcm::stream_protocol::socket> clients;
        clients.reserve(cap);
        for (std::size_t i = 0; i < cap; ++i) {
            gcm::stream_protocol::socket c(ioc);
            c.connect(gcm::stream_protocol::endpoint(ws.sock_path));
            clients.push_back(std::move(c));
            pump_ioc(ioc);
        }
        for (int i = 0; i < 100 && listener.active_session_count() < cap; ++i) {
            ioc.poll();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(listener.active_session_count() == cap);

        // One extra connection beyond the cap must be closed immediately.
        gcm::stream_protocol::socket extra(ioc);
        extra.connect(gcm::stream_protocol::endpoint(ws.sock_path));
        pump_ioc(ioc);

        extra.non_blocking(true);
        char byte = 0;
        bool saw_eof = false;
        for (int i = 0; i < 100; ++i) {
            ioc.poll();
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
        CHECK(listener.active_session_count() == cap);
        extra.close();

        // Stop listener: all active sessions close and drain cleanly.
        listener.stop();
        hub.stop_all();
        for (auto &c : clients) {
            gcm::beast::error_code cec;
            c.close(cec);
        }
        clients.clear();

        ioc.run();
        db_pool.join();
        ioc.restart();
        ioc.run();
        CHECK(listener.active_session_count() == 0);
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
    std::cout << "test_daemon_runtime_asan: ALL PASSED\n";
    return 0;
}
