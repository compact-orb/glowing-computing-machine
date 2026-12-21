#include "http_session.hpp"
#include "store.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <openssl/crypto.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr std::size_t kMaxSecretFileBytes = 4096;
constexpr std::size_t kMaxHttpSessions = 256;

struct CliOptions {
    std::string bootstrap_secret_file;
    std::string control_secret_file;
    std::string db_path = "/var/lib/gcm-control/control.db";
    std::string dns_domain = "gcm.internal";
    std::vector<std::string> dns_upstreams;
    std::size_t max_sse_clients = 128;
    std::size_t max_sse_queue_bytes = 256 * 1024;
    int p2p_port = 0;
    int ping_interval_sec = 20;
    double rate_limit_burst = 30.0;
    double rate_limit_rps = 10.0;
    std::optional<std::string> remove_device_id;
    bool show_help = false;
    std::string socket_path = "/run/gcm-control/control.sock";
    int sse_max_age_sec = 0;
    std::string subnet_cidr = "198.19.240.0/24";
};

void print_usage(std::ostream &os, const char *prog) {
    os << "Usage: " << prog << " [OPTIONS]\n"
       << "  --db <path>                      SQLite DB path\n"
       << "                                   "
          "(default: /var/lib/gcm-control/control.db)\n"
       << "  --dns-domain <domain>            Internal P2P DNS suffix\n"
       << "                                   (default: gcm.internal)\n"
       << "  --dns-upstream <ip@port#sni>     DoT upstream, repeatable/CSV\n"
       << "                                   (default: "
          "1.1.1.1@853#cloudflare-dns.com,\n"
       << "                                    "
          "9.9.9.9@853#dns.quad9.net)\n"
       << "  -h, --help                       Show this help message\n"
       << "  --max-sse-clients <N>            Max SSE client count "
          "(default: 128)\n"
       << "  --max-sse-queue-bytes <N>        Slow-client drop limit in bytes\n"
       << "                                   (default: 262144)\n"
       << "  --p2p-port <port>                EPF port (0=off, default: 0)\n"
       << "  --ping-interval-sec <N>          SSE ping seconds "
          "(0=off, default: 20)\n"
       << "  --rate-limit-burst <float>       Per-client burst cap "
          "(default: 30.0)\n"
       << "  --rate-limit-rps <float>         Per-client refill RPS\n"
       << "                                   (0=off, default: 10.0)\n"
       << "  --remove <device_id>             Remove peer locally\n"
       << "  --socket <path>                  Unix socket path\n"
       << "                                   "
          "(default: /run/gcm-control/control.sock)\n"
       << "  --sse-max-age-sec <N>            SSE recycle age "
          "(0=off, default: 0)\n"
       << "  --subnet <cidr>                  RFC2544 CIDR "
          "(default: 198.19.240.0/24)\n"
       << "\nEnvironment variables:\n"
       << "  CREDENTIALS_DIRECTORY            Directory for bootstrap_secret\n"
       << "                                   and control_secret (default:\n"
       << "                                   "
          "/etc/gcm-control/{bootstrap,control}.secret)\n"
       << "  DNS_DOMAIN                       Default value for --dns-domain\n"
       << "  DNS_UPSTREAMS                    Comma-separated default list\n"
       << "                                   for --dns-upstream\n"
       << "  P2P_PORT                         Default value for --p2p-port "
          "(0..65535)\n"
       << "  SUBNET                           Default value for --subnet\n";
}

void sd_notify_state(const char *state) {
    if (state == nullptr || state[0] == '\0') {
        return;
    }
    const char *notify_socket = std::getenv("NOTIFY_SOCKET");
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
    if (prefix == '@') {
        addr.sun_path[0] = '\0';
        addr_len = static_cast<socklen_t>(
            offsetof(struct sockaddr_un, sun_path) + path_len);
    } else {
        addr.sun_path[path_len] = '\0';
        addr_len = static_cast<socklen_t>(
            offsetof(struct sockaddr_un, sun_path) + path_len + 1);
    }
    int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        std::cerr << "Warning: NOTIFY_SOCKET socket() failed: "
                  << std::strerror(errno) << "\n";
        return;
    }
    const ssize_t sent = ::sendto(
        fd, state, std::strlen(state), MSG_NOSIGNAL,
        reinterpret_cast<const struct sockaddr *>(&addr), addr_len);
    if (sent < 0) {
        std::cerr << "Warning: NOTIFY_SOCKET sendto(" << state
                  << ") failed: " << std::strerror(errno) << "\n";
    }
    ::close(fd);
}

void resolve_secret_paths(CliOptions *opts) {
    const char *cred_dir = std::getenv("CREDENTIALS_DIRECTORY");
    if (cred_dir != nullptr && cred_dir[0] != '\0') {
        std::string base(cred_dir);
        opts->bootstrap_secret_file = base + "/bootstrap_secret";
        opts->control_secret_file = base + "/control_secret";
    } else {
        opts->bootstrap_secret_file = "/etc/gcm-control/bootstrap.secret";
        opts->control_secret_file = "/etc/gcm-control/control.secret";
    }
}

std::string compute_policy_hash(const gcm::ServerConfig &cfg) {
    nlohmann::json pol = {
        {"dns", gcm::dns_policy_to_json(cfg.dns)},
        {"p2p_port", cfg.p2p_port},
    };
    return gcm::sha256_hex(pol.dump());
}

template <typename Fn>
bool parse_number(const std::string &s, Fn conv) {
    if (s.empty() || std::isspace(static_cast<unsigned char>(s[0]))) {
        return false;
    }
    try {
        std::size_t pos = 0;
        conv(s, &pos);
        return pos == s.size();
    } catch (...) {
        return false;
    }
}

bool parse_size(const std::string &s, std::size_t *out) {
    if (s.empty() || !std::isdigit(static_cast<unsigned char>(s[0]))) {
        return false;
    }
    return parse_number(s, [&](const std::string &in, std::size_t *pos) {
        *out = static_cast<std::size_t>(std::stoull(in, pos, 10));
    });
}

bool parse_int(const std::string &s, int *out) {
    return parse_number(s, [&](const std::string &in, std::size_t *pos) {
        *out = std::stoi(in, pos, 10);
    });
}

bool parse_double(const std::string &s, double *out) {
    return parse_number(s, [&](const std::string &in, std::size_t *pos) {
        *out = std::stod(in, pos);
    });
}

bool parse_dns_upstreams_csv(const std::string &csv,
                             std::vector<std::string> *out, std::string *err) {
    std::size_t pos = 0;
    bool added = false;
    while (pos < csv.size()) {
        auto comma = csv.find(',', pos);
        std::string tok = (comma == std::string::npos)
                              ? csv.substr(pos)
                              : csv.substr(pos, comma - pos);
        if (!tok.empty()) {
            if (!gcm::is_valid_dns_upstream(tok)) {
                *err = "Invalid DNS upstream '" + tok +
                       "' (expected ip@port#sni)";
                return false;
            }
            out->push_back(std::move(tok));
            added = true;
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    if (!added) {
        *err = "Empty DNS upstream list";
        return false;
    }
    return true;
}

bool load_env_defaults(CliOptions *opts, std::string *err) {
    if (const char *dom = std::getenv("DNS_DOMAIN"); dom && dom[0] != '\0') {
        if (!gcm::is_valid_dns_domain(dom)) {
            *err = "Invalid DNS_DOMAIN (expected non-.local domain)";
            return false;
        }
        opts->dns_domain = dom;
    }
    if (const char *ups = std::getenv("DNS_UPSTREAMS"); ups && ups[0] != '\0') {
        if (!parse_dns_upstreams_csv(ups, &opts->dns_upstreams, err)) {
            return false;
        }
    }
    if (const char *pp = std::getenv("P2P_PORT"); pp && pp[0] != '\0') {
        if (!parse_int(pp, &opts->p2p_port) ||
            opts->p2p_port < 0 || opts->p2p_port > 65535) {
            *err = "Invalid P2P_PORT (expected 0..65535)";
            return false;
        }
    }
    if (const char *sub = std::getenv("SUBNET"); sub && sub[0] != '\0') {
        opts->subnet_cidr = sub;
    }
    return true;
}

bool parse_args(int argc, char **argv, CliOptions *opts, std::string *err) {
    bool cli_ups_set = false;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            opts->show_help = true;
            return true;
        }

        std::string key = arg;
        std::string val;
        bool has_eq = false;
        auto eq = arg.find('=');
        if (eq != std::string::npos) {
            key = arg.substr(0, eq);
            val = arg.substr(eq + 1);
            has_eq = true;
        }

        auto need_val = [&](std::string *out) -> bool {
            if (has_eq) {
                *out = val;
                return true;
            }
            if (i + 1 >= argc) {
                *err = "Missing value for " + key;
                return false;
            }
            *out = argv[++i];
            return true;
        };

        std::string v;
        if (key == "--socket") {
            if (!need_val(&opts->socket_path)) return false;
        } else if (key == "--db") {
            if (!need_val(&opts->db_path)) return false;
        } else if (key == "--dns-domain") {
            if (!need_val(&v)) return false;
            if (!gcm::is_valid_dns_domain(v)) {
                *err = "Invalid --dns-domain (expected non-.local domain)";
                return false;
            }
            opts->dns_domain = v;
        } else if (key == "--dns-upstream") {
            if (!need_val(&v)) return false;
            if (!cli_ups_set) {
                opts->dns_upstreams.clear();
                cli_ups_set = true;
            }
            if (!parse_dns_upstreams_csv(v, &opts->dns_upstreams, err)) {
                return false;
            }
        } else if (key == "--p2p-port") {
            if (!need_val(&v)) return false;
            if (!parse_int(v, &opts->p2p_port) ||
                opts->p2p_port < 0 || opts->p2p_port > 65535) {
                *err = "Invalid --p2p-port (expected 0..65535)";
                return false;
            }
        } else if (key == "--subnet") {
            if (!need_val(&opts->subnet_cidr)) return false;
        } else if (key == "--remove") {
            if (!need_val(&v)) return false;
            opts->remove_device_id = v;
        } else if (key == "--max-sse-clients") {
            if (!need_val(&v)) return false;
            if (!parse_size(v, &opts->max_sse_clients) ||
                opts->max_sse_clients == 0) {
                *err = "Invalid --max-sse-clients (min 1)";
                return false;
            }
        } else if (key == "--max-sse-queue-bytes") {
            if (!need_val(&v)) return false;
            if (!parse_size(v, &opts->max_sse_queue_bytes) ||
                opts->max_sse_queue_bytes < 1024) {
                *err = "Invalid --max-sse-queue-bytes (min 1024)";
                return false;
            }
        } else if (key == "--ping-interval-sec") {
            if (!need_val(&v)) return false;
            if (!parse_int(v, &opts->ping_interval_sec) ||
                opts->ping_interval_sec < 0) {
                *err = "Invalid --ping-interval-sec (min 0)";
                return false;
            }
        } else if (key == "--sse-max-age-sec") {
            if (!need_val(&v)) return false;
            if (!parse_int(v, &opts->sse_max_age_sec) ||
                opts->sse_max_age_sec < 0) {
                *err = "Invalid --sse-max-age-sec (min 0)";
                return false;
            }
        } else if (key == "--rate-limit-rps") {
            if (!need_val(&v)) return false;
            if (!parse_double(v, &opts->rate_limit_rps) ||
                opts->rate_limit_rps < 0.0) {
                *err = "Invalid --rate-limit-rps (min 0)";
                return false;
            }
        } else if (key == "--rate-limit-burst") {
            if (!need_val(&v)) return false;
            if (!parse_double(v, &opts->rate_limit_burst) ||
                opts->rate_limit_burst < 1.0) {
                *err = "Invalid --rate-limit-burst (min 1)";
                return false;
            }
        } else {
            *err = "Unknown argument: " + key;
            return false;
        }
    }
    return true;
}

bool read_secret_file(const std::string &path, std::string *out,
                      std::string *err) {
    if (path.empty()) {
        *err = "Secret file path is empty";
        return false;
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        *err = "Cannot open secret file: " + path;
        return false;
    }
    std::string content(kMaxSecretFileBytes + 1, '\0');
    ifs.read(content.data(), static_cast<std::streamsize>(content.size()));
    std::streamsize nread = ifs.gcount();
    auto cleanse = [&]() {
        if (!content.empty()) {
            OPENSSL_cleanse(content.data(), content.size());
        }
    };
    if (ifs.bad()) {
        cleanse();
        *err = "Failed reading secret file: " + path;
        return false;
    }
    if (static_cast<std::size_t>(nread) > kMaxSecretFileBytes) {
        cleanse();
        *err = "Secret file exceeds 4096 byte limit: " + path;
        return false;
    }
    content.resize(static_cast<std::size_t>(nread));
    while (!content.empty() &&
           (content.back() == '\n' || content.back() == '\r')) {
        content.pop_back();
    }
    if (content.empty()) {
        cleanse();
        *err = "Secret file is empty: " + path;
        return false;
    }
    *out = content;
    cleanse();
    return true;
}

bool load_secrets(const CliOptions &opts, gcm::ServerConfig *cfg,
                  std::string *err) {
    std::string ctrl_sec;
    std::string bootstrap;
    if (!read_secret_file(opts.control_secret_file, &ctrl_sec, err)) {
        return false;
    }
    if (!read_secret_file(opts.bootstrap_secret_file, &bootstrap, err)) {
        OPENSSL_cleanse(ctrl_sec.data(), ctrl_sec.size());
        return false;
    }
    cfg->control_secret = ctrl_sec;
    cfg->bootstrap_secret = bootstrap;
    OPENSSL_cleanse(ctrl_sec.data(), ctrl_sec.size());
    OPENSSL_cleanse(bootstrap.data(), bootstrap.size());
    if (!cfg->prepare_secret_digests()) {
        if (!cfg->control_secret.empty()) {
            OPENSSL_cleanse(cfg->control_secret.data(),
                            cfg->control_secret.size());
            cfg->control_secret.clear();
        }
        if (!cfg->bootstrap_secret.empty()) {
            OPENSSL_cleanse(cfg->bootstrap_secret.data(),
                            cfg->bootstrap_secret.size());
            cfg->bootstrap_secret.clear();
        }
        *err = "Failed to hash configured secrets";
        return false;
    }
    return true;
}

class Listener {
public:
    Listener(gcm::asio::io_context &ioc,
             gcm::asio::any_io_executor db_exec,
             gcm::stream_protocol::acceptor acceptor, gcm::Store &store,
             gcm::SseHub &hub, const gcm::ServerConfig &cfg,
             gcm::KeyedRateLimiter &limiter)
        : db_exec_(std::move(db_exec)),
          acceptor_(std::move(acceptor)),
          store_(store),
          hub_(hub),
          cfg_(cfg),
          limiter_(limiter),
          retry_timer_(ioc),
          active_sessions_(std::make_shared<std::size_t>(0)) {}

    void start() { do_accept(); }

    void stop() {
        stopping_ = true;
        retry_timer_.cancel();
        gcm::beast::error_code ec;
        acceptor_.close(ec);
        for (const auto &wp : sessions_) {
            if (auto s = wp.lock()) {
                s->close();
            }
        }
        sessions_.clear();
    }

private:
    void do_accept() {
        if (stopping_ || !acceptor_.is_open()) {
            return;
        }
        acceptor_.async_accept(
            [this](const gcm::beast::error_code &ec,
                   gcm::stream_protocol::socket sock) {
                if (ec == gcm::asio::error::operation_aborted || stopping_) {
                    return;
                }
                if (ec) {
                    std::cerr << "Accept error: " << ec.message() << "\n";
                    retry_timer_.expires_after(std::chrono::milliseconds(50));
                    retry_timer_.async_wait(
                        [this](const gcm::beast::error_code &tec) {
                            if (!tec && !stopping_) {
                                do_accept();
                            }
                        });
                    return;
                }
                if (*active_sessions_ >= kMaxHttpSessions) {
                    gcm::beast::error_code sec;
                    sock.close(sec);
                } else {
                    sessions_.erase(
                        std::remove_if(sessions_.begin(), sessions_.end(),
                                       [](const auto &wp) {
                                           return wp.expired();
                                       }),
                        sessions_.end());
                    auto sess = std::make_shared<gcm::HttpSession>(
                        std::move(sock), db_exec_, store_, hub_, cfg_, limiter_,
                        active_sessions_);
                    sessions_.push_back(sess);
                    sess->start();
                }
                do_accept();
            });
    }

    gcm::asio::any_io_executor db_exec_;
    gcm::stream_protocol::acceptor acceptor_;
    gcm::Store &store_;
    gcm::SseHub &hub_;
    const gcm::ServerConfig &cfg_;
    gcm::KeyedRateLimiter &limiter_;
    gcm::asio::steady_timer retry_timer_;
    std::shared_ptr<std::size_t> active_sessions_;
    std::vector<std::weak_ptr<gcm::HttpSession>> sessions_;
    bool stopping_ = false;
};

} // namespace

int main(int argc, char **argv) {
    std::signal(SIGPIPE, SIG_IGN);
    ::umask(0077);

    CliOptions opts;
    std::string err;
    if (!load_env_defaults(&opts, &err) ||
        !parse_args(argc, argv, &opts, &err)) {
        std::cerr << "Error: " << err << "\n";
        print_usage(std::cerr, argv[0]);
        return 1;
    }
    if (opts.show_help) {
        print_usage(std::cout, argv[0]);
        return 0;
    }

    gcm::SubnetRange subnet{};
    if (!gcm::parse_rfc2544_subnet(opts.subnet_cidr, &subnet, &err)) {
        std::cerr << "Error: " << err << "\n";
        return 1;
    }

    if (opts.remove_device_id.has_value() && ::geteuid() == 0) {
        struct stat st{};
        std::string check_path = opts.db_path;
        if (::stat(check_path.c_str(), &st) != 0) {
            auto slash = opts.db_path.rfind('/');
            check_path = (slash == std::string::npos)
                             ? "."
                             : (slash == 0 ? "/"
                                           : opts.db_path.substr(0, slash));
        }
        if (::stat(check_path.c_str(), &st) == 0 && st.st_uid != 0) {
            std::cerr << "Refusing --remove as root on DB owned by uid "
                      << st.st_uid << "; run as owning user\n";
            return 1;
        }
    }

    const int busy_ms = 5000;
    const bool create_db = !opts.remove_device_id.has_value();
    gcm::Store store;
    if (!store.open(opts.db_path, subnet, &err, busy_ms, create_db)) {
        std::cerr << "Database error: " << err << "\n";
        return 1;
    }

    if (opts.remove_device_id.has_value()) {
        gcm::RemoveResult res = store.remove_device(*opts.remove_device_id);
        if (!res.ok) {
            std::cerr << "Remove failed: " << res.error_message << "\n";
            return 1;
        }
        std::cerr << "remove source=cli device=" << *opts.remove_device_id
                  << " ip=" << res.assigned_ip << " pub=" << res.pubkey_prefix
                  << " rev=" << res.revision << "\n";
        nlohmann::json out = {
            {"schema_version", 1},
            {"removed", *opts.remove_device_id},
            {"assigned_ip", res.assigned_ip},
            {"revision", res.revision},
        };
        std::cout << out.dump() << "\n";
        return 0;
    }

    gcm::ServerConfig cfg;
    cfg.dns.domain = opts.dns_domain;
    if (!opts.dns_upstreams.empty()) {
        cfg.dns.upstreams = opts.dns_upstreams;
    }
    cfg.p2p_port = opts.p2p_port;
    cfg.max_sse_clients = opts.max_sse_clients;
    cfg.max_sse_queue_bytes = opts.max_sse_queue_bytes;
    cfg.ping_interval_sec = opts.ping_interval_sec;
    cfg.sse_max_age_sec = opts.sse_max_age_sec;
    cfg.rate_limit_rps = opts.rate_limit_rps;
    cfg.rate_limit_burst = opts.rate_limit_burst;

    resolve_secret_paths(&opts);
    if (!load_secrets(opts, &cfg, &err)) {
        std::cerr << "Secret error: " << err << "\n";
        return 1;
    }
    std::string policy_hash = compute_policy_hash(cfg);
    if (policy_hash.empty()) {
        std::cerr << "Crypto error: failed to hash policy\n";
        return 1;
    }
    if (!store.sync_policy_revision(policy_hash, &err,
                                    cfg.p2p_port == 0)) {
        std::cerr << "Database error: " << err << "\n";
        return 1;
    }

    if (::unlink(opts.socket_path.c_str()) != 0 && errno != ENOENT) {
        std::cerr << "Cannot unlink existing socket " << opts.socket_path
                  << ": " << std::strerror(errno) << "\n";
        return 1;
    }

    gcm::asio::io_context ioc(1);
    gcm::asio::thread_pool db_pool(1);
    gcm::asio::signal_set sighup_sig(ioc, SIGHUP);
    gcm::asio::signal_set stop_sig(ioc, SIGINT, SIGTERM);

    gcm::stream_protocol::acceptor acceptor(ioc);
    gcm::beast::error_code bec;
    gcm::stream_protocol::endpoint ep(opts.socket_path);
    acceptor.open(ep.protocol(), bec);
    if (bec) {
        std::cerr << "Socket open error: " << bec.message() << "\n";
        return 1;
    }
    ::umask(0027);
    acceptor.bind(ep, bec);
    if (bec) {
        ::umask(0077);
        std::cerr << "Socket bind error (" << opts.socket_path
                  << "): " << bec.message() << "\n";
        return 1;
    }
    if (::chmod(opts.socket_path.c_str(), 0660) != 0) {
        ::umask(0077);
        std::cerr << "Socket chmod error: " << std::strerror(errno) << "\n";
        ::unlink(opts.socket_path.c_str());
        return 1;
    }
    ::umask(0077);
    acceptor.listen(gcm::asio::socket_base::max_listen_connections, bec);
    if (bec) {
        std::cerr << "Socket listen error: " << bec.message() << "\n";
        ::unlink(opts.socket_path.c_str());
        return 1;
    }

    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
    gcm::SseHub hub(ioc, db_pool.get_executor(), store, cfg);
    Listener listener(ioc, db_pool.get_executor(), std::move(acceptor), store,
                      hub, cfg, limiter);
    listener.start();

    std::function<void()> arm_sighup;
    arm_sighup = [&]() {
        sighup_sig.async_wait([&](const gcm::beast::error_code &ec, int sig) {
            (void)sig;
            if (ec) {
                return;
            }
            const char *cred_dir = std::getenv("CREDENTIALS_DIRECTORY");
            if (cred_dir != nullptr && cred_dir[0] != '\0') {
                std::cerr << "SIGHUP: systemd CREDENTIALS_DIRECTORY is active;"
                          << " restart gcm-control.service to reload secrets\n";
            } else {
                gcm::ServerConfig next_cfg;
                std::string reload_err;
                if (load_secrets(opts, &next_cfg, &reload_err)) {
                    if (!cfg.control_secret.empty()) {
                        OPENSSL_cleanse(cfg.control_secret.data(),
                                        cfg.control_secret.size());
                    }
                    if (!cfg.bootstrap_secret.empty()) {
                        OPENSSL_cleanse(cfg.bootstrap_secret.data(),
                                        cfg.bootstrap_secret.size());
                    }
                    if (cfg.control_secret_digest.has_value()) {
                        OPENSSL_cleanse(cfg.control_secret_digest->data(),
                                        cfg.control_secret_digest->size());
                    }
                    if (cfg.bootstrap_secret_digest.has_value()) {
                        OPENSSL_cleanse(cfg.bootstrap_secret_digest->data(),
                                        cfg.bootstrap_secret_digest->size());
                    }
                    cfg.control_secret = std::move(next_cfg.control_secret);
                    cfg.bootstrap_secret = std::move(next_cfg.bootstrap_secret);
                    cfg.control_secret_digest = next_cfg.control_secret_digest;
                    cfg.bootstrap_secret_digest =
                        next_cfg.bootstrap_secret_digest;
                    std::cerr << "Reloaded secrets on SIGHUP\n";
                } else {
                    std::cerr << "SIGHUP secret reload failed (keeping prior): "
                              << reload_err << "\n";
                }
            }
            hub.sync_from_db();
            arm_sighup();
        });
    };
    arm_sighup();

    stop_sig.async_wait([&](const gcm::beast::error_code &ec, int sig) {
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
