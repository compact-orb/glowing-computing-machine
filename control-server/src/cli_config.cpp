#include "cli_config.hpp"

#include "crypto.hpp"
#include "json_codec.hpp"
#include "validators.hpp"

#include <cctype>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <ostream>
#include <utility>

namespace gcm {
namespace {

const char *lookup_env(const EnvLookup &env_lookup, const char *name) {
    return env_lookup ? env_lookup(name) : std::getenv(name);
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

} // namespace

const char *default_env_lookup(const char *name) { return std::getenv(name); }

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

void resolve_secret_paths(CliOptions *opts, const EnvLookup &env_lookup) {
    const char *cred_dir = lookup_env(env_lookup, "CREDENTIALS_DIRECTORY");
    if (cred_dir != nullptr && cred_dir[0] != '\0') {
        std::string base(cred_dir);
        opts->bootstrap_secret_file = base + "/bootstrap_secret";
        opts->control_secret_file = base + "/control_secret";
    } else {
        opts->bootstrap_secret_file = "/etc/gcm-control/bootstrap.secret";
        opts->control_secret_file = "/etc/gcm-control/control.secret";
    }
}

std::string compute_policy_hash(const ServerConfig &cfg) {
    nlohmann::json pol = {
        {"dns", dns_policy_to_json(cfg.dns)},
        {"p2p_port", cfg.p2p_port},
    };
    return sha256_hex(pol.dump());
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
    double val = 0.0;
    if (!parse_number(s, [&](const std::string &in, std::size_t *pos) {
            val = std::stod(in, pos);
        })) {
        return false;
    }
    if (!std::isfinite(val)) {
        return false;
    }
    *out = val;
    return true;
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
            if (!is_valid_dns_upstream(tok)) {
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

bool load_env_defaults(CliOptions *opts, std::string *err,
                       const EnvLookup &env_lookup) {
    if (const char *dom = lookup_env(env_lookup, "DNS_DOMAIN");
        dom && dom[0] != '\0') {
        if (!is_valid_dns_domain(dom)) {
            *err = "Invalid DNS_DOMAIN (expected non-.local domain)";
            return false;
        }
        opts->dns_domain = dom;
    }
    if (const char *ups = lookup_env(env_lookup, "DNS_UPSTREAMS");
        ups && ups[0] != '\0') {
        if (!parse_dns_upstreams_csv(ups, &opts->dns_upstreams, err)) {
            return false;
        }
    }
    if (const char *pp = lookup_env(env_lookup, "P2P_PORT");
        pp && pp[0] != '\0') {
        if (!parse_int(pp, &opts->p2p_port) ||
            opts->p2p_port < 0 || opts->p2p_port > 65535) {
            *err = "Invalid P2P_PORT (expected 0..65535)";
            return false;
        }
    }
    if (const char *sub = lookup_env(env_lookup, "SUBNET");
        sub && sub[0] != '\0') {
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
            if (!is_valid_dns_domain(v)) {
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

bool load_secrets(const CliOptions &opts, ServerConfig *cfg, std::string *err) {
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

ServerConfig build_server_config(const CliOptions &opts) {
    ServerConfig cfg;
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
    return cfg;
}

} // namespace gcm
