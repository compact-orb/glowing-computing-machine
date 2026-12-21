#include "cli_config.hpp"

#include "config_defaults.hpp"
#include "crypto.hpp"
#include "json_codec.hpp"
#include "validators.hpp"

#include <array>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <locale>
#include <nlohmann/json.hpp>
#include <ostream>
#include <sstream>
#include <string_view>
#include <utility>

namespace gcm {
namespace {

std::string format_one_decimal(double value) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << std::fixed << std::setprecision(1) << value;
    return oss.str();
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

bool validate_dns_domain(std::string_view label, const std::string &val,
                         std::string *out, std::string *err) {
    if (!is_valid_dns_domain(val)) {
        *err = "Invalid " + std::string(label) +
               " (expected non-.local domain)";
        return false;
    }
    *out = val;
    return true;
}

bool validate_p2p_port(std::string_view label, const std::string &val,
                       int *out, std::string *err) {
    int parsed = 0;
    if (!parse_int(val, &parsed) || parsed < 0 || parsed > 65535) {
        *err = "Invalid " + std::string(label) + " (expected 0..65535)";
        return false;
    }
    *out = parsed;
    return true;
}

bool validate_subnet_cidr(std::string_view label, const std::string &val,
                          std::string *out, std::string *err) {
    SubnetRange subnet{};
    std::string subnet_err;
    if (!parse_rfc2544_subnet(val, &subnet, &subnet_err)) {
        *err = "Invalid " + std::string(label) + ": " + subnet_err;
        return false;
    }
    *out = val;
    return true;
}

bool parse_bounded_size(std::string_view flag, const std::string &val,
                        std::size_t min_val, std::size_t *out,
                        std::string *err) {
    std::size_t parsed = 0;
    if (!parse_size(val, &parsed) || parsed < min_val) {
        *err = "Invalid " + std::string(flag) + " (min " +
               std::to_string(min_val) + ")";
        return false;
    }
    *out = parsed;
    return true;
}

bool parse_bounded_int(std::string_view flag, const std::string &val,
                       int min_val, int *out, std::string *err) {
    int parsed = 0;
    if (!parse_int(val, &parsed) || parsed < min_val) {
        *err = "Invalid " + std::string(flag) + " (min " +
               std::to_string(min_val) + ")";
        return false;
    }
    *out = parsed;
    return true;
}

bool parse_bounded_double(std::string_view flag, const std::string &val,
                          double min_val, std::string_view min_label,
                          double *out, std::string *err) {
    double parsed = 0.0;
    if (!parse_double(val, &parsed) || parsed < min_val) {
        *err = "Invalid " + std::string(flag) + " (min " +
               std::string(min_label) + ")";
        return false;
    }
    *out = parsed;
    return true;
}

struct OptionSpec {
    std::string_view flag;
    bool (*apply)(const std::string &val, CliOptions *opts, bool *cli_ups_set,
                  std::string *err);
};

constexpr std::array<OptionSpec, 13> kOptionSpecs = {{
    {"--socket",
     [](const std::string &val, CliOptions *opts, bool *, std::string *) {
         opts->socket_path = val;
         return true;
     }},
    {"--db",
     [](const std::string &val, CliOptions *opts, bool *, std::string *) {
         opts->db_path = val;
         return true;
     }},
    {"--dns-domain",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return validate_dns_domain("--dns-domain", val, &opts->dns_domain,
                                    err);
     }},
    {"--dns-upstream",
     [](const std::string &val, CliOptions *opts, bool *cli_ups_set,
        std::string *err) {
         if (!*cli_ups_set) {
             opts->dns_upstreams.clear();
             *cli_ups_set = true;
         }
         return parse_dns_upstreams_csv(val, &opts->dns_upstreams, err);
     }},
    {"--p2p-port",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return validate_p2p_port("--p2p-port", val, &opts->p2p_port, err);
     }},
    {"--subnet",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return validate_subnet_cidr("--subnet", val, &opts->subnet_cidr, err);
     }},
    {"--remove",
     [](const std::string &val, CliOptions *opts, bool *, std::string *) {
         opts->remove_device_id = val;
         return true;
     }},
    {"--max-sse-clients",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return parse_bounded_size("--max-sse-clients", val, 1,
                                   &opts->max_sse_clients, err);
     }},
    {"--max-sse-queue-bytes",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return parse_bounded_size("--max-sse-queue-bytes", val, 1024,
                                   &opts->max_sse_queue_bytes, err);
     }},
    {"--ping-interval-sec",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return parse_bounded_int("--ping-interval-sec", val, 0,
                                  &opts->ping_interval_sec, err);
     }},
    {"--sse-max-age-sec",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return parse_bounded_int("--sse-max-age-sec", val, 0,
                                  &opts->sse_max_age_sec, err);
     }},
    {"--rate-limit-rps",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return parse_bounded_double("--rate-limit-rps", val, 0.0, "0",
                                     &opts->rate_limit_rps, err);
     }},
    {"--rate-limit-burst",
     [](const std::string &val, CliOptions *opts, bool *, std::string *err) {
         return parse_bounded_double("--rate-limit-burst", val, 1.0, "1",
                                     &opts->rate_limit_burst, err);
     }},
}};

const OptionSpec *find_option_spec(std::string_view key) {
    for (const auto &spec : kOptionSpecs) {
        if (spec.flag == key) {
            return &spec;
        }
    }
    return nullptr;
}

} // namespace

const char *default_env_lookup(const char *name) { return std::getenv(name); }

const char *lookup_env(const EnvLookup &env_lookup, const char *name) {
    return env_lookup ? env_lookup(name) : std::getenv(name);
}

void print_usage(std::ostream &os, const char *prog) {
    os << "Usage: " << prog << " [OPTIONS]\n"
       << "  --db <path>                      SQLite DB path\n"
       << "                                   (default: " << kDefaultDbPath
       << ")\n"
       << "  --dns-domain <domain>            Internal P2P DNS suffix\n"
       << "                                   (default: " << kDefaultDnsDomain
       << ")\n"
       << "  --dns-upstream <ip@port#sni>     DoT upstream, repeatable/CSV\n"
       << "                                   (default: ";
    for (std::size_t idx = 0; idx < kDefaultDnsUpstreams.size(); ++idx) {
        if (idx > 0) {
            os << ",\n"
               << "                                    ";
        }
        os << kDefaultDnsUpstreams[idx];
    }
    os << ")\n"
       << "  -h, --help                       Show this help message\n"
       << "  --max-sse-clients <N>            Max SSE client count "
          "(default: "
       << kDefaultMaxSseClients << ")\n"
       << "  --max-sse-queue-bytes <N>        Slow-client drop limit in bytes\n"
       << "                                   (default: "
       << kDefaultMaxSseQueueBytes << ")\n"
       << "  --p2p-port <port>                EPF port (0=off, default: "
       << kDefaultP2pPort << ")\n"
       << "  --ping-interval-sec <N>          SSE ping seconds "
          "(0=off, default: "
       << kDefaultPingIntervalSec << ")\n"
       << "  --rate-limit-burst <float>       Per-client burst cap "
          "(default: "
       << format_one_decimal(kDefaultRateLimitBurst) << ")\n"
       << "  --rate-limit-rps <float>         Per-client refill RPS\n"
       << "                                   (0=off, default: "
       << format_one_decimal(kDefaultRateLimitRps) << ")\n"
       << "  --remove <device_id>             Remove peer locally\n"
       << "  --socket <path>                  Unix socket path\n"
       << "                                   (default: " << kDefaultSocketPath
       << ")\n"
       << "  --sse-max-age-sec <N>            SSE recycle age "
          "(0=off, default: "
       << kDefaultSseMaxAgeSec << ")\n"
       << "  --subnet <cidr>                  RFC2544 CIDR "
          "(default: "
       << kDefaultSubnetCidr << ")\n"
       << "\nEnvironment variables:\n"
       << "  CREDENTIALS_DIRECTORY            Directory for bootstrap_secret\n"
       << "                                   and control_secret (default:\n"
       << "                                   " << kDefaultSecretDir
       << "/{bootstrap,control}.secret)\n"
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
        opts->bootstrap_secret_file = std::string(kDefaultBootstrapSecretPath);
        opts->control_secret_file = std::string(kDefaultControlSecretPath);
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
        if (!validate_dns_domain("DNS_DOMAIN", dom, &opts->dns_domain, err)) {
            return false;
        }
    }
    if (const char *ups = lookup_env(env_lookup, "DNS_UPSTREAMS");
        ups && ups[0] != '\0') {
        if (!parse_dns_upstreams_csv(ups, &opts->dns_upstreams, err)) {
            return false;
        }
    }
    if (const char *pp = lookup_env(env_lookup, "P2P_PORT");
        pp && pp[0] != '\0') {
        if (!validate_p2p_port("P2P_PORT", pp, &opts->p2p_port, err)) {
            return false;
        }
    }
    if (const char *sub = lookup_env(env_lookup, "SUBNET");
        sub && sub[0] != '\0') {
        if (!validate_subnet_cidr("SUBNET", sub, &opts->subnet_cidr, err)) {
            return false;
        }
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

        const OptionSpec *spec = find_option_spec(key);
        if (spec == nullptr) {
            *err = "Unknown argument: " + key;
            return false;
        }

        auto need_val = [&](std::string *out) -> bool {
            std::string candidate;
            if (has_eq) {
                candidate = val;
            } else {
                if (i + 1 >= argc) {
                    *err = "Missing value for " + key;
                    return false;
                }
                candidate = argv[++i];
            }
            if (candidate.empty()) {
                *err = "Missing value for " + key;
                return false;
            }
            *out = std::move(candidate);
            return true;
        };

        std::string v;
        if (!need_val(&v)) {
            return false;
        }
        if (!spec->apply(v, opts, &cli_ups_set, err)) {
            return false;
        }
    }
    return true;
}

bool read_secret_file(const std::string &path, SecretString *out,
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
    StringCleanseGuard content_guard(&content);
    ifs.read(content.data(), static_cast<std::streamsize>(content.size()));
    std::streamsize nread = ifs.gcount();
    if (ifs.bad()) {
        *err = "Failed reading secret file: " + path;
        return false;
    }
    if (static_cast<std::size_t>(nread) > kMaxSecretFileBytes) {
        *err = "Secret file exceeds 4096 byte limit: " + path;
        return false;
    }
    content.resize(static_cast<std::size_t>(nread));
    while (!content.empty() &&
           (content.back() == '\n' || content.back() == '\r')) {
        content.pop_back();
    }
    if (content.empty()) {
        *err = "Secret file is empty: " + path;
        return false;
    }
    *out = SecretString(std::move(content));
    return true;
}

bool load_secrets(const CliOptions &opts, ServerConfig *cfg, std::string *err) {
    SecretString ctrl_sec;
    SecretString bootstrap;
    if (!read_secret_file(opts.control_secret_file, &ctrl_sec, err)) {
        return false;
    }
    if (!read_secret_file(opts.bootstrap_secret_file, &bootstrap, err)) {
        return false;
    }
    cfg->control_secret = std::move(ctrl_sec);
    cfg->bootstrap_secret = std::move(bootstrap);
    if (!cfg->prepare_secret_digests()) {
        cfg->control_secret.clear();
        cfg->bootstrap_secret.clear();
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
