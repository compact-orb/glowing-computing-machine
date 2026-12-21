#pragma once

#include <cstddef>
#include <functional>
#include <iosfwd>
#include <optional>
#include <string>
#include <vector>

#include "config_defaults.hpp"
#include "server_config.hpp"

namespace gcm {

constexpr std::size_t kMaxSecretFileBytes = 4096;

using EnvLookup = std::function<const char *(const char *)>;

const char *default_env_lookup(const char *name);
const char *lookup_env(const EnvLookup &env_lookup, const char *name);

struct CliOptions {
    std::string bootstrap_secret_file;
    std::string control_secret_file;
    std::string db_path{kDefaultDbPath};
    std::string dns_domain{kDefaultDnsDomain};
    std::vector<std::string> dns_upstreams;
    std::size_t max_sse_clients = kDefaultMaxSseClients;
    std::size_t max_sse_queue_bytes = kDefaultMaxSseQueueBytes;
    int p2p_port = kDefaultP2pPort;
    int ping_interval_sec = kDefaultPingIntervalSec;
    double rate_limit_burst = kDefaultRateLimitBurst;
    double rate_limit_rps = kDefaultRateLimitRps;
    std::optional<std::string> remove_device_id;
    bool show_help = false;
    std::string socket_path{kDefaultSocketPath};
    int sse_max_age_sec = kDefaultSseMaxAgeSec;
    std::string subnet_cidr{kDefaultSubnetCidr};
};

void print_usage(std::ostream &os, const char *prog);

void resolve_secret_paths(CliOptions *opts,
                          const EnvLookup &env_lookup = default_env_lookup);

std::string compute_policy_hash(const ServerConfig &cfg);

bool parse_size(const std::string &s, std::size_t *out);
bool parse_int(const std::string &s, int *out);
bool parse_double(const std::string &s, double *out);

bool parse_dns_upstreams_csv(const std::string &csv,
                             std::vector<std::string> *out, std::string *err);

bool load_env_defaults(CliOptions *opts, std::string *err,
                       const EnvLookup &env_lookup = default_env_lookup);

bool parse_args(int argc, char **argv, CliOptions *opts, std::string *err);

bool read_secret_file(const std::string &path, SecretString *out,
                      std::string *err);

bool load_secrets(const CliOptions &opts, ServerConfig *cfg, std::string *err);

ServerConfig build_server_config(const CliOptions &opts);

} // namespace gcm
