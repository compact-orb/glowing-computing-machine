#include "cli_config.hpp"
#include "config_defaults.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <locale>
#include <sstream>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << __FILE__ << ":" << __LINE__                         \
                      << ": CHECK failed: " << #cond << "\n";                \
            std::abort();                                                    \
        }                                                                    \
    } while (0)

namespace {

struct TempDir {
    std::string path;

    TempDir() {
        char tmpl[] = "/tmp/gcm-cli-config-test-XXXXXX";
        char *ptr = ::mkdtemp(tmpl);
        CHECK(ptr != nullptr);
        path = ptr;
    }

    ~TempDir() {
        for (const auto &f : files) {
            std::remove(f.c_str());
        }
        ::rmdir(path.c_str());
    }

    std::string write_file(const std::string &name,
                           const std::string &content) {
        std::string full = path + "/" + name;
        std::ofstream ofs(full, std::ios::binary | std::ios::trunc);
        CHECK(ofs.is_open());
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.close();
        CHECK(ofs.good());
        files.push_back(full);
        return full;
    }

    std::vector<std::string> files;
};

gcm::EnvLookup make_env(const std::unordered_map<std::string, std::string> &m) {
    return [m](const char *name) -> const char * {
        auto it = m.find(name);
        return it == m.end() ? nullptr : it->second.c_str();
    };
}

bool run_parse_args(const std::vector<std::string> &args, gcm::CliOptions *opts,
                    std::string *err) {
    std::vector<std::string> owned;
    owned.reserve(args.size() + 1);
    owned.push_back("gcm-control");
    for (const auto &a : args) {
        owned.push_back(a);
    }
    std::vector<char *> argv;
    argv.reserve(owned.size());
    for (auto &s : owned) {
        argv.push_back(s.data());
    }
    return gcm::parse_args(static_cast<int>(argv.size()), argv.data(), opts,
                           err);
}

void test_numeric_parsers() {
    std::size_t sz = 99;
    CHECK(gcm::parse_size("0", &sz) && sz == 0);
    CHECK(gcm::parse_size("262144", &sz) && sz == 262144);
    CHECK(!gcm::parse_size("", &sz));
    CHECK(!gcm::parse_size("-1", &sz));
    CHECK(!gcm::parse_size(" 10", &sz));
    CHECK(!gcm::parse_size("10x", &sz));

    int iv = 0;
    CHECK(gcm::parse_int("0", &iv) && iv == 0);
    CHECK(gcm::parse_int("-42", &iv) && iv == -42);
    CHECK(gcm::parse_int("65535", &iv) && iv == 65535);
    CHECK(!gcm::parse_int("", &iv));
    CHECK(!gcm::parse_int(" 5", &iv));
    CHECK(!gcm::parse_int("5a", &iv));
    CHECK(!gcm::parse_int("99999999999999999999", &iv));

    double dv = 42.5;
    CHECK(gcm::parse_double("0", &dv) && dv == 0.0);
    CHECK(gcm::parse_double("12.75", &dv) && dv == 12.75);
    CHECK(gcm::parse_double("1e2", &dv) && dv == 100.0);

    // Non-finite doubles must be rejected and leave *out untouched.
    dv = 7.5;
    const std::vector<std::string> bad_doubles = {
        "nan", "NaN", "-nan", "NAN", "inf", "Inf", "-inf", "+inf",
        "infinity", "-infinity", "1e309", "", " 1.0", "1.0 ", "1.0x",
    };
    for (const auto &bad : bad_doubles) {
        CHECK(!gcm::parse_double(bad, &dv));
        CHECK(dv == 7.5);
    }
}

void test_rate_limit_non_finite_rejected() {
    const std::vector<std::string> non_finite = {"nan", "NaN", "inf", "-inf"};
    for (const auto &val : non_finite) {
        {
            gcm::CliOptions opts;
            std::string err;
            CHECK(!run_parse_args({"--rate-limit-rps", val}, &opts, &err));
            CHECK(err == "Invalid --rate-limit-rps (min 0)");
        }
        {
            gcm::CliOptions opts;
            std::string err;
            CHECK(!run_parse_args({"--rate-limit-rps=" + val}, &opts, &err));
            CHECK(err == "Invalid --rate-limit-rps (min 0)");
        }
        {
            gcm::CliOptions opts;
            std::string err;
            CHECK(!run_parse_args({"--rate-limit-burst", val}, &opts, &err));
            CHECK(err == "Invalid --rate-limit-burst (min 1)");
        }
        {
            gcm::CliOptions opts;
            std::string err;
            CHECK(!run_parse_args({"--rate-limit-burst=" + val}, &opts, &err));
            CHECK(err == "Invalid --rate-limit-burst (min 1)");
        }
    }
}

void test_help_and_usage() {
    {
        gcm::CliOptions opts;
        std::string err;
        CHECK(run_parse_args({"--help"}, &opts, &err));
        CHECK(opts.show_help);
    }
    {
        gcm::CliOptions opts;
        std::string err;
        CHECK(run_parse_args({"-h"}, &opts, &err));
        CHECK(opts.show_help);
    }
    std::ostringstream oss;
    gcm::print_usage(oss, "gcm-control");
    std::string usage = oss.str();
    CHECK(usage.find("Usage: gcm-control [OPTIONS]") != std::string::npos);
    CHECK(usage.find("--rate-limit-rps") != std::string::npos);
    CHECK(usage.find("--rate-limit-burst") != std::string::npos);
    CHECK(usage.find("CREDENTIALS_DIRECTORY") != std::string::npos);

    // Usage text must match shared default constants.
    auto fmt_one_dec = [](double v) {
        std::ostringstream s;
        s.imbue(std::locale::classic());
        s << std::fixed << std::setprecision(1) << v;
        return s.str();
    };
    CHECK(usage.find("(default: " + std::string(gcm::kDefaultDbPath) + ")") !=
          std::string::npos);
    CHECK(usage.find("(default: " + std::string(gcm::kDefaultDnsDomain) +
                     ")") != std::string::npos);
    for (const auto &up : gcm::kDefaultDnsUpstreams) {
        CHECK(usage.find(std::string(up)) != std::string::npos);
    }
    CHECK(usage.find("(default: " +
                     std::to_string(gcm::kDefaultMaxSseClients) + ")") !=
          std::string::npos);
    CHECK(usage.find("(default: " +
                     std::to_string(gcm::kDefaultMaxSseQueueBytes) + ")") !=
          std::string::npos);
    CHECK(usage.find("(0=off, default: " +
                     std::to_string(gcm::kDefaultP2pPort) + ")") !=
          std::string::npos);
    CHECK(usage.find("(0=off, default: " +
                     std::to_string(gcm::kDefaultPingIntervalSec) + ")") !=
          std::string::npos);
    CHECK(usage.find("(default: " + fmt_one_dec(gcm::kDefaultRateLimitBurst) +
                     ")") != std::string::npos);
    CHECK(usage.find("(0=off, default: " +
                     fmt_one_dec(gcm::kDefaultRateLimitRps) + ")") !=
          std::string::npos);
    CHECK(usage.find("(default: " + std::string(gcm::kDefaultSocketPath) +
                     ")") != std::string::npos);
    CHECK(usage.find("(0=off, default: " +
                     std::to_string(gcm::kDefaultSseMaxAgeSec) + ")") !=
          std::string::npos);
    CHECK(usage.find("(default: " + std::string(gcm::kDefaultSubnetCidr) +
                     ")") != std::string::npos);
    CHECK(usage.find(std::string(gcm::kDefaultSecretDir) +
                     "/{bootstrap,control}.secret") != std::string::npos);

    // Struct defaults must match shared constants.
    gcm::CliOptions default_opts;
    CHECK(default_opts.db_path == gcm::kDefaultDbPath);
    CHECK(default_opts.dns_domain == gcm::kDefaultDnsDomain);
    CHECK(default_opts.max_sse_clients == gcm::kDefaultMaxSseClients);
    CHECK(default_opts.max_sse_queue_bytes == gcm::kDefaultMaxSseQueueBytes);
    CHECK(default_opts.p2p_port == gcm::kDefaultP2pPort);
    CHECK(default_opts.ping_interval_sec == gcm::kDefaultPingIntervalSec);
    CHECK(default_opts.rate_limit_burst == gcm::kDefaultRateLimitBurst);
    CHECK(default_opts.rate_limit_rps == gcm::kDefaultRateLimitRps);
    CHECK(default_opts.socket_path == gcm::kDefaultSocketPath);
    CHECK(default_opts.sse_max_age_sec == gcm::kDefaultSseMaxAgeSec);
    CHECK(default_opts.subnet_cidr == gcm::kDefaultSubnetCidr);

    gcm::ServerConfig default_cfg;
    CHECK(default_cfg.dns.domain == gcm::kDefaultDnsDomain);
    CHECK(default_cfg.dns.upstreams.size() == gcm::kDefaultDnsUpstreams.size());
    for (std::size_t i = 0; i < gcm::kDefaultDnsUpstreams.size(); ++i) {
        CHECK(default_cfg.dns.upstreams[i] == gcm::kDefaultDnsUpstreams[i]);
    }
    CHECK(default_cfg.p2p_port == gcm::kDefaultP2pPort);
    CHECK(default_cfg.max_sse_clients == gcm::kDefaultMaxSseClients);
    CHECK(default_cfg.max_sse_queue_bytes == gcm::kDefaultMaxSseQueueBytes);
    CHECK(default_cfg.ping_interval_sec == gcm::kDefaultPingIntervalSec);
    CHECK(default_cfg.sse_max_age_sec == gcm::kDefaultSseMaxAgeSec);
    CHECK(default_cfg.http_write_timeout_ms == gcm::kDefaultHttpWriteTimeoutMs);
    CHECK(default_cfg.rate_limit_rps == gcm::kDefaultRateLimitRps);
    CHECK(default_cfg.rate_limit_burst == gcm::kDefaultRateLimitBurst);
}

void test_flag_parsing_and_bounds() {
    // Space-separated (--key val) form.
    {
        gcm::CliOptions opts;
        std::string err;
        CHECK(run_parse_args(
            {"--socket", "/tmp/a.sock", "--db", "/tmp/a.db", "--dns-domain",
             "mesh.internal", "--dns-upstream", "1.1.1.1@853#cloudflare-dns.com",
             "--p2p-port", "51820", "--subnet", "198.18.1.0/24", "--remove",
             "node-1", "--max-sse-clients", "64", "--max-sse-queue-bytes",
             "4096", "--ping-interval-sec", "0", "--sse-max-age-sec", "300",
             "--rate-limit-rps", "0", "--rate-limit-burst", "1.5"},
            &opts, &err));
        CHECK(opts.socket_path == "/tmp/a.sock");
        CHECK(opts.db_path == "/tmp/a.db");
        CHECK(opts.dns_domain == "mesh.internal");
        CHECK(opts.dns_upstreams.size() == 1);
        CHECK(opts.dns_upstreams[0] == "1.1.1.1@853#cloudflare-dns.com");
        CHECK(opts.p2p_port == 51820);
        CHECK(opts.subnet_cidr == "198.18.1.0/24");
        CHECK(opts.remove_device_id.has_value() &&
              *opts.remove_device_id == "node-1");
        CHECK(opts.max_sse_clients == 64);
        CHECK(opts.max_sse_queue_bytes == 4096);
        CHECK(opts.ping_interval_sec == 0);
        CHECK(opts.sse_max_age_sec == 300);
        CHECK(opts.rate_limit_rps == 0.0);
        CHECK(opts.rate_limit_burst == 1.5);
    }

    // Equals-separated (--key=val) form.
    {
        gcm::CliOptions opts;
        std::string err;
        CHECK(run_parse_args(
            {"--socket=/tmp/b.sock", "--db=/tmp/b.db",
             "--dns-domain=corp.internal",
             "--dns-upstream=1.1.1.1@853#cloudflare-dns.com,"
             "9.9.9.9@853#dns.quad9.net",
             "--p2p-port=65535", "--subnet=198.19.10.0/24",
             "--max-sse-clients=1", "--max-sse-queue-bytes=1024",
             "--ping-interval-sec=15", "--sse-max-age-sec=60",
             "--rate-limit-rps=25.5", "--rate-limit-burst=50.0"},
            &opts, &err));
        CHECK(opts.socket_path == "/tmp/b.sock");
        CHECK(opts.db_path == "/tmp/b.db");
        CHECK(opts.dns_domain == "corp.internal");
        CHECK(opts.dns_upstreams.size() == 2);
        CHECK(opts.p2p_port == 65535);
        CHECK(opts.max_sse_clients == 1);
        CHECK(opts.max_sse_queue_bytes == 1024);
        CHECK(opts.ping_interval_sec == 15);
        CHECK(opts.sse_max_age_sec == 60);
        CHECK(opts.rate_limit_rps == 25.5);
        CHECK(opts.rate_limit_burst == 50.0);
    }

    // Error cases and numeric bounds.
    struct BadCase {
        std::vector<std::string> args;
        std::string expected_err;
    };
    const std::vector<BadCase> bad_cases = {
        {{"--unknown-flag"}, "Unknown argument: --unknown-flag"},
        {{"--socket"}, "Missing value for --socket"},
        {{"--dns-domain", "foo.local"},
         "Invalid --dns-domain (expected non-.local domain)"},
        {{"--p2p-port", "-1"}, "Invalid --p2p-port (expected 0..65535)"},
        {{"--p2p-port", "65536"}, "Invalid --p2p-port (expected 0..65535)"},
        {{"--max-sse-clients", "0"}, "Invalid --max-sse-clients (min 1)"},
        {{"--max-sse-queue-bytes", "1023"},
         "Invalid --max-sse-queue-bytes (min 1024)"},
        {{"--ping-interval-sec", "-1"},
         "Invalid --ping-interval-sec (min 0)"},
        {{"--sse-max-age-sec", "-1"}, "Invalid --sse-max-age-sec (min 0)"},
        {{"--rate-limit-rps", "-0.1"}, "Invalid --rate-limit-rps (min 0)"},
        {{"--rate-limit-burst", "0.9"}, "Invalid --rate-limit-burst (min 1)"},
        {{"--dns-upstream", ",,,"}, "Empty DNS upstream list"},
        // Empty --flag= and space-separated empty arguments must be rejected.
        {{"--socket="}, "Missing value for --socket"},
        {{"--socket", ""}, "Missing value for --socket"},
        {{"--db="}, "Missing value for --db"},
        {{"--db", ""}, "Missing value for --db"},
        {{"--subnet="}, "Missing value for --subnet"},
        {{"--subnet", ""}, "Missing value for --subnet"},
        {{"--remove="}, "Missing value for --remove"},
        {{"--remove", ""}, "Missing value for --remove"},
        {{"--dns-domain="}, "Missing value for --dns-domain"},
        {{"--dns-upstream="}, "Missing value for --dns-upstream"},
        {{"--p2p-port="}, "Missing value for --p2p-port"},
        {{"--max-sse-clients="}, "Missing value for --max-sse-clients"},
        // Invalid --subnet inputs must fail during parse_args.
        {{"--subnet", "not-a-cidr"},
         "Invalid --subnet: Subnet must be in IPv4 CIDR notation"},
        {{"--subnet=10.0.0.0/24"},
         "Invalid --subnet: Subnet must fall inside 198.18.0.0/15"},
        {{"--subnet", "198.19.240.1/24"},
         "Invalid --subnet: Subnet address has host bits set"},
        {{"--subnet=198.19.240.0/30"},
         "Invalid --subnet: Subnet prefix must be /15../29"},
    };
    for (const auto &bc : bad_cases) {
        gcm::CliOptions opts;
        std::string err;
        CHECK(!run_parse_args(bc.args, &opts, &err));
        CHECK(err == bc.expected_err);
    }
}

void test_env_defaults_and_override() {
    auto env = make_env({
        {"DNS_DOMAIN", "env.internal"},
        {"DNS_UPSTREAMS",
         "1.1.1.1@853#cloudflare-dns.com,9.9.9.9@853#dns.quad9.net"},
        {"P2P_PORT", "41234"},
        {"SUBNET", "198.18.20.0/24"},
    });

    gcm::CliOptions opts;
    std::string err;
    CHECK(gcm::load_env_defaults(&opts, &err, env));
    CHECK(opts.dns_domain == "env.internal");
    CHECK(opts.dns_upstreams.size() == 2);
    CHECK(opts.p2p_port == 41234);
    CHECK(opts.subnet_cidr == "198.18.20.0/24");

    // First --dns-upstream replaces DNS_UPSTREAMS; second appends.
    CHECK(run_parse_args(
        {"--dns-upstream", "8.8.8.8@853#dns.google", "--dns-upstream",
         "8.8.4.4@853#dns.google"},
        &opts, &err));
    CHECK(opts.dns_upstreams.size() == 2);
    CHECK(opts.dns_upstreams[0] == "8.8.8.8@853#dns.google");
    CHECK(opts.dns_upstreams[1] == "8.8.4.4@853#dns.google");

    // Invalid env values fail cleanly.
    {
        gcm::CliOptions bad_opts;
        std::string bad_err;
        CHECK(!gcm::load_env_defaults(
            &bad_opts, &bad_err, make_env({{"DNS_DOMAIN", "bad.local"}})));
        CHECK(bad_err == "Invalid DNS_DOMAIN (expected non-.local domain)");
    }
    {
        gcm::CliOptions bad_opts;
        std::string bad_err;
        CHECK(!gcm::load_env_defaults(
            &bad_opts, &bad_err, make_env({{"P2P_PORT", "70000"}})));
        CHECK(bad_err == "Invalid P2P_PORT (expected 0..65535)");
    }
    {
        gcm::CliOptions bad_opts;
        std::string bad_err;
        CHECK(!gcm::load_env_defaults(
            &bad_opts, &bad_err, make_env({{"DNS_UPSTREAMS", "not-valid"}})));
        CHECK(bad_err.find("Invalid DNS upstream") != std::string::npos);
    }
    {
        gcm::CliOptions bad_opts;
        std::string bad_err;
        CHECK(!gcm::load_env_defaults(
            &bad_opts, &bad_err, make_env({{"SUBNET", "10.0.0.0/24"}})));
        CHECK(bad_err ==
              "Invalid SUBNET: Subnet must fall inside 198.18.0.0/15");
        CHECK(bad_opts.subnet_cidr == gcm::kDefaultSubnetCidr);
    }
    {
        gcm::CliOptions bad_opts;
        std::string bad_err;
        CHECK(!gcm::load_env_defaults(
            &bad_opts, &bad_err, make_env({{"SUBNET", "not-a-cidr"}})));
        CHECK(bad_err ==
              "Invalid SUBNET: Subnet must be in IPv4 CIDR notation");
    }
    // Empty env values are ignored and leave defaults intact.
    {
        gcm::CliOptions empty_env_opts;
        std::string empty_env_err;
        CHECK(gcm::load_env_defaults(
            &empty_env_opts, &empty_env_err,
            make_env({{"DNS_DOMAIN", ""},
                      {"DNS_UPSTREAMS", ""},
                      {"P2P_PORT", ""},
                      {"SUBNET", ""}})));
        CHECK(empty_env_opts.dns_domain == gcm::kDefaultDnsDomain);
        CHECK(empty_env_opts.dns_upstreams.empty());
        CHECK(empty_env_opts.p2p_port == gcm::kDefaultP2pPort);
        CHECK(empty_env_opts.subnet_cidr == gcm::kDefaultSubnetCidr);
    }

    // resolve_secret_paths with and without CREDENTIALS_DIRECTORY.
    {
        gcm::CliOptions sec_opts;
        gcm::resolve_secret_paths(&sec_opts, make_env({}));
        CHECK(sec_opts.bootstrap_secret_file ==
              "/etc/gcm-control/bootstrap.secret");
        CHECK(sec_opts.control_secret_file ==
              "/etc/gcm-control/control.secret");
    }
    {
        gcm::CliOptions sec_opts;
        gcm::resolve_secret_paths(
            &sec_opts, make_env({{"CREDENTIALS_DIRECTORY", "/run/cred/gcm"}}));
        CHECK(sec_opts.bootstrap_secret_file ==
              "/run/cred/gcm/bootstrap_secret");
        CHECK(sec_opts.control_secret_file == "/run/cred/gcm/control_secret");
    }
}

void test_secret_reading_and_loading() {
    TempDir tmp;
    gcm::SecretString out;
    std::string err;

    CHECK(!gcm::read_secret_file("", &out, &err));
    CHECK(err == "Secret file path is empty");

    CHECK(!gcm::read_secret_file(tmp.path + "/missing.secret", &out, &err));
    CHECK(err.find("Cannot open secret file:") != std::string::npos);

    std::string empty_file = tmp.write_file("empty.secret", "");
    CHECK(!gcm::read_secret_file(empty_file, &out, &err));
    CHECK(err.find("Secret file is empty:") != std::string::npos);

    std::string nl_only = tmp.write_file("nl.secret", "\r\n\n\r");
    CHECK(!gcm::read_secret_file(nl_only, &out, &err));
    CHECK(err.find("Secret file is empty:") != std::string::npos);

    std::string trimmed = tmp.write_file("trimmed.secret", "s3cr3t-val\r\n\n");
    CHECK(gcm::read_secret_file(trimmed, &out, &err));
    CHECK(out.view() == "s3cr3t-val");

    // Exact 4096-byte boundary succeeds; 4097 bytes fails.
    std::string exact_4096 =
        tmp.write_file("exact4096.secret", std::string(4096, 'a'));
    CHECK(gcm::read_secret_file(exact_4096, &out, &err));
    CHECK(out.size() == 4096);

    std::string over_4096 =
        tmp.write_file("over4096.secret", std::string(4097, 'a'));
    CHECK(!gcm::read_secret_file(over_4096, &out, &err));
    CHECK(err.find("Secret file exceeds 4096 byte limit:") !=
          std::string::npos);

    // load_secrets prepares digests and verifies secrets.
    gcm::CliOptions opts;
    opts.control_secret_file = tmp.write_file("control.secret", "ctrl-key\n");
    opts.bootstrap_secret_file =
        tmp.write_file("bootstrap.secret", "boot-key\r\n");
    gcm::ServerConfig cfg = gcm::build_server_config(opts);
    CHECK(gcm::load_secrets(opts, &cfg, &err));
    CHECK(cfg.verify_control_secret("ctrl-key"));
    CHECK(!cfg.verify_control_secret("wrong"));
    CHECK(cfg.verify_bootstrap_secret("boot-key"));
    CHECK(!cfg.verify_bootstrap_secret("wrong"));
}

void test_compute_policy_hash_and_build_config() {
    gcm::CliOptions opts;
    gcm::ServerConfig cfg1 = gcm::build_server_config(opts);
    gcm::ServerConfig cfg2 = gcm::build_server_config(opts);

    std::string h1 = gcm::compute_policy_hash(cfg1);
    std::string h2 = gcm::compute_policy_hash(cfg2);
    CHECK(h1.size() == 64);
    CHECK(h1 == h2);

    cfg2.p2p_port = 51820;
    std::string h3 = gcm::compute_policy_hash(cfg2);
    CHECK(h3.size() == 64);
    CHECK(h3 != h1);

    cfg2.p2p_port = 0;
    cfg2.dns.domain = "other.internal";
    CHECK(gcm::compute_policy_hash(cfg2) != h1);

    cfg2.dns.domain = cfg1.dns.domain;
    cfg2.dns.upstreams = {"8.8.8.8@853#dns.google"};
    CHECK(gcm::compute_policy_hash(cfg2) != h1);
}

} // namespace

int main() {
    test_numeric_parsers();
    test_rate_limit_non_finite_rejected();
    test_help_and_usage();
    test_flag_parsing_and_bounds();
    test_env_defaults_and_override();
    test_secret_reading_and_loading();
    test_compute_policy_hash_and_build_config();
    std::cout << "test_cli_config_asan: ALL PASSED\n";
    return 0;
}
