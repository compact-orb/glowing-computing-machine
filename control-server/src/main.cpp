#include "cli_config.hpp"
#include "daemon_runtime.hpp"
#include "store.hpp"

#include <csignal>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    std::signal(SIGPIPE, SIG_IGN);
    ::umask(0077);

    gcm::CliOptions opts;
    std::string err;
    if (!gcm::load_env_defaults(&opts, &err) ||
        !gcm::parse_args(argc, argv, &opts, &err)) {
        std::cerr << "Error: " << err << "\n";
        gcm::print_usage(std::cerr, argv[0]);
        return 1;
    }
    if (opts.show_help) {
        gcm::print_usage(std::cout, argv[0]);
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
            std::cerr << "Remove failed: " << res.error.message << "\n";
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

    gcm::ServerConfig cfg = gcm::build_server_config(opts);
    gcm::resolve_secret_paths(&opts);
    if (!gcm::load_secrets(opts, &cfg, &err)) {
        std::cerr << "Secret error: " << err << "\n";
        return 1;
    }
    std::string policy_hash = gcm::compute_policy_hash(cfg);
    if (policy_hash.empty()) {
        std::cerr << "Crypto error: failed to hash policy\n";
        return 1;
    }
    if (!store.sync_policy_revision(policy_hash, &err, cfg.p2p_port == 0)) {
        std::cerr << "Database error: " << err << "\n";
        return 1;
    }

    return gcm::run_daemon(opts, store, cfg);
}
