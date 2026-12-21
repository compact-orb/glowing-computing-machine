#include "server_config.hpp"

#include <utility>

namespace gcm {

bool verify_secret(std::string_view candidate, std::string_view plain_secret,
                   const std::optional<SecretDigest> &prehashed_digest) {
    return prehashed_digest.has_value()
               ? constant_time_equal_prehashed(candidate, *prehashed_digest)
               : constant_time_equal(candidate, plain_secret);
}

bool ServerConfig::prepare_secret_digests() {
    std::optional<SecretDigest> next_ctrl;
    if (!control_secret.empty()) {
        SecretDigest d;
        if (!sha256_raw(control_secret.view(), &d)) {
            return false;
        }
        next_ctrl = std::move(d);
    }
    std::optional<SecretDigest> next_boot;
    if (!bootstrap_secret.empty()) {
        SecretDigest d;
        if (!sha256_raw(bootstrap_secret.view(), &d)) {
            return false;
        }
        next_boot = std::move(d);
    }
    control_secret_digest = std::move(next_ctrl);
    bootstrap_secret_digest = std::move(next_boot);
    return true;
}

bool ServerConfig::verify_control_secret(std::string_view candidate) const {
    return verify_secret(candidate, control_secret.view(),
                         control_secret_digest);
}

bool ServerConfig::verify_bootstrap_secret(std::string_view candidate) const {
    return verify_secret(candidate, bootstrap_secret.view(),
                         bootstrap_secret_digest);
}

} // namespace gcm
