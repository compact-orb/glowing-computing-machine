#include "server_config.hpp"

#include <openssl/crypto.h>

namespace gcm {

void cleanse_string(std::string *s) {
    if (s != nullptr && !s->empty()) {
        OPENSSL_cleanse(s->data(), s->size());
        s->clear();
    }
}

bool verify_secret(std::string_view candidate, std::string_view plain_secret,
                   const std::optional<Sha256Digest> &prehashed_digest) {
    return prehashed_digest.has_value()
               ? constant_time_equal_prehashed(candidate, *prehashed_digest)
               : constant_time_equal(candidate, plain_secret);
}

ServerConfig::~ServerConfig() {
    if (!control_secret.empty()) {
        OPENSSL_cleanse(control_secret.data(), control_secret.size());
    }
    if (!bootstrap_secret.empty()) {
        OPENSSL_cleanse(bootstrap_secret.data(), bootstrap_secret.size());
    }
    if (control_secret_digest.has_value()) {
        OPENSSL_cleanse(control_secret_digest->data(),
                        control_secret_digest->size());
    }
    if (bootstrap_secret_digest.has_value()) {
        OPENSSL_cleanse(bootstrap_secret_digest->data(),
                        bootstrap_secret_digest->size());
    }
}

bool ServerConfig::prepare_secret_digests() {
    std::optional<Sha256Digest> next_ctrl;
    if (!control_secret.empty()) {
        Sha256Digest d{};
        if (!sha256_raw(control_secret, &d)) {
            return false;
        }
        next_ctrl = d;
        OPENSSL_cleanse(d.data(), d.size());
    }
    std::optional<Sha256Digest> next_boot;
    if (!bootstrap_secret.empty()) {
        Sha256Digest d{};
        if (!sha256_raw(bootstrap_secret, &d)) {
            if (next_ctrl.has_value()) {
                OPENSSL_cleanse(next_ctrl->data(), next_ctrl->size());
            }
            return false;
        }
        next_boot = d;
        OPENSSL_cleanse(d.data(), d.size());
    }
    if (control_secret_digest.has_value()) {
        OPENSSL_cleanse(control_secret_digest->data(),
                        control_secret_digest->size());
    }
    if (bootstrap_secret_digest.has_value()) {
        OPENSSL_cleanse(bootstrap_secret_digest->data(),
                        bootstrap_secret_digest->size());
    }
    control_secret_digest = next_ctrl;
    bootstrap_secret_digest = next_boot;
    if (next_ctrl.has_value()) {
        OPENSSL_cleanse(next_ctrl->data(), next_ctrl->size());
    }
    if (next_boot.has_value()) {
        OPENSSL_cleanse(next_boot->data(), next_boot->size());
    }
    return true;
}

bool ServerConfig::verify_control_secret(std::string_view candidate) const {
    return verify_secret(candidate, control_secret, control_secret_digest);
}

bool ServerConfig::verify_bootstrap_secret(std::string_view candidate) const {
    return verify_secret(candidate, bootstrap_secret, bootstrap_secret_digest);
}

} // namespace gcm
