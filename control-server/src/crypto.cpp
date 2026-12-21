#include "crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <utility>
#include <vector>

namespace gcm {

namespace {

std::string to_hex(const unsigned char *buf, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out[2 * i] = kHex[(buf[i] >> 4) & 0xF];
        out[2 * i + 1] = kHex[buf[i] & 0xF];
    }
    return out;
}

void cleanse_moved_from(std::string *moved_from, const char *old_data,
                        std::size_t old_size, const char *new_data) noexcept {
    if (old_size > 0 && new_data != old_data) {
        // Short-string optimization (SSO) move copied inline bytes; resize back
        // within existing SSO capacity so OPENSSL_cleanse wipes the inline buf.
        moved_from->resize(old_size);
        OPENSSL_cleanse(moved_from->data(), moved_from->size());
    }
    moved_from->clear();
}

} // namespace

void cleanse_string(std::string *s) noexcept {
    if (s != nullptr && !s->empty()) {
        OPENSSL_cleanse(s->data(), s->size());
        s->clear();
    }
}

SecretDigest::~SecretDigest() noexcept {
    clear();
}

SecretDigest::SecretDigest(const SecretDigest &other) noexcept
    : bytes_(other.bytes_) {}

SecretDigest &SecretDigest::operator=(const SecretDigest &other) noexcept {
    if (this == &other) {
        return *this;
    }
    clear();
    bytes_ = other.bytes_;
    return *this;
}

SecretDigest::SecretDigest(SecretDigest &&other) noexcept
    : bytes_(other.bytes_) {
    other.clear();
}

SecretDigest &SecretDigest::operator=(SecretDigest &&other) noexcept {
    if (this == &other) {
        return *this;
    }
    clear();
    bytes_ = other.bytes_;
    other.clear();
    return *this;
}

void SecretDigest::clear() noexcept {
    OPENSSL_cleanse(bytes_.data(), bytes_.size());
}

SecretString::SecretString(const char *s)
    : value_(s != nullptr ? s : "") {}

SecretString::SecretString(std::string_view sv) : value_(sv) {}

SecretString::SecretString(std::string &&s) noexcept {
    const char *old_data = s.data();
    const std::size_t old_size = s.size();
    value_ = std::move(s);
    cleanse_moved_from(&s, old_data, old_size, value_.data());
}

SecretString::~SecretString() noexcept {
    clear();
}

SecretString::SecretString(const SecretString &other) : value_(other.value_) {}

SecretString &SecretString::operator=(const SecretString &other) {
    if (this == &other) {
        return *this;
    }
    clear();
    value_ = other.value_;
    return *this;
}

SecretString::SecretString(SecretString &&other) noexcept {
    const char *old_data = other.value_.data();
    const std::size_t old_size = other.value_.size();
    value_ = std::move(other.value_);
    cleanse_moved_from(&other.value_, old_data, old_size, value_.data());
}

SecretString &SecretString::operator=(SecretString &&other) noexcept {
    if (this == &other) {
        return *this;
    }
    clear();
    const char *old_data = other.value_.data();
    const std::size_t old_size = other.value_.size();
    value_ = std::move(other.value_);
    cleanse_moved_from(&other.value_, old_data, old_size, value_.data());
    return *this;
}

void SecretString::assign(std::string_view sv) {
    std::string next(sv);
    *this = SecretString(std::move(next));
}

void SecretString::clear() noexcept {
    cleanse_string(&value_);
}

bool sha256_raw(std::string_view input, SecretDigest *out) {
    if (out == nullptr) {
        return false;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return false;
    }
    unsigned int out_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, input.data(), input.size()) == 1 &&
              EVP_DigestFinal_ex(ctx, out->mutable_data(), &out_len) == 1 &&
              out_len == SecretDigest::kSize;
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        out->clear();
    }
    return ok;
}

std::string sha256_hex(std::string_view input) {
    SecretDigest digest;
    if (!sha256_raw(input, &digest)) {
        return {};
    }
    return to_hex(digest.data(), digest.size());
}

std::string random_hex_token(std::size_t num_bytes) {
    std::vector<unsigned char> buf(num_bytes);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        return {};
    }
    std::string hex = to_hex(buf.data(), buf.size());
    OPENSSL_cleanse(buf.data(), buf.size());
    return hex;
}

bool constant_time_equal(std::string_view a, std::string_view b) {
    SecretDigest da;
    SecretDigest db;
    if (!sha256_raw(a, &da) || !sha256_raw(b, &db)) {
        return false;
    }
    return CRYPTO_memcmp(da.data(), db.data(), SecretDigest::kSize) == 0 &&
           !a.empty();
}

bool constant_time_equal_fixed(std::string_view a, std::string_view b,
                               std::size_t expected_len) {
    if (expected_len == 0 || a.size() != expected_len ||
        b.size() != expected_len) {
        return false;
    }
    return CRYPTO_memcmp(a.data(), b.data(), expected_len) == 0;
}

bool constant_time_equal_prehashed(std::string_view candidate,
                                   const SecretDigest &expected_digest) {
    if (candidate.empty()) {
        return false;
    }
    SecretDigest digest;
    unsigned int out_len = 0;
    if (EVP_Digest(candidate.data(), candidate.size(), digest.mutable_data(),
                   &out_len, EVP_sha256(), nullptr) != 1 ||
        out_len != digest.size()) {
        return false;
    }
    return CRYPTO_memcmp(digest.data(), expected_digest.data(),
                         digest.size()) == 0;
}

} // namespace gcm
