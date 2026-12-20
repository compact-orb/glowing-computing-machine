#include "crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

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

} // namespace

bool sha256_raw(std::string_view input, Sha256Digest *out) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return false;
    }
    unsigned int out_len = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, input.data(), input.size()) == 1 &&
              EVP_DigestFinal_ex(ctx, out->data(), &out_len) == 1 &&
              out_len == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

std::string sha256_hex(std::string_view input) {
    Sha256Digest digest{};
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
    Sha256Digest da{};
    Sha256Digest db{};
    if (!sha256_raw(a, &da) || !sha256_raw(b, &db)) {
        return false;
    }
    return CRYPTO_memcmp(da.data(), db.data(), 32) == 0 && !a.empty();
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
                                   const Sha256Digest &expected_digest) {
    if (candidate.empty()) {
        return false;
    }
    Sha256Digest digest{};
    unsigned int out_len = 0;
    if (EVP_Digest(candidate.data(), candidate.size(), digest.data(), &out_len,
                   EVP_sha256(), nullptr) != 1 ||
        out_len != digest.size()) {
        return false;
    }
    bool match = CRYPTO_memcmp(digest.data(), expected_digest.data(),
                               digest.size()) == 0;
    OPENSSL_cleanse(digest.data(), digest.size());
    return match;
}

void secure_cleanse(std::string *s) {
    if (s != nullptr && !s->empty()) {
        OPENSSL_cleanse(s->data(), s->size());
    }
}

} // namespace gcm
