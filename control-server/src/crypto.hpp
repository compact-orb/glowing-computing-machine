#pragma once

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

namespace gcm {

struct ByteSpan {
    const unsigned char *data = nullptr;
    std::size_t size = 0;
};

void cleanse_string(std::string *s) noexcept;

class StringCleanseGuard {
public:
    explicit StringCleanseGuard(std::string *target) noexcept
        : target_(target) {}
    ~StringCleanseGuard() { cleanse_string(target_); }

    StringCleanseGuard(const StringCleanseGuard &) = delete;
    StringCleanseGuard &operator=(const StringCleanseGuard &) = delete;
    StringCleanseGuard(StringCleanseGuard &&other) noexcept
        : target_(other.target_) {
        other.target_ = nullptr;
    }
    StringCleanseGuard &operator=(StringCleanseGuard &&other) noexcept {
        if (this != &other) {
            cleanse_string(target_);
            target_ = other.target_;
            other.target_ = nullptr;
        }
        return *this;
    }

    void release() noexcept { target_ = nullptr; }

private:
    std::string *target_ = nullptr;
};

class SecretDigest {
public:
    static constexpr std::size_t kSize = 32;

    SecretDigest() noexcept = default;
    ~SecretDigest() noexcept;

    SecretDigest(const SecretDigest &other) noexcept;
    SecretDigest &operator=(const SecretDigest &other) noexcept;
    SecretDigest(SecretDigest &&other) noexcept;
    SecretDigest &operator=(SecretDigest &&other) noexcept;

    void clear() noexcept;

    ByteSpan view() const noexcept { return {bytes_.data(), bytes_.size()}; }
    const unsigned char *data() const noexcept { return bytes_.data(); }
    unsigned char *mutable_data() noexcept { return bytes_.data(); }
    static constexpr std::size_t size() noexcept { return kSize; }

private:
    std::array<unsigned char, kSize> bytes_{};
};

class SecretString {
public:
    SecretString() noexcept = default;
    explicit SecretString(const char *s);
    explicit SecretString(std::string_view sv);
    explicit SecretString(std::string &&s) noexcept;
    ~SecretString() noexcept;

    SecretString(const SecretString &other);
    SecretString &operator=(const SecretString &other);
    SecretString(SecretString &&other) noexcept;
    SecretString &operator=(SecretString &&other) noexcept;

    void assign(std::string_view sv);
    void clear() noexcept;

    std::string_view view() const noexcept { return value_; }
    bool empty() const noexcept { return value_.empty(); }
    std::size_t size() const noexcept { return value_.size(); }

private:
    std::string value_;
};

bool sha256_raw(std::string_view input, SecretDigest *out);
std::string sha256_hex(std::string_view input);
std::string random_hex_token(std::size_t num_bytes = 32);
bool constant_time_equal(std::string_view a, std::string_view b);
bool constant_time_equal_fixed(std::string_view a, std::string_view b,
                               std::size_t expected_len = 64);
bool constant_time_equal_prehashed(std::string_view candidate,
                                   const SecretDigest &expected_digest);

} // namespace gcm
