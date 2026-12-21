#pragma once

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

namespace gcm {

using Sha256Digest = std::array<unsigned char, 32>;

bool sha256_raw(std::string_view input, Sha256Digest *out);
std::string sha256_hex(std::string_view input);
std::string random_hex_token(std::size_t num_bytes = 32);
bool constant_time_equal(std::string_view a, std::string_view b);
bool constant_time_equal_fixed(std::string_view a, std::string_view b,
                               std::size_t expected_len = 64);
bool constant_time_equal_prehashed(std::string_view candidate,
                                   const Sha256Digest &expected_digest);
void secure_cleanse(std::string *s);

} // namespace gcm
