#include "crypto.hpp"
#include "test_common.hpp"
#include "validators.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace {

using gcm::test::make_wg_pubkey;

void test_validators_and_crypto() {
    CHECK(gcm::constant_time_equal("secret123", "secret123"));
    CHECK(!gcm::constant_time_equal("secret123", "secret124"));
    CHECK(!gcm::constant_time_equal("secret", "secret123"));
    CHECK(!gcm::constant_time_equal("", ""));
    CHECK(!gcm::constant_time_equal("", "a"));
    CHECK(gcm::constant_time_equal(std::string_view("a\0b", 3),
                                   std::string_view("a\0b", 3)));
    CHECK(!gcm::constant_time_equal(std::string_view("a\0b", 3),
                                    std::string_view("a\0c", 3)));

    const std::string h64 = gcm::sha256_hex("token-fixed-test");
    CHECK(h64.size() == 64);
    CHECK(gcm::constant_time_equal_fixed(h64, h64));
    std::string h64_first = h64;
    h64_first[0] = (h64_first[0] == 'a') ? 'b' : 'a';
    CHECK(!gcm::constant_time_equal_fixed(h64, h64_first));
    std::string h64_last = h64;
    h64_last[63] = (h64_last[63] == 'a') ? 'b' : 'a';
    CHECK(!gcm::constant_time_equal_fixed(h64, h64_last));
    CHECK(!gcm::constant_time_equal_fixed(h64.substr(0, 63),
                                          h64.substr(0, 63)));
    CHECK(!gcm::constant_time_equal_fixed(h64 + "0", h64 + "0"));
    CHECK(!gcm::constant_time_equal_fixed(h64, h64.substr(0, 63)));
    CHECK(!gcm::constant_time_equal_fixed("", ""));
    CHECK(!gcm::constant_time_equal_fixed("", "", 0));
    CHECK(!gcm::constant_time_equal_fixed("", h64));
    std::string nul_a(64, 'x');
    nul_a[10] = '\0';
    nul_a[50] = 'a';
    std::string nul_b = nul_a;
    std::string nul_c = nul_a;
    nul_c[50] = 'b';
    CHECK(gcm::constant_time_equal_fixed(nul_a, nul_b));
    CHECK(!gcm::constant_time_equal_fixed(nul_a, nul_c));

    gcm::SecretDigest d_secret;
    CHECK(gcm::sha256_raw("secret123", &d_secret));
    CHECK(gcm::constant_time_equal_prehashed("secret123", d_secret));
    CHECK(!gcm::constant_time_equal_prehashed("secret124", d_secret));
    CHECK(!gcm::constant_time_equal_prehashed("secret", d_secret));
    CHECK(!gcm::constant_time_equal_prehashed("secret1234", d_secret));
    CHECK(!gcm::constant_time_equal_prehashed("", d_secret));
    gcm::SecretDigest d_empty;
    CHECK(gcm::sha256_raw("", &d_empty));
    CHECK(!gcm::constant_time_equal_prehashed("", d_empty));
    gcm::SecretDigest d_nul;
    CHECK(gcm::sha256_raw(std::string_view("a\0b", 3), &d_nul));
    CHECK(gcm::constant_time_equal_prehashed(std::string_view("a\0b", 3),
                                             d_nul));
    CHECK(!gcm::constant_time_equal_prehashed(std::string_view("a\0c", 3),
                                              d_nul));

    CHECK(gcm::sanitize_request_id("abc-123_XYZ.9") == "abc-123_XYZ.9");
    CHECK(gcm::sanitize_request_id("id\r\nX-Injected: bad") ==
          "idX-Injectedbad");
    std::string fallback = gcm::sanitize_request_id("   \r\n\t ");
    CHECK(!fallback.empty());
    CHECK(gcm::sanitize_request_id(std::string(100, 'a')).size() == 64);

    CHECK(gcm::is_valid_unicast_ipv4("1.1.1.1"));
    CHECK(gcm::is_valid_unicast_ipv4("198.51.100.42"));
    CHECK(!gcm::is_valid_unicast_ipv4("0.0.0.0"));
    CHECK(!gcm::is_valid_unicast_ipv4("127.0.0.1"));
    CHECK(!gcm::is_valid_unicast_ipv4("169.254.1.5"));
    CHECK(!gcm::is_valid_unicast_ipv4("224.0.0.1"));
    CHECK(!gcm::is_valid_unicast_ipv4("255.255.255.255"));
    CHECK(!gcm::is_valid_unicast_ipv4("01.02.03.04"));
    CHECK(!gcm::is_valid_unicast_ipv4("::1"));

    CHECK(gcm::is_public_unicast_ipv4("1.1.1.1"));
    CHECK(gcm::is_public_unicast_ipv4("198.51.100.42"));
    CHECK(!gcm::is_public_unicast_ipv4("10.0.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("172.16.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("172.31.255.254"));
    CHECK(gcm::is_public_unicast_ipv4("172.32.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("192.168.1.1"));
    CHECK(!gcm::is_public_unicast_ipv4("100.64.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("100.127.255.254"));
    CHECK(gcm::is_public_unicast_ipv4("100.128.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("127.0.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("169.254.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("0.0.0.0"));
    CHECK(!gcm::is_public_unicast_ipv4("224.0.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("255.255.255.255"));
    CHECK(!gcm::is_public_unicast_ipv4("01.02.03.04"));
    CHECK(!gcm::is_public_unicast_ipv4("::1"));
    CHECK(!gcm::is_public_unicast_ipv4("198.18.0.1"));
    CHECK(!gcm::is_public_unicast_ipv4("192.0.0.1"));

    CHECK(gcm::is_valid_device_id("laptop-01"));
    CHECK(!gcm::is_valid_device_id("laptop-01.home_net"));
    CHECK(!gcm::is_valid_device_id("-bad"));
    CHECK(!gcm::is_valid_device_id("BadNode"));
    CHECK(!gcm::is_valid_device_id(""));
    CHECK(!gcm::is_valid_device_id("../etc/passwd"));
    CHECK(!gcm::is_valid_device_id(std::string(64, 'a')));

    CHECK(gcm::is_valid_dns_domain("gcm.internal"));
    CHECK(!gcm::is_valid_dns_domain("home.local"));
    CHECK(gcm::is_valid_dns_upstream("1.1.1.1@853#cloudflare-dns.com"));
    CHECK(gcm::is_valid_dns_upstream(
        "[2606:4700:4700::1111]@853#cloudflare-dns.com"));
    CHECK(!gcm::is_valid_dns_upstream("1.1.1.1"));

    std::string pub = make_wg_pubkey(1);
    CHECK(gcm::is_valid_wg_pubkey(pub));
    std::string non_canon_pub = pub;
    non_canon_pub[42] = 'B';
    CHECK(!gcm::is_valid_wg_pubkey(non_canon_pub));
    CHECK(!gcm::is_valid_wg_pubkey("not-a-valid-key"));
    CHECK(!gcm::is_valid_wg_pubkey(std::string(44, 'A')));

    gcm::SubnetRange r{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &r, &err));
    CHECK(gcm::format_ipv4(r.first_host) == "198.19.240.2");
    CHECK(gcm::format_ipv4(r.last_host) == "198.19.240.254");
    CHECK(gcm::parse_rfc2544_subnet("198.19.241.0/29", &r, &err));
    CHECK(gcm::format_ipv4(r.first_host) == "198.19.241.2");
    CHECK(gcm::format_ipv4(r.last_host) == "198.19.241.6");
    CHECK(!gcm::parse_rfc2544_subnet("10.0.0.0/24", &r, &err));
    CHECK(!gcm::parse_rfc2544_subnet("198.20.0.0/24", &r, &err));
    CHECK(!gcm::parse_rfc2544_subnet("198.19.240.1/24", &r, &err));
    CHECK(!gcm::parse_rfc2544_subnet("198.19.240.0/30", &r, &err));
    CHECK(!gcm::parse_rfc2544_subnet("198.18.0.0/14", &r, &err));
}

} // namespace

int main() {
    test_validators_and_crypto();
    std::cout << "All test_validators_crypto_asan checks passed.\n";
    return 0;
}
