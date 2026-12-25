#include "crypto.hpp"
#include "test_common.hpp"
#include "validators.hpp"

#include <nlohmann/json.hpp>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <new>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {

using gcm::test::all_zero;
using gcm::test::contains_bytes;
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

void test_secret_digest_raii() {
    static_assert(!std::is_convertible_v<gcm::SecretDigest, std::string>);
    static_assert(std::is_nothrow_move_constructible_v<gcm::SecretDigest>);
    static_assert(std::is_nothrow_move_assignable_v<gcm::SecretDigest>);

    // Destruction wipes all 32 digest bytes in underlying storage.
    alignas(gcm::SecretDigest) unsigned char storage[sizeof(gcm::SecretDigest)];
    std::memset(storage, 0xAA, sizeof(storage));
    auto *d = new (storage) gcm::SecretDigest();
    CHECK(gcm::sha256_raw("digest-secret-1", d));
    CHECK(d->view().size == gcm::SecretDigest::kSize);
    CHECK(!all_zero(storage, sizeof(storage)));
    d->~SecretDigest();
    CHECK(all_zero(storage, sizeof(storage)));

    // Copy construction, copy assignment, and self-assignment.
    gcm::SecretDigest d1;
    gcm::SecretDigest d2;
    CHECK(gcm::sha256_raw("alpha-secret", &d1));
    CHECK(gcm::sha256_raw("beta-secret", &d2));

    gcm::SecretDigest copy(d1);
    CHECK(gcm::constant_time_equal_prehashed("alpha-secret", copy));
    gcm::SecretDigest &copy_ref = copy;
    copy = copy_ref;
    CHECK(gcm::constant_time_equal_prehashed("alpha-secret", copy));

    copy = d2;
    CHECK(gcm::constant_time_equal_prehashed("beta-secret", copy));
    CHECK(!gcm::constant_time_equal_prehashed("alpha-secret", copy));

    // Move construction wipes source digest.
    gcm::SecretDigest moved(std::move(d1));
    CHECK(gcm::constant_time_equal_prehashed("alpha-secret", moved));
    CHECK(all_zero(d1.data(), d1.size()));

    // Move assignment wipes overwritten target and moved-from source.
    gcm::SecretDigest &moved_ref = moved;
    moved = std::move(moved_ref);
    CHECK(gcm::constant_time_equal_prehashed("alpha-secret", moved));

    moved = std::move(d2);
    CHECK(gcm::constant_time_equal_prehashed("beta-secret", moved));
    CHECK(all_zero(d2.data(), d2.size()));
}

void test_secret_string_and_guard_raii() {
    static_assert(!std::is_convertible_v<gcm::SecretString, std::string>);
    static_assert(std::is_nothrow_move_constructible_v<gcm::SecretString>);
    static_assert(std::is_nothrow_move_assignable_v<gcm::SecretString>);

    // SSO destruction wipes secret bytes in raw object storage.
    constexpr std::string_view kSso1 = "sso-secret-1";
    constexpr std::string_view kSso2 = "sso-secret-2";
    alignas(gcm::SecretString) unsigned char storage[sizeof(gcm::SecretString)];
    std::memset(storage, 0, sizeof(storage));
    auto *s = new (storage) gcm::SecretString(kSso1);
    CHECK(s->view() == kSso1);
    CHECK(contains_bytes(storage, sizeof(storage), kSso1));
    s->~SecretString();
    CHECK(!contains_bytes(storage, sizeof(storage), kSso1));

    // Moving from an SSO std::string wipes the moved-from inline buffer.
    alignas(std::string) unsigned char raw_buf[sizeof(std::string)];
    auto *raw = new (raw_buf) std::string(kSso1);
    CHECK(contains_bytes(raw_buf, sizeof(raw_buf), kSso1));
    gcm::SecretString from_raw(std::move(*raw));
    CHECK(from_raw.view() == kSso1);
    CHECK(raw->empty());
    CHECK(!contains_bytes(raw_buf, sizeof(raw_buf), kSso1));
    raw->~basic_string();

    // SSO move construction wipes moved-from SecretString storage.
    alignas(gcm::SecretString) unsigned char src_buf[sizeof(gcm::SecretString)];
    auto *src = new (src_buf) gcm::SecretString(kSso1);
    CHECK(contains_bytes(src_buf, sizeof(src_buf), kSso1));
    gcm::SecretString dst(std::move(*src));
    CHECK(dst.view() == kSso1);
    CHECK(src->empty());
    CHECK(!contains_bytes(src_buf, sizeof(src_buf), kSso1));
    src->~SecretString();

    // SSO copy assignment wipes previous bytes before overwriting.
    alignas(gcm::SecretString) unsigned char ovw_buf[sizeof(gcm::SecretString)];
    auto *ovw = new (ovw_buf) gcm::SecretString(kSso1);
    gcm::SecretString short_sec("ok");
    *ovw = short_sec;
    CHECK(ovw->view() == "ok");
    CHECK(!contains_bytes(ovw_buf, sizeof(ovw_buf), kSso1));
    CHECK(!contains_bytes(ovw_buf, sizeof(ovw_buf), "secret-1"));

    // SSO move assignment wipes previous target and moved-from source.
    alignas(gcm::SecretString) unsigned char mv_buf[sizeof(gcm::SecretString)];
    auto *mv = new (mv_buf) gcm::SecretString(kSso2);
    *ovw = std::move(*mv);
    CHECK(ovw->view() == kSso2);
    CHECK(mv->empty());
    CHECK(!contains_bytes(mv_buf, sizeof(mv_buf), kSso2));
    mv->~SecretString();
    ovw->~SecretString();

    // Heap-allocated SecretString copy, move, self-assign, and aliasing assign.
    const std::string long1(64, 'A');
    const std::string long2(80, 'B');
    gcm::SecretString h1(long1);
    gcm::SecretString h2(long2);
    gcm::SecretString &h1_ref = h1;
    h1 = h1_ref;
    CHECK(h1.view() == long1);
    h1 = std::move(h1_ref);
    CHECK(h1.view() == long1);
    h1 = h2;
    CHECK(h1.view() == long2);
    h1.assign(h1.view().substr(4, 16));
    CHECK(h1.view() == std::string(16, 'B'));
    gcm::SecretString h3(std::move(h2));
    CHECK(h3.view() == long2);
    CHECK(h2.empty());
    h3.clear();
    CHECK(h3.empty());

    // StringCleanseGuard cleanses on scope exit, supports move and release.
    std::string guarded = "guarded-secret";
    {
        gcm::StringCleanseGuard g1(&guarded);
        gcm::StringCleanseGuard g2(std::move(g1));
    }
    CHECK(guarded.empty());

    std::string released = "keep-me";
    {
        gcm::StringCleanseGuard g(&released);
        g.release();
    }
    CHECK(released == "keep-me");
    gcm::cleanse_string(&released);
    CHECK(released.empty());
}

std::filesystem::path resolve_fixture(const char *filename) {
    namespace fs = std::filesystem;
    const fs::path rel = fs::path("tests/fixtures") / filename;
    if (fs::is_regular_file(rel)) {
        return rel;
    }
    const fs::path from_sub = fs::path("..") / rel;
    if (fs::is_regular_file(from_sub)) {
        return from_sub;
    }
    const fs::path from_src =
        fs::path(__FILE__).parent_path().parent_path().parent_path() / rel;
    return from_src;
}

template <typename Fn>
void run_json_corpus(const char *filename, Fn &&validator) {
    const std::filesystem::path path = resolve_fixture(filename);
    std::ifstream in(path);
    CHECK(in.is_open());
    nlohmann::json corpus = nlohmann::json::parse(in);
    CHECK(corpus.is_array());
    CHECK(!corpus.empty());
    for (const auto &item : corpus) {
        CHECK(item.is_object());
        const std::string name = item.at("name").get<std::string>();
        const std::string input = item.at("input").get<std::string>();
        const bool expected = item.at("valid").get<bool>();
        const bool actual = validator(input);
        if (actual != expected) {
            std::cerr << "FAIL: " << filename << " corpus mismatch for '"
                      << name << "' (input='" << input << "'): expected "
                      << (expected ? "true" : "false") << ", got "
                      << (actual ? "true" : "false") << "\n";
            std::exit(1);
        }
    }
}

void test_dns_upstreams_corpus() {
    run_json_corpus("dns_upstreams.json", [](std::string_view input) {
        return gcm::is_valid_dns_upstream(input);
    });
}

void test_p2p_subnets_corpus() {
    run_json_corpus("p2p_subnets.json", [](std::string_view input) {
        gcm::SubnetRange r{};
        std::string err;
        return gcm::parse_rfc2544_subnet(input, &r, &err);
    });
}

void test_wg_pubkeys_corpus() {
    run_json_corpus("wg_pubkeys.json", [](std::string_view input) {
        return gcm::is_valid_wg_pubkey(input);
    });
    constexpr std::string_view kAlpha =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    constexpr std::string_view kCanon = "AEIMQUYcgkosw048";
    std::string key(42, 'A');
    key.push_back('A');
    key.push_back('=');
    for (char ch : kAlpha) {
        key[42] = ch;
        const bool want = (kCanon.find(ch) != std::string_view::npos);
        CHECK(gcm::is_valid_wg_pubkey(key) == want);
    }
}

} // namespace

int main() {
    test_validators_and_crypto();
    test_dns_upstreams_corpus();
    test_p2p_subnets_corpus();
    test_wg_pubkeys_corpus();
    test_secret_digest_raii();
    test_secret_string_and_guard_raii();
    std::cout << "All test_validators_crypto_asan checks passed.\n";
    return 0;
}
