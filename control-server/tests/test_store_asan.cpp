#include "store.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <openssl/evp.h>
#include <sqlite3.h>
#include <string>
#include <unistd.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << __FILE__ << ":" << __LINE__                         \
                      << ": CHECK failed: " << #cond << "\n";                \
            std::abort();                                                    \
        }                                                                    \
    } while (0)

namespace {

std::string make_wg_pubkey(unsigned char tag) {
    unsigned char raw[32];
    for (int i = 0; i < 32; ++i) {
        raw[i] = static_cast<unsigned char>((tag * 37 + i) & 0xFF);
    }
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;
    char b64[64] = {};
    int len = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(b64), raw, 32);
    CHECK(len == 44);
    return std::string(b64, static_cast<std::size_t>(len));
}

void cleanup_db(const std::string &path) {
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
    std::remove((path + "-shm").c_str());
}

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

void test_store_ipam_and_lifecycle() {
    char dir_tmpl[] = "/tmp/gcm-store-asan-XXXXXX";
    char *dir_ptr = ::mkdtemp(dir_tmpl);
    CHECK(dir_ptr != nullptr);
    std::string tmp_dir(dir_ptr);
    std::string db_path = tmp_dir + "/control.db";
    cleanup_db(db_path);

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.241.0/29", &subnet, &err));

    {
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err));
        CHECK(store.current_revision().value_or(-1) == 0);

        // Usable hosts in 198.19.241.0/29 are .2..6 (5 hosts; .1 reserved).
        std::string tok1;
        for (int i = 1; i <= 5; ++i) {
            auto res = store.register_device(
                "dev-" + std::to_string(i),
                make_wg_pubkey(static_cast<unsigned char>(i)),
                std::nullopt, std::nullopt);
            CHECK(res.ok);
            CHECK(res.http_status == 200);
            CHECK(res.assigned_ip == "198.19.241." + std::to_string(i + 1));
            if (i == 1) {
                tok1 = res.bearer_token;
            }
        }

        // Pool exhaustion on 6th host.
        auto full = store.register_device("dev-6", make_wg_pubkey(6),
                                          std::nullopt, std::nullopt);
        CHECK(!full.ok);
        CHECK(full.http_status == 409);
        CHECK(full.error_code == "ip_pool_exhausted");

        // Same device_id + same pubkey rotates token and keeps assigned IP.
        auto rot = store.register_device("dev-1", make_wg_pubkey(1),
                                         std::string("198.51.100.10"), 11135);
        CHECK(rot.ok);
        CHECK(rot.assigned_ip == "198.19.241.2");
        CHECK(rot.bearer_token != tok1);
        CHECK(!store.authenticate_token(tok1).ok);
        auto auth1 = store.authenticate_token(rot.bearer_token);
        CHECK(auth1.ok && auth1.device_id == "dev-1");
        tok1 = rot.bearer_token;

        // Same device_id + different pubkey -> 409.
        auto bad_key = store.register_device("dev-1", make_wg_pubkey(99),
                                             std::nullopt, std::nullopt);
        CHECK(!bad_key.ok && bad_key.http_status == 409);

        // Endpoint updates & validation.
        auto mismatch = store.update_endpoint(
            "dev-1", std::string("dev-2"), std::string("198.51.100.20"), 443);
        CHECK(!mismatch.ok && mismatch.http_status == 403);

        auto unpaired = store.update_endpoint(
            "dev-1", std::nullopt, std::string("198.51.100.20"), std::nullopt);
        CHECK(!unpaired.ok && unpaired.http_status == 422);

        auto bad_ip = store.update_endpoint(
            "dev-1", std::nullopt, std::string("127.0.0.1"), 443);
        CHECK(!bad_ip.ok && bad_ip.http_status == 422);

        auto bad_port = store.update_endpoint(
            "dev-1", std::nullopt, std::string("198.51.100.20"), 70000);
        CHECK(!bad_port.ok && bad_port.http_status == 422);

        auto ep_ok = store.update_endpoint(
            "dev-1", std::string("dev-1"), std::string("198.51.100.20"), 51820);
        CHECK(ep_ok.ok && ep_ok.http_status == 200);

        // Revocation.
        auto missing_rev = store.revoke_device("no-such-dev");
        CHECK(!missing_rev.ok && !missing_rev.found);

        auto rev = store.revoke_device("dev-1");
        CHECK(rev.ok && rev.found);
        auto rev_again = store.revoke_device("dev-1");
        CHECK(rev_again.ok && rev_again.found &&
              rev_again.revision == rev.revision);
        CHECK(store.is_device_revoked("dev-1").value_or(false));
        CHECK(!store.authenticate_token(tok1).ok);

        auto rereg_rev = store.register_device("dev-1", make_wg_pubkey(1),
                                               std::nullopt, std::nullopt);
        CHECK(!rereg_rev.ok && rereg_rev.http_status == 403);

        auto snap = store.get_snapshot();
        CHECK(snap.has_value());
        CHECK(snap->revision == rev.revision);
        CHECK(snap->peers.size() == 4);

        // Clearing endpoints when p2p_port transitions to 0.
        auto ep2 = store.update_endpoint(
            "dev-2", std::string("dev-2"), std::string("198.51.100.21"), 51820);
        CHECK(ep2.ok);
        CHECK(store.sync_policy_revision("hash-clear-ep", &err, true));
        auto snap_cleared = store.get_snapshot();
        CHECK(snap_cleared.has_value());
        for (const auto &p : snap_cleared->peers) {
            CHECK(!p.endpoint_ip.has_value());
            CHECK(!p.endpoint_port.has_value());
        }

        // Open with create_if_missing=false rejects missing DB path.
        gcm::Store missing;
        std::string miss_path = tmp_dir + "/missing.db";
        CHECK(!missing.open(miss_path, subnet, &err, 5000, false));
        CHECK(::access(miss_path.c_str(), F_OK) != 0);
    }

    // Reopen existing DB verifies SQLite WAL persistence.
    {
        gcm::Store reopened;
        CHECK(reopened.open(db_path, subnet, &err));
        CHECK(reopened.is_device_revoked("dev-1").value_or(false));
        auto snap = reopened.get_snapshot();
        CHECK(snap.has_value());
        CHECK(snap->peers.size() == 4);
        CHECK(snap->revision > 0);
        auto j_off = gcm::snapshot_to_json(*snap, nullptr, 0);
        CHECK(j_off["p2p_port"].is_null());
        auto j_on = gcm::snapshot_to_json(*snap, nullptr, 41234);
        CHECK(j_on["p2p_port"] == 41234);
    }

    // Verify policy_hash keeps fresh DB at rev 0 and bumps on policy changes.
    {
        std::string p_db = tmp_dir + "/policy.db";
        gcm::Store ps;
        CHECK(ps.open(p_db, subnet, &err));
        CHECK(ps.current_revision() == 0);
        CHECK(ps.sync_policy_revision("hash-1", &err));
        CHECK(ps.current_revision() == 0);
        CHECK(ps.sync_policy_revision("hash-1", &err));
        CHECK(ps.current_revision() == 0);
        CHECK(ps.sync_policy_revision("hash-2", &err));
        CHECK(ps.current_revision() == 1);
        cleanup_db(p_db);
    }

    // Revoking dev-1 and deleting dev-3 reclaim their IP slots.
    {
        sqlite3 *raw_db = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &raw_db) == SQLITE_OK);
        CHECK(sqlite3_exec(raw_db,
                           "DELETE FROM devices WHERE device_id = 'dev-3';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw_db);

        gcm::Store reclaimed;
        CHECK(reclaimed.open(db_path, subnet, &err));
        auto res6 = reclaimed.register_device("dev-6", make_wg_pubkey(6),
                                              std::nullopt, std::nullopt);
        CHECK(res6.ok && res6.assigned_ip == "198.19.241.2");
        auto res7 = reclaimed.register_device("dev-7", make_wg_pubkey(7),
                                              std::nullopt, std::nullopt);
        CHECK(res7.ok && res7.assigned_ip == "198.19.241.4");
    }

    cleanup_db(db_path);
    ::rmdir(tmp_dir.c_str());
}

} // namespace

int main() {
    test_validators_and_crypto();
    test_store_ipam_and_lifecycle();
    std::cout << "All test_store_asan checks passed.\n";
    return 0;
}
