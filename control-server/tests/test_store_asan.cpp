#include "store.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <openssl/evp.h>
#include <sqlite3.h>
#include <sstream>
#include <string>
#include <thread>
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

std::string explain_auth_query_plan(const std::string &db_path) {
    sqlite3 *raw = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
    sqlite3_stmt *st = nullptr;
    CHECK(sqlite3_prepare_v2(
              raw,
              "EXPLAIN QUERY PLAN SELECT device_id, token_hash, revoked "
              "FROM devices WHERE token_hash = ?1;",
              -1, &st, nullptr) == SQLITE_OK);
    std::string plan;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const unsigned char *detail = sqlite3_column_text(st, 3);
        if (detail != nullptr) {
            if (!plan.empty()) {
                plan.push_back('\n');
            }
            plan.append(reinterpret_cast<const char *>(detail));
        }
    }
    CHECK(rc == SQLITE_DONE);
    sqlite3_finalize(st);
    sqlite3_close(raw);
    return plan;
}

bool has_index(const std::string &db_path, const char *index_name) {
    sqlite3 *raw = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
    sqlite3_stmt *st = nullptr;
    CHECK(sqlite3_prepare_v2(
              raw,
              "SELECT COUNT(*) FROM sqlite_master "
              "WHERE type = 'index' AND name = ?1;",
              -1, &st, nullptr) == SQLITE_OK);
    sqlite3_bind_text(st, 1, index_name, -1, SQLITE_STATIC);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    int count = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(raw);
    return count > 0;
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

    gcm::Sha256Digest d_secret{};
    CHECK(gcm::sha256_raw("secret123", &d_secret));
    CHECK(gcm::constant_time_equal_prehashed("secret123", d_secret));
    CHECK(!gcm::constant_time_equal_prehashed("secret124", d_secret));
    CHECK(!gcm::constant_time_equal_prehashed("secret", d_secret));
    CHECK(!gcm::constant_time_equal_prehashed("secret1234", d_secret));
    CHECK(!gcm::constant_time_equal_prehashed("", d_secret));
    gcm::Sha256Digest d_empty{};
    CHECK(gcm::sha256_raw("", &d_empty));
    CHECK(!gcm::constant_time_equal_prehashed("", d_empty));
    gcm::Sha256Digest d_nul{};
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
        CHECK(has_index(db_path, "idx_devices_token_hash"));
        CHECK(explain_auth_query_plan(db_path).find(
                  "SEARCH devices USING INDEX idx_devices_token_hash") !=
              std::string::npos);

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
        std::string hash1 = gcm::sha256_hex(tok1);
        std::string wrong_hash = gcm::sha256_hex("wrong-token");
        auto mismatch = store.update_endpoint(
            "dev-1", hash1, std::string("dev-2"), std::string("198.51.100.20"),
            443);
        CHECK(!mismatch.ok && mismatch.http_status == 403);

        auto bad_tok = store.update_endpoint(
            "dev-1", wrong_hash, std::nullopt, std::string("198.51.100.20"),
            443);
        CHECK(!bad_tok.ok && bad_tok.http_status == 401 &&
              bad_tok.error_code == "invalid_token");

        auto unpaired = store.update_endpoint(
            "dev-1", hash1, std::nullopt, std::string("198.51.100.20"),
            std::nullopt);
        CHECK(!unpaired.ok && unpaired.http_status == 422);

        auto bad_ip = store.update_endpoint(
            "dev-1", hash1, std::nullopt, std::string("127.0.0.1"), 443);
        CHECK(!bad_ip.ok && bad_ip.http_status == 422);

        auto bad_direct_ip = store.update_endpoint(
            "dev-1", hash1, std::nullopt, std::string("10.0.0.5"), 443,
            gcm::EndpointMode::kDirect);
        CHECK(!bad_direct_ip.ok && bad_direct_ip.http_status == 422);

        auto bad_port = store.update_endpoint(
            "dev-1", hash1, std::nullopt, std::string("198.51.100.20"), 70000);
        CHECK(!bad_port.ok && bad_port.http_status == 422);

        auto ep_ok = store.update_endpoint(
            "dev-1", hash1, std::string("dev-1"), std::string("198.51.100.20"),
            51820);
        CHECK(ep_ok.ok && ep_ok.http_status == 200 && ep_ok.changed);
        CHECK(ep_ok.resolved_ip == std::optional<std::string>("198.51.100.20"));
        CHECK(ep_ok.resolved_port == std::optional<int>(51820));

        // Idempotent update does not bump revision.
        auto ep_same = store.update_endpoint(
            "dev-1", hash1, std::string("dev-1"), std::string("198.51.100.20"),
            51820);
        CHECK(ep_same.ok && !ep_same.changed &&
              ep_same.revision == ep_ok.revision);

        // Switching mode with identical IP/port bumps revision.
        auto ep_sw = store.update_endpoint(
            "dev-1", hash1, std::string("dev-1"), std::string("198.51.100.20"),
            51820, gcm::EndpointMode::kDirect);
        CHECK(ep_sw.ok && ep_sw.changed && ep_sw.revision > ep_ok.revision);
        auto ep_back = store.update_endpoint(
            "dev-1", hash1, std::string("dev-1"), std::string("198.51.100.20"),
            51820, gcm::EndpointMode::kEpf);
        CHECK(ep_back.ok && ep_back.changed &&
              ep_back.revision > ep_sw.revision);

        // Hard removal & immediate device_id/IP reuse.
        auto missing_rm = store.remove_device("no-such-dev");
        CHECK(!missing_rm.ok && !missing_rm.found &&
              missing_rm.http_status == 404);

        auto wrong_rm = store.remove_device("dev-1", wrong_hash);
        CHECK(!wrong_rm.ok && !wrong_rm.found && wrong_rm.http_status == 401);

        CHECK(store.is_token_active("dev-1", hash1).value_or(false));
        CHECK(!store.is_token_active("dev-1", wrong_hash).value_or(true));

        auto rm = store.remove_device("dev-1", hash1);
        CHECK(rm.ok && rm.found && rm.assigned_ip == "198.19.241.2");
        auto rm_again = store.remove_device("dev-1");
        CHECK(!rm_again.ok && !rm_again.found);
        CHECK(!store.is_token_active("dev-1", hash1).value_or(true));
        CHECK(!store.authenticate_token(tok1).ok);

        auto snap = store.get_snapshot();
        CHECK(snap.has_value());
        CHECK(snap->revision == rm.revision);
        CHECK(snap->peers.size() == 4);

        // Clearing EPF endpoints preserves direct endpoints.
        auto ep2_auth = store.register_device(
            "dev-2", make_wg_pubkey(2), std::string("198.51.100.21"), 51820,
            gcm::EndpointMode::kEpf);
        CHECK(ep2_auth.ok);
        auto ep4_auth = store.register_device(
            "dev-4", make_wg_pubkey(4), std::string("203.0.113.44"), 44123,
            gcm::EndpointMode::kDirect);
        CHECK(ep4_auth.ok);
        CHECK(store.sync_policy_revision("hash-clear-ep", &err, true));
        auto snap_cleared = store.get_snapshot();
        CHECK(snap_cleared.has_value());
        for (const auto &p : snap_cleared->peers) {
            if (p.device_id == "dev-4") {
                CHECK(p.endpoint_ip ==
                      std::optional<std::string>("203.0.113.44"));
                CHECK(p.endpoint_port == std::optional<int>(44123));
            } else {
                CHECK(!p.endpoint_ip.has_value());
                CHECK(!p.endpoint_port.has_value());
            }
        }

        // Verify token_hash is never serialized in snapshot_to_json.
        auto snap_json = gcm::snapshot_to_json(*snap_cleared, nullptr, 0);
        CHECK(snap_json.dump().find("token_hash") == std::string::npos);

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
        CHECK(!reopened.is_token_active("dev-1", "deadbeef").value_or(true));
        auto snap = reopened.get_snapshot();
        CHECK(snap.has_value());
        CHECK(snap->peers.size() == 4);
        CHECK(snap->revision > 0);
        auto j_off = gcm::snapshot_to_json(*snap, nullptr, 0);
        CHECK(j_off["p2p_port"].is_null());
        auto j_on = gcm::snapshot_to_json(*snap, nullptr, 41234);
        CHECK(j_on["p2p_port"] == 41234);
    }

    // Legacy revoked != 0 row is purged on Store::open() and bumps revision.
    {
        std::string leg_db = tmp_dir + "/legacy.db";
        sqlite3 *raw = nullptr;
        CHECK(sqlite3_open(leg_db.c_str(), &raw) == SQLITE_OK);
        std::string leg_sql_s =
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "CREATE TABLE devices ("
            "  device_id TEXT PRIMARY KEY,"
            "  wg_p2p_pubkey TEXT NOT NULL UNIQUE,"
            "  assigned_ip TEXT NOT NULL UNIQUE,"
            "  endpoint_ip TEXT, endpoint_port INTEGER,"
            "  token_hash TEXT NOT NULL,"
            "  revoked INTEGER NOT NULL DEFAULT 0,"
            "  updated_at INTEGER NOT NULL);"
            "INSERT INTO meta VALUES ('schema_version', '1');"
            "INSERT INTO meta VALUES ('revision', '5');"
            "INSERT INTO devices VALUES ('old-rev', '" +
            make_wg_pubkey(50) +
            "', 'revoked:old-rev', NULL, NULL, 'abc', 1, 1);";
        CHECK(sqlite3_exec(raw, leg_sql_s.c_str(), nullptr, nullptr, nullptr) ==
              SQLITE_OK);
        sqlite3_close(raw);

        gcm::Store mig;
        CHECK(mig.open(leg_db, subnet, &err));
        CHECK(mig.current_revision().value_or(0) == 6);
        CHECK(has_index(leg_db, "idx_devices_token_hash"));
        CHECK(explain_auth_query_plan(leg_db).find(
                  "SEARCH devices USING INDEX idx_devices_token_hash") !=
              std::string::npos);
        auto reused = mig.register_device("old-rev", make_wg_pubkey(51),
                                          std::nullopt, std::nullopt);
        CHECK(reused.ok && reused.assigned_ip == "198.19.241.2");
        cleanup_db(leg_db);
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

    // Removing dev-1 and deleting dev-3 reclaim their IP slots.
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

    // Store::open() fails without mutating unknown meta.schema_version.
    {
        std::string bad_db = tmp_dir + "/bad_schema.db";
        sqlite3 *raw_db = nullptr;
        CHECK(sqlite3_open(bad_db.c_str(), &raw_db) == SQLITE_OK);
        CHECK(sqlite3_exec(
                  raw_db,
                  "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
                  "INSERT INTO meta (key, value) VALUES ('schema_version','9');"
                  "CREATE TABLE devices (device_id TEXT PRIMARY KEY, "
                  "wg_p2p_pubkey TEXT NOT NULL, assigned_ip TEXT NOT NULL, "
                  "endpoint_ip TEXT, endpoint_port INTEGER, "
                  "token_hash TEXT NOT NULL, revoked INTEGER NOT NULL, "
                  "updated_at INTEGER NOT NULL);"
                  "INSERT INTO devices VALUES ('old','k','198.19.241.2',"
                  "NULL,NULL,'th',1,0);",
                  nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw_db);

        gcm::Store bad;
        CHECK(!bad.open(bad_db, subnet, &err));
        CHECK(!has_index(bad_db, "idx_devices_token_hash"));
        CHECK(sqlite3_open(bad_db.c_str(), &raw_db) == SQLITE_OK);
        sqlite3_stmt *st = nullptr;
        CHECK(sqlite3_prepare_v2(raw_db, "SELECT COUNT(*) FROM devices;", -1,
                                 &st, nullptr) == SQLITE_OK);
        CHECK(sqlite3_step(st) == SQLITE_ROW);
        CHECK(sqlite3_column_int(st, 0) == 1);
        sqlite3_finalize(st);
        sqlite3_close(raw_db);
        cleanup_db(bad_db);
    }

    cleanup_db(db_path);
    ::rmdir(tmp_dir.c_str());
}

void test_endpoint_readonly_fast_path() {
    char dir_tmpl[] = "/tmp/gcm-store-ep-XXXXXX";
    char *dir_ptr = ::mkdtemp(dir_tmpl);
    CHECK(dir_ptr != nullptr);
    std::string tmp_dir(dir_ptr);
    std::string db_path = tmp_dir + "/control.db";
    cleanup_db(db_path);

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.242.0/29", &subnet, &err));

    {
        // Use a short busy_timeout so any unexpected write-lock acquisition
        // while a second connection holds BEGIN IMMEDIATE fails fast.
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err, 50));

        auto reg = store.register_device(
            "dev-1", make_wg_pubkey(11), std::string("203.0.113.10"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(reg.ok);
        const std::string tok = reg.bearer_token;
        const std::string tok_hash = gcm::sha256_hex(tok);
        const std::string wrong_hash = gcm::sha256_hex("wrong-token");

        // Verify authenticate_token_for_endpoint returns full row + revision.
        auto ep_auth = store.authenticate_token_for_endpoint(tok);
        CHECK(ep_auth.ok);
        CHECK(ep_auth.device_id == "dev-1");
        CHECK(ep_auth.token_hash == tok_hash);
        CHECK(ep_auth.endpoint_ip == std::optional<std::string>("203.0.113.10"));
        CHECK(ep_auth.endpoint_port == std::optional<int>(51820));
        CHECK(ep_auth.endpoint_mode == "direct");
        CHECK(ep_auth.revision == std::optional<std::int64_t>(reg.revision));

        CHECK(!store.authenticate_token_for_endpoint("").ok);
        CHECK(!store.authenticate_token_for_endpoint("invalid-token").ok);

        // Verify query plan uses idx_devices_token_hash.
        {
            sqlite3 *raw = nullptr;
            CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
            sqlite3_stmt *st = nullptr;
            CHECK(sqlite3_prepare_v2(
                      raw,
                      "EXPLAIN QUERY PLAN SELECT device_id, token_hash, "
                      "endpoint_ip, endpoint_port, endpoint_mode, revoked, "
                      "(SELECT CAST(value AS INTEGER) FROM meta "
                      "WHERE key = 'revision') "
                      "FROM devices WHERE token_hash = ?1;",
                      -1, &st, nullptr) == SQLITE_OK);
            std::string plan;
            while (sqlite3_step(st) == SQLITE_ROW) {
                const unsigned char *detail = sqlite3_column_text(st, 3);
                if (detail != nullptr) {
                    plan.append(reinterpret_cast<const char *>(detail));
                    plan.push_back('\n');
                }
            }
            sqlite3_finalize(st);
            sqlite3_close(raw);
            CHECK(plan.find("SEARCH devices USING INDEX "
                            "idx_devices_token_hash") != std::string::npos);
        }

        // Hold BEGIN IMMEDIATE on a second SQLite connection to verify no-op
        // reads/refreshes never block on or acquire the write lock.
        sqlite3 *locker = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &locker) == SQLITE_OK);
        CHECK(sqlite3_exec(locker, "BEGIN IMMEDIATE;", nullptr, nullptr,
                           nullptr) == SQLITE_OK);

        auto auth_while_locked = store.authenticate_token_for_endpoint(tok);
        CHECK(auth_while_locked.ok &&
              auth_while_locked.revision ==
                  std::optional<std::int64_t>(reg.revision));

        auto noop_while_locked = store.update_endpoint(
            "dev-1", tok_hash, std::string("dev-1"),
            std::string("203.0.113.10"), 51820, gcm::EndpointMode::kDirect);
        CHECK(noop_while_locked.ok && !noop_while_locked.changed &&
              noop_while_locked.http_status == 200 &&
              noop_while_locked.revision == reg.revision &&
              noop_while_locked.resolved_ip ==
                  std::optional<std::string>("203.0.113.10") &&
              noop_while_locked.resolved_port == std::optional<int>(51820));

        // Invalid token also fails fast with 401 without waiting for write lock.
        auto bad_tok_locked = store.update_endpoint(
            "dev-1", wrong_hash, std::nullopt, std::string("203.0.113.10"),
            51820, gcm::EndpointMode::kDirect);
        CHECK(!bad_tok_locked.ok && bad_tok_locked.http_status == 401 &&
              bad_tok_locked.error_code == "invalid_token");

        // Changing endpoint must acquire the write lock and therefore fails
        // with db_error (SQLITE_BUSY) while locker holds BEGIN IMMEDIATE.
        auto change_while_locked = store.update_endpoint(
            "dev-1", tok_hash, std::nullopt, std::string("203.0.113.20"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(!change_while_locked.ok &&
              change_while_locked.http_status == 500 &&
              change_while_locked.error_code == "db_error" &&
              change_while_locked.error_message == "Internal database error");

        CHECK(sqlite3_exec(locker, "ROLLBACK;", nullptr, nullptr, nullptr) ==
              SQLITE_OK);

        // Once the write lock is released, the changing update succeeds.
        auto change_ok = store.update_endpoint(
            "dev-1", tok_hash, std::nullopt, std::string("203.0.113.20"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(change_ok.ok && change_ok.changed &&
              change_ok.revision == reg.revision + 1);

        // Mode switch with same IP/port still writes and bumps revision.
        auto mode_sw = store.update_endpoint(
            "dev-1", tok_hash, std::nullopt, std::string("203.0.113.20"), 51820,
            gcm::EndpointMode::kEpf);
        CHECK(mode_sw.ok && mode_sw.changed &&
              mode_sw.revision == change_ok.revision + 1);

        // Revoked row is rejected on both authenticate_token_for_endpoint and
        // no-op update_endpoint.
        CHECK(sqlite3_exec(locker,
                           "UPDATE devices SET revoked = 1 "
                           "WHERE device_id = 'dev-1';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        CHECK(!store.authenticate_token_for_endpoint(tok).ok);
        auto rev_ep = store.update_endpoint(
            "dev-1", tok_hash, std::nullopt, std::string("203.0.113.20"), 51820,
            gcm::EndpointMode::kEpf);
        CHECK(!rev_ep.ok && rev_ep.http_status == 401 &&
              rev_ep.error_code == "invalid_token");
        CHECK(sqlite3_exec(locker,
                           "UPDATE devices SET revoked = 0 "
                           "WHERE device_id = 'dev-1';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);

        // Missing meta.revision returns std::nullopt on auth and 500 db_error
        // on no-op update_endpoint.
        CHECK(sqlite3_exec(locker, "DELETE FROM meta WHERE key = 'revision';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        auto no_rev_auth = store.authenticate_token_for_endpoint(tok);
        CHECK(no_rev_auth.ok && !no_rev_auth.revision.has_value());
        auto no_rev_ep = store.update_endpoint(
            "dev-1", tok_hash, std::nullopt, std::string("203.0.113.20"), 51820,
            gcm::EndpointMode::kEpf);
        CHECK(!no_rev_ep.ok && no_rev_ep.http_status == 500 &&
              no_rev_ep.error_code == "db_error" &&
              no_rev_ep.error_message == "Internal database error");
        CHECK(sqlite3_exec(locker,
                           "INSERT INTO meta (key, value) VALUES "
                           "('revision', '10');",
                           nullptr, nullptr, nullptr) == SQLITE_OK);

        sqlite3_close(locker);
    }

    // Concurrent-writer races between read-only pre-check and BEGIN IMMEDIATE:
    // use normal busy_timeout so update_endpoint waits for the writer to commit.
    {
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err, 5000));
        auto reg2 = store.register_device(
            "dev-race", make_wg_pubkey(12), std::string("203.0.113.30"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(reg2.ok);
        const std::string tok_hash = gcm::sha256_hex(reg2.bearer_token);

        // Race A: concurrent writer updates endpoint to the same target value
        // before update_endpoint acquires BEGIN IMMEDIATE -> changed == false.
        {
            sqlite3 *writer = nullptr;
            CHECK(sqlite3_open(db_path.c_str(), &writer) == SQLITE_OK);
            sqlite3_busy_timeout(writer, 5000);
            CHECK(sqlite3_exec(writer, "BEGIN IMMEDIATE;", nullptr, nullptr,
                               nullptr) == SQLITE_OK);

            std::thread wt([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
                CHECK(sqlite3_exec(
                          writer,
                          "UPDATE devices SET endpoint_ip = '203.0.113.31', "
                          "endpoint_port = 51821 WHERE device_id = 'dev-race';"
                          "UPDATE meta SET value = CAST(CAST(value AS INTEGER) "
                          "+ 1 AS TEXT) WHERE key = 'revision';"
                          "COMMIT;",
                          nullptr, nullptr, nullptr) == SQLITE_OK);
            });

            auto res = store.update_endpoint(
                "dev-race", tok_hash, std::nullopt, std::string("203.0.113.31"),
                51821, gcm::EndpointMode::kDirect);
            wt.join();
            sqlite3_close(writer);

            CHECK(res.ok && !res.changed && res.http_status == 200 &&
                  res.revision == reg2.revision + 1);
        }

        // Race B: concurrent writer revokes the device before update_endpoint
        // acquires BEGIN IMMEDIATE -> 401 invalid_token.
        {
            sqlite3 *writer = nullptr;
            CHECK(sqlite3_open(db_path.c_str(), &writer) == SQLITE_OK);
            sqlite3_busy_timeout(writer, 5000);
            CHECK(sqlite3_exec(writer, "BEGIN IMMEDIATE;", nullptr, nullptr,
                               nullptr) == SQLITE_OK);

            std::thread wt([&]() {
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
                CHECK(sqlite3_exec(
                          writer,
                          "UPDATE devices SET revoked = 1 "
                          "WHERE device_id = 'dev-race';"
                          "COMMIT;",
                          nullptr, nullptr, nullptr) == SQLITE_OK);
            });

            auto res = store.update_endpoint(
                "dev-race", tok_hash, std::nullopt, std::string("203.0.113.32"),
                51822, gcm::EndpointMode::kDirect);
            wt.join();
            sqlite3_close(writer);

            CHECK(!res.ok && res.http_status == 401 &&
                  res.error_code == "invalid_token");
        }
    }

    cleanup_db(db_path);
    ::rmdir(tmp_dir.c_str());
}

void test_prepared_statement_reuse_and_lifecycle() {
    char dir_tmpl[] = "/tmp/gcm-store-stmt-XXXXXX";
    char *dir_ptr = ::mkdtemp(dir_tmpl);
    CHECK(dir_ptr != nullptr);
    std::string tmp_dir(dir_ptr);
    std::string db_a = tmp_dir + "/a.db";
    std::string db_b = tmp_dir + "/b.db";
    std::string leg_db = tmp_dir + "/legacy_no_mode.db";
    std::string missing_db = tmp_dir + "/does_not_exist.db";
    cleanup_db(db_a);
    cleanup_db(db_b);
    cleanup_db(leg_db);
    cleanup_db(missing_db);

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.243.0/29", &subnet, &err));

    // 1. Repeated hot-path calls with alternating valid, invalid, and null
    // inputs to verify no stale bindings leak between calls.
    {
        gcm::Store store;
        CHECK(store.open(db_a, subnet, &err));

        auto r1 = store.register_device("dev-a", make_wg_pubkey(21),
                                        std::string("203.0.113.10"), 51820,
                                        gcm::EndpointMode::kDirect);
        auto r2 = store.register_device("dev-b", make_wg_pubkey(22),
                                        std::nullopt, std::nullopt,
                                        gcm::EndpointMode::kEpf);
        CHECK(r1.ok && r2.ok);
        const std::string h1 = gcm::sha256_hex(r1.bearer_token);
        const std::string h2 = gcm::sha256_hex(r2.bearer_token);
        const std::string bad_h = gcm::sha256_hex("not-a-valid-token");

        for (int i = 0; i < 5; ++i) {
            // Alternate valid / invalid / empty tokens on authenticate_token
            // and authenticate_token_with_revision.
            auto a1 = store.authenticate_token(r1.bearer_token);
            CHECK(a1.ok && a1.device_id == "dev-a" && a1.token_hash == h1);
            CHECK(!store.authenticate_token("bogus-token").ok);
            CHECK(!store.authenticate_token("").ok);
            auto a2 = store.authenticate_token(r2.bearer_token);
            CHECK(a2.ok && a2.device_id == "dev-b" && a2.token_hash == h2);

            auto ar1 = store.authenticate_token_with_revision(r1.bearer_token);
            CHECK(ar1.ok && ar1.device_id == "dev-a" && ar1.token_hash == h1 &&
                  ar1.revision.has_value());
            CHECK(!store.authenticate_token_with_revision("bogus-token").ok);
            CHECK(!store.authenticate_token_with_revision("").ok);
            auto ar2 = store.authenticate_token_with_revision(r2.bearer_token);
            CHECK(ar2.ok && ar2.device_id == "dev-b" && ar2.token_hash == h2 &&
                  ar2.revision == ar1.revision);

            // Alternate non-null endpoint, null endpoint, and invalid tokens on
            // authenticate_token_for_endpoint.
            auto e1 = store.authenticate_token_for_endpoint(r1.bearer_token);
            CHECK(e1.ok && e1.device_id == "dev-a" &&
                  e1.endpoint_ip ==
                      std::optional<std::string>("203.0.113.10") &&
                  e1.endpoint_port == std::optional<int>(51820) &&
                  e1.endpoint_mode == "direct" && e1.revision.has_value());
            CHECK(!store.authenticate_token_for_endpoint("bogus-token").ok);
            auto e2 = store.authenticate_token_for_endpoint(r2.bearer_token);
            CHECK(e2.ok && e2.device_id == "dev-b" &&
                  !e2.endpoint_ip.has_value() &&
                  !e2.endpoint_port.has_value() && e2.endpoint_mode == "epf" &&
                  e2.revision == e1.revision);

            // Alternate active / wrong hash / missing device on
            // is_token_active.
            CHECK(store.is_token_active("dev-a", h1).value_or(false));
            CHECK(!store.is_token_active("dev-a", bad_h).value_or(true));
            CHECK(!store.is_token_active("dev-missing", h1).value_or(true));
            CHECK(store.is_token_active("dev-b", h2).value_or(false));

            // Alternate get_snapshot with and without token_hashes.
            auto snap_with = store.get_snapshot(true);
            auto snap_without = store.get_snapshot(false);
            CHECK(snap_with.has_value() && snap_without.has_value());
            CHECK(snap_with->peers.size() == 2 &&
                  snap_without->peers.size() == 2);
            CHECK(snap_with->active_token_hashes.size() == 2);
            CHECK(snap_without->active_token_hashes.empty());
            CHECK(store.current_revision() == snap_with->revision);

            // Alternate valid non-null, null, idempotent, and invalid
            // update_endpoint calls.
            auto u_set = store.update_endpoint(
                "dev-b", h2, std::string("dev-b"), std::string("198.51.100.77"),
                44321, gcm::EndpointMode::kEpf);
            CHECK(u_set.ok && u_set.changed &&
                  u_set.resolved_ip ==
                      std::optional<std::string>("198.51.100.77") &&
                  u_set.resolved_port == std::optional<int>(44321));
            auto u_same = store.update_endpoint(
                "dev-b", h2, std::nullopt, std::string("198.51.100.77"), 44321,
                gcm::EndpointMode::kEpf);
            CHECK(u_same.ok && !u_same.changed &&
                  u_same.revision == u_set.revision);
            auto u_bad = store.update_endpoint(
                "dev-b", bad_h, std::nullopt, std::string("198.51.100.78"),
                44321, gcm::EndpointMode::kEpf);
            CHECK(!u_bad.ok && u_bad.http_status == 401);
            auto u_null = store.update_endpoint(
                "dev-b", h2, std::nullopt, std::nullopt, std::nullopt,
                gcm::EndpointMode::kEpf);
            CHECK(u_null.ok && u_null.changed &&
                  !u_null.resolved_ip.has_value() &&
                  !u_null.resolved_port.has_value());
            auto u_null_same = store.update_endpoint(
                "dev-b", h2, std::nullopt, std::nullopt, std::nullopt,
                gcm::EndpointMode::kEpf);
            CHECK(u_null_same.ok && !u_null_same.changed &&
                  u_null_same.revision == u_null.revision);
        }

        // Repeated remove_device with invalid/missing/valid inputs.
        auto rm_missing = store.remove_device("no-such-dev");
        CHECK(!rm_missing.ok && !rm_missing.found &&
              rm_missing.http_status == 404);
        auto rm_bad = store.remove_device("dev-b", bad_h);
        CHECK(!rm_bad.ok && !rm_bad.found && rm_bad.http_status == 401);
        auto rm_ok = store.remove_device("dev-b", h2);
        CHECK(rm_ok.ok && rm_ok.found);
        CHECK(!store.is_token_active("dev-b", h2).value_or(true));
        CHECK(store.is_token_active("dev-a", h1).value_or(false));

        // 2. Re-open the same Store instance on a different DB, after a failed
        // open, and back to the first DB.
        CHECK(store.open(db_b, subnet, &err));
        CHECK(store.current_revision() == 0);
        CHECK(!store.authenticate_token(r1.bearer_token).ok);
        auto rb = store.register_device("dev-other", make_wg_pubkey(23),
                                        std::nullopt, std::nullopt);
        CHECK(rb.ok);
        CHECK(store.authenticate_token(rb.bearer_token).ok);

        CHECK(!store.open(missing_db, subnet, &err, 5000, false));
        // Methods on a closed Store fail cleanly without crashing.
        CHECK(!store.current_revision().has_value());
        CHECK(!store.authenticate_token(rb.bearer_token).ok);
        CHECK(!store.authenticate_token_with_revision(rb.bearer_token).ok);
        CHECK(!store.authenticate_token_for_endpoint(rb.bearer_token).ok);
        CHECK(!store.is_token_active("dev-other", rb.token_hash).has_value());
        CHECK(!store.get_snapshot().has_value());

        CHECK(store.open(db_a, subnet, &err));
        CHECK(store.authenticate_token(r1.bearer_token).ok);
        CHECK(!store.authenticate_token(rb.bearer_token).ok);
    }

    // 3. Legacy DB without endpoint_mode column (and with both active and
    // revoked rows so migration exercises bump_revision_locked -> lazy
    // read_revision_locked before prepare_statements).
    {
        const std::string active_tok = "legacy-active-token-value";
        const std::string active_hash = gcm::sha256_hex(active_tok);
        sqlite3 *raw = nullptr;
        CHECK(sqlite3_open(leg_db.c_str(), &raw) == SQLITE_OK);
        std::string sql =
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "CREATE TABLE devices ("
            "  device_id TEXT PRIMARY KEY,"
            "  wg_p2p_pubkey TEXT NOT NULL UNIQUE,"
            "  assigned_ip TEXT NOT NULL UNIQUE,"
            "  endpoint_ip TEXT, endpoint_port INTEGER,"
            "  token_hash TEXT NOT NULL,"
            "  revoked INTEGER NOT NULL DEFAULT 0,"
            "  updated_at INTEGER NOT NULL);"
            "INSERT INTO meta VALUES ('schema_version', '1');"
            "INSERT INTO meta VALUES ('revision', '12');"
            "INSERT INTO devices VALUES ('leg-active', '" +
            make_wg_pubkey(30) + "', '198.19.243.2', '198.51.100.5', 51820, '" +
            active_hash + "', 0, 1);"
            "INSERT INTO devices VALUES ('leg-revoked', '" +
            make_wg_pubkey(31) +
            "', '198.19.243.3', NULL, NULL, 'revokedhash', 1, 1);";
        CHECK(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) ==
              SQLITE_OK);
        sqlite3_close(raw);

        gcm::Store mig;
        CHECK(mig.open(leg_db, subnet, &err));
        CHECK(mig.current_revision() == 13);

        auto auth = mig.authenticate_token_for_endpoint(active_tok);
        CHECK(auth.ok && auth.device_id == "leg-active" &&
              auth.endpoint_ip == std::optional<std::string>("198.51.100.5") &&
              auth.endpoint_port == std::optional<int>(51820) &&
              auth.endpoint_mode == "epf" &&
              auth.revision == std::optional<std::int64_t>(13));

        auto upd = mig.update_endpoint("leg-active", active_hash, std::nullopt,
                                       std::string("203.0.113.55"), 51821,
                                       gcm::EndpointMode::kDirect);
        CHECK(upd.ok && upd.changed && upd.revision == 14);

        auto snap = mig.get_snapshot(true);
        CHECK(snap.has_value() && snap->revision == 14 &&
              snap->peers.size() == 1 &&
              snap->peers[0].device_id == "leg-active");
    }

    cleanup_db(db_a);
    cleanup_db(db_b);
    cleanup_db(leg_db);
    cleanup_db(missing_db);
    ::rmdir(tmp_dir.c_str());
}

void test_authenticate_token_with_revision() {
    char tmpl[] = "/tmp/gcm_store_sse_auth_XXXXXX";
    char *dir = ::mkdtemp(tmpl);
    CHECK(dir != nullptr);
    const std::string tmp_dir(dir);
    const std::string db_path = tmp_dir + "/control.db";

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    {
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err, 50));

        auto reg = store.register_device(
            "dev-sse", make_wg_pubkey(21), std::string("203.0.113.40"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(reg.ok);
        const std::string tok = reg.bearer_token;
        const std::string tok_hash = gcm::sha256_hex(tok);

        // Valid token returns device_id, token_hash, and current revision.
        auto auth = store.authenticate_token_with_revision(tok);
        CHECK(auth.ok);
        CHECK(auth.device_id == "dev-sse");
        CHECK(auth.token_hash == tok_hash);
        CHECK(auth.revision == std::optional<std::int64_t>(reg.revision));

        // Empty and unknown tokens fail with no revision.
        auto empty_auth = store.authenticate_token_with_revision("");
        CHECK(!empty_auth.ok && !empty_auth.revision.has_value());
        auto bad_auth = store.authenticate_token_with_revision("invalid-token");
        CHECK(!bad_auth.ok && !bad_auth.revision.has_value());

        // Verify query plan uses idx_devices_token_hash.
        {
            sqlite3 *raw = nullptr;
            CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
            sqlite3_stmt *st = nullptr;
            CHECK(sqlite3_prepare_v2(
                      raw,
                      "EXPLAIN QUERY PLAN SELECT device_id, token_hash, "
                      "revoked, (SELECT CAST(value AS INTEGER) FROM meta "
                      "WHERE key = 'revision') "
                      "FROM devices WHERE token_hash = ?1;",
                      -1, &st, nullptr) == SQLITE_OK);
            std::string plan;
            while (sqlite3_step(st) == SQLITE_ROW) {
                const unsigned char *detail = sqlite3_column_text(st, 3);
                if (detail != nullptr) {
                    plan.append(reinterpret_cast<const char *>(detail));
                    plan.push_back('\n');
                }
            }
            sqlite3_finalize(st);
            sqlite3_close(raw);
            CHECK(plan.find("SEARCH devices USING INDEX "
                            "idx_devices_token_hash") != std::string::npos);
        }

        // Read-only query succeeds while another connection holds write lock.
        sqlite3 *locker = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &locker) == SQLITE_OK);
        CHECK(sqlite3_exec(locker, "BEGIN IMMEDIATE;", nullptr, nullptr,
                           nullptr) == SQLITE_OK);
        auto auth_locked = store.authenticate_token_with_revision(tok);
        CHECK(auth_locked.ok &&
              auth_locked.revision ==
                  std::optional<std::int64_t>(reg.revision));
        CHECK(sqlite3_exec(locker, "ROLLBACK;", nullptr, nullptr, nullptr) ==
              SQLITE_OK);

        // Revoked token is rejected.
        CHECK(sqlite3_exec(locker,
                           "UPDATE devices SET revoked = 1 "
                           "WHERE device_id = 'dev-sse';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        auto rev_auth = store.authenticate_token_with_revision(tok);
        CHECK(!rev_auth.ok && !rev_auth.revision.has_value());
        CHECK(sqlite3_exec(locker,
                           "UPDATE devices SET revoked = 0 "
                           "WHERE device_id = 'dev-sse';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);

        // Missing meta.revision returns ok=true with std::nullopt revision.
        CHECK(sqlite3_exec(locker, "DELETE FROM meta WHERE key = 'revision';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        auto no_rev = store.authenticate_token_with_revision(tok);
        CHECK(no_rev.ok && no_rev.device_id == "dev-sse" &&
              no_rev.token_hash == tok_hash && !no_rev.revision.has_value());
        CHECK(sqlite3_exec(locker,
                           "INSERT INTO meta (key, value) VALUES "
                           "('revision', '10');",
                           nullptr, nullptr, nullptr) == SQLITE_OK);

        sqlite3_close(locker);
    }

    cleanup_db(db_path);
    ::rmdir(tmp_dir.c_str());
}

void test_authenticate_token_db_error_vs_invalid() {
    // 1. Unopened store (null prepared statements): non-empty token -> db_error,
    //    empty token -> invalid_token (db_error == false).
    {
        gcm::Store unopened;
        auto a_nonempty = unopened.authenticate_token("some-token");
        CHECK(!a_nonempty.ok && a_nonempty.db_error);
        auto a_empty = unopened.authenticate_token("");
        CHECK(!a_empty.ok && !a_empty.db_error);

        auto ar_nonempty =
            unopened.authenticate_token_with_revision("some-token");
        CHECK(!ar_nonempty.ok && ar_nonempty.db_error);
        auto ar_empty = unopened.authenticate_token_with_revision("");
        CHECK(!ar_empty.ok && !ar_empty.db_error);

        auto ae_nonempty =
            unopened.authenticate_token_for_endpoint("some-token");
        CHECK(!ae_nonempty.ok && ae_nonempty.db_error);
        auto ae_empty = unopened.authenticate_token_for_endpoint("");
        CHECK(!ae_empty.ok && !ae_empty.db_error);
    }

    // 2. Live store under SQLite lock contention vs invalid/revoked/empty tokens.
    char dir_tmpl[] = "/tmp/gcm-store-auth-err-XXXXXX";
    char *dir_ptr = ::mkdtemp(dir_tmpl);
    CHECK(dir_ptr != nullptr);
    std::string tmp_dir(dir_ptr);
    std::string db_path = tmp_dir + "/control.db";
    cleanup_db(db_path);

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.245.0/29", &subnet, &err));

    {
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err, 20));

        auto reg = store.register_device(
            "dev-lock", make_wg_pubkey(31), std::string("203.0.113.50"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(reg.ok);
        const std::string tok = reg.bearer_token;

        // Valid token succeeds with db_error == false.
        auto ok1 = store.authenticate_token(tok);
        CHECK(ok1.ok && !ok1.db_error);
        auto ok2 = store.authenticate_token_with_revision(tok);
        CHECK(ok2.ok && !ok2.db_error);
        auto ok3 = store.authenticate_token_for_endpoint(tok);
        CHECK(ok3.ok && !ok3.db_error);

        // Unknown and empty tokens leave db_error == false.
        auto bad1 = store.authenticate_token("unknown-token");
        CHECK(!bad1.ok && !bad1.db_error);
        auto bad2 = store.authenticate_token_with_revision("unknown-token");
        CHECK(!bad2.ok && !bad2.db_error);
        auto bad3 = store.authenticate_token_for_endpoint("unknown-token");
        CHECK(!bad3.ok && !bad3.db_error);

        auto emp1 = store.authenticate_token("");
        CHECK(!emp1.ok && !emp1.db_error);
        auto emp2 = store.authenticate_token_with_revision("");
        CHECK(!emp2.ok && !emp2.db_error);
        auto emp3 = store.authenticate_token_for_endpoint("");
        CHECK(!emp3.ok && !emp3.db_error);

        // Revoked token leaves db_error == false.
        sqlite3 *locker = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &locker) == SQLITE_OK);
        CHECK(sqlite3_exec(locker,
                           "UPDATE devices SET revoked = 1 "
                           "WHERE device_id = 'dev-lock';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        auto rev1 = store.authenticate_token(tok);
        CHECK(!rev1.ok && !rev1.db_error);
        auto rev2 = store.authenticate_token_with_revision(tok);
        CHECK(!rev2.ok && !rev2.db_error);
        auto rev3 = store.authenticate_token_for_endpoint(tok);
        CHECK(!rev3.ok && !rev3.db_error);
        CHECK(sqlite3_exec(locker,
                           "UPDATE devices SET revoked = 0 "
                           "WHERE device_id = 'dev-lock';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);

        // Acquire exclusive OFD locks on SQLite WAL_READ_LOCK(0..4) bytes in
        // the -shm file to trigger lock contention on read queries.
        int shm_fd = ::open((db_path + "-shm").c_str(), O_RDWR);
        CHECK(shm_fd >= 0);
        struct flock fl{};
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 123;
        fl.l_len = 5;
        fl.l_pid = 0;
        CHECK(::fcntl(shm_fd, F_OFD_SETLK, &fl) == 0);

        auto busy1 = store.authenticate_token(tok);
        CHECK(!busy1.ok && busy1.db_error);
        auto busy2 = store.authenticate_token_with_revision(tok);
        CHECK(!busy2.ok && busy2.db_error);
        auto busy3 = store.authenticate_token_for_endpoint(tok);
        CHECK(!busy3.ok && busy3.db_error);

        // Empty token still returns db_error == false without touching SQLite.
        auto busy_emp = store.authenticate_token("");
        CHECK(!busy_emp.ok && !busy_emp.db_error);

        ::close(shm_fd);
        sqlite3_close(locker);

        // After lock release, auth succeeds again.
        auto rec1 = store.authenticate_token(tok);
        CHECK(rec1.ok && !rec1.db_error);
        auto rec2 = store.authenticate_token_with_revision(tok);
        CHECK(rec2.ok && !rec2.db_error);
        auto rec3 = store.authenticate_token_for_endpoint(tok);
        CHECK(rec3.ok && !rec3.db_error);
    }

    cleanup_db(db_path);
    ::rmdir(tmp_dir.c_str());
}

void test_db_error_sanitization_and_stderr_logging() {
    char dir_tmpl[] = "/tmp/gcm-store-dberr-XXXXXX";
    char *dir_ptr = ::mkdtemp(dir_tmpl);
    CHECK(dir_ptr != nullptr);
    std::string tmp_dir(dir_ptr);
    std::string db_path = tmp_dir + "/control.db";

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    {
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err, 20));
        auto reg = store.register_device(
            "dev-err", make_wg_pubkey(31), std::string("203.0.113.10"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(reg.ok);
        const std::string tok_hash = gcm::sha256_hex(reg.bearer_token);

        sqlite3 *locker = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &locker) == SQLITE_OK);
        CHECK(sqlite3_exec(locker, "BEGIN IMMEDIATE;", nullptr, nullptr,
                           nullptr) == SQLITE_OK);

        std::ostringstream captured_err;
        std::streambuf *orig_cerr = std::cerr.rdbuf(captured_err.rdbuf());

        auto reg_err = store.register_device("dev-err-2", make_wg_pubkey(32),
                                             std::nullopt, std::nullopt);
        auto ep_err = store.update_endpoint(
            "dev-err", tok_hash, std::nullopt, std::string("203.0.113.99"),
            51821, gcm::EndpointMode::kDirect);
        auto rem_err = store.remove_device("dev-err", tok_hash);

        std::cerr.rdbuf(orig_cerr);
        CHECK(sqlite3_exec(locker, "ROLLBACK;", nullptr, nullptr, nullptr) ==
              SQLITE_OK);
        sqlite3_close(locker);

        CHECK(!reg_err.ok && reg_err.http_status == 500 &&
              reg_err.error_code == "db_error" &&
              reg_err.error_message == "Internal database error");
        CHECK(!ep_err.ok && ep_err.http_status == 500 &&
              ep_err.error_code == "db_error" &&
              ep_err.error_message == "Internal database error");
        CHECK(!rem_err.ok && rem_err.http_status == 500 &&
              rem_err.error_code == "db_error" &&
              rem_err.error_message == "Internal database error");

        const std::string logs = captured_err.str();
        CHECK(logs.find("db_error op=register_device") != std::string::npos);
        CHECK(logs.find("db_error op=update_endpoint") != std::string::npos);
        CHECK(logs.find("db_error op=remove_device") != std::string::npos);
        CHECK(logs.find("database is locked") != std::string::npos);
    }

    cleanup_db(db_path);
    ::rmdir(tmp_dir.c_str());
}

void test_read_and_auth_db_error_stderr_logging() {
    // 1. Unopened store emits db_error logs for read and auth paths.
    {
        gcm::Store unopened;
        const std::string secret_tok = "super-secret-unopened-token";
        const std::string tok_hash = gcm::sha256_hex(secret_tok);

        std::ostringstream captured_err;
        std::streambuf *orig_cerr = std::cerr.rdbuf(captured_err.rdbuf());

        CHECK(!unopened.current_revision().has_value());
        CHECK(!unopened.get_snapshot().has_value());
        CHECK(!unopened.is_token_active("dev-x", tok_hash).has_value());
        auto auth = unopened.authenticate_token(secret_tok);
        CHECK(!auth.ok && auth.db_error);

        std::cerr.rdbuf(orig_cerr);
        const std::string logs = captured_err.str();
        CHECK(logs.find("db_error op=read_revision_locked "
                        "detail=Store not open") != std::string::npos);
        CHECK(logs.find("db_error op=get_snapshot detail=Store not open") !=
              std::string::npos);
        CHECK(logs.find("db_error op=is_token_active detail=Store not open") !=
              std::string::npos);
        CHECK(logs.find("db_error op=authenticate_token_row "
                        "detail=Store not open") != std::string::npos);
        CHECK(logs.find(secret_tok) == std::string::npos);
    }

    // 2. Live store under WAL read-lock contention and missing-table failure.
    char dir_tmpl[] = "/tmp/gcm-store-readerr-XXXXXX";
    char *dir_ptr = ::mkdtemp(dir_tmpl);
    CHECK(dir_ptr != nullptr);
    std::string tmp_dir(dir_ptr);
    std::string db_path = tmp_dir + "/control.db";
    cleanup_db(db_path);

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.246.0/29", &subnet, &err));

    {
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err, 20));
        auto reg = store.register_device(
            "dev-read-err", make_wg_pubkey(41), std::string("203.0.113.60"),
            51820, gcm::EndpointMode::kDirect);
        CHECK(reg.ok);
        const std::string tok = reg.bearer_token;
        const std::string tok_hash = gcm::sha256_hex(tok);

        int shm_fd = ::open((db_path + "-shm").c_str(), O_RDWR);
        CHECK(shm_fd >= 0);
        struct flock fl{};
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 123;
        fl.l_len = 5;
        fl.l_pid = 0;
        CHECK(::fcntl(shm_fd, F_OFD_SETLK, &fl) == 0);

        std::ostringstream lock_err;
        std::streambuf *orig_cerr = std::cerr.rdbuf(lock_err.rdbuf());

        CHECK(!store.current_revision().has_value());
        CHECK(!store.get_snapshot().has_value());
        CHECK(!store.is_token_active("dev-read-err", tok_hash).has_value());
        auto auth = store.authenticate_token(tok);
        CHECK(!auth.ok && auth.db_error);

        std::cerr.rdbuf(orig_cerr);
        ::close(shm_fd);

        const std::string lock_logs = lock_err.str();
        auto has_lock_err = [&](const char *op) {
            const std::string prefix =
                std::string("db_error op=") + op + " detail=";
            return lock_logs.find(prefix + "locking protocol") !=
                       std::string::npos ||
                   lock_logs.find(prefix + "database is locked") !=
                       std::string::npos;
        };
        CHECK(has_lock_err("read_revision_locked"));
        CHECK(has_lock_err("is_token_active"));
        CHECK(has_lock_err("authenticate_token_row"));
        CHECK(lock_logs.find(tok) == std::string::npos);

        // Drop devices table on a separate connection so read_revision_locked
        // succeeds and fetch_active_peers_locked fails inside get_snapshot.
        sqlite3 *breaker = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &breaker) == SQLITE_OK);
        CHECK(sqlite3_exec(breaker, "DROP TABLE devices;", nullptr, nullptr,
                           nullptr) == SQLITE_OK);
        sqlite3_close(breaker);

        std::ostringstream peers_err;
        orig_cerr = std::cerr.rdbuf(peers_err.rdbuf());
        CHECK(!store.get_snapshot().has_value());
        std::cerr.rdbuf(orig_cerr);

        const std::string peers_logs = peers_err.str();
        CHECK(peers_logs.find("db_error op=fetch_active_peers_locked "
                              "detail=no such table: devices") !=
              std::string::npos);
    }

    cleanup_db(db_path);
    ::rmdir(tmp_dir.c_str());
}

} // namespace

int main() {
    test_validators_and_crypto();
    test_store_ipam_and_lifecycle();
    test_endpoint_readonly_fast_path();
    test_prepared_statement_reuse_and_lifecycle();
    test_authenticate_token_with_revision();
    test_authenticate_token_db_error_vs_invalid();
    test_db_error_sanitization_and_stderr_logging();
    test_read_and_auth_db_error_stderr_logging();
    std::cout << "All test_store_asan checks passed.\n";
    return 0;
}
