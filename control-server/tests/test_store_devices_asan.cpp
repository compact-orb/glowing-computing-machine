#include "store.hpp"
#include "store_test_helpers.hpp"
#include "test_common.hpp"

#include <chrono>
#include <iostream>
#include <sqlite3.h>
#include <sstream>
#include <string>
#include <thread>

namespace {

using gcm::test::TempDb;
using gcm::test::explain_query_plan;
using gcm::test::make_wg_pubkey;

void test_device_registration_ipam_and_removal() {
    TempDb tmp("gcm-store-dev");
    const std::string &db_path = tmp.db_path;

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.241.0/29", &subnet, &err));

    {
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err));

        // Usable hosts in 198.19.241.0/29 are .2..6 (5 hosts; .1 reserved).
        std::string tok1;
        for (int i = 1; i <= 5; ++i) {
            auto res = store.register_device(
                "dev-" + std::to_string(i),
                make_wg_pubkey(static_cast<unsigned int>(i)),
                std::nullopt, std::nullopt);
            CHECK(res.ok);
            CHECK(res.error.kind == gcm::StoreErrorKind::kNone);
            CHECK(res.assigned_ip == "198.19.241." + std::to_string(i + 1));
            if (i == 1) {
                tok1 = std::string(res.bearer_token.view());
            }
        }

        // Pool exhaustion on 6th host.
        auto full = store.register_device("dev-6", make_wg_pubkey(6),
                                          std::nullopt, std::nullopt);
        CHECK(!full.ok);
        CHECK(full.error.kind == gcm::StoreErrorKind::kConflict);
        CHECK(full.error.code == "ip_pool_exhausted");
        CHECK(full.error.message == "No free IPv4 addresses remain in subnet");

        // Same device_id + same pubkey rotates token and keeps assigned IP.
        auto rot = store.register_device("dev-1", make_wg_pubkey(1),
                                         std::string("198.51.100.10"), 11135);
        CHECK(rot.ok);
        CHECK(rot.assigned_ip == "198.19.241.2");
        CHECK(rot.bearer_token.view() != tok1);
        CHECK(!store.authenticate_token(tok1).ok);
        auto auth1 = store.authenticate_token(rot.bearer_token.view());
        CHECK(auth1.ok && auth1.device_id == "dev-1");
        tok1 = std::string(rot.bearer_token.view());

        // Same device_id + different pubkey -> kConflict.
        auto bad_key = store.register_device("dev-1", make_wg_pubkey(99),
                                             std::nullopt, std::nullopt);
        CHECK(!bad_key.ok &&
              bad_key.error.kind == gcm::StoreErrorKind::kConflict &&
              bad_key.error.code == "pubkey_mismatch" &&
              bad_key.error.message == "device_id bound to a different pubkey");

        // Endpoint updates & validation.
        std::string hash1 = gcm::sha256_hex(tok1);
        std::string wrong_hash = gcm::sha256_hex("wrong-token");
        auto mismatch = store.update_endpoint(
            "dev-1", hash1, std::string("dev-2"), std::string("198.51.100.20"),
            443);
        CHECK(!mismatch.ok &&
              mismatch.error.kind == gcm::StoreErrorKind::kForbidden &&
              mismatch.error.code == "device_mismatch" &&
              mismatch.error.message ==
                  "device_id does not match bearer token");

        auto bad_tok = store.update_endpoint(
            "dev-1", wrong_hash, std::nullopt, std::string("198.51.100.20"),
            443);
        CHECK(!bad_tok.ok &&
              bad_tok.error.kind == gcm::StoreErrorKind::kUnauthorized &&
              bad_tok.error.code == "invalid_token" &&
              bad_tok.error.message == "Invalid or removed bearer token");

        auto unpaired = store.update_endpoint(
            "dev-1", hash1, std::nullopt, std::string("198.51.100.20"),
            std::nullopt);
        CHECK(!unpaired.ok &&
              unpaired.error.kind == gcm::StoreErrorKind::kInvalidInput &&
              unpaired.error.code == "invalid_endpoint" &&
              !unpaired.error.message.empty());

        auto bad_ip = store.update_endpoint(
            "dev-1", hash1, std::nullopt, std::string("127.0.0.1"), 443);
        CHECK(!bad_ip.ok &&
              bad_ip.error.kind == gcm::StoreErrorKind::kInvalidInput &&
              bad_ip.error.code == "invalid_endpoint" &&
              !bad_ip.error.message.empty());

        auto bad_direct_ip = store.update_endpoint(
            "dev-1", hash1, std::nullopt, std::string("10.0.0.5"), 443,
            gcm::EndpointMode::kDirect);
        CHECK(!bad_direct_ip.ok &&
              bad_direct_ip.error.kind == gcm::StoreErrorKind::kInvalidInput &&
              bad_direct_ip.error.code == "invalid_endpoint" &&
              bad_direct_ip.error.message ==
                  "Invalid direct-WAN endpoint IP or port");

        auto bad_port = store.update_endpoint(
            "dev-1", hash1, std::nullopt, std::string("198.51.100.20"), 70000);
        CHECK(!bad_port.ok &&
              bad_port.error.kind == gcm::StoreErrorKind::kInvalidInput &&
              bad_port.error.code == "invalid_endpoint" &&
              !bad_port.error.message.empty());

        auto ep_ok = store.update_endpoint(
            "dev-1", hash1, std::string("dev-1"), std::string("198.51.100.20"),
            51820);
        CHECK(ep_ok.ok && ep_ok.error.kind == gcm::StoreErrorKind::kNone &&
              ep_ok.changed);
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
              missing_rm.error.kind == gcm::StoreErrorKind::kNotFound &&
              missing_rm.error.code == "not_found" &&
              missing_rm.error.message == "Device not found: no-such-dev");

        auto wrong_rm = store.remove_device("dev-1", wrong_hash);
        CHECK(!wrong_rm.ok && !wrong_rm.found &&
              wrong_rm.error.kind == gcm::StoreErrorKind::kUnauthorized &&
              wrong_rm.error.code == "invalid_token" &&
              wrong_rm.error.message == "Invalid or removed bearer token");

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
}

void test_endpoint_readonly_fast_path() {
    TempDb tmp("gcm-store-ep");
    const std::string &db_path = tmp.db_path;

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
        const std::string tok(reg.bearer_token.view());
        const std::string tok_hash = gcm::sha256_hex(tok);
        const std::string wrong_hash = gcm::sha256_hex("wrong-token");

        // Verify authenticate_token_for_endpoint returns full row + revision.
        auto ep_auth = store.authenticate_token_for_endpoint(tok);
        CHECK(ep_auth.ok);
        CHECK(ep_auth.device_id == "dev-1");
        CHECK(ep_auth.token_hash == tok_hash);
        CHECK(ep_auth.endpoint_ip ==
              std::optional<std::string>("203.0.113.10"));
        CHECK(ep_auth.endpoint_port == std::optional<int>(51820));
        CHECK(ep_auth.endpoint_mode == "direct");
        CHECK(ep_auth.revision == std::optional<std::int64_t>(reg.revision));

        CHECK(!store.authenticate_token_for_endpoint("").ok);
        CHECK(!store.authenticate_token_for_endpoint("invalid-token").ok);

        // Verify query plan uses idx_devices_token_hash.
        const std::string plan = explain_query_plan(
            db_path,
            "EXPLAIN QUERY PLAN SELECT device_id, token_hash, "
            "endpoint_ip, endpoint_port, endpoint_mode, revoked, "
            "(SELECT CAST(value AS INTEGER) FROM meta "
            "WHERE key = 'revision') "
            "FROM devices WHERE token_hash = ?1;");
        CHECK(plan.find("SEARCH devices USING INDEX "
                        "idx_devices_token_hash") != std::string::npos);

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
              noop_while_locked.error.kind == gcm::StoreErrorKind::kNone &&
              noop_while_locked.revision == reg.revision &&
              noop_while_locked.resolved_ip ==
                  std::optional<std::string>("203.0.113.10") &&
              noop_while_locked.resolved_port == std::optional<int>(51820));

        // Invalid token also fails fast with kUnauthorized without waiting for
        // write lock.
        auto bad_tok_locked = store.update_endpoint(
            "dev-1", wrong_hash, std::nullopt, std::string("203.0.113.10"),
            51820, gcm::EndpointMode::kDirect);
        CHECK(!bad_tok_locked.ok &&
              bad_tok_locked.error.kind == gcm::StoreErrorKind::kUnauthorized &&
              bad_tok_locked.error.code == "invalid_token" &&
              bad_tok_locked.error.message ==
                  "Invalid or removed bearer token");

        // Changing endpoint must acquire the write lock and therefore fails
        // with db_error (SQLITE_BUSY) while locker holds BEGIN IMMEDIATE.
        auto change_while_locked = store.update_endpoint(
            "dev-1", tok_hash, std::nullopt, std::string("203.0.113.20"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(!change_while_locked.ok &&
              change_while_locked.error.kind ==
                  gcm::StoreErrorKind::kInternal &&
              change_while_locked.error.code == "db_error" &&
              change_while_locked.error.message ==
                  gcm::kInternalDbErrorMessage);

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
        CHECK(!rev_ep.ok &&
              rev_ep.error.kind == gcm::StoreErrorKind::kUnauthorized &&
              rev_ep.error.code == "invalid_token" &&
              rev_ep.error.message == "Invalid or removed bearer token");
        CHECK(sqlite3_exec(locker,
                           "UPDATE devices SET revoked = 0 "
                           "WHERE device_id = 'dev-1';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);

        // Missing meta.revision returns std::nullopt on auth and kInternal
        // db_error on no-op update_endpoint.
        CHECK(sqlite3_exec(locker, "DELETE FROM meta WHERE key = 'revision';",
                           nullptr, nullptr, nullptr) == SQLITE_OK);
        auto no_rev_auth = store.authenticate_token_for_endpoint(tok);
        CHECK(no_rev_auth.ok && !no_rev_auth.revision.has_value());
        auto no_rev_ep = store.update_endpoint(
            "dev-1", tok_hash, std::nullopt, std::string("203.0.113.20"), 51820,
            gcm::EndpointMode::kEpf);
        CHECK(!no_rev_ep.ok &&
              no_rev_ep.error.kind == gcm::StoreErrorKind::kInternal &&
              no_rev_ep.error.code == "db_error" &&
              no_rev_ep.error.message == gcm::kInternalDbErrorMessage);
        CHECK(sqlite3_exec(locker,
                           "INSERT INTO meta (key, value) VALUES "
                           "('revision', '10');",
                           nullptr, nullptr, nullptr) == SQLITE_OK);

        sqlite3_close(locker);
    }

    // Concurrent-writer races between read-only pre-check and BEGIN IMMEDIATE:
    // use normal busy_timeout so update_endpoint waits for writer to commit.
    {
        gcm::Store store;
        CHECK(store.open(db_path, subnet, &err, 5000));
        auto reg2 = store.register_device(
            "dev-race", make_wg_pubkey(12), std::string("203.0.113.30"), 51820,
            gcm::EndpointMode::kDirect);
        CHECK(reg2.ok);
        const std::string tok_hash = gcm::sha256_hex(reg2.bearer_token.view());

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

            CHECK(res.ok && !res.changed &&
                  res.error.kind == gcm::StoreErrorKind::kNone &&
                  res.revision == reg2.revision + 1);
        }

        // Race B: concurrent writer revokes the device before update_endpoint
        // acquires BEGIN IMMEDIATE -> kUnauthorized invalid_token.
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

            CHECK(!res.ok &&
                  res.error.kind == gcm::StoreErrorKind::kUnauthorized &&
                  res.error.code == "invalid_token" &&
                  res.error.message == "Invalid or removed bearer token");
        }
    }
}

void test_device_prepared_statement_reuse() {
    TempDb tmp("gcm-store-dev-reuse");
    const std::string &db_path = tmp.db_path;

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.243.0/29", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(db_path, subnet, &err));

    auto r1 = store.register_device("dev-a", make_wg_pubkey(21),
                                    std::string("203.0.113.10"), 51820,
                                    gcm::EndpointMode::kDirect);
    auto r2 = store.register_device("dev-b", make_wg_pubkey(22), std::nullopt,
                                    std::nullopt, gcm::EndpointMode::kEpf);
    CHECK(r1.ok && r2.ok);
    const std::string h1 = gcm::sha256_hex(r1.bearer_token.view());
    const std::string h2 = gcm::sha256_hex(r2.bearer_token.view());
    const std::string bad_h = gcm::sha256_hex("not-a-valid-token");

    for (int i = 0; i < 5; ++i) {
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
            "dev-b", bad_h, std::nullopt, std::string("198.51.100.78"), 44321,
            gcm::EndpointMode::kEpf);
        CHECK(!u_bad.ok &&
              u_bad.error.kind == gcm::StoreErrorKind::kUnauthorized &&
              u_bad.error.code == "invalid_token");
        auto u_null = store.update_endpoint(
            "dev-b", h2, std::nullopt, std::nullopt, std::nullopt,
            gcm::EndpointMode::kEpf);
        CHECK(u_null.ok && u_null.changed && !u_null.resolved_ip.has_value() &&
              !u_null.resolved_port.has_value());
        auto u_null_same = store.update_endpoint(
            "dev-b", h2, std::nullopt, std::nullopt, std::nullopt,
            gcm::EndpointMode::kEpf);
        CHECK(u_null_same.ok && !u_null_same.changed &&
              u_null_same.revision == u_null.revision);
    }

    auto rm_missing = store.remove_device("no-such-dev");
    CHECK(!rm_missing.ok && !rm_missing.found &&
          rm_missing.error.kind == gcm::StoreErrorKind::kNotFound &&
          rm_missing.error.code == "not_found");
    auto rm_bad = store.remove_device("dev-b", bad_h);
    CHECK(!rm_bad.ok && !rm_bad.found &&
          rm_bad.error.kind == gcm::StoreErrorKind::kUnauthorized &&
          rm_bad.error.code == "invalid_token");
    auto rm_ok = store.remove_device("dev-b", h2);
    CHECK(rm_ok.ok && rm_ok.found);
    CHECK(!store.is_token_active("dev-b", h2).value_or(true));
    CHECK(store.is_token_active("dev-a", h1).value_or(false));
}

void test_db_error_sanitization_and_stderr_logging() {
    TempDb tmp("gcm-store-dberr");
    const std::string &db_path = tmp.db_path;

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
        const std::string tok_hash = gcm::sha256_hex(reg.bearer_token.view());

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

        CHECK(!reg_err.ok &&
              reg_err.error.kind == gcm::StoreErrorKind::kInternal &&
              reg_err.error.code == "db_error" &&
              reg_err.error.message == gcm::kInternalDbErrorMessage);
        CHECK(!ep_err.ok &&
              ep_err.error.kind == gcm::StoreErrorKind::kInternal &&
              ep_err.error.code == "db_error" &&
              ep_err.error.message == gcm::kInternalDbErrorMessage);
        CHECK(!rem_err.ok &&
              rem_err.error.kind == gcm::StoreErrorKind::kInternal &&
              rem_err.error.code == "db_error" &&
              rem_err.error.message == gcm::kInternalDbErrorMessage);

        const std::string logs = captured_err.str();
        CHECK(logs.find("db_error op=register_device") != std::string::npos);
        CHECK(logs.find("db_error op=update_endpoint") != std::string::npos);
        CHECK(logs.find("db_error op=remove_device") != std::string::npos);
        CHECK(logs.find("database is locked") != std::string::npos);
    }
}

} // namespace

int main() {
    test_device_registration_ipam_and_removal();
    test_endpoint_readonly_fast_path();
    test_device_prepared_statement_reuse();
    test_db_error_sanitization_and_stderr_logging();
    std::cout << "All test_store_devices_asan checks passed.\n";
    return 0;
}
