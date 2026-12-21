#include "store.hpp"
#include "store_test_helpers.hpp"
#include "test_common.hpp"

#include <fcntl.h>
#include <iostream>
#include <sqlite3.h>
#include <sstream>
#include <string>
#include <unistd.h>

namespace {

using gcm::test::TempDb;
using gcm::test::explain_query_plan;
using gcm::test::make_wg_pubkey;

void test_authenticate_token_with_revision() {
    TempDb tmp("gcm-store-sse-auth");
    const std::string &db_path = tmp.db_path;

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
        const std::string tok(reg.bearer_token.view());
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
        const std::string plan = explain_query_plan(
            db_path,
            "EXPLAIN QUERY PLAN SELECT device_id, token_hash, "
            "revoked, (SELECT CAST(value AS INTEGER) FROM meta "
            "WHERE key = 'revision') "
            "FROM devices WHERE token_hash = ?1;");
        CHECK(plan.find("SEARCH devices USING INDEX "
                        "idx_devices_token_hash") != std::string::npos);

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
}

void test_auth_prepared_statement_reuse() {
    TempDb tmp("gcm-store-auth-reuse");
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
        auto a1 = store.authenticate_token(r1.bearer_token.view());
        CHECK(a1.ok && a1.device_id == "dev-a" && a1.token_hash == h1 &&
              !a1.revision.has_value());
        CHECK(!store.authenticate_token("bogus-token").ok);
        CHECK(!store.authenticate_token("").ok);
        auto a2 = store.authenticate_token(r2.bearer_token.view());
        CHECK(a2.ok && a2.device_id == "dev-b" && a2.token_hash == h2 &&
              !a2.revision.has_value());

        auto ar1 =
            store.authenticate_token_with_revision(r1.bearer_token.view());
        CHECK(ar1.ok && ar1.device_id == "dev-a" && ar1.token_hash == h1 &&
              ar1.revision.has_value());
        CHECK(!store.authenticate_token_with_revision("bogus-token").ok);
        CHECK(!store.authenticate_token_with_revision("").ok);
        auto ar2 =
            store.authenticate_token_with_revision(r2.bearer_token.view());
        CHECK(ar2.ok && ar2.device_id == "dev-b" && ar2.token_hash == h2 &&
              ar2.revision == ar1.revision);

        auto e1 =
            store.authenticate_token_for_endpoint(r1.bearer_token.view());
        CHECK(e1.ok && e1.device_id == "dev-a" &&
              e1.endpoint_ip == std::optional<std::string>("203.0.113.10") &&
              e1.endpoint_port == std::optional<int>(51820) &&
              e1.endpoint_mode == "direct" && e1.revision.has_value());
        CHECK(!store.authenticate_token_for_endpoint("bogus-token").ok);
        auto e2 =
            store.authenticate_token_for_endpoint(r2.bearer_token.view());
        CHECK(e2.ok && e2.device_id == "dev-b" && !e2.endpoint_ip.has_value() &&
              !e2.endpoint_port.has_value() && e2.endpoint_mode == "epf" &&
              e2.revision == e1.revision);

        CHECK(store.is_token_active("dev-a", h1).value_or(false));
        CHECK(!store.is_token_active("dev-a", bad_h).value_or(true));
        CHECK(!store.is_token_active("dev-missing", h1).value_or(true));
        CHECK(store.is_token_active("dev-b", h2).value_or(false));
    }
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
    TempDb tmp("gcm-store-auth-err");
    const std::string &db_path = tmp.db_path;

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
        const std::string tok(reg.bearer_token.view());

        auto ok1 = store.authenticate_token(tok);
        CHECK(ok1.ok && !ok1.db_error);
        auto ok2 = store.authenticate_token_with_revision(tok);
        CHECK(ok2.ok && !ok2.db_error);
        auto ok3 = store.authenticate_token_for_endpoint(tok);
        CHECK(ok3.ok && !ok3.db_error);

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
    TempDb tmp("gcm-store-readerr");
    const std::string &db_path = tmp.db_path;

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
        const std::string tok(reg.bearer_token.view());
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
}

} // namespace

int main() {
    test_authenticate_token_with_revision();
    test_auth_prepared_statement_reuse();
    test_authenticate_token_db_error_vs_invalid();
    test_read_and_auth_db_error_stderr_logging();
    std::cout << "All test_store_auth_asan checks passed.\n";
    return 0;
}
