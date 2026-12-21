#include "store.hpp"
#include "store_test_helpers.hpp"
#include "test_common.hpp"

#include <iostream>
#include <sqlite3.h>
#include <string>
#include <unistd.h>

namespace {

using gcm::test::TempDb;
using gcm::test::cleanup_db;
using gcm::test::explain_auth_query_plan;
using gcm::test::has_index;
using gcm::test::make_wg_pubkey;

void test_open_reopen_wal_and_policy_sync() {
    TempDb tmp("gcm-store-life");
    const std::string &tmp_dir = tmp.dir;
    const std::string &db_path = tmp.db_path;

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

        auto ep2_auth = store.register_device(
            "dev-2", make_wg_pubkey(2), std::string("198.51.100.21"), 51820,
            gcm::EndpointMode::kEpf);
        CHECK(ep2_auth.ok);
        auto ep4_auth = store.register_device(
            "dev-4", make_wg_pubkey(4), std::string("203.0.113.44"), 44123,
            gcm::EndpointMode::kDirect);
        CHECK(ep4_auth.ok);

        // Clearing EPF endpoints preserves direct endpoints.
        CHECK(store.sync_policy_revision("hash-clear-ep", &err, true));
        auto snap_cleared = store.get_snapshot();
        CHECK(snap_cleared.has_value());
        CHECK(snap_cleared->peers.size() == 2);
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

        // Alternate get_snapshot with and without token_hashes.
        auto snap_with = store.get_snapshot(true);
        auto snap_without = store.get_snapshot(false);
        CHECK(snap_with.has_value() && snap_without.has_value());
        CHECK(snap_with->peers.size() == 2 && snap_without->peers.size() == 2);
        CHECK(snap_with->active_token_hashes.size() == 2);
        CHECK(snap_without->active_token_hashes.empty());
        CHECK(store.current_revision() == snap_with->revision);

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
        CHECK(snap->peers.size() == 2);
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
}

void test_legacy_migrations_and_schema_version() {
    TempDb tmp("gcm-store-mig");
    const std::string &tmp_dir = tmp.dir;

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.241.0/29", &subnet, &err));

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

    // Legacy DB without endpoint_mode column and with both active and revoked
    // rows: migration adds endpoint_mode and bumps revision via local ad-hoc
    // statement before prepare_statements initializes PreparedStmtTable.
    {
        std::string leg_db = tmp_dir + "/legacy_no_mode.db";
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
            make_wg_pubkey(30) + "', '198.19.241.2', '198.51.100.5', 51820, '" +
            active_hash + "', 0, 1);"
            "INSERT INTO devices VALUES ('leg-revoked', '" +
            make_wg_pubkey(31) +
            "', '198.19.241.3', NULL, NULL, 'revokedhash', 1, 1);";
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
        cleanup_db(leg_db);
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
}

void test_reopen_different_dbs_and_closed_store() {
    TempDb tmp("gcm-store-reopen");
    const std::string &tmp_dir = tmp.dir;
    std::string db_a = tmp_dir + "/a.db";
    std::string db_b = tmp_dir + "/b.db";
    std::string missing_db = tmp_dir + "/does_not_exist.db";

    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.243.0/29", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(db_a, subnet, &err));
    auto r1 = store.register_device("dev-a", make_wg_pubkey(21),
                                    std::string("203.0.113.10"), 51820,
                                    gcm::EndpointMode::kDirect);
    CHECK(r1.ok);

    // Re-open the same Store instance on a different DB, after a failed open,
    // and back to the first DB.
    CHECK(store.open(db_b, subnet, &err));
    CHECK(store.current_revision() == 0);
    CHECK(!store.authenticate_token(r1.bearer_token.view()).ok);
    auto rb = store.register_device("dev-other", make_wg_pubkey(23),
                                    std::nullopt, std::nullopt);
    CHECK(rb.ok);
    CHECK(store.authenticate_token(rb.bearer_token.view()).ok);

    CHECK(!store.open(missing_db, subnet, &err, 5000, false));
    // Methods on a closed Store fail cleanly without crashing.
    CHECK(!store.current_revision().has_value());
    CHECK(!store.authenticate_token(rb.bearer_token.view()).ok);
    CHECK(!store.authenticate_token_with_revision(rb.bearer_token.view()).ok);
    CHECK(!store.authenticate_token_for_endpoint(rb.bearer_token.view()).ok);
    CHECK(!store.is_token_active("dev-other", rb.token_hash).has_value());
    CHECK(!store.get_snapshot().has_value());

    CHECK(store.open(db_a, subnet, &err));
    CHECK(store.authenticate_token(r1.bearer_token.view()).ok);
    CHECK(!store.authenticate_token(rb.bearer_token.view()).ok);
}

void test_store_get_snapshot_optional_tokens() {
    gcm::test::StoreFixture fx("gcm-store-snap-toks");
    CHECK(fx.store.get_snapshot_calls() == 0);

    for (unsigned int i = 1; i <= 3; ++i) {
        auto r = fx.store.register_device("dev-" + std::to_string(i),
                                          make_wg_pubkey(i), std::nullopt,
                                          std::nullopt);
        CHECK(r.ok);
    }

    auto with_tokens = fx.store.get_snapshot(true);
    CHECK(with_tokens.has_value());
    CHECK(fx.store.get_snapshot_calls() == 1);
    CHECK(with_tokens->peers.size() == 3);
    CHECK(with_tokens->active_token_hashes.size() == 3);

    auto without_tokens = fx.store.get_snapshot(false);
    CHECK(without_tokens.has_value());
    CHECK(fx.store.get_snapshot_calls() == 2);
    CHECK(without_tokens->revision == with_tokens->revision);
    CHECK(without_tokens->peers.size() == 3);
    CHECK(without_tokens->active_token_hashes.empty());
}

} // namespace

int main() {
    test_open_reopen_wal_and_policy_sync();
    test_legacy_migrations_and_schema_version();
    test_reopen_different_dbs_and_closed_store();
    test_store_get_snapshot_optional_tokens();
    std::cout << "All test_store_lifecycle_asan checks passed.\n";
    return 0;
}
