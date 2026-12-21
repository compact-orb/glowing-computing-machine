#include "store_internal.hpp"

#include <iostream>
#include <utility>

namespace gcm {

namespace {

bool bump_revision_adhoc(sqlite3 *db, std::int64_t *new_rev,
                         std::string *err_msg) {
    char *err = nullptr;
    int rc = sqlite3_exec(
        db,
        "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) "
        "WHERE key = 'revision';",
        nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        if (err_msg != nullptr) {
            *err_msg = err ? err : sqlite3_errmsg(db);
        }
        sqlite3_free(err);
        return false;
    }
    SqliteStmt stmt;
    if (!stmt.prepare(
            db,
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision';",
            0, err_msg)) {
        return false;
    }
    auto st = stmt.use();
    int step_rc = st.step();
    if (step_rc == SQLITE_ROW) {
        *new_rev = st.col_int64(0);
        return true;
    }
    if (err_msg != nullptr) {
        *err_msg = (step_rc == SQLITE_DONE) ? "Missing meta.revision"
                                            : sqlite3_errmsg(db);
    }
    return false;
}

} // namespace

Store::Store() = default;

Store::~Store() {
    close(true);
}

std::string Store::db_errmsg() const {
    return db_ != nullptr ? sqlite3_errmsg(db_) : "Store not open";
}

void Store::finalize_statements() {
    stmts_.reset();
}

void Store::close(bool checkpoint_wal) {
    finalize_statements();
    if (db_ != nullptr) {
        if (checkpoint_wal) {
            sqlite3_wal_checkpoint_v2(db_, nullptr, SQLITE_CHECKPOINT_TRUNCATE,
                                      nullptr, nullptr);
        }
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool Store::prepare_statements(std::string *err_msg) {
    if (db_ == nullptr) {
        if (err_msg != nullptr) {
            *err_msg = "Store not open";
        }
        return false;
    }
    auto table = std::make_unique<PreparedStmtTable>();
    if (!table->prepare_all(db_, err_msg)) {
        return false;
    }
    stmts_ = std::move(table);
    return true;
}

bool Store::exec_sql(const char *sql, std::string *err_msg) {
    char *err = nullptr;
    int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        if (err_msg) {
            *err_msg = err ? err : sqlite3_errmsg(db_);
        }
        sqlite3_free(err);
        return false;
    }
    return true;
}

bool Store::check_schema_version(std::string *err_msg) {
    SqliteStmt stmt;
    if (!stmt.prepare(db_,
                      "SELECT value FROM meta WHERE key = 'schema_version';",
                      0, err_msg)) {
        return false;
    }
    auto st = stmt.use();
    if (st.step() != SQLITE_ROW) {
        if (err_msg != nullptr) {
            *err_msg = "Missing meta.schema_version";
        }
        return false;
    }
    auto ver = st.col_opt_text(0);
    if (!ver.has_value() || *ver != "1") {
        if (err_msg != nullptr) {
            *err_msg = "Unsupported DB schema_version";
        }
        return false;
    }
    return true;
}

bool Store::run_migrations(int *purged_out, std::int64_t *new_rev_out,
                           std::string *err_msg) {
    TxGuard tx(db_);
    if (!tx.begin(err_msg)) {
        return false;
    }
    bool has_endpoint_mode = false;
    {
        SqliteStmt col_stmt;
        if (!col_stmt.prepare(db_, "PRAGMA table_info(devices);", 0, err_msg)) {
            return false;
        }
        auto st = col_stmt.use();
        int prc = SQLITE_OK;
        while ((prc = st.step()) == SQLITE_ROW) {
            auto name = st.col_opt_text(1);
            if (name.has_value() && *name == "endpoint_mode") {
                has_endpoint_mode = true;
            }
        }
        if (prc != SQLITE_DONE) {
            if (err_msg != nullptr) {
                *err_msg = db_errmsg();
            }
            return false;
        }
    }
    if (!has_endpoint_mode) {
        if (!exec_sql("ALTER TABLE devices ADD COLUMN endpoint_mode TEXT "
                      "NOT NULL DEFAULT 'epf';",
                      err_msg)) {
            return false;
        }
    }
    if (!exec_sql("DELETE FROM devices WHERE revoked != 0;", err_msg)) {
        return false;
    }
    int purged = sqlite3_changes(db_);
    std::int64_t new_rev = 0;
    if (purged > 0 && !bump_revision_adhoc(db_, &new_rev, err_msg)) {
        return false;
    }
    if (!exec_sql("CREATE INDEX IF NOT EXISTS idx_devices_token_hash "
                  "ON devices(token_hash);",
                  err_msg)) {
        return false;
    }
    if (!tx.commit(err_msg)) {
        return false;
    }
    *purged_out = purged;
    *new_rev_out = new_rev;
    return true;
}

bool Store::open(const std::string &db_path, const SubnetRange &subnet,
                 std::string *err_msg, int busy_timeout_ms,
                 bool create_if_missing) {
    close(false);
    subnet_ = subnet;
    int flags = SQLITE_OPEN_READWRITE;
    if (create_if_missing) {
        flags |= SQLITE_OPEN_CREATE;
    }
    int rc = sqlite3_open_v2(db_path.c_str(), &db_, flags, nullptr);
    if (rc != SQLITE_OK) {
        if (err_msg) {
            *err_msg = db_ ? sqlite3_errmsg(db_) : "sqlite3_open_v2 failed";
        }
        close(false);
        return false;
    }
    sqlite3_busy_timeout(db_, busy_timeout_ms);

    auto fail_open = [&](std::string msg) -> bool {
        if (err_msg) {
            *err_msg = std::move(msg);
        }
        close(false);
        return false;
    };

    static constexpr const char *kInitSql = R"SQL(
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
PRAGMA journal_size_limit=1048576;
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    wg_p2p_pubkey TEXT NOT NULL UNIQUE,
    assigned_ip TEXT NOT NULL UNIQUE,
    endpoint_ip TEXT,
    endpoint_port INTEGER,
    endpoint_mode TEXT NOT NULL DEFAULT 'epf',
    token_hash TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', '1');
INSERT OR IGNORE INTO meta (key, value) VALUES ('revision', '0');
)SQL";
    std::string step_err;
    if (!exec_sql(kInitSql, &step_err) || !check_schema_version(&step_err)) {
        return fail_open(std::move(step_err));
    }

    int purged = 0;
    std::int64_t new_rev = 0;
    if (!run_migrations(&purged, &new_rev, &step_err) ||
        !prepare_statements(&step_err)) {
        return fail_open(std::move(step_err));
    }
    if (purged > 0) {
        std::cerr << "Migrated " << purged
                  << " legacy revoked device row(s) (revision=" << new_rev
                  << ")\n";
    }
    return true;
}

} // namespace gcm
