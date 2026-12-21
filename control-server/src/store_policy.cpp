#include "store_internal.hpp"

#include <iostream>

namespace gcm {

bool Store::read_policy_hash_locked(std::optional<std::string> *hash_out,
                                    std::string *err_msg) {
    SqliteStmt stmt;
    if (!stmt.prepare(db_, "SELECT value FROM meta WHERE key = 'policy_hash';",
                      0, err_msg)) {
        return false;
    }
    auto st = stmt.use();
    int step = st.step();
    if (step == SQLITE_ROW) {
        *hash_out = st.col_text(0);
        return true;
    }
    if (step == SQLITE_DONE) {
        hash_out->reset();
        return true;
    }
    if (err_msg) {
        *err_msg = db_errmsg();
    }
    return false;
}

bool Store::upsert_policy_hash_locked(std::string_view policy_hash, bool exists,
                                      std::string *err_msg) {
    const char *sql =
        exists ? "UPDATE meta SET value = ?1 WHERE key = 'policy_hash';"
               : "INSERT INTO meta (key, value) VALUES ('policy_hash', ?1);";
    SqliteStmt stmt;
    if (!stmt.prepare(db_, sql, 0, err_msg)) {
        return false;
    }
    auto st = stmt.use();
    if (!st.bind_text(1, policy_hash) || st.step() != SQLITE_DONE) {
        if (err_msg) {
            *err_msg = db_errmsg();
        }
        return false;
    }
    return true;
}

bool Store::clear_epf_endpoints_locked(int *cleared_out,
                                       int *direct_preserved_out,
                                       std::string *err_msg) {
    if (!exec_sql("UPDATE devices SET endpoint_ip = NULL, "
                  "endpoint_port = NULL WHERE revoked = 0 AND "
                  "endpoint_mode = 'epf' AND "
                  "(endpoint_ip IS NOT NULL OR endpoint_port IS NOT NULL);",
                  err_msg)) {
        return false;
    }
    *cleared_out = sqlite3_changes(db_);
    SqliteStmt cnt_stmt;
    if (!cnt_stmt.prepare(
            db_,
            "SELECT COUNT(*) FROM devices WHERE revoked = 0 AND "
            "endpoint_mode = 'direct' AND "
            "(endpoint_ip IS NOT NULL OR endpoint_port IS NOT NULL);",
            0, err_msg)) {
        return false;
    }
    auto cnt = cnt_stmt.use();
    int cnt_rc = cnt.step();
    if (cnt_rc == SQLITE_ROW) {
        *direct_preserved_out = cnt.col_int(0);
        return true;
    }
    if (cnt_rc == SQLITE_DONE) {
        *direct_preserved_out = 0;
        return true;
    }
    if (err_msg) {
        *err_msg = db_errmsg();
    }
    return false;
}

bool Store::sync_policy_revision(std::string_view policy_hash,
                                 std::string *err_msg,
                                 bool clear_epf_endpoints) {
    TxGuard tx(db_);
    if (!tx.begin(err_msg)) {
        return false;
    }
    std::optional<std::string> prev_hash;
    if (!read_policy_hash_locked(&prev_hash, err_msg)) {
        return false;
    }
    int cleared_rows = 0;
    int direct_preserved = 0;
    if (clear_epf_endpoints &&
        !clear_epf_endpoints_locked(&cleared_rows, &direct_preserved,
                                    err_msg)) {
        return false;
    }
    const bool policy_changed =
        !prev_hash.has_value() || *prev_hash != policy_hash;
    const bool revision_bumped =
        prev_hash.has_value() && (policy_changed || cleared_rows > 0);
    if (!policy_changed && cleared_rows == 0) {
        if (!tx.commit(err_msg)) {
            return false;
        }
        std::cerr << "Policy synced (epf_cleared=" << cleared_rows
                  << ", direct_preserved=" << direct_preserved
                  << ", revision_bumped=0)\n";
        return true;
    }
    if (policy_changed &&
        !upsert_policy_hash_locked(policy_hash, prev_hash.has_value(),
                                   err_msg)) {
        return false;
    }
    if (revision_bumped) {
        std::int64_t new_rev = 0;
        if (!bump_revision_locked(&new_rev, err_msg)) {
            return false;
        }
    }
    if (!tx.commit(err_msg)) {
        return false;
    }
    std::cerr << "Policy synced (epf_cleared=" << cleared_rows
              << ", direct_preserved=" << direct_preserved
              << ", revision_bumped=" << (revision_bumped ? 1 : 0) << ")\n";
    return true;
}

} // namespace gcm
