#pragma once

#include "store.hpp"
#include "test_common.hpp"

#include <sqlite3.h>
#include <string>

namespace gcm::test {

struct StoreFixture {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    gcm::Store store;

    explicit StoreFixture(const char *prefix = "gcm-test",
                          const char *cidr = "198.19.240.0/24",
                          int busy_timeout_ms = 5000,
                          bool create_if_missing = true)
        : tmp(prefix) {
        std::string err;
        CHECK(gcm::parse_rfc2544_subnet(cidr, &subnet, &err));
        CHECK(store.open(tmp.db_path, subnet, &err, busy_timeout_ms,
                         create_if_missing));
    }

    StoreFixture(const StoreFixture &) = delete;
    StoreFixture &operator=(const StoreFixture &) = delete;
    StoreFixture(StoreFixture &&) = delete;
    StoreFixture &operator=(StoreFixture &&) = delete;

    const std::string &dir() const { return tmp.dir; }
    const std::string &db_path() const { return tmp.db_path; }
};

class ScopedReadFault {
public:
    explicit ScopedReadFault(const std::string &db_path) : db_path_(db_path) {
        exec_sql("BEGIN IMMEDIATE;"
                 "ALTER TABLE devices RENAME TO devices_fault;"
                 "ALTER TABLE meta RENAME TO meta_fault;"
                 "COMMIT;");
        active_ = true;
    }

    ~ScopedReadFault() { release(); }

    ScopedReadFault(const ScopedReadFault &) = delete;
    ScopedReadFault &operator=(const ScopedReadFault &) = delete;

    void release() {
        if (!active_) {
            return;
        }
        exec_sql("BEGIN IMMEDIATE;"
                 "ALTER TABLE devices_fault RENAME TO devices;"
                 "ALTER TABLE meta_fault RENAME TO meta;"
                 "COMMIT;");
        active_ = false;
    }

private:
    void exec_sql(const char *sql) {
        sqlite3 *conn = nullptr;
        CHECK(sqlite3_open(db_path_.c_str(), &conn) == SQLITE_OK);
        CHECK(sqlite3_exec(conn, sql, nullptr, nullptr, nullptr) == SQLITE_OK);
        CHECK(sqlite3_close(conn) == SQLITE_OK);
    }

    std::string db_path_;
    bool active_ = false;
};

inline std::string explain_query_plan(const std::string &db_path,
                                      const char *sql) {
    sqlite3 *raw = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &raw) == SQLITE_OK);
    sqlite3_stmt *st = nullptr;
    CHECK(sqlite3_prepare_v2(raw, sql, -1, &st, nullptr) == SQLITE_OK);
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

inline std::string explain_auth_query_plan(const std::string &db_path) {
    return explain_query_plan(
        db_path,
        "EXPLAIN QUERY PLAN SELECT device_id, token_hash, revoked "
        "FROM devices WHERE token_hash = ?1;");
}

inline bool has_index(const std::string &db_path, const char *index_name) {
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

} // namespace gcm::test
