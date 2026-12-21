#pragma once

#include <sqlite3.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace gcm {

class TxGuard {
public:
    explicit TxGuard(sqlite3 *db) : db_(db) {}
    ~TxGuard() {
        if (active_ && db_ != nullptr) {
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }
    TxGuard(const TxGuard &) = delete;
    TxGuard &operator=(const TxGuard &) = delete;

    bool begin(std::string *err_msg, bool deferred = false) {
        if (db_ == nullptr) {
            if (err_msg) {
                *err_msg = "Store not open";
            }
            return false;
        }
        const char *sql = deferred ? "BEGIN DEFERRED;" : "BEGIN IMMEDIATE;";
        char *err = nullptr;
        int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            if (err_msg) {
                *err_msg = err ? err : sqlite3_errmsg(db_);
            }
            sqlite3_free(err);
            return false;
        }
        active_ = true;
        return true;
    }

    bool commit(std::string *err_msg) {
        char *err = nullptr;
        int rc = sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            if (err_msg) {
                *err_msg = err ? err : sqlite3_errmsg(db_);
            }
            sqlite3_free(err);
            return false;
        }
        active_ = false;
        return true;
    }

private:
    sqlite3 *db_ = nullptr;
    bool active_ = false;
};

class ScopedStmtUse {
public:
    explicit ScopedStmtUse(sqlite3_stmt *stmt = nullptr) : stmt_(stmt) {}
    ~ScopedStmtUse() {
        if (stmt_ != nullptr) {
            sqlite3_reset(stmt_);
            sqlite3_clear_bindings(stmt_);
        }
    }
    ScopedStmtUse(const ScopedStmtUse &) = delete;
    ScopedStmtUse &operator=(const ScopedStmtUse &) = delete;
    ScopedStmtUse(ScopedStmtUse &&other) noexcept
        : stmt_(std::exchange(other.stmt_, nullptr)) {}
    ScopedStmtUse &operator=(ScopedStmtUse &&other) noexcept {
        if (this != &other) {
            if (stmt_ != nullptr) {
                sqlite3_reset(stmt_);
                sqlite3_clear_bindings(stmt_);
            }
            stmt_ = std::exchange(other.stmt_, nullptr);
        }
        return *this;
    }

    explicit operator bool() const { return stmt_ != nullptr; }

    [[nodiscard]] bool bind_text(int idx, std::string_view val) {
        return sqlite3_bind_text(stmt_, idx, val.data() ? val.data() : "",
                                 static_cast<int>(val.size()),
                                 SQLITE_TRANSIENT) == SQLITE_OK;
    }

    [[nodiscard]] bool bind_int(int idx, int val) {
        return sqlite3_bind_int(stmt_, idx, val) == SQLITE_OK;
    }

    [[nodiscard]] bool bind_int64(int idx, std::int64_t val) {
        return sqlite3_bind_int64(stmt_, idx, val) == SQLITE_OK;
    }

    [[nodiscard]] bool bind_null(int idx) {
        return sqlite3_bind_null(stmt_, idx) == SQLITE_OK;
    }

    [[nodiscard]] bool bind_optional_endpoint(
        int ip_col, int port_col,
        const std::optional<std::string> &endpoint_ip,
        const std::optional<int> &endpoint_port) {
        if (endpoint_ip.has_value()) {
            return bind_text(ip_col, *endpoint_ip) &&
                   bind_int(port_col, *endpoint_port);
        }
        return bind_null(ip_col) && bind_null(port_col);
    }

    int step() { return sqlite3_step(stmt_); }

    std::optional<std::string> col_opt_text(int col) const {
        if (sqlite3_column_type(stmt_, col) == SQLITE_NULL) {
            return std::nullopt;
        }
        const unsigned char *txt = sqlite3_column_text(stmt_, col);
        int len = sqlite3_column_bytes(stmt_, col);
        if (!txt) {
            return std::string();
        }
        return std::string(reinterpret_cast<const char *>(txt),
                           static_cast<std::size_t>(len));
    }

    std::string col_text(int col, std::string_view fallback = "") const {
        auto val = col_opt_text(col);
        return val.has_value() ? std::move(*val) : std::string(fallback);
    }

    int col_int(int col) const { return sqlite3_column_int(stmt_, col); }

    std::optional<int> col_opt_int(int col) const {
        if (sqlite3_column_type(stmt_, col) == SQLITE_NULL) {
            return std::nullopt;
        }
        return sqlite3_column_int(stmt_, col);
    }

    std::int64_t col_int64(int col) const {
        return sqlite3_column_int64(stmt_, col);
    }

    std::optional<std::int64_t> col_opt_int64(int col) const {
        if (sqlite3_column_type(stmt_, col) == SQLITE_NULL) {
            return std::nullopt;
        }
        return sqlite3_column_int64(stmt_, col);
    }

private:
    sqlite3_stmt *stmt_ = nullptr;
};

class SqliteStmt {
public:
    SqliteStmt() = default;
    ~SqliteStmt() { finalize(); }

    SqliteStmt(const SqliteStmt &) = delete;
    SqliteStmt &operator=(const SqliteStmt &) = delete;

    SqliteStmt(SqliteStmt &&other) noexcept
        : stmt_(std::exchange(other.stmt_, nullptr)) {}
    SqliteStmt &operator=(SqliteStmt &&other) noexcept {
        if (this != &other) {
            finalize();
            stmt_ = std::exchange(other.stmt_, nullptr);
        }
        return *this;
    }

    bool valid() const { return stmt_ != nullptr; }

    void finalize() {
        if (stmt_ != nullptr) {
            sqlite3_finalize(stmt_);
            stmt_ = nullptr;
        }
    }

    bool prepare(sqlite3 *db, const char *sql, unsigned int prep_flags,
                 std::string *err_msg) {
        finalize();
        if (db == nullptr) {
            if (err_msg != nullptr) {
                *err_msg = "Store not open";
            }
            return false;
        }
        int rc = (prep_flags != 0)
                     ? sqlite3_prepare_v3(db, sql, -1, prep_flags, &stmt_,
                                          nullptr)
                     : sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr);
        if (rc != SQLITE_OK) {
            if (err_msg != nullptr) {
                *err_msg = sqlite3_errmsg(db);
            }
            stmt_ = nullptr;
            return false;
        }
        return true;
    }

    ScopedStmtUse use() const { return ScopedStmtUse(stmt_); }

private:
    sqlite3_stmt *stmt_ = nullptr;
};

} // namespace gcm
