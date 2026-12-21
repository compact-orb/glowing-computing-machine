#include "store.hpp"

#include <sqlite3.h>

#include <array>
#include <ctime>
#include <iostream>
#include <unordered_set>
#include <utility>

namespace gcm {

namespace {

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

constexpr const char *kInternalDbErrorMessage = "Internal database error";

template <typename ResultT>
ResultT build_db_error(std::string_view op, std::string_view detail) {
    std::cerr << "db_error op=" << op << " detail=" << detail << "\n";
    ResultT out;
    out.http_status = 500;
    out.error_code = "db_error";
    out.error_message = kInternalDbErrorMessage;
    return out;
}

} // namespace

struct Store::DeviceEndpointState {
    std::string token_hash;
    std::optional<std::string> endpoint_ip;
    std::optional<int> endpoint_port;
    std::string endpoint_mode;
    int revoked = 0;
    std::optional<std::int64_t> revision;
};

struct Store::PreparedStmtTable {
    enum class Id : std::size_t {
        kReadRevision = 0,
        kFetchActivePeers,
        kFetchActivePeersWithTokens,
        kIsTokenActive,
        kAuthenticateToken,
        kSelectDeviceEndpointState,
        kUpdateEndpoint,
        kRemoveDeviceSelect,
        kRemoveDeviceDelete,
        kRegisterSelectDevice,
        kRegisterUpdateDevice,
        kRegisterSelectPubkey,
        kRegisterSelectActiveIps,
        kRegisterInsertDevice,
        kCount,
    };

    static constexpr std::size_t kStmtCount =
        static_cast<std::size_t>(Id::kCount);

    static constexpr std::array<const char *, kStmtCount> kSql = {
        "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision';",
        "SELECT device_id, wg_p2p_pubkey, assigned_ip, endpoint_ip, "
        "endpoint_port FROM devices WHERE revoked = 0 "
        "ORDER BY assigned_ip ASC;",
        "SELECT device_id, wg_p2p_pubkey, assigned_ip, endpoint_ip, "
        "endpoint_port, token_hash FROM devices WHERE revoked = 0 "
        "ORDER BY assigned_ip ASC;",
        "SELECT token_hash, revoked FROM devices WHERE device_id = ?1;",
        "SELECT device_id, token_hash, endpoint_ip, endpoint_port, "
        "endpoint_mode, revoked, "
        "(SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision') "
        "FROM devices WHERE token_hash = ?1;",
        "SELECT token_hash, endpoint_ip, endpoint_port, endpoint_mode, "
        "revoked, "
        "(SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision') "
        "FROM devices WHERE device_id = ?1;",
        "UPDATE devices SET endpoint_ip = ?1, endpoint_port = ?2, "
        "endpoint_mode = ?3, updated_at = ?4 WHERE device_id = ?5;",
        "SELECT assigned_ip, wg_p2p_pubkey, token_hash, revoked "
        "FROM devices WHERE device_id = ?1;",
        "DELETE FROM devices WHERE device_id = ?1;",
        "SELECT wg_p2p_pubkey, assigned_ip FROM devices "
        "WHERE device_id = ?1;",
        "UPDATE devices SET token_hash = ?1, endpoint_ip = ?2, "
        "endpoint_port = ?3, endpoint_mode = ?4, updated_at = ?5 "
        "WHERE device_id = ?6;",
        "SELECT device_id FROM devices WHERE wg_p2p_pubkey = ?1;",
        "SELECT assigned_ip FROM devices WHERE revoked = 0;",
        "INSERT INTO devices (device_id, wg_p2p_pubkey, assigned_ip, "
        "endpoint_ip, endpoint_port, endpoint_mode, token_hash, revoked, "
        "updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8);",
    };

    std::array<SqliteStmt, kStmtCount> slots;

    bool prepare_one(sqlite3 *db, Id id, std::string *err_msg) {
        const auto idx = static_cast<std::size_t>(id);
        if (slots[idx].valid()) {
            return true;
        }
        return slots[idx].prepare(db, kSql[idx], SQLITE_PREPARE_PERSISTENT,
                                  err_msg);
    }

    bool prepare_all(sqlite3 *db, std::string *err_msg) {
        for (std::size_t i = 0; i < kStmtCount; ++i) {
            if (!prepare_one(db, static_cast<Id>(i), err_msg)) {
                return false;
            }
        }
        return true;
    }

    ScopedStmtUse use(Id id) const {
        return slots[static_cast<std::size_t>(id)].use();
    }
};

bool evaluate_unchanged_endpoint(
    const std::optional<std::string> &current_ip,
    const std::optional<int> &current_port,
    std::string_view current_mode,
    const std::optional<std::int64_t> &current_revision,
    const std::optional<std::string> &requested_ip,
    const std::optional<int> &requested_port,
    EndpointMode requested_mode,
    EndpointResult *out) {
    if (current_ip != requested_ip || current_port != requested_port ||
        current_mode != endpoint_mode_to_string(requested_mode)) {
        return false;
    }
    if (!current_revision.has_value()) {
        *out = build_db_error<EndpointResult>("update_endpoint",
                                              "Failed to read meta.revision");
        return true;
    }
    out->ok = true;
    out->changed = false;
    out->http_status = 200;
    out->revision = *current_revision;
    out->resolved_ip = requested_ip;
    out->resolved_port = requested_port;
    return true;
}

Store::Store() = default;

Store::~Store() {
    close(true);
}

std::string Store::db_errmsg() const {
    return db_ != nullptr ? sqlite3_errmsg(db_) : "Store not open";
}

template <typename ResultT>
ResultT Store::make_db_error(std::string_view op,
                             std::string_view detail) const {
    return build_db_error<ResultT>(op, detail);
}

template <typename ResultT>
ResultT Store::make_db_error(std::string_view op) const {
    return make_db_error<ResultT>(op, db_errmsg());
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
    if (!stmts_) {
        stmts_ = std::make_unique<PreparedStmtTable>();
    }
    return stmts_->prepare_all(db_, err_msg);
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
    if (purged > 0 && !bump_revision_locked(&new_rev, err_msg)) {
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

std::optional<std::int64_t> Store::read_revision_locked() {
    if (db_ == nullptr) {
        return std::nullopt;
    }
    if (!stmts_) {
        stmts_ = std::make_unique<PreparedStmtTable>();
    }
    if (!stmts_->prepare_one(db_, PreparedStmtTable::Id::kReadRevision,
                             nullptr)) {
        return std::nullopt;
    }
    auto st = stmts_->use(PreparedStmtTable::Id::kReadRevision);
    if (st.step() == SQLITE_ROW) {
        return st.col_int64(0);
    }
    return std::nullopt;
}

bool Store::bump_revision_locked(std::int64_t *new_rev, std::string *err_msg) {
    if (!exec_sql(
            "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) "
            "WHERE key = 'revision';",
            err_msg)) {
        return false;
    }
    auto rev = read_revision_locked();
    if (!rev.has_value()) {
        if (err_msg != nullptr) {
            *err_msg = "Failed to read meta.revision";
        }
        return false;
    }
    *new_rev = *rev;
    return true;
}

std::optional<std::vector<PeerRecord>> Store::fetch_active_peers_locked(
    std::unordered_map<std::string, std::string> *token_hashes) {
    std::vector<PeerRecord> peers;
    if (token_hashes != nullptr) {
        token_hashes->clear();
    }
    if (!stmts_) {
        return std::nullopt;
    }
    auto st = stmts_->use(
        token_hashes != nullptr
            ? PreparedStmtTable::Id::kFetchActivePeersWithTokens
            : PreparedStmtTable::Id::kFetchActivePeers);
    if (!st) {
        return std::nullopt;
    }
    int rc = SQLITE_OK;
    while ((rc = st.step()) == SQLITE_ROW) {
        PeerRecord p;
        p.device_id = st.col_text(0);
        p.wg_p2p_pubkey = st.col_text(1);
        p.assigned_ip = st.col_text(2);
        p.endpoint_ip = st.col_opt_text(3);
        p.endpoint_port = st.col_opt_int(4);
        if (token_hashes != nullptr) {
            token_hashes->emplace(p.device_id, st.col_text(5));
        }
        peers.push_back(std::move(p));
    }
    if (rc != SQLITE_DONE) {
        return std::nullopt;
    }
    return peers;
}

std::optional<std::int64_t> Store::current_revision() {
    return read_revision_locked();
}

std::optional<Snapshot> Store::get_snapshot(bool include_token_hashes) {
    ++get_snapshot_calls_;
    Snapshot snap;
    TxGuard tx(db_);
    if (!tx.begin(nullptr, true)) {
        return std::nullopt;
    }
    auto rev = read_revision_locked();
    auto peers = fetch_active_peers_locked(
        include_token_hashes ? &snap.active_token_hashes : nullptr);
    if (!rev.has_value() || !peers.has_value() || !tx.commit(nullptr)) {
        return std::nullopt;
    }
    snap.revision = *rev;
    snap.peers = std::move(*peers);
    return snap;
}

std::optional<bool> Store::is_token_active(const std::string &device_id,
                                           const std::string &token_hash) {
    ++is_token_active_calls_;
    if (!stmts_) {
        return std::nullopt;
    }
    auto st = stmts_->use(PreparedStmtTable::Id::kIsTokenActive);
    if (!st || !st.bind_text(1, device_id)) {
        return std::nullopt;
    }
    int rc = st.step();
    if (rc == SQLITE_ROW) {
        auto db_hash = st.col_text(0);
        int revoked = st.col_int(1);
        return revoked == 0 && constant_time_equal_fixed(token_hash, db_hash);
    }
    if (rc == SQLITE_DONE) {
        return false;
    }
    return std::nullopt;
}

EndpointAuthResult Store::authenticate_token_row(
    std::string_view bearer_token) {
    EndpointAuthResult res;
    if (bearer_token.empty()) {
        return res;
    }
    if (!stmts_) {
        res.db_error = true;
        return res;
    }
    std::string hash = sha256_hex(bearer_token);
    if (hash.empty()) {
        res.db_error = true;
        return res;
    }
    auto st = stmts_->use(PreparedStmtTable::Id::kAuthenticateToken);
    if (!st || !st.bind_text(1, hash)) {
        res.db_error = true;
        return res;
    }
    int rc = st.step();
    if (rc == SQLITE_DONE) {
        return res;
    }
    if (rc != SQLITE_ROW) {
        res.db_error = true;
        return res;
    }
    auto db_hash = st.col_text(1);
    int revoked = st.col_int(5);
    if (revoked != 0 || !constant_time_equal_fixed(hash, db_hash)) {
        return res;
    }
    res.ok = true;
    res.device_id = st.col_text(0);
    res.token_hash = std::move(hash);
    res.endpoint_ip = st.col_opt_text(2);
    res.endpoint_port = st.col_opt_int(3);
    res.endpoint_mode = st.col_text(4, "epf");
    res.revision = st.col_opt_int64(6);
    return res;
}

AuthResult Store::authenticate_token(std::string_view bearer_token) {
    EndpointAuthResult row = authenticate_token_row(bearer_token);
    AuthResult res;
    res.db_error = row.db_error;
    if (!row.ok) {
        return res;
    }
    res.ok = true;
    res.device_id = std::move(row.device_id);
    res.token_hash = std::move(row.token_hash);
    return res;
}

AuthResult Store::authenticate_token_with_revision(
    std::string_view bearer_token) {
    EndpointAuthResult row = authenticate_token_row(bearer_token);
    AuthResult res;
    res.db_error = row.db_error;
    if (!row.ok) {
        return res;
    }
    res.ok = true;
    res.device_id = std::move(row.device_id);
    res.token_hash = std::move(row.token_hash);
    res.revision = row.revision;
    return res;
}

EndpointAuthResult Store::authenticate_token_for_endpoint(
    std::string_view bearer_token) {
    return authenticate_token_row(bearer_token);
}

RegisterResult Store::register_device(
    const std::string &device_id,
    const std::string &wg_pubkey,
    const std::optional<std::string> &endpoint_ip,
    const std::optional<int> &endpoint_port,
    EndpointMode endpoint_mode) {
    RegisterResult out;
    if (!is_valid_device_id(device_id)) {
        out.http_status = 422;
        out.error_code = "invalid_device_id";
        out.error_message = "Invalid device_id";
        return out;
    }
    if (!is_valid_wg_pubkey(wg_pubkey)) {
        out.http_status = 422;
        out.error_code = "invalid_pubkey";
        out.error_message = "Invalid wg_p2p_pubkey";
        return out;
    }
    std::string ep_code, ep_msg;
    if (!validate_endpoint(endpoint_ip, endpoint_port, endpoint_mode, &ep_code,
                           &ep_msg)) {
        out.http_status = 422;
        out.error_code = std::move(ep_code);
        out.error_message = std::move(ep_msg);
        return out;
    }

    std::string raw_tok = random_hex_token(32);
    struct CleanseGuard {
        std::string &s;
        ~CleanseGuard() { secure_cleanse(&s); }
    } tok_guard{raw_tok};
    if (raw_tok.empty()) {
        out.error_code = "crypto_error";
        out.error_message = "Failed to generate token";
        return out;
    }
    std::string tok_hash = sha256_hex(raw_tok);
    if (tok_hash.empty()) {
        out.http_status = 500;
        out.error_code = "crypto_error";
        out.error_message = "Failed to hash token";
        return out;
    }
    std::string_view mode_sv = endpoint_mode_to_string(endpoint_mode);
    std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));

    std::string err_msg;
    TxGuard tx(db_);
    if (!tx.begin(&err_msg)) {
        return make_db_error<RegisterResult>("register_device", err_msg);
    }
    if (!stmts_) {
        return make_db_error<RegisterResult>("register_device");
    }

    auto commit_register = [&](bool is_new,
                               std::string assigned_ip) -> RegisterResult {
        std::int64_t rev = 0;
        if (!bump_revision_locked(&rev, &err_msg)) {
            return make_db_error<RegisterResult>("register_device", err_msg);
        }
        auto peers = fetch_active_peers_locked();
        if (!peers.has_value()) {
            return make_db_error<RegisterResult>("register_device");
        }
        if (!tx.commit(&err_msg)) {
            return make_db_error<RegisterResult>("register_device", err_msg);
        }
        RegisterResult res;
        res.ok = true;
        res.is_new = is_new;
        res.http_status = 200;
        res.device_id = device_id;
        res.assigned_ip = std::move(assigned_ip);
        res.token_hash = std::move(tok_hash);
        res.revision = rev;
        res.bearer_token = std::move(raw_tok);
        res.peers = std::move(*peers);
        return res;
    };

    // Check existing device_id row first.
    {
        auto st = stmts_->use(PreparedStmtTable::Id::kRegisterSelectDevice);
        if (!st || !st.bind_text(1, device_id)) {
            return make_db_error<RegisterResult>("register_device");
        }
        int step = st.step();
        if (step != SQLITE_ROW && step != SQLITE_DONE) {
            return make_db_error<RegisterResult>("register_device");
        }
        if (step == SQLITE_ROW) {
            std::string cur_pub = st.col_text(0);
            std::string cur_ip = st.col_text(1);
            if (cur_pub != wg_pubkey) {
                out.http_status = 409;
                out.error_code = "pubkey_mismatch";
                out.error_message = "device_id bound to a different pubkey";
                return out;
            }

            auto upd =
                stmts_->use(PreparedStmtTable::Id::kRegisterUpdateDevice);
            if (!upd || !upd.bind_text(1, tok_hash) ||
                !upd.bind_optional_endpoint(2, 3, endpoint_ip, endpoint_port) ||
                !upd.bind_text(4, mode_sv) || !upd.bind_int64(5, now) ||
                !upd.bind_text(6, device_id) || upd.step() != SQLITE_DONE) {
                return make_db_error<RegisterResult>("register_device");
            }
            return commit_register(false, std::move(cur_ip));
        }
    }

    // Check whether pubkey is already owned by another device_id.
    {
        auto st = stmts_->use(PreparedStmtTable::Id::kRegisterSelectPubkey);
        if (!st || !st.bind_text(1, wg_pubkey)) {
            return make_db_error<RegisterResult>("register_device");
        }
        int step = st.step();
        if (step == SQLITE_ROW) {
            out.http_status = 409;
            out.error_code = "pubkey_conflict";
            out.error_message = "wg_p2p_pubkey belongs to another device";
            return out;
        }
        if (step != SQLITE_DONE) {
            return make_db_error<RegisterResult>("register_device");
        }
    }

    // Allocate first unused host IP in subnet_.
    std::unordered_set<std::uint32_t> used_ips;
    {
        auto st = stmts_->use(PreparedStmtTable::Id::kRegisterSelectActiveIps);
        if (!st) {
            return make_db_error<RegisterResult>("register_device");
        }
        int step = SQLITE_OK;
        while ((step = st.step()) == SQLITE_ROW) {
            std::uint32_t val = 0;
            if (parse_ipv4(st.col_text(0), &val)) {
                used_ips.insert(val);
            }
        }
        if (step != SQLITE_DONE) {
            return make_db_error<RegisterResult>("register_device");
        }
    }

    std::string chosen_ip;
    for (std::uint32_t ip = subnet_.first_host; ip <= subnet_.last_host;
         ++ip) {
        if (used_ips.find(ip) == used_ips.end()) {
            chosen_ip = format_ipv4(ip);
            break;
        }
    }
    if (chosen_ip.empty()) {
        out.http_status = 409;
        out.error_code = "ip_pool_exhausted";
        out.error_message = "No free IPv4 addresses remain in subnet";
        return out;
    }

    {
        auto ins = stmts_->use(PreparedStmtTable::Id::kRegisterInsertDevice);
        if (!ins || !ins.bind_text(1, device_id) ||
            !ins.bind_text(2, wg_pubkey) || !ins.bind_text(3, chosen_ip) ||
            !ins.bind_optional_endpoint(4, 5, endpoint_ip, endpoint_port) ||
            !ins.bind_text(6, mode_sv) || !ins.bind_text(7, tok_hash) ||
            !ins.bind_int64(8, now) || ins.step() != SQLITE_DONE) {
            return make_db_error<RegisterResult>("register_device");
        }
    }

    return commit_register(true, std::move(chosen_ip));
}

bool Store::load_verified_endpoint_state(const std::string &device_id,
                                         const std::string &auth_token_hash,
                                         DeviceEndpointState *state,
                                         EndpointResult *err_out) {
    if (!stmts_) {
        *err_out = make_db_error<EndpointResult>("update_endpoint");
        return false;
    }
    auto st = stmts_->use(PreparedStmtTable::Id::kSelectDeviceEndpointState);
    if (!st || !st.bind_text(1, device_id)) {
        *err_out = make_db_error<EndpointResult>("update_endpoint");
        return false;
    }
    int step = st.step();
    if (step != SQLITE_ROW && step != SQLITE_DONE) {
        *err_out = make_db_error<EndpointResult>("update_endpoint");
        return false;
    }
    if (step != SQLITE_ROW) {
        err_out->http_status = 401;
        err_out->error_code = "invalid_token";
        err_out->error_message = "Invalid or removed bearer token";
        return false;
    }
    state->token_hash = st.col_text(0);
    state->endpoint_ip = st.col_opt_text(1);
    state->endpoint_port = st.col_opt_int(2);
    state->endpoint_mode = st.col_text(3, "epf");
    state->revoked = st.col_int(4);
    state->revision = st.col_opt_int64(5);
    if (state->revoked != 0 ||
        !constant_time_equal_fixed(auth_token_hash, state->token_hash)) {
        err_out->http_status = 401;
        err_out->error_code = "invalid_token";
        err_out->error_message = "Invalid or removed bearer token";
        return false;
    }
    return true;
}

EndpointResult Store::update_endpoint(
    const std::string &auth_device_id,
    const std::string &auth_token_hash,
    const std::optional<std::string> &req_device_id,
    const std::optional<std::string> &endpoint_ip,
    const std::optional<int> &endpoint_port,
    EndpointMode endpoint_mode) {
    EndpointResult out;
    if (req_device_id.has_value() && *req_device_id != auth_device_id) {
        out.http_status = 403;
        out.error_code = "device_mismatch";
        out.error_message = "device_id does not match bearer token";
        return out;
    }
    std::string ep_code, ep_msg;
    if (!validate_endpoint(endpoint_ip, endpoint_port, endpoint_mode, &ep_code,
                           &ep_msg)) {
        out.http_status = 422;
        out.error_code = std::move(ep_code);
        out.error_message = std::move(ep_msg);
        return out;
    }

    // Read-only autocommit pre-check: short-circuit unchanged refreshes and
    // invalid/revoked tokens without acquiring the SQLite write lock.
    {
        DeviceEndpointState pre_state;
        if (!load_verified_endpoint_state(auth_device_id, auth_token_hash,
                                          &pre_state, &out)) {
            return out;
        }
        if (evaluate_unchanged_endpoint(
                pre_state.endpoint_ip, pre_state.endpoint_port,
                pre_state.endpoint_mode, pre_state.revision, endpoint_ip,
                endpoint_port, endpoint_mode, &out)) {
            return out;
        }
    }

    std::string err_msg;
    TxGuard tx(db_);
    if (!tx.begin(&err_msg)) {
        return make_db_error<EndpointResult>("update_endpoint", err_msg);
    }

    {
        DeviceEndpointState locked_state;
        if (!load_verified_endpoint_state(auth_device_id, auth_token_hash,
                                          &locked_state, &out)) {
            return out;
        }
        if (evaluate_unchanged_endpoint(
                locked_state.endpoint_ip, locked_state.endpoint_port,
                locked_state.endpoint_mode, locked_state.revision, endpoint_ip,
                endpoint_port, endpoint_mode, &out)) {
            if (out.ok && !tx.commit(&err_msg)) {
                return make_db_error<EndpointResult>("update_endpoint",
                                                     err_msg);
            }
            return out;
        }
    }

    std::string_view mode_sv = endpoint_mode_to_string(endpoint_mode);
    std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    {
        auto upd = stmts_->use(PreparedStmtTable::Id::kUpdateEndpoint);
        if (!upd ||
            !upd.bind_optional_endpoint(1, 2, endpoint_ip, endpoint_port) ||
            !upd.bind_text(3, mode_sv) || !upd.bind_int64(4, now) ||
            !upd.bind_text(5, auth_device_id) || upd.step() != SQLITE_DONE) {
            return make_db_error<EndpointResult>("update_endpoint");
        }
    }

    std::int64_t rev = 0;
    if (!bump_revision_locked(&rev, &err_msg) || !tx.commit(&err_msg)) {
        return make_db_error<EndpointResult>("update_endpoint", err_msg);
    }

    out.ok = true;
    out.changed = true;
    out.http_status = 200;
    out.revision = rev;
    out.resolved_ip = endpoint_ip;
    out.resolved_port = endpoint_port;
    return out;
}

RemoveResult Store::remove_device(
    const std::string &device_id,
    std::optional<std::string_view> required_token_hash) {
    RemoveResult out;
    std::string err_msg;
    TxGuard tx(db_);
    if (!tx.begin(&err_msg)) {
        return make_db_error<RemoveResult>("remove_device", err_msg);
    }
    if (!stmts_) {
        return make_db_error<RemoveResult>("remove_device");
    }

    std::string assigned_ip;
    std::string pubkey;
    std::string db_tok_hash;
    int revoked = 0;
    {
        auto st = stmts_->use(PreparedStmtTable::Id::kRemoveDeviceSelect);
        if (!st || !st.bind_text(1, device_id)) {
            return make_db_error<RemoveResult>("remove_device");
        }
        int step = st.step();
        if (step != SQLITE_ROW && step != SQLITE_DONE) {
            return make_db_error<RemoveResult>("remove_device");
        }
        if (step != SQLITE_ROW) {
            out.found = false;
            if (required_token_hash.has_value()) {
                out.http_status = 401;
                out.error_code = "invalid_token";
                out.error_message = "Invalid or removed bearer token";
            } else {
                out.http_status = 404;
                out.error_code = "not_found";
                out.error_message = "Device not found: " + device_id;
            }
            return out;
        }
        assigned_ip = st.col_text(0);
        pubkey = st.col_text(1);
        db_tok_hash = st.col_text(2);
        revoked = st.col_int(3);
    }
    if (required_token_hash.has_value() &&
        (revoked != 0 ||
         !constant_time_equal_fixed(*required_token_hash, db_tok_hash))) {
        out.found = false;
        out.http_status = 401;
        out.error_code = "invalid_token";
        out.error_message = "Invalid or removed bearer token";
        return out;
    }

    {
        auto del = stmts_->use(PreparedStmtTable::Id::kRemoveDeviceDelete);
        if (!del || !del.bind_text(1, device_id) || del.step() != SQLITE_DONE) {
            return make_db_error<RemoveResult>("remove_device");
        }
    }

    std::int64_t rev = 0;
    if (!bump_revision_locked(&rev, &err_msg) || !tx.commit(&err_msg)) {
        return make_db_error<RemoveResult>("remove_device", err_msg);
    }

    out.ok = true;
    out.found = true;
    out.http_status = 200;
    out.assigned_ip = std::move(assigned_ip);
    out.pubkey_prefix = pubkey.substr(0, 8);
    out.revision = rev;
    return out;
}

bool Store::sync_policy_revision(std::string_view policy_hash,
                                 std::string *err_msg,
                                 bool clear_epf_endpoints) {
    TxGuard tx(db_);
    if (!tx.begin(err_msg)) {
        return false;
    }
    std::optional<std::string> prev_hash;
    {
        SqliteStmt stmt;
        if (!stmt.prepare(db_,
                          "SELECT value FROM meta WHERE key = 'policy_hash';",
                          0, err_msg)) {
            return false;
        }
        auto st = stmt.use();
        int step = st.step();
        if (step == SQLITE_ROW) {
            prev_hash = st.col_text(0);
        } else if (step != SQLITE_DONE) {
            if (err_msg) *err_msg = db_errmsg();
            return false;
        }
    }
    int cleared_rows = 0;
    int direct_preserved = 0;
    if (clear_epf_endpoints) {
        if (!exec_sql("UPDATE devices SET endpoint_ip = NULL, "
                      "endpoint_port = NULL WHERE revoked = 0 AND "
                      "endpoint_mode = 'epf' AND "
                      "(endpoint_ip IS NOT NULL OR endpoint_port IS NOT NULL);",
                      err_msg)) {
            return false;
        }
        cleared_rows = sqlite3_changes(db_);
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
            direct_preserved = cnt.col_int(0);
        } else if (cnt_rc != SQLITE_DONE) {
            if (err_msg) *err_msg = db_errmsg();
            return false;
        }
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
    if (policy_changed) {
        const char *sql =
            prev_hash.has_value()
                ? "UPDATE meta SET value = ?1 WHERE key = 'policy_hash';"
                : "INSERT INTO meta (key, value) VALUES ('policy_hash', ?1);";
        SqliteStmt upsert_stmt;
        if (!upsert_stmt.prepare(db_, sql, 0, err_msg)) {
            return false;
        }
        auto st = upsert_stmt.use();
        if (!st.bind_text(1, policy_hash) || st.step() != SQLITE_DONE) {
            if (err_msg) *err_msg = db_errmsg();
            return false;
        }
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
