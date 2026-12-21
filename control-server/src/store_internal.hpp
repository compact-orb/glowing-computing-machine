#pragma once

#include "sqlite_wrappers.hpp"
#include "store.hpp"

#include <sqlite3.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>

namespace gcm {

inline constexpr const char *kInternalDbErrorMessage =
    "Internal database error";

inline void log_db_error(std::string_view op, std::string_view detail) {
    std::cerr << "db_error op=" << op << " detail=" << detail << "\n";
}

template <typename ResultT>
ResultT build_db_error(std::string_view op, std::string_view detail) {
    log_db_error(op, detail);
    ResultT out;
    out.http_status = 500;
    out.error_code = "db_error";
    out.error_message = kInternalDbErrorMessage;
    return out;
}

template <typename ResultT>
void set_invalid_token_error(ResultT *out) {
    out->http_status = 401;
    out->error_code = "invalid_token";
    out->error_message = "Invalid or removed bearer token";
}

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

    bool prepare_all(sqlite3 *db, std::string *err_msg) {
        for (std::size_t i = 0; i < kStmtCount; ++i) {
            if (!slots[i].prepare(db, kSql[i], SQLITE_PREPARE_PERSISTENT,
                                  err_msg)) {
                return false;
            }
        }
        return true;
    }

    ScopedStmtUse use(Id id) const {
        return slots[static_cast<std::size_t>(id)].use();
    }
};

template <typename ResultT>
ResultT Store::make_db_error(std::string_view op,
                             std::string_view detail) const {
    return build_db_error<ResultT>(op, detail);
}

template <typename ResultT>
ResultT Store::make_db_error(std::string_view op) const {
    return make_db_error<ResultT>(op, db_errmsg());
}

template <typename ResultT>
bool Store::begin_write_tx(TxGuard *tx, std::string_view op,
                           ResultT *err_out) const {
    std::string err_msg;
    if (!tx->begin(&err_msg)) {
        *err_out = make_db_error<ResultT>(op, err_msg);
        return false;
    }
    if (!stmts_) {
        *err_out = make_db_error<ResultT>(op);
        return false;
    }
    return true;
}

template <typename ResultT>
bool Store::commit_revision_bump(TxGuard *tx, std::string_view op,
                                 std::int64_t *rev_out, ResultT *err_out) {
    std::string err_msg;
    if (!bump_revision_locked(rev_out, &err_msg) || !tx->commit(&err_msg)) {
        *err_out = make_db_error<ResultT>(op, err_msg);
        return false;
    }
    return true;
}

} // namespace gcm
