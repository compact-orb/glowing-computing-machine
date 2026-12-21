#pragma once

#include "sqlite_wrappers.hpp"
#include "store.hpp"

#include <sqlite3.h>

#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace gcm {

inline void log_db_error(std::string_view op, std::string_view detail) {
    std::cerr << "db_error op=" << op << " detail=" << detail << "\n";
}

inline StoreError make_db_store_error(std::string_view op,
                                      std::string_view detail) {
    log_db_error(op, detail);
    return StoreError{StoreErrorKind::kInternal, "db_error",
                      kInternalDbErrorMessage};
}

inline StoreError make_invalid_token_store_error() {
    return StoreError{StoreErrorKind::kUnauthorized, "invalid_token",
                      "Invalid or removed bearer token"};
}

template <typename Desc>
class TypedStmtUse {
public:
    using Descriptor = Desc;
    using Param = typename Desc::Param;
    using Col = typename Desc::Col;

    explicit TypedStmtUse(ScopedStmtUse st) : st_(std::move(st)) {}

    explicit operator bool() const { return static_cast<bool>(st_); }

    [[nodiscard]] bool bind_text(Param idx, std::string_view val) {
        return st_.bind_text(static_cast<int>(idx), val);
    }

    [[nodiscard]] bool bind_int(Param idx, int val) {
        return st_.bind_int(static_cast<int>(idx), val);
    }

    [[nodiscard]] bool bind_int64(Param idx, std::int64_t val) {
        return st_.bind_int64(static_cast<int>(idx), val);
    }

    [[nodiscard]] bool bind_null(Param idx) {
        return st_.bind_null(static_cast<int>(idx));
    }

    [[nodiscard]] bool bind_optional_endpoint(
        Param ip_col, Param port_col,
        const std::optional<std::string> &endpoint_ip,
        const std::optional<int> &endpoint_port) {
        return st_.bind_optional_endpoint(static_cast<int>(ip_col),
                                          static_cast<int>(port_col),
                                          endpoint_ip, endpoint_port);
    }

    int step() { return st_.step(); }

    std::optional<std::string> col_opt_text(Col col) const {
        return st_.col_opt_text(static_cast<int>(col));
    }

    std::string col_text(Col col, std::string_view fallback = "") const {
        return st_.col_text(static_cast<int>(col), fallback);
    }

    int col_int(Col col) const { return st_.col_int(static_cast<int>(col)); }

    std::optional<int> col_opt_int(Col col) const {
        return st_.col_opt_int(static_cast<int>(col));
    }

    std::int64_t col_int64(Col col) const {
        return st_.col_int64(static_cast<int>(col));
    }

    std::optional<std::int64_t> col_opt_int64(Col col) const {
        return st_.col_opt_int64(static_cast<int>(col));
    }

private:
    ScopedStmtUse st_;
};

template <typename Derived>
struct PersistentStmt {
    SqliteStmt stmt;

    bool prepare(sqlite3 *db, std::string *err_msg) {
        return stmt.prepare(db, Derived::kSql, SQLITE_PREPARE_PERSISTENT,
                            err_msg);
    }

    TypedStmtUse<Derived> use() const {
        return TypedStmtUse<Derived>(stmt.use());
    }
};

struct Store::DeviceEndpointState {
    std::string token_hash;
    std::optional<std::string> endpoint_ip;
    std::optional<int> endpoint_port;
    std::string endpoint_mode;
    int revoked = 0;
    std::optional<std::int64_t> revision;
};

struct Store::PreparedStmtTable {
    struct ReadRevision : PersistentStmt<ReadRevision> {
        static constexpr const char *kSql =
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision';";
        enum class Param : int {};
        enum class Col : int {
            kRevision = 0,
        };
    };

    struct FetchActivePeers : PersistentStmt<FetchActivePeers> {
        static constexpr const char *kSql =
            "SELECT device_id, wg_p2p_pubkey, assigned_ip, endpoint_ip, "
            "endpoint_port FROM devices WHERE revoked = 0 "
            "ORDER BY assigned_ip ASC;";
        enum class Param : int {};
        enum class Col : int {
            kDeviceId = 0,
            kWgP2pPubkey = 1,
            kAssignedIp = 2,
            kEndpointIp = 3,
            kEndpointPort = 4,
        };
    };

    struct FetchActivePeersWithTokens
        : PersistentStmt<FetchActivePeersWithTokens> {
        static constexpr const char *kSql =
            "SELECT device_id, wg_p2p_pubkey, assigned_ip, endpoint_ip, "
            "endpoint_port, token_hash FROM devices WHERE revoked = 0 "
            "ORDER BY assigned_ip ASC;";
        enum class Param : int {};
        enum class Col : int {
            kDeviceId = 0,
            kWgP2pPubkey = 1,
            kAssignedIp = 2,
            kEndpointIp = 3,
            kEndpointPort = 4,
            kTokenHash = 5,
        };
    };

    struct IsTokenActive : PersistentStmt<IsTokenActive> {
        static constexpr const char *kSql =
            "SELECT token_hash, revoked FROM devices WHERE device_id = ?1;";
        enum class Param : int {
            kDeviceId = 1,
        };
        enum class Col : int {
            kTokenHash = 0,
            kRevoked = 1,
        };
    };

    struct AuthenticateToken : PersistentStmt<AuthenticateToken> {
        static constexpr const char *kSql =
            "SELECT device_id, token_hash, endpoint_ip, endpoint_port, "
            "endpoint_mode, revoked, "
            "(SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision') "
            "FROM devices WHERE token_hash = ?1;";
        enum class Param : int {
            kTokenHash = 1,
        };
        enum class Col : int {
            kDeviceId = 0,
            kTokenHash = 1,
            kEndpointIp = 2,
            kEndpointPort = 3,
            kEndpointMode = 4,
            kRevoked = 5,
            kRevision = 6,
        };
    };

    struct SelectDeviceEndpointState
        : PersistentStmt<SelectDeviceEndpointState> {
        static constexpr const char *kSql =
            "SELECT token_hash, endpoint_ip, endpoint_port, endpoint_mode, "
            "revoked, "
            "(SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision') "
            "FROM devices WHERE device_id = ?1;";
        enum class Param : int {
            kDeviceId = 1,
        };
        enum class Col : int {
            kTokenHash = 0,
            kEndpointIp = 1,
            kEndpointPort = 2,
            kEndpointMode = 3,
            kRevoked = 4,
            kRevision = 5,
        };
    };

    struct UpdateEndpoint : PersistentStmt<UpdateEndpoint> {
        static constexpr const char *kSql =
            "UPDATE devices SET endpoint_ip = ?1, endpoint_port = ?2, "
            "endpoint_mode = ?3, updated_at = ?4 WHERE device_id = ?5;";
        enum class Param : int {
            kEndpointIp = 1,
            kEndpointPort = 2,
            kEndpointMode = 3,
            kUpdatedAt = 4,
            kDeviceId = 5,
        };
        enum class Col : int {};
    };

    struct RemoveDeviceSelect : PersistentStmt<RemoveDeviceSelect> {
        static constexpr const char *kSql =
            "SELECT assigned_ip, wg_p2p_pubkey, token_hash, revoked "
            "FROM devices WHERE device_id = ?1;";
        enum class Param : int {
            kDeviceId = 1,
        };
        enum class Col : int {
            kAssignedIp = 0,
            kWgP2pPubkey = 1,
            kTokenHash = 2,
            kRevoked = 3,
        };
    };

    struct RemoveDeviceDelete : PersistentStmt<RemoveDeviceDelete> {
        static constexpr const char *kSql =
            "DELETE FROM devices WHERE device_id = ?1;";
        enum class Param : int {
            kDeviceId = 1,
        };
        enum class Col : int {};
    };

    struct RegisterSelectDevice : PersistentStmt<RegisterSelectDevice> {
        static constexpr const char *kSql =
            "SELECT wg_p2p_pubkey, assigned_ip FROM devices "
            "WHERE device_id = ?1;";
        enum class Param : int {
            kDeviceId = 1,
        };
        enum class Col : int {
            kWgP2pPubkey = 0,
            kAssignedIp = 1,
        };
    };

    struct RegisterUpdateDevice : PersistentStmt<RegisterUpdateDevice> {
        static constexpr const char *kSql =
            "UPDATE devices SET token_hash = ?1, endpoint_ip = ?2, "
            "endpoint_port = ?3, endpoint_mode = ?4, updated_at = ?5 "
            "WHERE device_id = ?6;";
        enum class Param : int {
            kTokenHash = 1,
            kEndpointIp = 2,
            kEndpointPort = 3,
            kEndpointMode = 4,
            kUpdatedAt = 5,
            kDeviceId = 6,
        };
        enum class Col : int {};
    };

    struct RegisterSelectPubkey : PersistentStmt<RegisterSelectPubkey> {
        static constexpr const char *kSql =
            "SELECT device_id FROM devices WHERE wg_p2p_pubkey = ?1;";
        enum class Param : int {
            kWgP2pPubkey = 1,
        };
        enum class Col : int {
            kDeviceId = 0,
        };
    };

    struct RegisterSelectActiveIps : PersistentStmt<RegisterSelectActiveIps> {
        static constexpr const char *kSql =
            "SELECT assigned_ip FROM devices WHERE revoked = 0;";
        enum class Param : int {};
        enum class Col : int {
            kAssignedIp = 0,
        };
    };

    struct RegisterInsertDevice : PersistentStmt<RegisterInsertDevice> {
        static constexpr const char *kSql =
            "INSERT INTO devices (device_id, wg_p2p_pubkey, assigned_ip, "
            "endpoint_ip, endpoint_port, endpoint_mode, token_hash, revoked, "
            "updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8);";
        enum class Param : int {
            kDeviceId = 1,
            kWgP2pPubkey = 2,
            kAssignedIp = 3,
            kEndpointIp = 4,
            kEndpointPort = 5,
            kEndpointMode = 6,
            kTokenHash = 7,
            kUpdatedAt = 8,
        };
        enum class Col : int {};
    };

    ReadRevision read_revision;
    FetchActivePeers fetch_active_peers;
    FetchActivePeersWithTokens fetch_active_peers_with_tokens;
    IsTokenActive is_token_active;
    AuthenticateToken authenticate_token;
    SelectDeviceEndpointState select_device_endpoint_state;
    UpdateEndpoint update_endpoint;
    RemoveDeviceSelect remove_device_select;
    RemoveDeviceDelete remove_device_delete;
    RegisterSelectDevice register_select_device;
    RegisterUpdateDevice register_update_device;
    RegisterSelectPubkey register_select_pubkey;
    RegisterSelectActiveIps register_select_active_ips;
    RegisterInsertDevice register_insert_device;

    bool prepare_all(sqlite3 *db, std::string *err_msg) {
        return read_revision.prepare(db, err_msg) &&
               fetch_active_peers.prepare(db, err_msg) &&
               fetch_active_peers_with_tokens.prepare(db, err_msg) &&
               is_token_active.prepare(db, err_msg) &&
               authenticate_token.prepare(db, err_msg) &&
               select_device_endpoint_state.prepare(db, err_msg) &&
               update_endpoint.prepare(db, err_msg) &&
               remove_device_select.prepare(db, err_msg) &&
               remove_device_delete.prepare(db, err_msg) &&
               register_select_device.prepare(db, err_msg) &&
               register_update_device.prepare(db, err_msg) &&
               register_select_pubkey.prepare(db, err_msg) &&
               register_select_active_ips.prepare(db, err_msg) &&
               register_insert_device.prepare(db, err_msg);
    }
};

} // namespace gcm
