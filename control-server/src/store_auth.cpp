#include "store_internal.hpp"

#include <utility>

namespace gcm {

namespace {

AuthResult project_auth_result(EndpointAuthResult &&row,
                               bool include_revision) {
    AuthResult res;
    res.db_error = row.db_error;
    if (!row.ok) {
        return res;
    }
    res.ok = true;
    res.device_id = std::move(row.device_id);
    res.token_hash = std::move(row.token_hash);
    if (include_revision) {
        res.revision = row.revision;
    }
    return res;
}

} // namespace

std::optional<bool> Store::is_token_active(const std::string &device_id,
                                           const std::string &token_hash) {
    ++is_token_active_calls_;
    if (!stmts_) {
        log_db_error("is_token_active", db_errmsg());
        return std::nullopt;
    }
    using Stmt = PreparedStmtTable::IsTokenActive;
    auto st = stmts_->is_token_active.use();
    if (!st || !st.bind_text(Stmt::Param::kDeviceId, device_id)) {
        log_db_error("is_token_active", db_errmsg());
        return std::nullopt;
    }
    int rc = st.step();
    if (rc == SQLITE_ROW) {
        auto db_hash = st.col_text(Stmt::Col::kTokenHash);
        int revoked = st.col_int(Stmt::Col::kRevoked);
        return revoked == 0 && constant_time_equal_fixed(token_hash, db_hash);
    }
    if (rc == SQLITE_DONE) {
        return false;
    }
    log_db_error("is_token_active", db_errmsg());
    return std::nullopt;
}

EndpointAuthResult Store::authenticate_token_row(
    std::string_view bearer_token) {
    EndpointAuthResult res;
    if (bearer_token.empty()) {
        return res;
    }
    if (!stmts_) {
        log_db_error("authenticate_token_row", db_errmsg());
        res.db_error = true;
        return res;
    }
    std::string hash = sha256_hex(bearer_token);
    if (hash.empty()) {
        log_db_error("authenticate_token_row", "Failed to hash token");
        res.db_error = true;
        return res;
    }
    using Stmt = PreparedStmtTable::AuthenticateToken;
    auto st = stmts_->authenticate_token.use();
    if (!st || !st.bind_text(Stmt::Param::kTokenHash, hash)) {
        log_db_error("authenticate_token_row", db_errmsg());
        res.db_error = true;
        return res;
    }
    int rc = st.step();
    if (rc == SQLITE_DONE) {
        return res;
    }
    if (rc != SQLITE_ROW) {
        log_db_error("authenticate_token_row", db_errmsg());
        res.db_error = true;
        return res;
    }
    auto db_hash = st.col_text(Stmt::Col::kTokenHash);
    int revoked = st.col_int(Stmt::Col::kRevoked);
    if (revoked != 0 || !constant_time_equal_fixed(hash, db_hash)) {
        return res;
    }
    res.ok = true;
    res.device_id = st.col_text(Stmt::Col::kDeviceId);
    res.token_hash = std::move(hash);
    res.endpoint_ip = st.col_opt_text(Stmt::Col::kEndpointIp);
    res.endpoint_port = st.col_opt_int(Stmt::Col::kEndpointPort);
    res.endpoint_mode = st.col_text(Stmt::Col::kEndpointMode, "epf");
    res.revision = st.col_opt_int64(Stmt::Col::kRevision);
    return res;
}

AuthResult Store::authenticate_token(std::string_view bearer_token) {
    return project_auth_result(authenticate_token_row(bearer_token), false);
}

AuthResult Store::authenticate_token_with_revision(
    std::string_view bearer_token) {
    return project_auth_result(authenticate_token_row(bearer_token), true);
}

EndpointAuthResult Store::authenticate_token_for_endpoint(
    std::string_view bearer_token) {
    return authenticate_token_row(bearer_token);
}

} // namespace gcm
