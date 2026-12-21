#include "store_internal.hpp"

#include <type_traits>
#include <utility>

namespace gcm {

std::optional<std::int64_t> Store::read_revision_locked() {
    if (!stmts_) {
        log_db_error("read_revision_locked", db_errmsg());
        return std::nullopt;
    }
    using Stmt = PreparedStmtTable::ReadRevision;
    auto st = stmts_->read_revision.use();
    if (!st) {
        log_db_error("read_revision_locked", db_errmsg());
        return std::nullopt;
    }
    int rc = st.step();
    if (rc == SQLITE_ROW) {
        return st.col_int64(Stmt::Col::kRevision);
    }
    if (rc == SQLITE_DONE) {
        log_db_error("read_revision_locked", "Missing meta.revision");
    } else {
        log_db_error("read_revision_locked", db_errmsg());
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
    if (stmts_) {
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
    using Stmt = PreparedStmtTable::ReadRevision;
    SqliteStmt stmt;
    if (!stmt.prepare(db_, Stmt::kSql, 0, err_msg)) {
        return false;
    }
    TypedStmtUse<Stmt> st(stmt.use());
    int step_rc = st.step();
    if (step_rc == SQLITE_ROW) {
        *new_rev = st.col_int64(Stmt::Col::kRevision);
        return true;
    }
    if (err_msg != nullptr) {
        *err_msg = (step_rc == SQLITE_DONE) ? "Missing meta.revision"
                                            : db_errmsg();
    }
    return false;
}

std::optional<std::vector<PeerRecord>> Store::fetch_active_peers_locked(
    std::unordered_map<std::string, std::string> *token_hashes) {
    std::vector<PeerRecord> peers;
    if (token_hashes != nullptr) {
        token_hashes->clear();
    }
    if (!stmts_) {
        log_db_error("fetch_active_peers_locked", db_errmsg());
        return std::nullopt;
    }
    auto run_query = [&](auto st) -> std::optional<std::vector<PeerRecord>> {
        using Desc = typename decltype(st)::Descriptor;
        if (!st) {
            log_db_error("fetch_active_peers_locked", db_errmsg());
            return std::nullopt;
        }
        int rc = SQLITE_OK;
        while ((rc = st.step()) == SQLITE_ROW) {
            PeerRecord p;
            p.device_id = st.col_text(Desc::Col::kDeviceId);
            p.wg_p2p_pubkey = st.col_text(Desc::Col::kWgP2pPubkey);
            p.assigned_ip = st.col_text(Desc::Col::kAssignedIp);
            p.endpoint_ip = st.col_opt_text(Desc::Col::kEndpointIp);
            p.endpoint_port = st.col_opt_int(Desc::Col::kEndpointPort);
            if constexpr (std::is_same_v<
                              Desc,
                              PreparedStmtTable::FetchActivePeersWithTokens>) {
                token_hashes->emplace(p.device_id,
                                      st.col_text(Desc::Col::kTokenHash));
            }
            peers.push_back(std::move(p));
        }
        if (rc != SQLITE_DONE) {
            log_db_error("fetch_active_peers_locked", db_errmsg());
            return std::nullopt;
        }
        return peers;
    };
    if (token_hashes != nullptr) {
        return run_query(stmts_->fetch_active_peers_with_tokens.use());
    }
    return run_query(stmts_->fetch_active_peers.use());
}

std::optional<std::int64_t> Store::current_revision() {
    return read_revision_locked();
}

std::optional<Snapshot> Store::get_snapshot(bool include_token_hashes) {
    ++get_snapshot_calls_;
    Snapshot snap;
    std::string err_msg;
    TxGuard tx(db_);
    if (!tx.begin(&err_msg, true)) {
        log_db_error("get_snapshot", err_msg);
        return std::nullopt;
    }
    auto rev = read_revision_locked();
    if (!rev.has_value()) {
        return std::nullopt;
    }
    auto peers = fetch_active_peers_locked(
        include_token_hashes ? &snap.active_token_hashes : nullptr);
    if (!peers.has_value()) {
        return std::nullopt;
    }
    if (!tx.commit(&err_msg)) {
        log_db_error("get_snapshot", err_msg);
        return std::nullopt;
    }
    snap.revision = *rev;
    snap.peers = std::move(*peers);
    return snap;
}

} // namespace gcm
