#include "store_internal.hpp"

#include <utility>

namespace gcm {

std::optional<std::int64_t> Store::read_revision_locked() {
    if (!stmts_) {
        log_db_error("read_revision_locked", db_errmsg());
        return std::nullopt;
    }
    auto st = stmts_->use(PreparedStmtTable::Id::kReadRevision);
    if (!st) {
        log_db_error("read_revision_locked", db_errmsg());
        return std::nullopt;
    }
    int rc = st.step();
    if (rc == SQLITE_ROW) {
        return st.col_int64(0);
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
        log_db_error("fetch_active_peers_locked", db_errmsg());
        return std::nullopt;
    }
    auto st = stmts_->use(
        token_hashes != nullptr
            ? PreparedStmtTable::Id::kFetchActivePeersWithTokens
            : PreparedStmtTable::Id::kFetchActivePeers);
    if (!st) {
        log_db_error("fetch_active_peers_locked", db_errmsg());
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
        log_db_error("fetch_active_peers_locked", db_errmsg());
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
