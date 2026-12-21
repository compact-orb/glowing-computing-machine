#include "store_internal.hpp"

#include <ctime>
#include <unordered_set>
#include <utility>

namespace gcm {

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
        out->ok = false;
        out->error = make_db_store_error("update_endpoint",
                                         "Failed to read meta.revision");
        return true;
    }
    out->ok = true;
    out->changed = false;
    out->error = {};
    out->revision = *current_revision;
    out->resolved_ip = requested_ip;
    out->resolved_port = requested_port;
    return true;
}

bool Store::validate_register_inputs(
    const std::string &device_id,
    const std::string &wg_pubkey,
    const std::optional<std::string> &endpoint_ip,
    const std::optional<int> &endpoint_port,
    EndpointMode endpoint_mode,
    RegisterResult *err_out) {
    if (!is_valid_device_id(device_id)) {
        err_out->error = {StoreErrorKind::kInvalidInput, "invalid_device_id",
                          "Invalid device_id"};
        return false;
    }
    if (!is_valid_wg_pubkey(wg_pubkey)) {
        err_out->error = {StoreErrorKind::kInvalidInput, "invalid_pubkey",
                          "Invalid wg_p2p_pubkey"};
        return false;
    }
    std::string ep_code, ep_msg;
    if (!validate_endpoint(endpoint_ip, endpoint_port, endpoint_mode, &ep_code,
                           &ep_msg)) {
        err_out->error = {StoreErrorKind::kInvalidInput, std::move(ep_code),
                          std::move(ep_msg)};
        return false;
    }
    return true;
}

Store::ExistingDeviceStatus Store::rotate_existing_device_locked(
    const std::string &device_id,
    const std::string &wg_pubkey,
    const std::string &tok_hash,
    const std::optional<std::string> &endpoint_ip,
    const std::optional<int> &endpoint_port,
    std::string_view mode_sv,
    std::int64_t now,
    std::string *assigned_ip_out,
    RegisterResult *err_out) {
    std::string cur_pub;
    std::string cur_ip;
    {
        using Sel = PreparedStmtTable::RegisterSelectDevice;
        auto st = stmts_->register_select_device.use();
        if (!st || !st.bind_text(Sel::Param::kDeviceId, device_id)) {
            err_out->error = make_db_error("register_device");
            return ExistingDeviceStatus::kError;
        }
        int step = st.step();
        if (step == SQLITE_DONE) {
            return ExistingDeviceStatus::kNotFound;
        }
        if (step != SQLITE_ROW) {
            err_out->error = make_db_error("register_device");
            return ExistingDeviceStatus::kError;
        }
        cur_pub = st.col_text(Sel::Col::kWgP2pPubkey);
        cur_ip = st.col_text(Sel::Col::kAssignedIp);
    }
    if (cur_pub != wg_pubkey) {
        err_out->error = {StoreErrorKind::kConflict, "pubkey_mismatch",
                          "device_id bound to a different pubkey"};
        return ExistingDeviceStatus::kError;
    }
    using Upd = PreparedStmtTable::RegisterUpdateDevice;
    auto upd = stmts_->register_update_device.use();
    if (!upd || !upd.bind_text(Upd::Param::kTokenHash, tok_hash) ||
        !upd.bind_optional_endpoint(Upd::Param::kEndpointIp,
                                    Upd::Param::kEndpointPort, endpoint_ip,
                                    endpoint_port) ||
        !upd.bind_text(Upd::Param::kEndpointMode, mode_sv) ||
        !upd.bind_int64(Upd::Param::kUpdatedAt, now) ||
        !upd.bind_text(Upd::Param::kDeviceId, device_id) ||
        upd.step() != SQLITE_DONE) {
        err_out->error = make_db_error("register_device");
        return ExistingDeviceStatus::kError;
    }
    *assigned_ip_out = std::move(cur_ip);
    return ExistingDeviceStatus::kRotated;
}

bool Store::check_pubkey_available_locked(const std::string &wg_pubkey,
                                          RegisterResult *err_out) {
    using Stmt = PreparedStmtTable::RegisterSelectPubkey;
    auto st = stmts_->register_select_pubkey.use();
    if (!st || !st.bind_text(Stmt::Param::kWgP2pPubkey, wg_pubkey)) {
        err_out->error = make_db_error("register_device");
        return false;
    }
    int step = st.step();
    if (step == SQLITE_ROW) {
        err_out->error = {StoreErrorKind::kConflict, "pubkey_conflict",
                          "wg_p2p_pubkey belongs to another device"};
        return false;
    }
    if (step != SQLITE_DONE) {
        err_out->error = make_db_error("register_device");
        return false;
    }
    return true;
}

bool Store::allocate_ip_locked(std::string *chosen_ip_out,
                               RegisterResult *err_out) {
    std::unordered_set<std::uint32_t> used_ips;
    {
        using Stmt = PreparedStmtTable::RegisterSelectActiveIps;
        auto st = stmts_->register_select_active_ips.use();
        if (!st) {
            err_out->error = make_db_error("register_device");
            return false;
        }
        int step = SQLITE_OK;
        while ((step = st.step()) == SQLITE_ROW) {
            std::uint32_t val = 0;
            if (parse_ipv4(st.col_text(Stmt::Col::kAssignedIp), &val)) {
                used_ips.insert(val);
            }
        }
        if (step != SQLITE_DONE) {
            err_out->error = make_db_error("register_device");
            return false;
        }
    }
    for (std::uint32_t ip = subnet_.first_host; ip <= subnet_.last_host; ++ip) {
        if (used_ips.find(ip) == used_ips.end()) {
            *chosen_ip_out = format_ipv4(ip);
            return true;
        }
    }
    err_out->error = {StoreErrorKind::kConflict, "ip_pool_exhausted",
                      "No free IPv4 addresses remain in subnet"};
    return false;
}

RegisterResult Store::register_device(
    const std::string &device_id,
    const std::string &wg_pubkey,
    const std::optional<std::string> &endpoint_ip,
    const std::optional<int> &endpoint_port,
    EndpointMode endpoint_mode) {
    RegisterResult out;
    if (!validate_register_inputs(device_id, wg_pubkey, endpoint_ip,
                                  endpoint_port, endpoint_mode, &out)) {
        return out;
    }

    SecretString raw_tok(random_hex_token(32));
    if (raw_tok.empty()) {
        out.error = {StoreErrorKind::kInternal, "crypto_error",
                     "Failed to generate token"};
        return out;
    }
    std::string tok_hash = sha256_hex(raw_tok.view());
    if (tok_hash.empty()) {
        out.error = {StoreErrorKind::kInternal, "crypto_error",
                     "Failed to hash token"};
        return out;
    }
    std::string_view mode_sv = endpoint_mode_to_string(endpoint_mode);
    std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));

    TxGuard tx(db_);
    if (!begin_write_tx(&tx, "register_device", &out.error)) {
        return out;
    }

    auto commit_register = [&](bool is_new,
                               std::string assigned_ip) -> RegisterResult {
        RegisterResult res;
        auto peers = fetch_active_peers_locked();
        if (!peers.has_value()) {
            res.error = make_db_error("register_device");
            return res;
        }
        std::int64_t rev = 0;
        if (!commit_revision_bump(&tx, "register_device", &rev, &res.error)) {
            return res;
        }
        res.ok = true;
        res.is_new = is_new;
        res.device_id = device_id;
        res.assigned_ip = std::move(assigned_ip);
        res.token_hash = std::move(tok_hash);
        res.revision = rev;
        res.bearer_token = std::move(raw_tok);
        res.peers = std::move(*peers);
        return res;
    };

    std::string existing_ip;
    auto rot_status = rotate_existing_device_locked(
        device_id, wg_pubkey, tok_hash, endpoint_ip, endpoint_port, mode_sv,
        now, &existing_ip, &out);
    if (rot_status == ExistingDeviceStatus::kError) {
        return out;
    }
    if (rot_status == ExistingDeviceStatus::kRotated) {
        return commit_register(false, std::move(existing_ip));
    }

    if (!check_pubkey_available_locked(wg_pubkey, &out)) {
        return out;
    }

    std::string chosen_ip;
    if (!allocate_ip_locked(&chosen_ip, &out)) {
        return out;
    }

    {
        using Ins = PreparedStmtTable::RegisterInsertDevice;
        auto ins = stmts_->register_insert_device.use();
        if (!ins || !ins.bind_text(Ins::Param::kDeviceId, device_id) ||
            !ins.bind_text(Ins::Param::kWgP2pPubkey, wg_pubkey) ||
            !ins.bind_text(Ins::Param::kAssignedIp, chosen_ip) ||
            !ins.bind_optional_endpoint(Ins::Param::kEndpointIp,
                                        Ins::Param::kEndpointPort, endpoint_ip,
                                        endpoint_port) ||
            !ins.bind_text(Ins::Param::kEndpointMode, mode_sv) ||
            !ins.bind_text(Ins::Param::kTokenHash, tok_hash) ||
            !ins.bind_int64(Ins::Param::kUpdatedAt, now) ||
            ins.step() != SQLITE_DONE) {
            out.error = make_db_error("register_device");
            return out;
        }
    }

    return commit_register(true, std::move(chosen_ip));
}

bool Store::load_verified_endpoint_state(const std::string &device_id,
                                         const std::string &auth_token_hash,
                                         DeviceEndpointState *state,
                                         EndpointResult *err_out) {
    if (!stmts_) {
        err_out->error = make_db_error("update_endpoint");
        return false;
    }
    using Stmt = PreparedStmtTable::SelectDeviceEndpointState;
    auto st = stmts_->select_device_endpoint_state.use();
    if (!st || !st.bind_text(Stmt::Param::kDeviceId, device_id)) {
        err_out->error = make_db_error("update_endpoint");
        return false;
    }
    int step = st.step();
    if (step != SQLITE_ROW && step != SQLITE_DONE) {
        err_out->error = make_db_error("update_endpoint");
        return false;
    }
    if (step != SQLITE_ROW) {
        err_out->error = make_invalid_token_store_error();
        return false;
    }
    state->token_hash = st.col_text(Stmt::Col::kTokenHash);
    state->endpoint_ip = st.col_opt_text(Stmt::Col::kEndpointIp);
    state->endpoint_port = st.col_opt_int(Stmt::Col::kEndpointPort);
    state->endpoint_mode = st.col_text(Stmt::Col::kEndpointMode, "epf");
    state->revoked = st.col_int(Stmt::Col::kRevoked);
    state->revision = st.col_opt_int64(Stmt::Col::kRevision);
    if (state->revoked != 0 ||
        !constant_time_equal_fixed(auth_token_hash, state->token_hash)) {
        err_out->error = make_invalid_token_store_error();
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
    if (has_device_id_mismatch(req_device_id, auth_device_id)) {
        out.error = {StoreErrorKind::kForbidden, kDeviceMismatchCode,
                     kDeviceMismatchMessage};
        return out;
    }
    std::string ep_code, ep_msg;
    if (!validate_endpoint(endpoint_ip, endpoint_port, endpoint_mode, &ep_code,
                           &ep_msg)) {
        out.error = {StoreErrorKind::kInvalidInput, std::move(ep_code),
                     std::move(ep_msg)};
        return out;
    }

    // Read-only autocommit pre-check: short-circuit unchanged refreshes and
    // invalid or removed tokens without acquiring the SQLite write lock.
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

    TxGuard tx(db_);
    if (!begin_write_tx(&tx, "update_endpoint", &out.error)) {
        return out;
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
            std::string err_msg;
            if (out.ok && !tx.commit(&err_msg)) {
                EndpointResult err_res;
                err_res.error = make_db_error("update_endpoint", err_msg);
                return err_res;
            }
            return out;
        }
    }

    std::string_view mode_sv = endpoint_mode_to_string(endpoint_mode);
    std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
    {
        using Upd = PreparedStmtTable::UpdateEndpoint;
        auto upd = stmts_->update_endpoint.use();
        if (!upd ||
            !upd.bind_optional_endpoint(Upd::Param::kEndpointIp,
                                        Upd::Param::kEndpointPort, endpoint_ip,
                                        endpoint_port) ||
            !upd.bind_text(Upd::Param::kEndpointMode, mode_sv) ||
            !upd.bind_int64(Upd::Param::kUpdatedAt, now) ||
            !upd.bind_text(Upd::Param::kDeviceId, auth_device_id) ||
            upd.step() != SQLITE_DONE) {
            out.error = make_db_error("update_endpoint");
            return out;
        }
    }

    std::int64_t rev = 0;
    if (!commit_revision_bump(&tx, "update_endpoint", &rev, &out.error)) {
        return out;
    }

    out.ok = true;
    out.changed = true;
    out.revision = rev;
    out.resolved_ip = endpoint_ip;
    out.resolved_port = endpoint_port;
    return out;
}

RemoveResult Store::remove_device(
    const std::string &device_id,
    std::optional<std::string_view> required_token_hash) {
    RemoveResult out;
    TxGuard tx(db_);
    if (!begin_write_tx(&tx, "remove_device", &out.error)) {
        return out;
    }

    std::string assigned_ip;
    std::string pubkey;
    std::string db_tok_hash;
    int revoked = 0;
    {
        using Sel = PreparedStmtTable::RemoveDeviceSelect;
        auto st = stmts_->remove_device_select.use();
        if (!st || !st.bind_text(Sel::Param::kDeviceId, device_id)) {
            out.error = make_db_error("remove_device");
            return out;
        }
        int step = st.step();
        if (step != SQLITE_ROW && step != SQLITE_DONE) {
            out.error = make_db_error("remove_device");
            return out;
        }
        if (step != SQLITE_ROW) {
            out.found = false;
            if (required_token_hash.has_value()) {
                out.error = make_invalid_token_store_error();
            } else {
                out.error = {StoreErrorKind::kNotFound, "not_found",
                             "Device not found: " + device_id};
            }
            return out;
        }
        assigned_ip = st.col_text(Sel::Col::kAssignedIp);
        pubkey = st.col_text(Sel::Col::kWgP2pPubkey);
        db_tok_hash = st.col_text(Sel::Col::kTokenHash);
        revoked = st.col_int(Sel::Col::kRevoked);
    }
    if (required_token_hash.has_value() &&
        (revoked != 0 ||
         !constant_time_equal_fixed(*required_token_hash, db_tok_hash))) {
        out.found = false;
        out.error = make_invalid_token_store_error();
        return out;
    }

    {
        using Del = PreparedStmtTable::RemoveDeviceDelete;
        auto del = stmts_->remove_device_delete.use();
        if (!del || !del.bind_text(Del::Param::kDeviceId, device_id) ||
            del.step() != SQLITE_DONE) {
            out.error = make_db_error("remove_device");
            return out;
        }
    }

    std::int64_t rev = 0;
    if (!commit_revision_bump(&tx, "remove_device", &rev, &out.error)) {
        return out;
    }

    out.ok = true;
    out.found = true;
    out.assigned_ip = std::move(assigned_ip);
    out.pubkey_prefix = pubkey.substr(0, 8);
    out.revision = rev;
    return out;
}

} // namespace gcm
