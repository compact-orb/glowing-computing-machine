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

bool Store::validate_register_inputs(
    const std::string &device_id,
    const std::string &wg_pubkey,
    const std::optional<std::string> &endpoint_ip,
    const std::optional<int> &endpoint_port,
    EndpointMode endpoint_mode,
    RegisterResult *err_out) {
    if (!is_valid_device_id(device_id)) {
        err_out->http_status = 422;
        err_out->error_code = "invalid_device_id";
        err_out->error_message = "Invalid device_id";
        return false;
    }
    if (!is_valid_wg_pubkey(wg_pubkey)) {
        err_out->http_status = 422;
        err_out->error_code = "invalid_pubkey";
        err_out->error_message = "Invalid wg_p2p_pubkey";
        return false;
    }
    std::string ep_code, ep_msg;
    if (!validate_endpoint(endpoint_ip, endpoint_port, endpoint_mode, &ep_code,
                           &ep_msg)) {
        err_out->http_status = 422;
        err_out->error_code = std::move(ep_code);
        err_out->error_message = std::move(ep_msg);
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
        auto st = stmts_->use(PreparedStmtTable::Id::kRegisterSelectDevice);
        if (!st || !st.bind_text(1, device_id)) {
            *err_out = make_db_error<RegisterResult>("register_device");
            return ExistingDeviceStatus::kError;
        }
        int step = st.step();
        if (step == SQLITE_DONE) {
            return ExistingDeviceStatus::kNotFound;
        }
        if (step != SQLITE_ROW) {
            *err_out = make_db_error<RegisterResult>("register_device");
            return ExistingDeviceStatus::kError;
        }
        cur_pub = st.col_text(0);
        cur_ip = st.col_text(1);
    }
    if (cur_pub != wg_pubkey) {
        err_out->http_status = 409;
        err_out->error_code = "pubkey_mismatch";
        err_out->error_message = "device_id bound to a different pubkey";
        return ExistingDeviceStatus::kError;
    }
    auto upd = stmts_->use(PreparedStmtTable::Id::kRegisterUpdateDevice);
    if (!upd || !upd.bind_text(1, tok_hash) ||
        !upd.bind_optional_endpoint(2, 3, endpoint_ip, endpoint_port) ||
        !upd.bind_text(4, mode_sv) || !upd.bind_int64(5, now) ||
        !upd.bind_text(6, device_id) || upd.step() != SQLITE_DONE) {
        *err_out = make_db_error<RegisterResult>("register_device");
        return ExistingDeviceStatus::kError;
    }
    *assigned_ip_out = std::move(cur_ip);
    return ExistingDeviceStatus::kRotated;
}

bool Store::check_pubkey_available_locked(const std::string &wg_pubkey,
                                          RegisterResult *err_out) {
    auto st = stmts_->use(PreparedStmtTable::Id::kRegisterSelectPubkey);
    if (!st || !st.bind_text(1, wg_pubkey)) {
        *err_out = make_db_error<RegisterResult>("register_device");
        return false;
    }
    int step = st.step();
    if (step == SQLITE_ROW) {
        err_out->http_status = 409;
        err_out->error_code = "pubkey_conflict";
        err_out->error_message = "wg_p2p_pubkey belongs to another device";
        return false;
    }
    if (step != SQLITE_DONE) {
        *err_out = make_db_error<RegisterResult>("register_device");
        return false;
    }
    return true;
}

bool Store::allocate_ip_locked(std::string *chosen_ip_out,
                               RegisterResult *err_out) {
    std::unordered_set<std::uint32_t> used_ips;
    {
        auto st = stmts_->use(PreparedStmtTable::Id::kRegisterSelectActiveIps);
        if (!st) {
            *err_out = make_db_error<RegisterResult>("register_device");
            return false;
        }
        int step = SQLITE_OK;
        while ((step = st.step()) == SQLITE_ROW) {
            std::uint32_t val = 0;
            if (parse_ipv4(st.col_text(0), &val)) {
                used_ips.insert(val);
            }
        }
        if (step != SQLITE_DONE) {
            *err_out = make_db_error<RegisterResult>("register_device");
            return false;
        }
    }
    for (std::uint32_t ip = subnet_.first_host; ip <= subnet_.last_host; ++ip) {
        if (used_ips.find(ip) == used_ips.end()) {
            *chosen_ip_out = format_ipv4(ip);
            return true;
        }
    }
    err_out->http_status = 409;
    err_out->error_code = "ip_pool_exhausted";
    err_out->error_message = "No free IPv4 addresses remain in subnet";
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
        out.error_code = "crypto_error";
        out.error_message = "Failed to generate token";
        return out;
    }
    std::string tok_hash = sha256_hex(raw_tok.view());
    if (tok_hash.empty()) {
        out.http_status = 500;
        out.error_code = "crypto_error";
        out.error_message = "Failed to hash token";
        return out;
    }
    std::string_view mode_sv = endpoint_mode_to_string(endpoint_mode);
    std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));

    TxGuard tx(db_);
    if (!begin_write_tx(&tx, "register_device", &out)) {
        return out;
    }

    auto commit_register = [&](bool is_new,
                               std::string assigned_ip) -> RegisterResult {
        auto peers = fetch_active_peers_locked();
        if (!peers.has_value()) {
            return make_db_error<RegisterResult>("register_device");
        }
        std::int64_t rev = 0;
        RegisterResult res;
        if (!commit_revision_bump(&tx, "register_device", &rev, &res)) {
            return res;
        }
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
        set_invalid_token_error(err_out);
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
        set_invalid_token_error(err_out);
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
    if (!begin_write_tx(&tx, "update_endpoint", &out)) {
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
    if (!commit_revision_bump(&tx, "update_endpoint", &rev, &out)) {
        return out;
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
    TxGuard tx(db_);
    if (!begin_write_tx(&tx, "remove_device", &out)) {
        return out;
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
                set_invalid_token_error(&out);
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
        set_invalid_token_error(&out);
        return out;
    }

    {
        auto del = stmts_->use(PreparedStmtTable::Id::kRemoveDeviceDelete);
        if (!del || !del.bind_text(1, device_id) || del.step() != SQLITE_DONE) {
            return make_db_error<RemoveResult>("remove_device");
        }
    }

    std::int64_t rev = 0;
    if (!commit_revision_bump(&tx, "remove_device", &rev, &out)) {
        return out;
    }

    out.ok = true;
    out.found = true;
    out.http_status = 200;
    out.assigned_ip = std::move(assigned_ip);
    out.pubkey_prefix = pubkey.substr(0, 8);
    out.revision = rev;
    return out;
}

} // namespace gcm
