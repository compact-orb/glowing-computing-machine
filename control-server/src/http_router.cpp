#include "http_router.hpp"

#include <iostream>
#include <optional>
#include <utility>

#include "crypto.hpp"
#include "http_parsing.hpp"
#include "json_codec.hpp"

namespace gcm {
namespace {

std::optional<HttpError> check_pre_device_or_mismatch(
    std::optional<HttpError> &pre_device_err,
    const std::optional<std::string> &req_device_id,
    std::string_view auth_device_id) {
    if (pre_device_err.has_value()) {
        return std::move(pre_device_err);
    }
    if (has_device_id_mismatch(req_device_id, auth_device_id)) {
        return HttpError{http::status::forbidden, kDeviceMismatchCode,
                         kDeviceMismatchMessage};
    }
    return std::nullopt;
}

std::string_view trim_ows(std::string_view sv) {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
        sv.remove_suffix(1);
    }
    return sv;
}

bool etag_matches_revision(std::string_view if_none_match, std::int64_t rev) {
    if (if_none_match.empty() || rev < 0) {
        return false;
    }
    if (trim_ows(if_none_match) == "*") {
        return true;
    }
    const std::string target = std::to_string(rev);
    std::size_t pos = 0;
    while (pos <= if_none_match.size()) {
        const std::size_t comma = if_none_match.find(',', pos);
        const std::size_t len = (comma == std::string_view::npos)
                                    ? (if_none_match.size() - pos)
                                    : (comma - pos);
        std::string_view token = trim_ows(if_none_match.substr(pos, len));
        if (token.size() >= 2 && token[0] == 'W' && token[1] == '/') {
            token.remove_prefix(2);
        }
        if (token.size() >= 2 && token.front() == '"' && token.back() == '"') {
            token.remove_prefix(1);
            token.remove_suffix(1);
            if (token == target) {
                return true;
            }
        }
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1;
    }
    return false;
}

} // namespace

std::shared_ptr<HttpRouter> HttpRouter::create(asio::any_io_executor db_exec,
                                               Store &store, SseHub &hub,
                                               const ServerConfig &cfg,
                                               KeyedRateLimiter &limiter) {
    return std::make_shared<HttpRouter>(PassKey{}, std::move(db_exec), store,
                                        hub, cfg, limiter);
}

HttpRouter::HttpRouter(PassKey, asio::any_io_executor db_exec, Store &store,
                       SseHub &hub, const ServerConfig &cfg,
                       KeyedRateLimiter &limiter)
    : db_exec_(db_exec),
      store_(store),
      hub_(hub),
      cfg_(cfg),
      limiter_(limiter),
      sse_upgrader_(
          SseUpgrader::create(std::move(db_exec), store, hub, cfg, limiter)) {}

void HttpRouter::handle_request(const http::request<http::string_body> &req,
                                const std::string &req_id,
                                asio::any_io_executor io_exec,
                                CancelCheck is_cancelled,
                                HttpResponseSink respond,
                                SseHandoffCallback sse_handoff) const {
    const bool keep_alive = req.keep_alive();

    if (!limiter_.consume_ip(extract_rate_limit_ip(req))) {
        emit_http_error(respond, http::status::too_many_requests,
                        "rate_limited", "Too many requests", req_id,
                        keep_alive);
        return;
    }

    const std::string_view path = strip_query(to_sv(req.target()));
    if (path == "/v1/register") {
        handle_register(req, req_id, keep_alive, std::move(io_exec),
                        std::move(is_cancelled), std::move(respond));
    } else if (path == "/v1/endpoint") {
        handle_endpoint(req, req_id, keep_alive, std::move(io_exec),
                        std::move(is_cancelled), std::move(respond));
    } else if (path == "/v1/events") {
        if (!require_method(req, http::verb::get, req_id, keep_alive,
                            respond)) {
            return;
        }
        sse_upgrader_->handle_events(
            req, req_id, keep_alive, std::move(io_exec),
            std::move(is_cancelled), std::move(respond),
            std::move(sse_handoff));
    } else if (path == "/v1/snapshot") {
        handle_snapshot(req, req_id, keep_alive, std::move(io_exec),
                        std::move(is_cancelled), std::move(respond));
    } else if (path == "/v1/unregister") {
        handle_unregister(req, req_id, keep_alive, std::move(io_exec),
                          std::move(is_cancelled), std::move(respond));
    } else {
        emit_http_error(respond, http::status::not_found, "not_found",
                        "Unknown endpoint", req_id, keep_alive);
    }
}

bool HttpRouter::require_method(const http::request<http::string_body> &req,
                                http::verb expected, const std::string &req_id,
                                bool keep_alive,
                                const HttpResponseSink &respond) const {
    if (req.method() != expected) {
        emit_http_error(respond, http::status::method_not_allowed,
                        "method_not_allowed", "Method not allowed", req_id,
                        keep_alive);
        return false;
    }
    return true;
}

bool HttpRouter::parse_json_object(std::string_view body, nlohmann::json *out,
                                   const std::string &req_id, bool keep_alive,
                                   const HttpResponseSink &respond) const {
    auto parsed = parse_json_bounded(body);
    if (!parsed.has_value()) {
        emit_http_error(respond, http::status::bad_request, "bad_request",
                        "Body must be a bounded JSON object", req_id,
                        keep_alive);
        return false;
    }
    *out = std::move(*parsed);
    return true;
}

void HttpRouter::handle_register(const http::request<http::string_body> &req,
                                 const std::string &req_id, bool keep_alive,
                                 asio::any_io_executor io_exec,
                                 CancelCheck is_cancelled,
                                 HttpResponseSink respond) const {
    if (!require_method(req, http::verb::post, req_id, keep_alive, respond)) {
        return;
    }
    auto tok = extract_bearer_token(req);
    const bool boot_ok =
        tok.has_value() && cfg_.verify_bootstrap_secret(*tok);
    if (!boot_ok) {
        emit_http_error(respond, http::status::forbidden, "forbidden",
                        "Invalid bootstrap secret", req_id, keep_alive);
        return;
    }
    nlohmann::json j;
    if (!parse_json_object(req.body(), &j, req_id, keep_alive, respond)) {
        return;
    }
    if (!j.contains("device_id") || !j["device_id"].is_string() ||
        !j.contains("wg_p2p_pubkey") || !j["wg_p2p_pubkey"].is_string()) {
        emit_http_error(respond, http::status::bad_request, "bad_request",
                        "device_id and wg_p2p_pubkey strings are required",
                        req_id, keep_alive);
        return;
    }

    ParsedEndpointPayload ep;
    if (auto ep_err = parse_endpoint_payload(j, req, false, &ep);
        ep_err.has_value()) {
        emit_http_error(respond, *ep_err, req_id, keep_alive);
        return;
    }

    std::string device_id = j["device_id"].get<std::string>();
    std::string wg_pubkey = j["wg_p2p_pubkey"].get<std::string>();
    const EndpointMode ep_mode = ep.mode;

    dispatch_db_work(
        db_exec_, std::move(io_exec), hub_, /*check_hub_stopped=*/false,
        std::move(is_cancelled),
        [weak_self = weak_from_this(), device_id = std::move(device_id),
         wg_pubkey = std::move(wg_pubkey), ep_ip = std::move(ep.ip),
         ep_port = ep.port, ep_mode]() mutable -> RegisterResult {
            auto self = weak_self.lock();
            if (!self) {
                return {};
            }
            return self->store_.register_device(device_id, wg_pubkey, ep_ip,
                                                ep_port, ep_mode);
        },
        [weak_self = weak_from_this(), ep_mode, req_id, keep_alive,
         respond = std::move(respond)](RegisterResult res) mutable {
            auto self = weak_self.lock();
            if (!self) {
                return;
            }
            if (!res.ok) {
                emit_http_error(respond, store_error_to_http_error(res.error),
                                req_id, keep_alive);
                return;
            }

            self->hub_.evict_device_sessions(res.device_id, res.token_hash);
            Snapshot snap{res.revision, res.peers, {}};
            self->hub_.broadcast_snapshot(snap);
            std::cerr << "register req=" << req_id
                      << " device=" << res.device_id
                      << " ip=" << res.assigned_ip
                      << " mode=" << endpoint_mode_to_string(ep_mode)
                      << " is_new=" << (res.is_new ? 1 : 0)
                      << " rev=" << res.revision << "\n";

            nlohmann::json resp = {
                {"schema_version", 1},
                {"device_id", res.device_id},
                {"assigned_ip", res.assigned_ip},
                {"bearer_token", res.bearer_token.view()},
                {"revision", res.revision},
                {"dns", dns_policy_to_json(self->cfg_.dns)},
                {"p2p_port", self->cfg_.p2p_port > 0
                                 ? nlohmann::json(self->cfg_.p2p_port)
                                 : nlohmann::json(nullptr)},
                {"peers", peers_to_json(res.peers)},
            };
            StringCleanseGuard tok_guard(
                &resp["bearer_token"].get_ref<std::string &>());
            respond(http::status::ok, resp, req_id, keep_alive, true, {});
        });
}

void HttpRouter::handle_endpoint(const http::request<http::string_body> &req,
                                 const std::string &req_id, bool keep_alive,
                                 asio::any_io_executor io_exec,
                                 CancelCheck is_cancelled,
                                 HttpResponseSink respond) const {
    if (!require_method(req, http::verb::post, req_id, keep_alive, respond)) {
        return;
    }

    ParsedOptionalDeviceBody body_parsed;
    std::optional<HttpError> pre_device_err =
        parse_optional_device_id_body(req.body(), false, &body_parsed);
    std::optional<HttpError> post_device_err;
    ParsedEndpointPayload ep;
    if (!pre_device_err.has_value()) {
        post_device_err =
            parse_endpoint_payload(*body_parsed.json, req, true, &ep);
    }

    struct EndpointDbOutcome {
        EndpointResult res;
        std::optional<Snapshot> snap;
    };

    const bool had_clients = hub_.client_count() > 0;

    dispatch_authenticated_db(
        db_exec_, std::move(io_exec), store_, hub_, limiter_, req, req_id,
        keep_alive, /*check_hub_stopped=*/false, std::move(is_cancelled),
        respond,
        [](Store &store, std::string_view token) {
            return store.authenticate_token_for_endpoint(token);
        },
        [weak_self = weak_from_this(),
         pre_device_err = std::move(pre_device_err),
         post_device_err = std::move(post_device_err),
         req_device_id = std::move(body_parsed.device_id), ep = std::move(ep),
         had_clients](EndpointAuthResult &auth, std::optional<HttpError> &err,
                      bool &err_keep_alive) mutable -> EndpointDbOutcome {
            (void)err_keep_alive;
            EndpointDbOutcome out;
            auto self = weak_self.lock();
            if (!self) {
                return out;
            }
            if (auto dev_err = check_pre_device_or_mismatch(
                    pre_device_err, req_device_id, auth.device_id);
                dev_err.has_value()) {
                err = std::move(dev_err);
            } else if (post_device_err.has_value()) {
                err = std::move(post_device_err);
            } else {
                std::string ep_code, ep_msg;
                if (!validate_endpoint(ep.ip, ep.port, ep.mode, &ep_code,
                                       &ep_msg)) {
                    err = HttpError{http::status::unprocessable_entity,
                                    std::move(ep_code), std::move(ep_msg)};
                } else if (evaluate_unchanged_endpoint(
                               auth.endpoint_ip, auth.endpoint_port,
                               auth.endpoint_mode, auth.revision, ep.ip,
                               ep.port, ep.mode, &out.res)) {
                    if (!out.res.ok) {
                        err = store_error_to_http_error(out.res.error);
                    }
                } else {
                    out.res = self->store_.update_endpoint(
                        auth.device_id, auth.token_hash, req_device_id, ep.ip,
                        ep.port, ep.mode);
                    if (!out.res.ok) {
                        err = store_error_to_http_error(out.res.error);
                    } else if (out.res.changed && had_clients) {
                        out.snap = self->store_.get_snapshot(false);
                    }
                }
            }
            return out;
        },
        [weak_self = weak_from_this(), req_id, keep_alive, respond](
            EndpointAuthResult auth, EndpointDbOutcome outcome) mutable {
            auto self = weak_self.lock();
            if (!self) {
                return;
            }
            if (outcome.res.changed) {
                self->hub_.publish_mutation(outcome.snap, outcome.res.revision);
            }
            nlohmann::json resp = {
                {"schema_version", 1},
                {"device_id", auth.device_id},
                {"revision", outcome.res.revision},
                {"endpoint_ip", outcome.res.resolved_ip.has_value()
                                    ? nlohmann::json(*outcome.res.resolved_ip)
                                    : nlohmann::json(nullptr)},
                {"endpoint_port",
                 outcome.res.resolved_port.has_value()
                     ? nlohmann::json(*outcome.res.resolved_port)
                     : nlohmann::json(nullptr)},
            };
            respond(http::status::ok, resp, req_id, keep_alive, false, {});
        });
}

void HttpRouter::handle_snapshot(const http::request<http::string_body> &req,
                                 const std::string &req_id, bool keep_alive,
                                 asio::any_io_executor io_exec,
                                 CancelCheck is_cancelled,
                                 HttpResponseSink respond) const {
    if (!require_method(req, http::verb::get, req_id, keep_alive, respond)) {
        return;
    }

    std::string if_none_match;
    for (auto [it, end] = req.equal_range(http::field::if_none_match);
         it != end; ++it) {
        if (!if_none_match.empty()) {
            if_none_match.push_back(',');
        }
        if_none_match.append(it->value().data(), it->value().size());
    }

    struct SnapshotDbOutcome {
        bool not_modified = false;
        std::int64_t revision = 0;
        std::optional<Snapshot> snap;
    };

    dispatch_authenticated_db(
        db_exec_, std::move(io_exec), store_, hub_, limiter_, req, req_id,
        keep_alive, /*check_hub_stopped=*/false, std::move(is_cancelled),
        respond,
        [](Store &store, std::string_view token) {
            return store.authenticate_token_with_revision(token);
        },
        [weak_self = weak_from_this(),
         if_none_match = std::move(if_none_match)](
            AuthResult &auth, std::optional<HttpError> &err,
            bool &err_keep_alive) mutable -> SnapshotDbOutcome {
            (void)err_keep_alive;
            SnapshotDbOutcome out;
            auto self = weak_self.lock();
            if (!self) {
                return out;
            }
            // Fast path: match ETag against auth revision to skip a full
            // SQLite peer scan when nothing has changed.
            if (auth.revision.has_value() &&
                etag_matches_revision(if_none_match, *auth.revision)) {
                out.not_modified = true;
                out.revision = *auth.revision;
                return out;
            }
            out.snap = self->store_.get_snapshot(false);
            if (!out.snap.has_value()) {
                err = make_db_error(kInternalDbErrorMessage);
                return out;
            }
            out.revision = out.snap->revision;
            // Recheck after reading the snapshot in case a concurrent write
            // advanced the revision between auth and get_snapshot().
            if (etag_matches_revision(if_none_match, out.revision)) {
                out.not_modified = true;
                out.snap.reset();
            }
            return out;
        },
        [weak_self = weak_from_this(), req_id, keep_alive,
         respond](AuthResult auth, SnapshotDbOutcome outcome) mutable {
            (void)auth;
            auto self = weak_self.lock();
            if (!self) {
                return;
            }
            std::string etag =
                "\"" + std::to_string(outcome.revision) + "\"";
            if (outcome.not_modified) {
                respond(http::status::not_modified, nlohmann::json{}, req_id,
                        keep_alive, false, std::move(etag));
                return;
            }
            if (!outcome.snap.has_value()) {
                emit_http_error(respond, http::status::internal_server_error,
                                "db_error", kInternalDbErrorMessage, req_id,
                                keep_alive);
                return;
            }
            nlohmann::json resp = snapshot_to_json(
                *outcome.snap, &self->cfg_.dns, self->cfg_.p2p_port);
            respond(http::status::ok, resp, req_id, keep_alive, false,
                    std::move(etag));
        });
}

void HttpRouter::handle_unregister(const http::request<http::string_body> &req,
                                   const std::string &req_id, bool keep_alive,
                                   asio::any_io_executor io_exec,
                                   CancelCheck is_cancelled,
                                   HttpResponseSink respond) const {
    if (!require_method(req, http::verb::post, req_id, keep_alive, respond)) {
        return;
    }

    ParsedOptionalDeviceBody body_parsed;
    std::optional<HttpError> pre_device_err =
        parse_optional_device_id_body(req.body(), true, &body_parsed);

    struct UnregisterDbOutcome {
        RemoveResult res;
        std::optional<Snapshot> snap;
    };

    const bool had_clients = hub_.client_count() > 0;

    dispatch_authenticated_db(
        db_exec_, std::move(io_exec), store_, hub_, limiter_, req, req_id,
        keep_alive, /*check_hub_stopped=*/false, std::move(is_cancelled),
        respond,
        [](Store &store, std::string_view token) {
            return store.authenticate_token(token);
        },
        [weak_self = weak_from_this(),
         pre_device_err = std::move(pre_device_err),
         req_device_id = std::move(body_parsed.device_id),
         had_clients](AuthResult &auth, std::optional<HttpError> &err,
                      bool &err_keep_alive) mutable -> UnregisterDbOutcome {
            (void)err_keep_alive;
            UnregisterDbOutcome out;
            auto self = weak_self.lock();
            if (!self) {
                return out;
            }
            if (auto dev_err = check_pre_device_or_mismatch(
                    pre_device_err, req_device_id, auth.device_id);
                dev_err.has_value()) {
                err = std::move(dev_err);
            } else {
                out.res =
                    self->store_.remove_device(auth.device_id, auth.token_hash);
                if (!out.res.ok) {
                    err = store_error_to_http_error(out.res.error);
                } else if (had_clients) {
                    out.snap = self->store_.get_snapshot(false);
                }
            }
            return out;
        },
        [weak_self = weak_from_this(), req_id, keep_alive, respond](
            AuthResult auth, UnregisterDbOutcome outcome) mutable {
            auto self = weak_self.lock();
            if (!self) {
                return;
            }
            self->hub_.evict_device_sessions(auth.device_id, std::nullopt);
            self->hub_.publish_mutation(outcome.snap, outcome.res.revision);
            std::cerr << "unregister req=" << req_id
                      << " device=" << auth.device_id
                      << " ip=" << outcome.res.assigned_ip
                      << " pub=" << outcome.res.pubkey_prefix
                      << " rev=" << outcome.res.revision << "\n";
            nlohmann::json resp = {
                {"schema_version", 1},
                {"removed", auth.device_id},
                {"revision", outcome.res.revision},
            };
            respond(http::status::ok, resp, req_id, keep_alive, false, {});
        });
}

} // namespace gcm
