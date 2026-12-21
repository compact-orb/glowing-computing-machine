#include "http_session.hpp"

#include <chrono>
#include <iostream>
#include <limits>
#include <openssl/crypto.h>
#include <type_traits>
#include <utility>

namespace gcm {
namespace {

constexpr std::size_t kMaxRequestBodyBytes = 64 * 1024;
constexpr int kHttpReadTimeoutSec = 15;
constexpr int kDefaultHttpWriteTimeoutMs = 15000;
constexpr const char *kInternalDbErrorMessage = "Internal database error";
// Allow one active SSE stream plus one overlapping reconnect per device.
constexpr std::size_t kMaxSseStreamsPerDevice = 2;

} // namespace

HttpSession::HttpSession(stream_protocol::socket socket,
                         asio::any_io_executor db_exec, Store &store,
                         SseHub &hub, const ServerConfig &cfg,
                         KeyedRateLimiter &limiter,
                         std::shared_ptr<std::size_t> active_sessions)
    : socket_(std::move(socket)),
      db_exec_(std::move(db_exec)),
      store_(store),
      hub_(hub),
      cfg_(cfg),
      limiter_(limiter),
      io_timer_(socket_.get_executor()),
      active_sessions_(std::move(active_sessions)) {
    if (active_sessions_) {
        ++(*active_sessions_);
    }
}

HttpSession::~HttpSession() {
    cancel_io_timer();
    if (active_sessions_) {
        --(*active_sessions_);
    }
}

void HttpSession::start() {
    do_read();
}

void HttpSession::close() {
    if (closed_) {
        return;
    }
    closed_ = true;
    cancel_io_timer();
    beast::error_code sec;
    socket_.shutdown(stream_protocol::socket::shutdown_both, sec);
    socket_.close(sec);
}

void HttpSession::arm_io_timer(std::chrono::milliseconds timeout) {
    const std::uint64_t gen = ++io_gen_;
    io_timer_.expires_after(timeout);
    io_timer_.async_wait(
        [weak = weak_from_this(), gen](const beast::error_code &ec) {
            if (ec) {
                return;
            }
            if (auto self = weak.lock()) {
                if (self->closed_ || self->io_gen_ != gen) {
                    return;
                }
                self->close();
            }
        });
}

void HttpSession::cancel_io_timer() {
    ++io_gen_;
    io_timer_.cancel();
}

void HttpSession::handle_read_error(const beast::error_code &ec,
                                    const std::string &req_id,
                                    bool ignore_partial_message) {
    const bool is_http_parse_err =
        ec != http::error::end_of_stream &&
        (!ignore_partial_message || ec != http::error::partial_message) &&
        ec.category() ==
            http::make_error_code(http::error::bad_method).category();
    if (is_http_parse_err) {
        send_error(http::status::bad_request, "bad_request",
                   "Malformed HTTP request", req_id, false);
    } else {
        close();
    }
}

void HttpSession::do_read() {
    if (closed_) {
        return;
    }
    parser_.emplace();
    // Keep body_limit unbounded while reading headers so unauthenticated
    // oversized requests fail with 403 on X-Control-Secret before 413.
    parser_->body_limit(std::numeric_limits<std::uint64_t>::max());
    arm_io_timer(std::chrono::seconds(kHttpReadTimeoutSec));

    auto self = shared_from_this();
    http::async_read_header(
        socket_, buffer_, *parser_,
        [self](const beast::error_code &ec, std::size_t bytes_read) {
            (void)bytes_read;
            if (self->closed_) {
                return;
            }
            if (ec == http::error::end_of_stream) {
                self->closed_ = true;
                self->cancel_io_timer();
                beast::error_code sec;
                self->socket_.shutdown(stream_protocol::socket::shutdown_send,
                                       sec);
                self->socket_.close(sec);
                return;
            }
            if (ec) {
                self->cancel_io_timer();
                self->handle_read_error(ec, sanitize_request_id(""), false);
                return;
            }

            const auto &hdrs = self->parser_->get();
            const std::string req_id =
                sanitize_request_id(to_sv(hdrs["X-Request-Id"]));
            auto ctrl_it = hdrs.find("X-Control-Secret");
            const bool ctrl_ok =
                ctrl_it != hdrs.end() &&
                self->cfg_.verify_control_secret(to_sv(ctrl_it->value()));
            if (!ctrl_ok) {
                self->cancel_io_timer();
                self->send_error(http::status::forbidden, "forbidden",
                                 "Invalid X-Control-Secret", req_id, false);
                return;
            }

            // Now that X-Control-Secret succeeded, enforce the 64 KiB body
            // limit for both Content-Length and chunked/streamed bodies.
            auto cl = self->parser_->content_length();
            if (cl.has_value() && *cl > kMaxRequestBodyBytes) {
                self->cancel_io_timer();
                self->send_error(http::status::payload_too_large,
                                 "payload_too_large",
                                 "Request body exceeds 64 KiB limit", req_id,
                                 false);
                return;
            }
            self->parser_->body_limit(kMaxRequestBodyBytes);

            http::async_read(
                self->socket_, self->buffer_, *self->parser_,
                [self, req_id](const beast::error_code &bec,
                               std::size_t body_bytes) {
                    (void)body_bytes;
                    self->cancel_io_timer();
                    if (self->closed_) {
                        return;
                    }
                    if (bec == http::error::body_limit) {
                        self->send_error(http::status::payload_too_large,
                                         "payload_too_large",
                                         "Request body exceeds 64 KiB limit",
                                         req_id, false);
                        return;
                    }
                    if (bec) {
                        self->handle_read_error(bec, req_id, true);
                        return;
                    }
                    self->handle_request(self->parser_->release());
                });
        });
}

bool HttpSession::parse_json_object(std::string_view body, nlohmann::json *out,
                                    const std::string &req_id,
                                    bool keep_alive) {
    auto parsed = parse_json_bounded(body);
    if (!parsed.has_value()) {
        send_error(http::status::bad_request, "bad_request",
                   "Body must be a bounded JSON object", req_id, keep_alive);
        return false;
    }
    *out = std::move(*parsed);
    return true;
}

void HttpSession::handle_request(http::request<http::string_body> req) {
    const std::string req_id = sanitize_request_id(to_sv(req["X-Request-Id"]));
    const bool keep_alive = req.keep_alive();

    if (!limiter_.consume_ip(extract_rate_limit_ip(req))) {
        send_error(http::status::too_many_requests, "rate_limited",
                   "Too many requests", req_id, keep_alive);
        return;
    }

    const std::string_view path = strip_query(to_sv(req.target()));
    if (path == "/v1/register") {
        handle_register(req, req_id, keep_alive);
    } else if (path == "/v1/endpoint") {
        handle_endpoint(req, req_id, keep_alive);
    } else if (path == "/v1/events") {
        handle_events(req, req_id, keep_alive);
    } else if (path == "/v1/unregister") {
        handle_unregister(req, req_id, keep_alive);
    } else {
        send_error(http::status::not_found, "not_found", "Unknown endpoint",
                   req_id, keep_alive);
    }
}

void HttpSession::handle_register(const http::request<http::string_body> &req,
                                  const std::string &req_id, bool keep_alive) {
    if (req.method() != http::verb::post) {
        send_error(http::status::method_not_allowed, "method_not_allowed",
                   "Method not allowed", req_id, keep_alive);
        return;
    }
    auto tok = extract_bearer_token(req);
    const bool boot_ok =
        tok.has_value() && cfg_.verify_bootstrap_secret(*tok);
    if (!boot_ok) {
        send_error(http::status::forbidden, "forbidden",
                   "Invalid bootstrap secret", req_id, keep_alive);
        return;
    }
    nlohmann::json j;
    if (!parse_json_object(req.body(), &j, req_id, keep_alive)) {
        return;
    }
    if (!j.contains("device_id") || !j["device_id"].is_string() ||
        !j.contains("wg_p2p_pubkey") || !j["wg_p2p_pubkey"].is_string()) {
        send_error(http::status::bad_request, "bad_request",
                   "device_id and wg_p2p_pubkey strings are required", req_id,
                   keep_alive);
        return;
    }

    ParsedEndpointPayload ep;
    if (auto ep_err = parse_endpoint_payload(j, req, false, &ep);
        ep_err.has_value()) {
        send_error(ep_err->status, ep_err->code, ep_err->message, req_id,
                   keep_alive);
        return;
    }

    std::string device_id = j["device_id"].get<std::string>();
    std::string wg_pubkey = j["wg_p2p_pubkey"].get<std::string>();
    auto self = shared_from_this();
    auto io_exec = socket_.get_executor();

    asio::post(
        db_exec_,
        [self, io_exec, device_id = std::move(device_id),
         wg_pubkey = std::move(wg_pubkey), ep_ip = std::move(ep.ip),
         ep_port = ep.port, ep_mode = ep.mode, req_id, keep_alive]() mutable {
            RegisterResult res = self->store_.register_device(
                device_id, wg_pubkey, ep_ip, ep_port, ep_mode);
            asio::post(
                io_exec, [self, res = std::move(res), ep_mode, req_id,
                          keep_alive]() mutable {
                    if (self->closed_) {
                        cleanse_string(&res.bearer_token);
                        return;
                    }
                    if (!res.ok) {
                        cleanse_string(&res.bearer_token);
                        self->send_error(
                            static_cast<http::status>(res.http_status),
                            res.error_code, res.error_message, req_id,
                            keep_alive);
                        return;
                    }

                    self->hub_.evict_device_sessions(res.device_id,
                                                     res.token_hash);
                    Snapshot snap{res.revision, res.peers, {}};
                    self->hub_.broadcast_snapshot(snap);
                    std::cerr << "register req=" << req_id
                              << " device=" << res.device_id
                              << " ip=" << res.assigned_ip
                              << " mode=" << endpoint_mode_to_string(ep_mode)
                              << " is_new=" << (res.is_new ? 1 : 0)
                              << " rev=" << res.revision << "\n";

                    nlohmann::json peers_arr = nlohmann::json::array();
                    for (const auto &p : res.peers) {
                        peers_arr.push_back(peer_to_json(p));
                    }
                    nlohmann::json resp = {
                        {"schema_version", 1},
                        {"device_id", res.device_id},
                        {"assigned_ip", res.assigned_ip},
                        {"bearer_token", std::move(res.bearer_token)},
                        {"revision", res.revision},
                        {"dns", dns_policy_to_json(self->cfg_.dns)},
                        {"p2p_port", self->cfg_.p2p_port > 0
                                         ? nlohmann::json(self->cfg_.p2p_port)
                                         : nlohmann::json(nullptr)},
                        {"peers", std::move(peers_arr)},
                    };
                    cleanse_string(&res.bearer_token);
                    self->send_json(http::status::ok, resp, req_id, keep_alive,
                                    true);
                    auto &tok_ref =
                        resp["bearer_token"].get_ref<std::string &>();
                    cleanse_string(&tok_ref);
                });
        });
}

template <typename AuthFn, typename DbFn, typename IoFn>
void HttpSession::dispatch_authenticated_db(
    const http::request<http::string_body> &req, const std::string &req_id,
    bool unauth_keep_alive, bool check_hub_stopped, AuthFn &&auth_fn,
    DbFn &&db_fn, IoFn &&io_fn) {
    auto tok = extract_bearer_token(req);
    if (!tok.has_value()) {
        send_error(http::status::unauthorized, "invalid_token",
                   "Invalid or removed bearer token", req_id,
                   unauth_keep_alive);
        return;
    }

    std::string bearer_token(*tok);
    auto self = shared_from_this();
    auto io_exec = socket_.get_executor();

    asio::post(
        db_exec_,
        [self, io_exec, bearer_token = std::move(bearer_token), req_id,
         unauth_keep_alive, check_hub_stopped,
         auth_fn = std::forward<AuthFn>(auth_fn),
         db_fn = std::forward<DbFn>(db_fn),
         io_fn = std::forward<IoFn>(io_fn)]() mutable {
            auto auth = auth_fn(self->store_, bearer_token);
            cleanse_string(&bearer_token);

            std::optional<HttpError> err;
            bool err_keep_alive = unauth_keep_alive;
            using OutcomeT = std::invoke_result_t<
                DbFn &, decltype(auth) &, std::optional<HttpError> &, bool &>;
            OutcomeT outcome{};

            if (!auth.ok) {
                if (auth.db_error) {
                    err = HttpError{http::status::internal_server_error,
                                    "db_error",
                                    "Failed to verify bearer token"};
                } else {
                    err = HttpError{http::status::unauthorized, "invalid_token",
                                    "Invalid or removed bearer token"};
                }
            } else if (!self->limiter_.consume_device(auth.device_id)) {
                err = HttpError{http::status::too_many_requests, "rate_limited",
                                "Too many requests"};
            } else {
                outcome = db_fn(auth, err, err_keep_alive);
            }

            asio::post(
                io_exec,
                [self, err = std::move(err), err_keep_alive, check_hub_stopped,
                 auth = std::move(auth), outcome = std::move(outcome), req_id,
                 io_fn = std::move(io_fn)]() mutable {
                    if (self->closed_ ||
                        (check_hub_stopped && self->hub_.is_stopped())) {
                        return;
                    }
                    if (err.has_value()) {
                        self->send_error(err->status, err->code, err->message,
                                         req_id, err_keep_alive);
                        return;
                    }
                    io_fn(std::move(auth), std::move(outcome));
                });
        });
}

void HttpSession::handle_endpoint(const http::request<http::string_body> &req,
                                  const std::string &req_id, bool keep_alive) {
    if (req.method() != http::verb::post) {
        send_error(http::status::method_not_allowed, "method_not_allowed",
                   "Method not allowed", req_id, keep_alive);
        return;
    }

    std::optional<HttpError> pre_device_err;
    std::optional<HttpError> post_device_err;
    std::optional<std::string> req_device_id;
    ParsedEndpointPayload ep;

    auto parsed = parse_json_bounded(req.body());
    if (!parsed.has_value()) {
        pre_device_err = HttpError{http::status::bad_request, "bad_request",
                                   "Body must be a bounded JSON object"};
    } else {
        const nlohmann::json &j = *parsed;
        if (j.contains("device_id") && !j["device_id"].is_null()) {
            if (!j["device_id"].is_string()) {
                pre_device_err =
                    HttpError{http::status::bad_request, "bad_request",
                              "device_id must be a string"};
            } else {
                req_device_id = j["device_id"].get<std::string>();
            }
        }
        if (!pre_device_err.has_value()) {
            post_device_err = parse_endpoint_payload(j, req, true, &ep);
        }
    }

    struct EndpointDbOutcome {
        EndpointResult res;
        std::optional<Snapshot> snap;
    };

    auto self = shared_from_this();
    const bool had_clients = hub_.client_count() > 0;

    dispatch_authenticated_db(
        req, req_id, keep_alive, false,
        [](Store &store, std::string_view token) {
            return store.authenticate_token_for_endpoint(token);
        },
        [self, pre_device_err = std::move(pre_device_err),
         post_device_err = std::move(post_device_err),
         req_device_id = std::move(req_device_id), ep = std::move(ep),
         had_clients](EndpointAuthResult &auth, std::optional<HttpError> &err,
                      bool &err_keep_alive) mutable -> EndpointDbOutcome {
            (void)err_keep_alive;
            EndpointDbOutcome out;
            if (pre_device_err.has_value()) {
                err = std::move(pre_device_err);
            } else if (req_device_id.has_value() &&
                       *req_device_id != auth.device_id) {
                err = HttpError{http::status::forbidden, "device_mismatch",
                                "device_id does not match bearer token"};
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
                        err = HttpError{
                            static_cast<http::status>(out.res.http_status),
                            out.res.error_code, out.res.error_message};
                    }
                } else {
                    out.res = self->store_.update_endpoint(
                        auth.device_id, auth.token_hash, req_device_id, ep.ip,
                        ep.port, ep.mode);
                    if (!out.res.ok) {
                        err = HttpError{
                            static_cast<http::status>(out.res.http_status),
                            out.res.error_code, out.res.error_message};
                    } else if (out.res.changed && had_clients) {
                        out.snap = self->store_.get_snapshot(false);
                    }
                }
            }
            return out;
        },
        [self, req_id, keep_alive](EndpointAuthResult auth,
                                   EndpointDbOutcome outcome) mutable {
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
            self->send_json(http::status::ok, resp, req_id, keep_alive);
        });
}

std::optional<std::string_view> HttpSession::check_sse_capacity(
    const std::string &device_id) const {
    if (hub_.client_count() >= cfg_.max_sse_clients) {
        return std::string_view("Maximum SSE client limit reached");
    }
    if (hub_.device_client_count(device_id) >= kMaxSseStreamsPerDevice) {
        return std::string_view("Maximum SSE streams per device reached");
    }
    return std::nullopt;
}

HttpSession::SseUpgradeStatus HttpSession::upgrade_to_sse(
    AuthResult &auth, std::int64_t initial_revision,
    const std::optional<Snapshot> &snap,
    std::optional<std::int64_t> last_event_id, const std::string &req_id) {
    if (auto cap_msg = check_sse_capacity(auth.device_id);
        cap_msg.has_value()) {
        send_error(http::status::service_unavailable, "too_many_clients",
                   std::string(*cap_msg), req_id, false);
        return SseUpgradeStatus::kRejected;
    }
    const bool need_frame =
        !last_event_id.has_value() || *last_event_id != initial_revision;
    SharedFrame initial_frame;
    if (need_frame) {
        if (snap.has_value()) {
            initial_frame = hub_.get_or_cache_snapshot_frame(*snap);
        } else {
            initial_frame = hub_.cached_frame_for_revision(initial_revision);
        }
        if (!initial_frame) {
            return SseUpgradeStatus::kCacheMiss;
        }
    }
    closed_ = true;
    auto sess = std::make_shared<SseSession>(
        std::move(socket_), hub_, cfg_, std::move(auth.device_id),
        std::move(auth.token_hash), req_id, last_event_id);
    sess->start(initial_revision, std::move(initial_frame));
    return SseUpgradeStatus::kUpgraded;
}

void HttpSession::handle_events(const http::request<http::string_body> &req,
                                const std::string &req_id, bool keep_alive) {
    if (req.method() != http::verb::get) {
        send_error(http::status::method_not_allowed, "method_not_allowed",
                   "Method not allowed", req_id, keep_alive);
        return;
    }

    std::optional<std::int64_t> last_event_id;
    bool bad_last_event_id = false;
    auto lei_it = req.find("Last-Event-ID");
    if (lei_it != req.end()) {
        std::int64_t parsed = 0;
        if (!parse_nonneg_int64(to_sv(lei_it->value()), &parsed)) {
            bad_last_event_id = true;
        } else {
            last_event_id = parsed;
        }
    }

    struct EventsDbOutcome {
        std::int64_t initial_revision = 0;
        std::optional<Snapshot> snap;
    };

    auto self = shared_from_this();
    auto io_exec = socket_.get_executor();
    const std::optional<std::int64_t> cached_rev = hub_.cached_revision();

    // Cache-miss fallback: re-read the snapshot on db_exec_ and re-check
    // is_token_active because the device may have been removed or rotated
    // across the io_exec/db_exec_ hop before SseHub tracks this session.
    auto retry_snapshot = [self, io_exec, last_event_id,
                           req_id](AuthResult retry_auth) mutable {
        asio::post(
            self->db_exec_,
            [self, io_exec, auth = std::move(retry_auth), last_event_id,
             req_id]() mutable {
                auto retry_snap = self->store_.get_snapshot(false);
                std::optional<bool> active;
                if (retry_snap.has_value()) {
                    active = self->store_.is_token_active(auth.device_id,
                                                          auth.token_hash);
                }
                asio::post(
                    io_exec,
                    [self, auth = std::move(auth),
                     retry_snap = std::move(retry_snap), active, last_event_id,
                     req_id]() mutable {
                        if (self->closed_ || self->hub_.is_stopped()) {
                            return;
                        }
                        if (!retry_snap.has_value()) {
                            self->send_error(
                                http::status::internal_server_error,
                                "db_error", "Failed to read snapshot", req_id,
                                false);
                            return;
                        }
                        if (!active.has_value()) {
                            self->send_error(
                                http::status::internal_server_error,
                                "db_error", "Failed to verify bearer token",
                                req_id, false);
                            return;
                        }
                        if (!*active) {
                            self->send_error(http::status::unauthorized,
                                             "invalid_token",
                                             "Invalid or removed bearer token",
                                             req_id, false);
                            return;
                        }
                        self->upgrade_to_sse(auth, retry_snap->revision,
                                             retry_snap, last_event_id, req_id);
                    });
            });
    };

    dispatch_authenticated_db(
        req, req_id, false, true,
        [](Store &store, std::string_view token) {
            return store.authenticate_token_with_revision(token);
        },
        [self, last_event_id, bad_last_event_id, cached_rev,
         keep_alive](AuthResult &auth, std::optional<HttpError> &err,
                     bool &err_keep_alive) -> EventsDbOutcome {
            EventsDbOutcome out;
            if (bad_last_event_id) {
                err = HttpError{http::status::bad_request, "bad_request",
                                "Invalid Last-Event-ID header"};
                err_keep_alive = keep_alive;
            } else if (!auth.revision.has_value()) {
                err = HttpError{http::status::internal_server_error, "db_error",
                                "Failed to read snapshot"};
            } else {
                out.initial_revision = *auth.revision;
                const bool need_frame =
                    !last_event_id.has_value() ||
                    *last_event_id != out.initial_revision;
                const bool cache_hit_expected =
                    cached_rev.has_value() &&
                    *cached_rev == out.initial_revision;
                if (need_frame && !cache_hit_expected) {
                    out.snap = self->store_.get_snapshot(false);
                    if (!out.snap.has_value()) {
                        err = HttpError{http::status::internal_server_error,
                                        "db_error", "Failed to read snapshot"};
                    } else {
                        out.initial_revision = out.snap->revision;
                    }
                }
            }
            return out;
        },
        [self, retry_snapshot = std::move(retry_snapshot), last_event_id,
         req_id](AuthResult auth, EventsDbOutcome outcome) mutable {
            // A concurrent update can advance or evict the cached frame
            // between db_exec_ and io_exec; retry with a fresh snapshot.
            if (self->upgrade_to_sse(auth, outcome.initial_revision,
                                     outcome.snap, last_event_id,
                                     req_id) == SseUpgradeStatus::kCacheMiss) {
                retry_snapshot(std::move(auth));
            }
        });
}

void HttpSession::handle_unregister(
    const http::request<http::string_body> &req, const std::string &req_id,
    bool keep_alive) {
    if (req.method() != http::verb::post) {
        send_error(http::status::method_not_allowed, "method_not_allowed",
                   "Method not allowed", req_id, keep_alive);
        return;
    }

    std::optional<HttpError> pre_device_err;
    std::optional<std::string> req_device_id;
    if (!req.body().empty()) {
        auto parsed = parse_json_bounded(req.body());
        if (!parsed.has_value()) {
            pre_device_err = HttpError{http::status::bad_request, "bad_request",
                                       "Body must be a bounded JSON object"};
        } else {
            const nlohmann::json &j = *parsed;
            if (j.contains("device_id") && !j["device_id"].is_null()) {
                if (!j["device_id"].is_string()) {
                    pre_device_err =
                        HttpError{http::status::bad_request, "bad_request",
                                  "device_id must be a string"};
                } else {
                    req_device_id = j["device_id"].get<std::string>();
                }
            }
        }
    }

    struct UnregisterDbOutcome {
        RemoveResult res;
        std::optional<Snapshot> snap;
    };

    auto self = shared_from_this();
    const bool had_clients = hub_.client_count() > 0;

    dispatch_authenticated_db(
        req, req_id, keep_alive, false,
        [](Store &store, std::string_view token) {
            return store.authenticate_token(token);
        },
        [self, pre_device_err = std::move(pre_device_err),
         req_device_id = std::move(req_device_id),
         had_clients](AuthResult &auth, std::optional<HttpError> &err,
                      bool &err_keep_alive) mutable -> UnregisterDbOutcome {
            (void)err_keep_alive;
            UnregisterDbOutcome out;
            if (pre_device_err.has_value()) {
                err = std::move(pre_device_err);
            } else if (req_device_id.has_value() &&
                       *req_device_id != auth.device_id) {
                err = HttpError{http::status::forbidden, "device_mismatch",
                                "device_id does not match bearer token"};
            } else {
                out.res =
                    self->store_.remove_device(auth.device_id, auth.token_hash);
                if (!out.res.ok) {
                    err = HttpError{
                        static_cast<http::status>(out.res.http_status),
                        out.res.error_code, out.res.error_message};
                } else if (had_clients) {
                    out.snap = self->store_.get_snapshot(false);
                }
            }
            return out;
        },
        [self, req_id, keep_alive](AuthResult auth,
                                   UnregisterDbOutcome outcome) mutable {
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
            self->send_json(http::status::ok, resp, req_id, keep_alive);
        });
}

void HttpSession::send_json(http::status status, const nlohmann::json &body,
                            const std::string &req_id, bool keep_alive,
                            bool cleanse_body) {
    if (closed_) {
        return;
    }
    auto res = std::make_shared<http::response<http::string_body>>(status, 11);
    res->set(http::field::content_type, "application/json");
    res->set(http::field::cache_control, "no-store");
    res->set("X-Request-Id", req_id);
    res->keep_alive(keep_alive);
    res->body() = body.dump();
    res->prepare_payload();

    const int timeout_ms = cfg_.http_write_timeout_ms > 0
                               ? cfg_.http_write_timeout_ms
                               : kDefaultHttpWriteTimeoutMs;
    arm_io_timer(std::chrono::milliseconds(timeout_ms));

    auto self = shared_from_this();
    http::async_write(
        socket_, *res,
        [self, res, keep_alive, cleanse_body](const beast::error_code &ec,
                                              std::size_t bytes_written) {
            (void)bytes_written;
            self->cancel_io_timer();
            if (cleanse_body && !res->body().empty()) {
                OPENSSL_cleanse(res->body().data(), res->body().size());
                res->body().clear();
            }
            if (ec) {
                if (!self->closed_) {
                    self->close();
                }
                return;
            }
            if (self->closed_) {
                return;
            }
            if (keep_alive) {
                self->do_read();
            } else {
                self->close();
            }
        });
}

void HttpSession::send_error(http::status status, const std::string &code,
                             const std::string &msg, const std::string &req_id,
                             bool keep_alive) {
    std::cerr << "http_error req=" << req_id
              << " status=" << static_cast<unsigned>(status)
              << " error=" << code << " msg=" << msg << "\n";
    const std::string_view client_msg =
        (status == http::status::internal_server_error && code == "db_error")
            ? std::string_view(kInternalDbErrorMessage)
            : std::string_view(msg);
    nlohmann::json err = {
        {"schema_version", 1},
        {"error", code},
        {"message", client_msg},
    };
    send_json(status, err, req_id, keep_alive);
}

} // namespace gcm
