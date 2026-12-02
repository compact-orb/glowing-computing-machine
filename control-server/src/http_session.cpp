#include "http_session.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <limits>
#include <utility>
#include <vector>

namespace gcm {
namespace {

constexpr std::size_t kMaxRequestBodyBytes = 64 * 1024;

std::string_view to_sv(beast::string_view sv) {
    return std::string_view(sv.data(), sv.size());
}

std::string format_snapshot_frame(const Snapshot &snap) {
    return "id: " + std::to_string(snap.revision) + "\n"
           "event: snapshot\n"
           "data: " + snapshot_to_json(snap).dump() + "\n\n";
}

std::optional<std::string_view> extract_bearer_token(
    const http::request<http::string_body> &req) {
    auto it = req.find(http::field::authorization);
    if (it == req.end()) {
        return std::nullopt;
    }
    std::string_view hdr = to_sv(it->value());
    constexpr std::string_view kPrefix = "Bearer ";
    if (hdr.size() <= kPrefix.size()) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < 6; ++i) {
        if (std::tolower(static_cast<unsigned char>(hdr[i])) !=
            std::tolower(static_cast<unsigned char>(kPrefix[i]))) {
            return std::nullopt;
        }
    }
    if (hdr[6] != ' ') {
        return std::nullopt;
    }
    std::string_view tok = hdr.substr(7);
    while (!tok.empty() && tok.front() == ' ') {
        tok.remove_prefix(1);
    }
    if (tok.empty()) {
        return std::nullopt;
    }
    return tok;
}

std::string_view strip_query(std::string_view target) {
    auto q = target.find('?');
    return (q == std::string_view::npos) ? target : target.substr(0, q);
}

bool parse_optional_port_int(const nlohmann::json &val, int *out) {
    if (!val.is_number_integer()) {
        return false;
    }
    if (val.is_number_unsigned()) {
        auto u = val.get<std::uint64_t>();
        *out = (u >= 1 && u <= 65535) ? static_cast<int>(u) : 0;
        return true;
    }
    auto s = val.get<std::int64_t>();
    *out = (s >= 1 && s <= 65535) ? static_cast<int>(s) : 0;
    return true;
}

bool parse_nonneg_int64(std::string_view sv, std::int64_t *out) {
    if (sv.empty()) {
        return false;
    }
    for (unsigned char c : sv) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    std::int64_t val = 0;
    auto res = std::from_chars(sv.data(), sv.data() + sv.size(), val);
    if (res.ec != std::errc() || res.ptr != sv.data() + sv.size() || val < 0) {
        return false;
    }
    *out = val;
    return true;
}

} // namespace

SseHub::SseHub(asio::io_context &ioc, Store &store, const ServerConfig &cfg)
    : store_(store),
      cfg_(cfg),
      poll_timer_(ioc),
      last_seen_revision_(store.current_revision()) {}

void SseHub::add_session(const std::shared_ptr<SseSession> &sess) {
    bool was_empty = sessions_.empty();
    sessions_.insert(sess);
    if (was_empty) {
        last_seen_revision_ = store_.current_revision();
        arm_poll_timer();
    }
}

void SseHub::remove_session(SseSession *sess) {
    for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
        if (it->get() == sess) {
            sessions_.erase(it);
            break;
        }
    }
    if (sessions_.empty()) {
        poll_timer_.cancel();
    }
}

void SseHub::broadcast_snapshot(const Snapshot &snap) {
    if (snap.revision > last_seen_revision_) {
        last_seen_revision_ = snap.revision;
    }
    if (sessions_.empty()) {
        return;
    }
    std::string frame = format_snapshot_frame(snap);
    std::vector<std::shared_ptr<SseSession>> targets(sessions_.begin(),
                                                     sessions_.end());
    for (const auto &sess : targets) {
        sess->enqueue_frame(frame);
    }
}

void SseHub::sync_from_db() {
    if (sessions_.empty()) {
        last_seen_revision_ = store_.current_revision();
        return;
    }
    std::vector<std::shared_ptr<SseSession>> current(sessions_.begin(),
                                                     sessions_.end());
    for (const auto &sess : current) {
        if (store_.is_device_revoked(sess->device_id())) {
            sess->close();
        }
    }
    std::int64_t rev = store_.current_revision();
    if (rev != last_seen_revision_) {
        last_seen_revision_ = rev;
        if (!sessions_.empty()) {
            broadcast_snapshot(store_.get_snapshot());
        }
    }
}

void SseHub::stop_all() {
    poll_timer_.cancel();
    std::vector<std::shared_ptr<SseSession>> current(sessions_.begin(),
                                                     sessions_.end());
    sessions_.clear();
    for (const auto &sess : current) {
        sess->close();
    }
}

void SseHub::arm_poll_timer() {
    if (sessions_.empty()) {
        return;
    }
    poll_timer_.expires_after(std::chrono::seconds(1));
    poll_timer_.async_wait([this](const beast::error_code &ec) {
        if (ec || sessions_.empty()) {
            return;
        }
        sync_from_db();
        if (!sessions_.empty()) {
            arm_poll_timer();
        }
    });
}

SseSession::SseSession(stream_protocol::socket socket, SseHub &hub,
                       Store &store, const ServerConfig &cfg,
                       std::string device_id, std::string request_id,
                       std::optional<std::int64_t> last_event_id)
    : socket_(std::move(socket)),
      hub_(hub),
      store_(store),
      cfg_(cfg),
      device_id_(std::move(device_id)),
      request_id_(std::move(request_id)),
      last_event_id_(last_event_id),
      ping_timer_(socket_.get_executor()),
      max_age_timer_(socket_.get_executor()) {}

void SseSession::start() {
    hub_.add_session(shared_from_this());

    std::string hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-store, no-cache\r\n"
        "Content-Encoding: identity\r\n"
        "X-Accel-Buffering: no\r\n"
        "Connection: close\r\n"
        "X-Request-Id: " +
        request_id_ + "\r\n\r\n";
    enqueue_frame(std::move(hdr));

    if (!closed_) {
        Snapshot snap = store_.get_snapshot();
        if (!last_event_id_.has_value() || *last_event_id_ != snap.revision) {
            enqueue_frame(format_snapshot_frame(snap));
        }
    }
    if (!closed_) {
        schedule_ping();
        schedule_max_age();
    }
}

void SseSession::enqueue_frame(std::string frame) {
    if (closed_) {
        return;
    }
    if (queued_bytes_ + frame.size() > cfg_.max_sse_queue_bytes) {
        close();
        return;
    }
    queued_bytes_ += frame.size();
    write_queue_.push_back(std::move(frame));
    if (!writing_) {
        do_write();
    }
}

void SseSession::close() {
    if (closed_) {
        return;
    }
    closed_ = true;
    ping_timer_.cancel();
    max_age_timer_.cancel();
    beast::error_code ec;
    socket_.shutdown(stream_protocol::socket::shutdown_both, ec);
    socket_.close(ec);
    hub_.remove_session(this);
}

void SseSession::schedule_ping() {
    if (closed_ || cfg_.ping_interval_sec <= 0) {
        return;
    }
    ping_timer_.expires_after(std::chrono::seconds(cfg_.ping_interval_sec));
    ping_timer_.async_wait(
        [self = shared_from_this()](const beast::error_code &ec) {
            if (ec || self->closed_) {
                return;
            }
            if (self->store_.is_device_revoked(self->device_id_)) {
                self->close();
                return;
            }
            self->enqueue_frame(": ping\n\n");
            self->schedule_ping();
        });
}

void SseSession::schedule_max_age() {
    if (closed_ || cfg_.sse_max_age_sec <= 0) {
        return;
    }
    max_age_timer_.expires_after(std::chrono::seconds(cfg_.sse_max_age_sec));
    max_age_timer_.async_wait(
        [self = shared_from_this()](const beast::error_code &ec) {
            if (ec || self->closed_) {
                return;
            }
            self->close();
        });
}

void SseSession::do_write() {
    if (closed_ || write_queue_.empty()) {
        writing_ = false;
        return;
    }
    writing_ = true;
    asio::async_write(
        socket_, asio::buffer(write_queue_.front()),
        [self = shared_from_this()](const beast::error_code &ec,
                                    std::size_t bytes_written) {
            (void)bytes_written;
            if (ec || self->closed_) {
                self->writing_ = false;
                self->close();
                return;
            }
            std::size_t done = self->write_queue_.front().size();
            self->write_queue_.pop_front();
            self->queued_bytes_ =
                (self->queued_bytes_ >= done) ? (self->queued_bytes_ - done) : 0;
            self->do_write();
        });
}

HttpSession::HttpSession(stream_protocol::socket socket, Store &store,
                         SseHub &hub, const ServerConfig &cfg,
                         TokenBucket &limiter)
    : socket_(std::move(socket)),
      store_(store),
      hub_(hub),
      cfg_(cfg),
      limiter_(limiter) {}

void HttpSession::start() {
    do_read();
}

void HttpSession::do_read() {
    parser_.emplace();
    parser_->body_limit(std::numeric_limits<std::uint64_t>::max());

    auto self = shared_from_this();
    http::async_read_header(
        socket_, buffer_, *parser_,
        [self](const beast::error_code &ec, std::size_t bytes_read) {
            (void)bytes_read;
            if (ec == http::error::end_of_stream) {
                beast::error_code sec;
                self->socket_.shutdown(stream_protocol::socket::shutdown_send,
                                       sec);
                self->socket_.close(sec);
                return;
            }
            if (ec) {
                if (ec.category() ==
                    http::make_error_code(http::error::bad_method).category()) {
                    self->send_error(http::status::bad_request, "bad_request",
                                     "Malformed HTTP request",
                                     sanitize_request_id(""), false);
                }
                return;
            }

            const auto &hdrs = self->parser_->get();
            const std::string req_id =
                sanitize_request_id(to_sv(hdrs["X-Request-Id"]));
            auto edge_it = hdrs.find("X-Edge-Secret");
            if (edge_it == hdrs.end() ||
                !constant_time_equal(to_sv(edge_it->value()),
                                     self->cfg_.edge_secret)) {
                self->send_error(http::status::forbidden, "forbidden",
                                 "Invalid X-Edge-Secret", req_id, false);
                return;
            }

            auto cl = self->parser_->content_length();
            if (cl.has_value() && *cl > kMaxRequestBodyBytes) {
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
                    if (bec == http::error::body_limit) {
                        self->send_error(http::status::payload_too_large,
                                         "payload_too_large",
                                         "Request body exceeds 64 KiB limit",
                                         req_id, false);
                        return;
                    }
                    if (bec) {
                        if (bec.category() ==
                            http::make_error_code(http::error::bad_method)
                                .category()) {
                            self->send_error(http::status::bad_request,
                                             "bad_request",
                                             "Malformed HTTP request", req_id,
                                             false);
                        }
                        return;
                    }
                    self->handle_request(self->parser_->release());
                });
        });
}

void HttpSession::handle_request(http::request<http::string_body> req) {
    const std::string req_id = sanitize_request_id(to_sv(req["X-Request-Id"]));
    const bool keep_alive = req.keep_alive();

    auto edge_it = req.find("X-Edge-Secret");
    if (edge_it == req.end() ||
        !constant_time_equal(to_sv(edge_it->value()), cfg_.edge_secret)) {
        send_error(http::status::forbidden, "forbidden",
                   "Invalid X-Edge-Secret", req_id, keep_alive);
        return;
    }

    if (!limiter_.consume()) {
        send_error(http::status::too_many_requests, "rate_limited",
                   "Too many requests", req_id, keep_alive);
        return;
    }

    const std::string_view path = strip_query(to_sv(req.target()));

    if (path == "/v1/register") {
        if (req.method() != http::verb::post) {
            send_error(http::status::method_not_allowed, "method_not_allowed",
                       "Method not allowed", req_id, keep_alive);
            return;
        }
        auto tok = extract_bearer_token(req);
        if (!tok.has_value() ||
            !constant_time_equal(*tok, cfg_.bootstrap_secret)) {
            send_error(http::status::forbidden, "forbidden",
                       "Invalid bootstrap secret", req_id, keep_alive);
            return;
        }
        auto j = nlohmann::json::parse(req.body(), nullptr, false);
        if (j.is_discarded() || !j.is_object()) {
            send_error(http::status::bad_request, "bad_request",
                       "Body must be a JSON object", req_id, keep_alive);
            return;
        }
        if (!j.contains("device_id") || !j["device_id"].is_string() ||
            !j.contains("wg_p2p_pubkey") || !j["wg_p2p_pubkey"].is_string()) {
            send_error(http::status::bad_request, "bad_request",
                       "device_id and wg_p2p_pubkey strings are required",
                       req_id, keep_alive);
            return;
        }
        std::optional<std::string> ep_ip;
        std::optional<int> ep_port;
        if (j.contains("endpoint_ip") && !j["endpoint_ip"].is_null()) {
            if (!j["endpoint_ip"].is_string()) {
                send_error(http::status::bad_request, "bad_request",
                           "endpoint_ip must be a string", req_id, keep_alive);
                return;
            }
            ep_ip = j["endpoint_ip"].get<std::string>();
        }
        if (j.contains("endpoint_port") && !j["endpoint_port"].is_null()) {
            int p = 0;
            if (!parse_optional_port_int(j["endpoint_port"], &p)) {
                send_error(http::status::bad_request, "bad_request",
                           "endpoint_port must be an integer", req_id,
                           keep_alive);
                return;
            }
            ep_port = p;
        }

        RegisterResult res = store_.register_device(
            j["device_id"].get<std::string>(),
            j["wg_p2p_pubkey"].get<std::string>(), ep_ip, ep_port);
        if (!res.ok) {
            send_error(static_cast<http::status>(res.http_status),
                       res.error_code, res.error_message, req_id, keep_alive);
            return;
        }

        Snapshot snap{res.revision, res.peers};
        hub_.broadcast_snapshot(snap);

        nlohmann::json peers_arr = nlohmann::json::array();
        for (const auto &p : res.peers) {
            peers_arr.push_back(peer_to_json(p));
        }
        nlohmann::json resp = {
            {"schema_version", 1},
            {"device_id", res.device_id},
            {"assigned_ip", res.assigned_ip},
            {"bearer_token", res.bearer_token},
            {"revision", res.revision},
            {"peers", std::move(peers_arr)},
        };
        send_json(http::status::ok, resp, req_id, keep_alive);
        return;
    }

    if (path == "/v1/endpoint") {
        if (req.method() != http::verb::post) {
            send_error(http::status::method_not_allowed, "method_not_allowed",
                       "Method not allowed", req_id, keep_alive);
            return;
        }
        auto tok = extract_bearer_token(req);
        AuthResult auth = tok.has_value()
                              ? store_.authenticate_token(*tok)
                              : AuthResult{};
        if (!auth.ok) {
            send_error(http::status::forbidden, "forbidden",
                       "Invalid or revoked bearer token", req_id, keep_alive);
            return;
        }

        auto j = nlohmann::json::parse(req.body(), nullptr, false);
        if (j.is_discarded() || !j.is_object()) {
            send_error(http::status::bad_request, "bad_request",
                       "Body must be a JSON object", req_id, keep_alive);
            return;
        }

        std::optional<std::string> req_device_id;
        if (j.contains("device_id") && !j["device_id"].is_null()) {
            if (!j["device_id"].is_string()) {
                send_error(http::status::bad_request, "bad_request",
                           "device_id must be a string", req_id, keep_alive);
                return;
            }
            req_device_id = j["device_id"].get<std::string>();
            if (*req_device_id != auth.device_id) {
                send_error(http::status::forbidden, "device_mismatch",
                           "device_id does not match bearer token", req_id,
                           keep_alive);
                return;
            }
        }

        bool has_ip_key = j.contains("endpoint_ip");
        bool has_port_key = j.contains("endpoint_port");
        if (!has_ip_key && !has_port_key) {
            send_error(http::status::bad_request, "bad_request",
                       "endpoint_ip and endpoint_port are required", req_id,
                       keep_alive);
            return;
        }

        std::optional<std::string> ep_ip;
        std::optional<int> ep_port;
        if (has_ip_key && !j["endpoint_ip"].is_null()) {
            if (!j["endpoint_ip"].is_string()) {
                send_error(http::status::bad_request, "bad_request",
                           "endpoint_ip must be a string", req_id, keep_alive);
                return;
            }
            ep_ip = j["endpoint_ip"].get<std::string>();
        }
        if (has_port_key && !j["endpoint_port"].is_null()) {
            int p = 0;
            if (!parse_optional_port_int(j["endpoint_port"], &p)) {
                send_error(http::status::bad_request, "bad_request",
                           "endpoint_port must be an integer", req_id,
                           keep_alive);
                return;
            }
            ep_port = p;
        }

        if (!ep_ip.has_value() && !ep_port.has_value()) {
            send_error(http::status::unprocessable_entity, "invalid_endpoint",
                       "endpoint_ip and endpoint_port must be non-null", req_id,
                       keep_alive);
            return;
        }

        EndpointResult res = store_.update_endpoint(auth.device_id,
                                                    req_device_id, ep_ip,
                                                    ep_port);
        if (!res.ok) {
            send_error(static_cast<http::status>(res.http_status),
                       res.error_code, res.error_message, req_id, keep_alive);
            return;
        }

        hub_.broadcast_snapshot(store_.get_snapshot());

        nlohmann::json resp = {
            {"schema_version", 1},
            {"device_id", auth.device_id},
            {"revision", res.revision},
        };
        send_json(http::status::ok, resp, req_id, keep_alive);
        return;
    }

    if (path == "/v1/events") {
        if (req.method() != http::verb::get) {
            send_error(http::status::method_not_allowed, "method_not_allowed",
                       "Method not allowed", req_id, keep_alive);
            return;
        }
        auto tok = extract_bearer_token(req);
        AuthResult auth = tok.has_value()
                              ? store_.authenticate_token(*tok)
                              : AuthResult{};
        if (!auth.ok) {
            send_error(http::status::forbidden, "forbidden",
                       "Invalid or revoked bearer token", req_id, false);
            return;
        }

        std::optional<std::int64_t> last_event_id;
        auto lei_it = req.find("Last-Event-ID");
        if (lei_it != req.end()) {
            std::int64_t parsed = 0;
            if (!parse_nonneg_int64(to_sv(lei_it->value()), &parsed)) {
                send_error(http::status::bad_request, "bad_request",
                           "Invalid Last-Event-ID header", req_id, keep_alive);
                return;
            }
            last_event_id = parsed;
        }

        if (hub_.client_count() >= cfg_.max_sse_clients) {
            send_error(http::status::service_unavailable, "too_many_clients",
                       "Maximum SSE client limit reached", req_id, false);
            return;
        }

        auto sess = std::make_shared<SseSession>(
            std::move(socket_), hub_, store_, cfg_, std::move(auth.device_id),
            req_id, last_event_id);
        sess->start();
        return;
    }

    send_error(http::status::not_found, "not_found", "Unknown endpoint", req_id,
               keep_alive);
}

void HttpSession::send_json(http::status status, const nlohmann::json &body,
                            const std::string &req_id, bool keep_alive) {
    auto res = std::make_shared<http::response<http::string_body>>(status, 11);
    res->set(http::field::content_type, "application/json");
    res->set(http::field::cache_control, "no-store");
    res->set("X-Request-Id", req_id);
    res->keep_alive(keep_alive);
    res->body() = body.dump();
    res->prepare_payload();

    auto self = shared_from_this();
    http::async_write(
        socket_, *res,
        [self, res, keep_alive](const beast::error_code &ec,
                                std::size_t bytes_written) {
            (void)bytes_written;
            if (ec) {
                return;
            }
            if (keep_alive) {
                self->do_read();
            } else {
                beast::error_code sec;
                self->socket_.shutdown(stream_protocol::socket::shutdown_both,
                                       sec);
                self->socket_.close(sec);
            }
        });
}

void HttpSession::send_error(http::status status, const std::string &code,
                             const std::string &msg, const std::string &req_id,
                             bool keep_alive) {
    nlohmann::json err = {
        {"schema_version", 1},
        {"error", code},
        {"message", msg},
    };
    send_json(status, err, req_id, keep_alive);
}

} // namespace gcm
