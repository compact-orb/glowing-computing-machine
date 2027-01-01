#include "http_session.hpp"

#include <chrono>
#include <limits>
#include <utility>

#include "async_db_dispatch.hpp"
#include "crypto.hpp"

namespace gcm {
namespace {

constexpr std::size_t kMaxRequestBodyBytes = 64 * 1024;
constexpr int kHttpReadTimeoutSec = 15;

} // namespace

HttpSession::HttpSession(stream_protocol::socket socket, SseHub &hub,
                         const ServerConfig &cfg,
                         std::shared_ptr<HttpRouter> router,
                         std::shared_ptr<std::size_t> active_sessions)
    : socket_(std::move(socket)),
      hub_(hub),
      cfg_(cfg),
      router_(std::move(router)),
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
    // Bump io_gen_ so any already-queued expired timer callback delivered
    // with !ec after cancellation or keep-alive reuse cannot close an active
    // session.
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
    // Invalidate any queued !ec timer completion that raced with cancel().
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
                self->close();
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
                self->send_payload_too_large(req_id);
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
                        self->send_payload_too_large(req_id);
                        return;
                    }
                    if (bec) {
                        self->handle_read_error(bec, req_id, true);
                        return;
                    }
                    auto req = self->parser_->release();
                    self->dispatch_request(req, req_id);
                });
        });
}

void HttpSession::dispatch_request(const http::request<http::string_body> &req,
                                   const std::string &req_id) {
    auto self = shared_from_this();
    router_->handle_request(
        req, req_id, socket_.get_executor(),
        [self]() { return self->closed_; },
        [self](http::status status, const nlohmann::json &body,
               const std::string &rid, bool keep_alive, bool cleanse_body,
               std::string etag) {
            self->send_json(status, body, rid, keep_alive, cleanse_body, etag);
        },
        [self](SseUpgradeHandoff handoff) {
            if (self->closed_) {
                return;
            }
            self->closed_ = true;
            auto sess = std::make_shared<SseSession>(
                std::move(self->socket_), self->hub_, self->cfg_,
                std::move(handoff.device_id), std::move(handoff.token_hash),
                std::move(handoff.req_id), handoff.last_event_id);
            sess->start(handoff.initial_revision,
                        std::move(handoff.initial_frame));
        });
}

void HttpSession::send_json(http::status status, const nlohmann::json &body,
                            const std::string &req_id, bool keep_alive,
                            bool cleanse_body, const std::string &etag) {
    if (closed_) {
        return;
    }
    auto res = std::make_shared<http::response<http::string_body>>(status, 11);
    res->set(http::field::cache_control, "no-store");
    res->set("X-Request-Id", req_id);
    if (!etag.empty()) {
        res->set(http::field::etag, etag);
    }
    res->keep_alive(keep_alive);
    // RFC 9110 forbids a message body on 304 Not Modified responses, and
    // calling prepare_payload() would emit Content-Length: 0.
    if (status != http::status::not_modified) {
        res->set(http::field::content_type, "application/json");
        res->body() = body.dump();
        res->prepare_payload();
    }

    std::shared_ptr<StringCleanseGuard> body_guard;
    if (cleanse_body) {
        body_guard = std::make_shared<StringCleanseGuard>(&res->body());
    }

    const int timeout_ms = cfg_.http_write_timeout_ms > 0
                               ? cfg_.http_write_timeout_ms
                               : kDefaultHttpWriteTimeoutMs;
    arm_io_timer(std::chrono::milliseconds(timeout_ms));

    auto self = shared_from_this();
    http::async_write(
        socket_, *res,
        [self, res, body_guard, keep_alive](const beast::error_code &ec,
                                            std::size_t bytes_written) mutable {
            (void)bytes_written;
            self->cancel_io_timer();
            body_guard.reset();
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

void HttpSession::send_payload_too_large(const std::string &req_id) {
    send_error(http::status::payload_too_large, "payload_too_large",
               "Request body exceeds 64 KiB limit", req_id, false);
}

void HttpSession::send_error(http::status status, std::string_view code,
                             std::string_view msg, const std::string &req_id,
                             bool keep_alive) {
    nlohmann::json err = format_http_error_json(status, code, msg, req_id);
    send_json(status, err, req_id, keep_alive);
}

} // namespace gcm
