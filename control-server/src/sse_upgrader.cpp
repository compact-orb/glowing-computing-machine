#include "sse_upgrader.hpp"

#include <cstddef>
#include <utility>

#include "http_parsing.hpp"

namespace gcm {
namespace {

// Allow one active SSE stream plus one overlapping reconnect per device.
constexpr std::size_t kMaxSseStreamsPerDevice = 2;

} // namespace

std::shared_ptr<SseUpgrader> SseUpgrader::create(asio::any_io_executor db_exec,
                                                 Store &store, SseHub &hub,
                                                 const ServerConfig &cfg,
                                                 KeyedRateLimiter &limiter) {
    return std::make_shared<SseUpgrader>(PassKey{}, std::move(db_exec), store,
                                         hub, cfg, limiter);
}

SseUpgrader::SseUpgrader(PassKey, asio::any_io_executor db_exec, Store &store,
                         SseHub &hub, const ServerConfig &cfg,
                         KeyedRateLimiter &limiter)
    : db_exec_(std::move(db_exec)),
      store_(store),
      hub_(hub),
      cfg_(cfg),
      limiter_(limiter) {}

std::optional<std::string_view> SseUpgrader::check_sse_capacity(
    const std::string &device_id) const {
    if (hub_.client_count() >= cfg_.max_sse_clients) {
        return std::string_view("Maximum SSE client limit reached");
    }
    if (hub_.device_client_count(device_id) >= kMaxSseStreamsPerDevice) {
        return std::string_view("Maximum SSE streams per device reached");
    }
    return std::nullopt;
}

SseUpgrader::SseUpgradeStatus SseUpgrader::upgrade_to_sse(
    AuthResult &auth, std::int64_t initial_revision,
    const std::optional<Snapshot> &snap,
    std::optional<std::int64_t> last_event_id, const std::string &req_id,
    const HttpResponseSink &respond, const SseHandoffCallback &handoff) const {
    if (auto cap_msg = check_sse_capacity(auth.device_id);
        cap_msg.has_value()) {
        emit_http_error(respond, http::status::service_unavailable,
                        "too_many_clients", *cap_msg, req_id, false);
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
    handoff(SseUpgradeHandoff{
        std::move(auth.device_id),
        std::move(auth.token_hash),
        req_id,
        last_event_id,
        initial_revision,
        std::move(initial_frame),
    });
    return SseUpgradeStatus::kUpgraded;
}

void SseUpgrader::retry_sse_snapshot(AuthResult auth,
                                     std::optional<std::int64_t> last_event_id,
                                     const std::string &req_id,
                                     asio::any_io_executor io_exec,
                                     CancelCheck is_cancelled,
                                     HttpResponseSink respond,
                                     SseHandoffCallback handoff) const {
    // Cache-miss fallback: re-read the snapshot on db_exec_ and re-check
    // is_token_active because the device may have been removed or rotated
    // across the io_exec/db_exec_ hop before SseHub tracks this session.
    struct RetryOutcome {
        AuthResult auth;
        std::optional<Snapshot> snap;
        std::optional<HttpError> err;
    };

    dispatch_db_work(
        db_exec_, std::move(io_exec), hub_, /*check_hub_stopped=*/true,
        std::move(is_cancelled),
        [weak_self = weak_from_this(),
         auth = std::move(auth)]() mutable -> RetryOutcome {
            RetryOutcome out;
            auto self = weak_self.lock();
            if (!self) {
                return out;
            }
            out.auth = std::move(auth);
            out.snap = self->store_.get_snapshot(false);
            if (!out.snap.has_value()) {
                out.err = make_db_error("Failed to read snapshot");
            } else {
                auto active = self->store_.is_token_active(out.auth.device_id,
                                                           out.auth.token_hash);
                if (!active.has_value()) {
                    out.err = make_db_error("Failed to verify bearer token");
                } else if (!*active) {
                    out.err = make_invalid_token_error();
                }
            }
            return out;
        },
        [weak_self = weak_from_this(), last_event_id, req_id,
         respond = std::move(respond),
         handoff = std::move(handoff)](RetryOutcome out) mutable {
            auto self = weak_self.lock();
            if (!self) {
                return;
            }
            if (out.err.has_value()) {
                emit_http_error(respond, *out.err, req_id, false);
                return;
            }
            self->upgrade_to_sse(out.auth, out.snap->revision, out.snap,
                                 last_event_id, req_id, respond, handoff);
        });
}

void SseUpgrader::handle_events(const http::request<http::string_body> &req,
                                const std::string &req_id, bool keep_alive,
                                asio::any_io_executor io_exec,
                                CancelCheck is_cancelled,
                                HttpResponseSink respond,
                                SseHandoffCallback handoff) const {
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

    const std::optional<std::int64_t> cached_rev = hub_.cached_revision();

    dispatch_authenticated_db(
        db_exec_, io_exec, store_, hub_, limiter_, req, req_id,
        /*unauth_keep_alive=*/false, /*check_hub_stopped=*/true, is_cancelled,
        respond,
        [](Store &store, std::string_view token) {
            return store.authenticate_token_with_revision(token);
        },
        [weak_self = weak_from_this(), last_event_id, bad_last_event_id,
         cached_rev, keep_alive](AuthResult &auth,
                                 std::optional<HttpError> &err,
                                 bool &err_keep_alive) -> EventsDbOutcome {
            EventsDbOutcome out;
            auto self = weak_self.lock();
            if (!self) {
                return out;
            }
            if (bad_last_event_id) {
                err = HttpError{http::status::bad_request, "bad_request",
                                "Invalid Last-Event-ID header"};
                err_keep_alive = keep_alive;
            } else if (!auth.revision.has_value()) {
                err = make_db_error("Failed to read snapshot");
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
                        err = make_db_error("Failed to read snapshot");
                    } else {
                        out.initial_revision = out.snap->revision;
                    }
                }
            }
            return out;
        },
        [weak_self = weak_from_this(), last_event_id, req_id, io_exec,
         is_cancelled, respond, handoff = std::move(handoff)](
            AuthResult auth, EventsDbOutcome outcome) mutable {
            auto self = weak_self.lock();
            if (!self) {
                return;
            }
            // A concurrent update can advance or evict the cached frame
            // between db_exec_ and io_exec; retry with a fresh snapshot.
            if (self->upgrade_to_sse(auth, outcome.initial_revision,
                                     outcome.snap, last_event_id, req_id,
                                     respond, handoff) ==
                SseUpgradeStatus::kCacheMiss) {
                self->retry_sse_snapshot(std::move(auth), last_event_id, req_id,
                                         std::move(io_exec),
                                         std::move(is_cancelled),
                                         std::move(respond),
                                         std::move(handoff));
            }
        });
}

} // namespace gcm
