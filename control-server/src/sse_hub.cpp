#include "sse_hub.hpp"

#include <chrono>
#include <iostream>
#include <utility>
#include <vector>

namespace gcm {

const SharedFrame &sse_ping_frame() {
    static const SharedFrame kPing =
        std::make_shared<const std::string>(": ping\n\n");
    return kPing;
}

const SharedFrame &sse_connected_frame() {
    static const SharedFrame kConnected =
        std::make_shared<const std::string>(": connected\n\n");
    return kConnected;
}

std::string format_snapshot_frame(const Snapshot &snap, const DnsPolicy &dns,
                                  int p2p_port) {
    return "id: " + std::to_string(snap.revision) + "\n"
           "event: snapshot\n"
           "data: " +
           snapshot_to_json(snap, &dns, p2p_port).dump() + "\n\n";
}

std::shared_ptr<SseHub> SseHub::create(asio::io_context &ioc,
                                       asio::any_io_executor db_exec,
                                       Store &store, const ServerConfig &cfg) {
    return std::make_shared<SseHub>(PassKey{}, ioc, std::move(db_exec), store,
                                    cfg);
}

SseHub::SseHub(PassKey, asio::io_context &ioc, asio::any_io_executor db_exec,
               Store &store, const ServerConfig &cfg)
    : io_exec_(ioc.get_executor()),
      db_exec_(std::move(db_exec)),
      store_(store),
      cfg_(cfg),
      poll_timer_(ioc),
      last_seen_revision_(store.current_revision().value_or(0)) {}

std::vector<std::shared_ptr<SseSession>> SseHub::snapshot_sessions() const {
    std::vector<std::shared_ptr<SseSession>> out;
    out.reserve(sessions_.size());
    for (const auto &[raw, sess] : sessions_) {
        (void)raw;
        out.push_back(sess);
    }
    return out;
}

std::size_t SseHub::device_client_count(const std::string &device_id) const {
    std::size_t count = 0;
    for (const auto &[raw, sess] : sessions_) {
        (void)raw;
        if (sess->device_id() == device_id) {
            ++count;
        }
    }
    return count;
}

void SseHub::add_session(const std::shared_ptr<SseSession> &sess,
                         std::int64_t initial_revision) {
    if (!sess) {
        return;
    }
    if (stopped_) {
        sess->close();
        return;
    }
    bool was_empty = sessions_.empty();
    sessions_.emplace(sess.get(), sess);
    if (was_empty) {
        last_seen_revision_ = initial_revision;
        arm_poll_timer();
    }
}

void SseHub::remove_session(SseSession *sess) {
    sessions_.erase(sess);
    if (sessions_.empty()) {
        poll_timer_.cancel();
    }
}

SharedFrame SseHub::cached_frame_for_revision(std::int64_t revision) const {
    if (cached_revision_.has_value() && *cached_revision_ == revision &&
        cached_frame_ != nullptr) {
        return cached_frame_;
    }
    return nullptr;
}

SharedFrame SseHub::get_or_cache_snapshot_frame(const Snapshot &snap) {
    if (auto cached = cached_frame_for_revision(snap.revision);
        cached != nullptr) {
        return cached;
    }
    auto frame = std::make_shared<const std::string>(
        format_snapshot_frame(snap, cfg_.dns, cfg_.p2p_port));
    if (!cached_revision_.has_value() || snap.revision >= *cached_revision_) {
        cached_revision_ = snap.revision;
        cached_frame_ = frame;
    }
    return frame;
}

void SseHub::note_revision(std::int64_t revision) {
    if (revision > last_seen_revision_) {
        last_seen_revision_ = revision;
    }
    if (cached_revision_.has_value() && revision > *cached_revision_) {
        cached_revision_.reset();
        cached_frame_.reset();
    }
}

void SseHub::broadcast_snapshot(const Snapshot &snap) {
    if (stopped_) {
        return;
    }
    if (sessions_.empty()) {
        note_revision(snap.revision);
        return;
    }
    if (snap.revision > last_seen_revision_) {
        last_seen_revision_ = snap.revision;
    }
    SharedFrame frame = get_or_cache_snapshot_frame(snap);
    auto targets = snapshot_sessions();
    for (const auto &sess : targets) {
        sess->enqueue_frame(frame);
    }
}

void SseHub::publish_mutation(const std::optional<Snapshot> &snap,
                              std::int64_t revision) {
    if (snap.has_value()) {
        broadcast_snapshot(*snap);
    } else if (!sessions_.empty()) {
        sync_from_db();
    } else {
        note_revision(revision);
    }
}

void SseHub::evict_device_sessions(
    const std::string &device_id,
    std::optional<std::string_view> keep_token_hash) {
    auto current = snapshot_sessions();
    for (const auto &sess : current) {
        if (sess->device_id() != device_id) {
            continue;
        }
        if (keep_token_hash.has_value() &&
            constant_time_equal_fixed(sess->token_hash(), *keep_token_hash)) {
            continue;
        }
        std::cerr << "sse_evict device=" << device_id
                  << " reason="
                  << (keep_token_hash.has_value() ? "token_rotated"
                                                  : "removed")
                  << "\n";
        sess->close();
    }
}

void SseHub::sync_from_db() {
    if (stopped_) {
        return;
    }
    if (sync_in_flight_) {
        sync_pending_ = true;
        return;
    }
    sync_in_flight_ = true;
    sync_pending_ = false;
    const std::int64_t expected_rev = last_seen_revision_;
    const bool has_sessions = !sessions_.empty();
    std::weak_ptr<SseHub> weak_self = weak_from_this();

    asio::post(db_exec_, [weak_self, expected_rev, has_sessions]() {
        auto self = weak_self.lock();
        if (!self) {
            return;
        }
        auto rev = self->store_.current_revision();
        std::optional<Snapshot> snap;
        if (rev.has_value() && has_sessions && *rev != expected_rev) {
            snap = self->store_.get_snapshot(true);
        }
        // Copy io_exec_ and drop strong ownership on db_exec_ before posting
        // with weak_self so SseHub cannot outlive teardown or destroy on the
        // wrong thread.
        auto io_exec = self->io_exec_;
        self.reset();
        asio::post(
            io_exec, [weak_self, rev, snap = std::move(snap)]() mutable {
                auto hub = weak_self.lock();
                if (!hub) {
                    return;
                }
                hub->sync_in_flight_ = false;
                if (hub->stopped_) {
                    hub->sync_pending_ = false;
                    return;
                }
                if (rev.has_value()) {
                    if (hub->sessions_.empty()) {
                        hub->note_revision(*rev);
                    } else if (snap.has_value()) {
                        if (snap->revision > hub->last_seen_revision_) {
                            auto current = hub->snapshot_sessions();
                            for (const auto &sess : current) {
                                auto it = snap->active_token_hashes.find(
                                    sess->device_id());
                                if (it == snap->active_token_hashes.end() ||
                                    !constant_time_equal_fixed(
                                        sess->token_hash(), it->second)) {
                                    std::cerr << "sse_evict device="
                                              << sess->device_id()
                                              << " reason=token_inactive\n";
                                    sess->close();
                                }
                            }
                            if (hub->sessions_.empty()) {
                                hub->note_revision(snap->revision);
                            } else {
                                hub->last_seen_revision_ = snap->revision;
                                hub->broadcast_snapshot(*snap);
                            }
                        }
                    } else if (*rev != hub->last_seen_revision_) {
                        hub->sync_pending_ = true;
                    }
                }
                if (hub->sync_pending_ && !hub->stopped_) {
                    hub->sync_pending_ = false;
                    hub->sync_from_db();
                }
            });
    });
}

void SseHub::stop_all() {
    stopped_ = true;
    sync_pending_ = false;
    poll_timer_.cancel();
    cached_revision_.reset();
    cached_frame_.reset();
    auto current = snapshot_sessions();
    sessions_.clear();
    for (const auto &sess : current) {
        sess->close();
    }
}

void SseHub::arm_poll_timer() {
    if (stopped_ || sessions_.empty()) {
        return;
    }
    poll_timer_.expires_after(std::chrono::seconds(1));
    poll_timer_.async_wait(
        [weak_self = weak_from_this()](const beast::error_code &ec) {
            auto self = weak_self.lock();
            if (ec || !self || self->stopped_ || self->sessions_.empty()) {
                return;
            }
            self->sync_from_db();
            if (!self->stopped_ && !self->sessions_.empty()) {
                self->arm_poll_timer();
            }
        });
}

SseSession::SseSession(stream_protocol::socket socket, SseHub &hub,
                       const ServerConfig &cfg, std::string device_id,
                       std::string token_hash, std::string request_id,
                       std::optional<std::int64_t> last_event_id)
    : socket_(std::move(socket)),
      hub_(hub),
      cfg_(cfg),
      device_id_(std::move(device_id)),
      token_hash_(std::move(token_hash)),
      request_id_(std::move(request_id)),
      last_event_id_(last_event_id),
      ping_timer_(socket_.get_executor()),
      max_age_timer_(socket_.get_executor()) {}

void SseSession::start(std::int64_t initial_revision,
                       SharedFrame initial_frame) {
    hub_.add_session(shared_from_this(), initial_revision);

    auto hdr = std::make_shared<const std::string>(
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-store, no-cache\r\n"
        "Content-Encoding: identity\r\n"
        "X-Accel-Buffering: no\r\n"
        "Connection: close\r\n"
        "X-Request-Id: " +
        request_id_ + "\r\n\r\n");
    enqueue_frame(std::move(hdr));

    if (!closed_) {
        if (initial_frame != nullptr &&
            (!last_event_id_.has_value() ||
             *last_event_id_ != initial_revision)) {
            enqueue_frame(std::move(initial_frame));
        } else {
            enqueue_frame(sse_connected_frame());
        }
    }
    if (!closed_) {
        schedule_ping();
        schedule_max_age();
    }
}

void SseSession::enqueue_frame(SharedFrame frame) {
    if (closed_ || !frame) {
        return;
    }
    if (queued_bytes_ + frame->size() > cfg_.max_sse_queue_bytes) {
        close();
        return;
    }
    queued_bytes_ += frame->size();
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
        [weak = weak_from_this()](const beast::error_code &ec) {
            auto self = weak.lock();
            if (ec || !self || self->closed_) {
                return;
            }
            self->enqueue_frame(sse_ping_frame());
            self->schedule_ping();
        });
}

void SseSession::schedule_max_age() {
    if (closed_ || cfg_.sse_max_age_sec <= 0) {
        return;
    }
    max_age_timer_.expires_after(std::chrono::seconds(cfg_.sse_max_age_sec));
    max_age_timer_.async_wait(
        [weak = weak_from_this()](const beast::error_code &ec) {
            auto self = weak.lock();
            if (ec || !self || self->closed_) {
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
    SharedFrame frame = write_queue_.front();
    asio::async_write(
        socket_, asio::buffer(*frame),
        [self = shared_from_this(), frame](const beast::error_code &ec,
                                           std::size_t bytes_written) {
            (void)bytes_written;
            if (ec || self->closed_) {
                self->writing_ = false;
                self->close();
                return;
            }
            std::size_t done = frame->size();
            if (!self->write_queue_.empty()) {
                self->write_queue_.pop_front();
            }
            self->queued_bytes_ = (self->queued_bytes_ >= done)
                                      ? (self->queued_bytes_ - done)
                                      : 0;
            self->do_write();
        });
}

} // namespace gcm
