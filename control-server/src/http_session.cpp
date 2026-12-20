#include "http_session.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <iostream>
#include <limits>
#include <openssl/crypto.h>
#include <utility>
#include <vector>

namespace gcm {
namespace {

constexpr std::size_t kMaxRequestBodyBytes = 64 * 1024;
constexpr int kMaxJsonDepth = 16;
constexpr int kHttpReadTimeoutSec = 15;

struct DepthGuardSax : public nlohmann::json::json_sax_t {
    int depth = 0;

    bool check_enter() {
        return ++depth <= kMaxJsonDepth;
    }

    bool null() override { return true; }
    bool boolean(bool) override { return true; }
    bool number_integer(number_integer_t) override { return true; }
    bool number_unsigned(number_unsigned_t) override { return true; }
    bool number_float(number_float_t, const string_t &) override {
        return true;
    }
    bool string(string_t &) override { return true; }
    bool binary(binary_t &) override { return true; }
    bool start_object(std::size_t) override { return check_enter(); }
    bool end_object() override {
        --depth;
        return true;
    }
    bool start_array(std::size_t) override { return check_enter(); }
    bool end_array() override {
        --depth;
        return true;
    }
    bool key(string_t &) override { return true; }
    bool parse_error(std::size_t, const std::string &,
                     const nlohmann::json::exception &) override {
        return false;
    }
};

std::optional<nlohmann::json> parse_json_bounded(std::string_view body) {
    DepthGuardSax sax;
    if (!nlohmann::json::sax_parse(body, &sax,
                                   nlohmann::json::input_format_t::json,
                                   false)) {
        return std::nullopt;
    }
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        return std::nullopt;
    }
    return j;
}

std::string_view to_sv(beast::string_view sv) {
    return std::string_view(sv.data(), sv.size());
}

std::string format_snapshot_frame(const Snapshot &snap, const DnsPolicy &dns,
                                  int p2p_port) {
    return "id: " + std::to_string(snap.revision) + "\n"
           "event: snapshot\n"
           "data: " +
           snapshot_to_json(snap, &dns, p2p_port).dump() + "\n\n";
}

std::optional<std::string_view> extract_bearer_token(
    const http::request<http::string_body> &req) {
    auto it = req.find(http::field::authorization);
    if (it == req.end()) {
        return std::nullopt;
    }
    std::string_view hdr = to_sv(it->value());
    constexpr std::string_view kPrefix = "Bearer";
    if (hdr.size() <= kPrefix.size() + 1) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < kPrefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(hdr[i])) !=
            std::tolower(static_cast<unsigned char>(kPrefix[i]))) {
            return std::nullopt;
        }
    }
    if (hdr[kPrefix.size()] != ' ') {
        return std::nullopt;
    }
    std::string_view tok = hdr.substr(kPrefix.size() + 1);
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

bool parse_optional_endpoint_mode(const nlohmann::json &j, EndpointMode *out,
                                  std::string *err_msg) {
    if (!j.contains("endpoint_mode") || j["endpoint_mode"].is_null()) {
        *out = EndpointMode::kEpf;
        return true;
    }
    if (!j["endpoint_mode"].is_string()) {
        *err_msg = "endpoint_mode must be a string";
        return false;
    }
    auto parsed = parse_endpoint_mode(j["endpoint_mode"].get<std::string>());
    if (!parsed.has_value()) {
        *err_msg = "endpoint_mode must be 'epf' or 'direct'";
        return false;
    }
    *out = *parsed;
    return true;
}

bool parse_x_real_ip_ipv4(const http::request<http::string_body> &req,
                          std::string *out_ip, std::string *err_code,
                          std::string *err_msg) {
    if (req.count("X-Real-IP") > 1) {
        *err_code = "invalid_client_ip";
        *err_msg = "Duplicate X-Real-IP headers";
        return false;
    }
    auto it = req.find("X-Real-IP");
    if (it == req.end()) {
        *err_code = "missing_client_ip";
        *err_msg = "Missing X-Real-IP header";
        return false;
    }
    std::string_view raw = to_sv(it->value());
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) {
        raw.remove_suffix(1);
    }
    if (raw.empty()) {
        *err_code = "missing_client_ip";
        *err_msg = "Empty X-Real-IP header";
        return false;
    }
    constexpr std::string_view kV4Mapped = "::ffff:";
    if (raw.size() > kV4Mapped.size()) {
        bool match = true;
        for (std::size_t i = 0; i < kV4Mapped.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(raw[i])) !=
                kV4Mapped[i]) {
                match = false;
                break;
            }
        }
        if (match) {
            raw.remove_prefix(kV4Mapped.size());
        }
    }
    if (!parse_ipv4(raw)) {
        *err_code = "non_ipv4_client_ip";
        *err_msg = "Direct-WAN P2P requires an IPv4 client address";
        return false;
    }
    if (!is_public_unicast_ipv4(raw)) {
        *err_code = "non_public_client_ip";
        *err_msg = "Direct-WAN P2P requires a public unicast IPv4 address";
        return false;
    }
    *out_ip = std::string(raw);
    return true;
}

std::optional<std::string_view> extract_rate_limit_ip(
    const http::request<http::string_body> &req) {
    if (req.count("X-Real-IP") != 1) {
        return std::nullopt;
    }
    auto it = req.find("X-Real-IP");
    if (it == req.end()) {
        return std::nullopt;
    }
    std::string_view raw = to_sv(it->value());
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) {
        raw.remove_suffix(1);
    }
    constexpr std::size_t kMaxRateLimitIpBytes = 64;
    if (raw.empty() || raw.size() > kMaxRateLimitIpBytes) {
        return std::nullopt;
    }
    constexpr std::string_view kV4Mapped = "::ffff:";
    if (raw.size() > kV4Mapped.size()) {
        bool match = true;
        for (std::size_t i = 0; i < kV4Mapped.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(raw[i])) !=
                kV4Mapped[i]) {
                match = false;
                break;
            }
        }
        if (match) {
            raw.remove_prefix(kV4Mapped.size());
        }
    }
    return raw;
}

struct HttpError {
    http::status status;
    std::string code;
    std::string message;
};

void cleanse_string(std::string *s) {
    if (s != nullptr && !s->empty()) {
        OPENSSL_cleanse(s->data(), s->size());
        s->clear();
    }
}

} // namespace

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

ServerConfig::~ServerConfig() {
    if (!control_secret.empty()) {
        OPENSSL_cleanse(control_secret.data(), control_secret.size());
    }
    if (!bootstrap_secret.empty()) {
        OPENSSL_cleanse(bootstrap_secret.data(), bootstrap_secret.size());
    }
    if (control_secret_digest.has_value()) {
        OPENSSL_cleanse(control_secret_digest->data(),
                        control_secret_digest->size());
    }
    if (bootstrap_secret_digest.has_value()) {
        OPENSSL_cleanse(bootstrap_secret_digest->data(),
                        bootstrap_secret_digest->size());
    }
}

bool ServerConfig::prepare_secret_digests() {
    std::optional<Sha256Digest> next_ctrl;
    if (!control_secret.empty()) {
        Sha256Digest d{};
        if (!sha256_raw(control_secret, &d)) {
            return false;
        }
        next_ctrl = d;
        OPENSSL_cleanse(d.data(), d.size());
    }
    std::optional<Sha256Digest> next_boot;
    if (!bootstrap_secret.empty()) {
        Sha256Digest d{};
        if (!sha256_raw(bootstrap_secret, &d)) {
            if (next_ctrl.has_value()) {
                OPENSSL_cleanse(next_ctrl->data(), next_ctrl->size());
            }
            return false;
        }
        next_boot = d;
        OPENSSL_cleanse(d.data(), d.size());
    }
    if (control_secret_digest.has_value()) {
        OPENSSL_cleanse(control_secret_digest->data(),
                        control_secret_digest->size());
    }
    if (bootstrap_secret_digest.has_value()) {
        OPENSSL_cleanse(bootstrap_secret_digest->data(),
                        bootstrap_secret_digest->size());
    }
    control_secret_digest = next_ctrl;
    bootstrap_secret_digest = next_boot;
    if (next_ctrl.has_value()) {
        OPENSSL_cleanse(next_ctrl->data(), next_ctrl->size());
    }
    if (next_boot.has_value()) {
        OPENSSL_cleanse(next_boot->data(), next_boot->size());
    }
    return true;
}

SseHub::SseHub(asio::io_context &ioc, asio::any_io_executor db_exec,
               Store &store, const ServerConfig &cfg)
    : io_exec_(ioc.get_executor()),
      db_exec_(std::move(db_exec)),
      store_(store),
      cfg_(cfg),
      poll_timer_(ioc),
      last_seen_revision_(store.current_revision().value_or(0)) {}

std::size_t SseHub::device_client_count(const std::string &device_id) const {
    std::size_t count = 0;
    for (const auto &sess : sessions_) {
        if (sess->device_id() == device_id) {
            ++count;
        }
    }
    return count;
}

void SseHub::add_session(const std::shared_ptr<SseSession> &sess,
                         std::int64_t initial_revision) {
    if (stopped_) {
        sess->close();
        return;
    }
    bool was_empty = sessions_.empty();
    sessions_.insert(sess);
    if (was_empty) {
        last_seen_revision_ = initial_revision;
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
    std::vector<std::shared_ptr<SseSession>> targets(sessions_.begin(),
                                                     sessions_.end());
    for (const auto &sess : targets) {
        sess->enqueue_frame(frame);
    }
}

void SseHub::evict_device_sessions(
    const std::string &device_id,
    std::optional<std::string_view> keep_token_hash) {
    std::vector<std::shared_ptr<SseSession>> current(sessions_.begin(),
                                                     sessions_.end());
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

    asio::post(db_exec_, [this, expected_rev, has_sessions]() {
        auto rev = store_.current_revision();
        std::optional<Snapshot> snap;
        if (rev.has_value() && has_sessions && *rev != expected_rev) {
            snap = store_.get_snapshot(true);
        }
        asio::post(io_exec_, [this, rev, snap = std::move(snap)]() mutable {
            sync_in_flight_ = false;
            if (stopped_) {
                sync_pending_ = false;
                return;
            }
            if (rev.has_value()) {
                if (sessions_.empty()) {
                    note_revision(*rev);
                } else if (snap.has_value()) {
                    if (snap->revision > last_seen_revision_) {
                        std::vector<std::shared_ptr<SseSession>> current(
                            sessions_.begin(), sessions_.end());
                        for (const auto &sess : current) {
                            auto it = snap->active_token_hashes.find(
                                sess->device_id());
                            if (it == snap->active_token_hashes.end() ||
                                !constant_time_equal_fixed(sess->token_hash(),
                                                           it->second)) {
                                std::cerr << "sse_evict device="
                                          << sess->device_id()
                                          << " reason=token_inactive\n";
                                sess->close();
                            }
                        }
                        if (sessions_.empty()) {
                            note_revision(snap->revision);
                        } else {
                            last_seen_revision_ = snap->revision;
                            broadcast_snapshot(*snap);
                        }
                    }
                } else if (*rev != last_seen_revision_) {
                    sync_pending_ = true;
                }
            }
            if (sync_pending_ && !stopped_) {
                sync_pending_ = false;
                sync_from_db();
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
    std::vector<std::shared_ptr<SseSession>> current(sessions_.begin(),
                                                     sessions_.end());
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
    poll_timer_.async_wait([this](const beast::error_code &ec) {
        if (ec || stopped_ || sessions_.empty()) {
            return;
        }
        sync_from_db();
        if (!stopped_ && !sessions_.empty()) {
            arm_poll_timer();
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
      read_timer_(socket_.get_executor()),
      active_sessions_(std::move(active_sessions)) {
    if (active_sessions_) {
        ++(*active_sessions_);
    }
}

HttpSession::~HttpSession() {
    cancel_read_timer();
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
    cancel_read_timer();
    beast::error_code sec;
    socket_.shutdown(stream_protocol::socket::shutdown_both, sec);
    socket_.close(sec);
}

void HttpSession::arm_read_timer() {
    const std::uint64_t gen = ++read_gen_;
    read_timer_.expires_after(std::chrono::seconds(kHttpReadTimeoutSec));
    read_timer_.async_wait(
        [weak = weak_from_this(), gen](const beast::error_code &ec) {
            if (ec) {
                return;
            }
            if (auto self = weak.lock()) {
                if (self->closed_ || self->read_gen_ != gen) {
                    return;
                }
                self->close();
            }
        });
}

void HttpSession::cancel_read_timer() {
    ++read_gen_;
    read_timer_.cancel();
}

void HttpSession::do_read() {
    if (closed_) {
        return;
    }
    parser_.emplace();
    parser_->body_limit(std::numeric_limits<std::uint64_t>::max());
    arm_read_timer();

    auto self = shared_from_this();
    http::async_read_header(
        socket_, buffer_, *parser_,
        [self](const beast::error_code &ec, std::size_t bytes_read) {
            (void)bytes_read;
            if (self->closed_) {
                return;
            }
            if (ec == http::error::end_of_stream) {
                self->cancel_read_timer();
                beast::error_code sec;
                self->socket_.shutdown(stream_protocol::socket::shutdown_send,
                                       sec);
                self->socket_.close(sec);
                return;
            }
            if (ec) {
                self->cancel_read_timer();
                if (ec.category() ==
                    http::make_error_code(http::error::bad_method).category()) {
                    self->send_error(http::status::bad_request, "bad_request",
                                     "Malformed HTTP request",
                                     sanitize_request_id(""), false);
                } else {
                    beast::error_code sec;
                    self->socket_.shutdown(
                        stream_protocol::socket::shutdown_both, sec);
                    self->socket_.close(sec);
                }
                return;
            }

            const auto &hdrs = self->parser_->get();
            const std::string req_id =
                sanitize_request_id(to_sv(hdrs["X-Request-Id"]));
            auto ctrl_it = hdrs.find("X-Control-Secret");
            const bool ctrl_ok =
                ctrl_it != hdrs.end() &&
                (self->cfg_.control_secret_digest.has_value()
                     ? constant_time_equal_prehashed(
                           to_sv(ctrl_it->value()),
                           *self->cfg_.control_secret_digest)
                     : constant_time_equal(to_sv(ctrl_it->value()),
                                           self->cfg_.control_secret));
            if (!ctrl_ok) {
                self->cancel_read_timer();
                self->send_error(http::status::forbidden, "forbidden",
                                 "Invalid X-Control-Secret", req_id, false);
                return;
            }

            auto cl = self->parser_->content_length();
            if (cl.has_value() && *cl > kMaxRequestBodyBytes) {
                self->cancel_read_timer();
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
                    self->cancel_read_timer();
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
                        if (bec != http::error::end_of_stream &&
                            bec != http::error::partial_message &&
                            bec.category() ==
                                http::make_error_code(http::error::bad_method)
                                    .category()) {
                            self->send_error(http::status::bad_request,
                                             "bad_request",
                                             "Malformed HTTP request", req_id,
                                             false);
                        } else {
                            beast::error_code sec;
                            self->socket_.shutdown(
                                stream_protocol::socket::shutdown_both, sec);
                            self->socket_.close(sec);
                        }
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
        tok.has_value() &&
        (cfg_.bootstrap_secret_digest.has_value()
             ? constant_time_equal_prehashed(*tok,
                                             *cfg_.bootstrap_secret_digest)
             : constant_time_equal(*tok, cfg_.bootstrap_secret));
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
    EndpointMode ep_mode = EndpointMode::kEpf;
    std::string mode_err;
    if (!parse_optional_endpoint_mode(j, &ep_mode, &mode_err)) {
        send_error(http::status::bad_request, "bad_request", mode_err, req_id,
                   keep_alive);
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
                       "endpoint_port must be an integer", req_id, keep_alive);
            return;
        }
        ep_port = p;
    }
    if (ep_mode == EndpointMode::kDirect) {
        if (ep_ip.has_value()) {
            send_error(http::status::unprocessable_entity, "invalid_endpoint",
                       "endpoint_ip must be omitted or null in direct mode",
                       req_id, keep_alive);
            return;
        }
        if (ep_port.has_value()) {
            if (*ep_port < 1 || *ep_port > 65535) {
                send_error(http::status::unprocessable_entity,
                           "invalid_endpoint", "Invalid endpoint port", req_id,
                           keep_alive);
                return;
            }
            std::string ip_val, ip_code, ip_msg;
            if (!parse_x_real_ip_ipv4(req, &ip_val, &ip_code, &ip_msg)) {
                send_error(http::status::unprocessable_entity, ip_code, ip_msg,
                           req_id, keep_alive);
                return;
            }
            ep_ip = std::move(ip_val);
        }
    }

    std::string device_id = j["device_id"].get<std::string>();
    std::string wg_pubkey = j["wg_p2p_pubkey"].get<std::string>();
    auto self = shared_from_this();
    auto io_exec = socket_.get_executor();

    asio::post(
        db_exec_,
        [self, io_exec, device_id = std::move(device_id),
         wg_pubkey = std::move(wg_pubkey), ep_ip = std::move(ep_ip), ep_port,
         ep_mode, req_id, keep_alive]() mutable {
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

void HttpSession::handle_endpoint(const http::request<http::string_body> &req,
                                  const std::string &req_id, bool keep_alive) {
    if (req.method() != http::verb::post) {
        send_error(http::status::method_not_allowed, "method_not_allowed",
                   "Method not allowed", req_id, keep_alive);
        return;
    }
    auto tok = extract_bearer_token(req);
    if (!tok.has_value()) {
        send_error(http::status::unauthorized, "invalid_token",
                   "Invalid or removed bearer token", req_id, keep_alive);
        return;
    }

    std::string bearer_token(*tok);
    std::optional<HttpError> pre_device_err;
    std::optional<HttpError> post_device_err;
    std::optional<std::string> req_device_id;
    EndpointMode ep_mode = EndpointMode::kEpf;
    std::optional<std::string> ep_ip;
    std::optional<int> ep_port;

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
            std::string mode_err;
            if (!parse_optional_endpoint_mode(j, &ep_mode, &mode_err)) {
                post_device_err = HttpError{http::status::bad_request,
                                            "bad_request", mode_err};
            }
        }
        if (!pre_device_err.has_value() && !post_device_err.has_value()) {
            bool has_ip_key = j.contains("endpoint_ip");
            bool has_port_key = j.contains("endpoint_port");
            if (has_ip_key && !j["endpoint_ip"].is_null()) {
                if (!j["endpoint_ip"].is_string()) {
                    post_device_err =
                        HttpError{http::status::bad_request, "bad_request",
                                  "endpoint_ip must be a string"};
                } else {
                    ep_ip = j["endpoint_ip"].get<std::string>();
                }
            }
            if (!post_device_err.has_value() && has_port_key &&
                !j["endpoint_port"].is_null()) {
                int p = 0;
                if (!parse_optional_port_int(j["endpoint_port"], &p)) {
                    post_device_err =
                        HttpError{http::status::bad_request, "bad_request",
                                  "endpoint_port must be an integer"};
                } else {
                    ep_port = p;
                }
            }
            if (!post_device_err.has_value()) {
                if (ep_mode == EndpointMode::kDirect) {
                    if (ep_ip.has_value()) {
                        post_device_err = HttpError{
                            http::status::unprocessable_entity,
                            "invalid_endpoint",
                            "endpoint_ip must be omitted or null in direct "
                            "mode"};
                    } else if (!ep_port.has_value() || *ep_port < 1 ||
                               *ep_port > 65535) {
                        post_device_err = HttpError{
                            http::status::unprocessable_entity,
                            "invalid_endpoint",
                            "Valid endpoint_port is required in direct mode"};
                    } else {
                        std::string ip_val, ip_code, ip_msg;
                        if (!parse_x_real_ip_ipv4(req, &ip_val, &ip_code,
                                                  &ip_msg)) {
                            post_device_err = HttpError{
                                http::status::unprocessable_entity, ip_code,
                                ip_msg};
                        } else {
                            ep_ip = std::move(ip_val);
                        }
                    }
                } else {
                    if (!has_ip_key && !has_port_key) {
                        post_device_err = HttpError{
                            http::status::bad_request, "bad_request",
                            "endpoint_ip and endpoint_port are required"};
                    } else if (!ep_ip.has_value() || !ep_port.has_value()) {
                        post_device_err = HttpError{
                            http::status::unprocessable_entity,
                            "invalid_endpoint",
                            "endpoint_ip and endpoint_port must be non-null"};
                    }
                }
            }
        }
    }

    auto self = shared_from_this();
    auto io_exec = socket_.get_executor();
    const bool had_clients = hub_.client_count() > 0;

    asio::post(
        db_exec_,
        [self, io_exec, bearer_token = std::move(bearer_token),
         pre_device_err = std::move(pre_device_err),
         post_device_err = std::move(post_device_err),
         req_device_id = std::move(req_device_id), ep_mode,
         ep_ip = std::move(ep_ip), ep_port, had_clients, req_id,
         keep_alive]() mutable {
            EndpointAuthResult auth =
                self->store_.authenticate_token_for_endpoint(bearer_token);
            cleanse_string(&bearer_token);

            std::optional<HttpError> err;
            EndpointResult res;
            std::optional<Snapshot> snap;

            if (!auth.ok) {
                err = HttpError{http::status::unauthorized, "invalid_token",
                                "Invalid or removed bearer token"};
            } else if (!self->limiter_.consume_device(auth.device_id)) {
                err = HttpError{http::status::too_many_requests, "rate_limited",
                                "Too many requests"};
            } else if (pre_device_err.has_value()) {
                err = std::move(pre_device_err);
            } else if (req_device_id.has_value() &&
                       *req_device_id != auth.device_id) {
                err = HttpError{http::status::forbidden, "device_mismatch",
                                "device_id does not match bearer token"};
            } else if (post_device_err.has_value()) {
                err = std::move(post_device_err);
            } else {
                std::string ep_code, ep_msg;
                if (!validate_endpoint(ep_ip, ep_port, ep_mode, &ep_code,
                                       &ep_msg)) {
                    err = HttpError{http::status::unprocessable_entity,
                                    std::move(ep_code), std::move(ep_msg)};
                } else if (auth.endpoint_ip == ep_ip &&
                           auth.endpoint_port == ep_port &&
                           auth.endpoint_mode ==
                               endpoint_mode_to_string(ep_mode)) {
                    if (!auth.revision.has_value()) {
                        err = HttpError{http::status::internal_server_error,
                                        "db_error",
                                        "Failed to read meta.revision"};
                    } else {
                        res.ok = true;
                        res.changed = false;
                        res.http_status = 200;
                        res.revision = *auth.revision;
                        res.resolved_ip = ep_ip;
                        res.resolved_port = ep_port;
                    }
                } else {
                    res = self->store_.update_endpoint(
                        auth.device_id, auth.token_hash, req_device_id, ep_ip,
                        ep_port, ep_mode);
                    if (!res.ok) {
                        err = HttpError{
                            static_cast<http::status>(res.http_status),
                            res.error_code, res.error_message};
                    } else if (res.changed && had_clients) {
                        snap = self->store_.get_snapshot(false);
                    }
                }
            }

            asio::post(
                io_exec,
                [self, err = std::move(err),
                 device_id = std::move(auth.device_id), res = std::move(res),
                 snap = std::move(snap), req_id, keep_alive]() mutable {
                    if (self->closed_) {
                        return;
                    }
                    if (err.has_value()) {
                        self->send_error(err->status, err->code, err->message,
                                         req_id, keep_alive);
                        return;
                    }
                    if (res.changed) {
                        if (snap.has_value()) {
                            self->hub_.broadcast_snapshot(*snap);
                        } else if (self->hub_.client_count() > 0) {
                            self->hub_.sync_from_db();
                        } else {
                            self->hub_.note_revision(res.revision);
                        }
                    }
                    nlohmann::json resp = {
                        {"schema_version", 1},
                        {"device_id", device_id},
                        {"revision", res.revision},
                        {"endpoint_ip", res.resolved_ip.has_value()
                                            ? nlohmann::json(*res.resolved_ip)
                                            : nlohmann::json(nullptr)},
                        {"endpoint_port",
                         res.resolved_port.has_value()
                             ? nlohmann::json(*res.resolved_port)
                             : nlohmann::json(nullptr)},
                    };
                    self->send_json(http::status::ok, resp, req_id, keep_alive);
                });
        });
}

void HttpSession::handle_events(const http::request<http::string_body> &req,
                                const std::string &req_id, bool keep_alive) {
    if (req.method() != http::verb::get) {
        send_error(http::status::method_not_allowed, "method_not_allowed",
                   "Method not allowed", req_id, keep_alive);
        return;
    }
    auto tok = extract_bearer_token(req);
    if (!tok.has_value()) {
        send_error(http::status::unauthorized, "invalid_token",
                   "Invalid or removed bearer token", req_id, false);
        return;
    }

    std::string bearer_token(*tok);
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

    auto self = shared_from_this();
    auto io_exec = socket_.get_executor();
    const std::optional<std::int64_t> cached_rev = hub_.cached_revision();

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
                        if (self->hub_.client_count() >=
                                self->cfg_.max_sse_clients ||
                            self->hub_.device_client_count(auth.device_id) >=
                                2) {
                            self->send_error(http::status::service_unavailable,
                                             "too_many_clients",
                                             "Maximum SSE client limit reached",
                                             req_id, false);
                            return;
                        }
                        std::int64_t rev = retry_snap->revision;
                        SharedFrame frame;
                        if (!last_event_id.has_value() ||
                            *last_event_id != rev) {
                            frame = self->hub_.get_or_cache_snapshot_frame(
                                *retry_snap);
                        }
                        auto sess = std::make_shared<SseSession>(
                            std::move(self->socket_), self->hub_, self->cfg_,
                            std::move(auth.device_id),
                            std::move(auth.token_hash), req_id, last_event_id);
                        sess->start(rev, std::move(frame));
                    });
            });
    };

    asio::post(
        db_exec_,
        [self, io_exec, retry_snapshot = std::move(retry_snapshot),
         bearer_token = std::move(bearer_token), last_event_id,
         bad_last_event_id, cached_rev, req_id, keep_alive]() mutable {
            AuthResult auth = self->store_.authenticate_token(bearer_token);
            cleanse_string(&bearer_token);

            std::optional<HttpError> err;
            bool err_keep_alive = false;
            std::int64_t initial_revision = 0;
            std::optional<Snapshot> snap;

            if (!auth.ok) {
                err = HttpError{http::status::unauthorized, "invalid_token",
                                "Invalid or removed bearer token"};
            } else if (!self->limiter_.consume_device(auth.device_id)) {
                err = HttpError{http::status::too_many_requests, "rate_limited",
                                "Too many requests"};
            } else if (bad_last_event_id) {
                err = HttpError{http::status::bad_request, "bad_request",
                                "Invalid Last-Event-ID header"};
                err_keep_alive = keep_alive;
            } else {
                auto rev = self->store_.current_revision();
                if (!rev.has_value()) {
                    err = HttpError{http::status::internal_server_error,
                                    "db_error", "Failed to read snapshot"};
                } else {
                    initial_revision = *rev;
                    const bool need_frame =
                        !last_event_id.has_value() ||
                        *last_event_id != initial_revision;
                    const bool cache_hit_expected =
                        cached_rev.has_value() &&
                        *cached_rev == initial_revision;
                    if (need_frame && !cache_hit_expected) {
                        snap = self->store_.get_snapshot(false);
                        if (!snap.has_value()) {
                            err = HttpError{http::status::internal_server_error,
                                            "db_error",
                                            "Failed to read snapshot"};
                        } else {
                            initial_revision = snap->revision;
                        }
                    }
                    if (!err.has_value()) {
                        auto active = self->store_.is_token_active(
                            auth.device_id, auth.token_hash);
                        if (!active.has_value()) {
                            err = HttpError{http::status::internal_server_error,
                                            "db_error",
                                            "Failed to verify bearer token"};
                            snap.reset();
                        } else if (!*active) {
                            err = HttpError{http::status::unauthorized,
                                            "invalid_token",
                                            "Invalid or removed bearer token"};
                            snap.reset();
                        }
                    }
                }
            }

            asio::post(
                io_exec,
                [self, retry_snapshot = std::move(retry_snapshot),
                 err = std::move(err), err_keep_alive, auth = std::move(auth),
                 initial_revision, snap = std::move(snap), last_event_id,
                 req_id]() mutable {
                    if (self->closed_ || self->hub_.is_stopped()) {
                        return;
                    }
                    if (err.has_value()) {
                        self->send_error(err->status, err->code, err->message,
                                         req_id, err_keep_alive);
                        return;
                    }
                    if (self->hub_.client_count() >=
                            self->cfg_.max_sse_clients ||
                        self->hub_.device_client_count(auth.device_id) >= 2) {
                        self->send_error(http::status::service_unavailable,
                                         "too_many_clients",
                                         "Maximum SSE client limit reached",
                                         req_id, false);
                        return;
                    }
                    const bool need_frame =
                        !last_event_id.has_value() ||
                        *last_event_id != initial_revision;
                    SharedFrame initial_frame;
                    if (need_frame) {
                        if (snap.has_value()) {
                            initial_frame =
                                self->hub_.get_or_cache_snapshot_frame(*snap);
                        } else {
                            initial_frame =
                                self->hub_.cached_frame_for_revision(
                                    initial_revision);
                        }
                        if (!initial_frame) {
                            retry_snapshot(std::move(auth));
                            return;
                        }
                    }
                    auto sess = std::make_shared<SseSession>(
                        std::move(self->socket_), self->hub_, self->cfg_,
                        std::move(auth.device_id), std::move(auth.token_hash),
                        req_id, last_event_id);
                    sess->start(initial_revision, std::move(initial_frame));
                });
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
    auto tok = extract_bearer_token(req);
    if (!tok.has_value()) {
        send_error(http::status::unauthorized, "invalid_token",
                   "Invalid or removed bearer token", req_id, keep_alive);
        return;
    }

    std::string bearer_token(*tok);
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

    auto self = shared_from_this();
    auto io_exec = socket_.get_executor();
    const bool had_clients = hub_.client_count() > 0;

    asio::post(
        db_exec_,
        [self, io_exec, bearer_token = std::move(bearer_token),
         pre_device_err = std::move(pre_device_err),
         req_device_id = std::move(req_device_id), had_clients, req_id,
         keep_alive]() mutable {
            AuthResult auth = self->store_.authenticate_token(bearer_token);
            cleanse_string(&bearer_token);

            std::optional<HttpError> err;
            RemoveResult res;
            std::optional<Snapshot> snap;

            if (!auth.ok) {
                err = HttpError{http::status::unauthorized, "invalid_token",
                                "Invalid or removed bearer token"};
            } else if (!self->limiter_.consume_device(auth.device_id)) {
                err = HttpError{http::status::too_many_requests, "rate_limited",
                                "Too many requests"};
            } else if (pre_device_err.has_value()) {
                err = std::move(pre_device_err);
            } else if (req_device_id.has_value() &&
                       *req_device_id != auth.device_id) {
                err = HttpError{http::status::forbidden, "device_mismatch",
                                "device_id does not match bearer token"};
            } else {
                res = self->store_.remove_device(auth.device_id,
                                                 auth.token_hash);
                if (!res.ok) {
                    err = HttpError{static_cast<http::status>(res.http_status),
                                    res.error_code, res.error_message};
                } else if (had_clients) {
                    snap = self->store_.get_snapshot(false);
                }
            }

            asio::post(
                io_exec,
                [self, err = std::move(err),
                 device_id = std::move(auth.device_id), res = std::move(res),
                 snap = std::move(snap), req_id, keep_alive]() mutable {
                    if (self->closed_) {
                        return;
                    }
                    if (err.has_value()) {
                        self->send_error(err->status, err->code, err->message,
                                         req_id, keep_alive);
                        return;
                    }
                    self->hub_.evict_device_sessions(device_id, std::nullopt);
                    if (snap.has_value()) {
                        self->hub_.broadcast_snapshot(*snap);
                    } else if (self->hub_.client_count() > 0) {
                        self->hub_.sync_from_db();
                    } else {
                        self->hub_.note_revision(res.revision);
                    }
                    std::cerr << "unregister req=" << req_id
                              << " device=" << device_id
                              << " ip=" << res.assigned_ip
                              << " pub=" << res.pubkey_prefix
                              << " rev=" << res.revision << "\n";
                    nlohmann::json resp = {
                        {"schema_version", 1},
                        {"removed", device_id},
                        {"revision", res.revision},
                    };
                    self->send_json(http::status::ok, resp, req_id, keep_alive);
                });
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

    auto self = shared_from_this();
    http::async_write(
        socket_, *res,
        [self, res, keep_alive, cleanse_body](const beast::error_code &ec,
                                              std::size_t bytes_written) {
            (void)bytes_written;
            if (cleanse_body && !res->body().empty()) {
                OPENSSL_cleanse(res->body().data(), res->body().size());
                res->body().clear();
            }
            if (ec || self->closed_) {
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
    std::cerr << "http_error req=" << req_id
              << " status=" << static_cast<unsigned>(status)
              << " error=" << code << " msg=" << msg << "\n";
    nlohmann::json err = {
        {"schema_version", 1},
        {"error", code},
        {"message", msg},
    };
    send_json(status, err, req_id, keep_alive);
}

} // namespace gcm
