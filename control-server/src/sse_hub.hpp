#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>

#include "server_config.hpp"
#include "store.hpp"

namespace gcm {

namespace asio = boost::asio;
namespace beast = boost::beast;
using stream_protocol = asio::local::stream_protocol;

using SharedFrame = std::shared_ptr<const std::string>;

const SharedFrame &sse_ping_frame();
const SharedFrame &sse_connected_frame();
std::string format_snapshot_frame(const Snapshot &snap, const DnsPolicy &dns,
                                  int p2p_port);

class SseSession;

class SseHub : public std::enable_shared_from_this<SseHub> {
private:
    struct PassKey {
        explicit PassKey() = default;
    };

public:
    static std::shared_ptr<SseHub> create(asio::io_context &ioc,
                                          asio::any_io_executor db_exec,
                                          Store &store,
                                          const ServerConfig &cfg);

    SseHub(PassKey, asio::io_context &ioc, asio::any_io_executor db_exec,
           Store &store, const ServerConfig &cfg);

    SseHub(const SseHub &) = delete;
    SseHub &operator=(const SseHub &) = delete;
    SseHub(SseHub &&) = delete;
    SseHub &operator=(SseHub &&) = delete;

    bool is_stopped() const { return stopped_; }
    std::size_t client_count() const { return sessions_.size(); }
    std::size_t device_client_count(const std::string &device_id) const;
    void add_session(const std::shared_ptr<SseSession> &sess,
                     std::int64_t initial_revision);
    void remove_session(SseSession *sess);

    std::optional<std::int64_t> cached_revision() const {
        return cached_revision_;
    }
    SharedFrame cached_frame_for_revision(std::int64_t revision) const;
    SharedFrame get_or_cache_snapshot_frame(const Snapshot &snap);
    void note_revision(std::int64_t revision);

    void broadcast_snapshot(const Snapshot &snap);
    void publish_mutation(const std::optional<Snapshot> &snap,
                          std::int64_t revision);
    void evict_device_sessions(
        const std::string &device_id,
        std::optional<std::string_view> keep_token_hash);
    void sync_from_db();
    void stop_all();

private:
    void arm_poll_timer();
    std::vector<std::shared_ptr<SseSession>> snapshot_sessions() const;

    asio::any_io_executor io_exec_;
    asio::any_io_executor db_exec_;
    Store &store_;
    const ServerConfig &cfg_;
    asio::steady_timer poll_timer_;
    std::int64_t last_seen_revision_ = 0;
    std::optional<std::int64_t> cached_revision_;
    SharedFrame cached_frame_;
    std::unordered_map<SseSession *, std::shared_ptr<SseSession>> sessions_;
    bool sync_in_flight_ = false;
    bool sync_pending_ = false;
    bool stopped_ = false;
};

class SseSession : public std::enable_shared_from_this<SseSession> {
public:
    SseSession(stream_protocol::socket socket, SseHub &hub,
               const ServerConfig &cfg, std::string device_id,
               std::string token_hash, std::string request_id,
               std::optional<std::int64_t> last_event_id);

    void start(std::int64_t initial_revision, SharedFrame initial_frame);
    void enqueue_frame(SharedFrame frame);
    void close();
    const std::string &device_id() const { return device_id_; }
    const std::string &token_hash() const { return token_hash_; }

private:
    void schedule_ping();
    void schedule_max_age();
    void do_write();

    stream_protocol::socket socket_;
    SseHub &hub_;
    const ServerConfig &cfg_;
    std::string device_id_;
    std::string token_hash_;
    std::string request_id_;
    std::optional<std::int64_t> last_event_id_;
    asio::steady_timer ping_timer_;
    asio::steady_timer max_age_timer_;
    std::deque<SharedFrame> write_queue_;
    std::size_t queued_bytes_ = 0;
    bool writing_ = false;
    bool closed_ = false;
};

} // namespace gcm
