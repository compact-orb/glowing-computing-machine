#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <boost/asio.hpp>
#include <boost/beast/http.hpp>

#include "async_db_dispatch.hpp"
#include "rate_limiter.hpp"
#include "server_config.hpp"
#include "sse_hub.hpp"
#include "store.hpp"

namespace gcm {

struct SseUpgradeHandoff {
    std::string device_id;
    std::string token_hash;
    std::string req_id;
    std::optional<std::int64_t> last_event_id;
    std::int64_t initial_revision = 0;
    SharedFrame initial_frame;
};

using SseHandoffCallback = std::function<void(SseUpgradeHandoff)>;

class SseUpgrader : public std::enable_shared_from_this<SseUpgrader> {
private:
    struct PassKey {
        explicit PassKey() = default;
    };

public:
    static std::shared_ptr<SseUpgrader> create(asio::any_io_executor db_exec,
                                               Store &store, SseHub &hub,
                                               const ServerConfig &cfg,
                                               KeyedRateLimiter &limiter);

    SseUpgrader(PassKey, asio::any_io_executor db_exec, Store &store,
                SseHub &hub, const ServerConfig &cfg,
                KeyedRateLimiter &limiter);

    SseUpgrader(const SseUpgrader &) = delete;
    SseUpgrader &operator=(const SseUpgrader &) = delete;
    SseUpgrader(SseUpgrader &&) = delete;
    SseUpgrader &operator=(SseUpgrader &&) = delete;

    std::optional<std::string_view> check_sse_capacity(
        const std::string &device_id) const;

    void handle_events(const http::request<http::string_body> &req,
                       const std::string &req_id, bool keep_alive,
                       asio::any_io_executor io_exec, CancelCheck is_cancelled,
                       HttpResponseSink respond,
                       SseHandoffCallback handoff) const;

private:
    enum class SseUpgradeStatus { kUpgraded, kRejected, kCacheMiss };

    SseUpgradeStatus upgrade_to_sse(AuthResult &auth,
                                    std::int64_t initial_revision,
                                    const std::optional<Snapshot> &snap,
                                    std::optional<std::int64_t> last_event_id,
                                    const std::string &req_id,
                                    const HttpResponseSink &respond,
                                    const SseHandoffCallback &handoff) const;

    void retry_sse_snapshot(AuthResult auth,
                            std::optional<std::int64_t> last_event_id,
                            const std::string &req_id,
                            asio::any_io_executor io_exec,
                            CancelCheck is_cancelled, HttpResponseSink respond,
                            SseHandoffCallback handoff) const;

    asio::any_io_executor db_exec_;
    Store &store_;
    SseHub &hub_;
    const ServerConfig &cfg_;
    KeyedRateLimiter &limiter_;
};

} // namespace gcm
