#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace gcm {

class TokenBucket {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    TokenBucket(double rps, double burst, TimePoint now = Clock::now())
        : rps_(rps), burst_(burst), tokens_(burst), last_(now) {}

    bool can_consume(TimePoint now = Clock::now()) {
        if (rps_ <= 0.0) {
            return true;
        }
        refill(now);
        return tokens_ >= 1.0;
    }

    bool consume(TimePoint now = Clock::now()) {
        if (rps_ <= 0.0) {
            return true;
        }
        refill(now);
        if (tokens_ < 1.0) {
            return false;
        }
        tokens_ -= 1.0;
        return true;
    }

private:
    void refill(TimePoint now) {
        double elapsed = std::chrono::duration<double>(now - last_).count();
        if (elapsed > 0.0) {
            last_ = now;
            tokens_ = std::min(burst_, tokens_ + elapsed * rps_);
        }
    }

    double rps_;
    double burst_;
    double tokens_;
    TimePoint last_;
};

class KeyedRateLimiter {
public:
    using Clock = TokenBucket::Clock;
    using TimePoint = TokenBucket::TimePoint;

    static constexpr std::size_t kDefaultMaxEntries = 4096;
    static constexpr double kGlobalBackstopMultiplier = 5.0;

    KeyedRateLimiter(double per_client_rps, double per_client_burst,
                     double global_rps, double global_burst,
                     std::size_t max_entries = kDefaultMaxEntries,
                     TimePoint now = Clock::now())
        : per_client_rps_(per_client_rps),
          per_client_burst_(per_client_burst),
          max_entries_(std::max<std::size_t>(1, max_entries)),
          global_bucket_(global_rps, global_burst, now),
          unkeyed_bucket_(per_client_rps, per_client_burst, now) {}

    KeyedRateLimiter(double per_client_rps, double per_client_burst,
                     std::size_t max_entries = kDefaultMaxEntries,
                     TimePoint now = Clock::now())
        : KeyedRateLimiter(per_client_rps, per_client_burst,
                           per_client_rps * kGlobalBackstopMultiplier,
                           per_client_burst * kGlobalBackstopMultiplier,
                           max_entries, now) {}

    // Stage 1 (pre-auth): enforce per-IP (or separate unkeyed fallback) bucket
    // first so a single flooding client cannot drain the global backstop, then
    // debit the aggregate global backstop bucket.
    bool consume_ip(std::optional<std::string_view> client_ip,
                    TimePoint now = Clock::now()) {
        if (per_client_rps_ <= 0.0) {
            return true;
        }
        std::lock_guard<std::mutex> lock(mu_);
        TokenBucket &bucket =
            (client_ip.has_value() && !client_ip->empty())
                ? get_or_create_locked("ip:", *client_ip, now)
                : unkeyed_bucket_;
        if (!bucket.can_consume(now)) {
            return false;
        }
        if (!global_bucket_.consume(now)) {
            return false;
        }
        bucket.consume(now);
        return true;
    }

    // Stage 2 (post-auth): enforce per-device bucket without double-debiting
    // the global backstop (already debited in consume_ip).
    bool consume_device(std::string_view device_id,
                        TimePoint now = Clock::now()) {
        if (per_client_rps_ <= 0.0 || device_id.empty()) {
            return true;
        }
        std::lock_guard<std::mutex> lock(mu_);
        TokenBucket &bucket = get_or_create_locked("dev:", device_id, now);
        return bucket.consume(now);
    }

    std::size_t entry_count() const {
        std::lock_guard<std::mutex> lock(mu_);
        return index_.size();
    }

    std::size_t max_entries() const { return max_entries_; }

private:
    using LruList = std::list<std::pair<std::string, TokenBucket>>;

    TokenBucket &get_or_create_locked(std::string_view prefix,
                                      std::string_view raw_key,
                                      TimePoint now) {
        std::string key;
        key.reserve(prefix.size() + raw_key.size());
        key.append(prefix);
        key.append(raw_key);

        auto it = index_.find(key);
        if (it != index_.end()) {
            lru_.splice(lru_.begin(), lru_, it->second);
            return it->second->second;
        }
        while (index_.size() >= max_entries_ && !lru_.empty()) {
            index_.erase(lru_.back().first);
            lru_.pop_back();
        }
        lru_.emplace_front(
            std::move(key),
            TokenBucket(per_client_rps_, per_client_burst_, now));
        index_.emplace(lru_.front().first, lru_.begin());
        return lru_.front().second;
    }

    mutable std::mutex mu_;
    double per_client_rps_;
    double per_client_burst_;
    std::size_t max_entries_;
    TokenBucket global_bucket_;
    TokenBucket unkeyed_bucket_;
    LruList lru_;
    std::unordered_map<std::string, LruList::iterator> index_;
};

} // namespace gcm
