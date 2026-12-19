#include "rate_limiter.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << __FILE__ << ":" << __LINE__                         \
                      << ": CHECK failed: " << #cond << "\n";                \
            std::abort();                                                    \
        }                                                                    \
    } while (0)

namespace {

using Clock = gcm::KeyedRateLimiter::Clock;
using TimePoint = gcm::KeyedRateLimiter::TimePoint;

void test_token_bucket_basic_and_refill() {
    const TimePoint t0 = Clock::now();
    gcm::TokenBucket bucket(2.0, 3.0, t0);

    CHECK(bucket.consume(t0));
    CHECK(bucket.consume(t0));
    CHECK(bucket.consume(t0));
    CHECK(!bucket.consume(t0));

    // After 0.5s at 2 rps -> +1 token.
    const TimePoint t1 = t0 + std::chrono::milliseconds(500);
    CHECK(bucket.consume(t1));
    CHECK(!bucket.consume(t1));

    // Disabled bucket (rps <= 0) always allows.
    gcm::TokenBucket disabled(0.0, 1.0, t0);
    for (int i = 0; i < 10; ++i) {
        CHECK(disabled.consume(t0));
    }
}

void test_per_ip_isolation_and_global_protection() {
    const TimePoint t0 = Clock::now();
    // Per-client: 1 rps / 2 burst; global backstop: 5 rps / 10 burst.
    gcm::KeyedRateLimiter limiter(1.0, 2.0, 5.0, 10.0, 64, t0);

    // Exhaust Client A (198.51.100.1) and keep flooding far past global burst.
    CHECK(limiter.consume_ip(std::string_view("198.51.100.1"), t0));
    CHECK(limiter.consume_ip(std::string_view("198.51.100.1"), t0));
    for (int i = 0; i < 50; ++i) {
        CHECK(!limiter.consume_ip(std::string_view("198.51.100.1"), t0));
    }

    // Client B (198.51.100.2) must still succeed because Client A's rejected
    // requests did not drain the global backstop.
    CHECK(limiter.consume_ip(std::string_view("198.51.100.2"), t0));
    CHECK(limiter.consume_ip(std::string_view("198.51.100.2"), t0));
    CHECK(!limiter.consume_ip(std::string_view("198.51.100.2"), t0));
}

void test_unkeyed_fallback_isolation() {
    const TimePoint t0 = Clock::now();
    gcm::KeyedRateLimiter limiter(1.0, 2.0, 5.0, 10.0, 64, t0);

    // Requests without X-Real-IP use the separate unkeyed bucket.
    CHECK(limiter.consume_ip(std::nullopt, t0));
    CHECK(limiter.consume_ip(std::string_view(""), t0));
    CHECK(!limiter.consume_ip(std::nullopt, t0));
    CHECK(limiter.entry_count() == 0);

    // Keyed client is unaffected by unkeyed exhaustion.
    CHECK(limiter.consume_ip(std::string_view("198.51.100.9"), t0));
    CHECK(limiter.entry_count() == 1);
}

void test_per_device_isolation_across_rotating_ips() {
    const TimePoint t0 = Clock::now();
    gcm::KeyedRateLimiter limiter(1.0, 2.0, 10.0, 20.0, 64, t0);

    // Client A rotates IPs but uses the same authenticated device_id.
    CHECK(limiter.consume_ip(std::string_view("198.51.100.10"), t0));
    CHECK(limiter.consume_device("dev-a", t0));
    CHECK(limiter.consume_ip(std::string_view("198.51.100.11"), t0));
    CHECK(limiter.consume_device("dev-a", t0));

    // Third request from a brand-new IP still passes IP check but is rejected
    // by dev-a's per-device bucket.
    CHECK(limiter.consume_ip(std::string_view("198.51.100.12"), t0));
    CHECK(!limiter.consume_device("dev-a", t0));

    // Healthy Client B succeeds on both IP and device_id.
    CHECK(limiter.consume_ip(std::string_view("198.51.100.20"), t0));
    CHECK(limiter.consume_device("dev-b", t0));
}

void test_global_backstop_bounds_aggregate_load() {
    const TimePoint t0 = Clock::now();
    // Per-client: 1 rps / 2 burst; global backstop: 1 rps / 3 burst.
    gcm::KeyedRateLimiter limiter(1.0, 2.0, 1.0, 3.0, 64, t0);

    CHECK(limiter.consume_ip(std::string_view("198.51.100.1"), t0));
    CHECK(limiter.consume_ip(std::string_view("198.51.100.2"), t0));
    CHECK(limiter.consume_ip(std::string_view("198.51.100.3"), t0));

    // Global backstop is now exhausted even for a fresh client IP.
    CHECK(!limiter.consume_ip(std::string_view("198.51.100.4"), t0));

    // After 1s global refills 1 token and Client 4 (whose own bucket was not
    // debited on the global rejection) can succeed.
    const TimePoint t1 = t0 + std::chrono::seconds(1);
    CHECK(limiter.consume_ip(std::string_view("198.51.100.4"), t1));
}

void test_lru_eviction_and_max_entries_bound() {
    const TimePoint t0 = Clock::now();
    gcm::KeyedRateLimiter small(1.0, 1.0, 1000.0, 1000.0, 3, t0);

    // Insert k1, k2, k3 (each exhausts its 1-token burst).
    CHECK(small.consume_ip(std::string_view("198.51.100.1"), t0));
    CHECK(small.consume_ip(std::string_view("198.51.100.2"), t0));
    CHECK(small.consume_ip(std::string_view("198.51.100.3"), t0));
    CHECK(small.entry_count() == 3);

    // Touch k1 (rejected, but promotes k1 to MRU; k2 is now LRU).
    CHECK(!small.consume_ip(std::string_view("198.51.100.1"), t0));

    // Insert k4 -> evicts k2, keeps k1 and k3.
    CHECK(small.consume_ip(std::string_view("198.51.100.4"), t0));
    CHECK(small.entry_count() == 3);

    // k1 is still present (still exhausted), while k2 was evicted and gets a
    // fresh bucket on re-insertion.
    CHECK(!small.consume_ip(std::string_view("198.51.100.1"), t0));
    CHECK(small.consume_ip(std::string_view("198.51.100.2"), t0));
    CHECK(small.entry_count() == 3);

    // High-cardinality flood stays strictly bounded at default 4096 entries.
    gcm::KeyedRateLimiter bounded(10.0, 30.0, 100000.0, 100000.0,
                                  gcm::KeyedRateLimiter::kDefaultMaxEntries,
                                  t0);
    for (int i = 0; i < 6000; ++i) {
        std::string ip = "198.51." + std::to_string(i / 256) + "." +
                         std::to_string(i % 256);
        (void)bounded.consume_ip(ip, t0);
        CHECK(bounded.entry_count() <=
              gcm::KeyedRateLimiter::kDefaultMaxEntries);
    }
    CHECK(bounded.entry_count() == gcm::KeyedRateLimiter::kDefaultMaxEntries);
}

} // namespace

int main() {
    test_token_bucket_basic_and_refill();
    test_per_ip_isolation_and_global_protection();
    test_unkeyed_fallback_isolation();
    test_per_device_isolation_across_rotating_ips();
    test_global_backstop_bounds_aggregate_load();
    test_lru_eviction_and_max_entries_bound();
    std::cout << "All test_rate_limiter_asan checks passed.\n";
    return 0;
}
