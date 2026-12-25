#include "http_session.hpp"
#include "http_sse_test_helpers.hpp"
#include "store.hpp"
#include "store_test_helpers.hpp"
#include "test_common.hpp"

#include <chrono>
#include <future>
#include <iostream>
#include <memory>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <vector>

namespace {

using gcm::test::StoreFixture;
using gcm::test::make_cfg;
using gcm::test::make_wg_pubkey;
using gcm::test::open_sse_client;
using gcm::test::poll_until_idle;
using gcm::test::read_available;
using gcm::test::run_http_request;

void test_static_shared_frames() {
    const auto &p1 = gcm::sse_ping_frame();
    const auto &p2 = gcm::sse_ping_frame();
    CHECK(p1 != nullptr);
    CHECK(p1.get() == p2.get());
    CHECK(*p1 == ": ping\n\n");

    const auto &c1 = gcm::sse_connected_frame();
    const auto &c2 = gcm::sse_connected_frame();
    CHECK(c1 != nullptr);
    CHECK(c1.get() == c2.get());
    CHECK(*c1 == ": connected\n\n");
}

void test_hub_cache_hit_and_invalidation() {
    StoreFixture fx("gcm-sse-cache");
    auto r1 = fx.store.register_device("dev-1", make_wg_pubkey(1),
                                       std::string("198.51.100.1"), 51820);
    CHECK(r1.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;

    auto snap1 = fx.store.get_snapshot(false);
    CHECK(snap1.has_value());
    CHECK(!hub.cached_revision().has_value());
    CHECK(hub.cached_frame_for_revision(snap1->revision) == nullptr);

    auto f1 = hub.get_or_cache_snapshot_frame(*snap1);
    auto f2 = hub.get_or_cache_snapshot_frame(*snap1);
    CHECK(f1 != nullptr);
    CHECK(f1.get() == f2.get());
    CHECK(hub.cached_revision() == snap1->revision);
    CHECK(hub.cached_frame_for_revision(snap1->revision).get() == f1.get());
    CHECK(f1->find("id: " + std::to_string(snap1->revision) + "\n") == 0);
    CHECK(f1->find("event: snapshot\ndata: ") != std::string::npos);
    CHECK(f1->size() >= 2 && f1->substr(f1->size() - 2) == "\n\n");

    auto r2 = fx.store.register_device("dev-2", make_wg_pubkey(2),
                                       std::string("198.51.100.2"), 51821);
    CHECK(r2.ok);
    auto snap2 = fx.store.get_snapshot(false);
    CHECK(snap2.has_value());
    CHECK(snap2->revision > snap1->revision);

    auto f3 = hub.get_or_cache_snapshot_frame(*snap2);
    CHECK(f3 != nullptr);
    CHECK(f3.get() != f1.get());
    CHECK(hub.cached_revision() == snap2->revision);
    CHECK(hub.cached_frame_for_revision(snap1->revision) == nullptr);
    CHECK(hub.cached_frame_for_revision(snap2->revision).get() == f3.get());

    hub.note_revision(snap2->revision + 1);
    CHECK(!hub.cached_revision().has_value());
    CHECK(hub.cached_frame_for_revision(snap2->revision) == nullptr);
}

void test_http_events_cache_last_event_id_and_revoked_token() {
    StoreFixture fx("gcm-sse-events");

    std::vector<std::string> tokens;
    for (unsigned int i = 1; i <= 4; ++i) {
        auto r = fx.store.register_device(
            "dev-" + std::to_string(i), make_wg_pubkey(i),
            std::string("198.51.100." + std::to_string(i)),
            51820 + static_cast<int>(i));
        CHECK(r.ok);
        tokens.emplace_back(r.bearer_token.view());
    }

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;

    auto rev = fx.store.current_revision();
    CHECK(rev.has_value());
    CHECK(fx.store.get_snapshot_calls() == 0);

    // Last-Event-ID match on empty cache -> ": connected\n\n" with 0
    // get_snapshot calls.
    auto [sock_match, resp_match] = open_sse_client(
        ioc, fx.store, hub, cfg, limiter, tokens[3], std::to_string(*rev));
    CHECK(resp_match.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(resp_match.find("\r\n\r\n: connected\n\n") != std::string::npos);
    CHECK(fx.store.get_snapshot_calls() == 0);
    CHECK(hub.client_count() == 1);

    // First full-snapshot connect populates cache (1 get_snapshot call).
    auto [sock1, resp1] =
        open_sse_client(ioc, fx.store, hub, cfg, limiter, tokens[0]);
    CHECK(resp1.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(resp1.find("event: snapshot\ndata: ") != std::string::npos);
    CHECK(fx.store.get_snapshot_calls() == 1);
    auto cached = hub.cached_frame_for_revision(*rev);
    CHECK(cached != nullptr);

    // Subsequent connects at same revision reuse cached frame (0 additional
    // get_snapshot calls).
    auto [sock2, resp2] =
        open_sse_client(ioc, fx.store, hub, cfg, limiter, tokens[1]);
    auto [sock3, resp3] =
        open_sse_client(ioc, fx.store, hub, cfg, limiter, tokens[2]);
    CHECK(fx.store.get_snapshot_calls() == 1);
    CHECK(hub.cached_frame_for_revision(*rev).get() == cached.get());
    auto pos1 = resp1.find("\r\n\r\n");
    auto pos2 = resp2.find("\r\n\r\n");
    auto pos3 = resp3.find("\r\n\r\n");
    CHECK(pos1 != std::string::npos && pos2 != std::string::npos &&
          pos3 != std::string::npos);
    CHECK(resp1.substr(pos1 + 4) == *cached);
    CHECK(resp2.substr(pos2 + 4) == *cached);
    CHECK(resp3.substr(pos3 + 4) == *cached);

    // Removed device token rejected on /v1/events with 401 invalid_token.
    auto rm = fx.store.remove_device("dev-4");
    CHECK(rm.ok);
    std::size_t count_before = hub.client_count();
    auto [sock_revoked, resp_revoked] =
        open_sse_client(ioc, fx.store, hub, cfg, limiter, tokens[3]);
    CHECK(resp_revoked.find("HTTP/1.1 401 Unauthorized\r\n") == 0);
    CHECK(resp_revoked.find("\"invalid_token\"") != std::string::npos);
    CHECK(hub.client_count() == count_before);

    hub.stop_all();
    sock_match.close();
    sock1.close();
    sock2.close();
    sock3.close();
    sock_revoked.close();
}

void test_zero_client_mutation_skip() {
    StoreFixture fx("gcm-sse-zero-client");
    auto r1 = fx.store.register_device("dev-1", make_wg_pubkey(1),
                                       std::string("198.51.100.1"), 51820);
    auto r2 = fx.store.register_device("dev-2", make_wg_pubkey(2),
                                       std::string("198.51.100.2"), 51821);
    CHECK(r1.ok && r2.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;

    // Pre-populate cache to verify invalidation on zero-client mutation.
    auto pre_snap = fx.store.get_snapshot(false);
    CHECK(pre_snap.has_value());
    hub.get_or_cache_snapshot_frame(*pre_snap);
    CHECK(hub.cached_revision() == pre_snap->revision);
    std::uint64_t calls_before = fx.store.get_snapshot_calls();
    CHECK(hub.client_count() == 0);

    // POST /v1/endpoint with 0 SSE clients -> 200 OK, 0 get_snapshot calls,
    // cache invalidated.
    std::string ep_body =
        R"({"endpoint_ip":"198.51.100.99","endpoint_port":55555})";
    std::string ep_req =
        "POST /v1/endpoint HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(r1.bearer_token.view()) + "\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(ep_body.size()) + "\r\n\r\n" +
        ep_body;
    auto ep_resp = run_http_request(ioc, fx.store, hub, cfg, limiter, ep_req);
    CHECK(ep_resp.status == 200);
    CHECK(fx.store.get_snapshot_calls() == calls_before);
    CHECK(!hub.cached_revision().has_value());

    // POST /v1/unregister with 0 SSE clients -> 200 OK, 0 get_snapshot calls.
    std::string unreg_req =
        "POST /v1/unregister HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(r2.bearer_token.view()) + "\r\n"
        "Content-Length: 0\r\n\r\n";
    auto unreg_resp =
        run_http_request(ioc, fx.store, hub, cfg, limiter, unreg_req);
    CHECK(unreg_resp.status == 200);
    CHECK(fx.store.get_snapshot_calls() == calls_before);

    // Now connect 1 SSE client and send POST /v1/endpoint -> 1 get_snapshot
    // call + broadcast delivered.
    auto [sse_sock, initial] = open_sse_client(
        ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
    CHECK(initial.find("event: snapshot\n") != std::string::npos);
    std::uint64_t calls_after_connect = fx.store.get_snapshot_calls();

    std::string ep_body2 =
        R"({"endpoint_ip":"198.51.100.100","endpoint_port":55556})";
    std::string ep_req2 =
        "POST /v1/endpoint HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(r1.bearer_token.view()) + "\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(ep_body2.size()) + "\r\n\r\n" +
        ep_body2;
    {
        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto router = gcm::HttpRouter::create(ioc.get_executor(), fx.store, hub,
                                              cfg, limiter);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), hub, cfg, std::move(router));
        sess->start();
        gcm::asio::write(client_sock, gcm::asio::buffer(ep_req2));
        poll_until_idle(ioc);
        std::string ep_resp2 = read_available(client_sock);
        CHECK(ep_resp2.find("HTTP/1.1 200 OK\r\n") == 0);
    }
    CHECK(fx.store.get_snapshot_calls() == calls_after_connect + 1);
    std::string pushed = read_available(sse_sock);
    CHECK(pushed.find("198.51.100.100") != std::string::npos);

    hub.stop_all();
    sse_sock.close();
}

void test_broadcast_shares_single_frame_across_many_sessions() {
    StoreFixture fx("gcm-sse-broadcast");

    constexpr unsigned int kPeers = 128;
    constexpr std::size_t kClients = 64;
    std::vector<std::string> tokens;
    tokens.reserve(kPeers);
    for (unsigned int i = 1; i <= kPeers; ++i) {
        auto r = fx.store.register_device(
            "peer-" + std::to_string(i), make_wg_pubkey(i),
            std::string("198.51.100." + std::to_string((i % 200) + 1)),
            10000 + static_cast<int>(i));
        CHECK(r.ok);
        tokens.emplace_back(r.bearer_token.view());
    }

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;

    std::vector<gcm::stream_protocol::socket> client_socks;
    client_socks.reserve(kClients);
    for (std::size_t i = 0; i < kClients; ++i) {
        auto [sock, initial] = open_sse_client(
            ioc, fx.store, hub, cfg, limiter, tokens[i]);
        CHECK(initial.find("event: snapshot\n") != std::string::npos);
        client_socks.push_back(std::move(sock));
    }
    // Reconnect storm of 64 clients should have performed exactly 1
    // get_snapshot call!
    CHECK(fx.store.get_snapshot_calls() == 1);

    auto ep = fx.store.update_endpoint("peer-1", gcm::sha256_hex(tokens[0]),
                                       std::nullopt,
                                       std::string("198.51.100.250"), 44444);
    CHECK(ep.ok && ep.changed);
    auto snap = fx.store.get_snapshot(false);
    CHECK(snap.has_value());
    hub.broadcast_snapshot(*snap);

    auto cached = hub.cached_frame_for_revision(snap->revision);
    CHECK(cached != nullptr);

    poll_until_idle(ioc, 512);
    for (auto &sock : client_socks) {
        std::string pushed = read_available(sock);
        CHECK(pushed == *cached);
    }

    hub.stop_all();
    for (auto &sock : client_socks) {
        sock.close();
    }
}

void test_sse_ping_skips_db_and_hub_evicts_tokens() {
    StoreFixture fx("gcm-sse-ping");

    const std::string pk1 = make_wg_pubkey(201);
    const std::string pk2 = make_wg_pubkey(202);
    const std::string pk3 = make_wg_pubkey(203);
    auto r1 = fx.store.register_device("dev-1", pk1,
                                       std::string("198.51.100.1"), 51820);
    auto r2 = fx.store.register_device("dev-2", pk2,
                                       std::string("198.51.100.2"), 51821);
    auto r3 = fx.store.register_device("dev-3", pk3,
                                       std::string("198.51.100.3"), 51822);
    CHECK(r1.ok && r2.ok && r3.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    cfg.ping_interval_sec = 1;
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;

    CHECK(fx.store.is_token_active_calls() == 0);

    auto [sock1, init1] = open_sse_client(
        ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
    auto [sock2, init2] = open_sse_client(
        ioc, fx.store, hub, cfg, limiter, r2.bearer_token.view());
    auto [sock3, init3] = open_sse_client(
        ioc, fx.store, hub, cfg, limiter, r3.bearer_token.view());
    CHECK(init1.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(init2.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(init3.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(hub.client_count() == 3);

    const std::uint64_t active_calls_after_connect =
        fx.store.is_token_active_calls();
    CHECK(active_calls_after_connect == 0);

    // Wait for at least one 1s keepalive ping across all three sessions and
    // verify zero additional Store::is_token_active calls are made.
    std::string buf1;
    std::string buf2;
    std::string buf3;
    for (int i = 0; i < 30; ++i) {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(100));
        buf1 += read_available(sock1);
        buf2 += read_available(sock2);
        buf3 += read_available(sock3);
        if (buf1.find(": ping\n\n") != std::string::npos &&
            buf2.find(": ping\n\n") != std::string::npos &&
            buf3.find(": ping\n\n") != std::string::npos) {
            break;
        }
    }
    CHECK(buf1.find(": ping\n\n") != std::string::npos);
    CHECK(buf2.find(": ping\n\n") != std::string::npos);
    CHECK(buf3.find(": ping\n\n") != std::string::npos);
    CHECK(fx.store.is_token_active_calls() == active_calls_after_connect);

    // Out-of-process device removal still evicts active SSE session via
    // SseHub::sync_from_db() (1s revision polling).
    auto rm = fx.store.remove_device("dev-1");
    CHECK(rm.ok && rm.found);
    for (int i = 0; i < 30 && hub.device_client_count("dev-1") > 0; ++i) {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(100));
    }
    CHECK(hub.device_client_count("dev-1") == 0);
    CHECK(hub.device_client_count("dev-2") == 1);
    CHECK(hub.device_client_count("dev-3") == 1);
    CHECK(hub.client_count() == 2);
    CHECK(fx.store.is_token_active_calls() == active_calls_after_connect);

    // In-process token rotation via POST /v1/register still evicts stale SSE
    // session immediately via SseHub::evict_device_sessions().
    std::string rot_body =
        std::string(R"({"device_id":"dev-2","wg_p2p_pubkey":")") + pk2 +
        R"("})";
    std::string rot_req =
        "POST /v1/register HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(cfg.bootstrap_secret.view()) +
        "\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(rot_body.size()) + "\r\n\r\n" +
        rot_body;
    {
        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto router = gcm::HttpRouter::create(ioc.get_executor(), fx.store, hub,
                                              cfg, limiter);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), hub, cfg, std::move(router));
        sess->start();
        gcm::asio::write(client_sock, gcm::asio::buffer(rot_req));
        poll_until_idle(ioc);
        std::string rot_resp = read_available(client_sock);
        CHECK(rot_resp.find("HTTP/1.1 200 OK\r\n") == 0);
    }
    CHECK(hub.device_client_count("dev-2") == 0);
    CHECK(hub.device_client_count("dev-3") == 1);
    CHECK(hub.client_count() == 1);
    CHECK(fx.store.is_token_active_calls() == active_calls_after_connect);

    hub.stop_all();
    sock1.close();
    sock2.close();
    sock3.close();
}

void test_sse_capacity_global_vs_per_device() {
    StoreFixture fx("gcm-sse-cap");
    auto r1 = fx.store.register_device("dev-cap-1", make_wg_pubkey(220),
                                       std::string("198.51.100.30"), 51820);
    auto r2 = fx.store.register_device("dev-cap-2", make_wg_pubkey(221),
                                       std::string("198.51.100.31"), 51820);
    CHECK(r1.ok && r2.ok);

    // Per-device cap below global cap.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        cfg.max_sse_clients = 4;
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        auto hub_ptr =
            gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
        auto &hub = *hub_ptr;

        auto [s1, resp1] = open_sse_client(
            ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
        auto [s2, resp2] = open_sse_client(
            ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
        CHECK(resp1.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(resp2.find("HTTP/1.1 200 OK\r\n") == 0);

        auto [s3, resp3] = open_sse_client(
            ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
        CHECK(resp3.find("HTTP/1.1 503 Service Unavailable\r\n") == 0);
        CHECK(resp3.find("\"too_many_clients\"") != std::string::npos);
        CHECK(resp3.find("Maximum SSE streams per device reached") !=
              std::string::npos);

        hub.stop_all();
        s1.close();
        s2.close();
        s3.close();
    }

    // Global cap reached.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        cfg.max_sse_clients = 2;
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        auto hub_ptr =
            gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
        auto &hub = *hub_ptr;

        auto [s1, resp1] = open_sse_client(
            ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
        auto [s2, resp2] = open_sse_client(
            ioc, fx.store, hub, cfg, limiter, r2.bearer_token.view());
        CHECK(resp1.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(resp2.find("HTTP/1.1 200 OK\r\n") == 0);

        auto [s3, resp3] = open_sse_client(
            ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
        CHECK(resp3.find("HTTP/1.1 503 Service Unavailable\r\n") == 0);
        CHECK(resp3.find("\"too_many_clients\"") != std::string::npos);
        CHECK(resp3.find("Maximum SSE client limit reached") !=
              std::string::npos);

        hub.stop_all();
        s1.close();
        s2.close();
        s3.close();
    }
}

void test_sse_session_max_age_recycling() {
    StoreFixture fx("gcm-sse-max-age");
    auto r1 = fx.store.register_device("dev-max-age", make_wg_pubkey(240),
                                       std::string("198.51.100.60"), 51820);
    CHECK(r1.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    cfg.sse_max_age_sec = 1;
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;

    auto [sock, initial] = open_sse_client(
        ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
    CHECK(initial.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(initial.find("event: snapshot\n") != std::string::npos);
    CHECK(hub.client_count() == 1);
    CHECK(hub.device_client_count("dev-max-age") == 1);

    // Advance io_context until SseSession::schedule_max_age closes the session.
    for (int i = 0; i < 30 && hub.client_count() > 0; ++i) {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(100));
    }
    CHECK(hub.client_count() == 0);
    CHECK(hub.device_client_count("dev-max-age") == 0);

    // Client socket must observe EOF / connection_reset after recycling.
    sock.non_blocking(true);
    char byte = 0;
    gcm::beast::error_code rec;
    std::size_t n = sock.read_some(gcm::asio::buffer(&byte, 1), rec);
    CHECK(n == 0);
    CHECK(rec == gcm::asio::error::eof ||
          rec == gcm::asio::error::connection_reset);

    hub.stop_all();
    sock.close();
}

void test_sse_session_enqueue_frame_overflow_eviction() {
    StoreFixture fx("gcm-sse-overflow");
    auto r_slow = fx.store.register_device("dev-slow", make_wg_pubkey(241),
                                           std::string("198.51.100.61"), 51820);
    auto r_fast = fx.store.register_device("dev-fast", make_wg_pubkey(242),
                                           std::string("198.51.100.62"), 51821);
    CHECK(r_slow.ok && r_fast.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    cfg.max_sse_queue_bytes = 2048;
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;

    // Connect a healthy fast session.
    gcm::stream_protocol::socket fast_srv(ioc);
    gcm::stream_protocol::socket fast_cli(ioc);
    gcm::asio::local::connect_pair(fast_srv, fast_cli);
    auto fast_sess = std::make_shared<gcm::SseSession>(
        std::move(fast_srv), hub, cfg, "dev-fast", r_fast.token_hash,
        "req-fast", std::nullopt);
    auto init_snap = fx.store.get_snapshot(false);
    CHECK(init_snap.has_value());
    auto init_frame = hub.get_or_cache_snapshot_frame(*init_snap);
    fast_sess->start(init_snap->revision, init_frame);
    poll_until_idle(ioc);
    CHECK(read_available(fast_cli).find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(hub.device_client_count("dev-fast") == 1);

    // Connect a slow session whose kernel socket buffer is saturated so
    // async_write stalls and queued_bytes_ accumulates deterministically.
    gcm::stream_protocol::socket slow_srv(ioc);
    gcm::stream_protocol::socket slow_cli(ioc);
    gcm::asio::local::connect_pair(slow_srv, slow_cli);

    int buf_sz = 4096;
    (void)::setsockopt(slow_srv.native_handle(), SOL_SOCKET, SO_SNDBUF,
                       &buf_sz, sizeof(buf_sz));
    (void)::setsockopt(slow_cli.native_handle(), SOL_SOCKET, SO_RCVBUF,
                       &buf_sz, sizeof(buf_sz));

    slow_srv.non_blocking(true);
    std::string filler(4096, 'Z');
    for (;;) {
        gcm::beast::error_code wec;
        std::size_t n = slow_srv.write_some(gcm::asio::buffer(filler), wec);
        if (wec == gcm::asio::error::would_block ||
            wec == gcm::asio::error::try_again) {
            break;
        }
        CHECK(!wec && n > 0);
    }
    slow_srv.non_blocking(false);

    auto slow_sess = std::make_shared<gcm::SseSession>(
        std::move(slow_srv), hub, cfg, "dev-slow", r_slow.token_hash,
        "req-slow", std::nullopt);
    std::weak_ptr<gcm::SseSession> weak_slow = slow_sess;
    slow_sess->start(init_snap->revision, init_frame);
    slow_sess.reset();
    poll_until_idle(ioc);
    CHECK(hub.device_client_count("dev-slow") == 1);
    CHECK(hub.client_count() == 2);

    // Broadcast snapshots until slow client's write queue exceeds 2048 bytes.
    // Because slow_srv's kernel buffer is full, slow_sess never drains and
    // hits SseSession::enqueue_frame overflow eviction while fast_sess stays
    // healthy.
    auto ep = fx.store.update_endpoint("dev-fast", r_fast.token_hash,
                                       std::nullopt,
                                       std::string("198.51.100.99"), 51899);
    CHECK(ep.ok && ep.changed);
    auto snap2 = fx.store.get_snapshot(false);
    CHECK(snap2.has_value());
    for (int i = 0; i < 16 && hub.device_client_count("dev-slow") > 0; ++i) {
        hub.broadcast_snapshot(*snap2);
    }

    CHECK(hub.device_client_count("dev-slow") == 0);
    CHECK(hub.device_client_count("dev-fast") == 1);
    CHECK(hub.client_count() == 1);

    // Drain cancelled async_write handler and verify slow session is freed.
    poll_until_idle(ioc);
    CHECK(weak_slow.expired());

    // Fast session remained open and received the broadcast snapshot.
    std::string fast_pushed = read_available(fast_cli);
    CHECK(fast_pushed.find("198.51.100.99") != std::string::npos);

    hub.stop_all();
    fast_sess.reset();
    fast_cli.close();
    slow_cli.close();
    poll_until_idle(ioc);
}

void test_sse_hub_sync_from_db_coalescing() {
    // Subtest A: In-flight coalescing (L163-L166 & L214-L217).
    {
        StoreFixture fx("gcm-sse-sync-coal-a");
        auto r1 = fx.store.register_device("dev-1", make_wg_pubkey(250),
                                           std::string("198.51.100.70"), 51820);
        CHECK(r1.ok);

        gcm::asio::io_context io_ioc(1);
        gcm::asio::io_context db_ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        auto hub_ptr =
            gcm::SseHub::create(io_ioc, db_ioc.get_executor(), fx.store, cfg);
        auto &hub = *hub_ptr;

        auto init_snap = fx.store.get_snapshot(false);
        CHECK(init_snap.has_value());
        auto init_frame = hub.get_or_cache_snapshot_frame(*init_snap);

        gcm::stream_protocol::socket srv_sock(io_ioc);
        gcm::stream_protocol::socket cli_sock(io_ioc);
        gcm::asio::local::connect_pair(srv_sock, cli_sock);
        auto sess = std::make_shared<gcm::SseSession>(
            std::move(srv_sock), hub, cfg, "dev-1", r1.token_hash, "req-coal-a",
            std::nullopt);
        sess->start(init_snap->revision, init_frame);
        poll_until_idle(io_ioc);
        CHECK(read_available(cli_sock).find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(hub.client_count() == 1);

        const std::uint64_t snap_calls_before = fx.store.get_snapshot_calls();

        // Mutation 1: trigger sync_from_db() twice while first is in-flight.
        auto ep1 = fx.store.update_endpoint(
            "dev-1", r1.token_hash, std::nullopt,
            std::string("198.51.100.71"), 51821);
        CHECK(ep1.ok && ep1.changed);

        hub.sync_from_db(); // posts DB pass #1 to db_ioc
        hub.sync_from_db(); // hits sync_in_flight_ -> sets sync_pending_ = true
        hub.sync_from_db(); // coalesces into the same pending pass

        // Run DB pass #1 on db_ioc (reads rev for ep1 + snapshot).
        poll_until_idle(db_ioc);
        CHECK(fx.store.get_snapshot_calls() == snap_calls_before + 1);

        // Mutation 2 occurs before io_ioc finishes pass #1.
        auto ep2 = fx.store.update_endpoint(
            "dev-1", r1.token_hash, std::nullopt,
            std::string("198.51.100.72"), 51822);
        CHECK(ep2.ok && ep2.changed);

        // Completion of pass #1 broadcasts ep1 and re-triggers sync_from_db().
        poll_until_idle(io_ioc);
        std::string pushed1 = read_available(cli_sock);
        CHECK(pushed1.find("198.51.100.71") != std::string::npos);

        // Run coalesced pass #2 on db_ioc, then completion on io_ioc.
        poll_until_idle(db_ioc);
        poll_until_idle(io_ioc);
        CHECK(fx.store.get_snapshot_calls() == snap_calls_before + 2);
        std::string pushed2 = read_available(cli_sock);
        CHECK(pushed2.find("198.51.100.72") != std::string::npos);

        hub.stop_all();
        sess.reset();
        cli_sock.close();
        poll_until_idle(io_ioc);
        poll_until_idle(db_ioc);
    }

    // Subtest B: Session joins while zero-session sync is in-flight
    // (!snap.has_value() && *rev != last_seen_revision_, L210-L217).
    {
        StoreFixture fx("gcm-sse-sync-coal-b");
        auto r1 = fx.store.register_device("dev-1", make_wg_pubkey(251),
                                           std::string("198.51.100.80"), 51820);
        CHECK(r1.ok);

        gcm::asio::io_context io_ioc(1);
        gcm::asio::io_context db_ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        auto hub_ptr =
            gcm::SseHub::create(io_ioc, db_ioc.get_executor(), fx.store, cfg);
        auto &hub = *hub_ptr;

        auto old_snap = fx.store.get_snapshot(false);
        CHECK(old_snap.has_value());
        auto old_frame = hub.get_or_cache_snapshot_frame(*old_snap);

        // Mutate DB while hub has 0 sessions, then start sync_from_db().
        auto ep = fx.store.update_endpoint("dev-1", r1.token_hash, std::nullopt,
                                           std::string("198.51.100.81"), 51821);
        CHECK(ep.ok && ep.changed);
        CHECK(hub.client_count() == 0);

        const std::uint64_t snap_calls_before = fx.store.get_snapshot_calls();
        hub.sync_from_db(); // has_sessions == false
        poll_until_idle(db_ioc); // reads new rev, skips get_snapshot()
        CHECK(fx.store.get_snapshot_calls() == snap_calls_before);

        // Before io_ioc runs completion, a session joins at old_snap->revision.
        gcm::stream_protocol::socket srv_sock(io_ioc);
        gcm::stream_protocol::socket cli_sock(io_ioc);
        gcm::asio::local::connect_pair(srv_sock, cli_sock);
        auto sess = std::make_shared<gcm::SseSession>(
            std::move(srv_sock), hub, cfg, "dev-1", r1.token_hash, "req-coal-b",
            std::nullopt);
        sess->start(old_snap->revision, old_frame);

        // Running io_ioc processes completion: !snap && *rev != last_seen ->
        // sets sync_pending_ = true and posts follow-up sync to db_ioc.
        poll_until_idle(io_ioc);
        CHECK(read_available(cli_sock).find("198.51.100.80") !=
              std::string::npos);

        // Follow-up sync fetches snapshot and broadcasts 198.51.100.81.
        poll_until_idle(db_ioc);
        poll_until_idle(io_ioc);
        CHECK(fx.store.get_snapshot_calls() == snap_calls_before + 1);
        std::string pushed = read_available(cli_sock);
        CHECK(pushed.find("198.51.100.81") != std::string::npos);

        hub.stop_all();
        sess.reset();
        cli_sock.close();
        poll_until_idle(io_ioc);
        poll_until_idle(db_ioc);
    }
}

void test_multithreaded_thread_pool_teardown_and_mid_sync_shutdown() {
    StoreFixture fx("gcm-sse-mt-teardown");
    auto r1 = fx.store.register_device("dev-mt-1", make_wg_pubkey(1),
                                       std::string("198.51.100.1"), 51820);
    auto r2 = fx.store.register_device("dev-mt-2", make_wg_pubkey(2),
                                       std::string("198.51.100.2"), 51821);
    CHECK(r1.ok && r2.ok);

    // 1. Mid-sync stop_all() with a real asio::thread_pool(1) worker and
    //    two-phase drain.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        gcm::asio::thread_pool db_pool(1);
        auto hub =
            gcm::SseHub::create(ioc, db_pool.get_executor(), fx.store, cfg);

        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto router = gcm::HttpRouter::create(db_pool.get_executor(), fx.store,
                                              *hub, cfg, limiter);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), *hub, cfg, std::move(router));
        sess->start();
        const std::string req =
            "GET /v1/events HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: " +
            std::string(cfg.control_secret.view()) +
            "\r\n"
            "Authorization: Bearer " +
            std::string(r1.bearer_token.view()) + "\r\n\r\n";
        gcm::asio::write(client_sock, gcm::asio::buffer(req));

        for (int i = 0; i < 200 && hub->client_count() == 0; ++i) {
            if (ioc.stopped()) {
                ioc.restart();
            }
            ioc.poll();
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(hub->client_count() == 1);

        // Pause db_pool worker, queue sync_from_db(), and call stop_all()
        // while the sync task is still pending on db_pool.
        auto worker_started = std::make_shared<std::promise<void>>();
        auto release_worker = std::make_shared<std::promise<void>>();
        auto release_future = release_worker->get_future().share();
        gcm::asio::post(db_pool.get_executor(),
                        [worker_started, release_future]() {
                            worker_started->set_value();
                            release_future.wait();
                        });
        worker_started->get_future().wait();

        hub->sync_from_db();
        hub->stop_all();
        CHECK(hub->is_stopped());
        CHECK(hub->client_count() == 0);
        client_sock.close();

        release_worker->set_value();
        ioc.restart();
        ioc.run();
        db_pool.join();
        ioc.restart();
        ioc.run();
    }

    // 2. Drop SseHub strong reference before queued db_exec_ callback runs.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        gcm::asio::thread_pool db_pool(1);
        auto hub =
            gcm::SseHub::create(ioc, db_pool.get_executor(), fx.store, cfg);
        std::weak_ptr<gcm::SseHub> weak_hub = hub;

        auto worker_started = std::make_shared<std::promise<void>>();
        auto release_worker = std::make_shared<std::promise<void>>();
        auto release_future = release_worker->get_future().share();
        gcm::asio::post(db_pool.get_executor(),
                        [worker_started, release_future]() {
                            worker_started->set_value();
                            release_future.wait();
                        });
        worker_started->get_future().wait();

        hub->sync_from_db();
        hub->stop_all();
        hub.reset();
        CHECK(weak_hub.expired());

        release_worker->set_value();
        db_pool.join();
        ioc.restart();
        ioc.run();
    }

    // 3. Drop SseHub strong reference after db_exec_ posts back to io_exec_
    //    but before io_exec_ executes the completion handler.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        gcm::asio::thread_pool db_pool(1);
        auto hub =
            gcm::SseHub::create(ioc, db_pool.get_executor(), fx.store, cfg);
        std::weak_ptr<gcm::SseHub> weak_hub = hub;

        hub->sync_from_db();
        auto db_done = std::make_shared<std::promise<void>>();
        gcm::asio::post(db_pool.get_executor(),
                        [db_done]() { db_done->set_value(); });
        db_done->get_future().wait();

        hub->stop_all();
        hub.reset();
        CHECK(weak_hub.expired());

        db_pool.join();
        ioc.restart();
        ioc.run();
    }

    // 4. Verify SseSession::schedule_max_age() uses weak_from_this() and
    //    SseHub::remove_session() removes sessions via indexed lookup.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        cfg.sse_max_age_sec = 60;
        auto hub =
            gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);

        gcm::stream_protocol::socket s1(ioc), c1(ioc);
        gcm::stream_protocol::socket s2(ioc), c2(ioc);
        gcm::asio::local::connect_pair(s1, c1);
        gcm::asio::local::connect_pair(s2, c2);

        auto sess1 = std::make_shared<gcm::SseSession>(
            std::move(s1), *hub, cfg, "dev-mt-1", "hash1", "req-1",
            std::nullopt);
        auto sess2 = std::make_shared<gcm::SseSession>(
            std::move(s2), *hub, cfg, "dev-mt-2", "hash2", "req-2",
            std::nullopt);
        std::weak_ptr<gcm::SseSession> weak1 = sess1;
        sess1->start(1, gcm::sse_connected_frame());
        sess2->start(1, gcm::sse_connected_frame());
        CHECK(hub->client_count() == 2);

        // Close sess1 and drop our strong ref; max_age_timer_ holds only a
        // weak_ptr so sess1 must expire once cancelled handlers drain.
        sess1->close();
        sess1.reset();
        CHECK(hub->client_count() == 1);
        ioc.restart();
        for (int i = 0; i < 64 && ioc.poll_one() > 0; ++i) {
        }
        CHECK(weak1.expired());

        sess2->close();
        sess2.reset();
        CHECK(hub->client_count() == 0);
        hub->stop_all();
        ioc.restart();
        ioc.run();
        c1.close();
        c2.close();
    }
}

} // namespace

int main() {
    test_static_shared_frames();
    test_hub_cache_hit_and_invalidation();
    test_http_events_cache_last_event_id_and_revoked_token();
    test_zero_client_mutation_skip();
    test_broadcast_shares_single_frame_across_many_sessions();
    test_sse_ping_skips_db_and_hub_evicts_tokens();
    test_sse_capacity_global_vs_per_device();
    test_sse_session_max_age_recycling();
    test_sse_session_enqueue_frame_overflow_eviction();
    test_sse_hub_sync_from_db_coalescing();
    test_multithreaded_thread_pool_teardown_and_mid_sync_shutdown();
    std::cout << "All test_sse_hub_asan checks passed.\n";
    return 0;
}
