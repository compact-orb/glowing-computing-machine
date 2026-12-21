#include "http_session.hpp"
#include "store.hpp"
#include "test_common.hpp"

#include <chrono>
#include <fcntl.h>
#include <future>
#include <iostream>
#include <memory>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using gcm::test::TempDb;
using gcm::test::make_wg_pubkey;

gcm::ServerConfig make_cfg() {
    gcm::ServerConfig cfg;
    cfg.control_secret.assign("ctrl-secret-test");
    cfg.bootstrap_secret.assign("boot-secret-test");
    CHECK(cfg.prepare_secret_digests());
    cfg.max_sse_clients = 128;
    cfg.max_sse_queue_bytes = 2 * 1024 * 1024;
    cfg.ping_interval_sec = 0;
    cfg.sse_max_age_sec = 0;
    cfg.rate_limit_rps = 0.0;
    cfg.rate_limit_burst = 100.0;
    return cfg;
}

std::string read_available(gcm::stream_protocol::socket &sock) {
    sock.non_blocking(true);
    std::string out;
    char buf[4096];
    for (;;) {
        gcm::beast::error_code ec;
        std::size_t n = sock.read_some(gcm::asio::buffer(buf), ec);
        if (n > 0) {
            out.append(buf, n);
        }
        if (ec == gcm::asio::error::would_block ||
            ec == gcm::asio::error::try_again ||
            ec == gcm::asio::error::eof) {
            break;
        }
        CHECK(!ec);
    }
    sock.non_blocking(false);
    return out;
}

std::string run_http_request(gcm::asio::io_context &ioc, gcm::Store &store,
                             gcm::SseHub &hub, const gcm::ServerConfig &cfg,
                             gcm::KeyedRateLimiter &limiter,
                             const std::string &raw_req) {
    gcm::stream_protocol::socket server_sock(ioc);
    gcm::stream_protocol::socket client_sock(ioc);
    gcm::asio::local::connect_pair(server_sock, client_sock);

    auto sess = std::make_shared<gcm::HttpSession>(
        std::move(server_sock), ioc.get_executor(), store, hub, cfg, limiter);
    sess->start();

    gcm::asio::write(client_sock, gcm::asio::buffer(raw_req));
    ioc.restart();
    ioc.run();

    return read_available(client_sock);
}

std::pair<gcm::stream_protocol::socket, std::string> open_sse_client(
    gcm::asio::io_context &ioc, gcm::Store &store, gcm::SseHub &hub,
    const gcm::ServerConfig &cfg, gcm::KeyedRateLimiter &limiter,
    std::string_view bearer, const std::string &last_event_id = "",
    const std::string &real_ip = "") {
    gcm::stream_protocol::socket server_sock(ioc);
    gcm::stream_protocol::socket client_sock(ioc);
    gcm::asio::local::connect_pair(server_sock, client_sock);

    auto sess = std::make_shared<gcm::HttpSession>(
        std::move(server_sock), ioc.get_executor(), store, hub, cfg, limiter);
    sess->start();

    std::string req =
        "GET /v1/events HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(bearer) + "\r\n";
    if (!real_ip.empty()) {
        req += "X-Real-IP: " + real_ip + "\r\n";
    }
    if (!last_event_id.empty()) {
        req += "Last-Event-ID: " + last_event_id + "\r\n";
    }
    req += "\r\n";
    gcm::asio::write(client_sock, gcm::asio::buffer(req));

    ioc.restart();
    for (int i = 0; i < 64 && ioc.poll_one() > 0; ++i) {
    }
    std::string initial = read_available(client_sock);
    return {std::move(client_sock), std::move(initial)};
}

void test_store_get_snapshot_optional_tokens() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));
    CHECK(store.get_snapshot_calls() == 0);

    for (unsigned int i = 1; i <= 3; ++i) {
        auto r = store.register_device("dev-" + std::to_string(i),
                                       make_wg_pubkey(i), std::nullopt,
                                       std::nullopt);
        CHECK(r.ok);
    }

    auto with_tokens = store.get_snapshot(true);
    CHECK(with_tokens.has_value());
    CHECK(store.get_snapshot_calls() == 1);
    CHECK(with_tokens->peers.size() == 3);
    CHECK(with_tokens->active_token_hashes.size() == 3);

    auto without_tokens = store.get_snapshot(false);
    CHECK(without_tokens.has_value());
    CHECK(store.get_snapshot_calls() == 2);
    CHECK(without_tokens->revision == with_tokens->revision);
    CHECK(without_tokens->peers.size() == 3);
    CHECK(without_tokens->active_token_hashes.empty());
}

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
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));
    auto r1 = store.register_device("dev-1", make_wg_pubkey(1),
                                    std::string("198.51.100.1"), 51820);
    CHECK(r1.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    auto snap1 = store.get_snapshot(false);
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

    auto r2 = store.register_device("dev-2", make_wg_pubkey(2),
                                    std::string("198.51.100.2"), 51821);
    CHECK(r2.ok);
    auto snap2 = store.get_snapshot(false);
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
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    std::vector<std::string> tokens;
    for (unsigned int i = 1; i <= 4; ++i) {
        auto r = store.register_device("dev-" + std::to_string(i),
                                       make_wg_pubkey(i),
                                       std::string("198.51.100." + std::to_string(i)),
                                       51820 + static_cast<int>(i));
        CHECK(r.ok);
        tokens.emplace_back(r.bearer_token.view());
    }

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    auto rev = store.current_revision();
    CHECK(rev.has_value());
    CHECK(store.get_snapshot_calls() == 0);

    // Last-Event-ID match on empty cache -> ": connected\n\n" with 0 get_snapshot calls.
    auto [sock_match, resp_match] = open_sse_client(
        ioc, store, hub, cfg, limiter, tokens[3], std::to_string(*rev));
    CHECK(resp_match.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(resp_match.find("\r\n\r\n: connected\n\n") != std::string::npos);
    CHECK(store.get_snapshot_calls() == 0);
    CHECK(hub.client_count() == 1);

    // First full-snapshot connect populates cache (1 get_snapshot call).
    auto [sock1, resp1] = open_sse_client(ioc, store, hub, cfg, limiter, tokens[0]);
    CHECK(resp1.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(resp1.find("event: snapshot\ndata: ") != std::string::npos);
    CHECK(store.get_snapshot_calls() == 1);
    auto cached = hub.cached_frame_for_revision(*rev);
    CHECK(cached != nullptr);

    // Subsequent connects at same revision reuse cached frame (0 additional get_snapshot calls).
    auto [sock2, resp2] = open_sse_client(ioc, store, hub, cfg, limiter, tokens[1]);
    auto [sock3, resp3] = open_sse_client(ioc, store, hub, cfg, limiter, tokens[2]);
    CHECK(store.get_snapshot_calls() == 1);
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
    auto rm = store.remove_device("dev-4");
    CHECK(rm.ok);
    std::size_t count_before = hub.client_count();
    auto [sock_revoked, resp_revoked] = open_sse_client(
        ioc, store, hub, cfg, limiter, tokens[3]);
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
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));
    auto r1 = store.register_device("dev-1", make_wg_pubkey(1),
                                    std::string("198.51.100.1"), 51820);
    auto r2 = store.register_device("dev-2", make_wg_pubkey(2),
                                    std::string("198.51.100.2"), 51821);
    CHECK(r1.ok && r2.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    // Pre-populate cache to verify invalidation on zero-client mutation.
    auto pre_snap = store.get_snapshot(false);
    CHECK(pre_snap.has_value());
    hub.get_or_cache_snapshot_frame(*pre_snap);
    CHECK(hub.cached_revision() == pre_snap->revision);
    std::uint64_t calls_before = store.get_snapshot_calls();
    CHECK(hub.client_count() == 0);

    // POST /v1/endpoint with 0 SSE clients -> 200 OK, 0 get_snapshot calls, cache invalidated.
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
    std::string ep_resp =
        run_http_request(ioc, store, hub, cfg, limiter, ep_req);
    CHECK(ep_resp.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(store.get_snapshot_calls() == calls_before);
    CHECK(!hub.cached_revision().has_value());

    // POST /v1/unregister with 0 SSE clients -> 200 OK, 0 get_snapshot calls.
    std::string unreg_req =
        "POST /v1/unregister HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(r2.bearer_token.view()) + "\r\n"
        "Content-Length: 0\r\n\r\n";
    std::string unreg_resp =
        run_http_request(ioc, store, hub, cfg, limiter, unreg_req);
    CHECK(unreg_resp.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(store.get_snapshot_calls() == calls_before);

    // Now connect 1 SSE client and send POST /v1/endpoint -> 1 get_snapshot call + broadcast delivered.
    auto [sse_sock, initial] = open_sse_client(
        ioc, store, hub, cfg, limiter, r1.bearer_token.view());
    CHECK(initial.find("event: snapshot\n") != std::string::npos);
    std::uint64_t calls_after_connect = store.get_snapshot_calls();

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
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), ioc.get_executor(), store, hub, cfg,
            limiter);
        sess->start();
        gcm::asio::write(client_sock, gcm::asio::buffer(ep_req2));
        ioc.restart();
        for (int i = 0; i < 64 && ioc.poll_one() > 0; ++i) {
        }
        std::string ep_resp2 = read_available(client_sock);
        CHECK(ep_resp2.find("HTTP/1.1 200 OK\r\n") == 0);
    }
    CHECK(store.get_snapshot_calls() == calls_after_connect + 1);
    std::string pushed = read_available(sse_sock);
    CHECK(pushed.find("198.51.100.100") != std::string::npos);

    hub.stop_all();
    sse_sock.close();
}

void test_broadcast_shares_single_frame_across_many_sessions() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    constexpr unsigned int kPeers = 128;
    constexpr std::size_t kClients = 64;
    std::vector<std::string> tokens;
    tokens.reserve(kPeers);
    for (unsigned int i = 1; i <= kPeers; ++i) {
        auto r = store.register_device(
            "peer-" + std::to_string(i), make_wg_pubkey(i),
            std::string("198.51.100." + std::to_string((i % 200) + 1)),
            10000 + static_cast<int>(i));
        CHECK(r.ok);
        tokens.emplace_back(r.bearer_token.view());
    }

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    std::vector<gcm::stream_protocol::socket> client_socks;
    client_socks.reserve(kClients);
    for (std::size_t i = 0; i < kClients; ++i) {
        auto [sock, initial] = open_sse_client(
            ioc, store, hub, cfg, limiter, tokens[i]);
        CHECK(initial.find("event: snapshot\n") != std::string::npos);
        client_socks.push_back(std::move(sock));
    }
    // Reconnect storm of 64 clients should have performed exactly 1 get_snapshot call!
    CHECK(store.get_snapshot_calls() == 1);

    auto ep = store.update_endpoint("peer-1", gcm::sha256_hex(tokens[0]),
                                    std::nullopt, std::string("198.51.100.250"),
                                    44444);
    CHECK(ep.ok && ep.changed);
    auto snap = store.get_snapshot(false);
    CHECK(snap.has_value());
    hub.broadcast_snapshot(*snap);

    auto cached = hub.cached_frame_for_revision(snap->revision);
    CHECK(cached != nullptr);

    ioc.restart();
    for (int i = 0; i < 512 && ioc.poll_one() > 0; ++i) {
    }
    for (auto &sock : client_socks) {
        std::string pushed = read_available(sock);
        CHECK(pushed == *cached);
    }

    hub.stop_all();
    for (auto &sock : client_socks) {
        sock.close();
    }
}

void test_per_client_rate_limit_isolation() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));
    auto r1 = store.register_device("dev-a", make_wg_pubkey(101),
                                    std::string("198.51.100.1"), 51820);
    auto r2 = store.register_device("dev-b", make_wg_pubkey(102),
                                    std::string("198.51.100.2"), 51821);
    CHECK(r1.ok && r2.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    cfg.rate_limit_rps = 0.5;
    cfg.rate_limit_burst = 2.0;
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    auto make_ep_req = [&](std::string_view bearer,
                           const std::string &real_ip, int port) {
        std::string body = R"({"endpoint_ip":"198.51.100.50","endpoint_port":)" +
                           std::to_string(port) + "}";
        return "POST /v1/endpoint HTTP/1.1\r\n"
               "Host: localhost\r\n"
               "Connection: close\r\n"
               "X-Control-Secret: " + std::string(cfg.control_secret.view()) +
               "\r\n"
               "X-Real-IP: " + real_ip + "\r\n"
               "Authorization: Bearer " + std::string(bearer) + "\r\n"
               "Content-Type: application/json\r\n"
               "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
               body;
    };

    // Exhaust Client A's per-IP and per-device burst (2).
    CHECK(run_http_request(
              ioc, store, hub, cfg, limiter,
              make_ep_req(r1.bearer_token.view(), "198.51.100.1", 51830))
              .find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(run_http_request(
              ioc, store, hub, cfg, limiter,
              make_ep_req(r1.bearer_token.view(), "198.51.100.1", 51831))
              .find("HTTP/1.1 200 OK\r\n") == 0);
    // Third request from Client A's IP -> 429.
    std::string a_429 = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_ep_req(r1.bearer_token.view(), "198.51.100.1", 51832));
    CHECK(a_429.find("HTTP/1.1 429 Too Many Requests\r\n") == 0);

    // Client A rotating to a fresh IP still hits per-device 429.
    std::string a_rot_429 = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_ep_req(r1.bearer_token.view(), "198.51.100.99", 51833));
    CHECK(a_rot_429.find("HTTP/1.1 429 Too Many Requests\r\n") == 0);

    // Client B succeeds on both /v1/endpoint and /v1/events.
    std::string b_ep = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_ep_req(r2.bearer_token.view(), "198.51.100.2", 51840));
    CHECK(b_ep.find("HTTP/1.1 200 OK\r\n") == 0);

    auto [b_sse_sock, b_sse_resp] = open_sse_client(
        ioc, store, hub, cfg, limiter, r2.bearer_token.view(), "",
        "198.51.100.2");
    CHECK(b_sse_resp.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(b_sse_resp.find("event: snapshot\n") != std::string::npos);

    hub.stop_all();
    b_sse_sock.close();
}

void test_sse_ping_skips_db_and_hub_evicts_tokens() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    const std::string pk1 = make_wg_pubkey(201);
    const std::string pk2 = make_wg_pubkey(202);
    const std::string pk3 = make_wg_pubkey(203);
    auto r1 = store.register_device("dev-1", pk1, std::string("198.51.100.1"),
                                    51820);
    auto r2 = store.register_device("dev-2", pk2, std::string("198.51.100.2"),
                                    51821);
    auto r3 = store.register_device("dev-3", pk3, std::string("198.51.100.3"),
                                    51822);
    CHECK(r1.ok && r2.ok && r3.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    cfg.ping_interval_sec = 1;
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    CHECK(store.is_token_active_calls() == 0);

    auto [sock1, init1] =
        open_sse_client(ioc, store, hub, cfg, limiter, r1.bearer_token.view());
    auto [sock2, init2] =
        open_sse_client(ioc, store, hub, cfg, limiter, r2.bearer_token.view());
    auto [sock3, init3] =
        open_sse_client(ioc, store, hub, cfg, limiter, r3.bearer_token.view());
    CHECK(init1.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(init2.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(init3.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(hub.client_count() == 3);

    const std::uint64_t active_calls_after_connect =
        store.is_token_active_calls();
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
    CHECK(store.is_token_active_calls() == active_calls_after_connect);

    // Out-of-process device removal still evicts active SSE session via
    // SseHub::sync_from_db() (1s revision polling).
    auto rm = store.remove_device("dev-1");
    CHECK(rm.ok && rm.found);
    for (int i = 0; i < 30 && hub.device_client_count("dev-1") > 0; ++i) {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(100));
    }
    CHECK(hub.device_client_count("dev-1") == 0);
    CHECK(hub.device_client_count("dev-2") == 1);
    CHECK(hub.device_client_count("dev-3") == 1);
    CHECK(hub.client_count() == 2);
    CHECK(store.is_token_active_calls() == active_calls_after_connect);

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
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), ioc.get_executor(), store, hub, cfg,
            limiter);
        sess->start();
        gcm::asio::write(client_sock, gcm::asio::buffer(rot_req));
        ioc.restart();
        for (int i = 0; i < 64 && ioc.poll_one() > 0; ++i) {
        }
        std::string rot_resp = read_available(client_sock);
        CHECK(rot_resp.find("HTTP/1.1 200 OK\r\n") == 0);
    }
    CHECK(hub.device_client_count("dev-2") == 0);
    CHECK(hub.device_client_count("dev-3") == 1);
    CHECK(hub.client_count() == 1);
    CHECK(store.is_token_active_calls() == active_calls_after_connect);

    hub.stop_all();
    sock1.close();
    sock2.close();
    sock3.close();
}

void test_secret_rotation_updates_prehashed_digests() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    CHECK(cfg.control_secret_digest.has_value());
    CHECK(cfg.bootstrap_secret_digest.has_value());
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    auto make_reg_req = [](std::string_view ctrl, std::string_view boot,
                           const std::string &dev_id, const std::string &pk) {
        std::string body =
            std::string(R"({"device_id":")") + dev_id +
            R"(","wg_p2p_pubkey":")" + pk + R"("})";
        return "POST /v1/register HTTP/1.1\r\n"
               "Host: localhost\r\n"
               "Connection: close\r\n"
               "X-Control-Secret: " + std::string(ctrl) + "\r\n"
               "Authorization: Bearer " + std::string(boot) + "\r\n"
               "Content-Type: application/json\r\n"
               "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
               body;
    };

    const std::string pk1 = make_wg_pubkey(11);
    // Initial pre-hashed secrets succeed; mismatched secrets return 403.
    std::string resp = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_reg_req(cfg.control_secret.view(), cfg.bootstrap_secret.view(),
                     "rot-dev", pk1));
    CHECK(resp.find("HTTP/1.1 200 OK\r\n") == 0);

    resp = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_reg_req("wrong-ctrl", cfg.bootstrap_secret.view(), "rot-dev",
                     pk1));
    CHECK(resp.find("HTTP/1.1 403 Forbidden\r\n") == 0);

    resp = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_reg_req(cfg.control_secret.view(), "wrong-boot", "rot-dev", pk1));
    CHECK(resp.find("HTTP/1.1 403 Forbidden\r\n") == 0);

    // Rotate secrets and refresh pre-hashed digests.
    const std::string old_ctrl(cfg.control_secret.view());
    const std::string old_boot(cfg.bootstrap_secret.view());
    cfg.control_secret.assign("ctrl-secret-rotated");
    cfg.bootstrap_secret.assign("boot-secret-rotated");
    CHECK(cfg.prepare_secret_digests());

    resp = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_reg_req(old_ctrl, cfg.bootstrap_secret.view(), "rot-dev", pk1));
    CHECK(resp.find("HTTP/1.1 403 Forbidden\r\n") == 0);

    resp = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_reg_req(cfg.control_secret.view(), old_boot, "rot-dev", pk1));
    CHECK(resp.find("HTTP/1.1 403 Forbidden\r\n") == 0);

    resp = run_http_request(
        ioc, store, hub, cfg, limiter,
        make_reg_req(cfg.control_secret.view(), cfg.bootstrap_secret.view(),
                     "rot-dev", pk1));
    CHECK(resp.find("HTTP/1.1 200 OK\r\n") == 0);

    // Unprepared ServerConfig (no pre-hashed digests) falls back cleanly.
    gcm::ServerConfig fallback_cfg;
    fallback_cfg.control_secret.assign("fallback-ctrl");
    fallback_cfg.bootstrap_secret.assign("fallback-boot");
    fallback_cfg.rate_limit_rps = 0.0;
    CHECK(!fallback_cfg.control_secret_digest.has_value());
    CHECK(!fallback_cfg.bootstrap_secret_digest.has_value());

    resp = run_http_request(
        ioc, store, hub, fallback_cfg, limiter,
        make_reg_req("fallback-ctrl", "fallback-boot", "rot-dev", pk1));
    CHECK(resp.find("HTTP/1.1 200 OK\r\n") == 0);

    resp = run_http_request(
        ioc, store, hub, fallback_cfg, limiter,
        make_reg_req("wrong-ctrl", "fallback-boot", "rot-dev", pk1));
    CHECK(resp.find("HTTP/1.1 403 Forbidden\r\n") == 0);

    hub.stop_all();
}

void test_http_auth_db_error_returns_500() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err, 20));
    auto r1 = store.register_device("dev-db-err", make_wg_pubkey(210),
                                    std::string("198.51.100.10"), 51820);
    CHECK(r1.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    // Hold exclusive OFD locks on SQLite WAL_READ_LOCK(0..4) bytes in the -shm
    // file to force lock contention errors during token auth.
    int shm_fd = ::open((tmp.db_path + "-shm").c_str(), O_RDWR);
    CHECK(shm_fd >= 0);
    struct flock fl{};
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 123;
    fl.l_len = 5;
    fl.l_pid = 0;
    CHECK(::fcntl(shm_fd, F_OFD_SETLK, &fl) == 0);

    // POST /v1/endpoint -> 500 db_error.
    std::string ep_body =
        R"({"endpoint_ip":"198.51.100.11","endpoint_port":51821})";
    std::string ep_req =
        "POST /v1/endpoint HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(r1.bearer_token.view()) + "\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(ep_body.size()) + "\r\n\r\n" +
        ep_body;
    std::string ep_resp = run_http_request(ioc, store, hub, cfg, limiter, ep_req);
    CHECK(ep_resp.find("HTTP/1.1 500 Internal Server Error\r\n") == 0);
    CHECK(ep_resp.find("\"db_error\"") != std::string::npos);
    CHECK(ep_resp.find("\"Internal database error\"") != std::string::npos);
    CHECK(ep_resp.find("Failed to verify bearer token") == std::string::npos);

    // GET /v1/events -> 500 db_error.
    auto [sse_sock, sse_resp] =
        open_sse_client(ioc, store, hub, cfg, limiter, r1.bearer_token.view());
    CHECK(sse_resp.find("HTTP/1.1 500 Internal Server Error\r\n") == 0);
    CHECK(sse_resp.find("\"db_error\"") != std::string::npos);
    CHECK(sse_resp.find("\"Internal database error\"") != std::string::npos);
    CHECK(sse_resp.find("Failed to verify bearer token") == std::string::npos);
    CHECK(hub.client_count() == 0);
    sse_sock.close();

    // POST /v1/unregister -> 500 db_error.
    std::string unreg_req =
        "POST /v1/unregister HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer " + std::string(r1.bearer_token.view()) + "\r\n"
        "Content-Length: 0\r\n\r\n";
    std::string unreg_resp =
        run_http_request(ioc, store, hub, cfg, limiter, unreg_req);
    CHECK(unreg_resp.find("HTTP/1.1 500 Internal Server Error\r\n") == 0);
    CHECK(unreg_resp.find("\"db_error\"") != std::string::npos);
    CHECK(unreg_resp.find("\"Internal database error\"") != std::string::npos);
    CHECK(unreg_resp.find("Failed to verify bearer token") == std::string::npos);

    // Empty bearer token still returns 401 invalid_token even while DB is locked.
    std::string empty_tok_req =
        "POST /v1/endpoint HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer \r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(ep_body.size()) + "\r\n\r\n" +
        ep_body;
    std::string empty_tok_resp =
        run_http_request(ioc, store, hub, cfg, limiter, empty_tok_req);
    CHECK(empty_tok_resp.find("HTTP/1.1 401 Unauthorized\r\n") == 0);
    CHECK(empty_tok_resp.find("\"invalid_token\"") != std::string::npos);

    ::close(shm_fd);

    // After lock release, valid token succeeds and unknown token returns 401.
    std::string ep_ok_resp =
        run_http_request(ioc, store, hub, cfg, limiter, ep_req);
    CHECK(ep_ok_resp.find("HTTP/1.1 200 OK\r\n") == 0);

    std::string bad_tok_req =
        "POST /v1/endpoint HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer bogus-token\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(ep_body.size()) + "\r\n\r\n" +
        ep_body;
    std::string bad_tok_resp =
        run_http_request(ioc, store, hub, cfg, limiter, bad_tok_req);
    CHECK(bad_tok_resp.find("HTTP/1.1 401 Unauthorized\r\n") == 0);
    CHECK(bad_tok_resp.find("\"invalid_token\"") != std::string::npos);

    hub.stop_all();
}

void test_http_session_closed_state() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));
    auto r1 = store.register_device("dev-close", make_wg_pubkey(211),
                                    std::string("198.51.100.20"), 51820);
    CHECK(r1.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;

    // 1. Non-keep-alive response sets HttpSession::is_closed().
    {
        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), ioc.get_executor(), store, hub, cfg,
            limiter);
        CHECK(!sess->is_closed());
        sess->start();

        std::string body =
            R"({"endpoint_ip":"198.51.100.20","endpoint_port":51820})";
        std::string req =
            "POST /v1/endpoint HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: close\r\n"
            "X-Control-Secret: " + std::string(cfg.control_secret.view()) +
            "\r\n"
            "Authorization: Bearer " + std::string(r1.bearer_token.view()) +
            "\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
            body;
        gcm::asio::write(client_sock, gcm::asio::buffer(req));
        ioc.restart();
        ioc.run();
        std::string resp = read_available(client_sock);
        CHECK(resp.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(sess->is_closed());
    }

    // 2. Client EOF (end_of_stream) sets HttpSession::is_closed().
    {
        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), ioc.get_executor(), store, hub, cfg,
            limiter);
        sess->start();
        client_sock.close();
        ioc.restart();
        ioc.run();
        CHECK(sess->is_closed());
    }

    // 3. SSE handoff sets HttpSession::is_closed() without closing moved socket.
    {
        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), ioc.get_executor(), store, hub, cfg,
            limiter);
        sess->start();

        std::string req =
            "GET /v1/events HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: " + std::string(cfg.control_secret.view()) +
            "\r\n"
            "Authorization: Bearer " + std::string(r1.bearer_token.view()) +
            "\r\n\r\n";
        gcm::asio::write(client_sock, gcm::asio::buffer(req));
        ioc.restart();
        for (int i = 0; i < 64 && ioc.poll_one() > 0; ++i) {
        }
        std::string initial = read_available(client_sock);
        CHECK(initial.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(initial.find("event: snapshot\n") != std::string::npos);
        CHECK(sess->is_closed());
        CHECK(hub.client_count() == 1);

        // Calling sess->close() after handoff is a no-op and keeps SSE open.
        sess->close();
        auto ep = store.update_endpoint("dev-close",
                                        gcm::sha256_hex(r1.bearer_token.view()),
                                        std::nullopt,
                                        std::string("198.51.100.21"), 51821);
        CHECK(ep.ok && ep.changed);
        auto snap = store.get_snapshot(false);
        CHECK(snap.has_value());
        hub.broadcast_snapshot(*snap);
        ioc.restart();
        for (int i = 0; i < 64 && ioc.poll_one() > 0; ++i) {
        }
        std::string pushed = read_available(client_sock);
        CHECK(pushed.find("198.51.100.21") != std::string::npos);

        hub.stop_all();
        client_sock.close();
    }
}

void test_sse_capacity_global_vs_per_device() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));
    auto r1 = store.register_device("dev-cap-1", make_wg_pubkey(220),
                                    std::string("198.51.100.30"), 51820);
    auto r2 = store.register_device("dev-cap-2", make_wg_pubkey(221),
                                    std::string("198.51.100.31"), 51820);
    CHECK(r1.ok && r2.ok);

    // Per-device cap below global cap.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        cfg.max_sse_clients = 4;
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
        auto &hub = *hub_ptr;

        auto [s1, resp1] = open_sse_client(
            ioc, store, hub, cfg, limiter, r1.bearer_token.view());
        auto [s2, resp2] = open_sse_client(
            ioc, store, hub, cfg, limiter, r1.bearer_token.view());
        CHECK(resp1.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(resp2.find("HTTP/1.1 200 OK\r\n") == 0);

        auto [s3, resp3] = open_sse_client(
            ioc, store, hub, cfg, limiter, r1.bearer_token.view());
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
        auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
        auto &hub = *hub_ptr;

        auto [s1, resp1] = open_sse_client(
            ioc, store, hub, cfg, limiter, r1.bearer_token.view());
        auto [s2, resp2] = open_sse_client(
            ioc, store, hub, cfg, limiter, r2.bearer_token.view());
        CHECK(resp1.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(resp2.find("HTTP/1.1 200 OK\r\n") == 0);

        auto [s3, resp3] = open_sse_client(
            ioc, store, hub, cfg, limiter, r1.bearer_token.view());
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

void test_http_session_write_timeout() {
    TempDb tmp;
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));
    auto r1 = store.register_device("dev-wto", make_wg_pubkey(230),
                                    std::string("198.51.100.40"), 51820);
    CHECK(r1.ok);

    // 1. Stalled peer on /v1/register (cleanse_body = true) closes on write
    //    timeout and releases active_sessions_.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        cfg.http_write_timeout_ms = 50;
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
        auto &hub = *hub_ptr;
        auto active = std::make_shared<std::size_t>(0);

        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);

        int buf_sz = 4096;
        (void)::setsockopt(server_sock.native_handle(), SOL_SOCKET, SO_SNDBUF,
                           &buf_sz, sizeof(buf_sz));
        (void)::setsockopt(client_sock.native_handle(), SOL_SOCKET, SO_RCVBUF,
                           &buf_sz, sizeof(buf_sz));

        // Pre-fill server->client buffer so http::async_write stalls.
        server_sock.non_blocking(true);
        std::string filler(4096, 'X');
        for (;;) {
            gcm::beast::error_code wec;
            std::size_t n =
                server_sock.write_some(gcm::asio::buffer(filler), wec);
            if (wec == gcm::asio::error::would_block ||
                wec == gcm::asio::error::try_again) {
                break;
            }
            CHECK(!wec && n > 0);
        }
        server_sock.non_blocking(false);

        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), ioc.get_executor(), store, hub, cfg,
            limiter, active);
        std::weak_ptr<gcm::HttpSession> weak_sess = sess;
        CHECK(*active == 1);
        sess->start();
        sess.reset();

        std::string reg_body =
            R"({"device_id":"dev-wto-stalled","wg_p2p_pubkey":")" +
            make_wg_pubkey(231) + R"("})";
        std::string reg_req =
            "POST /v1/register HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: close\r\n"
            "X-Control-Secret: " +
            std::string(cfg.control_secret.view()) + "\r\n"
            "Authorization: Bearer " +
            std::string(cfg.bootstrap_secret.view()) + "\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: " + std::to_string(reg_body.size()) +
            "\r\n\r\n" + reg_body;
        gcm::asio::write(client_sock, gcm::asio::buffer(reg_req));

        auto start = std::chrono::steady_clock::now();
        ioc.restart();
        ioc.run();
        auto elapsed_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start)
                .count();

        CHECK(elapsed_ms < 5000);
        CHECK(weak_sess.expired());
        CHECK(*active == 0);
        client_sock.close();
        hub.stop_all();
    }

    // 2. Keep-alive reuse with short http_write_timeout_ms does not falsely
    //    time out the subsequent read after write completion.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        cfg.http_write_timeout_ms = 50;
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
        auto &hub = *hub_ptr;
        auto active = std::make_shared<std::size_t>(0);

        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);

        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), ioc.get_executor(), store, hub, cfg,
            limiter, active);
        std::weak_ptr<gcm::HttpSession> weak_sess = sess;
        CHECK(*active == 1);
        sess->start();

        std::string body =
            R"({"endpoint_ip":"198.51.100.40","endpoint_port":51820})";
        std::string req1 =
            "POST /v1/endpoint HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: keep-alive\r\n"
            "X-Control-Secret: " +
            std::string(cfg.control_secret.view()) + "\r\n"
            "Authorization: Bearer " +
            std::string(r1.bearer_token.view()) + "\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
            body;
        gcm::asio::write(client_sock, gcm::asio::buffer(req1));

        ioc.restart();
        for (int i = 0; i < 64 && ioc.poll_one() > 0; ++i) {
        }
        std::string resp1 = read_available(client_sock);
        CHECK(resp1.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(!sess->is_closed());
        CHECK(*active == 1);

        // Wait longer than http_write_timeout_ms while idle on keep-alive.
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(80));
        CHECK(!sess->is_closed());
        CHECK(*active == 1);

        std::string req2 =
            "POST /v1/endpoint HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: close\r\n"
            "X-Control-Secret: " +
            std::string(cfg.control_secret.view()) + "\r\n"
            "Authorization: Bearer " +
            std::string(r1.bearer_token.view()) + "\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
            body;
        gcm::asio::write(client_sock, gcm::asio::buffer(req2));
        sess.reset();

        ioc.restart();
        ioc.run();
        std::string resp2 = read_available(client_sock);
        CHECK(resp2.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(weak_sess.expired());
        CHECK(*active == 0);
        client_sock.close();
        hub.stop_all();
    }

    // 3. Non-positive http_write_timeout_ms falls back to default 15s timeout.
    for (int bad_timeout : {0, -1}) {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        cfg.http_write_timeout_ms = bad_timeout;
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
        auto &hub = *hub_ptr;

        std::string body =
            R"({"endpoint_ip":"198.51.100.40","endpoint_port":51820})";
        std::string req =
            "POST /v1/endpoint HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: close\r\n"
            "X-Control-Secret: " +
            std::string(cfg.control_secret.view()) + "\r\n"
            "Authorization: Bearer " +
            std::string(r1.bearer_token.view()) + "\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
            body;
        std::string resp = run_http_request(ioc, store, hub, cfg, limiter, req);
        CHECK(resp.find("HTTP/1.1 200 OK\r\n") == 0);
        hub.stop_all();
    }
}

void test_multithreaded_thread_pool_teardown_and_mid_sync_shutdown() {
    TempDb tmp("gcm-sse-mt-teardown");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));
    auto r1 = store.register_device("dev-mt-1", make_wg_pubkey(1),
                                    std::string("198.51.100.1"), 51820);
    auto r2 = store.register_device("dev-mt-2", make_wg_pubkey(2),
                                    std::string("198.51.100.2"), 51821);
    CHECK(r1.ok && r2.ok);

    // 1. Mid-sync stop_all() with a real asio::thread_pool(1) worker and
    //    two-phase drain.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        gcm::asio::thread_pool db_pool(1);
        auto hub = gcm::SseHub::create(ioc, db_pool.get_executor(), store, cfg);

        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), db_pool.get_executor(), store, *hub, cfg,
            limiter);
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
        auto hub = gcm::SseHub::create(ioc, db_pool.get_executor(), store, cfg);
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
        auto hub = gcm::SseHub::create(ioc, db_pool.get_executor(), store, cfg);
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
        auto hub = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);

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
    test_store_get_snapshot_optional_tokens();
    test_static_shared_frames();
    test_hub_cache_hit_and_invalidation();
    test_http_events_cache_last_event_id_and_revoked_token();
    test_zero_client_mutation_skip();
    test_broadcast_shares_single_frame_across_many_sessions();
    test_per_client_rate_limit_isolation();
    test_sse_ping_skips_db_and_hub_evicts_tokens();
    test_secret_rotation_updates_prehashed_digests();
    test_http_auth_db_error_returns_500();
    test_http_session_closed_state();
    test_sse_capacity_global_vs_per_device();
    test_http_session_write_timeout();
    test_multithreaded_thread_pool_teardown_and_mid_sync_shutdown();
    std::cout << "All test_sse_hub_asan checks passed.\n";
    return 0;
}
