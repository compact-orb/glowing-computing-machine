#include "http_session.hpp"
#include "http_sse_test_helpers.hpp"
#include "store.hpp"
#include "store_test_helpers.hpp"
#include "test_common.hpp"

#include <cctype>
#include <chrono>
#include <cstddef>
#include <fcntl.h>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

namespace {

using gcm::test::StoreFixture;
using gcm::test::make_cfg;
using gcm::test::make_wg_pubkey;
using gcm::test::open_sse_client;
using gcm::test::parse_http_response;
using gcm::test::poll_until_idle;
using gcm::test::read_available;
using gcm::test::run_http_request;
using gcm::test::run_http_request_raw;

bool is_hex_16(std::string_view s) {
    if (s.size() != 16) {
        return false;
    }
    for (unsigned char c : s) {
        if (!std::isxdigit(c)) {
            return false;
        }
    }
    return true;
}

void test_framing_unknown_endpoint_and_request_id() {
    StoreFixture fx("gcm-http-framing");

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg("ctrl-secret-session",
                                     "boot-secret-session");
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

    // Malformed HTTP request line -> 400 bad_request with generated request id.
    {
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter,
                                     "NOT_A_VALID_HTTP_LINE\r\n\r\n");
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
        CHECK(resp.json_body["message"] == "Malformed HTTP request");
        CHECK(is_hex_16(resp.request_id));
    }

    // Unknown endpoint echoes sanitized X-Request-Id.
    {
        std::string req =
            "GET /v1/unknown?foo=bar HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: close\r\n"
            "X-Control-Secret: ctrl-secret-session\r\n"
            "X-Request-Id: req-custom-01\r\n"
            "\r\n";
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter, req);
        CHECK(resp.status == 404);
        CHECK(resp.json_body["error"] == "not_found");
        CHECK(resp.request_id == "req-custom-01");
    }

    // Missing X-Request-Id generates a single 16-char hex ID.
    {
        std::string req =
            "GET /v1/unknown HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Connection: close\r\n"
            "X-Control-Secret: ctrl-secret-session\r\n"
            "\r\n";
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter, req);
        CHECK(resp.status == 404);
        CHECK(is_hex_16(resp.request_id));
    }
}

void test_control_secret_precedence_and_413_limits() {
    StoreFixture fx("gcm-http-413");

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg("ctrl-secret-session",
                                     "boot-secret-session");
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

    // Unauthenticated oversized Content-Length must return 403, not 413.
    {
        std::string req =
            "POST /v1/register HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: wrong-secret\r\n"
            "X-Request-Id: unauth-big-cl\r\n"
            "Content-Length: 70000\r\n"
            "\r\n";
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter, req);
        CHECK(resp.status == 403);
        CHECK(resp.json_body["error"] == "forbidden");
        CHECK(resp.request_id == "unauth-big-cl");
    }

    // Unauthenticated oversized chunked body must return 403, not 413.
    {
        std::string req =
            "POST /v1/register HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Request-Id: unauth-big-chunked\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n";
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter, req);
        CHECK(resp.status == 403);
        CHECK(resp.json_body["error"] == "forbidden");
        CHECK(resp.request_id == "unauth-big-chunked");
    }

    // Authenticated oversized Content-Length (> 64 KiB) returns 413.
    {
        std::string req =
            "POST /v1/endpoint HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: ctrl-secret-session\r\n"
            "X-Request-Id: auth-big-cl\r\n"
            "Content-Length: 65537\r\n"
            "\r\n";
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter, req);
        CHECK(resp.status == 413);
        CHECK(resp.json_body["error"] == "payload_too_large");
        CHECK(resp.json_body["message"] ==
              "Request body exceeds 64 KiB limit");
        CHECK(resp.request_id == "auth-big-cl");
    }

    // Authenticated oversized chunked body (> 64 KiB) returns 413.
    {
        // 0x10001 = 65537 bytes in a single chunk.
        std::string chunk_payload(65537, 'x');
        std::string req =
            "POST /v1/endpoint HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: ctrl-secret-session\r\n"
            "X-Request-Id: auth-big-chunked\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "10001\r\n" +
            chunk_payload +
            "\r\n"
            "0\r\n\r\n";
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter, req);
        CHECK(resp.status == 413);
        CHECK(resp.json_body["error"] == "payload_too_large");
        CHECK(resp.json_body["message"] ==
              "Request body exceeds 64 KiB limit");
        CHECK(resp.request_id == "auth-big-chunked");
    }
}

void test_method_not_allowed_guards() {
    StoreFixture fx("gcm-http-405");

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg("ctrl-secret-session",
                                     "boot-secret-session");
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

    struct Case {
        const char *method;
        const char *path;
    };
    const Case cases[] = {
        {"GET", "/v1/register"},
        {"GET", "/v1/endpoint"},
        {"POST", "/v1/events"},
        {"GET", "/v1/unregister"},
    };
    for (const auto &c : cases) {
        std::string req = std::string(c.method) + " " + c.path +
                          " HTTP/1.1\r\n"
                          "Host: localhost\r\n"
                          "Connection: close\r\n"
                          "X-Control-Secret: ctrl-secret-session\r\n"
                          "Content-Length: 0\r\n"
                          "\r\n";
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter, req);
        CHECK(resp.status == 405);
        CHECK(resp.json_body["error"] == "method_not_allowed");
        CHECK(resp.json_body["message"] == "Method not allowed");
    }
}

void test_endpoint_and_unregister_device_id_and_mismatch() {
    StoreFixture fx("gcm-http-devid");

    auto r1 = fx.store.register_device("dev-1", make_wg_pubkey(1),
                                       std::nullopt, std::nullopt);
    CHECK(r1.ok);
    auto r2 = fx.store.register_device("dev-2", make_wg_pubkey(2),
                                       std::nullopt, std::nullopt);
    CHECK(r2.ok);
    const std::string tok1(r1.bearer_token.view());
    const std::string tok2(r2.bearer_token.view());

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg("ctrl-secret-session",
                                     "boot-secret-session");
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

    auto make_post = [&](const char *path, const std::string &token,
                         const std::string &body) {
        return std::string("POST ") + path +
               " HTTP/1.1\r\n"
               "Host: localhost\r\n"
               "Connection: close\r\n"
               "X-Control-Secret: ctrl-secret-session\r\n"
               "Authorization: Bearer " +
               token +
               "\r\n"
               "Content-Type: application/json\r\n"
               "Content-Length: " +
               std::to_string(body.size()) +
               "\r\n"
               "\r\n" +
               body;
    };

    // /v1/endpoint: malformed JSON -> 400.
    {
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter,
                                     make_post("/v1/endpoint", tok1, "{bad"));
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
        CHECK(resp.json_body["message"] == "Body must be a bounded JSON object");
    }

    // /v1/endpoint: non-string device_id -> 400.
    {
        auto resp = run_http_request(
            ioc, fx.store, hub, cfg, limiter,
            make_post("/v1/endpoint", tok1, R"({"device_id":123})"));
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
        CHECK(resp.json_body["message"] == "device_id must be a string");
    }

    // /v1/endpoint: mismatched device_id -> 403 device_mismatch (even when
    // endpoint fields are invalid, verifying precedence).
    {
        auto resp = run_http_request(
            ioc, fx.store, hub, cfg, limiter,
            make_post("/v1/endpoint", tok1, R"({"device_id":"dev-2"})"));
        CHECK(resp.status == 403);
        CHECK(resp.json_body["error"] == "device_mismatch");
        CHECK(resp.json_body["message"] ==
              "device_id does not match bearer token");
    }

    // /v1/endpoint: matching device_id succeeds and updates endpoint.
    {
        auto resp = run_http_request(
            ioc, fx.store, hub, cfg, limiter,
            make_post(
                "/v1/endpoint", tok1,
                R"({"device_id":"dev-1","endpoint_ip":"198.51.100.10","endpoint_port":51820})"));
        CHECK(resp.status == 200);
        CHECK(resp.json_body["device_id"] == "dev-1");
        CHECK(resp.json_body["endpoint_ip"] == "198.51.100.10");
        CHECK(resp.json_body["endpoint_port"] == 51820);
    }

    // /v1/unregister: malformed JSON -> 400.
    {
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter,
                                     make_post("/v1/unregister", tok1, "{bad"));
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
    }

    // /v1/unregister: non-string device_id -> 400.
    {
        auto resp = run_http_request(
            ioc, fx.store, hub, cfg, limiter,
            make_post("/v1/unregister", tok1, R"({"device_id":true})"));
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
        CHECK(resp.json_body["message"] == "device_id must be a string");
    }

    // /v1/unregister: mismatched device_id -> 403 device_mismatch.
    {
        auto resp = run_http_request(
            ioc, fx.store, hub, cfg, limiter,
            make_post("/v1/unregister", tok1, R"({"device_id":"dev-2"})"));
        CHECK(resp.status == 403);
        CHECK(resp.json_body["error"] == "device_mismatch");
        CHECK(resp.json_body["message"] ==
              "device_id does not match bearer token");
    }

    // /v1/unregister: empty body removes dev-1.
    {
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter,
                                     make_post("/v1/unregister", tok1, ""));
        CHECK(resp.status == 200);
        CHECK(resp.json_body["removed"] == "dev-1");
    }

    // /v1/unregister: matching device_id removes dev-2.
    {
        auto resp = run_http_request(
            ioc, fx.store, hub, cfg, limiter,
            make_post("/v1/unregister", tok2, R"({"device_id":"dev-2"})"));
        CHECK(resp.status == 200);
        CHECK(resp.json_body["removed"] == "dev-2");
    }

    // Removed token returns 401 invalid_token.
    {
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter,
                                     make_post("/v1/unregister", tok1, ""));
        CHECK(resp.status == 401);
        CHECK(resp.json_body["error"] == "invalid_token");
        CHECK(resp.json_body["message"] == "Invalid or removed bearer token");
    }
}

void test_keep_alive_and_eof_close() {
    StoreFixture fx("gcm-http-keepalive");

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg("ctrl-secret-session",
                                     "boot-secret-session");
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

    auto active = std::make_shared<std::size_t>(0);
    gcm::stream_protocol::socket server_sock(ioc);
    gcm::stream_protocol::socket client_sock(ioc);
    gcm::asio::local::connect_pair(server_sock, client_sock);

    auto router = gcm::HttpRouter::create(ioc.get_executor(), fx.store, hub,
                                          cfg, limiter);
    auto sess = std::make_shared<gcm::HttpSession>(
        std::move(server_sock), hub, cfg, std::move(router), active);
    CHECK(*active == 1);
    CHECK(!sess->is_closed());
    sess->start();

    // Request 1 (keep-alive).
    std::string req1 =
        "GET /v1/unknown HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: keep-alive\r\n"
        "X-Control-Secret: ctrl-secret-session\r\n"
        "X-Request-Id: ka-1\r\n"
        "\r\n";
    gcm::asio::write(client_sock, gcm::asio::buffer(req1));
    poll_until_idle(ioc);
    auto resp1 = parse_http_response(read_available(client_sock));
    CHECK(resp1.status == 404);
    CHECK(resp1.request_id == "ka-1");
    CHECK(!sess->is_closed());

    // Request 2 on the same connection (keep-alive).
    std::string req2 =
        "GET /v1/register HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: keep-alive\r\n"
        "X-Control-Secret: ctrl-secret-session\r\n"
        "X-Request-Id: ka-2\r\n"
        "\r\n";
    gcm::asio::write(client_sock, gcm::asio::buffer(req2));
    poll_until_idle(ioc);
    auto resp2 = parse_http_response(read_available(client_sock));
    CHECK(resp2.status == 405);
    CHECK(resp2.request_id == "ka-2");
    CHECK(!sess->is_closed());

    // Client EOF triggers end_of_stream -> close().
    client_sock.shutdown(gcm::stream_protocol::socket::shutdown_send);
    client_sock.close();
    ioc.restart();
    ioc.run();
    CHECK(sess->is_closed());

    sess.reset();
    CHECK(*active == 0);
}

void test_sse_cache_miss_retry_paths() {
    // Subtest A & B: successful retry upgrade and 401 on concurrent removal.
    {
        StoreFixture fx("gcm-http-sse-retry");

        auto r1 = fx.store.register_device("dev-1", make_wg_pubkey(1),
                                           std::string("198.51.100.1"), 51820);
        CHECK(r1.ok);
        auto r2 = fx.store.register_device("dev-2", make_wg_pubkey(2),
                                           std::string("198.51.100.2"), 51821);
        CHECK(r2.ok);
        const std::string tok1(r1.bearer_token.view());
        const std::string tok2(r2.bearer_token.view());

        gcm::asio::io_context io_ioc(1);
        gcm::asio::io_context db_ioc(1);
        gcm::ServerConfig cfg = make_cfg("ctrl-secret-session",
                                         "boot-secret-session");
        auto hub_ptr =
            gcm::SseHub::create(io_ioc, db_ioc.get_executor(), fx.store, cfg);
        auto &hub = *hub_ptr;
        gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

        auto router = gcm::HttpRouter::create(db_ioc.get_executor(), fx.store,
                                              hub, cfg, limiter);

        auto send_events_req = [&](const std::string &token,
                                   const char *req_id) {
            gcm::stream_protocol::socket server_sock(io_ioc);
            gcm::stream_protocol::socket client_sock(io_ioc);
            gcm::asio::local::connect_pair(server_sock, client_sock);
            auto sess = std::make_shared<gcm::HttpSession>(
                std::move(server_sock), hub, cfg, router);
            sess->start();
            std::string req =
                "GET /v1/events HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "X-Control-Secret: ctrl-secret-session\r\n"
                "X-Request-Id: " +
                std::string(req_id) +
                "\r\n"
                "Authorization: Bearer " +
                token +
                "\r\n"
                "\r\n";
            gcm::asio::write(client_sock, gcm::asio::buffer(req));
            return client_sock;
        };

        // Subtest A: Cache hit expected, then invalidated before upgrade ->
        // retry_sse_snapshot re-reads snapshot + checks token liveness -> 200.
        auto snap = fx.store.get_snapshot(false);
        CHECK(snap.has_value());
        CHECK(hub.get_or_cache_snapshot_frame(*snap) != nullptr);
        CHECK(hub.cached_revision() == snap->revision);
        const std::uint64_t liveness_before = fx.store.is_token_active_calls();

        auto client1 = send_events_req(tok1, "sse-retry-ok");
        poll_until_idle(io_ioc); // reads request, posts to db_ioc
        poll_until_idle(db_ioc); // auth_with_revision, posts to io_ioc
        // Invalidate cache before io_ioc upgrades to force kCacheMiss.
        hub.note_revision(snap->revision + 1);
        CHECK(!hub.cached_revision().has_value());

        poll_until_idle(io_ioc); // upgrade_to_sse -> kCacheMiss -> retry post
        poll_until_idle(db_ioc); // retry_sse_snapshot DB read + is_token_active
        poll_until_idle(io_ioc); // upgrade_to_sse succeeds

        CHECK(fx.store.is_token_active_calls() == liveness_before + 1);
        CHECK(hub.client_count() == 1);
        std::string sse_data = read_available(client1);
        CHECK(sse_data.find("HTTP/1.1 200 OK") == 0);
        CHECK(sse_data.find("event: snapshot\n") != std::string::npos);

        // Subtest B: Token removed while retry_sse_snapshot is queued -> 401.
        auto snap2 = fx.store.get_snapshot(false);
        CHECK(snap2.has_value());
        CHECK(hub.get_or_cache_snapshot_frame(*snap2) != nullptr);

        auto client2 = send_events_req(tok2, "sse-retry-removed");
        poll_until_idle(io_ioc);
        poll_until_idle(db_ioc);
        hub.note_revision(snap2->revision + 1);
        poll_until_idle(io_ioc); // triggers retry_sse_snapshot on db_ioc

        // Remove dev-2 before retry runs on db_ioc.
        auto rem = fx.store.remove_device("dev-2");
        CHECK(rem.ok);

        poll_until_idle(db_ioc);
        poll_until_idle(io_ioc);

        CHECK(hub.client_count() == 1);
        auto resp2 = parse_http_response(read_available(client2));
        CHECK(resp2.status == 401);
        CHECK(resp2.json_body["error"] == "invalid_token");
        CHECK(resp2.json_body["message"] == "Invalid or removed bearer token");
        CHECK(resp2.request_id == "sse-retry-removed");

        hub.stop_all();
        client1.close();
        client2.close();
        poll_until_idle(io_ioc);
        poll_until_idle(db_ioc);
    }

    // Subtest C: DB error during retry_sse_snapshot -> 500 db_error.
    {
        // busy_timeout_ms = 0 so EXCLUSIVE lock fails immediately.
        StoreFixture fx("gcm-http-sse-retry-db-err", "198.19.240.0/24", 0);

        auto r1 = fx.store.register_device("dev-1", make_wg_pubkey(1),
                                           std::string("198.51.100.1"), 51820);
        CHECK(r1.ok);
        const std::string tok1(r1.bearer_token.view());

        gcm::asio::io_context io_ioc(1);
        gcm::asio::io_context db_ioc(1);
        gcm::ServerConfig cfg = make_cfg("ctrl-secret-session",
                                         "boot-secret-session");
        auto hub_ptr =
            gcm::SseHub::create(io_ioc, db_ioc.get_executor(), fx.store, cfg);
        auto &hub = *hub_ptr;
        gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

        auto snap = fx.store.get_snapshot(false);
        CHECK(snap.has_value());
        CHECK(hub.get_or_cache_snapshot_frame(*snap) != nullptr);

        gcm::stream_protocol::socket server_sock(io_ioc);
        gcm::stream_protocol::socket client_sock(io_ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto router = gcm::HttpRouter::create(db_ioc.get_executor(), fx.store,
                                              hub, cfg, limiter);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), hub, cfg, std::move(router));
        sess->start();

        std::string req =
            "GET /v1/events HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: ctrl-secret-session\r\n"
            "X-Request-Id: sse-retry-dberr\r\n"
            "Authorization: Bearer " +
            tok1 +
            "\r\n"
            "\r\n";
        gcm::asio::write(client_sock, gcm::asio::buffer(req));

        poll_until_idle(io_ioc);
        poll_until_idle(db_ioc);
        hub.note_revision(snap->revision + 1);
        poll_until_idle(io_ioc); // queues retry_sse_snapshot on db_ioc

        // Hold exclusive OFD locks on SQLite WAL_READ_LOCK(0..4) bytes in the
        // -shm file so retry_sse_snapshot's get_snapshot fails immediately.
        int shm_fd = ::open((fx.db_path() + "-shm").c_str(), O_RDWR);
        CHECK(shm_fd >= 0);
        struct flock fl{};
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 123;
        fl.l_len = 5;
        fl.l_pid = 0;
        CHECK(::fcntl(shm_fd, F_OFD_SETLK, &fl) == 0);

        poll_until_idle(db_ioc);
        poll_until_idle(io_ioc);

        fl.l_type = F_UNLCK;
        CHECK(::fcntl(shm_fd, F_OFD_SETLK, &fl) == 0);
        ::close(shm_fd);

        CHECK(hub.client_count() == 0);
        auto resp = parse_http_response(read_available(client_sock));
        CHECK(resp.status == 500);
        CHECK(resp.json_body["error"] == "db_error");
        CHECK(resp.json_body["message"] == "Internal database error");
        CHECK(resp.request_id == "sse-retry-dberr");

        hub.stop_all();
        client_sock.close();
        poll_until_idle(io_ioc);
        poll_until_idle(db_ioc);
    }
}

void test_store_error_to_http_error_mapping() {
    struct Case {
        gcm::StoreErrorKind kind;
        gcm::http::status expected_status;
        const char *code;
        const char *message;
    };
    const Case cases[] = {
        {gcm::StoreErrorKind::kInvalidInput,
         gcm::http::status::unprocessable_entity, "invalid_device_id",
         "Invalid device_id"},
        {gcm::StoreErrorKind::kUnauthorized, gcm::http::status::unauthorized,
         "invalid_token", "Invalid or removed bearer token"},
        {gcm::StoreErrorKind::kForbidden, gcm::http::status::forbidden,
         "device_mismatch", "device_id does not match bearer token"},
        {gcm::StoreErrorKind::kNotFound, gcm::http::status::not_found,
         "not_found", "Device not found: dev-x"},
        {gcm::StoreErrorKind::kConflict, gcm::http::status::conflict,
         "pubkey_conflict", "wg_p2p_pubkey belongs to another device"},
        {gcm::StoreErrorKind::kInternal,
         gcm::http::status::internal_server_error, "db_error",
         gcm::kInternalDbErrorMessage},
        {gcm::StoreErrorKind::kNone, gcm::http::status::internal_server_error,
         "unexpected", "Unexpected empty store error"},
    };
    for (const auto &c : cases) {
        gcm::StoreError se{c.kind, c.code, c.message};
        gcm::HttpError he = gcm::store_error_to_http_error(se);
        CHECK(he.status == c.expected_status);
        CHECK(he.code == c.code);
        CHECK(he.message == c.message);
    }
}

void test_per_client_rate_limit_isolation() {
    StoreFixture fx("gcm-http-rl");
    auto r1 = fx.store.register_device("dev-a", make_wg_pubkey(101),
                                       std::string("198.51.100.1"), 51820);
    auto r2 = fx.store.register_device("dev-b", make_wg_pubkey(102),
                                       std::string("198.51.100.2"), 51821);
    CHECK(r1.ok && r2.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    cfg.rate_limit_rps = 0.5;
    cfg.rate_limit_burst = 2.0;
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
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
              ioc, fx.store, hub, cfg, limiter,
              make_ep_req(r1.bearer_token.view(), "198.51.100.1", 51830))
              .status == 200);
    CHECK(run_http_request(
              ioc, fx.store, hub, cfg, limiter,
              make_ep_req(r1.bearer_token.view(), "198.51.100.1", 51831))
              .status == 200);
    // Third request from Client A's IP -> 429.
    auto a_429 = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_ep_req(r1.bearer_token.view(), "198.51.100.1", 51832));
    CHECK(a_429.status == 429);

    // Client A rotating to a fresh IP still hits per-device 429.
    auto a_rot_429 = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_ep_req(r1.bearer_token.view(), "198.51.100.99", 51833));
    CHECK(a_rot_429.status == 429);

    // Client B succeeds on both /v1/endpoint and /v1/events.
    auto b_ep = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_ep_req(r2.bearer_token.view(), "198.51.100.2", 51840));
    CHECK(b_ep.status == 200);

    auto [b_sse_sock, b_sse_resp] = open_sse_client(
        ioc, fx.store, hub, cfg, limiter, r2.bearer_token.view(), "",
        "198.51.100.2");
    CHECK(b_sse_resp.find("HTTP/1.1 200 OK\r\n") == 0);
    CHECK(b_sse_resp.find("event: snapshot\n") != std::string::npos);

    hub.stop_all();
    b_sse_sock.close();
}

void test_http_auth_db_error_returns_500() {
    StoreFixture fx("gcm-http-db-err", "198.19.240.0/24", 20);
    auto r1 = fx.store.register_device("dev-db-err", make_wg_pubkey(210),
                                       std::string("198.51.100.10"), 51820);
    CHECK(r1.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;

    // Hold exclusive OFD locks on SQLite WAL_READ_LOCK(0..4) bytes in the -shm
    // file to force lock contention errors during token auth.
    int shm_fd = ::open((fx.db_path() + "-shm").c_str(), O_RDWR);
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
    std::string ep_resp =
        run_http_request_raw(ioc, fx.store, hub, cfg, limiter, ep_req);
    CHECK(ep_resp.find("HTTP/1.1 500 Internal Server Error\r\n") == 0);
    CHECK(ep_resp.find("\"db_error\"") != std::string::npos);
    CHECK(ep_resp.find("\"Internal database error\"") != std::string::npos);
    CHECK(ep_resp.find("Failed to verify bearer token") == std::string::npos);

    // GET /v1/events -> 500 db_error.
    auto [sse_sock, sse_resp] = open_sse_client(
        ioc, fx.store, hub, cfg, limiter, r1.bearer_token.view());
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
        run_http_request_raw(ioc, fx.store, hub, cfg, limiter, unreg_req);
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
    auto empty_tok_resp =
        run_http_request(ioc, fx.store, hub, cfg, limiter, empty_tok_req);
    CHECK(empty_tok_resp.status == 401);
    CHECK(empty_tok_resp.json_body["error"] == "invalid_token");

    ::close(shm_fd);

    // After lock release, valid token succeeds and unknown token returns 401.
    auto ep_ok_resp =
        run_http_request(ioc, fx.store, hub, cfg, limiter, ep_req);
    CHECK(ep_ok_resp.status == 200);

    std::string bad_tok_req =
        "POST /v1/endpoint HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "X-Control-Secret: " + std::string(cfg.control_secret.view()) + "\r\n"
        "Authorization: Bearer bogus-token\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(ep_body.size()) + "\r\n\r\n" +
        ep_body;
    auto bad_tok_resp =
        run_http_request(ioc, fx.store, hub, cfg, limiter, bad_tok_req);
    CHECK(bad_tok_resp.status == 401);
    CHECK(bad_tok_resp.json_body["error"] == "invalid_token");

    hub.stop_all();
}

void test_http_session_closed_state() {
    StoreFixture fx("gcm-http-closed");
    auto r1 = fx.store.register_device("dev-close", make_wg_pubkey(211),
                                       std::string("198.51.100.20"), 51820);
    CHECK(r1.ok);

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
    auto &hub = *hub_ptr;
    auto router = gcm::HttpRouter::create(ioc.get_executor(), fx.store, hub,
                                          cfg, limiter);

    // 1. Non-keep-alive response sets HttpSession::is_closed().
    {
        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), hub, cfg, router);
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
        auto resp = parse_http_response(read_available(client_sock));
        CHECK(resp.status == 200);
        CHECK(sess->is_closed());
    }

    // 2. Client EOF (end_of_stream) sets HttpSession::is_closed().
    {
        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), hub, cfg, router);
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
            std::move(server_sock), hub, cfg, router);
        sess->start();

        std::string req =
            "GET /v1/events HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Control-Secret: " + std::string(cfg.control_secret.view()) +
            "\r\n"
            "Authorization: Bearer " + std::string(r1.bearer_token.view()) +
            "\r\n\r\n";
        gcm::asio::write(client_sock, gcm::asio::buffer(req));
        poll_until_idle(ioc);
        std::string initial = read_available(client_sock);
        CHECK(initial.find("HTTP/1.1 200 OK\r\n") == 0);
        CHECK(initial.find("event: snapshot\n") != std::string::npos);
        CHECK(sess->is_closed());
        CHECK(hub.client_count() == 1);

        // Calling sess->close() after handoff is a no-op and keeps SSE open.
        sess->close();
        auto ep = fx.store.update_endpoint(
            "dev-close", gcm::sha256_hex(r1.bearer_token.view()), std::nullopt,
            std::string("198.51.100.21"), 51821);
        CHECK(ep.ok && ep.changed);
        auto snap = fx.store.get_snapshot(false);
        CHECK(snap.has_value());
        hub.broadcast_snapshot(*snap);
        poll_until_idle(ioc);
        std::string pushed = read_available(client_sock);
        CHECK(pushed.find("198.51.100.21") != std::string::npos);

        hub.stop_all();
        client_sock.close();
    }
}

void test_http_session_write_timeout() {
    StoreFixture fx("gcm-http-wto");
    auto r1 = fx.store.register_device("dev-wto", make_wg_pubkey(230),
                                       std::string("198.51.100.40"), 51820);
    CHECK(r1.ok);

    // 1. Stalled peer on /v1/register (cleanse_body = true) closes on write
    //    timeout and releases active_sessions_.
    {
        gcm::asio::io_context ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        cfg.http_write_timeout_ms = 50;
        gcm::KeyedRateLimiter limiter(0.0, 100.0);
        auto hub_ptr =
            gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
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

        auto router = gcm::HttpRouter::create(ioc.get_executor(), fx.store, hub,
                                              cfg, limiter);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), hub, cfg, std::move(router), active);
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
        auto hub_ptr =
            gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
        auto &hub = *hub_ptr;
        auto active = std::make_shared<std::size_t>(0);

        gcm::stream_protocol::socket server_sock(ioc);
        gcm::stream_protocol::socket client_sock(ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);

        auto router = gcm::HttpRouter::create(ioc.get_executor(), fx.store, hub,
                                              cfg, limiter);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), hub, cfg, std::move(router), active);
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

        poll_until_idle(ioc);
        auto resp1 = parse_http_response(read_available(client_sock));
        CHECK(resp1.status == 200);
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
        auto resp2 = parse_http_response(read_available(client_sock));
        CHECK(resp2.status == 200);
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
        auto hub_ptr =
            gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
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
        auto resp = run_http_request(ioc, fx.store, hub, cfg, limiter, req);
        CHECK(resp.status == 200);
        hub.stop_all();
    }
}

} // namespace

int main() {
    test_store_error_to_http_error_mapping();
    test_framing_unknown_endpoint_and_request_id();
    test_control_secret_precedence_and_413_limits();
    test_method_not_allowed_guards();
    test_endpoint_and_unregister_device_id_and_mismatch();
    test_keep_alive_and_eof_close();
    test_sse_cache_miss_retry_paths();
    test_per_client_rate_limit_isolation();
    test_http_auth_db_error_returns_500();
    test_http_session_closed_state();
    test_http_session_write_timeout();
    std::cout << "All test_http_session_asan checks passed.\n";
    return 0;
}
