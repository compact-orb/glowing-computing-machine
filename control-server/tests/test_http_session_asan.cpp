#include "http_session.hpp"
#include "store.hpp"
#include "test_common.hpp"

#include <cctype>
#include <cstddef>
#include <fcntl.h>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <unistd.h>

namespace {

using gcm::test::TempDb;
using gcm::test::make_wg_pubkey;

struct ParsedHttpResponse {
    unsigned int status = 0;
    std::string raw_headers;
    std::string body;
    std::string request_id;
    nlohmann::json json_body;
};

gcm::ServerConfig make_cfg() {
    gcm::ServerConfig cfg;
    cfg.control_secret.assign("ctrl-secret-session");
    cfg.bootstrap_secret.assign("boot-secret-session");
    CHECK(cfg.prepare_secret_digests());
    cfg.max_sse_clients = 32;
    cfg.max_sse_queue_bytes = 256 * 1024;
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
            ec == gcm::asio::error::eof ||
            ec == gcm::asio::error::connection_reset) {
            break;
        }
        CHECK(!ec);
    }
    sock.non_blocking(false);
    return out;
}

ParsedHttpResponse parse_http_response(const std::string &raw) {
    auto sep = raw.find("\r\n\r\n");
    CHECK(sep != std::string::npos);

    ParsedHttpResponse out;
    out.raw_headers = raw.substr(0, sep);
    out.body = raw.substr(sep + 4);

    auto line_end = out.raw_headers.find("\r\n");
    std::string status_line =
        (line_end == std::string::npos) ? out.raw_headers
                                        : out.raw_headers.substr(0, line_end);
    auto sp1 = status_line.find(' ');
    CHECK(sp1 != std::string::npos);
    auto sp2 = status_line.find(' ', sp1 + 1);
    std::string code_str =
        (sp2 == std::string::npos)
            ? status_line.substr(sp1 + 1)
            : status_line.substr(sp1 + 1, sp2 - sp1 - 1);
    out.status = static_cast<unsigned int>(std::stoul(code_str));

    std::size_t pos =
        (line_end == std::string::npos) ? out.raw_headers.size() : line_end + 2;
    while (pos < out.raw_headers.size()) {
        auto next = out.raw_headers.find("\r\n", pos);
        std::string line = (next == std::string::npos)
                               ? out.raw_headers.substr(pos)
                               : out.raw_headers.substr(pos, next - pos);
        if (line.rfind("X-Request-Id:", 0) == 0) {
            std::string val = line.substr(13);
            while (!val.empty() && val.front() == ' ') {
                val.erase(val.begin());
            }
            out.request_id = val;
        }
        if (next == std::string::npos) {
            break;
        }
        pos = next + 2;
    }

    auto j = nlohmann::json::parse(out.body, nullptr, false);
    if (!j.is_discarded()) {
        out.json_body = std::move(j);
    }
    return out;
}

ParsedHttpResponse run_http_request(gcm::asio::io_context &ioc,
                                    gcm::Store &store, gcm::SseHub &hub,
                                    const gcm::ServerConfig &cfg,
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

    return parse_http_response(read_available(client_sock));
}

void poll_until_idle(gcm::asio::io_context &ioc) {
    ioc.restart();
    for (int i = 0; i < 64 && ioc.poll_one() > 0; ++i) {
    }
}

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
    TempDb tmp("gcm-http-framing");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::SseHub hub(ioc, ioc.get_executor(), store, cfg);
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

    // Malformed HTTP request line -> 400 bad_request with generated request id.
    {
        auto resp = run_http_request(ioc, store, hub, cfg, limiter,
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter, req);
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter, req);
        CHECK(resp.status == 404);
        CHECK(is_hex_16(resp.request_id));
    }
}

void test_control_secret_precedence_and_413_limits() {
    TempDb tmp("gcm-http-413");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::SseHub hub(ioc, ioc.get_executor(), store, cfg);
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter, req);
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter, req);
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter, req);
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter, req);
        CHECK(resp.status == 413);
        CHECK(resp.json_body["error"] == "payload_too_large");
        CHECK(resp.json_body["message"] ==
              "Request body exceeds 64 KiB limit");
        CHECK(resp.request_id == "auth-big-chunked");
    }
}

void test_method_not_allowed_guards() {
    TempDb tmp("gcm-http-405");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::SseHub hub(ioc, ioc.get_executor(), store, cfg);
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter, req);
        CHECK(resp.status == 405);
        CHECK(resp.json_body["error"] == "method_not_allowed");
        CHECK(resp.json_body["message"] == "Method not allowed");
    }
}

void test_endpoint_and_unregister_device_id_and_mismatch() {
    TempDb tmp("gcm-http-devid");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    auto r1 = store.register_device("dev-1", make_wg_pubkey(1), std::nullopt,
                                    std::nullopt);
    CHECK(r1.ok);
    auto r2 = store.register_device("dev-2", make_wg_pubkey(2), std::nullopt,
                                    std::nullopt);
    CHECK(r2.ok);
    const std::string tok1(r1.bearer_token.view());
    const std::string tok2(r2.bearer_token.view());

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::SseHub hub(ioc, ioc.get_executor(), store, cfg);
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter,
                                     make_post("/v1/endpoint", tok1, "{bad"));
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
        CHECK(resp.json_body["message"] == "Body must be a bounded JSON object");
    }

    // /v1/endpoint: non-string device_id -> 400.
    {
        auto resp = run_http_request(
            ioc, store, hub, cfg, limiter,
            make_post("/v1/endpoint", tok1, R"({"device_id":123})"));
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
        CHECK(resp.json_body["message"] == "device_id must be a string");
    }

    // /v1/endpoint: mismatched device_id -> 403 device_mismatch (even when
    // endpoint fields are invalid, verifying precedence).
    {
        auto resp = run_http_request(
            ioc, store, hub, cfg, limiter,
            make_post("/v1/endpoint", tok1, R"({"device_id":"dev-2"})"));
        CHECK(resp.status == 403);
        CHECK(resp.json_body["error"] == "device_mismatch");
        CHECK(resp.json_body["message"] ==
              "device_id does not match bearer token");
    }

    // /v1/endpoint: matching device_id succeeds and updates endpoint.
    {
        auto resp = run_http_request(
            ioc, store, hub, cfg, limiter,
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
        auto resp = run_http_request(ioc, store, hub, cfg, limiter,
                                     make_post("/v1/unregister", tok1, "{bad"));
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
    }

    // /v1/unregister: non-string device_id -> 400.
    {
        auto resp = run_http_request(
            ioc, store, hub, cfg, limiter,
            make_post("/v1/unregister", tok1, R"({"device_id":true})"));
        CHECK(resp.status == 400);
        CHECK(resp.json_body["error"] == "bad_request");
        CHECK(resp.json_body["message"] == "device_id must be a string");
    }

    // /v1/unregister: mismatched device_id -> 403 device_mismatch.
    {
        auto resp = run_http_request(
            ioc, store, hub, cfg, limiter,
            make_post("/v1/unregister", tok1, R"({"device_id":"dev-2"})"));
        CHECK(resp.status == 403);
        CHECK(resp.json_body["error"] == "device_mismatch");
        CHECK(resp.json_body["message"] ==
              "device_id does not match bearer token");
    }

    // /v1/unregister: empty body removes dev-1.
    {
        auto resp = run_http_request(ioc, store, hub, cfg, limiter,
                                     make_post("/v1/unregister", tok1, ""));
        CHECK(resp.status == 200);
        CHECK(resp.json_body["removed"] == "dev-1");
    }

    // /v1/unregister: matching device_id removes dev-2.
    {
        auto resp = run_http_request(
            ioc, store, hub, cfg, limiter,
            make_post("/v1/unregister", tok2, R"({"device_id":"dev-2"})"));
        CHECK(resp.status == 200);
        CHECK(resp.json_body["removed"] == "dev-2");
    }

    // Removed token returns 401 invalid_token.
    {
        auto resp = run_http_request(ioc, store, hub, cfg, limiter,
                                     make_post("/v1/unregister", tok1, ""));
        CHECK(resp.status == 401);
        CHECK(resp.json_body["error"] == "invalid_token");
        CHECK(resp.json_body["message"] == "Invalid or removed bearer token");
    }
}

void test_keep_alive_and_eof_close() {
    TempDb tmp("gcm-http-keepalive");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    gcm::SseHub hub(ioc, ioc.get_executor(), store, cfg);
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

    auto active = std::make_shared<std::size_t>(0);
    gcm::stream_protocol::socket server_sock(ioc);
    gcm::stream_protocol::socket client_sock(ioc);
    gcm::asio::local::connect_pair(server_sock, client_sock);

    auto sess = std::make_shared<gcm::HttpSession>(
        std::move(server_sock), ioc.get_executor(), store, hub, cfg, limiter,
        active);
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
        TempDb tmp("gcm-http-sse-retry");
        gcm::SubnetRange subnet{};
        std::string err;
        CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

        gcm::Store store;
        CHECK(store.open(tmp.db_path, subnet, &err));

        auto r1 = store.register_device("dev-1", make_wg_pubkey(1),
                                        std::string("198.51.100.1"), 51820);
        CHECK(r1.ok);
        auto r2 = store.register_device("dev-2", make_wg_pubkey(2),
                                        std::string("198.51.100.2"), 51821);
        CHECK(r2.ok);
        const std::string tok1(r1.bearer_token.view());
        const std::string tok2(r2.bearer_token.view());

        gcm::asio::io_context io_ioc(1);
        gcm::asio::io_context db_ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        gcm::SseHub hub(io_ioc, db_ioc.get_executor(), store, cfg);
        gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

        auto send_events_req = [&](const std::string &token,
                                   const char *req_id) {
            gcm::stream_protocol::socket server_sock(io_ioc);
            gcm::stream_protocol::socket client_sock(io_ioc);
            gcm::asio::local::connect_pair(server_sock, client_sock);
            auto sess = std::make_shared<gcm::HttpSession>(
                std::move(server_sock), db_ioc.get_executor(), store, hub, cfg,
                limiter);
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
        auto snap = store.get_snapshot(false);
        CHECK(snap.has_value());
        CHECK(hub.get_or_cache_snapshot_frame(*snap) != nullptr);
        CHECK(hub.cached_revision() == snap->revision);
        const std::uint64_t liveness_before = store.is_token_active_calls();

        auto client1 = send_events_req(tok1, "sse-retry-ok");
        poll_until_idle(io_ioc); // reads request, posts to db_ioc
        poll_until_idle(db_ioc); // auth_with_revision, posts to io_ioc
        // Invalidate cache before io_ioc upgrades to force kCacheMiss.
        hub.note_revision(snap->revision + 1);
        CHECK(!hub.cached_revision().has_value());

        poll_until_idle(io_ioc); // upgrade_to_sse -> kCacheMiss -> retry post
        poll_until_idle(db_ioc); // retry_sse_snapshot DB read + is_token_active
        poll_until_idle(io_ioc); // upgrade_to_sse succeeds

        CHECK(store.is_token_active_calls() == liveness_before + 1);
        CHECK(hub.client_count() == 1);
        std::string sse_data = read_available(client1);
        CHECK(sse_data.find("HTTP/1.1 200 OK") == 0);
        CHECK(sse_data.find("event: snapshot\n") != std::string::npos);

        // Subtest B: Token removed while retry_sse_snapshot is queued -> 401.
        auto snap2 = store.get_snapshot(false);
        CHECK(snap2.has_value());
        CHECK(hub.get_or_cache_snapshot_frame(*snap2) != nullptr);

        auto client2 = send_events_req(tok2, "sse-retry-removed");
        poll_until_idle(io_ioc);
        poll_until_idle(db_ioc);
        hub.note_revision(snap2->revision + 1);
        poll_until_idle(io_ioc); // triggers retry_sse_snapshot on db_ioc

        // Remove dev-2 before retry runs on db_ioc.
        auto rem = store.remove_device("dev-2");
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
        TempDb tmp("gcm-http-sse-retry-db-err");
        gcm::SubnetRange subnet{};
        std::string err;
        CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

        gcm::Store store;
        // busy_timeout_ms = 0 so EXCLUSIVE lock fails immediately.
        CHECK(store.open(tmp.db_path, subnet, &err, 0));

        auto r1 = store.register_device("dev-1", make_wg_pubkey(1),
                                        std::string("198.51.100.1"), 51820);
        CHECK(r1.ok);
        const std::string tok1(r1.bearer_token.view());

        gcm::asio::io_context io_ioc(1);
        gcm::asio::io_context db_ioc(1);
        gcm::ServerConfig cfg = make_cfg();
        gcm::SseHub hub(io_ioc, db_ioc.get_executor(), store, cfg);
        gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);

        auto snap = store.get_snapshot(false);
        CHECK(snap.has_value());
        CHECK(hub.get_or_cache_snapshot_frame(*snap) != nullptr);

        gcm::stream_protocol::socket server_sock(io_ioc);
        gcm::stream_protocol::socket client_sock(io_ioc);
        gcm::asio::local::connect_pair(server_sock, client_sock);
        auto sess = std::make_shared<gcm::HttpSession>(
            std::move(server_sock), db_ioc.get_executor(), store, hub, cfg,
            limiter);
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
        int shm_fd = ::open((tmp.db_path + "-shm").c_str(), O_RDWR);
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

} // namespace

int main() {
    test_store_error_to_http_error_mapping();
    test_framing_unknown_endpoint_and_request_id();
    test_control_secret_precedence_and_413_limits();
    test_method_not_allowed_guards();
    test_endpoint_and_unregister_device_id_and_mismatch();
    test_keep_alive_and_eof_close();
    test_sse_cache_miss_retry_paths();
    std::cout << "All test_http_session_asan checks passed.\n";
    return 0;
}
