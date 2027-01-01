#include "async_db_dispatch.hpp"
#include "http_router.hpp"
#include "json_codec.hpp"
#include "sse_upgrader.hpp"
#include "store.hpp"
#include "test_common.hpp"

#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using gcm::test::TempDb;
using gcm::test::make_wg_pubkey;

struct CapturedResponse {
    gcm::http::status status = gcm::http::status::unknown;
    nlohmann::json body;
    std::string req_id;
    bool keep_alive = false;
    bool cleanse_body = false;
    std::string etag;
};

struct RouterResult {
    std::optional<CapturedResponse> response;
    std::optional<gcm::SseUpgradeHandoff> sse_handoff;
};

gcm::ServerConfig make_cfg() {
    gcm::ServerConfig cfg;
    cfg.control_secret.assign("ctrl-secret-router");
    cfg.bootstrap_secret.assign("boot-secret-router");
    CHECK(cfg.prepare_secret_digests());
    cfg.max_sse_clients = 32;
    cfg.max_sse_queue_bytes = 256 * 1024;
    cfg.ping_interval_sec = 0;
    cfg.sse_max_age_sec = 0;
    cfg.rate_limit_rps = 0.0;
    cfg.rate_limit_burst = 100.0;
    cfg.p2p_port = 51820;
    return cfg;
}

gcm::http::request<gcm::http::string_body> make_req(
    gcm::http::verb method, std::string_view target, std::string body = "",
    bool keep_alive = true) {
    gcm::http::request<gcm::http::string_body> req(method, target, 11);
    req.set(gcm::http::field::host, "localhost");
    req.keep_alive(keep_alive);
    if (!body.empty()) {
        req.set(gcm::http::field::content_type, "application/json");
        req.body() = std::move(body);
        req.prepare_payload();
    }
    return req;
}

RouterResult
dispatch_sync(gcm::asio::io_context &ioc, const gcm::HttpRouter &router,
              const gcm::http::request<gcm::http::string_body> &req,
              const std::string &req_id = "req-router-1",
              bool *cancelled = nullptr) {
    RouterResult out;
    router.handle_request(
        req, req_id, ioc.get_executor(),
        [cancelled]() { return cancelled != nullptr && *cancelled; },
        [&out](gcm::http::status status, const nlohmann::json &body,
               const std::string &rid, bool keep_alive, bool cleanse_body,
               std::string etag) {
            CHECK(!out.response.has_value());
            out.response = CapturedResponse{status, body, rid, keep_alive,
                                            cleanse_body, std::move(etag)};
        },
        [&out](gcm::SseUpgradeHandoff handoff) {
            CHECK(!out.sse_handoff.has_value());
            out.sse_handoff = std::move(handoff);
        });
    ioc.restart();
    ioc.run();
    return out;
}

void test_peers_to_json_and_error_sanitization() {
    std::vector<gcm::PeerRecord> peers = {
        {"dev-a", make_wg_pubkey(1), "198.19.240.2", "198.51.100.10", 51820},
        {"dev-b", make_wg_pubkey(2), "198.19.240.3", std::nullopt,
         std::nullopt},
    };
    nlohmann::json arr = gcm::peers_to_json(peers);
    CHECK(arr.is_array());
    CHECK(arr.size() == 2);
    CHECK(arr[0]["device_id"] == "dev-a");
    CHECK(arr[0]["endpoint_ip"] == "198.51.100.10");
    CHECK(arr[0]["endpoint_port"] == 51820);
    CHECK(arr[1]["device_id"] == "dev-b");
    CHECK(arr[1]["endpoint_ip"].is_null());
    CHECK(arr[1]["endpoint_port"].is_null());

    nlohmann::json db_err = gcm::format_http_error_json(
        gcm::http::status::internal_server_error, "db_error",
        "sqlite internal detail", "req-db-err");
    CHECK(db_err["schema_version"] == 1);
    CHECK(db_err["error"] == "db_error");
    CHECK(db_err["message"] == gcm::kInternalDbErrorMessage);

    nlohmann::json other_err = gcm::format_http_error_json(
        gcm::http::status::bad_request, "bad_request", "Specific client error",
        "req-400");
    CHECK(other_err["message"] == "Specific client error");
}

void test_routing_methods_and_ip_rate_limit() {
    TempDb tmp("gcm-router-basic");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto router_ptr =
        gcm::HttpRouter::create(ioc.get_executor(), store, hub, cfg, limiter);
    const auto &router = *router_ptr;

    // Unknown route with query string.
    {
        auto req = make_req(gcm::http::verb::get, "/v1/does-not-exist?x=1", "",
                            false);
        auto res = dispatch_sync(ioc, router, req, "req-404");
        CHECK(res.response.has_value());
        CHECK(!res.sse_handoff.has_value());
        CHECK(res.response->status == gcm::http::status::not_found);
        CHECK(res.response->body["error"] == "not_found");
        CHECK(res.response->req_id == "req-404");
        CHECK(!res.response->keep_alive);
        CHECK(!res.response->cleanse_body);
    }

    // Method not allowed on all four endpoints.
    {
        auto r1 = dispatch_sync(ioc, router,
                                make_req(gcm::http::verb::get, "/v1/register"));
        CHECK(r1.response->status == gcm::http::status::method_not_allowed);
        auto r2 = dispatch_sync(ioc, router,
                                make_req(gcm::http::verb::get, "/v1/endpoint"));
        CHECK(r2.response->status == gcm::http::status::method_not_allowed);
        auto r3 =
            dispatch_sync(ioc, router,
                          make_req(gcm::http::verb::get, "/v1/unregister"));
        CHECK(r3.response->status == gcm::http::status::method_not_allowed);
        auto r4 = dispatch_sync(ioc, router,
                                make_req(gcm::http::verb::post, "/v1/events"));
        CHECK(r4.response->status == gcm::http::status::method_not_allowed);
    }

    // Pre-auth IP rate limiting.
    {
        gcm::KeyedRateLimiter tight_limiter(0.001, 1.0);
        auto rl_router = gcm::HttpRouter::create(ioc.get_executor(), store, hub,
                                                 cfg, tight_limiter);
        auto req = make_req(gcm::http::verb::get, "/v1/unknown");
        req.set("X-Real-IP", "203.0.113.5");
        auto first = dispatch_sync(ioc, *rl_router, req, "req-rl-1");
        CHECK(first.response->status == gcm::http::status::not_found);
        auto second = dispatch_sync(ioc, *rl_router, req, "req-rl-2");
        CHECK(second.response->status == gcm::http::status::too_many_requests);
        CHECK(second.response->body["error"] == "rate_limited");
    }
}

void test_register_endpoint_and_unregister() {
    TempDb tmp("gcm-router-crud");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto router_ptr =
        gcm::HttpRouter::create(ioc.get_executor(), store, hub, cfg, limiter);
    const auto &router = *router_ptr;

    // Invalid bootstrap secret -> 403.
    {
        auto req = make_req(
            gcm::http::verb::post, "/v1/register",
            R"({"device_id":"dev-1","wg_p2p_pubkey":")" + make_wg_pubkey(1) +
                R"("})");
        req.set(gcm::http::field::authorization, "Bearer wrong-bootstrap");
        auto res = dispatch_sync(ioc, router, req);
        CHECK(res.response->status == gcm::http::status::forbidden);
        CHECK(res.response->body["error"] == "forbidden");
    }

    // Valid register -> 200 with cleanse_body=true and peers array.
    std::string token;
    {
        auto req = make_req(
            gcm::http::verb::post, "/v1/register",
            R"({"device_id":"dev-1","wg_p2p_pubkey":")" + make_wg_pubkey(1) +
                R"("})");
        req.set(gcm::http::field::authorization, "Bearer boot-secret-router");
        auto res = dispatch_sync(ioc, router, req, "req-reg-1");
        CHECK(res.response.has_value());
        CHECK(res.response->status == gcm::http::status::ok);
        CHECK(res.response->cleanse_body);
        CHECK(res.response->keep_alive);
        CHECK(res.response->body["schema_version"] == 1);
        CHECK(res.response->body["device_id"] == "dev-1");
        CHECK(res.response->body["assigned_ip"] == "198.19.240.2");
        CHECK(res.response->body["p2p_port"] == 51820);
        CHECK(res.response->body["peers"].is_array());
        CHECK(res.response->body["peers"].size() == 1);
        CHECK(res.response->body["peers"][0]["device_id"] == "dev-1");
        token = res.response->body["bearer_token"].get<std::string>();
        CHECK(!token.empty());
    }

    // Cancellation before io_exec return suppresses register response.
    {
        bool cancelled = true;
        auto req = make_req(
            gcm::http::verb::post, "/v1/register",
            R"({"device_id":"dev-cancel","wg_p2p_pubkey":")" +
                make_wg_pubkey(9) + R"("})");
        req.set(gcm::http::field::authorization, "Bearer boot-secret-router");
        auto res =
            dispatch_sync(ioc, router, req, "req-reg-cancel", &cancelled);
        CHECK(!res.response.has_value());
    }

    // /v1/endpoint: invalid token -> 401.
    {
        auto req = make_req(
            gcm::http::verb::post, "/v1/endpoint",
            R"({"endpoint_ip":"198.51.100.1","endpoint_port":51820})");
        req.set(gcm::http::field::authorization, "Bearer invalid-tok");
        auto res = dispatch_sync(ioc, router, req);
        CHECK(res.response->status == gcm::http::status::unauthorized);
        CHECK(res.response->body["error"] == "invalid_token");
    }

    // /v1/endpoint: device_id mismatch -> 403.
    {
        auto req = make_req(
            gcm::http::verb::post, "/v1/endpoint",
            R"({"device_id":"other-dev","endpoint_ip":"198.51.100.1",)"
            R"("endpoint_port":51820})");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        auto res = dispatch_sync(ioc, router, req);
        CHECK(res.response->status == gcm::http::status::forbidden);
        CHECK(res.response->body["error"] == "device_mismatch");
    }

    // /v1/endpoint: update then unchanged no-op.
    std::int64_t rev_after_update = 0;
    {
        auto req = make_req(
            gcm::http::verb::post, "/v1/endpoint",
            R"({"endpoint_ip":"198.51.100.1","endpoint_port":51820})");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        auto res = dispatch_sync(ioc, router, req);
        CHECK(res.response->status == gcm::http::status::ok);
        CHECK(!res.response->cleanse_body);
        CHECK(res.response->body["device_id"] == "dev-1");
        CHECK(res.response->body["endpoint_ip"] == "198.51.100.1");
        CHECK(res.response->body["endpoint_port"] == 51820);
        rev_after_update = res.response->body["revision"].get<std::int64_t>();
        CHECK(rev_after_update > 0);
    }
    {
        auto req = make_req(
            gcm::http::verb::post, "/v1/endpoint",
            R"({"endpoint_ip":"198.51.100.1","endpoint_port":51820})");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        auto res = dispatch_sync(ioc, router, req);
        CHECK(res.response->status == gcm::http::status::ok);
        CHECK(res.response->body["revision"].get<std::int64_t>() ==
              rev_after_update);
    }

    // /v1/unregister: mismatch -> 403, then empty body -> 200.
    {
        auto req = make_req(gcm::http::verb::post, "/v1/unregister",
                            R"({"device_id":"wrong-dev"})");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        auto res = dispatch_sync(ioc, router, req);
        CHECK(res.response->status == gcm::http::status::forbidden);
        CHECK(res.response->body["error"] == "device_mismatch");
    }
    {
        auto req = make_req(gcm::http::verb::post, "/v1/unregister", "");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        auto res = dispatch_sync(ioc, router, req);
        CHECK(res.response->status == gcm::http::status::ok);
        CHECK(res.response->body["removed"] == "dev-1");
        CHECK(res.response->body["revision"].get<std::int64_t>() >
              rev_after_update);
    }
    {
        auto req = make_req(gcm::http::verb::post, "/v1/unregister", "");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        auto res = dispatch_sync(ioc, router, req);
        CHECK(res.response->status == gcm::http::status::unauthorized);
        CHECK(res.response->body["error"] == "invalid_token");
    }
}

void test_sse_upgrader_decisions() {
    TempDb tmp("gcm-router-sse");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    auto reg = store.register_device("dev-sse", make_wg_pubkey(3),
                                     std::nullopt, std::nullopt);
    CHECK(reg.ok);
    const std::string token(reg.bearer_token.view());

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto router_ptr =
        gcm::HttpRouter::create(ioc.get_executor(), store, hub, cfg, limiter);
    const auto &router = *router_ptr;

    // Invalid Last-Event-ID -> 400 bad_request, no handoff.
    {
        auto req = make_req(gcm::http::verb::get, "/v1/events", "", true);
        req.set(gcm::http::field::authorization, "Bearer " + token);
        req.set("Last-Event-ID", "not-a-number");
        auto res = dispatch_sync(ioc, router, req, "req-sse-bad-lei");
        CHECK(res.response.has_value());
        CHECK(!res.sse_handoff.has_value());
        CHECK(res.response->status == gcm::http::status::bad_request);
        CHECK(res.response->body["error"] == "bad_request");
        CHECK(res.response->keep_alive);
    }

    // Missing token -> 401 with keep_alive=false, no handoff.
    {
        auto req = make_req(gcm::http::verb::get, "/v1/events", "", true);
        auto res = dispatch_sync(ioc, router, req, "req-sse-no-tok");
        CHECK(res.response.has_value());
        CHECK(!res.sse_handoff.has_value());
        CHECK(res.response->status == gcm::http::status::unauthorized);
        CHECK(!res.response->keep_alive);
    }

    // Prime hub frame cache and verify cache-hit upgrade skips get_snapshot().
    {
        auto snap = store.get_snapshot(false);
        CHECK(snap.has_value());
        auto cached = hub.get_or_cache_snapshot_frame(*snap);
        CHECK(cached != nullptr);

        const auto snap_calls_before = store.get_snapshot_calls();
        auto req = make_req(gcm::http::verb::get, "/v1/events");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        auto res = dispatch_sync(ioc, router, req, "req-sse-hit");
        CHECK(!res.response.has_value());
        CHECK(res.sse_handoff.has_value());
        CHECK(res.sse_handoff->device_id == "dev-sse");
        CHECK(res.sse_handoff->req_id == "req-sse-hit");
        CHECK(res.sse_handoff->initial_revision == reg.revision);
        CHECK(res.sse_handoff->initial_frame == cached);
        CHECK(store.get_snapshot_calls() == snap_calls_before);
    }

    // Last-Event-ID == current revision -> upgrade with null initial_frame.
    {
        const auto snap_calls_before = store.get_snapshot_calls();
        auto req = make_req(gcm::http::verb::get, "/v1/events");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        req.set("Last-Event-ID", std::to_string(reg.revision));
        auto res = dispatch_sync(ioc, router, req, "req-sse-uptodate");
        CHECK(!res.response.has_value());
        CHECK(res.sse_handoff.has_value());
        CHECK(res.sse_handoff->last_event_id == reg.revision);
        CHECK(res.sse_handoff->initial_frame == nullptr);
        CHECK(store.get_snapshot_calls() == snap_calls_before);
    }

    // Cache-miss fallback: prime cache, advance hub revision between db_exec_
    // and io_exec so upgrade_to_sse triggers retry_sse_snapshot.
    {
        auto snap = store.get_snapshot(false);
        CHECK(snap.has_value());
        CHECK(hub.get_or_cache_snapshot_frame(*snap) != nullptr);

        const auto active_calls_before = store.is_token_active_calls();
        RouterResult res;
        auto req = make_req(gcm::http::verb::get, "/v1/events");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        router.sse_upgrader().handle_events(
            req, "req-sse-miss-ok", false, ioc.get_executor(),
            []() { return false; },
            [&res](gcm::http::status status, const nlohmann::json &body,
                   const std::string &rid, bool ka, bool cleanse,
                   std::string etag) {
                res.response = CapturedResponse{status, body, rid, ka, cleanse,
                                                std::move(etag)};
            },
            [&res](gcm::SseUpgradeHandoff handoff) {
                res.sse_handoff = std::move(handoff);
            });

        // Step 1: run the db_exec_ work item (auth completes expecting cache
        // hit, posts io_exec callback).
        ioc.restart();
        CHECK(ioc.run_one() == 1);
        // Evict cached frame before io_exec callback runs.
        hub.note_revision(reg.revision + 1);
        // Run remaining handlers (cache miss -> retry_sse_snapshot -> upgrade).
        ioc.run();

        CHECK(!res.response.has_value());
        CHECK(res.sse_handoff.has_value());
        CHECK(res.sse_handoff->initial_frame != nullptr);
        CHECK(store.is_token_active_calls() == active_calls_before + 1);
    }

    // Capacity rejection (max_sse_clients == 0 -> 503 too_many_clients).
    {
        gcm::ServerConfig zero_cfg = make_cfg();
        zero_cfg.max_sse_clients = 0;
        auto zero_hub_ptr =
            gcm::SseHub::create(ioc, ioc.get_executor(), store, zero_cfg);
        auto &zero_hub = *zero_hub_ptr;
        auto upgrader = gcm::SseUpgrader::create(ioc.get_executor(), store,
                                                 zero_hub, zero_cfg, limiter);
        CHECK(upgrader->check_sse_capacity("dev-sse").has_value());

        RouterResult res;
        auto req = make_req(gcm::http::verb::get, "/v1/events");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        upgrader->handle_events(
            req, "req-sse-cap", false, ioc.get_executor(),
            []() { return false; },
            [&res](gcm::http::status status, const nlohmann::json &body,
                   const std::string &rid, bool ka, bool cleanse,
                   std::string etag) {
                res.response = CapturedResponse{status, body, rid, ka, cleanse,
                                                std::move(etag)};
            },
            [&res](gcm::SseUpgradeHandoff handoff) {
                res.sse_handoff = std::move(handoff);
            });
        ioc.restart();
        ioc.run();
        CHECK(res.response.has_value());
        CHECK(!res.sse_handoff.has_value());
        CHECK(res.response->status == gcm::http::status::service_unavailable);
        CHECK(res.response->body["error"] == "too_many_clients");
    }

    // Stopped hub suppresses SSE upgrade handoff and responses.
    {
        hub.stop_all();
        auto req = make_req(gcm::http::verb::get, "/v1/events");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        auto res = dispatch_sync(ioc, router, req, "req-sse-stopped");
        CHECK(!res.response.has_value());
        CHECK(!res.sse_handoff.has_value());
    }
}

void test_router_and_upgrader_destroyed_before_async_drain() {
    TempDb tmp("gcm-router-lifetime");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    auto reg = store.register_device("dev-live", make_wg_pubkey(11),
                                     std::nullopt, std::nullopt);
    CHECK(reg.ok);
    const std::string token(reg.bearer_token.view());
    const std::int64_t initial_rev = reg.revision;

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(0.0, 100.0);

    auto dispatch_raw =
        [&](const gcm::HttpRouter &router,
            const gcm::http::request<gcm::http::string_body> &req,
            const std::string &req_id, RouterResult *out) {
        router.handle_request(
            req, req_id, ioc.get_executor(), []() { return false; },
            [out](gcm::http::status status, const nlohmann::json &body,
                  const std::string &rid, bool keep_alive, bool cleanse_body,
                  std::string etag) {
                out->response = CapturedResponse{status, body, rid, keep_alive,
                                                 cleanse_body, std::move(etag)};
            },
            [out](gcm::SseUpgradeHandoff handoff) {
                out->sse_handoff = std::move(handoff);
            });
    };

    // 1. Drop HttpRouter before ioc.run() on /v1/register: db_fn and io_fn
    //    exit early without touching store_ or emitting a response.
    {
        auto router = gcm::HttpRouter::create(ioc.get_executor(), store, hub,
                                              cfg, limiter);
        std::weak_ptr<gcm::HttpRouter> weak_router = router;
        RouterResult res;
        auto req = make_req(
            gcm::http::verb::post, "/v1/register",
            R"({"device_id":"dev-dropped","wg_p2p_pubkey":")" +
                make_wg_pubkey(12) + R"("})");
        req.set(gcm::http::field::authorization, "Bearer boot-secret-router");
        dispatch_raw(*router, req, "req-drop-reg", &res);

        router.reset();
        CHECK(weak_router.expired());

        ioc.restart();
        ioc.run();
        CHECK(!res.response.has_value());
        CHECK(!res.sse_handoff.has_value());
        CHECK(store.current_revision() == initial_rev);
    }

    // 2. Drop HttpRouter before ioc.run() on /v1/endpoint.
    {
        auto router = gcm::HttpRouter::create(ioc.get_executor(), store, hub,
                                              cfg, limiter);
        std::weak_ptr<gcm::HttpRouter> weak_router = router;
        RouterResult res;
        auto req = make_req(
            gcm::http::verb::post, "/v1/endpoint",
            R"({"endpoint_ip":"198.51.100.55","endpoint_port":51820})");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        dispatch_raw(*router, req, "req-drop-ep", &res);

        router.reset();
        CHECK(weak_router.expired());

        ioc.restart();
        ioc.run();
        CHECK(!res.response.has_value());
        CHECK(store.current_revision() == initial_rev);
    }

    // 3. Drop HttpRouter before ioc.run() on /v1/unregister.
    {
        auto router = gcm::HttpRouter::create(ioc.get_executor(), store, hub,
                                              cfg, limiter);
        std::weak_ptr<gcm::HttpRouter> weak_router = router;
        RouterResult res;
        auto req = make_req(gcm::http::verb::post, "/v1/unregister", "");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        dispatch_raw(*router, req, "req-drop-unreg", &res);

        router.reset();
        CHECK(weak_router.expired());

        ioc.restart();
        ioc.run();
        CHECK(!res.response.has_value());
        CHECK(store.current_revision() == initial_rev);
    }

    // 4. Drop HttpRouter between db_exec_ and io_exec on /v1/register so
    //    io_fn observes expired weak_from_this() and skips respond/hub_.
    {
        auto router = gcm::HttpRouter::create(ioc.get_executor(), store, hub,
                                              cfg, limiter);
        std::weak_ptr<gcm::HttpRouter> weak_router = router;
        RouterResult res;
        auto req = make_req(
            gcm::http::verb::post, "/v1/register",
            R"({"device_id":"dev-drop-io","wg_p2p_pubkey":")" +
                make_wg_pubkey(13) + R"("})");
        req.set(gcm::http::field::authorization, "Bearer boot-secret-router");
        dispatch_raw(*router, req, "req-drop-reg-io", &res);

        ioc.restart();
        CHECK(ioc.run_one() == 1); // runs db_fn while router is still alive
        router.reset();
        CHECK(weak_router.expired());
        ioc.run(); // runs io_fn -> returns early
        CHECK(!res.response.has_value());
    }

    // 5. Drop SseUpgrader before ioc.run() on handle_events.
    {
        auto upgrader = gcm::SseUpgrader::create(ioc.get_executor(), store, hub,
                                                 cfg, limiter);
        std::weak_ptr<gcm::SseUpgrader> weak_upgrader = upgrader;
        const auto snap_calls_before = store.get_snapshot_calls();
        RouterResult res;
        auto req = make_req(gcm::http::verb::get, "/v1/events");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        upgrader->handle_events(
            req, "req-drop-sse", false, ioc.get_executor(),
            []() { return false; },
            [&res](gcm::http::status status, const nlohmann::json &body,
                   const std::string &rid, bool ka, bool cleanse,
                   std::string etag) {
                res.response = CapturedResponse{status, body, rid, ka, cleanse,
                                                std::move(etag)};
            },
            [&res](gcm::SseUpgradeHandoff handoff) {
                res.sse_handoff = std::move(handoff);
            });

        upgrader.reset();
        CHECK(weak_upgrader.expired());

        ioc.restart();
        ioc.run();
        CHECK(!res.response.has_value());
        CHECK(!res.sse_handoff.has_value());
        CHECK(store.get_snapshot_calls() == snap_calls_before);
    }

    // 6. Drop SseUpgrader before retry_sse_snapshot executes on db_exec_.
    {
        auto snap = store.get_snapshot(false);
        CHECK(snap.has_value());
        CHECK(hub.get_or_cache_snapshot_frame(*snap) != nullptr);

        auto upgrader = gcm::SseUpgrader::create(ioc.get_executor(), store, hub,
                                                 cfg, limiter);
        std::weak_ptr<gcm::SseUpgrader> weak_upgrader = upgrader;
        const auto active_calls_before = store.is_token_active_calls();
        RouterResult res;
        auto req = make_req(gcm::http::verb::get, "/v1/events");
        req.set(gcm::http::field::authorization, "Bearer " + token);
        upgrader->handle_events(
            req, "req-drop-sse-retry", false, ioc.get_executor(),
            []() { return false; },
            [&res](gcm::http::status status, const nlohmann::json &body,
                   const std::string &rid, bool ka, bool cleanse,
                   std::string etag) {
                res.response = CapturedResponse{status, body, rid, ka, cleanse,
                                                std::move(etag)};
            },
            [&res](gcm::SseUpgradeHandoff handoff) {
                res.sse_handoff = std::move(handoff);
            });

        ioc.restart();
        CHECK(ioc.run_one() == 1); // handle_events db_fn
        hub.note_revision(snap->revision + 1);
        CHECK(ioc.run_one() == 1); // handle_events io_fn -> queues retry

        upgrader.reset();
        CHECK(weak_upgrader.expired());

        ioc.run(); // retry db_fn + io_fn see expired weak_self and exit early
        CHECK(!res.response.has_value());
        CHECK(!res.sse_handoff.has_value());
        CHECK(store.is_token_active_calls() == active_calls_before);
    }

    hub.stop_all();
}

void test_snapshot_endpoint_and_etag() {
    TempDb tmp("gcm-router-snap");
    gcm::SubnetRange subnet{};
    std::string err;
    CHECK(gcm::parse_rfc2544_subnet("198.19.240.0/24", &subnet, &err));

    gcm::Store store;
    CHECK(store.open(tmp.db_path, subnet, &err));

    gcm::ServerConfig cfg = make_cfg();
    cfg.p2p_port = 51820;

    gcm::asio::io_context ioc(1);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), store, cfg);
    auto &hub = *hub_ptr;
    gcm::KeyedRateLimiter limiter(0.0, 100.0);
    auto router =
        gcm::HttpRouter::create(ioc.get_executor(), store, hub, cfg, limiter);

    auto reg = store.register_device("dev-snap-1", make_wg_pubkey(21),
                                     std::string("203.0.113.21"), 51820,
                                     gcm::EndpointMode::kDirect);
    CHECK(reg.ok);
    const std::string tok(reg.bearer_token.view());

    // Wrong method -> 405
    {
        auto req = make_req(gcm::http::verb::post, "/v1/snapshot");
        req.set(gcm::http::field::authorization, "Bearer " + tok);
        auto res = dispatch_sync(ioc, *router, req, "req-snap-405");
        CHECK(res.response.has_value());
        CHECK(res.response->status == gcm::http::status::method_not_allowed);
    }

    // Missing/invalid auth -> 401
    {
        auto req = make_req(gcm::http::verb::get, "/v1/snapshot");
        auto res = dispatch_sync(ioc, *router, req, "req-snap-401");
        CHECK(res.response.has_value());
        CHECK(res.response->status == gcm::http::status::unauthorized);
    }

    // Fresh GET /v1/snapshot -> 200 with ETag "<rev>" and full snapshot JSON
    std::string expected_etag = "\"" + std::to_string(reg.revision) + "\"";
    {
        auto req = make_req(gcm::http::verb::get, "/v1/snapshot");
        req.set(gcm::http::field::authorization, "Bearer " + tok);
        auto res = dispatch_sync(ioc, *router, req, "req-snap-200");
        CHECK(res.response.has_value());
        CHECK(res.response->status == gcm::http::status::ok);
        CHECK(res.response->etag == expected_etag);
        CHECK(res.response->body["revision"] == reg.revision);
        CHECK(res.response->body["p2p_port"] == 51820);
        CHECK(res.response->body["peers"].size() == 1);
    }

    // Conditional GET with matching If-None-Match -> 304 without get_snapshot()
    {
        const std::uint64_t calls_before = store.get_snapshot_calls();
        auto req = make_req(gcm::http::verb::get, "/v1/snapshot");
        req.set(gcm::http::field::authorization, "Bearer " + tok);
        req.set(gcm::http::field::if_none_match, expected_etag);
        auto res = dispatch_sync(ioc, *router, req, "req-snap-304");
        CHECK(res.response.has_value());
        CHECK(res.response->status == gcm::http::status::not_modified);
        CHECK(res.response->etag == expected_etag);
        CHECK(store.get_snapshot_calls() == calls_before);
    }

    // Conditional GET with stale If-None-Match -> 200
    {
        auto req = make_req(gcm::http::verb::get, "/v1/snapshot");
        req.set(gcm::http::field::authorization, "Bearer " + tok);
        req.set(gcm::http::field::if_none_match, "\"0\"");
        auto res = dispatch_sync(ioc, *router, req, "req-snap-stale");
        CHECK(res.response.has_value());
        CHECK(res.response->status == gcm::http::status::ok);
        CHECK(res.response->etag == expected_etag);
    }

    hub.stop_all();
}

} // namespace

int main() {
    test_peers_to_json_and_error_sanitization();
    test_routing_methods_and_ip_rate_limit();
    test_register_endpoint_and_unregister();
    test_sse_upgrader_decisions();
    test_router_and_upgrader_destroyed_before_async_drain();
    test_snapshot_endpoint_and_etag();
    std::cout << "All test_http_router_asan checks passed.\n";
    return 0;
}
