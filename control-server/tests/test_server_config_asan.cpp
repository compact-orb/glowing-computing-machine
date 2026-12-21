#include "http_sse_test_helpers.hpp"
#include "server_config.hpp"
#include "store_test_helpers.hpp"
#include "test_common.hpp"

#include <cstring>
#include <iostream>
#include <new>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace {

using gcm::test::StoreFixture;
using gcm::test::all_zero;
using gcm::test::contains_bytes;
using gcm::test::make_cfg;
using gcm::test::make_wg_pubkey;
using gcm::test::run_http_request;

void test_server_config_secret_helpers() {
    static_assert(std::is_copy_constructible_v<gcm::ServerConfig>);
    static_assert(std::is_copy_assignable_v<gcm::ServerConfig>);
    static_assert(std::is_nothrow_move_constructible_v<gcm::ServerConfig>);
    static_assert(std::is_nothrow_move_assignable_v<gcm::ServerConfig>);

    std::string secret = "super-secret-value";
    gcm::cleanse_string(&secret);
    CHECK(secret.empty());
    gcm::cleanse_string(nullptr);

    gcm::ServerConfig cfg;
    cfg.control_secret.assign("ctrl-123");
    cfg.bootstrap_secret.assign("boot-456");
    // Unprepared fallback path.
    CHECK(cfg.verify_control_secret("ctrl-123"));
    CHECK(!cfg.verify_control_secret("wrong"));
    CHECK(cfg.verify_bootstrap_secret("boot-456"));
    CHECK(!cfg.verify_bootstrap_secret("wrong"));

    // Pre-hashed digest path.
    CHECK(cfg.prepare_secret_digests());
    CHECK(cfg.control_secret_digest.has_value());
    CHECK(cfg.bootstrap_secret_digest.has_value());
    CHECK(cfg.verify_control_secret("ctrl-123"));
    CHECK(!cfg.verify_control_secret("wrong"));
    CHECK(cfg.verify_bootstrap_secret("boot-456"));
    CHECK(!cfg.verify_bootstrap_secret("wrong"));

    // Copy assignment overwrites secrets and digests safely.
    gcm::ServerConfig cfg2;
    cfg2.control_secret.assign("ctrl-new");
    cfg2.bootstrap_secret.assign("boot-new");
    CHECK(cfg2.prepare_secret_digests());
    cfg = cfg2;
    CHECK(cfg.verify_control_secret("ctrl-new"));
    CHECK(!cfg.verify_control_secret("ctrl-123"));
    CHECK(cfg.verify_bootstrap_secret("boot-new"));
    CHECK(!cfg.verify_bootstrap_secret("boot-456"));

    // Move construction wipes moved-from secrets and digests.
    gcm::ServerConfig moved_cfg(std::move(cfg2));
    CHECK(moved_cfg.verify_control_secret("ctrl-new"));
    CHECK(moved_cfg.verify_bootstrap_secret("boot-new"));
    CHECK(cfg2.control_secret.empty());
    CHECK(cfg2.bootstrap_secret.empty());
    if (cfg2.control_secret_digest.has_value()) {
        CHECK(all_zero(cfg2.control_secret_digest->data(),
                       cfg2.control_secret_digest->size()));
    }
    if (cfg2.bootstrap_secret_digest.has_value()) {
        CHECK(all_zero(cfg2.bootstrap_secret_digest->data(),
                       cfg2.bootstrap_secret_digest->size()));
    }

    // Move assignment (SIGHUP reload pattern) wipes prior and moved-from state.
    gcm::ServerConfig next_cfg;
    next_cfg.control_secret.assign("ctrl-rot");
    next_cfg.bootstrap_secret.assign("boot-rot");
    CHECK(next_cfg.prepare_secret_digests());
    moved_cfg = std::move(next_cfg);
    CHECK(moved_cfg.verify_control_secret("ctrl-rot"));
    CHECK(!moved_cfg.verify_control_secret("ctrl-new"));
    CHECK(moved_cfg.verify_bootstrap_secret("boot-rot"));
    CHECK(!moved_cfg.verify_bootstrap_secret("boot-new"));
    CHECK(next_cfg.control_secret.empty());
    CHECK(next_cfg.bootstrap_secret.empty());

    // Destruction wipes SSO secrets inside ServerConfig storage.
    alignas(gcm::ServerConfig) unsigned char cfg_buf[sizeof(gcm::ServerConfig)];
    std::memset(cfg_buf, 0, sizeof(cfg_buf));
    auto *p = new (cfg_buf) gcm::ServerConfig();
    p->control_secret.assign("cfg-ctrl-sso");
    p->bootstrap_secret.assign("cfg-boot-sso");
    CHECK(p->prepare_secret_digests());
    CHECK(contains_bytes(cfg_buf, sizeof(cfg_buf), "cfg-ctrl-sso"));
    CHECK(contains_bytes(cfg_buf, sizeof(cfg_buf), "cfg-boot-sso"));
    p->~ServerConfig();
    CHECK(!contains_bytes(cfg_buf, sizeof(cfg_buf), "cfg-ctrl-sso"));
    CHECK(!contains_bytes(cfg_buf, sizeof(cfg_buf), "cfg-boot-sso"));
}

void test_secret_rotation_updates_prehashed_digests() {
    StoreFixture fx("gcm-cfg-rot");

    gcm::asio::io_context ioc(1);
    gcm::ServerConfig cfg = make_cfg();
    CHECK(cfg.control_secret_digest.has_value());
    CHECK(cfg.bootstrap_secret_digest.has_value());
    gcm::KeyedRateLimiter limiter(cfg.rate_limit_rps, cfg.rate_limit_burst);
    auto hub_ptr = gcm::SseHub::create(ioc, ioc.get_executor(), fx.store, cfg);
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
    auto resp = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_reg_req(cfg.control_secret.view(), cfg.bootstrap_secret.view(),
                     "rot-dev", pk1));
    CHECK(resp.status == 200);

    resp = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_reg_req("wrong-ctrl", cfg.bootstrap_secret.view(), "rot-dev",
                     pk1));
    CHECK(resp.status == 403);

    resp = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_reg_req(cfg.control_secret.view(), "wrong-boot", "rot-dev", pk1));
    CHECK(resp.status == 403);

    // Rotate secrets and refresh pre-hashed digests.
    const std::string old_ctrl(cfg.control_secret.view());
    const std::string old_boot(cfg.bootstrap_secret.view());
    cfg.control_secret.assign("ctrl-secret-rotated");
    cfg.bootstrap_secret.assign("boot-secret-rotated");
    CHECK(cfg.prepare_secret_digests());

    resp = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_reg_req(old_ctrl, cfg.bootstrap_secret.view(), "rot-dev", pk1));
    CHECK(resp.status == 403);

    resp = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_reg_req(cfg.control_secret.view(), old_boot, "rot-dev", pk1));
    CHECK(resp.status == 403);

    resp = run_http_request(
        ioc, fx.store, hub, cfg, limiter,
        make_reg_req(cfg.control_secret.view(), cfg.bootstrap_secret.view(),
                     "rot-dev", pk1));
    CHECK(resp.status == 200);

    // Unprepared ServerConfig (no pre-hashed digests) falls back cleanly.
    gcm::ServerConfig fallback_cfg;
    fallback_cfg.control_secret.assign("fallback-ctrl");
    fallback_cfg.bootstrap_secret.assign("fallback-boot");
    fallback_cfg.rate_limit_rps = 0.0;
    CHECK(!fallback_cfg.control_secret_digest.has_value());
    CHECK(!fallback_cfg.bootstrap_secret_digest.has_value());

    resp = run_http_request(
        ioc, fx.store, hub, fallback_cfg, limiter,
        make_reg_req("fallback-ctrl", "fallback-boot", "rot-dev", pk1));
    CHECK(resp.status == 200);

    resp = run_http_request(
        ioc, fx.store, hub, fallback_cfg, limiter,
        make_reg_req("wrong-ctrl", "fallback-boot", "rot-dev", pk1));
    CHECK(resp.status == 403);

    hub.stop_all();
}

} // namespace

int main() {
    test_server_config_secret_helpers();
    test_secret_rotation_updates_prehashed_digests();
    std::cout << "All test_server_config_asan checks passed.\n";
    return 0;
}
