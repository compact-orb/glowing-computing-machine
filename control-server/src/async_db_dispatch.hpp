#pragma once

#include <functional>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include <boost/asio.hpp>
#include <boost/beast/http.hpp>
#include <nlohmann/json.hpp>

#include "crypto.hpp"
#include "http_parsing.hpp"
#include "rate_limiter.hpp"
#include "sse_hub.hpp"
#include "store.hpp"

namespace gcm {

using CancelCheck = std::function<bool()>;
using HttpResponseSink = std::function<void(
    http::status status, const nlohmann::json &body, const std::string &req_id,
    bool keep_alive, bool cleanse_body, std::string etag)>;

inline HttpError make_db_error(std::string_view message) {
    return HttpError{http::status::internal_server_error, "db_error",
                     std::string(message)};
}

inline HttpError make_invalid_token_error() {
    return HttpError{http::status::unauthorized, "invalid_token",
                     "Invalid or removed bearer token"};
}

inline http::status store_error_kind_to_http_status(StoreErrorKind kind) {
    switch (kind) {
    case StoreErrorKind::kInvalidInput:
        return http::status::unprocessable_entity;
    case StoreErrorKind::kUnauthorized:
        return http::status::unauthorized;
    case StoreErrorKind::kForbidden:
        return http::status::forbidden;
    case StoreErrorKind::kNotFound:
        return http::status::not_found;
    case StoreErrorKind::kConflict:
        return http::status::conflict;
    case StoreErrorKind::kInternal:
    case StoreErrorKind::kNone:
        return http::status::internal_server_error;
    }
    return http::status::internal_server_error;
}

inline HttpError store_error_to_http_error(const StoreError &err) {
    return HttpError{store_error_kind_to_http_status(err.kind), err.code,
                     err.message};
}

inline nlohmann::json format_http_error_json(http::status status,
                                             std::string_view code,
                                             std::string_view msg,
                                             std::string_view req_id) {
    std::cerr << "http_error req=" << req_id
              << " status=" << static_cast<unsigned>(status)
              << " error=" << code << " msg=" << msg << "\n";
    const std::string_view client_msg =
        (status == http::status::internal_server_error && code == "db_error")
            ? std::string_view(kInternalDbErrorMessage)
            : msg;
    return nlohmann::json{
        {"schema_version", 1},
        {"error", code},
        {"message", client_msg},
    };
}

inline void emit_http_error(const HttpResponseSink &respond,
                            http::status status, std::string_view code,
                            std::string_view msg, const std::string &req_id,
                            bool keep_alive) {
    nlohmann::json err = format_http_error_json(status, code, msg, req_id);
    respond(status, err, req_id, keep_alive, false, {});
}

inline void emit_http_error(const HttpResponseSink &respond,
                            const HttpError &err, const std::string &req_id,
                            bool keep_alive) {
    emit_http_error(respond, err.status, err.code, err.message, req_id,
                    keep_alive);
}

template <typename DbFn, typename IoFn>
void dispatch_db_work(asio::any_io_executor db_exec,
                      asio::any_io_executor io_exec, const SseHub &hub,
                      bool check_hub_stopped, CancelCheck is_cancelled,
                      DbFn &&db_fn, IoFn &&io_fn) {
    asio::post(
        std::move(db_exec),
        [io_exec = std::move(io_exec), &hub, check_hub_stopped,
         is_cancelled = std::move(is_cancelled),
         db_fn = std::forward<DbFn>(db_fn),
         io_fn = std::forward<IoFn>(io_fn)]() mutable {
            auto result = db_fn();
            asio::post(
                io_exec,
                [&hub, check_hub_stopped,
                 is_cancelled = std::move(is_cancelled),
                 result = std::move(result),
                 io_fn = std::move(io_fn)]() mutable {
                    if ((is_cancelled && is_cancelled()) ||
                        (check_hub_stopped && hub.is_stopped())) {
                        return;
                    }
                    io_fn(std::move(result));
                });
        });
}

template <typename AuthFn, typename DbFn, typename IoFn>
void dispatch_authenticated_db(asio::any_io_executor db_exec,
                               asio::any_io_executor io_exec, Store &store,
                               const SseHub &hub, KeyedRateLimiter &limiter,
                               const http::request<http::string_body> &req,
                               const std::string &req_id,
                               bool unauth_keep_alive, bool check_hub_stopped,
                               CancelCheck is_cancelled,
                               HttpResponseSink respond, AuthFn &&auth_fn,
                               DbFn &&db_fn, IoFn &&io_fn) {
    auto tok = extract_bearer_token(req);
    if (!tok.has_value()) {
        emit_http_error(respond, make_invalid_token_error(), req_id,
                        unauth_keep_alive);
        return;
    }

    using AuthT =
        std::invoke_result_t<AuthFn &, Store &, std::string_view>;
    using OutcomeT = std::invoke_result_t<
        DbFn &, AuthT &, std::optional<HttpError> &, bool &>;

    struct AuthenticatedDbResult {
        AuthT auth{};
        OutcomeT outcome{};
        std::optional<HttpError> err;
        bool err_keep_alive = false;
    };

    SecretString bearer_token(*tok);
    dispatch_db_work(
        std::move(db_exec), std::move(io_exec), hub, check_hub_stopped,
        std::move(is_cancelled),
        [&store, &limiter, bearer_token = std::move(bearer_token),
         unauth_keep_alive, auth_fn = std::forward<AuthFn>(auth_fn),
         db_fn = std::forward<DbFn>(db_fn)]() mutable -> AuthenticatedDbResult {
            AuthenticatedDbResult res;
            res.err_keep_alive = unauth_keep_alive;
            res.auth = auth_fn(store, bearer_token.view());
            bearer_token.clear();

            if (!res.auth.ok) {
                if (res.auth.db_error) {
                    res.err = make_db_error("Failed to verify bearer token");
                } else {
                    res.err = make_invalid_token_error();
                }
            } else if (!limiter.consume_device(res.auth.device_id)) {
                res.err = HttpError{http::status::too_many_requests,
                                    "rate_limited", "Too many requests"};
            } else {
                res.outcome = db_fn(res.auth, res.err, res.err_keep_alive);
            }
            return res;
        },
        [respond = std::move(respond), req_id,
         io_fn = std::forward<IoFn>(io_fn)](
            AuthenticatedDbResult res) mutable {
            if (res.err.has_value()) {
                emit_http_error(respond, *res.err, req_id, res.err_keep_alive);
                return;
            }
            io_fn(std::move(res.auth), std::move(res.outcome));
        });
}

} // namespace gcm
