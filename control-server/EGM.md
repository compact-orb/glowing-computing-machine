# control-server

## Overview
Houses the C++17 P2P mesh control-plane server (`gcm-control`) and its hardened build and sanitizer test matrix (`control-server/Makefile`). Operators run `gcm-control` behind TLS-terminating NGINX over an `AF_UNIX` socket (`/run/gcm-control/control.sock`) to authenticate nodes, allocate RFC 2544 mesh IPs, push DNS/EPF port policy, and stream live peer snapshots via Server-Sent Events (SSE).

## Subdirectories & Boundaries
- [src](./src/EGM.md) - Core C++17 single-threaded HTTP/1.1 + SSE server (`main.cpp`, `config_defaults.hpp`, `cli_config.{hpp,cpp}`, `daemon_runtime.{hpp,cpp}`, `server_config.{hpp,cpp}`, `http_parsing.{hpp,cpp}`, `async_db_dispatch.hpp`, `sse_hub.{hpp,cpp}`, `sse_upgrader.{hpp,cpp}`, `http_router.{hpp,cpp}`, `http_session.{hpp,cpp}`, `rate_limiter.hpp`), shared crypto/validation/JSON helpers (`crypto.{hpp,cpp}`, `validators.{hpp,cpp}`, `json_codec.{hpp,cpp}`), and SQLite WAL IPAM store (`sqlite_wrappers.hpp`, `store.hpp`, `store_internal.hpp`, `store_lifecycle.cpp`, `store_snapshots.cpp`, `store_auth.cpp`, `store_devices.cpp`, `store_policy.cpp`).

## Local Interface & Build Boundary
- `control-server/Makefile` respects overridable `CXX` (`?= g++`), `CXXFLAGS`, and `LDFLAGS` and exposes:
  - `all`: compiles hardened `gcm-control` (`-std=c++17 -O2 -Wall -Wextra -fstack-protector-strong -fPIE -pthread`, optional `WERROR=1`, `-pie -Wl,-z,relro,-z,now`, linking `-lsqlite3 -lcrypto -lpthread`).
  - `asan-bin`: compiles `gcm-control-asan` with `-std=c++17 -O1 -g -Wall -Wextra -Werror -pthread -fno-omit-frame-pointer` plus `-fsanitize=address,undefined -fno-sanitize-recover=all`.
  - `test`: builds `test_validators_crypto_asan`, `test_store_lifecycle_asan`, `test_store_auth_asan`, `test_store_devices_asan`, `test_sse_hub_asan`, `test_http_session_asan`, `test_http_router_asan`, `test_rate_limiter_asan`, `test_http_parsing_asan`, `test_server_config_asan`, `test_cli_config_asan`, `test_daemon_runtime_asan`, and `gcm-control-asan`, then runs all twelve test binaries under ASan/UBSan.
  - `test-unit`: builds non-sanitized `test_validators_crypto`, `test_store_lifecycle`, `test_store_auth`, `test_store_devices`, `test_sse_hub`, `test_http_session`, `test_http_router`, `test_rate_limiter`, `test_http_parsing`, `test_server_config`, `test_cli_config`, and `test_daemon_runtime` and runs all twelve without sanitizer runtime instrumentation (used by Gentoo ebuild `src_test` where Portage sandboxes/LDFLAGS disallow ASan).
  - `clean`: removes `.o`, `.asan.o`, `.d`, daemon, and test binaries.

## Invariants
- WAL state stays bounded (`PRAGMA journal_size_limit=1048576`) and truncates on clean `Store` teardown; `SseHub::sync_from_db()` reads a single snapshot per poll/notify pass.
- `CREDENTIALS_DIRECTORY` snapshots prevent hot-reloading secrets on `SIGHUP` (operators must `systemctl restart gcm-control.service`), whereas `--remove` refuses to create missing DBs (`create_if_missing = false`) or run as `root` on non-root-owned DBs.

## Verification
- Run: `make -C control-server test`
