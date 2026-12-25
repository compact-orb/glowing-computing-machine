# control-server

## Overview
Houses the C++17 P2P mesh control-plane server (`gcm-control`) and its hardened build and sanitizer test matrix (`control-server/Makefile`). Operators run `gcm-control` behind TLS-terminating NGINX over an `AF_UNIX` socket (`/run/gcm-control/control.sock`) to authenticate nodes, allocate RFC 2544 mesh IPs, push DNS/EPF port policy, and stream live peer snapshots via Server-Sent Events (SSE).

## Subdirectories & Boundaries
- [src](./src/EGM.md) - Core C++17 single-threaded HTTP/1.1 + SSE server (`main.cpp`, `config_defaults.hpp`, `cli_config.{hpp,cpp}`, `daemon_runtime.{hpp,cpp}`, `server_config.{hpp,cpp}`, `http_parsing.{hpp,cpp}`, `async_db_dispatch.hpp`, `sse_hub.{hpp,cpp}`, `sse_upgrader.{hpp,cpp}`, `http_router.{hpp,cpp}`, `http_session.{hpp,cpp}`, `rate_limiter.hpp`), shared crypto/validation/JSON helpers (`crypto.{hpp,cpp}`, `validators.{hpp,cpp}`, `json_codec.{hpp,cpp}`), and SQLite WAL IPAM store (`sqlite_wrappers.hpp`, `store.hpp`, `store_internal.hpp`, `store_lifecycle.cpp`, `store_snapshots.cpp`, `store_auth.cpp`, `store_devices.cpp`, `store_policy.cpp`).

## Local Interface & Build Boundary
- `control-server/Makefile` respects overridable `AR` (`?= ar`, e.g. `AR=llvm-ar` for Gentoo `optimize` LTO builds), `CXX` (`?= g++`), `CXXFLAGS`, and `LDFLAGS` and exposes:
  - `all`: compiles hardened `gcm-control` (`-std=c++17 -O2 -Wall -Wextra -fstack-protector-strong -fPIE -pthread`, optional `WERROR=1`, `-pie -Wl,-z,relro,-z,now`, linking `-lsqlite3 -lcrypto -lpthread`).
  - `asan-bin`: compiles `gcm-control-asan` with `-std=c++17 -O1 -g -Wall -Wextra -Werror -pthread -fno-omit-frame-pointer` plus `-fsanitize=address,undefined -fno-sanitize-recover=all`.
  - `test`: auto-discovers every `control-server/tests/test_*_asan.cpp` suite (sorted), builds `libgcm_control_asan.a`, links each `test_*_asan` binary against `libgcm_control_asan.a` and `$(LDLIBS)`, builds `gcm-control-asan`, and runs all discovered suites under ASan/UBSan.
  - `test-unit`: builds non-sanitized `libgcm_control.a` and links/runs every auto-discovered `test_*` binary against `libgcm_control.a` and `$(LDLIBS)` without sanitizer runtime instrumentation (used by Gentoo ebuild `src_test` where Portage sandboxes/LDFLAGS disallow ASan). Do not leave scratch `test_*_asan.cpp` files in `control-server/tests/` or redefine production symbols from `RUNTIME_SRCS`.
  - `clean`: removes `.o`, `.asan.o`, `.d`, `.a` static archives, daemon, and test binaries.

## Invariants
- WAL state stays bounded (`PRAGMA journal_size_limit=1048576`) and truncates on clean `Store` teardown; `SseHub::sync_from_db()` reads a single snapshot per poll/notify pass.
- `CREDENTIALS_DIRECTORY` snapshots prevent hot-reloading secrets on `SIGHUP` (operators must `systemctl restart gcm-control.service`), whereas `--remove` refuses to create missing DBs (`create_if_missing = false`) or run as `root` on non-root-owned DBs.

## Verification
- Run: `make -C control-server test`
