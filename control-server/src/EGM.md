# control-server/src (`gcm-control` Daemon)

## Overview
Implements `gcm-control`, a single-threaded C++17 Boost.Asio `AF_UNIX` HTTP/1.1 + SSE server backed by SQLite WAL. Clients register with a shared `bootstrap_secret` to claim a deterministic RFC 2544 overlay IPv4 and per-device bearer token, publish endpoint updates over bearer auth, and subscribe to push-style revision snapshots (`event: snapshot`) that drive client `wg-p2p` peering and internal DNS records.

## Interface
- **CLI flags & environment (`control-server/src/main.cpp:parse_args`, `load_env_defaults`, `load_secrets`)**:
  - Supports both `--flag value` and `--flag=value`; optional env defaults `DNS_DOMAIN`, `DNS_UPSTREAMS` (CSV), `P2P_PORT` (`0..65535`), and `SUBNET` are overridden by CLI flags.
  - Core flags: `--db` (default `/var/lib/gcm-control/control.db`), `--socket` (default `/run/gcm-control/control.sock`), `--subnet` (default `198.19.240.0/24`), `--dns-domain` (default `gcm.internal`), `--dns-upstream` (repeatable, CSV via `parse_dns_upstreams_csv`; first CLI flag replaces env list; `DnsPolicy` default `1.1.1.1@853#cloudflare-dns.com`, `9.9.9.9@853#dns.quad9.net`), `--p2p-port` (`0..65535`, default `0`), `--remove <device_id>` (offline/CLI hard-delete tool using `create_if_missing = false` and UID ownership verification when invoked as `root`, freeing `device_id`, `wg_p2p_pubkey`, and `assigned_ip`; `--revoke` is deleted), `-h`/`--help`.
  - SSE & rate-limit tuning with validated bounds: `--max-sse-clients` (`>= 1`, default `128`), `--max-sse-queue-bytes` (`>= 1024`, default `262144`), `--ping-interval-sec` (`>= 0`, `0` disables pings, default `20`), `--sse-max-age-sec` (`>= 0`, `0` disables max age, default `0`), `--rate-limit-rps` (`>= 0.0`, `<= 0.0` disables token bucket, default `50.0`), `--rate-limit-burst` (`>= 1.0`, default `100.0`).
  - Secret paths (`main.cpp:resolve_secret_paths`): reads `<CREDENTIALS_DIRECTORY>/{bootstrap_secret,control_secret}` when systemd `CREDENTIALS_DIRECTORY` is set, else `/etc/gcm-control/{bootstrap.secret,control.secret}`.
- **Three-tier auth & HTTP/SSE API (`control-server/src/http_session.cpp`)**:
  - Tier 1 — Proxy gate (`X-Control-Secret`): verified on *every* request in `HttpSession::do_read` (`constant_time_equal` via SHA-256 + `CRYPTO_memcmp`) before body reads or token-bucket consumption (`403 forbidden` on mismatch).
  - Tier 2 — Bootstrap enrollment (`POST /v1/register`, `Authorization: Bearer <bootstrap_secret>`): accepts `{device_id, wg_p2p_pubkey, endpoint_mode? ("epf"|"direct"), endpoint_ip?, endpoint_port?}`; in `"direct"` mode rejects non-null `endpoint_ip` and derives public IPv4 from NGINX-injected `X-Real-IP` when `endpoint_port` is non-null. Allocates lowest unassigned IP or rotates token for matching `(device_id, wg_p2p_pubkey)`, evicts stale SSE sessions before broadcasting snapshot, and returns `200`.
  - Tier 3 — Per-device bearer endpoints (`Authorization: Bearer <token>` via SHA-256 `token_hash`; invalid/removed tokens return `401 invalid_token`):
    - `POST /v1/endpoint`: parses `endpoint_mode` first (default `"epf"`). In `"direct"` mode rejects non-null `endpoint_ip`, validates `endpoint_port` (`1..65535`) before reading `X-Real-IP` (strict single header, trims whitespace, strips `::ffff:`, rejects RFC 1918/CGNAT/IPv6/XFF), skips revision bump & SSE broadcast when unchanged (`changed == false`), and returns `200` `{schema_version: 1, device_id, revision, endpoint_ip, endpoint_port}`.
    - `POST /v1/unregister`: self-only hard removal using bearer token (optional `{device_id}` must match token owner), deletes the device row, evicts SSE sessions, broadcasts snapshot, and returns `200` `{schema_version: 1, removed, revision}`.
    - `GET /v1/events`: honors optional `Last-Event-ID` (`int64 >= 0`), binds `SseSession` liveness to `token_hash`, upgrades to SSE, and sends snapshots or `: connected\n\n` / `: ping\n\n`.
  - Common headers & error codes: `sanitize_request_id` echoes `X-Request-Id` (`[a-zA-Z0-9._-]`, max 64 chars) or generates a random 16-char hex token when missing/empty; errors return `{"schema_version":1,"error":"<code>","message":"<msg>"}` across `400 bad_request`, `401 invalid_token`, `403 forbidden`/`device_mismatch`, `404 not_found`, `405 method_not_allowed`, `409 pubkey_mismatch`/`pubkey_conflict`/`ip_pool_exhausted`, `413 payload_too_large`, `422 invalid_device_id`/`invalid_pubkey`/`invalid_endpoint`/`missing_client_ip`/`invalid_client_ip`/`non_ipv4_client_ip`/`non_public_client_ip`, `429 rate_limited`, `500 crypto_error`/`db_error`, and `503 too_many_clients`.
- **SQLite WAL store & signals (`control-server/src/store.{hpp,cpp}`, `main.cpp:SIGHUP`)**:
  - `gcm::Store`: `open`, `register_device`, `update_endpoint`, `authenticate_token`, `is_token_active`, `remove_device`, `sync_policy_revision` (clears `'epf'` rows only when `p2p_port == 0`, preserving `'direct'` rows), `get_snapshot` (populates internal `active_token_hashes`, never serialized), `current_revision`.
  - `Store::open()` keeps `revoked` column inert for rollback safety, adds `endpoint_mode TEXT NOT NULL DEFAULT 'epf'` if missing, purges legacy `revoked != 0` rows, and ensures `idx_devices_token_hash` on `devices(token_hash)` inside a single `BEGIN IMMEDIATE` transaction.
  - Signals: `sighup_sig` and `stop_sig` are constructed before `acceptor.bind()`; `SIGHUP` logs and skips file re-reads when `CREDENTIALS_DIRECTORY` is active, otherwise loads into a clean temporary `ServerConfig` (cleansing prior `cfg` secrets via `OPENSSL_cleanse` on swap and retaining old secrets on failure), then runs `SseHub::sync_from_db()`; `SIGINT`/`SIGTERM` stop the listener (closing active HTTP/SSE sessions), shut down `SseHub`, and unlink `--socket`.

## Invariants
- **Single-threaded async loop & resource caps**: runs on `boost::asio::io_context ioc(1)` with `SIGPIPE` ignored, `::umask(0077)` around SQLite DB opening, and temporary `::umask(0027)` around `acceptor.bind()` before `::chmod(..., 0660)`. Enforces `kMaxHttpSessions = 256`, `kMaxSecretFileBytes = 4096`, `kHttpReadTimeoutSec = 15`, `kMaxRequestBodyBytes = 65536` (`413`), and `DepthGuardSax` `kMaxJsonDepth = 16` (`400`, inheriting `nlohmann::json::json_sax_t` in `http_session.cpp:DepthGuardSax`).
- **Subnet, IPAM & schema (`store.cpp:open`, `gcm::parse_rfc2544_subnet`)**:
  - `meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)` stores `schema_version='1'`, `revision`, and `policy_hash`.
  - `devices` stores `device_id` (`PRIMARY KEY`), `wg_p2p_pubkey` (`UNIQUE`), `assigned_ip` (`UNIQUE`), `token_hash` (indexed via `idx_devices_token_hash`), `endpoint_ip`, `endpoint_port`, `endpoint_mode DEFAULT 'epf'`, `revoked DEFAULT 0` (inert for rollback safety), `updated_at`.
  - `SUBNET` must lie in `198.18.0.0/15` (`/15../29`, zero host bits); `.0` (network) and `.1` (reserved) are skipped (`first_host = net + 2`, `last_host = broadcast - 1`).
  - `device_id`: `1..63` chars `[a-z0-9-]`, no leading/trailing `-`. `dns.domain`: rejects `.local`. `wg_p2p_pubkey`: 44-char WireGuard base64 with `AEIMQUYcgkosw048` 43rd-char padding bit.
  - WAL pragmas (`journal_mode=WAL; synchronous=NORMAL; foreign_keys=ON; journal_size_limit=1048576`), `busy_timeout_ms` (`5000` for daemon and `--remove`), and `~Store()` `SQLITE_CHECKPOINT_TRUNCATE` before `sqlite3_close()`. Writes use `BEGIN IMMEDIATE`; `get_snapshot()` uses `BEGIN DEFERRED`; single-statement reads (`current_revision`, `is_token_active`, `authenticate_token`) run autocommit.
  - Peer removal (`--remove` CLI or self-only `POST /v1/unregister`) hard-deletes the `devices` row and bumps `revision`, freeing `device_id`, `wg_p2p_pubkey`, and `assigned_ip` for immediate reuse.
- **Revision-based SSE sync & revocation timing (`http_session.cpp:SseHub`, `SseSession`)**:
  - Caps streams at `--max-sse-clients` globally and `2` concurrent streams per `device_id` (`503 too_many_clients`).
  - No event history buffer exists: `SseSession::start()` sends `: connected\n\n` when `Last-Event-ID == snap->revision`, else sends the latest snapshot. `SseHub::sync_from_db()` polls SQLite every `1s` while `>= 1` SSE client is connected (plus immediate notification from `register`/`endpoint`/`SIGHUP`), executing a single `get_snapshot()` read to both broadcast updates and close revoked sessions when `meta.revision` advances; `SseSession::schedule_ping()` also checks `is_device_revoked()` on each ping interval.
- **Secret handling (`main.cpp:read_secret_file`, `load_secrets`, `ServerConfig::~ServerConfig`, `store.cpp:random_hex_token`)**: reads secrets only from `CREDENTIALS_DIRECTORY` or `/etc/gcm-control/` and calls `OPENSSL_cleanse()` on temporary buffers, raw CSPRNG token bytes, and `ServerConfig` strings on rotation and destruction.

## Side Effects
- Creates/mutates SQLite WAL files (`control.db`, `-wal`, `-shm`) at `--db` (`0600` via `umask 0077`, bounded at `1 MiB` journal limit).
- Startup unlinks stale `--socket`, binds `AF_UNIX` (`0660`), clears active `endpoint_ip`/`endpoint_port` via `sync_policy_revision(..., clear_endpoints)` when `p2p_port == 0`, and bumps `meta.revision` if `{dns, p2p_port}` policy changed or endpoints were cleared on an existing DB.
- `--revoke` opens the DB with `create_if_missing = false` (refusing as `root` if DB/dir UID != `0`) and prints `{"schema_version":1,"revoked":"<id>","revision":<n>}`.

### Extension Boundaries
- New JSON endpoints plug into `HttpSession::handle_request` and automatically inherit pre-body `X-Control-Secret`, size/depth caps, rate limiting, and `X-Request-Id`.
- Adding persistent fields to `devices` or `meta` requires explicit `ALTER TABLE` migration logic in `Store::open` and updating `sync_policy_revision` if the field affects client config push.

## Verification
- Run: `make -C control-server test`
- Integration suite: `python3 -m unittest tests/test_control_server.py -v`
