# bin (`gcm` CLI Entrypoint)

## Overview
Provides the sole user and systemd CLI entrypoint (`bin/gcm`) for `glowing-computing-machine`. On startup it resolves the library path, normalizes debug/dry-run toggles, initializes an exit trap stack, parses global options up to the first subcommand, eagerly loads shared core/config helpers (`common.sh` and `config.sh`), and lazily sources only the feature library needed for the requested subcommand.

## Interface
- Global environment and CLI options (`bin/gcm:main`):
  - `-c, --config-dir <path>` (`GCM_CONFIG_DIR`, default `/etc/gcm` on Linux, `/data/adb/gcm/etc` on Android): overrides the host config directory for manual invocations; `gcm-sync.service` reads fixed `/etc/gcm/*` paths via systemd `LoadCredential=`.
  - `-s, --state-dir <path>` (`GCM_STATE_DIR`, default `/var/lib/gcm` on Linux, `/data/adb/gcm/var` on Android): overrides persistent state directory (`tunnels.json`, `p2p_endpoint`, `state.lock`).
  - `-n, --dry-run` (`GCM_DRY_RUN`, forced `0` at startup): skips root enforcement and side-effecting system calls.
  - `-v, --verbose` (`GCM_VERBOSE`, forced `0` at startup): enables `log_debug` trace output on `stderr`.
- Initialization & lazy dispatch (`bin/gcm:_init_lib_dir`, `bin/gcm:_load_module`):
  - Prefers sibling `../lib/common.sh` when running from a source checkout, else uses `@LIBDIR@` substituted at install time by root `Makefile` (or `/data/adb/modules/gcm/lib/gcm` when packaged by `android/pack_module.sh`, with shebang rewritten to `#!/data/adb/modules/gcm/bin/bash`).
  - Eagerly sources `common.sh` and `config.sh` (which transitively loads `platform.sh` and `net_exec.sh` on every CLI invocation), arms `EXIT`/`INT`/`TERM` trap stack handling (`gcm_init_traps`), and runs `gcm_android_init_env` for non-`help` subcommands on Android (`TMPDIR`, `PATH`, `GCM_CURL_CA_FILE`).
  - `connect`, `disconnect`, `reconcile` (`--delta`, `--inet-only`, `--init`, `--boot-lock`), and `switch`: lazily source `reconcile_cli` (which loads only `common.sh` and `config.sh` at load time, then loads `reconcile_teardown`, `reconcile_init`, `reconcile_delta`, `android_supervisor`, and on-demand `apps_pf` on Linux only for the requested mode/flag) and call `gcm_cmd_<subcmd>`.
  - `config` (`show`, `get <KEY>`, `set <KEY> <VALUE> [<KEY> <VALUE>...]`, `boot-lock <on|off>`, `excludes <list|add <CIDR>|del <CIDR>>`): lazily sources `config_cli` (`lib/config_cli.sh`) and calls `gcm_cmd_config` for validated, atomic single- or multi-key config and exclude edits without spawning an editor as root.
  - `app`: rejected on Android (`die "gcm app is not supported on Android."`); on Linux lazily sources `apps_pf` directly (which transitively loads `apps_state`, `apps_nft`, `apps_lifecycle`, `apps_ops`, `ws_provision`, `wg_link`, `net_exec`, and `windscribe_api` without `routing_fw` or `unbound_dns`), then calls `gcm_cmd_app`.
  - `p2p`: dispatches `sync` directly to lazy `p2p_sync` (`p2p_cmd_sync`, keeping `gcm-sync.service` to `common.sh`, `config.sh`, `net_exec.sh` via `wg_keys.sh`, `p2p_sync.sh`, and `p2p_proto.sh`), while mutating actions (`login`, `logout`, `register`, `unregister [--local-only]`, `rotate-port`, `refresh-endpoint`) lazily load `p2p_lifecycle` (which sources `p2p_proto.sh` without `p2p_sync.sh`, plus `apps_nft` instead of `apps_pf` for `register`/`unregister`) and call `gcm_cmd_p2p`. `_load_module` checks each module's `_GCM_*_LOADED` guard before sourcing so overlapping loads never re-source a module.
  - `presets`: lazily sources `windscribe_api` and lists live Windscribe AmneziaWG `UnblockParams/amneziawg` presets (plus effective merged config when `WS_PROTOCOL=amneziawg`); short-circuits cleanly on `--dry-run`.
  - `doctor`, `status`: lazily source `status_doctor` and call `gcm_cmd_<subcmd>` (note: both call `require_root` unless `--dry-run` is active).
  - `locations [-l|--location <filter>] [-p|--p2p]` (`bin/gcm:_cmd_locations`): lazily sources `windscribe_api` for read-only Windscribe server list lookup via `ws_list_locations` (`awk`, `curl`, `jq`).
  - `login [-f|--force-init] [-u|--username <user>]` (`bin/gcm:_cmd_login`): lazily sources `windscribe_api` and delegates CLI parsing, root/command checks, and interactive Windscribe authentication, staged WireGuard key generation, and `WgConfigs/init` to `ws_cmd_login` (in `lib/ws_auth.sh`, which calls `ws_login_interactive` and acquires `reconcile.lock -> state.lock` only for the final atomic commit; requires `curl`, `jq`, `openssl`, `base64`, `wg`).
  - `logout [-p|--purge-keys]` (`bin/gcm:_cmd_logout`): lazily sources `windscribe_api` and delegates CLI parsing, root/command checks, local `auth.env` (plus `wg_inet.*` with `-p`) cleanup under `reconcile.lock -> state.lock`, and subsequent unlocked Windscribe `DELETE /Session` revocation to `ws_cmd_logout` (in `lib/ws_auth.sh`, which calls `ws_logout_session`; requires `curl`, `jq`).
  - `help`: prints `_GCM_SUBCOMMANDS_HELP` via `cli_show_help`.
  - Android wrappers: `android/module/system/bin/gcm` (Magisk/KSU `PATH` wrapper) and `android/module/bin/gcm-termux` (installed to `/data/data/com.termux/files/usr/bin/gcm`; unsets `LD_PRELOAD`, `LD_LIBRARY_PATH`, `ANDROID_DNS_MODE`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `BASH_ENV`, `ENV`, `CDPATH`, `GLOBIGNORE`, `IFS`, `PS4`, `SHELLOPTS`, and `BASHOPTS` before and inside `su -c`, runs `help`/`--help` or zero-arg usage unprivileged, and elevates other invocations via POSIX single-quoted `su -c`).

## Invariants
- Strict bash execution (`set -euo pipefail`, `IFS=$'\n\t'`) with `GCM_LIB_DIR` locked `readonly` after resolution.
- Inherited `GCM_DRY_RUN` and `GCM_VERBOSE` env vars are ignored (reset to `0`) so dry-run and debug modes require explicit CLI flags.
- `cli_parse --stop-on-positional` halts global option parsing at the first subcommand token; missing subcommand prints help to `stderr` and exits `2`.
- Root-enforced subcommands (`config`, `connect`, `disconnect`, `reconcile`, `switch`, `p2p`, `locations`, `presets`, `login`, `logout`, `status`, `doctor`) enforce `require_root` unless `--dry-run` is active (`app` also enforces root on Linux).
- Subcommand argument lists pass through verbatim after stripping only global flags.
- Canonical lock ordering across login/logout (`bin/gcm`, `p2p_lifecycle.sh`) acquires `reconcile.lock` before `state.lock`, preventing AB-BA lock inversions with `gcm-reconcile.service`.

## Side Effects
- `gcm login` queries Windscribe HTTPS API and stages credentials/keys unlocked, then acquires `reconcile.lock -> state.lock` only to atomically commit root-owned `auth.env`, `wg_inet.key`, `wg_inet.pub`, and `wg_inet.psk` under `${GCM_CONFIG_DIR}`.
- `gcm logout` acquires `reconcile.lock -> state.lock` only to read `SESSION_AUTH_HASH` and unlink `auth.env` (and `wg_inet.*` when `--purge-keys` is passed), then invokes `DELETE /Session` unlocked afterward.
- `gcm locations` sends read-only HTTPS GET requests to Windscribe inventory endpoints.
- `gcm presets` queries Windscribe `UnblockParams/amneziawg` via `ws_list_awg_presets` (`lib/ws_awg.sh`) and writes `${GCM_STATE_DIR}/awg_presets.json` (`0600`) under `${GCM_STATE_DIR}/awg_presets.lock`.

### Extension Boundaries
- New subcommands belong in `_GCM_SUBCOMMANDS_HELP` and `main`'s `case` dispatch; place substantive logic in a lazy `lib/*.sh` module rather than `bin/gcm` so `gcm-sync.service`'s minimal module footprint stays small and unit tests can source modules directly.

## Verification
- Run: `make check`
