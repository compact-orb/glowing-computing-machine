# AGENTS.md

Agent onboarding and guardrails for `glowing-computing-machine` (`gcm`). Keep this file concise (`<=160` lines); put subsystem contracts and packet/state details in the `EGM.md` blueprints.

## What This Repo Is

Split-tunnel Linux WireGuard/AmneziaWG client (`ws-inet`), RFC 2544 P2P mesh (`wg-p2p` encapsulating over `ws-p2p`, `ws-inet`, or explicit direct-WAN IPv4), local Unbound DoT/Robert DNS resolver (`gcm-unbound`), per-app port-forward network namespaces (`ns_app_<name>`), a C++17 `AF_UNIX` HTTP/1.1 + SSE + SQLite WAL control plane (`gcm-control`), and a rooted Android 11+ systemless client module (`android/`) for Magisk, KernelSU, and APatch. Targets Linux with `systemd` and `systemd-resolved` (primary target distro: Gentoo) plus rooted Android 11+ (`gcm app` and `gcm-control` remain Linux-only).

## Read-First Blueprint Map

Read [EGM.md](./EGM.md) and the relevant subsystem blueprint before reading or editing implementation files:

- [EGM.md](./EGM.md) — system overview, architecture diagram, global invariants, boundaries
- [bin/EGM.md](./bin/EGM.md) — `bin/gcm` CLI entrypoint and lazy module loading
- [lib/EGM.md](./lib/EGM.md) — 50 Bash runtime modules (`lib_dir`, `platform`, `common_core`, `validate`, `cli`, `curl_helpers`, `fp_cache`, `wg_keys`, `common`, `config`, `config_cli`, `net_exec`, `ws_http`, `ws_cidr`, `ws_inventory`, `ws_awg`, `ws_auth`, `windscribe_api`, `unbound_dns`, `routing_fw`, `wg_link`, `ws_provision`, `wg_recover`, `p2p_proto`, `p2p_api`, `p2p_endpoint`, `reconcile_state`, `reconcile_teardown`, `reconcile_init`, `reconcile_delta`, `reconcile_cli`, `reconciler`, `netns_wg`, `apps_state`, `apps_nft`, `apps_lifecycle`, `apps_ops`, `apps_pf`, `p2p_sync`, `p2p_lifecycle`, `p2p_control`, `status_doctor`, `android_net_discover`, `android_net`, `android_fw_rules`, `android_fw`, `android_dns_phys`, `android_dns`, `android_supervisor_sync`, `android_supervisor`) plus 2 standalone POSIX AWK scripts (`android_net_connectivity.awk`, `config_merge.awk`)
- [android/Makefile](./android/Makefile) — Android NDK toolchain (`android/deps.manifest`, including bundled `wg`/`awg` CLIs), Bionic `gcm_android_helper.c` (`IDnsResolver`/`getaddrinfo`), host C11 helper tests (`host-helper`/`test-helper`), and Magisk/KernelSU/APatch module packaging
- [systemd/EGM.md](./systemd/EGM.md) — 11 systemd units, `sysusers`, `resolved` drop-in, NetworkManager dispatcher, mount-namespace constraints
- [control-server/EGM.md](./control-server/EGM.md) & [control-server/src/EGM.md](./control-server/src/EGM.md) — C++17 `gcm-control` daemon, SQLite WAL IPAM store, SSE hub, ASan/UBSan build targets
- [README.md](./README.md) — user installation, configuration reference, and recovery instructions

Whenever code changes affect CLI flags, config keys, systemd units, firewall/routing rules, or invariants, update the corresponding `EGM.md` files and [README.md](./README.md).

## Related Repositories

Sibling checkouts may exist alongside this repo at `../<repo>`:

- **Deployment & packaging:**
  - https://github.com/compact-orb/automatic-journey — Gentoo overlay (`net-vpn/glowing-computing-machine`, `acct-user/gcm-control`, `acct-group/gcm-control`).
  - https://github.com/compact-orb/potential-memory — Host Gentoo Ansible (`ansible-pull`) baseline (`optimize` profile, overlay setup, sysctl/NetworkManager conventions) plus `roles/gcm_control` and `roles/nginx` deploying `gcm-control` behind NGINX; check parity when changing `gcm-control` CLI flags, `config.env`, socket path/group, or NGINX SSE proxy headers.
- **Upstream read-only references:**
  - https://github.com/Windscribe/Desktop-App & https://github.com/Windscribe/wsnet — Windscribe REST API endpoints, `HashedCIDR` IP derivation, and API error codes (`1310`, `1313`, `701`, `707`, `1340`, `1341`).
  - https://github.com/WireGuard/wireguard-tools — `wg` CLI and policy-routing behavior.

## Design Philosophy & Code Style

- **One canonical way:** Prefer the smallest complete change. Avoid redundant fallbacks, duplicate code paths, compatibility shims, or speculative abstractions.
- **Bash & systemd (`./tests/lint.sh --require-tools`):**
  - `set -euo pipefail`, `IFS=$'\n\t'`, 4-space indentation, zero tabs, `<=80` columns (unless `# gcm-lint: long-line` is explicitly needed), sorted GNU `--long` flags (`awg`, `awk`, `docker`, `flock`, `ip`, `ip6tables`, `iptables`, `jq`, `mawk`, `ndc`, `nft`, `ns_ip`, `ns_nft`, `ns_wg_kind`, `nsenter`, `od`, `openssl`, `resolvectl`, `run_ip`, `run_nft`, `run_sysctl`, `run_wg`, `run_wg_kind`, `ss`, `wg` exempt), single trailing newline, `shellcheck -S warning`, `shfmt -i 4 -d`.
  - Underscore-prefixed (`_*`) functions defined in `lib/*.sh` are file-local; `tests/lint.sh` blocks cross-module calls and `declare -F` probes to them across `lib/*.sh` and `bin/gcm`.
  - `./tests/lint.sh` also checks `lib/*.awk` (`awk -f` syntax, single trailing newline, zero tabs, `<=80`-column limits), `android/deps.manifest` parity, and `android/src/gcm_android_helper.c` formatting / `<=80`-column limits.
  - Keep `[Section]` keys sorted alphabetically (`C` locale) in every `systemd/*` unit file with a single trailing newline.
- **C++17 (`control-server/`):**
  - Zero warnings under `-Wall -Wextra -Werror` and clean under `-fsanitize=address,undefined -fno-sanitize-recover=all`.
  - Maintain compatibility with Gentoo `optimize` build flags (`clang++`, Polly, `-flto=thin`, `-fuse-ld=lld`, `-O3`, `-fno-plt`, `-Wl,--gc-sections`).

## Load-Bearing Invariants ("Do Not Break")

- **`gcm-unbound.service` cycle hazard:** Never add `After=gcm-tunnel.service`, `BindsTo=gcm-tunnel.service`, or `[Install]` to [gcm-unbound.service](./systemd/gcm-unbound.service); `unbound_dns_apply` starts Unbound synchronously inside `gcm-tunnel.service`'s `ExecStart`, which deadlocks if `After=` or `BindsTo=` waits on `gcm-tunnel`. Keep `PartOf=gcm-tunnel.service` + `After=network-online.target`.
- **Host mount namespace for `NETNS_UNITS`:** Never add mount-isolating systemd directives (`PrivateTmp=`, `ProtectSystem=`, `BindPaths=`, `ReadWritePaths=`, etc., checked by `tests/lint.sh`) to any unit in `NETNS_UNITS`; private mount namespaces tear down `/run/netns/*` bind-mounts when oneshot units exit.
- **Subshells & `with_flock`:** Never wrap a subshell needing `set -e` in `( ... ) || ...` (Bash silently disables `errexit` inside `||`/`&&`/`if`/`!`). Instead run `( gcm_init_traps; ... ) & wait "$!" || rc=$?`. Never key `_GCM_HELD_LOCKS` by `BASHPID` (deadlocks synchronous subshells waiting on a parent lock). Keep canonical lock order: outermost `/run/gcm/apps/<name>.lock` (never acquired under global locks or by `gcm app down`) and Android `${GCM_RUN_DIR}/supervisor.start.lock` (outermost around `reconcile.lock` during Android `connect`/`disconnect`) -> `reconcile.lock -> state.lock -> apps.lock -> awg_presets.lock` (`awg_presets.lock`, `${GCM_RUN_DIR}/config.lock`, and `/run/gcm/p2p_sync.lock` are strict leaf locks; `config.lock` serializes mutating `gcm config` commands (`set`, `boot-lock`, `excludes add|del`), and `p2p_sync.lock` is acquired outside `reconcile.lock`/`state.lock` for deferred syncs, or as a leaf under `state.lock`/`apps.lock` during `gcm p2p register` and `gcm p2p unregister`).
- **Routing & fwmarks:** Keep unified `fwmark 0x51800/0xfff00` on `pref 500/501/600` (`rules_install` and `pref 500` in `rules_install_p2p_only`) so `ws-pf` (`0x51811..0x5184f`) bypasses `ws-inet` rather than double-tunneling. On Android, keep fwmarks in AOSP `RouteController` domain `0x05020000/0x0f020000` (low 16 bits zero; `0x05620000/0x0fe20000` reserved for `CONFIG_NET_NS=n` underlay routing to table `51803`). `ANDROID_FCM_BYPASS=1` routes GMS TCP `5228-5230` at `pref 560` (`ipproto tcp dport 5228-5230 uidrange`) paired with `gcm_fcm_out` instead of `mangle/OUTPUT`. `MARK_API` is deprecated (warned/ignored on load); recovery API bypass uses `meta skuid 0 ip daddr @api_ips`.
- **Secrets, fail-closed DNS & kill-switch recovery:** Never `source` config/state files (`parse_env_allowlist` only); never pass secrets on process argv (`curl --config <(...)` only). `gcm-boot-killswitch.service` locks boot before `network-pre.target` and unlocks via `sudo gcm disconnect` (or `--system`). `gcm-control.service` uses `LoadCredential=`; rotating `/etc/gcm-control/*.secret` requires `systemctl restart gcm-control.service` (`SIGHUP` logs and skips reload when `CREDENTIALS_DIRECTORY` is set). Peer removal uses `gcm-control --remove` (server CLI) or self-only `POST /v1/unregister` (`401 invalid_token` on removed/invalid bearer tokens).

## Build & Verification

- Fast unprivileged local checks:
  ```bash
  ./tests/lint.sh
  make test-shell
  ```
- Full Linux test suite (runs lint, `test-control-server`, `test-android-helper` host C11 ASan/UBSan tests, `test-shell`, and `test-python`; requires `shellcheck`, `shfmt`, `gcc`/`g++`/`clang++`, `nlohmann-json`, SQLite, OpenSSL, and Boost):
  ```bash
  make check
  sudo ./tests/test_client_e2e_netns.sh
  ```
- Do not install missing packages (`shellcheck`, `shfmt`, headers) onto a stripped development host; run `make check` and live systemd/kernel tests in an isolated Linux test environment when changing C++, routing, firewall, DNS, or unit files.

## Release Checklist

1. Sync affected `EGM.md` files and [README.md](./README.md).
2. Pass `make check` (including ASan/UBSan + `tests/test_control_server_*.py`) and root netns/systemd verification.
3. Commit with Conventional Commits, create annotated tag `vX.Y.Z`, and push commit + tag.
4. Update `automatic-journey/net-vpn/glowing-computing-machine/` (`v${PV}.tar.gz`, keeping duplicate `/usr/lib/sysusers.d/gcm-control.conf` removal in `src_install()`, and regenerate `Manifest` `BLAKE2B`/`SHA512`).
5. Check `potential-memory` (`roles/gcm_control`, `roles/nginx`) parity for any `gcm-control` CLI/config/socket/NGINX changes.
