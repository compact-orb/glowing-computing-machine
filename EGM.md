# glowing-computing-machine Blueprint

## System Overview
`glowing-computing-machine` (`gcm`) combines a split-tunnel WireGuard client (`ws-inet`), an RFC 2544 peer-to-peer mesh (`wg-p2p` running inside `ws-inet` or isolated `ws-p2p`), a local Unbound DoT/Robert DNS resolver (`gcm-unbound`), Linux per-app WireGuard namespaces (`ns_app_<name>` for inbound port forwarding), a C++17 `AF_UNIX` control plane (`gcm-control`) that assigns mesh IPs, pushes DNS/port policy, and streams live snapshots over SSE, and a rooted Android (11+) systemless client module (`android/`) for Magisk, KernelSU, and APatch.

In **Full-Tunnel mode** (`WS_INET_ENABLED=1`), host egress and DNS are fail-closed through `ws-inet` and `inet gcm` (`dns_guard` + default-drop `output`), with only `excludes.cidr`, optional RFC 1918/`fe80::/10`/mDNS LAN bypass, `fwmark 0x51800/0xfff00` outer WireGuard/AmneziaWG traffic, `skuid 0` `@api_ips` recovery flows, and P2P traffic leaving `ws-inet`. In **P2P-Only mode** (`WS_INET_ENABLED=0`, `WS_P2P_ENABLED=1`), host firewall lockdown and `ws-inet` are torn down so host WAN traffic uses the normal default route while `wg-p2p` encapsulates through `ws-p2p` in `ns_p2p` and uses Linux `systemd-resolved` split-DNS (`~<domain>`) only. In **Direct-WAN mode** (`WS_INET_ENABLED=0`, `WS_P2P_ENABLED=0`, explicit `P2P_DIRECT_WAN=1` for non-NAT IPv4 servers), `wg-p2p` runs directly over the host's IPv4 default route on a persisted random unreserved UDP port and discovers its public IPv4 via `gcm-control`'s NGINX-injected `X-Real-IP` header. All three outer Windscribe links (`ws-inet`, `ws-p2p`, `ws-pf`) support global `WS_PROTOCOL=amneziawg` via the out-of-tree `amneziawg` kernel module + `awg`; `wg-p2p` stays plain `wireguard`. Across modes, updates to `/run/gcm-sync/peers.json` written by `gcm-sync.service`'s SSE stream wake `gcm-reconcile.path`, which triggers `gcm-reconcile.service` alongside NetworkManager link events, suspend/resume (`gcm-resume.service`), `systemd-resolved` restarts (`90-gcm-resolved.conf`), and the 45s `gcm-watchdog.service` timer. For zero early-boot leakage before `network-pre.target`, optional `gcm-boot-killswitch.service` arms the `inet gcm` drop-all table early and unlocks cleanly via `sudo gcm disconnect`.

```mermaid
flowchart TD
    CLI["bin/gcm (CLI & systemd entrypoint)"]
    Sysd["systemd/ (11 units + NM dispatcher + sysctl + sysusers + resolved drop-in)"]
    Libs["lib/ (49 shell modules + android_net_connectivity.awk)"]
    NetHost["Host Netns (ws-inet, wg-p2p, inet gcm, rules 50..600)"]
    NetP2P["ns_p2p Netns (ws-p2p + wg-p2p UDP socket)"]
    NetApp["ns_app_<name> Netns (ws-pf + vp-host + inet gcm_app)"]
    Unbound["gcm-unbound.service (127.0.53.1:53 <-> systemd-resolved)"]
    Sync["gcm-sync.service (SSE GET /v1/events -> /run/gcm-sync/peers.json)"]
    Ctrl["control-server/gcm-control (AF_UNIX HTTP/SSE + SQLite WAL)"]
    WS["Windscribe HTTPS API & WG Servers"]

    CLI --> Libs
    Sysd -->|"triggers reconcile / sync / unbound / app"| CLI
    Libs -->|"ip rule, nft, wg, ip netns"| NetHost
    Libs -->|"isolates ws-p2p"| NetP2P
    Libs -->|"isolates ws-pf + veth NAT"| NetApp
    Libs -->|"renders /run/gcm/unbound.conf + resolvectl"| Unbound
    Libs -->|"login, WgConfigs, MyIp"| WS
    Sync -->|"PathChanged trigger"| Sysd
    Sync -->|"HTTPS via reverse proxy"| Ctrl
    Libs -->|"POST /v1/register & /v1/endpoint"| Ctrl
```

## Local Interface & Build Boundary
- Root [Makefile](./Makefile) builds `control-server` (`all`), enforces `shellcheck`/`shfmt`/unit/python checks (`check`, `lint`, `test`, `test-android-helper`), builds and packages the rooted Android systemless module (`android-tools`, `android-zip`), and installs Linux binaries, libraries, systemd units (`@BINDIR@`, `@LIBDIR@`, `@CONTROL_GROUP@` default `gcm-control`), `sysusers.d` (`/usr/lib/sysusers.d`), `sysctl`, NetworkManager config/dispatcher (`/usr/lib/NetworkManager/dispatcher.d/90-gcm`), `systemd-resolved` drop-in, and initial non-clobbering `/etc/gcm/{config.env,excludes.cidr}` (`install`, `install-reload`, `uninstall`).

## Subdirectories & System Boundaries
- [bin](./bin/EGM.md) - Sole user/systemd/Android CLI entrypoint (`bin/gcm`), global flags, inline `locations`/`presets`/`login`/`logout`, `config` subcommand, and lazy module loading.
- [lib](./lib/EGM.md) - All 49 Bash runtime modules plus the standalone POSIX AWK parser `android_net_connectivity.awk` (platform detection, config allowlist, Windscribe REST/HashedCIDR, policy routing/`inet gcm` kill switch, Android `ndc`/`iptables`/Binder `IDnsResolver`/supervisor, `ns_p2p`, `ns_app_<name>` NAT/FW, Unbound/`resolvectl`, P2P SSE client, `status`/`doctor`).
- [android](./android/Makefile) - Android NDK Docker toolchain (`Dockerfile.ndk`, `android/deps.manifest`, `build_tools.sh`, including bundled `wg`/`awg` CLIs), Bionic `IDnsResolver`/`getaddrinfo` C helper (`src/gcm_android_helper.c`, host targets `host-helper` and `test-helper`), Magisk/KernelSU/APatch module assets (`module/`), and module ZIP packager (`pack_module.sh` -> `dist/gcm-android-<ver>.zip`).
- [systemd](./systemd/EGM.md) - Systemd service/path/timer graph, credential snapshots (`LoadCredential=`), host mount-namespace constraint for netns oneshots, sysctl, and NetworkManager integration.
- [control-server](./control-server/EGM.md) - Standalone C++17 `gcm-control` daemon and ASan/UBSan build matrix, rolling up [src](./control-server/src/EGM.md).

## Global Invariants
- **Explicit Direct-WAN P2P only**: `WS_INET_ENABLED == 0 && WS_P2P_ENABLED == 0` is rejected unless explicit `P2P_DIRECT_WAN=1` is set (for non-NAT IPv4 servers only; host IPv6 WAN routing stays untouched and P2P overlay/endpoints remain IPv4-only).
- **Disjoint fwmark routing & no double-tunneling**: Outer WireGuard links (`MARK_INET`, `MARK_P2P`, per-app `0x51810 + slot`) share `0x51800/0xfff00` for conntrack mark preservation, firewall egress, and `main` table bypass (`pref 500`/`501` in `rules_install`, `pref 500` in `rules_install_p2p_only`), while host catch-all `pref 600` (`not fwmark 0x51800/0xfff00`) routes unmarked host traffic through `ws-inet`. Therefore `ws-pf` (`0x51811..0x5184f`) bypasses `ws-inet` in both modes (`MTU 1420`) rather than double-tunneling. `MARK_API` is deprecated (warned and ignored on load); root recovery traffic to `@api_ips` is permitted directly via `meta skuid 0` while catch-all rules are suspended.
- **Rooted Android (11+) parity & constraints**: `lib/platform.sh` switches defaults to `/data/adb/gcm/{etc,var,run}` when running on Android while keeping Linux defaults unchanged. Android registers VPN networks via `ndc`, installs `TABLE_INET` (`51801`, using `unreachable default metric 10000` for IPv6 when `has_v6 == 0` so dual-stack apps fall back to IPv4 immediately) + `pref 50`/`200` (including Android 14+ `*_local` tables for mDNS)/`550` (bypassing only verified restricted non-`INTERNET` `IMS`/`EIMS` cellular networks with `PERMISSION_SYSTEM` marks so VoLTE/SMS-over-IMS/E911 keep working)/`600` (`not fwmark 0x05020000/0x0f020000 lookup 51801`, suspended during API recovery) in Full-Tunnel mode so `PERMISSION_SYSTEM` apps (e.g. GMS/FCM, `NetworkMonitor`) bound to physical internet networks cannot bypass `ws-inet`, sets DNS via Binder `IDnsResolver` (`gcm-android-helper dns-set`) instead of port-53 NAT—always running local Unbound `127.0.53.1:53` with `<domain>` search domain across Full-Tunnel (DoT or Robert fallback, mirroring Linux, and also overriding active physical internet `netId`s' `IDnsResolver` servers to `127.0.53.1` while saving/restoring their original plaintext DNS/domains and leaving restricted networks like carrier IMS untouched; Android Strict Private DNS TLS fields are cleared during override and not restored on existing `netId`s until network reconnect or toggling Private DNS) and P2P-Only/Direct-WAN modes (DoT if configured, otherwise discovered physical network DNS from `dumpsys dnsresolver`/`connectivity` or `getprop net.dns1..4`, falling back to `iterator` mode)—isolates rules in `iptables`/`ip6tables` `gcm_*` chains (including dynamically synced `gcm_ims_{in,out}` and optional `ANDROID_FCM_BYPASS=1` `gcm_mangle_out` marking only `com.google.android.gms` TCP `5228:5230` with `0x05820000/0x0fe20000` so push alerts bypass idle tunnels), uses AOSP `RouteController`-compatible fwmarks (`0x05020000/0x0f020000` with `protectedFromVpn` bit 17) so outer UDP sockets follow Wi-Fi/LTE roaming natively, defaults to idle-safe `WS_KEEPALIVE_SEC=0` (traffic-gated stale handshake detection), `P2P_KEEPALIVE_SEC=0`, `P2P_SYNC_MODE=poll` (`GET /v1/snapshot` `ETag`/`304`), and a `300s` detached supervisor + `ip monitor` loop instead of `systemd`, falls back to fwmark underlay (`0x05620000` -> table `51803`) when `CONFIG_NET_NS=n` (e.g., Samsung OneUI stock kernels), disables `gcm app` and `gcm-control`, exposes the CLI solely via systemless `system/bin/gcm` (no Termux data writes), bundles `wg`/`awg` CLIs inside the module ZIP while still rejecting Termux and writable paths when running as root, and requires kernel WireGuard/AmneziaWG support (no userspace `-go` or `.ko` modules).
- **Host mount namespace for netns units**: `gcm-tunnel.service`, `gcm-reconcile.service`, `gcm-watchdog.service`, `gcm-resume.service`, `gcm-boot-killswitch.service`, and `gcm-app@.service` must forbid mount-isolating systemd directives (`tests/lint.sh`) so `/run/netns/*` and `nsenter` mounts persist cleanly across oneshot exits.
- **Separate Windscribe identities and fixed secret paths**: Host internet (`auth.env`), `ws-p2p` (`/etc/gcm/p2p/auth.env`), and per-app slots (`/etc/gcm/apps.d/<name>/auth.env`) maintain separate logins/keys so multi-tunnel keys never collide. Clients store control secrets at `/etc/gcm/{bootstrap,control}.secret`; `gcm-control` reads them at `/etc/gcm-control/` (`LoadCredential=` snapshots require `systemctl restart gcm-control.service` to rotate, whereas `SIGHUP` logs/skips under `CREDENTIALS_DIRECTORY`).
- **Fail-closed DNS, firewall, MTU & lock hierarchy**: Non-loopback DNS off `ws-inet` is dropped in Full-Tunnel mode (with temporary boot-time `:53` exception scoped strictly to cached/resolved Windscribe API lookup during `--init` recovery); rollback traps restore prior state (`teardown_system_impl` + boot kill-switch re-arm on `--init` failure, prior `wg_inet.psk`/peer/`awg_active.json` or `awg showconf` restore on `--inet-only` failure); outer links subtract `80 + awg_s4` (flooring at `1280` when `awg_s4 == 0`, never up-clamping above `wan_mtu - 80 - awg_s4`, hard floor `576`, and disabling `ws-inet` IPv6 when outer MTU `< 1280`) while nested `wg-p2p` and `vp_<slot>` follow `parent_mtu - 80`; mutations follow the canonical lock hierarchy with outermost `/run/gcm/apps/<name>.lock` -> `reconcile.lock -> state.lock -> apps.lock -> awg_presets.lock` (strict leaf) and strict leaf `/run/gcm/p2p_sync.lock` using re-entrant `with_flock`.

## Global Side Effects
- Mutates WireGuard devices, network namespaces, `veth` bridges, `nftables` tables, policy routing tables, host `src_valid_mark` / per-veth sysctls, Unbound config, and `systemd-resolved` link state.
- Persists credentials, WireGuard keys, SQLite WAL state (`/var/lib/gcm-control/control.db`), and P2P snapshots across `/etc/gcm*`, `/var/lib/gcm*`, `/run/gcm*`, and `/etc/netns/*`.
- Performs external HTTPS/TLS 1.3 requests to Windscribe API and `gcm-control` reverse proxies.

## System Verification
- Run: `make check`
- Root kernel netns E2E suite: `sudo ./tests/test_client_e2e_netns.sh`
