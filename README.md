# glowing-computing-machine

Dual-tunnel Linux WireGuard split-tunneler + private IPv4 P2P mesh (`wg-p2p`) with `unbound` DoT DNS and per-app port-forward namespaces.

## Quick Start (Client)

### Install

Install from source:

```bash
make control-server
sudo make install
```

### Connect via Windscribe

1. Authenticate once:

```bash
sudo gcm login --username <user>
sudo gcm locations [-l <filter>] [-p]  # list servers (HOST, PING_IP, WG_IP, NICK)
```

2. Enable and start the primary tunnel (`ws-inet`), kill switch (`nftables`), and `unbound` DoT DNS (auto-starts at boot and adapts to NetworkManager uplink changes via `/usr/lib/NetworkManager/dispatcher.d/90-gcm` and sleep/resume via `gcm-resume.service`, which refreshes `wg-p2p` exit IP cache and MTUs; requires `systemd` + `systemd-resolved`, and `dhcpcd` users should set `denyinterfaces ws-* wg-p2p vp_*` in `/etc/dhcpcd.conf`):

```bash
sudo gcm connect
sudo gcm status
sudo gcm doctor
```

For zero early-boot leakage before `network-pre.target`, optionally enable `sudo systemctl enable --now gcm-boot-killswitch.service`. If Windscribe login/API fails or hangs while locked, run `sudo gcm disconnect` (or `sudo gcm disconnect --system`) to unlock networking. `make uninstall` removes binaries and units non-destructively while keeping `/etc/gcm/{config.env,excludes.cidr}` and `/etc/gcm-control` intact.

3. Join the P2P mesh (`wg-p2p` in `198.18.0.0/15`, routed over `ws-inet` or a dedicated `ws-p2p` transport):

Copy `bootstrap.secret` and `control.secret` from the control server (`/etc/gcm-control/{bootstrap,control}.secret`) onto each client and keep both at `/etc/gcm/bootstrap.secret` and `/etc/gcm/control.secret` (`0600` `root:root`), then register:

```bash
# If WS_P2P_ENABLED=1 in /etc/gcm/config.env, authenticate P2P separately:
sudo gcm p2p login --username <user>

sudo gcm p2p register \
  --control-url https://p2p-ctl.example.com \
  --device-id host-1          # optional DNS label; defaults to local hostname
```

If `P2P_PORT` / `--p2p-port` is set on `gcm-control`, each node automatically binds `wg-p2p` to that port and publishes its Windscribe tunnel exit IP (from `/MyIp`) whenever the tunnel connects or switches. Each `--device-id` doubles as its internal DNS hostname (`<device_id>.<domain>`, default `gcm.internal`) resolved by local `unbound` on `127.0.53.1`.

## Direct-WAN P2P Mode (Non-NAT IPv4 Servers)

For servers with a public IPv4 address (not behind NAT) that should join `wg-p2p` over standard internet without Windscribe:

```bash
# /etc/gcm/config.env
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
P2P_DIRECT_WAN=1
```

On first start, `gcm` chooses a random unreserved UDP port (saved to `/var/lib/gcm/p2p_port`, `0600`) and discovers the server's public IPv4 from `gcm-control`'s NGINX-injected `X-Real-IP` header. Dual-stack servers keep host IPv6 WAN routing untouched; P2P overlay and endpoints stay IPv4-only.

```bash
sudo gcm p2p rotate-port        # rotate random UDP port and re-publish
sudo gcm p2p refresh-endpoint   # force re-publish current public IPv4:port
sudo gcm p2p unregister         # self-unregister via /v1/unregister & clean state
sudo gcm p2p unregister --local-only  # offline local cleanup only
```

## AmneziaWG Obfuscation (Windscribe Links Only)

Set globally in `/etc/gcm/config.env` to enable AmneziaWG on all three outer Windscribe links (`ws-inet`, `ws-p2p`, `ws-pf`) using the out-of-tree `amneziawg` kernel module + `awg` (`wg-p2p` remains plain `wireguard`):

```bash
WS_PROTOCOL=amneziawg
WS_AWG_PRESET=                  # optional preset id/title from `gcm presets`
# Optional client-only overrides:
# WS_AWG_JC=4
# WS_AWG_JMIN=40
# WS_AWG_JMAX=70
# WS_AWG_I1=
# WS_AWG_I2=
# WS_AWG_I3=
# WS_AWG_I4=
# WS_AWG_I5=
```

List Windscribe presets and inspect the merged effective config with `sudo gcm presets`.

## P2P-Only Host Traffic Mode (Keep Host WAN Default Route)

To keep the host default route intact and route only `wg-p2p` over its own Windscribe exit (`ws-p2p` in `ns_p2p`; native-WAN P2P is disallowed unless explicitly enabled with `P2P_DIRECT_WAN=1` for non-NAT IPv4 servers, see [Direct-WAN P2P Mode](#direct-wan-p2p-mode-non-nat-ipv4-servers) above):

```bash
# /etc/gcm/config.env
WS_INET_ENABLED=0
WS_P2P_ENABLED=1
WS_P2P_LOCATION=
```

Place `/etc/gcm/{bootstrap,control}.secret` (`0600`), ensure `CONTROL_URL` is reachable over the host network namespace (e.g., via native WAN since `gcm-sync.service` runs on host routes rather than `ns_p2p`), then log in P2P Windscribe auth, enroll, and connect:

```bash
sudo gcm p2p login --username <user>
sudo gcm p2p register --control-url https://p2p-ctl.example.com
sudo gcm connect
```

## Isolated App Port Forwarding (`qBittorrent`, etc.)

Run apps inside private namespaces (`ns_app_<name>`) that reach only loopback, `wg-p2p`, and their own Windscribe exit (`ws-pf`), blocking host WAN and `ws-inet`.

1. Copy `/etc/gcm/apps.d/qbittorrent.conf` from `examples/app.conf.example` (unique `APP_SLOT` `1..63`, optional `APP_LOCAL_PORTS=8080`).
2. Authenticate that slot's Windscribe account:

```bash
sudo gcm app login qbittorrent --username <alt_user>
sudo systemctl enable --now gcm-app@qbittorrent.service
```

3. Attach your service unit via a systemd drop-in:

```ini
[Unit]
After=gcm-app@qbittorrent.service
BindsTo=gcm-app@qbittorrent.service

[Service]
BindReadOnlyPaths=/run/gcm/apps/qbittorrent.resolv.conf:/etc/resolv.conf
InaccessiblePaths=-/run/systemd/resolve/io.systemd.Resolve
NetworkNamespacePath=/run/netns/ns_app_qbittorrent
```

`InaccessiblePaths=-/run/systemd/resolve/io.systemd.Resolve` forces `nss-resolve` to fall back to `/etc/resolv.conf` inside the namespace instead of querying host `systemd-resolved` over `AF_UNIX`, while keeping `/run/systemd/resolve/stub-resolv.conf` traversable for `BindReadOnlyPaths=`.

Exposed `APP_LOCAL_PORTS` are reachable via `127.0.0.1:<port>` locally and `<P2P_ASSIGNED_IP>:<port>` over `wg-p2p`. Running `gcm-app@*` namespaces maintain an independent lifecycle from the host tunnel (`sudo gcm disconnect --system` leaves active apps running; stop each with `sudo systemctl stop gcm-app@<name>` or `sudo gcm app down <name>`).

## Control Server Setup

`gcm-control` runs over `AF_UNIX` (`/run/gcm-control/control.sock`) directly behind NGINX HTTPS (see `examples/nginx-gcm.conf.example`). An upstream CDN or reverse proxy is optional.

1. Generate `0600` secrets at `/etc/gcm-control/bootstrap.secret` and `/etc/gcm-control/control.secret` (`/usr/lib/sysusers.d/gcm-control.conf` provisions user and group `gcm-control`, and `/etc/gcm-control` is `0750`):

```bash
sudo install --directory --mode=0750 /etc/gcm-control
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/gcm-control/bootstrap.secret'
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/gcm-control/control.secret'
```

2. Optionally configure `/etc/gcm-control/config.env` (`0600`): `DNS_DOMAIN`, `DNS_UPSTREAMS` (comma-separated `ip@port#sni`), `P2P_PORT` (Windscribe Ephemeral Port Forward port), `SUBNET`.
3. By default, `/run/gcm-control/control.sock` is owned by group `gcm-control`. Add your NGINX user (such as `www-data` or `nginx`) to the `gcm-control` group (`sudo usermod -aG gcm-control www-data` or `sudo usermod -aG gcm-control nginx`), or override `Group=` with a `gcm-control.service` drop-in (see `examples/nginx-gcm.conf.example`).
4. Enable TLS 1.3 in NGINX 1.30+ and proxy `/v1/` to `http://unix:/run/gcm-control/control.sock` with `proxy_set_header X-Real-IP $remote_addr;` (see `examples/nginx-gcm.conf.example`). **Rollout order for Direct-WAN:** (1) deploy NGINX `X-Real-IP` config and reload NGINX, (2) upgrade and restart `gcm-control.service`, (3) upgrade clients and enable `P2P_DIRECT_WAN=1`.
5. If placing NGINX behind a CDN or reverse proxy, disable response buffering, compression, caching, and origin shielding on `/v1/events`, forward or inject `X-Control-Secret`, and restrict origin traffic with `set_real_ip_from` / `allow` CIDRs.
6. Enable the daemon and back up its SQLite WAL state periodically:

```bash
sudo systemctl enable --now gcm-control.service
sqlite3 /var/lib/gcm-control/control.db ".backup '/var/backups/gcm-control.db'"
```

- Remove a peer (frees `device_id`, pubkey, and lowest unassigned IP for reuse): `sudo -u gcm-control gcm-control --db /var/lib/gcm-control/control.db --remove <device_id>`
- Logout an inactive app slot: `sudo gcm app logout <name> [-p|--purge-keys]`
- Rotate secrets: update the secret file(s) (and reverse-proxy/CDN header if injected there), then restart `gcm-control.service` (`sudo systemctl restart gcm-control.service`; `LoadCredential=` snapshots secrets at unit start, so `SIGHUP` alone cannot refresh credentials).

## Configuration Reference

- `/etc/gcm/config.env` (`0640`): `ALLOW_LAN_BYPASS`, `ANDROID_FCM_BYPASS`, `HANDSHAKE_STALE_SEC`, `HANDSHAKE_WAIT_SEC`, `MARK_INET`, `MARK_P2P`, `P2P_DIRECT_WAN`, `P2P_KEEPALIVE_SEC`, `P2P_POLL_SEC`, `P2P_SSE_IDLE_TIMEOUT_SEC`, `P2P_SUBNET`, `P2P_SYNC_MODE`, `TABLE_INET`, `TABLE_P2P`, `WS_AWG_I1..I5`, `WS_AWG_JC`, `WS_AWG_JMAX`, `WS_AWG_JMIN`, `WS_AWG_PRESET`, `WS_INET_ENABLED`, `WS_KEEPALIVE_SEC`, `WS_LOCATION`, `WS_P2P_ENABLED`, `WS_P2P_LOCATION`, `WS_PORT`, `WS_PROTOCOL` (`WS_LOCATION` / `WS_P2P_LOCATION` match `HOST`, `PING_IP`, `WG_IP`, `NICK`, `CITY`, `IATA`, or `CC`; `WS_KEEPALIVE_SEC` defaults to `25` on Linux and `0` on Android, `P2P_KEEPALIVE_SEC` defaults to `0`, `P2P_SYNC_MODE` and `P2P_POLL_SEC` apply only to the Android supervisor—`systemd/gcm-sync.service` always runs SSE on Linux, while Android defaults to `poll` via `GET /v1/snapshot` `ETag`/`304`—and internal DNS domain, DoT upstreams, and P2P listen port are pushed by `gcm-control`).
- `/etc/gcm/bootstrap.secret` and `/etc/gcm/control.secret` (`0600`): fixed client secret paths required by `gcm p2p register` / `gcm p2p sync` (copy from control server's `/etc/gcm-control/`).
- `/etc/gcm/excludes.cidr` (`0640`): IPv4/IPv6 CIDRs routed through `main` (`pref 300/301`).
- `/etc/gcm/apps.d/<name>.conf` (`0640`): `APP_SLOT`, `APP_ALLOW_P2P`, `APP_LOCAL_PORTS`, `WS_LOCATION`, `WS_PORT` (`WS_PROTOCOL` and `WS_AWG_*` are global-only).
- `/etc/gcm-control/bootstrap.secret`, `/etc/gcm-control/control.secret`, and `/etc/gcm-control/config.env` (`0600`): server secrets and optional env config (`DNS_DOMAIN`, `DNS_UPSTREAMS`, `P2P_PORT`, `SUBNET`).
- `gcm-control` CLI flags: `--db`, `--dns-domain`, `--dns-upstream`, `-h`/`--help`, `--max-sse-clients`, `--max-sse-queue-bytes`, `--p2p-port`, `--ping-interval-sec`, `--rate-limit-burst`, `--rate-limit-rps`, `--remove`, `--socket`, `--sse-max-age-sec`, `--subnet`.

## Rooted Android (11+) Module

`gcm` ships as a systemless Magisk / KernelSU / APatch module (`dist/gcm-android-<version>.zip`) targeting Android 11+ (`SDK >= 30`), including LineageOS / GKI kernels (`CONFIG_NET_NS=y`) and Samsung OneUI stock kernels (`CONFIG_NET_NS=n` fwmark fallback).

### Prerequisites & Limits

- **Kernel WireGuard / AmneziaWG:** Userspace `wireguard-go` / `amneziawg-go` and `.ko` modules are **not** bundled. Your ROM kernel (or another loaded kernel module) must provide `wireguard` (and `amneziawg` if `WS_PROTOCOL=amneziawg`).
- **`wg` / `awg` CLI:** Bundled in the ZIP (`arm64-v8a` and `x86_64`, compiled against Bionic). When running as `root`, `gcm` still enforces root-owned, non-writable permissions on `wg`/`awg` and rejects Termux paths.
- **Scope on Android:** Supports `ws-inet`, P2P mesh (`wg-p2p` via `ws-p2p`, `ws-inet`, or Direct-WAN), local `unbound` DNS (`127.0.53.1:53`, mirroring Linux DoT/Robert in Full-Tunnel and forwarding to DoT or the active physical network's DNS in P2P-Only/Direct-WAN), and `gcm p2p sync` via `ndc` + Binder `IDnsResolver` + `iptables`/`ip6tables`. In Full-Tunnel mode, `gcm` also installs a `pref 600` catch-all route (`TABLE_INET` `51801`, using IPv6 `unreachable` when the tunnel is IPv4-only for instant IPv4 fallback), includes Android 14+ `*_local` tables in `pref 200` unconditionally for DHCP, NDP, and mDNS (while `ALLOW_LAN_BYPASS` still controls whether the firewall permits LAN traffic—LAN access remains blocked when `ALLOW_LAN_BYPASS=0`), bypasses verified restricted non-`INTERNET` carrier `IMS`/`EIMS` cellular networks at `pref 550` + `gcm_ims_{in,out}` so VoLTE/SMS-over-IMS/E911 keep working, and overrides active physical internet `netId`s' `IDnsResolver` servers to `127.0.53.1` (saving/restoring original plaintext DNS/domains and leaving restricted networks like carrier IMS untouched) so `PERMISSION_SYSTEM` apps (e.g., `NetworkMonitor`) route cleanly through `ws-inet` instead of being blocked by the kill switch. For idle battery life, Android defaults to `WS_KEEPALIVE_SEC=0` (with traffic-gated stale-handshake recovery so Doze/suspend never triggers false re-provisions), `P2P_KEEPALIVE_SEC=0`, `P2P_SYNC_MODE=poll` (`GET /v1/snapshot` `ETag`/`304` while awake + on network change), a `300s` supervisor fallback poll, and `ANDROID_FCM_BYPASS=1` (routing only `com.google.android.gms` TCP `5228:5230` directly onto the physical default route at `pref 560` so push sockets bind the real uplink source IP and bypass `ws-inet` when idle, falling back to `ws-inet` on kernels without `ipproto`/`dport` rule support; set `ANDROID_FCM_BYPASS=0` to tunnel FCM through `ws-inet`). Full-Tunnel also temporarily sets `global captive_portal_mode` to `0` (saving the prior value in `/data/adb/gcm/var/android_captive_portal_mode`) as a guard during boot-lock and Wi-Fi roam windows and restores it on `disconnect` or switch to P2P-Only/Direct-WAN. Disabling or removing the module without running `gcm disconnect` first may leave `captive_portal_mode` at `0` (restore manually with `su -c 'settings delete global captive_portal_mode'`). If Android Strict Private DNS (`private_dns_mode=hostname`) is enabled, `gcm` clears per-`netId` TLS fields while connected so queries go to local Unbound; on `disconnect`, plaintext servers/domains are restored and Strict Private DNS resumes on the next network reconnect or Private DNS toggle (disable Android Private DNS if `gcm` DoT is configured). `gcm app` port-forwarding namespaces, per-app split tunneling, and `gcm-control` server hosting are Linux-only.

### Build & Package

Prebuilt `gcm-android-<tag>.zip` releases and `SHA256SUMS` are published on GitHub Releases for `v*` tags. To build locally:

```bash
make android-tools   # builds arm64-v8a & x86_64 tools (including wg/awg) + gcm-android-helper in Docker
make android-zip     # outputs dist/gcm-android-<version>.zip
```

### Install & Usage (Root Shell + Manager Action)

1. Flash `gcm-android-<version>.zip` in Magisk, KernelSU, or APatch Manager and reboot. Persistent config and keys live in `/data/adb/gcm/etc` and `/data/adb/gcm/var` (preserved across upgrades and uninstalls). On upgrade, `/data/adb/gcm/etc/config.env` is 3-way merged against the previous baseline to keep user edits, advance untouched defaults, add new keys, and drop obsolete keys, backing up the previous file to `/data/adb/gcm/etc/config.env.bak` when changes are applied.
2. Escalate to root (`su`, `su -c 'gcm ...'`, or `tsudo gcm ...` from Termux or ADB) and run `gcm` via the systemless `/system/bin/gcm` wrapper (which strips `LD_PRELOAD`/`LD_LIBRARY_PATH` and unsafe shell env vars; nothing is written into Termux app data):

```bash
su -c 'gcm login --username <user>'
su -c 'gcm config show'
su -c 'gcm config get WS_PROTOCOL'
su -c 'gcm config set WS_LOCATION US WS_PROTOCOL wireguard'
su -c 'gcm config excludes list'
su -c 'gcm config excludes add 192.168.10.0/24'
su -c 'gcm config excludes del 192.168.10.0/24'
su -c 'gcm config boot-lock on'   # optional: arm iptables kill-switch in post-fs-data.sh
su -c 'gcm config boot-lock off'
su -c 'gcm connect'
su -c 'gcm status'
su -c 'gcm doctor'
```

(Note `gcm config set` accepts one or more `<KEY> <VALUE>` pairs atomically and rejects inconsistent mode transitions.)

3. For P2P mesh, place `bootstrap.secret` and `control.secret` (`0600`) in `/data/adb/gcm/etc/` and run `su -c 'gcm p2p register --control-url https://p2p-ctl.example.com'`.
4. **Action button & recovery:** Tapping the module's Action button in Magisk / KernelSU / APatch runs `gcm disconnect` when the supervisor is running, or `gcm connect` when it is stopped, then prints `gcm status`. If `boot-lock` blocks connectivity while the supervisor is stopped (for instance if `connect` cannot reach Windscribe), tapping Action attempts `gcm connect` rather than `gcm disconnect`; run `su -c 'gcm disconnect'` (or `su -c '/data/adb/modules/gcm/bin/bash /data/adb/modules/gcm/bin/gcm disconnect'` when `/system/bin/gcm` is absent on KernelSU/APatch without overlayfs) to unlock, or tap Action while the supervisor is running, and run `su -c 'gcm config boot-lock off'` to disable early-boot lock. Runtime logs live at `/data/adb/gcm/run/{boot,gcm,gcm-sync}.log`.

## Building & Testing

```bash
make check    # runs ./tests/lint.sh --require-tools, ASan/UBSan C++ tests, test-android-helper host C11 ASan/UBSan tests, unit/mock suites, and unittest
```

For end-to-end Linux netns verification on a root host with kernel WireGuard support:

```bash
sudo ./tests/test_client_e2e_netns.sh
```

## Architecture & Development

For subsystem contracts, invariants, packet flows, and extension boundaries, see [EGM.md](./EGM.md).
