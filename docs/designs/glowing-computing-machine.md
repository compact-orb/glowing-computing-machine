# Minimal Linux Windscribe WireGuard & IPv4 P2P Client

*   **Author:** compact-orb
*   **Status:** Implemented
*   **Date:** 2026-11-26

--------------------------------------------------------------------------------

## Overview

`glowing-computing-machine` is a Bash-first Linux command-line and `systemd`-managed VPN client paired with a small C++17 Unix-socket control server (`control-server/`) on a Google Cloud `e2-micro` instance. It replaces Windscribe's Qt desktop application ([Desktop-App](file:///home/compact-orb/Projects/Desktop-App/CLAUDE.md)) for Linux hosts that only need standard kernel WireGuard tunnels, exclude-CIDR split tunneling, and a private Layer-3 peer-to-peer (P2P) overlay.

The Linux client talks directly to Windscribe's REST API using `curl`, `jq`, `openssl`, `wg`, `ip`, `nft`, and `resolvectl`, avoiding Qt, Boost, `vcpkg`, and [wsnet](file:///home/compact-orb/Projects/wsnet/CLAUDE.md). It manages a primary Windscribe Internet tunnel (`ws-inet`) using Windscribe's dynamically assigned R.O.B.E.R.T. DNS resolver inside `10.255.255.0/24` (typically `10.255.255.1`–`.3`, overridable through `systemd-resolved`) and an optional per-host second Windscribe tunnel (`ws-p2p`). On top of Windscribe, it runs an IPv4-only Layer-3 P2P WireGuard overlay (`wg-p2p`) inside `198.18.0.0/15`, syncing peer keys and manual ephemeral port-forwarding endpoints over Bunny CDN and an externally managed NGINX reverse proxy.

**Glossary of Referenced Terms & Repositories:**

*   **R.O.B.E.R.T.:** Windscribe's server-side DNS resolver and blocker reachable inside the tunnel within `10.255.255.0/24` (address parsed dynamically from `WgConfigs/init`, observed live as `10.255.255.3`).
*   **`HashedCIDR` / `HashedCIDRv6`:** Base tunnel CIDR ranges returned by `WgConfigs/init` from which each client derives its outer tunnel IP using SHA-256 of its raw 32-byte WireGuard public key.
*   **`errorCode 1313`:** Windscribe API error indicating the account has reached its limit of registered WireGuard public-key slots.
*   **Reference repositories:** [wsnet](file:///home/compact-orb/Projects/wsnet/CLAUDE.md) (Windscribe's networking library), [Desktop-App](file:///home/compact-orb/Projects/Desktop-App/CLAUDE.md) (Windscribe's official desktop client), [wireguard-tools](file:///home/compact-orb/Projects/wireguard-tools/src/wg-quick/linux.bash) (`wg` and `wg-quick`), plus user Bash style references [fluffy-couscous](file:///home/compact-orb/Projects/fluffy-couscous/bin/build.sh), [automatic-journey](file:///home/compact-orb/Projects/automatic-journey/.scripts/update-windscribe.sh), and [potential-memory](file:///home/compact-orb/Projects/potential-memory/roles/bootloader/files/update-bootloader.sh).

## The Problem

Using Windscribe and connecting personal Linux devices across restrictive NAT networks runs into three practical obstacles:

1.  **Heavy official client and missing exclude-CIDR workflow:** [Desktop-App](file:///home/compact-orb/Projects/Desktop-App/CLAUDE.md) pulls in Qt, OpenVPN/IKEv2/Stealth/WSTunnel, and a privileged C++ daemon without offering a Bash-auditable Linux setup or native Layer-3 P2P mesh. Meanwhile, excluding CIDRs directly in WireGuard's `AllowedIPs` requires computing inverted CIDR lists, and [wg-quick@.service](file:///home/compact-orb/Projects/wireguard-tools/src/systemd/wg-quick@.service)'s `Type=oneshot` `systemd` unit sweeps `suppress_prefixlength` rules ([linux.bash](file:///home/compact-orb/Projects/wireguard-tools/src/wg-quick/linux.bash#L224-L226)) without surviving Windscribe's ~3-minute idle handshake drops ([kernelmodulecommunicator.cpp](file:///home/compact-orb/Projects/Desktop-App/src/helper/linux/wireguard/kernelmodule/kernelmodulecommunicator.cpp#L241-L244)) or supporting interactive 2FA/ASCII-CAPTCHA recovery.
2.  **Restrictive NATs vs. relay latency and egress cost:** Symmetric and carrier NATs block direct UDP hole-punching, while relaying bulk P2P traffic through a free-tier US `e2-micro` VPS adds cross-continent latency and drains its 200 GB/month Standard Network Tier egress cap. Nearby Windscribe nodes supply low-latency bandwidth, and Windscribe's manual ephemeral port forwarding exposes an inbound endpoint without ISP port forwarding.
3.  **Port contention, MTU loss, and configuration drift:** Sharing one Windscribe tunnel for both P2P and web/port-forwarded services risks exit-IP contention and interrupts P2P whenever the user switches Internet locations. Nesting an IPv6 P2P overlay inside Windscribe also risks dropping below IPv6's mandatory 1280-byte MTU floor on constrained WAN links, and manual ephemeral port changes need fast push propagation without polling overhead or CDN WebSocket connection-hour billing.

## Goals

*   **Minimal, style-compliant Linux codebase:** Keep all client code in Bash strict-mode scripts unless a verified async/binary bottleneck requires an isolated helper; build `control-server/` in C++17. Define client formatting rules once in the implementation specification (`#!/usr/bin/env bash`, `set -euo pipefail`, `IFS=$'\n\t'`, 4-space indentation, `<= 80`-char lines with explicit filter exemptions, and sorted GNU `--long` flags where supported).
*   **Least-privilege `systemd` sandboxing:** Harden both Linux host units and `gcm-control.service` to minimize exposure scores under `systemd-analyze security`, keeping `gcm-control.service` isolated behind `PrivateNetwork=yes` and `RestrictAddressFamilies=AF_UNIX`.
*   **Direct Windscribe WireGuard lifecycle:** Authenticate via `api.windscribe.com` (`AuthToken/login`, `Session`, `Inventory/locations`, `Inventory/servers`, `PortMap?version=6`, `WgConfigs/init`), derive tunnel IPs from `HashedCIDR`/`HashedCIDRv6`, persist `0600` keys/tokens without leaking secrets in argv, and refresh keys/endpoints via a `systemd` reconciler past Windscribe's ~3-minute idle cutoff.
*   **R.O.B.E.R.T. DNS and `systemd-resolved` overrides:** Set `ws-inet` DNS to the address returned by `WgConfigs/init` (or `DNS_CUSTOM_IPS`) via `resolvectl` (`~.`), and block outbound TCP/UDP `:53` and DoT `:853` leaks outside `ws-inet`.
*   **Exclude-CIDR split tunneling and kill switch:** Keep `AllowedIPs = 0.0.0.0/0, ::/0` (when dual-stack) on `ws-inet` while excluding user CIDRs and LAN ranges via ordered `ip rule` policy routing paired with an isolated `nftables` `inet gcm` kill switch that handles DHCP roaming and API recovery without breaking host firewall tables.
*   **Configurable dual tunnels and IPv4-only P2P overlay:** Allow per-host toggling of `ws-p2p` alongside `ws-inet` so hosts needing a dedicated exit IP isolate P2P transport inside `ns_p2p` while spoke-only hosts conserve Windscribe WireGuard key slots. Run `wg-p2p` as IPv4-only inside `198.19.240.0/24` (configurable inside `198.18.0.0/15`) with outer/inner dynamic MTU sizing and CLI updates for external vs. internal forwarded ports.
*   **Push-based Bunny CDN control plane:** Serve enrollment, `198.18.x.y` IPAM, and peer state from `control-server/` over HTTP SSE (`GET /v1/events`) + `POST`, enforcing shared `X-Edge-Secret` header validation at Bunny CDN and `control-server/` plus per-device bearer tokens bound to `wg-p2p` public keys, while keeping device revocation strictly server-local (`gcm-control --revoke`).
*   **Verifiable diagnostics and testability:** Provide redacted `status --json` and `doctor` telemetry plus `shellcheck`, `shfmt`, `<= 80`-char lint, `HashedCIDR` unit parity tests, `ASan`/`UBSan` C++ tests, and `ip netns` end-to-end tests.

## Non-Goals

*   Android client support in v1 (deferred to v2; control-plane JSON includes `schema_version` and stays OS-agnostic).
*   Graphical user interface (GUI).
*   Modifying R.O.B.E.R.T. filter lists (`Robert/filters` API; R.O.B.E.R.T. is used only as a DNS resolver).
*   Windscribe paid Static IPs add-on or non-WireGuard protocols (OpenVPN, IKEv2, Stealth, WSTunnel).
*   AmneziaWG or protocol obfuscation (deferred post-v1).
*   Automated scraping or reverse engineering of Windscribe's ephemeral port-forwarding web UI.
*   Generating NGINX config, TLS certificates, or external firewall rules inside this repository (`control-server/` strictly exposes `AF_UNIX` and checks `X-Edge-Secret`).
*   Bunny CDN WebSockets, GPG/PGP keyrings, offline manifest signing, or in-mesh hub-forwarding (`P2P_TOPOLOGY=hub`) in v1.

## Open Questions & Empirical Status

**Verified Live on GCE `e2-micro` (`gcm-epf-probe`, `api.windscribe.com`):**

1.  **Dual `WgConfigs/init` slots (`device_id` scoping):** Calling `WgConfigs/init` with two distinct `device_id`s succeeded simultaneously (`errorCode: null`, `PresharedKey` present, `HashedCIDR: ["100.64.0.0/10"]`, dynamic `DNS: "10.255.255.3"`).
2.  **Concurrent WireGuard tunnels without `WgConfigs/connect`:** Two WireGuard tunnels (`US Ashburn` `152.233.50.137` and `US Atlanta` `154.47.28.137`, `PortMap` `use=ip3` `port=443`) operated concurrently without `WgConfigs/connect` and remained active after `190s` idle under `PersistentKeepalive = 25`.
3.  **Concurrent Windscribe Ephemeral Port Forwarding (port `11135`, matching external=internal):** All 8 `TCP` and `UDP` probes passed (`wan_to_tunnelA`, `tunnelB_to_tunnelA`, `wan_to_tunnelB`, `tunnelA_to_tunnelB`) concurrently while the user's host laptop remained connected to Windscribe.

**Remaining Pre-Deployment Verification:**

*   **Question 1 (Bunny CDN + NGINX SSE framing):** Confirm live Bunny CDN + external NGINX pass `GET /v1/events` for `>= 5` minutes without response compression or buffering (`Content-Encoding: identity`, `Cache-Control: no-store, no-cache`, `X-Accel-Buffering: no`), or enable `--sse-max-age-sec` (e.g., `55s`) with immediate `Last-Event-ID` reconnect if Bunny enforces a stream idle cutoff.

## Critical User Journeys (CUJs)

### CUJ 1: First-Time Windscribe Login & P2P Device Enrollment

*   **Given:** A Linux host with `systemd`, `systemd-resolved`, `wireguard`, and `nftables` installed, and `control-server/` reachable behind Bunny CDN and external NGINX.
*   **When:** The user runs `sudo gcm login` (entering Windscribe password, 2FA, and ASCII CAPTCHA on `/dev/tty`), brings up `ws-inet` with `sudo gcm connect` (`ws-inet` must be up because the bootstrap firewall blocks Bunny CDN), and runs `sudo gcm p2p register` with the CDN URL, `X-Edge-Secret`, and bootstrap secret.
*   **Then:** The client persists `session_auth_hash` and local `ws-inet` (plus optional `ws-p2p`) keypairs in `0600` state files, generates `wg-p2p.key` (`0600`), registers its `wg-p2p` public key over `ws-inet`, stores its per-device bearer token and assigned `198.19.240.x/32` IP without exposing secrets in argv or logs, and starts `gcm-sync.service`.

### CUJ 2: Systemd Bring-Up, Exclude-CIDR Split Tunneling, & Roaming Recovery

*   **Given:** An enrolled Linux host on Wi-Fi behind NAT with user `excludes.cidr` entries and Windscribe or custom DNS configured.
*   **When:** `gcm-tunnel.service` starts on boot and the host later switches between Wi-Fi and USB/LTE tethering or idles past 3 minutes.
*   **Then:** The reconciler establishes `ws-inet`, installs ordered `ip rule` preferences (`10.255.255.0/24` to `ws-inet`, `P2P_SUBNET` to `wg-p2p` + `blackhole`, `suppress_prefixlength 0` to `main`, `excludes.cidr` to `main` + `blackhole`), enforces the `inet gcm` kill switch and `resolvectl` DNS config, preserves excluded routes across DHCP interface changes without DNS/WAN leaks, and transiently suspends `pref 50`/`600` + `resolvectl` around `MARK_API` / `@api_ips` during `WgConfigs/init` recovery if any Windscribe peer handshake exceeds `180s`.

### CUJ 3: Dual-Tunnel P2P Activation & Manual Ephemeral Port Update

*   **Given:** Two enrolled hosts (Host A with `ws-p2p` enabled to hold an isolated exit IP; Host B running `wg-p2p` over `ws-inet` or `ws-p2p`), and an ephemeral port forward created in Windscribe's web portal.
*   **When:** The user updates Host A via `sudo gcm p2p set-endpoint --ip <external_ip> --port <external_port> --listen-port <internal_port>`.
*   **Then:** Host A sets `wg-p2p` `ListenPort` to `<internal_port>`, `POST`s `(external_ip, external_port)` to `/v1/endpoint` over `ws-inet`, and triggers an SSE `snapshot` event on `GET /v1/events`. Host B receives the snapshot within a `<5s` target once unbuffered SSE is verified, applies `wg setconf` / `wg syncconf` on `wg-p2p`, and routes `198.19.240.0/24` packets directly to Host A's Windscribe exit with MTU derived from the active outer tunnel.

### CUJ 4: Edge-Secret Rotation & Host Lockout

*   **Given:** A deployed fleet connected to `control-server/`.
*   **When:** The operator rotates `X-Edge-Secret` on Bunny CDN and `control-server/` (`SIGHUP`), leaving one stale host unupdated.
*   **Then:** The stale host fails edge/server checks (`403`) and backs off while keeping local `ws-inet` and cached `wg-p2p` peers operational until its local `edge.secret` is updated.

### CUJ 5: Outage Diagnostics & Triage

*   **Given:** A host experiencing `ws-inet`, DNS, or `wg-p2p` connectivity failure.
*   **When:** The operator runs `gcm status --json` or `gcm doctor`.
*   **Then:** Diagnostics report redacted `wg` peer handshake ages, root/`ns_p2p` MTUs, `ip rule` tables, `nftables` counters (`bootstrap_api` confirmed absent), `resolvectl` + `/etc/resolv.conf` stub state, and the last `control-server/` SSE `revision`, status, and `X-Request-Id`.

## Technical Plan (Architecture)

### 1. System Topology & Trust Boundaries

The system separates into two loosely coupled planes connected over encrypted WireGuard (`ws-inet`) and Bunny CDN:

1.  **Linux Host Plane:** Kernel WireGuard (`ws-inet`, optional `ws-p2p`, and `wg-p2p`), ordered `ip rule`s + `ns_p2p` netns isolation, `nftables` `inet gcm`, `systemd-resolved`, a strict-mode Bash CLI, and privilege-separated `systemd` services.
2.  **Control Server Plane (`e2-micro`):** A single-threaded C++17 `Boost.ASIO` + `Boost.Beast` + `SQLite` WAL HTTP daemon (`gcm-control.service`) listening only on an `AF_UNIX` stream socket behind externally managed NGINX and Bunny CDN.

```mermaid
flowchart LR
    subgraph Host["Linux Host"]
        CLI["gcm CLI (Setup / Status / Doctor)"]
        Secrets["/etc/gcm 0600 Secrets"]
        Sync["gcm-sync.service (DynamicUser, SSE Client)"]
        PathTrig["gcm-reconcile.path (peers.json)"]
        Watchdog["gcm-reconcile-watchdog.timer (45s)"]
        Tunnel["gcm-tunnel + gcm-reconcile (CAP_NET_ADMIN)"]
        RootNet["Root netns: ws-inet + wg-p2p L3 + ws-p2p UDP Socket + main WAN"]
        P2PNet["ns_p2p netns: wg-p2p UDP Socket -> ws-p2p L3"]

        Secrets -->|"systemd LoadCredential"| Sync
        Sync -->|"Atomic peers.json"| PathTrig
        PathTrig -->|"Wakes Reconcile"| Tunnel
        Watchdog -->|"Periodic Reconcile"| Tunnel
        Tunnel -->|"Configures wg, ip rule, nft, resolvectl"| RootNet
        Tunnel -->|"ws-p2p netdev in ns_p2p"| P2PNet
    end

    subgraph ExternalEdge["External CDN & Proxy"]
        Bunny["Bunny CDN (Checks X-Edge-Secret)"]
        Nginx["External NGINX (Bunny IP Allowlist, Unbuffered Unix Proxy)"]
    end

    subgraph Origin["GCP e2-micro Control Plane"]
        Ctl["gcm-control.service (User=gcm-control, AF_UNIX Only)"]
        DB["SQLite WAL (devices, tokens, revision)"]
        Ctl <--> DB
    end

    Sync <-->|"HTTPS GET /v1/events (SSE) via ws-inet"| Bunny
    CLI -->|"POST /v1/register or /v1/endpoint via ws-inet"| Bunny
    Bunny --> Nginx
    Nginx -->|"AF_UNIX /run/gcm-control/control.sock"| Ctl
    RootNet <-->|"UDP WireGuard"| WS["Windscribe Edge Servers"]
    P2PNet <-->|"UDP ws-p2p (fwmark M_p2p -> Root WAN)"| WS
```

#### Trust Boundaries

*   **Host privilege split:** Kernel networking (`CAP_NET_ADMIN`, plus `CAP_SYS_ADMIN` via drop-in when `WS_P2P_ENABLED=1`) runs solely inside `gcm-tunnel.service` and `gcm-reconcile.service`. Untrusted SSE JSON from Bunny CDN is parsed only in `gcm-sync.service` (`DynamicUser=yes`, zero capabilities, `MemoryDenyWriteExecute=yes`, no private keys), which writes schema-validated `/var/lib/gcm-sync/peers.json` + `/run/gcm-sync/peers.json`. `gcm-reconcile.service` re-validates every key, CIDR, and endpoint before modifying `wg-p2p`.
*   **Credential isolation:** `gcm-sync` accesses `X-Edge-Secret`, `p2p.token`, `config.env`, `p2p.env`, and `wg_p2p.pub` only via `systemd` `LoadCredential=` (`$CREDENTIALS_DIRECTORY`), while `/etc/gcm/*` secrets stay `0600 root:root`. Secrets pass to `curl` and `wg` solely through `/dev/fd` process substitutions, never argv or logs.
*   **Origin CDN trust & revocation:** Bunny CDN and `control-server/` both enforce `X-Edge-Secret` (`CRYPTO_memcmp` on origin) before request parsing, isolating unupdated hosts after secret rotation (`403`). Device revocation runs locally on `e2-micro` (`gcm-control --revoke <device_id>`), so compromised host `bootstrap_secret` credentials cannot revoke other peers.
*   **Device impersonation boundary:** After registration, `POST /v1/endpoint` and `GET /v1/events` authenticate via a per-device bearer token bound in SQLite to `(device_id, wg_p2p_pubkey)` with `revoked = 0`, rejecting mismatched `device_id` values (`403`).

### 2. Dual-Tunnel Networking, Policy Routing, & Kill Switch

#### Network Namespace Isolation (Configurable `ws-p2p`)

When `ws-p2p` is disabled, a single `ws-inet` interface carries Internet and `wg-p2p` UDP packets via root `netns` default egress (`ws-inet`). When `WS_P2P_ENABLED=1`, kernel netdev namespace migration isolates `ws-p2p` without `veth` NAT bridges:

1.  **Create namespace:** `gcm-tunnel` creates `/run/netns/ns_p2p` (`ip netns add ns_p2p`) and brings `lo` up using `ip -n ns_p2p` and `nsenter --net=/run/netns/ns_p2p` (never `ip netns exec`, which fails under `RestrictNamespaces=net`).
2.  **Bind `ws-p2p` socket in root WAN:** `ip link add ws-p2p type wireguard` and `wg set ws-p2p fwmark <MARK_P2P>` execute in the root `netns` so outer WireGuard UDP packets exit via root `main` (`pref 500`).
3.  **Move `ws-p2p` L3 netdev into `ns_p2p`:** `ip link set ws-p2p netns ns_p2p`, assign its `HashedCIDR` IPv4 address (no IPv6/DNS changes), and add `0.0.0.0/0 dev ws-p2p` inside `ns_p2p`.
4.  **Bind `wg-p2p` socket inside `ns_p2p`:** `ip -n ns_p2p link add wg-p2p type wireguard` ensures `wg-p2p` outer UDP traffic can egress only through `ws-p2p`, failing closed if `ws-p2p` drops.
5.  **Return `wg-p2p` L3 netdev to root:** `ip -n ns_p2p link set wg-p2p netns 1`, assign `<P2P_ASSIGNED_IP>/32`, set `ListenPort` and `wg-p2p` peers (`PersistentKeepalive = 25` on active endpoints), and route `<P2P_SUBNET>` over `wg-p2p` in `TABLE_P2P`.

To isolate Internet browsing location switches from active P2P transfers, `gcm reconcile --inet-only` (and `gcm switch --location <loc>`) updates `ws-inet` peer/IP/`resolvectl` in place under `reconcile.lock` without tearing down `ns_p2p`, `ws-p2p`, or `wg-p2p`.

#### Ordered Policy Routing (`ip rule` in Root Namespace)

`gcm-tunnel` and `gcm-reconcile` never call `wg-quick` and never sweep unrelated `suppress_prefixlength` rules; they add/remove only deterministic preference bands owned by `gcm`:

1.  **Tunneled R.O.B.E.R.T. DNS (`pref 50`):** `to 10.255.255.0/24 lookup <TABLE_INET>` — ordered above `10.0.0.0/8` excludes so Windscribe DNS remains inside `ws-inet`.
2.  **Inner P2P Subnet (`pref 100`, `101`):** `to <P2P_SUBNET> lookup <TABLE_P2P>` followed by `to <P2P_SUBNET> blackhole` so P2P packets never spill to `ws-inet` or WAN.
3.  **Connected Interface Routes (`pref 200`):** `suppress_prefixlength 0 lookup main` (IPv4 and IPv6 when dual-stack) for on-link LAN subnets.
4.  **User Exclude-CIDRs (`pref 300`, `301`):** Every `excludes.cidr` entry installs `to <cidr> lookup main` at `pref 300` and `to <cidr> blackhole` at `pref 301` (supporting arbitrary exclude counts without `300..499` collisions). Pointing to `main` lets DHCP roaming update gateways automatically.
5.  **Outer WireGuard & API Recovery (`pref 500`, `501`):** `fwmark <MARK_P2P>` (`0x51802`) and `fwmark <MARK_INET>` (`0x51801`) -> `lookup main`, disjoint under mask `0xfff00 == 0x51800` (with `MARK_API=0x51804` reserved for API bypass).
6.  **VPN Catch-All (`pref 600`):** `not fwmark <MARK_INET> lookup <TABLE_INET>`, where `<TABLE_INET>` always contains `blackhole default` as a failsafe fallback behind the default `dev ws-inet` route.

Before configuring `wg-p2p`, `gcm-reconcile` checks whether `P2P_SUBNET` (default `198.19.240.0/24`, keeping `.1` unused so `.2..254` avoids `.1` gateway confusion) overlaps any `HashedCIDR` or active `main` route; on collision, it tears down only `wg-p2p` (`ip rule pref 100/101` keeps `P2P_SUBNET` blackholed) while leaving `ws-inet` active. NetworkManager is configured via `/etc/NetworkManager/conf.d/90-glowing-computing-machine.conf` (`unmanaged-devices+=interface-name:ws-inet;interface-name:ws-p2p;interface-name:wg-p2p`, reloaded via `nmcli general reload` when active), and `/etc/sysctl.d/90-gcm.conf` sets `net.ipv4.conf.all.src_valid_mark=1`.

#### `nftables` Kill Switch, API Recovery Bypass, & Outer/Inner MTU

All firewall rules live in `inet gcm`, applied via atomic `add table` / `add chain` / `flush chain` batches (`nft -f`) with `counter` on every verdict rule:

*   **Chains & `ct mark` restoration:**
    *   `input` and `output` (`type filter hook ... priority 0; policy drop;`).
    *   `forward` (default `accept` or non-interfering hook policy with explicit `iifname`/`oifname` `ws-inet`/`ws-p2p`/`wg-p2p` `drop` rules so local container/VM bridges are unaffected).
    *   `wg_raw_pre` (`prerouting -300`): anti-spoof drop for `HashedCIDR*` and `P2P_SUBNET` arriving on non-tunnel interfaces.
    *   `wg_mangle_post` / `wg_mangle_pre` (`postrouting -150` / `prerouting -150`): match `meta l4proto udp meta mark & 0xfff00 == 0x51800` and copy `ct mark set meta mark` / `meta mark set ct mark` so `rp_filter=1` accepts returning WireGuard UDP packets.
*   **Allowed & dropped steady-state traffic:**
    *   Accept `lo` (ordered before `:53/:853` drop so local `127.0.0.53` stub queries succeed), `ct state established,related`, `DHCPv4`/`DHCPv6`, `fe80::/10` + `ff02::/16` NDP/MLD, `ws-inet`, `wg-p2p`, `@excludes_v4`, `@excludes_v6`, outer WG UDP matching `0xfff00 == 0x51800`, and `@dns_custom` if `DNS_CUSTOM_IPS` sits on `lo` or excluded LANs.
    *   Drop outbound TCP/UDP `:53` and `:853` on all non-`ws-inet` interfaces (outside `lo` / `@dns_custom`).
    *   Drop `ip daddr <P2P_SUBNET> oifname != "wg-p2p"` and drop host non-excluded IPv6 when `srv.ipv6 == 0`.
*   **Unified `CONNECTING` / `RECOVERING` API flow:** During initial `--init` or `>= 180s` stale recovery under `reconcile.lock`, `gcm` resolves `api.windscribe.com` IPv4 endpoints prior to locking `pref 600` (using cached `api_ips` from `/var/lib/gcm/tunnels.json` or host DHCP resolvers before pinning `resolvectl ~.`), populates `@api_ips` (`:443` outbound allow), temporarily removes `pref 50`/`600` + reverts `ws-inet` DNS (or marks `curl` sockets with `MARK_API=0x51804`) only for `WgConfigs/init` and up to `HANDSHAKE_WAIT_SEC=15` waiting for `ws-inet`'s first handshake, then restores `pref 50`/`600` + `resolvectl` and flushes `@api_ips` unconditionally (including via `EXIT` trap).
*   **Dynamic MTU sizing:** `gcm-reconcile` queries `wan_mtu` via `ip route get <endpoint>`, sets outer tunnel MTU to `max(1280, wan_mtu - 80)`, and sets `wg-p2p` MTU to `max(1280, outer_wg_mtu - 80)` (querying `ip -n ns_p2p link show ws-p2p` when `ws-p2p` is enabled). No `wg-p2p` TCP MSS clamping rule is installed in v1.

#### DNS Management (`systemd-resolved`)

On `ws-inet` bring-up, `gcm-reconcile` runs `resolvectl dns ws-inet <dns_ip>` (using `.data.config.DNS` from `WgConfigs/init` by default, or `DNS_CUSTOM_IPS` under `DNS_MODE=custom`), `resolvectl domain ws-inet ~.`, `resolvectl dnssec ws-inet no`, and `resolvectl dnsovertls ws-inet no` (custom `DNS_DNSSEC`/`DNS_DOT` apply only when `DNS_MODE=custom`). `ExecStop` executes `resolvectl revert ws-inet`. `ws-p2p` and `wg-p2p` leave `resolvectl` untouched.

### 3. Windscribe API & Local Key Derivation Contract

API calls match the HTTP and cryptography behavior verified in [wsnet](file:///home/compact-orb/Projects/wsnet/src/api/serverapi/serverapi_utils.cpp#L5-L49), [Desktop-App](file:///home/compact-orb/Projects/Desktop-App/src/client/engine/engine/wireguardconfig/getwireguardconfig.cpp#L290-L354), and live sandbox checks:

*   **Headers & transport:** `User-Agent: Windscribe/2.26.4 (linux_deb_x64_cli)`, `platform` + `app_version` form/query parameters, standard `application/x-www-form-urlencoded` `POST` encoding (`curl` default — never `text/html`), and `Authorization: Bearer 0` on unauthenticated calls (`AuthToken/login`, `POST /Session`, `GET /MyIp`) switching to `Authorization: Bearer <session_auth_hash>` after login. `/MyIp` reads `.data.user_ip` ([myip.cpp#L14](file:///home/compact-orb/Projects/Desktop-App/src/client/client-common/api_responses/myip.cpp#L14)), treating `.data.our_ip` strictly as a flag.
*   **Authentication flow:** `POST /AuthToken/login` (`username`, `captcha_type=ascii`) -> returns `data.token` and optional Base64 `data.captcha.ascii_art` (Base64-decoded before ANSI CSI stripping). Client signs `secure_token_sig = sha256(secure_token + signatureToken)` unconditionally on `POST /Session` (`session_type_id=3`, handling error `1340`/`1341` interactive `2fa_code`) and writes `0600` `auth.env`. `gcm logout` issues `DELETE /Session` before wiping local credentials.
*   **Inventory selection & error handling:** `GET /Inventory/locations`, `GET /Inventory/servers`, and `GET /PortMap?version=6` are streamed into `jq` via files/stdin (never `--argjson` shell args, avoiding Linux `E2BIG`). Filters require `dc.status == 1`, `(.fd // 0) == 0`, `dc.premium` tier eligibility, `dc.p2p != 0` when choosing `ws-p2p`, non-empty `dc.wg_pubkey`, non-empty `srv[$use]` (nullable `ip3`), and `PortMap` `heading == "WireGuard"` string `ports[]`. When `srv.ipv6 == 0`, `HashedCIDRv6` and `::/0` `AllowedIPs` are stripped. Retryable `1310`, `1313` (fatal in non-interactive `gcm-reconcile`, prompt/explicit `--force-init` interactively), and `502`/`701`–`708` errors abort non-interactively or prompt for re-authentication.
*   **Key registration & IP derivation:** `WgConfigs/init` (`wg_pubkey`, `device_id`, optional `force_init=1`) supplies `PresharedKey`, `.data.config.DNS`, and `HashedCIDR` / `HashedCIDRv6`. Tunnel IPs derive from the raw 32-byte base64-decoded public key via SHA-256: big-endian first 32 bits for IPv4 `HashedCIDR[0]` (`/32`), and MSB-first bit-copying into `[prefix..127]` from `digest[0..15]` for IPv6 `HashedCIDRv6[0]` (`/128`). Peers run `PersistentKeepalive = 25`; handshakes `>= 180s` trigger `WgConfigs/init` refresh without `WgConfigs/connect`.

### 4. Control Server (`control-server/`) & Push Sync Protocol

#### `e2-micro` Daemon Architecture

`control-server/` is a single-threaded C++17 event-loop binary (`Boost.ASIO`, `Boost.Beast`, `SQLite` WAL with `synchronous=NORMAL`, `nlohmann/json`, OpenSSL `EVP_Digest`/`RAND_bytes`/`CRYPTO_memcmp`) compiled inside a pinned `Debian 12` build container matching `e2-micro` glibc/ABI (`make test` includes `-fsanitize=address,undefined`). It binds solely `/run/gcm-control/control.sock` (`0660`, `User=gcm-control`, `Group=www-data`) behind externally managed NGINX and Bunny CDN. Secrets reload live on `SIGHUP`, and a per-connection / token-bucket limiter bounds CPU/RAM usage.

#### HTTP + SSE Wire Protocol (`schema_version: 1`)

Every HTTP request validates `X-Edge-Secret` via `CRYPTO_memcmp` before JSON parsing or DB queries (`403` on mismatch), rejects bodies `> 64 KiB` (`413`), sanitizes `X-Request-Id` (`[A-Za-z0-9._-]`), returns JSON `{ "schema_version": 1, ... }`, and emits `{ "schema_version": 1, "error": "<code>", "message": "..." }` on failure.

| Method & Path | Auth Required | Purpose & Semantics |
| :--- | :--- | :--- |
| `POST /v1/register` | `X-Edge-Secret` + `Bearer <bootstrap_secret>` | Validates `device_id` and 32-byte base64 `wg_p2p_pubkey`; allocates sticky `.2..254` IP (`--subnet`, default `198.19.240.0/24`); rotates `bearer_token` while preserving IP if matching unrevoked `(device_id, wg_p2p_pubkey)` re-registers; returns `409` on pubkey conflict or pool exhaustion and `403` on revoked/bad secrets; bumps `revision`. |
| `POST /v1/endpoint` | `X-Edge-Secret` + `Bearer <device_token>` | Verifies `revoked = 0` token row and checks optional `"device_id"` if supplied (`403` on mismatch); enforces paired non-null unicast IPv4 + `1..65535` port (`400`/`422`); bumps `revision` atomically; pushes `snapshot` SSE event. |
| `GET /v1/events` | `X-Edge-Secret` + `Bearer <device_token>` | Streams `text/event-stream` (`Cache-Control: no-store, no-cache`, `Content-Encoding: identity`, `X-Accel-Buffering: no`). Rejects non-integer `Last-Event-ID` (`400`); pushes a full `snapshot` whenever `Last-Event-ID != revision` or DB mutates (never partial deltas); sends `20s` `: ping\n\n`; optionally recycles after `--sse-max-age-sec`; closes slow subscribers past `256 KiB` queued bytes directly. |

Revocation runs locally on `e2-micro` via `gcm-control --revoke <device_id>` (setting `revoked = 1`, clearing endpoints, bumping `revision`, dropping active SSE streams for that device). Deleting a row from SQLite reclaims its IP.

#### SQLite State Model

Two tables (`meta` storing `schema_version = '1'` and monotonic `revision`; `devices` storing `device_id`, `wg_p2p_pubkey`, `assigned_ip`, `endpoint_ip`, `endpoint_port`, `token_hash`, `revoked`, `updated_at`) guarantee idempotent crash recovery across `e2-micro` restarts.

### 5. `systemd` Service Split & Sandboxing Profile

| Unit | Privileges & Sandbox Directives | Role & Activation |
| :--- | :--- | :--- |
| `gcm-sync.service` | `DynamicUser=yes`, `BindsTo=gcm-tunnel.service`, `After=gcm-tunnel.service`, `CapabilityBoundingSet=`, `RestrictNamespaces=yes`, `PrivateDevices=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallArchitectures=native`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `RuntimeDirectory=gcm-sync`, `RuntimeDirectoryMode=0750`, `StateDirectory=gcm-sync`, `LoadCredential=edge_secret p2p_token config_env p2p_env wg_p2p_pub` | `Type=simple` SSE client (`ConditionPathExists=/etc/gcm/p2p.token`). Runs `curl --no-buffer --speed-limit 1 --speed-time 45` over `ws-inet`, validates peer snapshots (rejecting delimiter smuggling and revision rollbacks), seeds `/run/gcm-sync/peers.json` from `/var/lib/gcm-sync/peers.json` on startup, and persists atomic updates. |
| `gcm-reconcile.path` | `BindsTo=gcm-tunnel.service`, `PartOf=gcm-tunnel.service`, `PathChanged=/run/gcm-sync/peers.json` | Wakes `gcm-reconcile.service` on peer updates without granting `gcm-sync` D-Bus/`systemctl` rights. |
| `gcm-reconcile-watchdog.timer` | `BindsTo=gcm-tunnel.service`, `PartOf=gcm-tunnel.service`, `OnUnitActiveSec=45s`, `AccuracySec=5s` | Invokes `gcm-reconcile.service` for 180s handshake checks and roaming MTU/route verification. |
| `gcm-tunnel.service` & `gcm-reconcile.service` | `CapabilityBoundingSet=CAP_NET_ADMIN` + `RestrictNamespaces=yes` by default (`netns.conf` drop-in when `WS_P2P_ENABLED=1` sets `CAP_SYS_ADMIN`, `RestrictNamespaces=net`, `ProtectSystem=full`, `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectKernelTunables=no`, `ProtectProc=default`), `Requisite=gcm-tunnel.service` on `gcm-reconcile`, `ProtectKernelModules=yes`, `ProtectKernelTunables=yes`, `ProtectHome=yes`, `ProtectSystem=strict`, `RuntimeDirectory=gcm netns`, `StateDirectory=gcm`, `ReadWritePaths=/etc/gcm`, `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `NoNewPrivileges=yes` | `gcm-tunnel.service` (`RemainAfterExit=yes`) initializes tunnels and handles `ExecStop` teardown (`sysctl` comes from `/etc/sysctl.d/90-gcm.conf`; `ip link add type wireguard` autoloads kernel WireGuard). `gcm-reconcile.service` (`Type=oneshot`, serialized via `reconcile.lock`) updates peers, MTU/routes, and stale handshakes. |
| `gcm-control.service` (`e2-micro`) | `User=gcm-control`, `Group=www-data`, `PrivateNetwork=yes`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_UNIX`, `MemoryDenyWriteExecute=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `StateDirectory=gcm-control`, `StateDirectoryMode=0700`, `RuntimeDirectory=gcm-control`, `RuntimeDirectoryMode=0750`, `LoadCredential=edge_secret bootstrap_secret` | Runs `control-server/` without network/root privileges while granting external NGINX `0660` socket access. |

Target `systemd-analyze security` scores: `<= 2.0 SAFE` for `gcm-sync.service` and `gcm-control.service`; `<= 6.5 MEDIUM` for `gcm-tunnel.service` and `gcm-reconcile.service`.

### 6. Observability, Status, & Failure Handling

*   **Zero-secret diagnostics:** `gcm status --json` and `gcm doctor` redact all tokens, hashes, secrets, and private/preshared keys, reporting handshake ages, root/`ns_p2p` MTUs, `ip rule` preferences, `nftables` counters, `bootstrap_api` / `@api_ips` emptiness, `resolvectl` + `/etc/resolv.conf` stub state, and `gcm-sync` last SSE `revision`/`X-Request-Id`.
*   **Tab-safe parsing & fail-closed lifecycle:** `wg show ... latest-handshakes` parsing localizes `IFS=$'\t'` and treats timestamp `0` (`never handshaked yet`) distinctly from stale epochs. Every mutating script and recovery trap registers `EXIT`/`INT`/`TERM` handlers under `set -euo pipefail` to remove temporary `/dev/shm` artifacts and close `@api_ips` / transient rule bypasses even on failure.

## Alternatives Considered

### Alternative 1: Root-Namespace Multi-`fwmark` Isolation for `ws-p2p`

*   **Pros:** Keeps `gcm-tunnel` and `gcm-reconcile` in the root netns, letting `RestrictNamespaces=yes` stay enabled without `CAP_SYS_ADMIN`.
*   **Cons:** Requires intricate `wg-p2p` + `ws-p2p` cross-interface `fwmark`/`ct mark` rules so `wg-p2p` UDP traffic never slips onto `ws-inet` or physical WAN during transient route reloads.
*   **Reason for Selection:** Isolating `ws-p2p` and `wg-p2p` outer sockets inside `ns_p2p` makes non-`ws-p2p` egress structurally unreachable by kernel namespace boundary rather than relying solely on policy rule ordering.

### Alternative 2: Unified Privileged Daemon + On-Demand Oneshot Helper

*   **Pros:** Fewer `systemd` units and no `/run` handoff (`PathChanged=`).
*   **Cons:** Places CDN JSON parsing inside a privileged `CAP_NET_ADMIN` / `CAP_SYS_ADMIN` context.
*   **Reason for Rejection:** Separating unprivileged `gcm-sync.service` (`DynamicUser=yes`, `LoadCredential=`) isolates upstream HTTP/JSON parsing from kernel network privileges.

### Alternative 3: Go `net/http` / Python Server or `304` Watchdog Polling Instead of C++17 + SSE

*   **Pros:** Go `net/http` or Python stdlib eliminates manual Beast boilerplate and ABI build matching; conditional `GET /v1/peers` (`If-None-Match` -> `304`) on the 45s timer eliminates long-lived SSE sockets and CDN buffering edge cases.
*   **Cons:** Go adds runtime/GC size on minimal hosts; Python lacks native single-binary footprint; `304` polling on a 45s timer imposes up to 45s peer update latency on ephemeral port shifts unless timers fire much more frequently.
*   **Reason for Rejection:** Keeping C++17 `Boost.ASIO` + `Boost.Beast` + `SQLite` with always-open `GET /v1/events` SSE delivers sub-5s push propagation in one small native binary, paired with a pinned `Debian 12` build container and `ASan`/`UBSan` test suite.

### Alternative 4: Custom Raw POSIX `epoll` Server + Flat-File Store on `e2-micro`

*   **Pros:** Zero external C++ library dependencies (`Boost`, `SQLite`).
*   **Cons:** Hand-rolling HTTP/1.1 framing, SSE flushing, malformed-request handling, and atomic disk persistence invites subtle parser and concurrency bugs.
*   **Reason for Rejection:** Using `Boost.Beast` and `SQLite` WAL avoids custom HTTP/storage code at minimal memory cost.

### Alternative 5: WebSockets over Bunny CDN

*   **Pros:** Bidirectional framing on one connection without separate `POST` endpoints.
*   **Cons:** Bunny CDN bills WebSockets by open connection-hours rather than standard HTTP bandwidth, inflating idle fleet charges.
*   **Reason for Rejection:** HTTP SSE (`GET /v1/events`) + `POST` uses standard HTTP transfer billing and works behind any HTTP/1.1 reverse proxy.

### Alternative 6: Offline Ed25519 / PGP Manifest Signing

*   **Pros:** Removes runtime trust in `e2-micro` and Bunny CDN for peer lists and IP allocation.
*   **Cons:** Requires workstation key-signing and manual distribution whenever a device joins or rotates keys.
*   **Reason for Rejection:** Automated enrollment authenticated via `X-Edge-Secret`, bootstrap secret, and per-device bearer tokens avoids manual re-signing in v1.

### Alternative 7: IPv6-Only Inner P2P Overlay

*   **Pros:** Eliminates small IPv4 subnet caps.
*   **Cons:** Double WireGuard over LTE/PPPoE links can push payload MTU below RFC 8200's 1280-byte IPv6 minimum floor.
*   **Reason for Rejection:** An IPv4-only `wg-p2p` overlay inside `198.18.0.0/15` works safely at lower MTUs.

### Alternative 8: `100.64.0.0/10` Inner P2P Addressing

*   **Pros:** Standard non-RFC1918 carrier NAT block.
*   **Cons:** Collides directly with Windscribe's `HashedCIDR` client range (`100.64.0.0/10`) and cellular CGNAT.
*   **Reason for Rejection:** `198.19.240.0/24` inside `198.18.0.0/15` avoids overlap with Windscribe and home LANs.

### Alternative 9: Wrapping `Desktop-App` `CLI_ONLY` or Linking `wsnet` Client-Side

*   **Pros:** Reuses Windscribe's C++ API and tunnel state machine.
*   **Cons:** Pulls Qt/Boost/vcpkg toolchains onto every Linux client and lacks `ws-p2p` + `wg-p2p` orchestration.
*   **Reason for Rejection:** Strict-mode Bash scripts calling `api.windscribe.com` via `curl`/`jq`/`openssl` keep client dependencies minimal and match repository style.

### Alternative 10: `e2-micro` P2P WireGuard Relay or STUN/ICE Hole-Punching

*   **Pros:** Avoids manual Windscribe Ephemeral PF configuration.
*   **Cons:** Relaying bulk P2P traffic through US `e2-micro` adds latency and burns the 200 GB GCP egress allowance; STUN fails behind restrictive NATs and Windscribe WAN.
*   **Reason for Rejection:** Direct peer-to-peer routing over Windscribe Ephemeral PF keeps P2P bandwidth off `e2-micro` completely.

### Alternative 11: Gateway-Tracking Static Route Daemon

*   **Pros:** Supports static next-hop policies on complex multi-homed routers.
*   **Cons:** Breaks excluded CIDRs whenever DHCP switches Wi-Fi/LTE interfaces unless an active netlink listener rewrites gateways.
*   **Reason for Rejection:** `ip rule pref 300/301` (`lookup main` + `blackhole`) delegates next-hop updates automatically to the kernel's `main` DHCP table.

## Risks & Mitigations

| Risk / Hard Limit | Blast Radius | Mitigation |
| :--- | :--- | :--- |
| **`e2-micro` VM / SQLite disk loss** | Fleet control plane stops issuing new tokens/updates until restored | Active `ws-inet` and cached `/var/lib/gcm-sync/peers.json` keep existing clients connected across control-plane outages; schedule `sqlite3 .backup` off-VM snapshots (`README.md`). |
| **Single `/24` IPAM cap (`253` peers, `.2..254`)** | `POST /v1/register` returns `409` once `.2..254` fills | Configurable `--subnet` inside `198.18.0.0/15` (down to `/16`), local row deletion reclaims allocated IPs without server downtime. |
| **Pre-firewall TLS CPU load on `e2-micro`** | Direct-IP HTTPS floods hit external NGINX before Bunny IP allowlist | Dropped ahead of origin TLS via external GCP cloud firewall / NGINX Bunny-IP rules (outside repo scope). |
| **Shared `X-Edge-Secret` compromise / stale lockout** | Rotating `X-Edge-Secret` locks out unupdated hosts (`403`) until manually updated | Intentional defense boundary (`CUJ 4`); rotate `edge.secret` locally and send `SIGHUP` to `gcm-control`, while cached tunnels stay online during transition. |
| **Headless `errorCode 1313` WG key-slot exhaustion** | `gcm-reconcile` aborts key refresh without evicting user's other devices | Persist/reuse `device_id` (`device_id_inet`, `device_id_p2p`) across restarts; require explicit interactive `--force-init` to evict slots. |
| **Windscribe Ephemeral PF port expiry / change** | Inbound P2P stalls until new external/internal port propagates | `gcm p2p set-endpoint` pushes updated port via SSE (`<5s` target), updating `ListenPort` and active peers dynamically. |
| **Bunny CDN SSE compression or idle timeout** | Delayed peer updates or dropped SSE socket every ~minute | Send `Cache-Control: no-store, no-cache`, `Content-Encoding: identity`, disable CDN Gzip/Brotli & Origin Shield on `/v1/*`, use `--speed-limit 1 --speed-time 45` reconnect + optional `--sse-max-age-sec`. |

## Non-Functional Requirements

*   **Security & Privacy:** Long-lived credentials (`session_auth_hash`, private keys, `PresharedKey`, `X-Edge-Secret`, bootstrap and device tokens) stay `0600 root:root` (`umask 077`), enter `curl`/`wg` solely over `/dev/fd` process substitutions, and enter `gcm-sync` via `LoadCredential=`. `control-server/` checks `X-Edge-Secret` with `CRYPTO_memcmp` and binds endpoints to `(device_id, wg_p2p_pubkey)`; clients reject pushed `AllowedIPs` outside `P2P_SUBNET`. NGINX enforces Bunny CDN IP allowlists after TLS unless an external cloud firewall blocks non-Bunny IPs pre-TLS.
*   **Performance & Bandwidth:** Off-box `Debian 12` container builds keep `e2-micro` free of compilers; single-threaded `Boost.ASIO` + `SQLite` WAL prevents lock contention. `20s` `: ping\n\n` SSE heartbeats (~0.5 KiB/min/client) and `Last-Event-ID` snapshot syncs target `<5s` propagation once unbuffered CDN delivery is confirmed while staying well inside `e2-micro`'s 200 GB monthly limit.
*   **Rollout & Rollback:** `gcm-tunnel.service` (`ExecStop`) removes `ws-inet`, `ws-p2p`, `wg-p2p`, `ns_p2p`, `inet gcm`, `gcm`-owned `ip rule`s (`50 100 101 200 300 301 500 501 600`), and `resolvectl` settings (`resolvectl revert ws-inet`) without rebooting. Per-host `ws-p2p` toggles require no `control-server/` schema changes.

## Additional Resources

*   Windscribe API/auth reference: [serverapi_requestsfactory.cpp](file:///home/compact-orb/Projects/wsnet/src/api/serverapi/serverapi_requestsfactory.cpp), [inventoryparser.cpp](file:///home/compact-orb/Projects/wsnet/src/apiresourcesmanager/inventoryparser.cpp), [settings.h](file:///home/compact-orb/Projects/wsnet/src/settings.h), [myip.cpp](file:///home/compact-orb/Projects/Desktop-App/src/client/client-common/api_responses/myip.cpp)
*   Windscribe WireGuard & firewall reference: [getwireguardconfig.cpp](file:///home/compact-orb/Projects/Desktop-App/src/client/engine/engine/wireguardconfig/getwireguardconfig.cpp), [wireguardadapter.cpp](file:///home/compact-orb/Projects/Desktop-App/src/helper/linux/wireguard/wireguardadapter.cpp), [nftablescontroller.h](file:///home/compact-orb/Projects/Desktop-App/src/helper/linux/nftables/nftablescontroller.h), [routes_manager.cpp](file:///home/compact-orb/Projects/Desktop-App/src/helper/linux/routes_manager/routes_manager.cpp), [90-windscribe.conf](file:///home/compact-orb/Projects/Desktop-App/src/installer/windscribe/linux/usr/lib/NetworkManager/conf.d/90-windscribe.conf)
*   Kernel WireGuard CLI reference: [wg-quick linux.bash](file:///home/compact-orb/Projects/wireguard-tools/src/wg-quick/linux.bash), [wg-quick@.service](file:///home/compact-orb/Projects/wireguard-tools/src/systemd/wg-quick@.service), [setconf.c](file:///home/compact-orb/Projects/wireguard-tools/src/setconf.c), [show.c](file:///home/compact-orb/Projects/wireguard-tools/src/show.c)
*   Author Bash style references: [build.sh](file:///home/compact-orb/Projects/fluffy-couscous/bin/build.sh), [update-windscribe.sh](file:///home/compact-orb/Projects/automatic-journey/.scripts/update-windscribe.sh), [update-bootloader.sh](file:///home/compact-orb/Projects/potential-memory/roles/bootloader/files/update-bootloader.sh)

## Future Improvements

*   **Android P2P Client (v2):** Reuse `control-server/` `schema_version: 1` endpoints from an Android client over `wg-p2p`.
*   **AmneziaWG / Obfuscation Transport:** Extend outer tunnel drivers beyond standard kernel WireGuard once obfuscation is scoped.
*   **Optional Hub Fallback / Multi-Region Relay:** Add optional `ws-p2p` hub forwarding only if future Windscribe regions restrict concurrent Ephemeral PF.

## Detailed Implementation Plan

### Implementation Phasing & Toolchain

*   **Client runtime & style:** Bash strict-mode scripts (`#!/usr/bin/env bash`, `set -euo pipefail`, `IFS=$'\n\t'`, 4-space indent, `<= 80`-char lines allowing explicit `# gcm-lint: long-line` exemptions on kernel/filter strings, alphabetically sorted GNU `--long` flags excluding `awk`/`mawk`, `flock`, `gcm`, `ip`, `jq`, `nft`, `nsenter`, `od`, `openssl`, `resolvectl`, `wg`).
*   **`control-server/` toolchain:** Off-box build inside a pinned `Debian 12` container (`g++ -std=c++17 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE`, `-pie -Wl,-z,relro,-z,now`) linking `Boost.ASIO`, `Boost.Beast`, `nlohmann/json` (`nlohmann-json3-dev`), `-lsqlite3`, `-lcrypto`, `-lpthread` (plus `-fsanitize=address,undefined -fno-sanitize-recover=all` test target). No `cmake` or on-box `e2-micro` compiler required.
*   **Kernel policy IDs & defaults:** `MARK_INET=0x51801`, `MARK_P2P=0x51802`, `MARK_API=0x51804` (disjoint under mask `0xfff00 == 0x51800`), `TABLE_INET=51801`, `TABLE_P2P=51802`, `P2P_SUBNET=198.19.240.0/24` (`.1` left unused to prevent gateway confusion; `.2..254` allocated), `ip rule` preferences `50` (`10.255.255.0/24`), `100`/`101` (`P2P_SUBNET` + `blackhole`), `200` (`suppress_prefixlength 0`), `300`/`301` (`excludes.cidr` -> `main` + `blackhole`), `500`/`501` (`fwmark` bypasses), `600` (`not fwmark MARK_INET` catch-all).

Delivery splits into four sequentially built phases:

1.  **Phase 1:** CLI skeleton, strict config/redaction helpers, Windscribe API + `HashedCIDR` math (`od -An -tx1` / MSB IPv6), linter, and API unit/mock harness.
2.  **Phase 2:** `ip -n` / `nsenter` `ns_p2p` (`ws-p2p` + `wg-p2p`), ordered `ip rule`, `nftables` `inet gcm`, `resolvectl`, diagnostics, and root/netns E2E test harness.
3.  **Phase 3:** `control-server/` C++17 `AF_UNIX` daemon (`Makefile`, SQLite WAL store, Beast HTTP+SSE handler, `ASan`/`UBSan` checks, Python stdlib integration tests).
4.  **Phase 4:** Client `gcm p2p` commands (`register`, `set-endpoint`, `sync`), `systemd` units + `systemd-analyze security` checks, installer, operator `README.md`, and live Bunny CDN SSE verification.

### Config & State File Schemas

| File (Permissions) | Exact Allowed Keys / Format | Purpose |
| :--- | :--- | :--- |
| `/etc/gcm/config.env` (`0640 root:root`) | `WS_LOCATION`, `WS_SERVER_OVERRIDE`, `WS_PROTOCOL`, `WS_PORT`, `WS_P2P_ENABLED`, `WS_P2P_LOCATION`, `DNS_MODE`, `DNS_CUSTOM_IPS`, `DNS_DNSSEC`, `DNS_DOT`, `P2P_SUBNET`, `HANDSHAKE_STALE_SEC`, `HANDSHAKE_WAIT_SEC`, `ALLOW_LAN_BYPASS`, `MARK_INET`, `MARK_P2P`, `MARK_API`, `TABLE_INET`, `TABLE_P2P` | Allowlist-parsed uppercase `KEY=VALUE` host config. |
| `/etc/gcm/excludes.cidr` (`0640 root:root`) | Line-based IPv4/IPv6 CIDRs (`#` comments permitted; not `KEY=VALUE`) | Split-tunnel `pref 300`/`301` bypass list. |
| `/etc/gcm/auth.env` (`0600 root:root`) | `SESSION_AUTH_HASH`, `DEVICE_ID_INET`, `DEVICE_ID_P2P`, `WS_IS_PREMIUM` | Persisted Windscribe session and key slot IDs. |
| `/etc/gcm/p2p.env` (`0640 root:root`) | `CDN_URL`, `P2P_DEVICE_ID`, `P2P_ASSIGNED_IP`, `P2P_LISTEN_PORT`, `P2P_ENDPOINT_IP`, `P2P_ENDPOINT_PORT` | Persisted P2P overlay parameters. |
| `/etc/gcm/*.key` / `*.secret` / `p2p.token` (`0600 root:root`) | Raw base64 keys, secrets, `wg_p2p.pub`, `wg_inet.psk`, `wg_p2p.psk` | Sensitive credentials read via `/dev/fd` or `LoadCredential=`. |
| `/var/lib/gcm/tunnels.json` (`0600 root:root`) | `{ "schema_version": 1, "api_ips": [...], "ws_inet": { "endpoint_ip": ..., "port": ..., "wg_pubkey": ..., "ipv4": ..., "ipv6": ..., "dns": ..., "srv_ipv6": 0\|1 }, "ws_p2p": { ... }\|null }` | Persisted tunnel parameters, cached `api_ips` for recovery, and diagnostics metadata. |
| `/var/lib/gcm-sync/peers.json` & `/run/gcm-sync/peers.json` | `{ "schema_version": 1, "revision": <int>, "peers": [...] }` | Schema-validated P2P peer list persisted across reboots and staged for `PathChanged=`. |
| `/run/gcm-sync/state.json` & `/var/lib/gcm-sync/last_event_id` | `{ "schema_version": 1, "revision": <int>, "status": "ok\|auth_error\|backoff", "http_code": <int>, "request_id": "..." }` & integer file | `gcm status --json` SSE telemetry and `Last-Event-ID` cursor. |

### CLI Command Surface (`bin/gcm`)

Global flags (alphabetical GNU long options): `--config-dir <dir>` (default `/etc/gcm`), `--dry-run`, `--help`, `--state-dir <dir>` (default `/var/lib/gcm`), `--verbose`. All state- or system-mutating subcommands (`login`, `logout`, `connect`, `disconnect`, `reconcile`, `p2p register`, `p2p set-endpoint`) enforce `EUID == 0`.

| Subcommand & Flags | Purpose & Behavior |
| :--- | :--- |
| `gcm login [--force-init] [--username <user>]` | Interactive two-stage `AuthToken/login` + `Session` reading password, 2FA, and Base64-decoded ASCII CAPTCHA from `/dev/tty`; writes `auth.env` (`0600`). `--force-init` allows interactive `WgConfigs/init` slot overwrite on `1313`. |
| `gcm logout [--purge-keys]` | Calls `DELETE /Session` over Windscribe API, deletes `/etc/gcm/auth.env` (`--purge-keys` also deletes local WireGuard key files). |
| `gcm connect [--foreground]` | Starts `gcm-tunnel.service` (+ `gcm-sync.service` if `p2p.token` exists) without self-deadlocking on `reconcile.lock`, or runs foreground until `INT`/`TERM`. |
| `gcm disconnect [--system]` | Stops `gcm-tunnel.service` (`--system` executes deterministic `ExecStop` teardown of interfaces, `ns_p2p`, `ip rule`, `nftables`, and `resolvectl`). |
| `gcm reconcile [--delta \| --inet-only \| --init]` | Single-writer kernel reconciler holding `/run/gcm/reconcile.lock`. `--init` brings up full networking; `--delta` syncs `wg-p2p` peers from `/run/gcm-sync/peers.json` (falling back to `/var/lib/gcm-sync/peers.json`), updates MTUs/routes, and recovers `>= 180s` stale Windscribe handshakes; `--inet-only` swaps `ws-inet` location/peer in place without touching `ns_p2p`/`wg-p2p`. |
| `gcm p2p register --cdn-url <https://...> --device-id <id> [--bootstrap-secret-file <path>] [--edge-secret-file <path>]` | Verifies active `ws-inet` (`gcm connect`), creates `wg-p2p.key` (`0600`), posts to `/v1/register`, writes `edge.secret`, `p2p.token`, `p2p.env`, and starts/restarts `gcm-sync.service`. |
| `gcm p2p set-endpoint --ip <ipv4\|none> [--listen-port <1..65535>] [--port <1..65535>]` | Validates paired `--ip`+`--port` (unless `--ip none`), updates `p2p.env`, sets local `wg-p2p` `ListenPort` (`--listen-port`, defaulting to `--port`), and posts external `(ip, port)` to `/v1/endpoint` over `ws-inet`. |
| `gcm p2p sync` | Runs inside `gcm-sync.service` (`GET /v1/events`), validates incoming `snapshot` frames, writes `/var/lib/gcm-sync/peers.json`, `/run/gcm-sync/peers.json`, `last_event_id`, and `state.json`. |
| `gcm status [--json] \| gcm doctor` | Emits redacted text or JSON `{ "schema_version": 1, "ws_inet": {...}, "ws_p2p": {...}\|null, "wg_p2p": {...}, "sync": {...}, "firewall": {...}, "dns": {...} }`. |

### Exact Schemas (`SQLite` WAL, `control-server/` CLI, & Wire JSON)

`control-server` CLI flags: `--bootstrap-secret-file`, `--db`, `--edge-secret-file`, `--help`/`-h`, `--max-sse-clients`, `--max-sse-queue-bytes`, `--ping-interval-sec`, `--rate-limit-burst`, `--rate-limit-rps`, `--revoke <device_id>` (local DB revocation + exit), `--socket`, `--sse-max-age-sec` (default `0`), `--subnet` (default `198.19.240.0/24`, validated within `198.18.0.0/15`). Bounds HTTP header/body reads to `15s`, JSON nesting depth to `16`, and active HTTP connections to `256`; reloads secrets in memory on `SIGHUP` without dropping active streams.

SQLite tables (`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;`):

*   `meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)` storing `schema_version = '1'` and monotonic integer `revision`.
*   `devices (device_id TEXT PRIMARY KEY, wg_p2p_pubkey TEXT NOT NULL UNIQUE, assigned_ip TEXT NOT NULL UNIQUE, endpoint_ip TEXT, endpoint_port INTEGER, token_hash TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL)`.

Wire contracts (`Content-Type: application/json`, 64 KiB cap -> `413`, sanitized `X-Request-Id` echo, `{ "schema_version": 1, "error": "<code>", "message": "..." }` on error):

*   `POST /v1/register` (Auth: `X-Edge-Secret` + `Bearer <bootstrap_secret>`):
    *   Request: `{ "schema_version": 1, "device_id": "host-a", "wg_p2p_pubkey": "<base64-44c>", "endpoint_ip": null, "endpoint_port": null }`
    *   Response (`200`): `{ "schema_version": 1, "device_id": "host-a", "assigned_ip": "198.19.240.2", "revision": 1, "bearer_token": "<64-hex>", "peers": [ ... ] }`. Re-registering active matching `(device_id, wg_p2p_pubkey)` rotates and returns a fresh `bearer_token` while preserving `assigned_ip`. Returns `400`/`422` (invalid JSON/pubkey), `403` (bad secret or `revoked = 1`), `409` (pubkey owned by another `device_id` or `.2..254` pool exhaustion).
*   `POST /v1/endpoint` (Auth: `X-Edge-Secret` + `Bearer <device_token>`):
    *   Request: `{ "schema_version": 1, "device_id": "host-a", "endpoint_ip": "198.51.100.10", "endpoint_port": 51234 }` (`"device_id"` optional; `endpoint_ip` and `endpoint_port` must both be non-null; clear endpoints with `null`/`null` on `POST /v1/register`).
    *   Response (`200`): `{ "schema_version": 1, "device_id": "host-a", "revision": 2 }`. Looks up active row by `SHA256(device_token)` where `revoked = 0`; returns `403` if optional `device_id` mismatches the token row, and `400`/`422` if `endpoint_ip`/`endpoint_port` are null, unpaired, non-unicast IPv4, or out-of-range port.
*   `GET /v1/events` (Auth: `X-Edge-Secret` + `Bearer <device_token>`):
    *   Response (`200`, `text/event-stream`, `Cache-Control: no-store, no-cache`, `Content-Encoding: identity`, `X-Accel-Buffering: no`): returns `400` if `Last-Event-ID` is non-integer, `403` on missing/invalid/revoked token, and `503` (`too_many_clients`) when `--max-sse-clients` is reached; emits `event: snapshot\nid: <rev>\ndata: {"schema_version":1,"revision":<rev>,"peers":[{"device_id":"...","wg_p2p_pubkey":"...","assigned_ip":"198.19.240.x","endpoint_ip":"...|null","endpoint_port":51234|null}]}\n\n` immediately on `Last-Event-ID != revision` or state change, plus `: ping\n\n` every `20s`. Slow streams past `256 KiB` queued bytes disconnect directly after headers.

### Target Files to Create

All files live inside `/home/compact-orb/Projects/glowing-computing-machine`:

#### 1. `bin/gcm` (Create)

*   **Type / Scope:** Bash strict-mode CLI executable (`0755`).
*   **Proposed Changes:** Resolves `GCM_LIB_DIR` (`<repo>/lib` when invoked from checkout, `/usr/local/lib/gcm` when installed), parses global flags, acquires `/var/lib/gcm/state.lock` for secret/config writes, enforces `EUID == 0` on mutating subcommands, dispatches subcommands, and preserves exit cleanup traps.

#### 2. `lib/common.sh` (Create)

*   **Type / Scope:** Shared Bash helper library.
*   **Proposed Changes:** Implements localized `IFS=' '` logging, `strip_ansi` CSI sanitizer, secret-redacting log helpers, atomic `umask 077` writes via temp + `sync` + `mv`, `/dev/fd` process-substitution configs, UUID request IDs (`/proc/sys/kernel/random/uuid`), dependency check (`curl`, `jq`, `openssl`, `base64`, `wg`, `ip`, `nft`, `resolvectl`, `flock`, `od`, `nsenter`, `systemctl`), and `EXIT` trap stack.

#### 3. `lib/config.sh` (Create)

*   **Type / Scope:** Configuration and split-tunnel validator.
*   **Proposed Changes:** Safely parses uppercase allowlists in `config.env`, `auth.env`, and `p2p.env`, reads `#`-commented CIDR lines from `excludes.cidr`, validates `P2P_SUBNET` within `198.18.0.0/15`, and reads/writes `/var/lib/gcm/tunnels.json`.

#### 4. `lib/windscribe_api.sh` (Create)

*   **Type / Scope:** Windscribe REST API and `HashedCIDR` module.
*   **Proposed Changes:** Sends `api.windscribe.com` requests using `/dev/fd` `curl --config` (`User-Agent: Windscribe/2.26.4 (linux_deb_x64_cli)`, `application/x-www-form-urlencoded`, `Authorization: Bearer 0` when unauthenticated, `platform`/`app_version`), `signatureToken` (`"if_you_copy_this_you_might_die_a_painful_death"`), Base64-decoded ASCII CAPTCHAs, `1340`/`1341` 2FA prompts, `DELETE /Session` on `logout`, and `.data.user_ip` on `/MyIp`. Streams `Inventory/locations` and `Inventory/servers` via files (`jq --slurpfile`) enforcing `dc.status == 1`, `(.fd // 0) == 0`, `dc.premium`, `dc.p2p != 0`, `dc.wg_pubkey`, `PortMap?version=6` `WireGuard` string `ports[]`, and `srv.ipv6 == 0` stripping. Implements `WgConfigs/init` (`1310` retry, `1313` guard + `--force-init`, dynamic `.data.config.DNS`), big-endian `od -An -tx1` `HashedCIDR`, and MSB-first per-bit `HashedCIDRv6` over index `[0]`.

#### 5. `lib/netns_wg.sh` (Create)

*   **Type / Scope:** WireGuard interface & `ip -n` / `nsenter` manager.
*   **Proposed Changes:** Manages `ws-inet` (`AllowedIPs = 0.0.0.0/0` [+ `::/0` when `srv.ipv6 == 1`], `PersistentKeepalive = 25`), optional `ws-p2p` in `ns_p2p`, and `wg-p2p` (with `PersistentKeepalive = 25` on active endpoint peers). Computes outer MTU (`max(1280, wan_mtu - 80)`) and inner `wg-p2p` MTU (`max(1280, outer_wg_mtu - 80)`). Uses `wg setconf` whenever current kernel peer count == `0` or target peer count == `0` and `wg syncconf` for non-empty transitions. Parses tab-delimited `wg show ... latest-handshakes` (`IFS=$'\t'`), ignoring `ts == 0` unhandshaked peers. Fails closed only `wg-p2p` on `P2P_SUBNET` collision and supports `--inet-only` swaps.

#### 6. `lib/routing_fw.sh` (Create)

*   **Type / Scope:** Policy routing, `nftables`, and `systemd-resolved` manager.
*   **Proposed Changes:** Installs/removes `ip rule` preferences `50`, `100`, `101`, `200`, `300`, `301`, `500`, `501`, `600` plus `<TABLE_INET>` `blackhole default`. Renders atomic `nft -f` batches for `inet gcm` (`input`/`output` `policy drop`, scoped `forward` drop, `wg_raw_pre -300`, `wg_mangle_post`/`pre -150` `0xfff00 == 0x51800` `ct mark <-> meta mark`, `lo` accept ahead of `:53/:853` drop, `@dns_custom`, `@excludes_v4`, `@excludes_v6`, `fe80::/10` + `ff02::/16`, non-excluded IPv6 drop when no IPv6 tunnel). Orchestrates `CONNECTING`/`RECOVERING` `@api_ips` + transient rule/DNS suspension (`HANDSHAKE_WAIT_SEC=15`). Runs `resolvectl dns`, `domain ~.`, `dnssec no`, `dnsovertls no`, and `revert`.

#### 7. `lib/p2p_control.sh` (Create)

*   **Type / Scope:** Control-plane CLI client and `gcm-sync` SSE worker.
*   **Proposed Changes:** Implements `POST /v1/register` and `POST /v1/endpoint` over `ws-inet` (`curl --config <(...)`, `curl -D` response headers capturing HTTP code + `X-Request-Id`). Implements `gcm p2p sync`: reads `$CREDENTIALS_DIRECTORY`, holds `curl --no-buffer --speed-limit 1 --speed-time 45` on `GET /v1/events` with `Last-Event-ID`, ignores `: ping`, validates `snapshot` payloads (strips own pubkey, rejects non-unicast/`P2P_SUBNET`-external `AllowedIPs`), seeds `/run/gcm-sync/peers.json` from `/var/lib/gcm-sync/peers.json` on startup, and applies `2s -> 60s` (`±25%` jitter) exponential backoff on failures/`403`.

#### 8. `lib/status_doctor.sh` (Create)

*   **Type / Scope:** Redacted telemetry & diagnostics.
*   **Proposed Changes:** Reports `wg show` peer states, link MTUs, `ip rule` preferences, `nft -j list table inet gcm` counters (confirming `bootstrap`/`@api_ips` empty), `resolvectl status ws-inet` + `/etc/resolv.conf` `127.0.0.53` stub verification, `systemctl` states, and `/run/gcm-sync/state.json` with zero secret fields.

#### 9. `systemd/` & Network Configuration Units (Create)

*   **Exact Files:** `systemd/gcm-tunnel.service`, `systemd/gcm-tunnel.service.d/netns.conf`, `systemd/gcm-reconcile.service`, `systemd/gcm-reconcile.service.d/netns.conf`, `systemd/gcm-reconcile.path`, `systemd/gcm-reconcile-watchdog.timer`, `systemd/gcm-sync.service`, `systemd/gcm-control.service`, `systemd/90-glowing-computing-machine.conf`, `systemd/90-gcm.conf`.
*   **Proposed Changes:** Implements Section 5 hardening (`DynamicUser=yes` + `StateDirectory` + `RuntimeDirectory` + `BindsTo=gcm-tunnel.service` + `LoadCredential=` on `gcm-sync`; `User=gcm-control`, `Group=www-data` on `gcm-control`; `Requisite=gcm-tunnel.service` on `gcm-reconcile`; `PartOf=`/`BindsTo=` on `.path`/`.timer`; `netns.conf` drop-in for `CAP_SYS_ADMIN` + `RestrictNamespaces=net`; `sysctl` in `90-gcm.conf`; NetworkManager `unmanaged-devices+=` + reload).

#### 10. `control-server/` C++17 Sources & `Makefile` (Create)

*   **Exact Files:** `control-server/Makefile`, `control-server/src/main.cpp`, `control-server/src/store.hpp`, `control-server/src/store.cpp`, `control-server/src/http_session.hpp`, `control-server/src/http_session.cpp`.
*   **Proposed Changes:** Links `Boost.ASIO`, `Boost.Beast`, `nlohmann/json`, `-lsqlite3`, `-lcrypto`, `-lpthread` (plus `make test` with `-fsanitize=address,undefined`). Implements CLI flags, `--revoke <device_id>`, `SIGHUP` secret reload, per-socket token-bucket limiting, SQLite WAL state + IP reclamation, constant-time `CRYPTO_memcmp` auth, `POST /v1/register`, `POST /v1/endpoint`, and `GET /v1/events` SSE with `256 KiB` slow-consumer disconnect.

#### 11. `install.sh`, Examples, & `README.md` (Create)

*   **Exact Files:** `install.sh`, `examples/config.env.example`, `examples/excludes.cidr.example`, `examples/nginx-gcm.conf.example`, `README.md`.
*   **Proposed Changes:** `install.sh` supports `--client` and `--server`, installing executables to `/usr/local/bin/gcm` + `/usr/local/lib/gcm/*.sh`, units to `/etc/systemd/system/`, sysctl to `/etc/sysctl.d/90-gcm.conf`, NetworkManager drop-in to `/etc/NetworkManager/conf.d/90-glowing-computing-machine.conf`, and `0640`/`0600` templates under `/etc/gcm/`. `README.md` documents the pinned `Debian 12` build container, NGINX `proxy_buffering off` + `www-data`/`nginx` group override, Bunny CDN Gzip/Brotli and Origin Shield settings on `/v1/*`, `sqlite3 .backup`, and `systemd-analyze security`.

#### 12. Automated Test Suite (Create)

*   **Exact Files:** `tests/lint.sh`, `tests/unit_hashed_cidr.sh`, `tests/test_windscribe_api.sh`, `tests/test_p2p_control.sh`, `tests/mock_windscribe_api.py`, `tests/test_client_e2e_netns.sh`, `tests/test_control_server.py`.
*   **Proposed Changes:** Static lint (`shellcheck`, `shfmt -i 4`, `<= 80`-char check, flag sorting), `HashedCIDR`/`HashedCIDRv6` zero-byte parity + tab-delimited `wg show` tests, `windscribe_api.sh` / `config.sh` / `p2p_control.sh` / `status_doctor.sh` unit/mock tests, Python 3 stdlib-only `control-server/` HTTP/SSE/SQLite tests (`unittest` + `http.server`/`urllib`), and root/netns E2E tests covering dual tunnels, `WS_P2P_ENABLED=0`, roaming, and `180s` stale-handshake recovery.

### Verification Plan

Prerequisites on build/test hosts: Bash, `g++` (C++17), `pkg-config`, `libboost-dev`, `libsqlite3-dev`, `libssl-dev`, `nlohmann-json3-dev`, `curl`, `jq`, `openssl`, `wireguard-tools`, `iproute2`, `nftables`, `systemd-resolved`, `shellcheck`, `shfmt`, and Python 3 stdlib.

*   **Compilation & Memory Safety (`control-server/`):**
    *   Build release and run `ASan`/`UBSan` unit checks inside the `Debian 12` build container (`make -C control-server clean all test` with `-O2 -Wall -Wextra -Werror` and `-fsanitize=address,undefined`).
*   **Static Analysis & Linting (Client Bash):**
    *   `./tests/lint.sh`: `shellcheck -S warning`, `shfmt -i 4 -d`, `<= 80`-char check (exempting `# gcm-lint: long-line`), and sorted GNU `--long` flag audit.
*   **Unit, Crypto, & Client Module Suite:**
    *   `./tests/unit_hashed_cidr.sh`, `./tests/test_windscribe_api.sh`, and `./tests/test_p2p_control.sh`: verify `Desktop-App` `HashedCIDR`/`HashedCIDRv6` parity (including `0x00` digest bytes), `IFS=$'\t'` `wg show` with `ts == 0`, Base64 CAPTCHAs, `Authorization: Bearer 0`, `/MyIp` `.data.user_ip`, `1310`/`1313`/`701` handling, `p2p_control` SSE framing/backoff, `@api_ips` cleanup traps, and secret redaction.
*   **Control Server Integration (`tests/test_control_server.py`, Python 3 stdlib):**
    *   Covers `X-Edge-Secret` mismatch (`403`), `413` (>64 KiB), bad secrets (`403`), matching-key `bearer_token` rotation, pubkey conflict & pool exhaustion past `.254` -> `409`, optional mismatched `device_id` spoofing on `/v1/endpoint` -> `403`, paired endpoint/port validation (`400`/`422`), live SSE `snapshot` delivery, non-integer `Last-Event-ID` -> `400`, `20s` `: ping\n\n`, slow-subscriber disconnect, local `--revoke` DB enforcement + SSE termination, `SIGHUP` secret reload, and SQLite WAL persistence across restarts.
*   **Client End-to-End Namespace Harness (`tests/test_client_e2e_netns.sh`, requires `root` / `CAP_NET_ADMIN`):**
    *   Exercises mock Windscribe HTTPS API across both `WS_P2P_ENABLED=1` (`ns_p2p`) and `WS_P2P_ENABLED=0` modes: verifies `ip rule` preferences (`50..600`), `nftables` `ct mark <-> meta mark` restoration and `:53`/`:853` leak drops, `@api_ips` flush post-handshake, `180s` stale-handshake `RECOVERING` refresh, Wi-Fi-to-LTE default-route switch retaining excludes, and `ExecStop` rollback.
*   **`systemd` Sandbox Verification (`systemd-analyze security`):**
    *   Expect `<= 2.0 SAFE` (`gcm-sync.service`, `gcm-control.service`) and `<= 6.5 MEDIUM` (`gcm-tunnel.service`, `gcm-reconcile.service`) while confirming `ip -n` / `nsenter` and `resolvectl` calls succeed under sandbox rules.
*   **Pre-Deployment Live Checks:**
    *   *Completed on GCE `e2-micro` (`gcm-epf-probe`):* verified concurrent dual-slot `WgConfigs/init`, concurrent dual Windscribe WireGuard tunnels without `WgConfigs/connect`, `190s` `PersistentKeepalive=25` stability, and concurrent `TCP` + `UDP` Ephemeral PF across two exit IPs (`152.233.50.137`, `154.47.28.137`) on port `11135`.
    *   *Pending deployment:* stream `GET /v1/events` across live Bunny CDN + external NGINX for `>= 5` minutes to verify zero compression/buffering and uninterrupted `20s` `: ping\n\n` frames (or calibrate `--sse-max-age-sec`).

--------------------------------------------------------------------------------

*Drafted with EGM*
