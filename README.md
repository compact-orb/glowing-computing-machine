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

2. Start the primary tunnel (`ws-inet`), kill switch (`nftables`), and `unbound` DoT DNS:

```bash
sudo gcm connect
sudo gcm status
sudo gcm doctor
```

3. Join the P2P mesh (`wg-p2p` in `198.18.0.0/15`, with internal hostnames):

```bash
sudo gcm p2p register \
  --bootstrap-secret-file /path/to/bootstrap.secret \
  --control-secret-file /path/to/control.secret \
  --control-url https://p2p-ctl.example.com \
  --device-id host-1          # optional DNS label; defaults to local hostname

# Publish your Windscribe Ephemeral Port Forward (if reachable inbound):
sudo gcm p2p set-endpoint --ip <ws_exit_ip> --port <epf_port>
```

Each `--device-id` doubles as its internal DNS hostname (`<device_id>.<domain>`, default `gcm.internal`) resolved by local `unbound` on `127.0.53.1`.

## P2P-Only Mode (Servers Without Windscribe Exit)

To keep a server's public/WAN default route intact and bring up only `wg-p2p` + internal/DoT DNS:

```bash
# /etc/gcm/config.env
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
```

Then enroll and connect without `gcm login`:

```bash
sudo gcm p2p register ...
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
NetworkNamespacePath=/run/netns/ns_app_qbittorrent
```

Exposed `APP_LOCAL_PORTS` are reachable via `127.0.0.1:<port>` locally and `<P2P_ASSIGNED_IP>:<port>` over `wg-p2p`.

## Control Server Setup

`gcm-control` runs over `AF_UNIX` (`/run/gcm-control/control.sock`) directly behind NGINX HTTPS (see `examples/nginx-gcm.conf.example`). An upstream CDN or reverse proxy is optional.

1. Generate `0600` secrets at `/etc/gcm-control/bootstrap.secret` and `/etc/gcm-control/control.secret`:

```bash
sudo install --directory --mode=0700 /etc/gcm-control
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/gcm-control/bootstrap.secret'
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/gcm-control/control.secret'
```

2. If NGINX runs as `nginx` instead of `www-data`, add a `gcm-control.service` drop-in setting `Group=nginx`.
3. Enable TLS 1.3 in NGINX 1.30+ and proxy `/v1/` to `http://unix:/run/gcm-control/control.sock` (see `examples/nginx-gcm.conf.example`).
4. If placing NGINX behind a CDN or reverse proxy, disable response buffering, compression, caching, and origin shielding on `/v1/events`, forward or inject `X-Control-Secret`, and restrict origin traffic with `set_real_ip_from` / `allow` CIDRs.
5. Enable the daemon and back up its SQLite WAL state periodically:

```bash
sudo systemctl enable --now gcm-control.service
sqlite3 /var/lib/gcm-control/control.db ".backup '/var/backups/gcm-control.db'"
```

- Revoke a peer: `sudo gcm-control --db /var/lib/gcm-control/control.db --revoke <device_id>`
- Rotate secrets: update the secret file(s) (and reverse-proxy/CDN header if injected there), then reload/restart `gcm-control.service` (`LoadCredential=` snapshots credentials at unit start).

## Configuration Reference

- `/etc/gcm/config.env` (`0640`): `ALLOW_LAN_BYPASS`, `HANDSHAKE_*`, `MARK_*`, `P2P_SUBNET`, `TABLE_*`, `WS_INET_ENABLED`, `WS_LOCATION`, `WS_P2P_ENABLED`, `WS_P2P_LOCATION`, `WS_PORT`, `WS_PROTOCOL` (`WS_LOCATION` / `WS_P2P_LOCATION` match `HOST`, `PING_IP`, `WG_IP`, `NICK`, `CITY`, `IATA`, or `CC`; internal DNS domain and DoT upstreams are pushed by `gcm-control`).
- `/etc/gcm/excludes.cidr` (`0640`): IPv4/IPv6 CIDRs routed through `main` (`pref 300/301`).
- `/etc/gcm/apps.d/<name>.conf` (`0640`): `APP_SLOT`, `APP_ALLOW_P2P`, `APP_LOCAL_PORTS`, `WS_LOCATION`, `WS_PORT`.
- `gcm-control` CLI flags: `--bootstrap-secret-file`, `--control-secret-file`, `--db`, `--dns-domain`, `--dns-upstream`, `-h`/`--help`, `--max-sse-clients`, `--max-sse-queue-bytes`, `--ping-interval-sec`, `--rate-limit-burst`, `--rate-limit-rps`, `--revoke`, `--socket`, `--sse-max-age-sec`, `--subnet`.

## Building & Testing

```bash
make check    # runs ./tests/lint.sh --require-tools, ASan/UBSan C++ tests, unit/mock suites, and unittest
```

For end-to-end Linux netns verification on a root host with kernel WireGuard support:

```bash
sudo ./tests/test_client_e2e_netns.sh
```
