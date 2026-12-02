# glowing-computing-machine (`gcm`)

Dual-tunnel Linux WireGuard split-tunneler + P2P overlay over Windscribe:

- **`ws-inet`**: Primary Internet WireGuard tunnel with `nftables` (`inet gcm`) kill switch, `systemd-resolved` DNS pinning, `excludes.cidr` split routing (`ip rule pref 300/301`), and automatic stale-handshake (`>= 180s`) recovery.
- **`ws-p2p` + `wg-p2p` (optional)**: Namespace-isolated (`ns_p2p`) second Windscribe exit for P2P traffic and an inner `wg-p2p` mesh inside `198.18.0.0/15` (`198.19.240.0/24` by default) over Windscribe Ephemeral Port Forwarding.
- **`control-server/` (`gcm-control`)**: Single-threaded C++17 `Boost.Beast` + `SQLite` WAL `AF_UNIX` daemon deployed on a minimal `e2-micro` VM behind NGINX and Bunny CDN, pushing peer snapshots over `GET /v1/events` SSE.

## Build `control-server` (Debian 12 Container / Host)

Build `gcm-control` inside a pinned `debian:12` environment matching the target VM glibc/ABI (`e2-micro` runs the prebuilt binary without local compilers):

```bash
podman run --rm -v "$PWD":/src -w /src/control-server debian:12 bash -c '
  apt-get update && apt-get install -y --no-install-recommends \
    g++ make pkg-config libboost-dev libsqlite3-dev libssl-dev nlohmann-json3-dev &&
  make clean all test
'
python3 -m unittest tests/test_control_server.py -v
```

(`docker run` works identically if Docker is used in place of Podman.)

## Control Server Deployment (`e2-micro`)

1. Build `control-server/gcm-control` as non-root first, then run `sudo ./install.sh --server`.
2. Verify or replace the generated `/etc/gcm-control/edge.secret` (matching Bunny CDN `X-Edge-Secret` Edge Rule) and `/etc/gcm-control/bootstrap.secret` (`0600 root:root`).
3. If NGINX runs under `nginx` instead of `www-data`, add a systemd drop-in for `gcm-control.service` overriding `Group=nginx`.
4. Configure external NGINX from [nginx-gcm.conf.example](examples/nginx-gcm.conf.example) with `proxy_buffering off`, `gzip off`, and Bunny CDN edge IP allowlisting.
5. In Bunny CDN:
   - Enforce `X-Edge-Secret` Edge Rule matching `/etc/gcm-control/edge.secret`.
   - On `/v1/*`, disable **Gzip/Brotli compression**, **Response Buffering**, and **Origin Shield** so `GET /v1/events` streams immediately.
   - Verify `GET /v1/events` holds open cleanly for `>= 5` minutes (`20s` `: ping\n\n` frames confirmed past `320s` against Bunny CDN with caching/compression/Origin Shield disabled; add `--sse-max-age-sec` only if a proxy enforces a shorter cutoff).
6. Enable and start the control daemon:

```bash
sudo systemctl enable --now gcm-control.service
```

### Rotating Secrets, Revoking Peers, & Backups

- **Secret rotation:** Atomically replace `/etc/gcm-control/edge.secret` or `bootstrap.secret`, update Bunny CDN, and run `sudo systemctl restart gcm-control.service` (`systemd` `LoadCredential=` snapshots credentials at unit start; clients reconnect cleanly via `Last-Event-ID`). Sending `SIGHUP` directly still reloads file-based secrets and syncs DB revocations when running `gcm-control` outside `LoadCredential=`.
- **Revoking a host:** Run `sudo gcm-control --db /var/lib/gcm-control/control.db --revoke <device_id>` (removes active endpoints, blocks bearer/re-registration, and terminates its SSE stream).
- **SQLite WAL backup:** Periodically snapshot off-box using `sqlite3 /var/lib/gcm-control/control.db ".backup '/var/backups/gcm-control.db'"` so allocated IPs and tokens survive VM replacement.

## Linux Client Setup

1. Install client units and scripts:

```bash
sudo ./install.sh --client
# Add --with-netns if WS_P2P_ENABLED=1 in /etc/gcm/config.env
```

2. Edit `/etc/gcm/config.env` and `/etc/gcm/excludes.cidr`.
3. Log in interactively to Windscribe (supports password, 2FA, and ASCII CAPTCHA) and bring up `ws-inet`:

```bash
sudo gcm login --username <user>
sudo gcm connect
```

4. Enroll this device in `wg-p2p`, then publish a Windscribe Ephemeral Port Forward from the Windscribe web portal:

```bash
sudo gcm p2p register --cdn-url https://p2p-ctl.example.com \
  --device-id laptop-01 \
  --bootstrap-secret-file /path/to/bootstrap.secret \
  --edge-secret-file /path/to/edge.secret

sudo gcm p2p set-endpoint --ip <ws_exit_ip> --port <epf_port>
```

5. Check redacted status or run diagnostics:

```bash
sudo gcm status --json
sudo gcm doctor
```

## Verification & Sandbox Audits

```bash
./tests/lint.sh --require-tools
./tests/unit_hashed_cidr.sh
./tests/test_windscribe_api.sh
./tests/test_p2p_control.sh
sudo ./tests/test_client_e2e_netns.sh
systemd-analyze security gcm-sync.service gcm-control.service gcm-tunnel.service gcm-reconcile.service
```
