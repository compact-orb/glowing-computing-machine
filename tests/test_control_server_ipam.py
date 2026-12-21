#!/usr/bin/env python3
"""IPAM, DNS policy, direct-WAN, and self-unregister tests for gcm-control."""

from __future__ import annotations

import socket
import sqlite3
import subprocess
import time
import unittest

try:
    from control_server_test_helpers import (
        ControlServerTestCase,
        DaemonFixture,
        make_pubkey,
        read_sse_event,
    )
except ModuleNotFoundError:
    from tests.control_server_test_helpers import (
        ControlServerTestCase,
        DaemonFixture,
        make_pubkey,
        read_sse_event,
    )


class TestControlServerIpam(ControlServerTestCase):
    def test_ipam_pool_rotation_reclaim_and_restart(self) -> None:
        self.fix = DaemonFixture(extra_args=["--subnet", "198.19.241.0/29"])
        self.fix.start()

        tokens = {}
        for i in range(1, 6):
            st, _, reg = self.fix.request(
                "POST",
                "/v1/register",
                body={"device_id": f"d{i}", "wg_p2p_pubkey": make_pubkey(i)},
                bearer=self.fix.boot_secret,
            )
            self.assertEqual(st, 200)
            self.assertEqual(reg["assigned_ip"], f"198.19.241.{i + 1}")
            tokens[f"d{i}"] = reg["bearer_token"]

        # Pool full on 6th host -> 409.
        st, _, full = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "d6", "wg_p2p_pubkey": make_pubkey(6)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 409)
        self.assertEqual(full["error"], "ip_pool_exhausted")

        # Key rotation preserves IP and invalidates old token.
        st, _, rot = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "d1", "wg_p2p_pubkey": make_pubkey(1)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.assertEqual(rot["assigned_ip"], "198.19.241.2")
        self.assertNotEqual(rot["bearer_token"], tokens["d1"])
        st, _, _ = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_ip": "198.51.100.2", "endpoint_port": 443},
            bearer=tokens["d1"],
        )
        self.assertEqual(st, 401)
        tokens["d1"] = rot["bearer_token"]

        # Pubkey mismatch or reuse -> 409.
        st, _, _ = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "d1", "wg_p2p_pubkey": make_pubkey(99)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 409)
        st, _, _ = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "d7", "wg_p2p_pubkey": make_pubkey(2)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 409)

        # Direct DB delete reclaims d3's .4 IP.
        conn = sqlite3.connect(self.fix.db_path)
        conn.execute("DELETE FROM devices WHERE device_id = 'd3';")
        conn.commit()
        conn.close()

        st, _, reg6 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "d6", "wg_p2p_pubkey": make_pubkey(6)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.assertEqual(reg6["assigned_ip"], "198.19.241.4")

        # Restart daemon and confirm state survives across restarts.
        self.fix.stop()
        self.fix.start()
        st, _, ep_res = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_ip": "198.51.100.9", "endpoint_port": 11135},
            bearer=tokens["d1"],
        )
        self.assertEqual(st, 200)
        self.assertGreater(ep_res["revision"], reg6["revision"])

        # CLI --remove reclaims IP slot for a new registration.
        self.fix.stop()
        rc = subprocess.run(
            [
                self.fix.bin_path,
                "--db",
                self.fix.db_path,
                "--remove",
                "d2",
            ],
            check=False,
        ).returncode
        self.assertEqual(rc, 0)
        self.fix.start()
        st, _, reg7 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "d8", "wg_p2p_pubkey": make_pubkey(8)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.assertEqual(reg7["assigned_ip"], "198.19.241.3")
        self.fix.stop()

    def test_dns_policy_and_hostnames(self) -> None:
        self.fix = DaemonFixture(
            extra_env={
                "DNS_DOMAIN": "mesh.example.net",
                "DNS_UPSTREAMS": (
                    "1.1.1.1@853#cloudflare-dns.com,"
                    "9.9.9.9@853#dns.quad9.net"
                ),
                "P2P_PORT": "41234",
            }
        )
        self.fix.start()

        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "alpha",
                "wg_p2p_pubkey": make_pubkey(30),
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.assertEqual(r1["device_id"], "alpha")
        self.assertNotIn("hostname", r1)
        self.assertEqual(r1["dns"]["domain"], "mesh.example.net")
        self.assertEqual(
            r1["dns"]["upstreams"],
            ["1.1.1.1@853#cloudflare-dns.com", "9.9.9.9@853#dns.quad9.net"],
        )
        self.assertEqual(r1["p2p_port"], 41234)
        self.assertEqual(r1["peers"][0]["device_id"], "alpha")
        self.assertNotIn("hostname", r1["peers"][0])

        # Non-DNS device_id (uppercase/underscore) -> 422 invalid_device_id.
        st, _, err = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "Bad_Host",
                "wg_p2p_pubkey": make_pubkey(31),
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 422)
        self.assertEqual(err["error"], "invalid_device_id")
        self.fix.stop()

        # Changing P2P_PORT bumps revision so SSE replay pushes updated port.
        self.fix.extra_env["P2P_PORT"] = "45678"
        self.fix.start()
        st, _, sock, fp = self.fix.open_sse(
            r1["bearer_token"], last_event_id=str(r1["revision"])
        )
        self.assertEqual(st, 200)
        eid, ename, edata, is_ping = read_sse_event(fp, timeout_sec=3.0)
        fp.close()
        sock.close()
        self.assertFalse(is_ping)
        self.assertEqual(ename, "snapshot")
        self.assertEqual(eid, r1["revision"] + 1)
        self.assertEqual(edata["p2p_port"], 45678)
        self.fix.stop()

    def test_direct_wan_x_real_ip_validation(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--ping-interval-sec", "1"],
            extra_env={"P2P_PORT": "0"},
        )
        self.fix.start()

        # Register in direct mode rejects non-null IP and bad port first.
        st, _, err = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-dir-bad",
                "wg_p2p_pubkey": make_pubkey(58),
                "endpoint_mode": "direct",
                "endpoint_ip": "203.0.113.25",
                "endpoint_port": 44555,
            },
            headers={"X-Real-IP": "203.0.113.25"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 422)
        self.assertEqual(err["error"], "invalid_endpoint")
        st, _, err = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-dir-bad",
                "wg_p2p_pubkey": make_pubkey(58),
                "endpoint_mode": "direct",
                "endpoint_port": 0,
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 422)
        self.assertEqual(err["error"], "invalid_endpoint")

        # Register in direct mode with valid port requires public IPv4.
        for hdrs, want_code in (
            ({}, "missing_client_ip"),
            ({"X-Real-IP": "10.0.0.5"}, "non_public_client_ip"),
            ({"X-Real-IP": "2001:db8::1"}, "non_ipv4_client_ip"),
        ):
            st, _, err = self.fix.request(
                "POST",
                "/v1/register",
                body={
                    "device_id": "srv-dir-ip",
                    "wg_p2p_pubkey": make_pubkey(57),
                    "endpoint_mode": "direct",
                    "endpoint_port": 44555,
                },
                headers=hdrs,
                bearer=self.fix.boot_secret,
            )
            self.assertEqual(st, 422)
            self.assertEqual(err["error"], want_code)

        # Register in direct mode with non-null port uses X-Real-IP.
        st, _, r_dir = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-dir",
                "wg_p2p_pubkey": make_pubkey(60),
                "endpoint_mode": "direct",
                "endpoint_ip": None,
                "endpoint_port": 44555,
            },
            headers={"X-Real-IP": "203.0.113.25"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.assertEqual(
            [p for p in r_dir["peers"] if p["device_id"] == "srv-dir"][0][
                "endpoint_ip"
            ],
            "203.0.113.25",
        )

        # Invalid endpoint_mode values rejected with 400 bad_request.
        for bad_mode in ("wan", 123):
            st, _, err = self.fix.request(
                "POST",
                "/v1/register",
                body={
                    "device_id": "srv-bad",
                    "wg_p2p_pubkey": make_pubkey(59),
                    "endpoint_mode": bad_mode,
                },
                bearer=self.fix.boot_secret,
            )
            self.assertEqual(st, 400)
            self.assertEqual(err["error"], "bad_request")

        # Register in direct mode with null port/ip succeeds without X-Real-IP.
        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-a",
                "wg_p2p_pubkey": make_pubkey(61),
                "endpoint_mode": "direct",
                "endpoint_ip": None,
                "endpoint_port": None,
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        tok_a = r1["bearer_token"]

        # Reject non-null endpoint_ip in direct mode.
        st, _, err = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={
                "endpoint_mode": "direct",
                "endpoint_ip": "203.0.113.10",
                "endpoint_port": 44123,
            },
            headers={"X-Real-IP": "203.0.113.10"},
            bearer=tok_a,
        )
        self.assertEqual(st, 422)
        self.assertEqual(err["error"], "invalid_endpoint")

        # Validate port before X-Real-IP in direct mode (0 and missing/null).
        for ep_body in (
            {"endpoint_mode": "direct", "endpoint_port": 0},
            {"endpoint_mode": "direct"},
            {"endpoint_mode": "direct", "endpoint_port": None},
        ):
            st, _, err = self.fix.request(
                "POST",
                "/v1/endpoint",
                body=ep_body,
                bearer=tok_a,
            )
            self.assertEqual(st, 422)
            self.assertEqual(err["error"], "invalid_endpoint")

        # Missing / whitespace / XFF-only / IPv6 / private X-Real-IP rejected.
        for hdrs, want_code in (
            ({}, "missing_client_ip"),
            ({"X-Real-IP": "   \t  "}, "missing_client_ip"),
            ({"X-Forwarded-For": "203.0.113.10"}, "missing_client_ip"),
            ({"X-Real-IP": "2001:db8::1"}, "non_ipv4_client_ip"),
            ({"X-Real-IP": "10.0.0.5"}, "non_public_client_ip"),
            ({"X-Real-IP": "100.64.0.10"}, "non_public_client_ip"),
            ({"X-Real-IP": "198.18.0.5"}, "non_public_client_ip"),
            ({"X-Real-IP": "203.0.113.10, 198.51.100.1"}, "non_ipv4_client_ip"),
            (
                {"x-real-ip": "203.0.113.10", "X-Real-IP": "198.51.100.1"},
                "invalid_client_ip",
            ),
        ):
            st, _, err = self.fix.request(
                "POST",
                "/v1/endpoint",
                body={"endpoint_mode": "direct", "endpoint_port": 44123},
                headers=hdrs,
                bearer=tok_a,
            )
            self.assertEqual(st, 422, f"{hdrs} -> {err}")
            self.assertEqual(err["error"], want_code)

        # Duplicate X-Real-IP header rejected.
        raw_dup = (
            f"POST /v1/endpoint HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"X-Control-Secret: {self.fix.control_secret}\r\n"
            f"Authorization: Bearer {tok_a}\r\n"
            f"X-Real-IP: 203.0.113.10\r\n"
            f"X-Real-IP: 203.0.113.11\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: 48\r\n"
            f"Connection: close\r\n\r\n"
            f'{{"endpoint_mode":"direct","endpoint_port":44123}}'
        ).encode("utf-8")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        sock.connect(self.fix.sock_path)
        sock.sendall(raw_dup)
        dup_resp = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            dup_resp += chunk
        sock.close()
        self.assertTrue(dup_resp.startswith(b"HTTP/1.1 422"))
        self.assertIn(b"invalid_client_ip", dup_resp)

        # ::ffff: IPv4-mapped address normalized and returned in JSON.
        st, _, ep1 = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_mode": "direct", "endpoint_port": 44123},
            headers={"X-Real-IP": " ::FFFF:203.0.113.10 "},
            bearer=tok_a,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ep1["endpoint_ip"], "203.0.113.10")
        self.assertEqual(ep1["endpoint_port"], 44123)

        # Idempotent call keeps revision unchanged.
        st, _, ep2 = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_mode": "direct", "endpoint_port": 44123},
            headers={"X-Real-IP": "203.0.113.10"},
            bearer=tok_a,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ep2["revision"], ep1["revision"])
        self.fix.stop()

    def test_self_unregister_and_slot_reuse(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--ping-interval-sec", "1"],
            extra_env={"P2P_PORT": "0"},
        )
        self.fix.start()

        st, _, r_dir = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-dir",
                "wg_p2p_pubkey": make_pubkey(60),
                "endpoint_mode": "direct",
                "endpoint_ip": None,
                "endpoint_port": 44555,
            },
            headers={"X-Real-IP": "203.0.113.25"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-a",
                "wg_p2p_pubkey": make_pubkey(61),
                "endpoint_mode": "direct",
                "endpoint_ip": None,
                "endpoint_port": None,
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        tok_a = r1["bearer_token"]

        # Open SSE for srv-a, then self-unregister -> evicts SSE & 401 on reuse.
        st, _, sse_sock, sse_fp = self.fix.open_sse(tok_a)
        self.assertEqual(st, 200)
        read_sse_event(sse_fp, timeout_sec=2.0)

        st, _, _ = self.fix.request("GET", "/v1/unregister", bearer=tok_a)
        self.assertEqual(st, 405)
        st, _, err = self.fix.request(
            "POST",
            "/v1/unregister",
            body={"device_id": "other-dev"},
            bearer=tok_a,
        )
        self.assertEqual(st, 403)
        self.assertEqual(err["error"], "device_mismatch")
        st, _, err = self.fix.request(
            "POST", "/v1/unregister", bearer="bad-tok"
        )
        self.assertEqual(st, 401)
        self.assertEqual(err["error"], "invalid_token")

        st, _, err = self.fix.request(
            "POST",
            "/v1/unregister",
            body=b"{bad-json",
            bearer=tok_a,
        )
        self.assertEqual(st, 400)
        st, _, err = self.fix.request(
            "POST",
            "/v1/unregister",
            body={"device_id": 123},
            bearer=tok_a,
        )
        self.assertEqual(st, 400)

        # Empty-body self-unregister succeeds.
        st, _, rm = self.fix.request(
            "POST", "/v1/unregister", body=None, bearer=r_dir["bearer_token"]
        )
        self.assertEqual(st, 200)
        self.assertEqual(rm["removed"], "srv-dir")
        st, _, r_dir = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-dir",
                "wg_p2p_pubkey": make_pubkey(60),
                "endpoint_mode": "direct",
                "endpoint_ip": None,
                "endpoint_port": 44555,
            },
            headers={"X-Real-IP": "203.0.113.25"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        st, _, rm = self.fix.request(
            "POST", "/v1/unregister", body={"device_id": "srv-a"}, bearer=tok_a
        )
        self.assertEqual(st, 200)
        self.assertEqual(rm["removed"], "srv-a")

        with self.assertRaises(EOFError):
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                read_sse_event(sse_fp, timeout_sec=1.5)
        sse_fp.close()
        sse_sock.close()

        st, _, err = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_mode": "direct", "endpoint_port": 44123},
            headers={"X-Real-IP": "203.0.113.10"},
            bearer=tok_a,
        )
        self.assertEqual(st, 401)
        self.assertEqual(err["error"], "invalid_token")

        # Immediate device_id reuse with a new key gets the freed IP slot.
        st, _, r2 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "srv-a", "wg_p2p_pubkey": make_pubkey(62)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.assertEqual(r2["assigned_ip"], "198.19.240.3")
        self.fix.stop()

    def test_p2p_port_zero_clears_epf_preserves_direct(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--ping-interval-sec", "1"],
            extra_env={"P2P_PORT": "0"},
        )
        self.fix.start()

        st, _, r_dir = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-dir",
                "wg_p2p_pubkey": make_pubkey(60),
                "endpoint_mode": "direct",
                "endpoint_ip": None,
                "endpoint_port": 44555,
            },
            headers={"X-Real-IP": "203.0.113.25"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        # P2P_PORT=0 clears 'epf' endpoints while preserving 'direct' ones.
        st, _, _ = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "srv-epf",
                "wg_p2p_pubkey": make_pubkey(63),
                "endpoint_mode": "epf",
                "endpoint_ip": "198.51.100.20",
                "endpoint_port": 41234,
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.fix.stop()
        self.fix.extra_env["P2P_PORT"] = "0"
        self.fix.start()
        st, _, sock_p, fp_p = self.fix.open_sse(r_dir["bearer_token"])
        self.assertEqual(st, 200)
        _, _, snap_p, _ = read_sse_event(fp_p, timeout_sec=2.0)
        fp_p.close()
        sock_p.close()
        by_id = {p["device_id"]: p for p in snap_p["peers"]}
        self.assertEqual(by_id["srv-dir"]["endpoint_ip"], "203.0.113.25")
        self.assertIsNone(by_id["srv-epf"]["endpoint_ip"])
        self.fix.stop()

    def test_token_rotation_sse_eviction(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--ping-interval-sec", "1"],
            extra_env={"P2P_PORT": "0"},
        )
        self.fix.start()

        st, _, r2 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "srv-a", "wg_p2p_pubkey": make_pubkey(62)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        # Token-rotation SSE eviction: old SSE evicted on re-register.
        st, _, s_old, f_old = self.fix.open_sse(r2["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(f_old, timeout_sec=2.0)
        st, _, r3 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "srv-a", "wg_p2p_pubkey": make_pubkey(62)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.assertNotEqual(r3["bearer_token"], r2["bearer_token"])
        with self.assertRaises(EOFError):
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                read_sse_event(f_old, timeout_sec=1.5)
        f_old.close()
        s_old.close()

        # External SQLite token_hash rotation evicts active SSE session.
        st, _, s_ext, f_ext = self.fix.open_sse(r3["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(f_ext, timeout_sec=2.0)
        conn = sqlite3.connect(self.fix.db_path)
        conn.execute(
            "UPDATE devices SET token_hash = ? WHERE device_id = 'srv-a';",
            ("0" * 64,),
        )
        conn.execute(
            "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)"
            " WHERE key = 'revision';"
        )
        conn.commit()
        conn.close()
        with self.assertRaises(EOFError):
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                read_sse_event(f_ext, timeout_sec=1.5)
        f_ext.close()
        s_ext.close()
        self.fix.stop()


if __name__ == "__main__":
    unittest.main()
