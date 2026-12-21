#!/usr/bin/env python3
"""SSE streaming, replay, caps, rate-limit, and cache tests for gcm-control."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import time
import unittest
from typing import Dict

try:
    from control_server_test_helpers import (
        ControlServerTestCase,
        DaemonFixture,
        make_pubkey,
        read_sse_event,
        wait_until,
    )
except ModuleNotFoundError:
    from tests.control_server_test_helpers import (
        ControlServerTestCase,
        DaemonFixture,
        make_pubkey,
        read_sse_event,
        wait_until,
    )


class TestControlServerSse(ControlServerTestCase):
    def test_sse_live_replay_ping_and_global_cap(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--ping-interval-sec", "1", "--max-sse-clients", "2"]
        )
        self.fix.start()

        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "dev-a", "wg_p2p_pubkey": make_pubkey(1)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        st, _, r2 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "dev-b", "wg_p2p_pubkey": make_pubkey(2)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        # Connect dev-a SSE and validate headers & initial snapshot.
        st, hdrs, sock_a, fp_a = self.fix.open_sse(
            r1["bearer_token"], request_id="sse-req-1"
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("content-type"), "text/event-stream")
        self.assertEqual(hdrs.get("content-encoding"), "identity")
        self.assertIn("no-store", hdrs.get("cache-control", ""))
        self.assertIn("no-cache", hdrs.get("cache-control", ""))
        self.assertEqual(hdrs.get("x-accel-buffering"), "no")

        ev_id, ev_name, snap, is_ping = read_sse_event(fp_a)
        self.assertFalse(is_ping)
        self.assertEqual(ev_name, "snapshot")
        self.assertEqual(ev_id, r2["revision"])
        self.assertEqual(len(snap["peers"]), 2)

        # Connect dev-b SSE with matching Last-Event-ID -> gets ping.
        st, _, sock_b, fp_b = self.fix.open_sse(
            r2["bearer_token"], last_event_id=str(ev_id)
        )
        self.assertEqual(st, 200)
        _, _, _, got_ping = read_sse_event(fp_b, timeout_sec=3.0)
        self.assertTrue(got_ping)

        # 3rd concurrent SSE rejected with 503 (--max-sse-clients 2).
        st, _, sock_c, fp_c = self.fix.open_sse(r1["bearer_token"])
        body_c = json.loads(fp_c.read().decode("utf-8"))
        fp_c.close()
        sock_c.close()
        self.assertEqual(st, 503)
        self.assertEqual(body_c["error"], "too_many_clients")
        self.assertEqual(
            body_c["message"], "Maximum SSE client limit reached"
        )

        # Live endpoint update pushes snapshot to both streams.
        st, _, ep = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_ip": "198.51.100.55", "endpoint_port": 11135},
            bearer=r2["bearer_token"],
        )
        self.assertEqual(st, 200)

        while True:
            id_a, name_a, data_a, ping_a = read_sse_event(fp_a, timeout_sec=3.0)
            if not ping_a:
                break
        self.assertEqual(name_a, "snapshot")
        self.assertEqual(id_a, ep["revision"])
        peers_by_id = {p["device_id"]: p for p in data_a["peers"]}
        self.assertEqual(peers_by_id["dev-b"]["endpoint_ip"], "198.51.100.55")
        self.assertEqual(peers_by_id["dev-b"]["endpoint_port"], 11135)

        # Stale Last-Event-ID=0 triggers immediate snapshot after closing dev-b.
        fp_b.close()
        sock_b.close()
        reopened: Dict[str, object] = {}

        def _try_reopen_sse() -> bool:
            st_r, _, s_r, f_r = self.fix.open_sse(
                r2["bearer_token"], last_event_id="0"
            )
            if st_r == 200:
                reopened["sock"] = s_r
                reopened["fp"] = f_r
                return True
            f_r.close()
            s_r.close()
            self.assertEqual(st_r, 503)
            return False

        wait_until(
            _try_reopen_sse,
            timeout=5.0,
            interval=0.05,
            desc="closed dev-b SSE slot to be reaped",
        )
        sock_b2 = reopened["sock"]
        fp_b2 = reopened["fp"]
        id_b2, name_b2, data_b2, ping_b2 = read_sse_event(
            fp_b2, timeout_sec=3.0
        )
        self.assertFalse(ping_b2)
        self.assertEqual(name_b2, "snapshot")
        self.assertEqual(id_b2, ep["revision"])

        fp_a.close()
        sock_a.close()
        fp_b2.close()
        sock_b2.close()
        self.fix.stop()

    def test_sse_sighup_under_credentials_directory(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--ping-interval-sec", "1", "--max-sse-clients", "2"]
        )
        self.fix.start()

        st, _, r2 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "dev-b", "wg_p2p_pubkey": make_pubkey(2)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        st, _, sock_b, fp_b = self.fix.open_sse(r2["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(fp_b, timeout_sec=3.0)

        # Under CREDENTIALS_DIRECTORY, SIGHUP keeps snapshot & logs warning.
        new_ctrl = "rotated-control-secret-789"
        tmp_ctrl = self.fix.dir / "control_secret.tmp"
        tmp_ctrl.write_text(new_ctrl + "\n", encoding="utf-8")
        os.replace(tmp_ctrl, self.fix.control_file)
        self.fix.proc.send_signal(signal.SIGHUP)
        self.fix.wait_for_stderr("CREDENTIALS_DIRECTORY", timeout=5.0)

        st, _, _ = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_ip": "198.51.100.56", "endpoint_port": 11136},
            bearer=r2["bearer_token"],
            control_secret=new_ctrl,
        )
        self.assertEqual(st, 403)
        st, _, ep2 = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_ip": "198.51.100.56", "endpoint_port": 11136},
            bearer=r2["bearer_token"],
        )
        self.assertEqual(st, 200)
        while True:
            id_s, _, data_s, ping_s = read_sse_event(fp_b, timeout_sec=3.0)
            if not ping_s and id_s == ep2["revision"]:
                break
        peers_s = {p["device_id"]: p for p in data_s["peers"]}
        self.assertEqual(peers_s["dev-b"]["endpoint_ip"], "198.51.100.56")

        fp_b.close()
        sock_b.close()
        self.fix.stop()

    def test_sse_remove_eviction(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--ping-interval-sec", "1", "--max-sse-clients", "2"]
        )
        self.fix.start()

        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "dev-a", "wg_p2p_pubkey": make_pubkey(1)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        st, _, r2 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "dev-b", "wg_p2p_pubkey": make_pubkey(2)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        st, _, sock_a, fp_a = self.fix.open_sse(r1["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(fp_a, timeout_sec=3.0)

        st, _, sock_b, fp_b = self.fix.open_sse(r2["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(fp_b, timeout_sec=3.0)

        # Local --remove drops dev-a's SSE stream and notifies dev-b.
        rev_res = subprocess.run(
            [self.fix.bin_path, "--db", self.fix.db_path, "--remove", "dev-a"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("dev-a", rev_res.stdout)

        with self.assertRaises(EOFError):
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                read_sse_event(fp_a, timeout_sec=1.5)

        while True:
            _, _, data_b, ping_b = read_sse_event(fp_b, timeout_sec=3.5)
            if not ping_b and len(data_b["peers"]) == 1:
                break
        self.assertEqual(data_b["peers"][0]["device_id"], "dev-b")

        st, _, _ = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_ip": "198.51.100.99", "endpoint_port": 443},
            bearer=r1["bearer_token"],
        )
        self.assertEqual(st, 401)

        fp_a.close()
        sock_a.close()
        fp_b.close()
        sock_b.close()
        self.fix.stop()

    def test_sse_max_age(self) -> None:
        # --sse-max-age-sec recycles stream cleanly.
        self.fix = DaemonFixture(
            extra_args=["--sse-max-age-sec", "1", "--ping-interval-sec", "10"]
        )
        self.fix.start()
        st, _, reg = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "age-dev", "wg_p2p_pubkey": make_pubkey(10)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        st, _, sock, fp = self.fix.open_sse(reg["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(fp, timeout_sec=2.0)
        with self.assertRaises(EOFError):
            read_sse_event(fp, timeout_sec=3.0)
        fp.close()
        sock.close()
        self.fix.stop()

    def test_sse_slow_consumer_drop(self) -> None:
        # Slow subscriber past max_sse_queue_bytes is closed directly.
        self.fix = DaemonFixture(
            extra_args=[
                "--max-sse-queue-bytes",
                "8192",
                "--ping-interval-sec",
                "0",
                "--rate-limit-rps",
                "5000",
                "--rate-limit-burst",
                "5000",
            ]
        )
        self.fix.start()
        toks = []
        for i in range(1, 12):
            st, _, reg = self.fix.request(
                "POST",
                "/v1/register",
                body={
                    "device_id": f"peer-{i:02d}",
                    "wg_p2p_pubkey": make_pubkey(i),
                },
                bearer=self.fix.boot_secret,
            )
            self.assertEqual(st, 200)
            toks.append(reg["bearer_token"])

        st, _, slow_sock, slow_fp = self.fix.open_sse(toks[0], rcvbuf=4096)
        self.assertEqual(st, 200)
        # Do not drain slow_fp; flood snapshots until queue overflows.
        for n in range(500):
            self.fix.request(
                "POST",
                "/v1/endpoint",
                body={
                    "endpoint_ip": "198.51.100.77",
                    "endpoint_port": 10000 + (n % 5000),
                },
                bearer=toks[1],
            )
        # Expect EOF (never an HTTP 429 JSON error mid-stream).
        chunks = []
        slow_sock.settimeout(2.0)
        while True:
            try:
                data = slow_fp.read(65536)
            except socket.timeout:
                self.fail("Slow SSE subscriber was not disconnected cleanly")
            if not data:
                break
            chunks.append(data)
        raw_tail = b"".join(chunks)
        self.assertNotIn(b"HTTP/1.1 429", raw_tail)
        slow_fp.close()
        slow_sock.close()
        self.fix.stop()

    def test_sse_per_client_rate_limit(self) -> None:
        # Rate limiter triggers 429 per client without starving other peers.
        self.fix = DaemonFixture(
            extra_args=["--rate-limit-rps", "0.5", "--rate-limit-burst", "3"]
        )
        self.fix.start()
        st, _, reg_a = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "rl-dev-a", "wg_p2p_pubkey": make_pubkey(91)},
            headers={"X-Real-IP": "198.51.100.11"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        st, _, reg_b = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "rl-dev-b", "wg_p2p_pubkey": make_pubkey(92)},
            headers={"X-Real-IP": "198.51.100.22"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        statuses = []
        for n in range(5):
            st, _, _ = self.fix.request(
                "POST",
                "/v1/endpoint",
                body={
                    "endpoint_ip": "198.51.100.11",
                    "endpoint_port": 52000 + n,
                },
                headers={"X-Real-IP": "198.51.100.11"},
                bearer=reg_a["bearer_token"],
            )
            statuses.append(st)
        self.assertIn(429, statuses)

        # Client A rotating X-Real-IP still hits per-device 429 after burst.
        rot_statuses = []
        for n in range(4):
            st, _, _ = self.fix.request(
                "POST",
                "/v1/endpoint",
                body={
                    "endpoint_ip": "198.51.100.11",
                    "endpoint_port": 52100 + n,
                },
                headers={"X-Real-IP": f"198.51.100.{50 + n}"},
                bearer=reg_a["bearer_token"],
            )
            rot_statuses.append(st)
        self.assertIn(429, rot_statuses)

        # Client B remains unaffected on /v1/endpoint and /v1/events.
        st, _, _ = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_ip": "198.51.100.22", "endpoint_port": 52200},
            headers={"X-Real-IP": "198.51.100.22"},
            bearer=reg_b["bearer_token"],
        )
        self.assertEqual(st, 200)
        st, _, sse_sock, sse_fp = self.fix.open_sse(
            reg_b["bearer_token"],
            headers={"X-Real-IP": "198.51.100.22"},
        )
        self.assertEqual(st, 200)
        sse_fp.close()
        sse_sock.close()
        self.fix.stop()

    def test_sse_connected_and_revoke(self) -> None:
        self.fix = DaemonFixture(extra_env={"P2P_PORT": "41234"})
        self.fix.start()
        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "node-a",
                "wg_p2p_pubkey": make_pubkey(41),
                "endpoint_ip": "198.51.100.11",
                "endpoint_port": 41234,
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        # Matching Last-Event-ID immediately flushes ': connected' ping/comment.
        st, _, sock, fp = self.fix.open_sse(
            r1["bearer_token"], last_event_id=str(r1["revision"])
        )
        self.assertEqual(st, 200)
        _, _, _, is_ping = read_sse_event(fp, timeout_sec=2.0)
        fp.close()
        sock.close()
        self.assertTrue(is_ping)
        self.fix.stop()

        # Starting with P2P_PORT=0 clears endpoints and bumps revision.
        self.fix.extra_env["P2P_PORT"] = "0"
        self.fix.start()
        st, _, sock, fp = self.fix.open_sse(r1["bearer_token"])
        self.assertEqual(st, 200)
        _, _, edata, _ = read_sse_event(fp, timeout_sec=2.0)
        fp.close()
        sock.close()
        self.assertIsNone(edata["p2p_port"])
        self.assertIsNone(edata["peers"][0]["endpoint_ip"])
        self.fix.stop()

        # --remove refuses missing DB without creating it.
        missing_db = str(self.fix.dir / "does_not_exist.db")
        rc_miss = subprocess.run(
            [self.fix.bin_path, "--db", missing_db, "--remove", "node-a"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(rc_miss.returncode, 0)
        self.assertFalse(os.path.exists(missing_db))

        # --revoke is deleted and rejected as unknown argument.
        rc_rev = subprocess.run(
            [self.fix.bin_path, "--db", self.fix.db_path, "--revoke", "node-a"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(rc_rev.returncode, 0)

        # --remove succeeds once, fails on repeat, and frees IP for reuse.
        r_one = subprocess.run(
            [self.fix.bin_path, "--db", self.fix.db_path, "--remove", "node-a"],
            capture_output=True,
            text=True,
            check=True,
        )
        out_one = json.loads(r_one.stdout)
        self.assertEqual(out_one["removed"], "node-a")
        self.assertEqual(out_one["assigned_ip"], "198.19.240.2")
        r_two = subprocess.run(
            [self.fix.bin_path, "--db", self.fix.db_path, "--remove", "node-a"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(r_two.returncode, 0)

        self.fix.start()
        st, _, reused = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "node-a",
                "wg_p2p_pubkey": make_pubkey(91),
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        self.assertEqual(reused["assigned_ip"], "198.19.240.2")
        self.fix.stop()

    def test_sse_shared_frame_cache_reconnect_and_zero_client_mutations(
        self,
    ) -> None:
        self.fix = DaemonFixture(
            extra_args=[
                "--rate-limit-rps",
                "0",
                "--ping-interval-sec",
                "0",
            ]
        )
        self.fix.start()

        tokens = []
        for idx in range(1, 7):
            st, _, reg = self.fix.request(
                "POST",
                "/v1/register",
                body={
                    "device_id": f"cache-peer-{idx}",
                    "wg_p2p_pubkey": make_pubkey(100 + idx),
                    "endpoint_ip": f"198.51.100.{idx}",
                    "endpoint_port": 40000 + idx,
                },
                bearer=self.fix.boot_secret,
            )
            self.assertEqual(st, 200)
            tokens.append(reg["bearer_token"])

        # Mutations with zero SSE clients succeed and advance revision.
        st, _, ep0 = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={
                "endpoint_ip": "198.51.100.50",
                "endpoint_port": 45000,
            },
            bearer=tokens[0],
        )
        self.assertEqual(st, 200)
        rev_after_ep = ep0["revision"]

        st, _, unreg = self.fix.request(
            "POST",
            "/v1/unregister",
            bearer=tokens[5],
        )
        self.assertEqual(st, 200)
        rev_cur = unreg["revision"]
        self.assertGreater(rev_cur, rev_after_ep)

        # Unregistered token is rejected on /v1/events.
        st, _, s_bad, f_bad = self.fix.open_sse(tokens[5])
        self.assertEqual(st, 401)
        f_bad.close()
        s_bad.close()

        # Reconnect storm at unchanged revision returns identical snapshots.
        streams = []
        snapshots = []
        for tok in tokens[:4]:
            st, _, sock, fp = self.fix.open_sse(tok)
            self.assertEqual(st, 200)
            eid, ename, payload, is_comment = read_sse_event(
                fp, timeout_sec=2.0
            )
            self.assertFalse(is_comment)
            self.assertEqual(eid, rev_cur)
            self.assertEqual(ename, "snapshot")
            snapshots.append(payload)
            streams.append((sock, fp))

        for payload in snapshots[1:]:
            self.assertEqual(payload, snapshots[0])
        self.assertEqual(len(snapshots[0]["peers"]), 5)

        # Matching Last-Event-ID returns ': connected\n\n'.
        st, _, sock_match, fp_match = self.fix.open_sse(
            tokens[4], last_event_id=str(rev_cur)
        )
        self.assertEqual(st, 200)
        eid, ename, payload, is_comment = read_sse_event(
            fp_match, timeout_sec=2.0
        )
        self.assertTrue(is_comment)
        self.assertIsNone(eid)
        self.assertIsNone(ename)
        self.assertIsNone(payload)
        streams.append((sock_match, fp_match))

        # Subsequent endpoint update invalidates cache and broadcasts to all.
        st, _, ep1 = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={
                "endpoint_ip": "198.51.100.51",
                "endpoint_port": 45001,
            },
            bearer=tokens[0],
        )
        self.assertEqual(st, 200)
        new_rev = ep1["revision"]
        self.assertGreater(new_rev, rev_cur)

        for _, fp in streams:
            eid, ename, payload, is_comment = read_sse_event(
                fp, timeout_sec=2.0
            )
            self.assertFalse(is_comment)
            self.assertEqual(eid, new_rev)
            self.assertEqual(ename, "snapshot")
            by_id = {p["device_id"]: p for p in payload["peers"]}
            self.assertEqual(
                by_id["cache-peer-1"]["endpoint_ip"], "198.51.100.51"
            )
            self.assertEqual(by_id["cache-peer-1"]["endpoint_port"], 45001)

        for sock, fp in streams:
            fp.close()
            sock.close()
        self.fix.stop()

    def test_sse_per_device_503_message_below_global_cap(self) -> None:
        self.fix = DaemonFixture(extra_args=["--max-sse-clients", "4"])
        self.fix.start()

        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "dev-per-cap", "wg_p2p_pubkey": make_pubkey(41)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        st1, _, s1, fp1 = self.fix.open_sse(r1["bearer_token"])
        st2, _, s2, fp2 = self.fix.open_sse(r1["bearer_token"])
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)

        st3, _, s3, fp3 = self.fix.open_sse(r1["bearer_token"])
        body3 = json.loads(fp3.read().decode("utf-8"))
        fp3.close()
        s3.close()
        self.assertEqual(st3, 503)
        self.assertEqual(body3["schema_version"], 1)
        self.assertEqual(body3["error"], "too_many_clients")
        self.assertEqual(
            body3["message"], "Maximum SSE streams per device reached"
        )

        fp1.close()
        s1.close()
        fp2.close()
        s2.close()
        self.fix.stop()


if __name__ == "__main__":
    unittest.main()
