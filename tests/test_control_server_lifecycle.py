#!/usr/bin/env python3
"""Lifecycle, signals, SQLite contention, CLI, and sd_notify tests."""

from __future__ import annotations

import os
import signal
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Dict

try:
    from control_server_test_helpers import (
        ControlServerTestCase,
        DaemonFixture,
        make_pubkey,
        read_sse_event,
        resolve_binary,
        wait_until,
    )
except ModuleNotFoundError:
    from tests.control_server_test_helpers import (
        ControlServerTestCase,
        DaemonFixture,
        make_pubkey,
        read_sse_event,
        resolve_binary,
        wait_until,
    )


class TestControlServerLifecycle(ControlServerTestCase):
    def test_sighup_skips_reload_with_credentials_directory(self) -> None:
        self.fix = DaemonFixture()
        cred_dir = str(self.fix.dir / "creds")
        os.makedirs(cred_dir, exist_ok=True)
        with open(os.path.join(cred_dir, "bootstrap_secret"), "w") as f:
            f.write(self.fix.boot_secret + "\n")
        with open(os.path.join(cred_dir, "control_secret"), "w") as f:
            f.write(self.fix.control_secret + "\n")
        self.fix.extra_env["CREDENTIALS_DIRECTORY"] = cred_dir
        self.fix.start()
        self.assertIsNotNone(self.fix.proc)
        os.kill(self.fix.proc.pid, signal.SIGHUP)
        self.fix.wait_for_stderr("CREDENTIALS_DIRECTORY", timeout=5.0)
        st, _, _ = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "cred-node", "wg_p2p_pubkey": make_pubkey(42)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        rc = self.fix.stop()
        self.assertEqual(rc, 0)
        self.assertIn("CREDENTIALS_DIRECTORY", self.fix.stderr_text())

    def test_event_loop_responsive_during_sqlite_lock_contention(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--rate-limit-rps", "0", "--ping-interval-sec", "0"]
        )
        self.fix.start()

        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "lock-dev-1", "wg_p2p_pubkey": make_pubkey(71)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        st, _, r2 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "lock-dev-2", "wg_p2p_pubkey": make_pubkey(72)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        st, _, sse_sock, sse_fp = self.fix.open_sse(r1["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(sse_fp, timeout_sec=2.0)

        # Hold an external SQLite write lock so the server's DB write waits.
        lock_conn = sqlite3.connect(
            self.fix.db_path, isolation_level=None, check_same_thread=False
        )
        lock_conn.execute("BEGIN IMMEDIATE;")
        write_result: Dict[str, object] = {}
        writer_sent = threading.Event()

        def run_blocking_write() -> None:
            try:
                wst, _, wbody = self.fix.request(
                    "POST",
                    "/v1/endpoint",
                    body={
                        "endpoint_ip": "198.51.100.88",
                        "endpoint_port": 41234,
                    },
                    bearer=r2["bearer_token"],
                    on_sent=writer_sent,
                )
                write_result["status"] = wst
                write_result["body"] = wbody
            except Exception as exc:  # pragma: no cover - surfaced by assert
                write_result["error"] = exc

        writer = threading.Thread(target=run_blocking_write)
        writer.start()
        wait_until(
            writer_sent.is_set,
            timeout=5.0,
            desc="blocking /v1/endpoint request to be sent",
        )

        try:
            # While the DB worker is blocked on SQLite's write lock, the
            # io_context event loop must stay responsive for non-DB work.
            t0 = time.monotonic()
            st, _, _ = self.fix.request(
                "POST",
                "/v1/register",
                body=b"{}",
                control_secret="wrong-secret",
            )
            self.assertEqual(st, 403)
            st, _, _ = self.fix.request(
                "POST",
                "/v1/register",
                body={"device_id": "x", "wg_p2p_pubkey": make_pubkey(73)},
                bearer="wrong-boot",
            )
            self.assertEqual(st, 403)
            st, _, _ = self.fix.request(
                "GET", "/v1/unknown", bearer="irrelevant"
            )
            self.assertEqual(st, 404)
            st, _, _ = self.fix.request(
                "GET", "/v1/register", bearer=self.fix.boot_secret
            )
            self.assertEqual(st, 405)
            elapsed = time.monotonic() - t0
            self.assertLess(
                elapsed,
                1.5,
                f"Event loop stalled ({elapsed:.3f}s) during SQLite lock wait",
            )
            self.assertTrue(writer.is_alive())

            # Exercise SIGHUP sync_from_db coalescing while worker is busy.
            self.assertIsNotNone(self.fix.proc)
            self.fix.proc.send_signal(signal.SIGHUP)
            self.fix.proc.send_signal(signal.SIGHUP)
        finally:
            lock_conn.execute("COMMIT;")
            lock_conn.close()

        writer.join(timeout=5.0)
        self.assertFalse(writer.is_alive())
        self.assertNotIn("error", write_result)
        self.assertEqual(write_result.get("status"), 200)

        # Confirm the SSE client receives the broadcast after lock release.
        _, ev_name, snap, is_ping = read_sse_event(sse_fp, timeout_sec=3.0)
        self.assertFalse(is_ping)
        self.assertEqual(ev_name, "snapshot")
        peers = {p["device_id"]: p for p in snap["peers"]}
        self.assertEqual(peers["lock-dev-2"]["endpoint_ip"], "198.51.100.88")
        self.assertEqual(peers["lock-dev-2"]["endpoint_port"], 41234)

        sse_fp.close()
        sse_sock.close()
        self.fix.stop()

    def test_sigterm_shutdown_with_inflight_db_and_active_sse(self) -> None:
        self.fix = DaemonFixture(
            extra_args=["--ping-interval-sec", "1", "--rate-limit-rps", "0"]
        )
        self.fix.start()

        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "shut-dev-1", "wg_p2p_pubkey": make_pubkey(81)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        st, _, r2 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "shut-dev-2", "wg_p2p_pubkey": make_pubkey(82)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        st, _, s1, f1 = self.fix.open_sse(r1["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(f1, timeout_sec=2.0)

        st, _, s2, f2 = self.fix.open_sse(r2["bearer_token"])
        self.assertEqual(st, 200)
        read_sse_event(f2, timeout_sec=2.0)

        lock_conn = sqlite3.connect(
            self.fix.db_path, isolation_level=None, check_same_thread=False
        )
        lock_conn.execute("BEGIN IMMEDIATE;")

        def fire_inflight(fn) -> None:
            try:
                fn()
            except Exception:
                pass

        sent_events = [threading.Event() for _ in range(3)]
        threads = [
            threading.Thread(
                target=fire_inflight,
                args=(
                    lambda ev=sent_events[0]: self.fix.request(
                        "POST",
                        "/v1/endpoint",
                        body={
                            "endpoint_ip": "198.51.100.90",
                            "endpoint_port": 41235,
                        },
                        bearer=r1["bearer_token"],
                        on_sent=ev,
                    ),
                ),
            ),
            threading.Thread(
                target=fire_inflight,
                args=(
                    lambda ev=sent_events[1]: self.fix.request(
                        "POST",
                        "/v1/register",
                        body={
                            "device_id": "shut-dev-3",
                            "wg_p2p_pubkey": make_pubkey(83),
                        },
                        bearer=self.fix.boot_secret,
                        on_sent=ev,
                    ),
                ),
            ),
            threading.Thread(
                target=fire_inflight,
                args=(
                    lambda ev=sent_events[2]: (
                        lambda res: (res[3].close(), res[2].close())
                    )(self.fix.open_sse(r2["bearer_token"], on_sent=ev)),
                ),
            ),
        ]
        for t in threads:
            t.start()
        try:
            wait_until(
                lambda: all(ev.is_set() for ev in sent_events),
                timeout=5.0,
                desc="in-flight requests to be sent",
            )
            self.assertIsNotNone(self.fix.proc)
            self.fix.proc.send_signal(signal.SIGTERM)

            def _listener_closed() -> bool:
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                probe.settimeout(0.2)
                try:
                    probe.connect(self.fix.sock_path)
                    return False
                except OSError:
                    return True
                finally:
                    probe.close()

            wait_until(
                _listener_closed,
                timeout=5.0,
                desc="daemon listener to close on SIGTERM",
            )
        finally:
            lock_conn.execute("COMMIT;")
            lock_conn.close()

        # Daemon must drain worker thread and exit 0 cleanly under ASan/UBSan.
        self.fix.stop()
        for t in threads:
            t.join(timeout=3.0)
        f1.close()
        s1.close()
        f2.close()
        s2.close()

    def test_cli_missing_value_messages_preserved(self) -> None:
        binary = resolve_binary()
        flag_cases = [
            ("--dns-domain", "bad.local"),
            ("--p2p-port", "70000"),
            ("--max-sse-clients", "0"),
            ("--max-sse-queue-bytes", "512"),
            ("--ping-interval-sec", "-1"),
            ("--sse-max-age-sec", "-1"),
            ("--rate-limit-rps", "-0.5"),
            ("--rate-limit-burst", "0.5"),
        ]
        for flag, bad_val in flag_cases:
            with self.subTest(flag=flag, mode="missing"):
                proc = subprocess.run(
                    [binary, flag],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(f"Missing value for {flag}", proc.stderr)
                self.assertNotIn(f"Invalid {flag}", proc.stderr)
            with self.subTest(flag=flag, mode="invalid"):
                proc = subprocess.run(
                    [binary, flag, bad_val],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(f"Invalid {flag}", proc.stderr)

    def test_cli_help_stdout_and_numeric_flag_ranges(self) -> None:
        binary = resolve_binary()
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                proc = subprocess.run(
                    [binary, flag],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(proc.stderr, "")
                out = proc.stdout
                for expected in (
                    "/var/lib/gcm-control/control.db",
                    "gcm.internal",
                    "1.1.1.1@853#cloudflare-dns.com",
                    "9.9.9.9@853#dns.quad9.net",
                    "default: 128",
                    "default: 262144",
                    "default: 0",
                    "default: 20",
                    "default: 30.0",
                    "--rate-limit-rps <float>",
                    "(0=off, default: 10.0)",
                    "/run/gcm-control/control.sock",
                    "198.19.240.0/24",
                    "CREDENTIALS_DIRECTORY",
                    "DNS_DOMAIN",
                    "DNS_UPSTREAMS",
                    "P2P_PORT",
                    "SUBNET",
                ):
                    self.assertIn(expected, out)

        range_cases = [
            ("--max-sse-clients", "0", "(min 1)"),
            ("--ping-interval-sec", "-1", "(min 0)"),
            ("--sse-max-age-sec", "-1", "(min 0)"),
            ("--rate-limit-rps", "-0.5", "(min 0)"),
            ("--rate-limit-burst", "0.5", "(min 1)"),
        ]
        for flag, bad_val, expected_range in range_cases:
            with self.subTest(flag=flag, bad_val=bad_val):
                proc = subprocess.run(
                    [binary, flag, bad_val],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stdout, "")
                self.assertIn(f"Invalid {flag} {expected_range}", proc.stderr)

    def test_systemd_notify_ready_and_stopping_filesystem(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gcm-notify-") as notify_dir:
            notify_path = str(Path(notify_dir) / "notify.sock")
            notify_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                notify_sock.bind(notify_path)
                notify_sock.settimeout(5.0)
                self.fix = DaemonFixture(
                    extra_env={"NOTIFY_SOCKET": notify_path}
                )
                self.fix.start()

                ready_msg = notify_sock.recv(1024)
                self.assertEqual(ready_msg, b"READY=1")

                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    probe.connect(self.fix.sock_path)
                finally:
                    probe.close()

                st, _, _ = self.fix.request(
                    "POST",
                    "/v1/register",
                    body={
                        "device_id": "dev-notify-fs",
                        "wg_p2p_pubkey": make_pubkey(61),
                    },
                    bearer=self.fix.boot_secret,
                )
                self.assertEqual(st, 200)

                self.fix.stop()
                stopping_msg = notify_sock.recv(1024)
                self.assertEqual(stopping_msg, b"STOPPING=1")
            finally:
                notify_sock.close()

    def test_systemd_notify_ready_and_stopping_abstract(self) -> None:
        abstract_name = f"gcm-notify-{os.getpid()}-{time.monotonic_ns()}"
        notify_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            notify_sock.bind("\0" + abstract_name)
            notify_sock.settimeout(5.0)
            self.fix = DaemonFixture(
                extra_env={"NOTIFY_SOCKET": "@" + abstract_name}
            )
            self.fix.start()

            ready_msg = notify_sock.recv(1024)
            self.assertEqual(ready_msg, b"READY=1")

            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.connect(self.fix.sock_path)
            finally:
                probe.close()

            self.fix.stop()
            stopping_msg = notify_sock.recv(1024)
            self.assertEqual(stopping_msg, b"STOPPING=1")
        finally:
            notify_sock.close()

    def test_systemd_notify_missing_or_invalid_nonfatal(self) -> None:
        cases = [
            ("unset", None),
            ("empty", ""),
            ("unreachable", "/nonexistent/gcm-notify-unreachable.sock"),
            ("invalid_prefix", "relative/notify.sock"),
            ("too_long", "/" + "a" * 200),
        ]
        saved_notify = os.environ.pop("NOTIFY_SOCKET", None)
        try:
            for name, value in cases:
                with self.subTest(case=name):
                    extra_env = (
                        {} if value is None else {"NOTIFY_SOCKET": value}
                    )
                    fix = DaemonFixture(extra_env=extra_env)
                    try:
                        fix.start()
                        probe = socket.socket(
                            socket.AF_UNIX, socket.SOCK_STREAM
                        )
                        try:
                            probe.connect(fix.sock_path)
                        finally:
                            probe.close()
                        fix.stop()
                    finally:
                        fix.cleanup()
        finally:
            if saved_notify is not None:
                os.environ["NOTIFY_SOCKET"] = saved_notify


if __name__ == "__main__":
    unittest.main()
