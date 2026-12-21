#!/usr/bin/env python3
"""Integration test suite for control-server gcm-control daemon."""

from __future__ import annotations

import base64
import http.client
import json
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
from typing import Callable, Dict, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
ASAN_BIN = REPO_ROOT / "control-server" / "gcm-control-asan"
NORM_BIN = REPO_ROOT / "control-server" / "gcm-control"


def resolve_binary() -> str:
    override = os.environ.get("GCM_CONTROL_BIN")
    if override:
        return override
    if ASAN_BIN.exists():
        return str(ASAN_BIN)
    return str(NORM_BIN)


def make_pubkey(tag: int) -> str:
    raw = bytearray(((tag * 41 + i) & 0xFF) for i in range(32))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    return base64.b64encode(bytes(raw)).decode("ascii")


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection over AF_UNIX stream socket."""

    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def read_sse_event(
    fp, timeout_sec: float = 4.0
) -> Tuple[Optional[int], Optional[str], Optional[dict], bool]:
    """Read next SSE frame or comment from an open HTTP stream socket."""
    sock = getattr(fp, "_sock", None) or getattr(
        getattr(fp, "raw", None), "_sock", None
    )
    if sock is not None:
        sock.settimeout(timeout_sec)

    event_id: Optional[int] = None
    event_name: Optional[str] = None
    data_lines = []
    saw_comment = False

    while True:
        raw_line = fp.readline()
        if not raw_line:
            raise EOFError("SSE stream closed")
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            if saw_comment and not data_lines and event_name is None:
                return None, None, None, True
            if data_lines or event_name is not None or event_id is not None:
                payload = (
                    json.loads("\n".join(data_lines)) if data_lines else None
                )
                return event_id, event_name, payload, False
            continue
        if line.startswith(":"):
            saw_comment = True
            continue
        if line.startswith("id:"):
            event_id = int(line[3:].strip())
        elif line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip())


def wait_until(
    predicate: Callable[[], object],
    timeout: float = 5.0,
    interval: float = 0.02,
    desc: str = "condition",
) -> None:
    """Poll predicate at short intervals until truthy or timeout expires."""
    deadline = time.monotonic() + timeout
    while True:
        if predicate():
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout:.2f}s waiting for {desc}"
            )
        time.sleep(interval)


class DaemonFixture:
    def __init__(
        self,
        extra_args: Optional[list] = None,
        extra_env: Optional[dict] = None,
    ) -> None:
        self.tmpdir = tempfile.TemporaryDirectory(prefix="gcm-ctrl-test-")
        self.dir = Path(self.tmpdir.name)
        self.sock_path = str(self.dir / "control.sock")
        self.db_path = str(self.dir / "control.db")
        self.control_file = self.dir / "control_secret"
        self.boot_file = self.dir / "bootstrap_secret"
        self.control_secret = "control-secret-value-123"
        self.boot_secret = "boot-secret-value-456"
        self.control_file.write_text(
            self.control_secret + "\n", encoding="utf-8"
        )
        self.boot_file.write_text(self.boot_secret + "\n", encoding="utf-8")
        self.bin_path = resolve_binary()
        self.extra_args = extra_args or []
        self.extra_env = dict(extra_env or {})
        self.proc: Optional[subprocess.Popen] = None
        self._stderr_lock = threading.Lock()
        self._stderr_chunks: list[str] = []
        self._stderr_thread: Optional[threading.Thread] = None

    def _drain_stderr(self, pipe) -> None:
        try:
            while True:
                line = pipe.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace")
                with self._stderr_lock:
                    self._stderr_chunks.append(text)
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def stderr_text(self) -> str:
        with self._stderr_lock:
            return "".join(self._stderr_chunks)

    def wait_for_stderr(self, needle: str, timeout: float = 5.0) -> None:
        wait_until(
            lambda: needle in self.stderr_text(),
            timeout=timeout,
            desc=f"daemon stderr containing {needle!r}",
        )

    def start(self) -> None:
        cmd = [
            self.bin_path,
            "--socket",
            self.sock_path,
            "--db",
            self.db_path,
            *self.extra_args,
        ]
        env = os.environ.copy()
        env["CREDENTIALS_DIRECTORY"] = str(self.dir)
        env.update(self.extra_env)
        with self._stderr_lock:
            self._stderr_chunks = []
        self.proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(self.proc.stderr,),
            daemon=True,
        )
        self._stderr_thread.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                if self.proc.stdout is not None:
                    self.proc.stdout.close()
                if self._stderr_thread is not None:
                    self._stderr_thread.join(timeout=2.0)
                raise RuntimeError(
                    f"gcm-control exited early ({self.proc.returncode}): "
                    f"{self.stderr_text()}"
                )
            if os.path.exists(self.sock_path):
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    probe.connect(self.sock_path)
                    return
                except OSError:
                    pass
                finally:
                    probe.close()
            time.sleep(0.02)
        raise TimeoutError("Timed out waiting for control socket")

    def stop(self) -> int:
        if self.proc is None:
            return 0
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                rc = self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                rc = self.proc.wait(timeout=2.0)
        else:
            rc = self.proc.returncode
        if self.proc.stdout is not None:
            self.proc.stdout.close()
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=2.0)
            self._stderr_thread = None
        stderr_data = self.stderr_text()
        self.proc = None
        if rc != 0:
            raise AssertionError(
                f"gcm-control exited with {rc}, stderr:\n{stderr_data}"
            )
        return rc

    def cleanup(self) -> None:
        try:
            if self.proc is not None and self.proc.poll() is None:
                self.stop()
        finally:
            self.tmpdir.cleanup()

    def request(
        self,
        method: str,
        path: str,
        body: Optional[object] = None,
        headers: Optional[Dict[str, str]] = None,
        control_secret: Optional[str] = None,
        bearer: Optional[str] = None,
        on_sent: Optional[threading.Event] = None,
        timeout: float = 5.0,
    ) -> Tuple[int, Dict[str, str], dict]:
        hdrs: Dict[str, str] = {}
        if control_secret is not None:
            hdrs["X-Control-Secret"] = control_secret
        else:
            hdrs["X-Control-Secret"] = self.control_secret
        if bearer is not None:
            hdrs["Authorization"] = f"Bearer {bearer}"
        if headers:
            hdrs.update(headers)

        raw_body: Optional[bytes] = None
        if isinstance(body, (bytes, bytearray)):
            raw_body = bytes(body)
        elif body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")

        conn = UnixHTTPConnection(self.sock_path, timeout=timeout)
        try:
            try:
                conn.request(method, path, body=raw_body, headers=hdrs)
            except BrokenPipeError:
                pass
            finally:
                if on_sent is not None:
                    on_sent.set()
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            payload = resp.read().decode("utf-8")
            return resp.status, resp_headers, json.loads(payload)
        finally:
            conn.close()

    def open_sse(
        self,
        bearer: str,
        last_event_id: Optional[str] = None,
        request_id: Optional[str] = None,
        rcvbuf: Optional[int] = None,
        headers: Optional[Dict[str, str]] = None,
        on_sent: Optional[threading.Event] = None,
    ) -> Tuple[int, Dict[str, str], socket.socket, object]:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if rcvbuf is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        sock.settimeout(5.0)
        sock.connect(self.sock_path)

        lines = [
            "GET /v1/events HTTP/1.1",
            "Host: localhost",
            f"X-Control-Secret: {self.control_secret}",
            f"Authorization: Bearer {bearer}",
        ]
        if last_event_id is not None:
            lines.append(f"Last-Event-ID: {last_event_id}")
        if request_id is not None:
            lines.append(f"X-Request-Id: {request_id}")
        if headers:
            for k, v in headers.items():
                lines.append(f"{k}: {v}")
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
        try:
            sock.sendall(raw_req)
        finally:
            if on_sent is not None:
                on_sent.set()

        fp = sock.makefile("rb", buffering=0)
        status_line = fp.readline().decode("utf-8").strip()
        status = int(status_line.split()[1])
        hdrs: Dict[str, str] = {}
        while True:
            hline = fp.readline().decode("utf-8").rstrip("\r\n")
            if hline == "":
                break
            k, v = hline.split(":", 1)
            hdrs[k.lower()] = v.strip()
        return status, hdrs, sock, fp


class TestControlServer(unittest.TestCase):
    def setUp(self) -> None:
        self.fix: Optional[DaemonFixture] = None

    def tearDown(self) -> None:
        if self.fix is not None:
            self.fix.cleanup()

    def test_auth_size_sanitization_and_schema(self) -> None:
        self.fix = DaemonFixture()
        self.fix.start()

        # Bad X-Control-Secret rejected before JSON parsing.
        st, _, data = self.fix.request(
            "POST", "/v1/register", body=b"{not-json", control_secret="wrong"
        )
        self.assertEqual(st, 403)
        self.assertEqual(data["schema_version"], 1)

        # >64 KiB rejected as 413 with valid X-Control-Secret.
        big_body = b'{"device_id":"a","wg_p2p_pubkey":"' + b"x" * 66000 + b'"}'
        st, _, data = self.fix.request(
            "POST", "/v1/register", body=big_body, bearer=self.fix.boot_secret
        )
        self.assertEqual(st, 413)
        self.assertEqual(data["error"], "payload_too_large")

        # >64 KiB with wrong X-Control-Secret still gets 403.
        st, _, _ = self.fix.request(
            "POST",
            "/v1/register",
            body=big_body,
            control_secret="wrong",
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 403)

        # Bad bootstrap secret -> 403.
        st, _, _ = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "d1", "wg_p2p_pubkey": make_pubkey(1)},
            bearer="bad-boot",
        )
        self.assertEqual(st, 403)

        # X-Request-Id strips disallowed characters and caps at 64 chars.
        st, hdrs, _ = self.fix.request(
            "POST",
            "/v1/register",
            body=b"{not-json",
            headers={"X-Request-Id": "req-42; /bad=id:1"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 400)
        self.assertEqual(hdrs.get("x-request-id"), "req-42badid1")

        st, hdrs, _ = self.fix.request(
            "POST",
            "/v1/register",
            body=b"{not-json",
            headers={"X-Request-Id": "a" * 100},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 400)
        self.assertEqual(hdrs.get("x-request-id"), "a" * 64)

        # Malformed JSON / wrong schema types -> 400.
        st, _, _ = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": 123, "wg_p2p_pubkey": make_pubkey(1)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 400)

        # Register dev-1 cleanly.
        st, _, reg1 = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "dev-1", "wg_p2p_pubkey": make_pubkey(1)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        tok1 = reg1["bearer_token"]

        # Unpaired & invalid endpoint checks -> 400 / 422 / 403.
        for bad_ep in [
            {"endpoint_ip": "198.51.100.1"},
            {"endpoint_port": 11135},
            {"endpoint_ip": None, "endpoint_port": None},
            {"endpoint_ip": "127.0.0.1", "endpoint_port": 11135},
            {"endpoint_ip": "224.0.0.1", "endpoint_port": 11135},
            {"endpoint_ip": "198.51.100.1", "endpoint_port": 0},
            {"endpoint_ip": "198.51.100.1", "endpoint_port": 65536},
        ]:
            st, _, _ = self.fix.request(
                "POST", "/v1/endpoint", body=bad_ep, bearer=tok1
            )
            self.assertEqual(st, 422, f"Expected 422 for {bad_ep}, got {st}")

        st, _, _ = self.fix.request(
            "POST", "/v1/endpoint", body={}, bearer=tok1
        )
        self.assertEqual(st, 400)

        # Mismatched optional device_id -> 403.
        st, _, _ = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={
                "device_id": "other-dev",
                "endpoint_ip": "198.51.100.1",
                "endpoint_port": 11135,
            },
            bearer=tok1,
        )
        self.assertEqual(st, 403)

        # Non-integer Last-Event-ID -> 400.
        st, hdrs, sock_err, fp = self.fix.open_sse(tok1, last_event_id="abc")
        clen = int(hdrs.get("content-length", "0"))
        raw_err = fp.read(clen) if clen > 0 else fp.read()
        fp.close()
        sock_err.close()
        body = json.loads(raw_err.decode("utf-8"))
        self.assertEqual(st, 400)
        self.assertEqual(body["error"], "bad_request")

        self.fix.stop()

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

    def test_sse_live_replay_ping_revoke_and_sighup(self) -> None:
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
            id_s, _, data_s, ping_s = read_sse_event(fp_b2, timeout_sec=3.0)
            if not ping_s and id_s == ep2["revision"]:
                break
        peers_s = {p["device_id"]: p for p in data_s["peers"]}
        self.assertEqual(peers_s["dev-b"]["endpoint_ip"], "198.51.100.56")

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
            _, name_b2, data_b2, ping_b2 = read_sse_event(
                fp_b2, timeout_sec=3.5
            )
            if not ping_b2 and len(data_b2["peers"]) == 1:
                break
        self.assertEqual(data_b2["peers"][0]["device_id"], "dev-b")

        st, _, _ = self.fix.request(
            "POST",
            "/v1/endpoint",
            body={"endpoint_ip": "198.51.100.99", "endpoint_port": 443},
            bearer=r1["bearer_token"],
        )
        self.assertEqual(st, 401)

        fp_a.close()
        sock_a.close()
        fp_b2.close()
        sock_b2.close()
        self.fix.stop()

    def test_sse_max_age_and_slow_consumer_drop_and_rate_limit(self) -> None:
        # 1) --sse-max-age-sec recycles stream cleanly.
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
        self.fix.cleanup()

        # 2) Slow subscriber past max_sse_queue_bytes is closed directly.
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
        self.fix.cleanup()

        # 3) Rate limiter triggers 429 per client without starving other peers.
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

    def test_security_depth_methods_chunked_and_last_event_id(self) -> None:
        self.fix = DaemonFixture()
        self.fix.start()

        # Deeply nested JSON must fail closed with 400 rather than crashing.
        deep_body = ("[" * 20000 + "]" * 20000).encode("utf-8")
        st, _, err = self.fix.request(
            "POST",
            "/v1/register",
            body=deep_body,
            headers={"Content-Type": "application/json"},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 400)
        self.assertEqual(err["error"], "bad_request")

        # 405 Method Not Allowed & 404 Unknown Endpoint.
        st, _, _ = self.fix.request(
            "GET", "/v1/register", bearer=self.fix.boot_secret
        )
        self.assertEqual(st, 405)
        st, _, _ = self.fix.request("GET", "/v1/endpoint", bearer="invalid")
        self.assertEqual(st, 405)
        st, _, _ = self.fix.request("POST", "/v1/events", bearer="invalid")
        self.assertEqual(st, 405)
        st, _, _ = self.fix.request("GET", "/v1/unknown", bearer="invalid")
        self.assertEqual(st, 404)

        # Register one valid device to check Last-Event-ID & chunked 413.
        st, _, reg = self.fix.request(
            "POST",
            "/v1/register",
            body={"device_id": "sec-dev", "wg_p2p_pubkey": make_pubkey(20)},
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        for bad_lei in ("-1", "99999999999999999999999999", "1.5", "abc"):
            st, _, sock, fp = self.fix.open_sse(
                reg["bearer_token"], last_event_id=bad_lei
            )
            fp.close()
            sock.close()
            self.assertEqual(st, 400)

        # Chunked request exceeding 64 KiB body limit must return 413.
        big_chunk = b"a" * 70000
        raw_chunked = (
            f"POST /v1/register HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"X-Control-Secret: {self.fix.control_secret}\r\n"
            f"Authorization: Bearer {self.fix.boot_secret}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: close\r\n\r\n"
            f"{len(big_chunk):x}\r\n"
        ).encode("utf-8") + big_chunk + b"\r\n0\r\n\r\n"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        sock.connect(self.fix.sock_path)
        resp = b""
        try:
            try:
                sock.sendall(raw_chunked)
            except BrokenPipeError:
                pass
            while True:
                try:
                    chunk = sock.recv(4096)
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                resp += chunk
        finally:
            sock.close()
        self.assertTrue(
            resp.startswith(b"HTTP/1.1 413"),
            f"Expected HTTP 413 for chunked overflow, got: {resp[:120]!r}",
        )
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

    def test_direct_wan_x_real_ip_and_self_unregister(self) -> None:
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

        # Open SSE for srv-a, then self-unregister -> evicts SSE & 401 on reuse.
        st, _, sse_sock, sse_fp = self.fix.open_sse(tok_a)
        self.assertEqual(st, 200)
        read_sse_event(sse_fp, timeout_sec=2.0)

        st, _, _ = self.fix.request(
            "GET", "/v1/unregister", bearer=tok_a
        )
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

        # P2P_PORT=0 clears 'epf' endpoints while preserving 'direct' ones.
        st, _, r_epf = self.fix.request(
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
        import sqlite3 as _sq
        conn = _sq.connect(self.fix.db_path)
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

    def test_http_db_error_sanitized_and_logged_to_stderr(self) -> None:
        self.fix = DaemonFixture()
        self.fix.start()

        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "dev-lock",
                "wg_p2p_pubkey": make_pubkey(51),
                "endpoint_ip": "198.51.100.10",
                "endpoint_port": 51820,
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)

        locker = sqlite3.connect(self.fix.db_path, isolation_level=None)
        try:
            locker.execute("BEGIN IMMEDIATE;")

            st_reg, _, body_reg = self.fix.request(
                "POST",
                "/v1/register",
                body={
                    "device_id": "dev-lock-2",
                    "wg_p2p_pubkey": make_pubkey(52),
                },
                bearer=self.fix.boot_secret,
                timeout=12.0,
            )
            st_ep, _, body_ep = self.fix.request(
                "POST",
                "/v1/endpoint",
                body={
                    "endpoint_ip": "198.51.100.20",
                    "endpoint_port": 51821,
                },
                bearer=r1["bearer_token"],
                timeout=12.0,
            )
            st_unreg, _, body_unreg = self.fix.request(
                "POST",
                "/v1/unregister",
                bearer=r1["bearer_token"],
                timeout=12.0,
            )
        finally:
            locker.execute("ROLLBACK;")
            locker.close()

        expected_body = {
            "schema_version": 1,
            "error": "db_error",
            "message": "Internal database error",
        }
        for name, status, body in (
            ("register", st_reg, body_reg),
            ("endpoint", st_ep, body_ep),
            ("unregister", st_unreg, body_unreg),
        ):
            with self.subTest(endpoint=name):
                self.assertEqual(status, 500)
                self.assertEqual(body, expected_body)
                self.assertNotIn("locked", json.dumps(body).lower())
                self.assertNotIn("sqlite", json.dumps(body).lower())

        self.fix.stop()
        stderr = self.fix.stderr_text()
        self.assertIn("db_error op=register_device", stderr)
        self.assertIn("db_error op=update_endpoint", stderr)
        self.assertIn("db_error op=remove_device", stderr)
        self.assertIn("database is locked", stderr)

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
