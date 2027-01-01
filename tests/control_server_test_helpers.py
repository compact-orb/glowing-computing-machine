"""Shared test harness and fixtures for gcm-control integration tests."""

from __future__ import annotations

import base64
import http.client
import json
import os
import signal
import socket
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
            data = json.loads(payload) if payload else {}
            return resp.status, resp_headers, data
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


class ControlServerTestCase(unittest.TestCase):
    """Base test case managing DaemonFixture lifecycle."""

    def setUp(self) -> None:
        self.fix: Optional[DaemonFixture] = None

    def tearDown(self) -> None:
        if self.fix is not None:
            self.fix.cleanup()
