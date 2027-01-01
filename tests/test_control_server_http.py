#!/usr/bin/env python3
"""HTTP security, schema, method, and DB error tests for gcm-control."""

from __future__ import annotations

import json
import socket
import sqlite3
import unittest

try:
    from control_server_test_helpers import (
        ControlServerTestCase,
        DaemonFixture,
        make_pubkey,
    )
except ModuleNotFoundError:
    from tests.control_server_test_helpers import (
        ControlServerTestCase,
        DaemonFixture,
        make_pubkey,
    )


class TestControlServerHttp(ControlServerTestCase):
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


    def test_snapshot_etag_and_not_modified(self) -> None:
        self.fix = DaemonFixture()
        self.fix.start()
        st, _, r1 = self.fix.request(
            "POST",
            "/v1/register",
            body={
                "device_id": "snap-dev-1",
                "wg_p2p_pubkey": make_pubkey(41),
                "endpoint_ip": "198.51.100.41",
                "endpoint_port": 51820,
            },
            bearer=self.fix.boot_secret,
        )
        self.assertEqual(st, 200)
        tok = r1["bearer_token"]
        rev = r1["revision"]
        expected_etag = f'"{rev}"'

        st_unauth, _, _ = self.fix.request("GET", "/v1/snapshot")
        self.assertEqual(st_unauth, 401)

        st_ok, hdrs_ok, body_ok = self.fix.request(
            "GET", "/v1/snapshot", bearer=tok
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(hdrs_ok.get("etag"), expected_etag)
        self.assertEqual(hdrs_ok.get("cache-control"), "no-store")
        self.assertEqual(body_ok["revision"], rev)
        self.assertEqual(len(body_ok["peers"]), 1)

        st_304, hdrs_304, body_304 = self.fix.request(
            "GET",
            "/v1/snapshot",
            bearer=tok,
            headers={"If-None-Match": expected_etag},
        )
        self.assertEqual(st_304, 304)
        self.assertEqual(hdrs_304.get("etag"), expected_etag)
        self.assertEqual(body_304, {})
        self.assertNotIn("content-length", hdrs_304)
        self.assertNotIn("content-type", hdrs_304)

        st_uq, _, _ = self.fix.request(
            "GET",
            "/v1/snapshot",
            bearer=tok,
            headers={"If-None-Match": str(rev)},
        )
        self.assertEqual(st_uq, 200)

        st_wc, _, body_wc = self.fix.request(
            "GET",
            "/v1/snapshot",
            bearer=tok,
            headers={"If-None-Match": "*"},
        )
        self.assertEqual(st_wc, 304)
        self.assertEqual(body_wc, {})

        st_stale, hdrs_stale, body_stale = self.fix.request(
            "GET",
            "/v1/snapshot",
            bearer=tok,
            headers={"If-None-Match": '"0"'},
        )
        self.assertEqual(st_stale, 200)
        self.assertEqual(hdrs_stale.get("etag"), expected_etag)
        self.assertEqual(body_stale["revision"], rev)


if __name__ == "__main__":
    unittest.main()
