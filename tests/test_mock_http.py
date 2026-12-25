#!/usr/bin/env python3
"""Unit tests for tests/mock_http/ package and tests/mock_http_server.py."""

import contextlib
import hashlib
import http.client
import io
import json
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import mock_http_server  # noqa: E402
from mock_http.control_plane import (  # noqa: E402
    build_peer,
    build_snapshot,
    format_sse_comment,
    format_sse_frame,
)
from mock_http.runtime import (  # noqa: E402
    create_server,
    parse_fail_endpoints,
    write_port_file,
)
from mock_http.scenarios import SCENARIOS  # noqa: E402
from mock_http.windscribe import SIG_TOKEN  # noqa: E402

WS_HEADERS = {
    "User-Agent": "Windscribe/2.26.4 (Linux)",
    "Authorization": "Bearer 0",
}
WS_FORM_HEADERS = {
    **WS_HEADERS,
    "Content-Type": "application/x-www-form-urlencoded",
}


@contextlib.contextmanager
def run_mock_server(argv):
    args = mock_http_server.build_parser().parse_args(argv)
    handler_cls = SCENARIOS[args.mode](args)
    srv = create_server("127.0.0.1", 0, handler_cls)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def http_request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


class TestSubcommandCLI(unittest.TestCase):
    """Verify argparse subcommand parsing and flag isolation."""

    def setUp(self):
        self.parser = mock_http_server.build_parser()

    def test_all_11_modes_registered(self):
        expected = {
            "e2e_windscribe",
            "p2p_ctrl",
            "p2p_remote_fields",
            "p2p_san_err",
            "slow_logout_unregister",
            "slow_p2p_register",
            "sse_bounds",
            "static_json",
            "windscribe",
            "ws_escape",
            "ws_san_err",
        }
        self.assertEqual(set(SCENARIOS.keys()), expected)

    def test_valid_subcommand_parses(self):
        cases = [
            ["windscribe", "--delay-ms", "50", "--large-inventory"],
            ["static_json", "--body-file", "/tmp/a", "--port-file", "/tmp/p"],
            ["ws_escape", "--mode-file", "/tmp/m", "--port-file", "/tmp/p"],
            ["ws_san_err", "--port-file", "/tmp/p"],
            [
                "p2p_ctrl",
                "--boot-sec",
                "b",
                "--ctrl-sec",
                "c",
                "--peer-b-pub",
                "k",
                "--port-file",
                "/tmp/p",
            ],
            ["p2p_san_err", "--port-file", "/tmp/p"],
            ["p2p_remote_fields", "--port-file", "/tmp/p"],
            [
                "slow_logout_unregister",
                "--inflight-file",
                "/tmp/i",
                "--port-file",
                "/tmp/p",
            ],
            [
                "slow_p2p_register",
                "--inflight-file",
                "/tmp/i",
                "--port-file",
                "/tmp/p",
            ],
            [
                "sse_bounds",
                "--peer-b-pub",
                "k",
                "--port-file",
                "/tmp/p",
            ],
            [
                "e2e_windscribe",
                "--inet-pub",
                "i",
                "--p2p-pub",
                "p",
                "--port-file",
                "/tmp/p",
                "--sw-pub",
                "s",
            ],
        ]
        for argv in cases:
            with self.subTest(mode=argv[0]):
                ns = self.parser.parse_args(argv)
                self.assertEqual(ns.mode, argv[0])

    def test_rejects_unrelated_flags_across_modes(self):
        bad_cases = [
            ["windscribe", "--body-file", "/tmp/x"],
            ["static_json", "--port-file", "/tmp/p"],
            ["p2p_san_err", "--delay-ms", "10", "--port-file", "/tmp/p"],
            ["ws_san_err", "--peer-b-pub", "k", "--port-file", "/tmp/p"],
        ]
        for argv in bad_cases:
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        self.parser.parse_args(argv)


class TestWindscribeParity(unittest.TestCase):
    """Verify canonical Windscribe endpoints and e2e_windscribe parity."""

    def test_windscribe_auth_wg_init_and_stats(self):
        with run_mock_server(["windscribe"]) as port:
            status, _, raw = http_request(
                port, "GET", "/MyIp", headers=WS_HEADERS
            )
            self.assertEqual(status, 200)
            myip = json.loads(raw)["data"]
            self.assertEqual(myip["user_ip"], "203.0.113.55")
            self.assertEqual(myip["our_ip"], 1)

            # Login token -> session -> WgConfigs/init
            form = urlencode(
                {
                    "platform": "linux",
                    "app_version": "2.26.4",
                    "username": "alice",
                }
            )
            status, _, raw = http_request(
                port, "POST", "/AuthToken/login", form, WS_FORM_HEADERS
            )
            self.assertEqual(status, 200)
            tok = json.loads(raw)["data"]["token"]
            sig = hashlib.sha256((tok + SIG_TOKEN).encode()).hexdigest()

            sess_form = urlencode(
                {
                    "platform": "linux",
                    "app_version": "2.26.4",
                    "username": "alice",
                    "password": "ok",
                    "secure_token": tok,
                    "secure_token_sig": sig,
                }
            )
            status, _, raw = http_request(
                port, "POST", "/Session", sess_form, WS_FORM_HEADERS
            )
            self.assertEqual(status, 200)
            sess_hash = json.loads(raw)["data"]["session_auth_hash"]

            auth_form_hdrs = {
                **WS_FORM_HEADERS,
                "Authorization": f"Bearer {sess_hash}",
            }
            init_form = urlencode(
                {
                    "platform": "linux",
                    "app_version": "2.26.4",
                    "device_id": "dev-1",
                    "wg_pubkey": "PUBKEY1",
                }
            )
            status, _, raw = http_request(
                port, "POST", "/WgConfigs/init", init_form, auth_form_hdrs
            )
            self.assertEqual(status, 200)
            cfg = json.loads(raw)["data"]["config"]
            self.assertEqual(cfg["AllowedIPsV6"], "::/0")
            self.assertEqual(cfg["HashedCIDRv6"], ["fd00:1234::/48"])
            self.assertEqual(cfg["wg_pubkey_echo"], "PUBKEY1")

            # Stats & reset
            status, _, raw = http_request(port, "GET", "/_mock/stats")
            self.assertEqual(status, 200)
            self.assertGreaterEqual(json.loads(raw)["total"], 4)
            status, _, raw = http_request(port, "POST", "/_mock/reset")
            self.assertEqual(status, 200)
            status, _, raw = http_request(port, "GET", "/_mock/stats")
            self.assertEqual(json.loads(raw)["total"], 0)

    def test_e2e_windscribe_restores_v6_and_our_ip(self):
        argv = [
            "e2e_windscribe",
            "--inet-pub",
            "INET_PUB",
            "--p2p-pub",
            "P2P_PUB",
            "--port-file",
            "/tmp/unused.port",
            "--sw-pub",
            "SW_PUB",
        ]
        with run_mock_server(argv) as port:
            status, _, raw = http_request(port, "GET", "/MyIp")
            self.assertEqual(status, 200)
            myip = json.loads(raw)["data"]
            self.assertEqual(myip["user_ip"], "198.51.100.77")
            self.assertEqual(myip["our_ip"], 1)

            form = urlencode({"device_id": "e2e-dev-1"})
            status, _, raw = http_request(port, "POST", "/WgConfigs/init", form)
            self.assertEqual(status, 200)
            cfg = json.loads(raw)["data"]["config"]
            self.assertEqual(cfg["AllowedIPs"], "0.0.0.0/0")
            self.assertEqual(cfg["AllowedIPsV6"], "::/0")
            self.assertEqual(cfg["HashedCIDR"], ["100.64.0.0/10"])
            self.assertEqual(cfg["HashedCIDRv6"], ["fd00:1234::/48"])

            status, _, raw = http_request(port, "GET", "/Inventory/locations")
            dcs = json.loads(raw)["data"]["locations"][0]["datacenters"]
            self.assertEqual(
                [dc["wg_pubkey"] for dc in dcs],
                ["INET_PUB", "P2P_PUB", "SW_PUB"],
            )

            ep_body = json.dumps(
                {
                    "device_id": "e2e-dev-1",
                    "endpoint_mode": "direct",
                    "endpoint_port": 51820,
                }
            )
            status, _, raw = http_request(port, "POST", "/v1/endpoint", ep_body)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["endpoint_ip"], "203.0.113.88")

            status, _, raw = http_request(port, "GET", "/calls")
            calls = json.loads(raw)
            self.assertEqual(calls["init_calls"], ["e2e-dev-1"])
            self.assertEqual(len(calls["ep_calls"]), 1)
            self.assertEqual(calls["ep_calls"][0]["ip"], "203.0.113.88")


class TestControlPlaneAndSSE(unittest.TestCase):
    """Verify gcm-control HTTP endpoints and SSE frame helper."""

    def test_sse_frame_and_comment_formatting(self):
        snap = build_snapshot(
            2, [build_peer("p1", "PUB", "198.19.240.3", "198.51.100.1", 443)]
        )
        frame = format_sse_frame(2, "snapshot", snap).decode("utf-8")
        self.assertTrue(frame.startswith("id: 2\nevent: snapshot\ndata: "))
        self.assertTrue(frame.endswith("\n\n"))
        data_line = frame.splitlines()[2]
        self.assertEqual(json.loads(data_line[len("data: ") :]), snap)
        self.assertEqual(format_sse_comment("ping"), b": ping\n\n")

    def test_p2p_ctrl_http_and_sse_flow(self):
        argv = [
            "p2p_ctrl",
            "--boot-sec",
            "boot-1",
            "--ctrl-sec",
            "ctrl-1",
            "--peer-b-pub",
            "PEER_B_PUB",
            "--port-file",
            "/tmp/unused.port",
        ]
        with run_mock_server(argv) as port:
            reg_body = json.dumps(
                {"device_id": "host-a", "wg_p2p_pubkey": "OWN_PUB"}
            )
            # Wrong edge secret -> 403
            status, _, _ = http_request(
                port,
                "POST",
                "/v1/register",
                reg_body,
                {"X-Control-Secret": "wrong", "Authorization": "Bearer boot-1"},
            )
            self.assertEqual(status, 403)

            # Valid register -> 200
            status, hdrs, raw = http_request(
                port,
                "POST",
                "/v1/register",
                reg_body,
                {
                    "X-Control-Secret": "ctrl-1",
                    "Authorization": "Bearer boot-1",
                    "X-Request-Id": "req-reg",
                },
            )
            self.assertEqual(status, 200)
            self.assertEqual(hdrs.get("X-Request-Id"), "req-reg")
            reg = json.loads(raw)
            self.assertEqual(reg["bearer_token"], "devtok-secret-123")
            self.assertEqual(len(reg["peers"]), 2)

            # Direct endpoint with explicit IP -> 422
            status, _, _ = http_request(
                port,
                "POST",
                "/v1/endpoint",
                json.dumps(
                    {
                        "endpoint_mode": "direct",
                        "endpoint_ip": "1.2.3.4",
                        "endpoint_port": 51820,
                    }
                ),
                {
                    "X-Control-Secret": "ctrl-1",
                    "Authorization": "Bearer devtok-secret-123",
                },
            )
            self.assertEqual(status, 422)

            # SSE call 1 returns ping + rev 3 + rev 4 frames
            status, hdrs, raw = http_request(
                port, "GET", "/v1/events", headers={"X-Request-Id": "req-sse1"}
            )
            self.assertEqual(status, 200)
            self.assertEqual(hdrs.get("Content-Type"), "text/event-stream")
            text = raw.decode("utf-8")
            self.assertIn(": ping\n\n", text)
            self.assertIn("id: 3\nevent: snapshot\n", text)
            self.assertIn("id: 4\nevent: snapshot\n", text)


class TestRuntimeFaultsAndPortFile(unittest.TestCase):
    """Verify fault injection, latency delay, and atomic port-file writes."""

    def test_parse_fail_endpoints(self):
        parsed = parse_fail_endpoints(
            ["/PortMap:close", "/Inventory/servers:701", "ignored"]
        )
        self.assertEqual(
            parsed, {"/PortMap": "close", "/Inventory/servers": "701"}
        )

    def test_fault_injection_modes(self):
        argv = [
            "windscribe",
            "--fail-endpoint",
            "/PortMap:close",
            "--fail-endpoint",
            "/Inventory/locations:invalid_json",
            "--fail-endpoint",
            "/Inventory/servers:701",
            "--fail-endpoint",
            "/MyIp:error500",
        ]
        with run_mock_server(argv) as port:
            hdrs = {
                "User-Agent": "Windscribe/2.26.4 (Linux)",
                "Authorization": "Bearer valid-sess-hash",
            }
            with self.assertRaises(http.client.RemoteDisconnected):
                http_request(port, "GET", "/PortMap", headers=hdrs)

            status, _, raw = http_request(
                port, "GET", "/Inventory/locations", headers=hdrs
            )
            self.assertEqual(status, 200)
            self.assertEqual(raw, b"not-json{")

            status, _, raw = http_request(
                port, "GET", "/Inventory/servers", headers=hdrs
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["errorCode"], 701)

            status, _, raw = http_request(
                port, "GET", "/MyIp", headers=WS_HEADERS
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["errorCode"], 500)

    def test_delay_ms(self):
        with run_mock_server(["windscribe", "--delay-ms", "120"]) as port:
            t0 = time.monotonic()
            status, _, _ = http_request(
                port, "GET", "/MyIp", headers=WS_HEADERS
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(status, 200)
            self.assertGreaterEqual(elapsed, 0.1)

    def test_atomic_port_file_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            port_file = pathlib.Path(tmp) / "mock.port"
            write_port_file(port_file, 12345)
            self.assertEqual(port_file.read_text(encoding="utf-8"), "12345\n")
            self.assertFalse(
                port_file.with_suffix(".port.tmp").exists(),
                "temp file should be atomically replaced",
            )


if __name__ == "__main__":
    unittest.main()
