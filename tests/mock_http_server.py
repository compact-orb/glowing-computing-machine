#!/usr/bin/env python3
"""Shared mock HTTP/SSE server for glowing-computing-machine shell tests."""

import argparse
import http.server
import json
import pathlib
import ssl
import threading
import time
from urllib.parse import parse_qs, urlparse


class BaseMockHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length).decode("utf-8") if length > 0 else ""

    def _send_json(self, code, obj, extra_headers=None):
        raw = json.dumps(obj).encode("utf-8")
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_sse_headers(self, req_id):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store, no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Request-Id", req_id)
        self.end_headers()


def _log_jsonl(log_path, entry):
    if not log_path:
        return
    with pathlib.Path(log_path).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def _make_static_json_handler(args):
    body_path = pathlib.Path(args.body_file)

    class Handler(BaseMockHandler):
        def do_GET(self):
            data = body_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


def _make_ws_escape_handler(args):
    mode_path = pathlib.Path(args.mode_file)

    class Handler(BaseMockHandler):
        def do_GET(self):
            path = urlparse(self.path).path
            mode = mode_path.read_text(encoding="utf-8").strip()
            if mode == "err":
                return self._send_json(
                    200,
                    {
                        "errorCode": 500,
                        "errorMessage": (
                            "\x1b]0;ERR_TITLE\x07\x1b[31mBadErr\x1b[0m"
                        ),
                    },
                )
            if path == "/PortMap":
                return self._send_json(
                    200,
                    {
                        "data": {
                            "portmap": [
                                {
                                    "heading": "WireGuard",
                                    "use": "ip3",
                                    "ports": ["443"],
                                }
                            ]
                        }
                    },
                )
            if path == "/Inventory/locations":
                return self._send_json(
                    200,
                    {
                        "data": {
                            "locations": [
                                {
                                    "id": 1,
                                    "name": "US",
                                    "country_code": "\x1b[33mUS\x1b[0m",
                                    "short_name": "US",
                                    "datacenters": [
                                        {
                                            "id": 10,
                                            "city": (
                                                "\x1b]0;INERT_LOC_TITLE\x07"
                                                "TestCity"
                                            ),
                                            "nick": (
                                                "\x1b[31mINERT_NICK\x1b[0m"
                                            ),
                                            "iata": "TST",
                                            "status": 1,
                                            "p2p": 1,
                                            "premium": 0,
                                            "wg_pubkey": "A" * 43 + "=",
                                        }
                                    ],
                                },
                                {
                                    "id": 2,
                                    "name": "DE",
                                    "country_code": "DE",
                                    "short_name": "DE",
                                    "datacenters": [
                                        {
                                            "id": 20,
                                            "city": "M\u00fcnchen",
                                            "nick": "Z\u00fcrich",
                                            "iata": "MUC",
                                            "status": 1,
                                            "p2p": 1,
                                            "premium": 0,
                                            "wg_pubkey": "A" * 43 + "=",
                                        }
                                    ],
                                },
                            ]
                        }
                    },
                )
            if path == "/Inventory/servers":
                return self._send_json(
                    200,
                    {
                        "data": {
                            "servers": [
                                {
                                    "id": 100,
                                    "host": "\x1b[32mtest.ws.example\x1b[0m",
                                    "ip": "198.51.100.70\x07",
                                    "ip3": "198.51.100.71\x1b[0m",
                                    "dc_id": 10,
                                    "net_load": 10,
                                },
                                {
                                    "id": 101,
                                    "host": "muc.ws.example",
                                    "ip": "198.51.100.72",
                                    "ip3": "198.51.100.73",
                                    "dc_id": 20,
                                    "net_load": 12,
                                },
                            ]
                        }
                    },
                )
            if path == "/UnblockParams/amneziawg":
                base_awg = {
                    "Jc": 4,
                    "Jmin": 40,
                    "Jmax": 70,
                    "S1": 15,
                    "S2": 30,
                    "S3": 0,
                    "S4": 0,
                    "H1": "100",
                    "H2": "200",
                    "H3": "300",
                    "H4": "400",
                    "I1": "<t>",
                }
                return self._send_json(
                    200,
                    {
                        "data": {
                            "params": [
                                {
                                    "id": "p_ok",
                                    "title": "SafePreset",
                                    "countries": ["US"],
                                    **base_awg,
                                },
                                {
                                    "id": "p_empty",
                                    "title": "NoCountries",
                                    "countries": None,
                                    **base_awg,
                                },
                                {
                                    "id": "p_bad_c",
                                    "title": "BadCountries",
                                    "countries": [
                                        "\x1b]0;INERT_AWG_TITLE\x07US"
                                    ],
                                    **base_awg,
                                },
                            ]
                        }
                    },
                )
            return self._send_json(
                200, {"errorCode": 404, "errorMessage": "Not found"}
            )

    return Handler


def _make_ws_san_err_handler(_args):
    osc_msg = "err\x1b]0;INERT_TITLE_MARKER\x07tail"
    osc_code = "999\x1b]0;INERT_TITLE_MARKER\x07"

    class Handler(BaseMockHandler):
        def do_POST(self):
            body = self._read_body()
            params = {k: v[0] for k, v in parse_qs(body).items()}
            path = urlparse(self.path).path
            user = params.get("username", "")
            if path == "/WgConfigs/init":
                return self._send_json(
                    200, {"errorCode": 999, "errorMessage": osc_msg}
                )
            if path == "/AuthToken/login":
                if user == "u_auth_err":
                    return self._send_json(
                        200, {"errorCode": 999, "errorMessage": osc_msg}
                    )
                return self._send_json(200, {"data": {"token": "tok_san"}})
            if path == "/Session":
                code = 706 if user == "u_sess_706" else 999
                return self._send_json(
                    200, {"errorCode": code, "errorMessage": osc_msg}
                )
            return self._send_json(
                404, {"errorCode": 404, "errorMessage": osc_msg}
            )

        def do_DELETE(self):
            auth = self.headers.get("Authorization", "")
            if "logout-http500" in auth:
                return self._send_json(
                    500, {"errorCode": osc_code, "errorMessage": osc_msg}
                )
            return self._send_json(
                200, {"errorCode": 999, "errorMessage": osc_msg}
            )

    return Handler


def _make_p2p_ctrl_handler(args):
    peer_b_pub = args.peer_b_pub
    log_file = args.log_file
    ctrl_sec = args.ctrl_sec
    boot_sec = args.boot_sec
    state = {"sse_calls": 0}

    class Handler(BaseMockHandler):
        def _reply(self, code, obj, req_id="mock-req"):
            self._send_json(code, obj, {"X-Request-Id": req_id})

        def do_POST(self):
            edge = self.headers.get("X-Control-Secret", "")
            auth = self.headers.get("Authorization", "")
            req_id = self.headers.get("X-Request-Id", "req")
            body = json.loads(self._read_body())
            if edge != ctrl_sec:
                return self._reply(
                    403, {"schema_version": 1, "error": "forbidden"}, req_id
                )

            if self.path == "/v1/register":
                if auth != f"Bearer {boot_sec}":
                    return self._reply(
                        403,
                        {"schema_version": 1, "error": "forbidden"},
                        req_id,
                    )
                _log_jsonl(log_file, {"path": self.path, "body": body})
                own_pub = body["wg_p2p_pubkey"]
                return self._reply(
                    200,
                    {
                        "schema_version": 1,
                        "device_id": body["device_id"],
                        "assigned_ip": "198.19.240.2",
                        "bearer_token": "devtok-secret-123",
                        "revision": 1,
                        "peers": [
                            {
                                "device_id": body["device_id"],
                                "wg_p2p_pubkey": own_pub,
                                "assigned_ip": "198.19.240.2",
                                "endpoint_ip": None,
                                "endpoint_port": None,
                            },
                            {
                                "device_id": "peer-b",
                                "wg_p2p_pubkey": peer_b_pub,
                                "assigned_ip": "198.19.240.3",
                                "endpoint_ip": None,
                                "endpoint_port": None,
                            },
                        ],
                    },
                    req_id,
                )

            if self.path == "/v1/endpoint":
                if auth != "Bearer devtok-secret-123":
                    return self._reply(
                        401,
                        {"schema_version": 1, "error": "invalid_token"},
                        req_id,
                    )
                _log_jsonl(log_file, {"path": self.path, "body": body})
                if body.get("endpoint_mode") == "direct":
                    if body.get("endpoint_ip") is not None:
                        return self._reply(
                            422,
                            {
                                "schema_version": 1,
                                "error": "invalid_endpoint",
                            },
                            req_id,
                        )
                    return self._reply(
                        200,
                        {
                            "schema_version": 1,
                            "revision": 2,
                            "endpoint_ip": "203.0.113.77",
                            "endpoint_port": body.get("endpoint_port"),
                        },
                        req_id,
                    )
                return self._reply(
                    200,
                    {
                        "schema_version": 1,
                        "revision": 2,
                        "endpoint_ip": body.get("endpoint_ip"),
                        "endpoint_port": body.get("endpoint_port"),
                    },
                    req_id,
                )

            if self.path == "/v1/unregister":
                if auth != "Bearer devtok-secret-123":
                    return self._reply(
                        401,
                        {"schema_version": 1, "error": "invalid_token"},
                        req_id,
                    )
                _log_jsonl(log_file, {"path": self.path, "body": body})
                return self._reply(
                    200,
                    {
                        "schema_version": 1,
                        "removed": "host-a",
                        "revision": 9,
                    },
                    req_id,
                )

            return self._reply(
                404, {"schema_version": 1, "error": "not_found"}, req_id
            )

        def do_GET(self):
            if self.path != "/v1/events":
                return self._reply(
                    404, {"schema_version": 1, "error": "not_found"}
                )
            state["sse_calls"] += 1
            call_n = state["sse_calls"]
            last_id = self.headers.get("Last-Event-ID", "")
            req_id = self.headers.get("X-Request-Id", "sse")
            _log_jsonl(
                log_file,
                {
                    "path": self.path,
                    "call": call_n,
                    "last_event_id": last_id,
                },
            )

            if call_n == 2:
                self._send_sse_headers(req_id)
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                snap2 = {
                    "schema_version": 1,
                    "revision": 2,
                    "peers": [
                        {
                            "device_id": "peer-b",
                            "wg_p2p_pubkey": peer_b_pub,
                            "assigned_ip": "198.19.240.3",
                            "endpoint_ip": "198.51.100.55",
                            "endpoint_port": 11135,
                        }
                    ],
                }
                frame2 = (
                    f"id: 2\nevent: snapshot\n"
                    f"data: {json.dumps(snap2)}\n\n"
                ).encode("utf-8")
                self.wfile.write(frame2)
                self.wfile.flush()
                time.sleep(0.15)
                return

            if call_n == 3:
                return self._reply(
                    403,
                    {
                        "schema_version": 1,
                        "error": "forbidden",
                        "message": "proxy denied",
                    },
                    req_id,
                )

            if call_n == 4:
                return self._reply(
                    401,
                    {
                        "schema_version": 1,
                        "error": "invalid_token",
                        "message": "removed",
                    },
                    req_id,
                )

            if call_n >= 5:
                return self._reply(
                    403,
                    {"schema_version": 1, "error": "device_revoked"},
                    req_id,
                )

            self._send_sse_headers(req_id)
            self.wfile.write(b": ping\n\n")
            self.wfile.flush()
            time.sleep(0.1)

            snap3 = {
                "schema_version": 1,
                "revision": 3,
                "peers": [
                    {
                        "device_id": "peer-b",
                        "wg_p2p_pubkey": peer_b_pub,
                        "assigned_ip": "198.19.240.3",
                        "endpoint_ip": "198.51.100.44",
                        "endpoint_port": 11135,
                    }
                ],
            }
            frame3 = (
                f"id: 3\nevent: snapshot\n" f"data: {json.dumps(snap3)}\n\n"
            ).encode("utf-8")
            self.wfile.write(frame3)
            self.wfile.flush()
            time.sleep(0.15)

            rogue = {
                "schema_version": 1,
                "revision": 4,
                "peers": [
                    {
                        "device_id": "evil",
                        "wg_p2p_pubkey": peer_b_pub,
                        "assigned_ip": "10.0.0.5",
                        "endpoint_ip": "198.51.100.99",
                        "endpoint_port": 443,
                    }
                ],
            }
            frame4 = (
                f"id: 4\nevent: snapshot\n" f"data: {json.dumps(rogue)}\n\n"
            ).encode("utf-8")
            self.wfile.write(frame4)
            self.wfile.flush()
            time.sleep(0.15)

    return Handler


def _make_p2p_san_err_handler(_args):
    class Handler(BaseMockHandler):
        def do_POST(self):
            self._read_body()
            if self.path == "/v1/unregister":
                obj = {
                    "error": "err_code",
                    "message": "unreg\x1b]0;INERT_TITLE_MARKER\x07tail",
                }
            else:
                obj = {
                    "error": "err\x1b]0;INERT_TITLE_MARKER\x07code",
                    "message": "msg\x1b]0;INERT_TITLE_MARKER\x07tail",
                }
            self._send_json(500, obj, {"X-Request-Id": "req-san-500"})

    return Handler


def _make_p2p_remote_fields_handler(_args):
    class Handler(BaseMockHandler):
        def do_POST(self):
            body = json.loads(self._read_body())
            did = body.get("device_id", "")
            if self.path == "/v1/register":
                obj = {
                    "assigned_ip": "\x1b]0;gcm-test-title\x07",
                    "bearer_token": "tok-verify-123",
                    "revision": 1,
                    "peers": [],
                }
            elif did == "dev-bad-rev":
                obj = {
                    "revision": "\x1b[31m1\x1b[0m",
                    "endpoint_ip": "\x1b]0;gcm-test-title\x07",
                    "endpoint_port": 51820,
                }
            elif did == "dev-bad-ep-ip":
                obj = {
                    "revision": 2,
                    "endpoint_ip": "\x1b]0;gcm-test-title\x07",
                    "endpoint_port": 51820,
                }
            elif did == "dev-direct-bad-rev":
                obj = {
                    "revision": "\x1b[31m9\x1b[0m",
                    "endpoint_ip": "203.0.113.10",
                    "endpoint_port": 51820,
                }
            else:
                obj = {"revision": 3, "endpoint_port": 51820}
            self._send_json(200, obj, {"X-Request-Id": "req-rf-200"})

    return Handler


def _make_slow_logout_unregister_handler(args):
    inflight_path = pathlib.Path(args.inflight_file)

    class Handler(BaseMockHandler):
        def do_DELETE(self):
            path = urlparse(self.path).path
            if path == "/Session":
                inflight_path.write_text("delete_session", encoding="utf-8")
                time.sleep(0.6)
                return self._send_json(200, {"data": {"success": 1}})
            return self._send_json(404, {"errorCode": 404})

        def do_POST(self):
            self._read_body()
            path = urlparse(self.path).path
            if path == "/v1/unregister":
                auth = self.headers.get("Authorization", "")
                inflight_path.write_text("unregister", encoding="utf-8")
                time.sleep(0.6)
                if auth == "Bearer fail-tok":
                    return self._send_json(
                        500,
                        {"error": "server_error", "message": "injected"},
                        {"X-Request-Id": "req-unreg-fail"},
                    )
                return self._send_json(
                    200,
                    {
                        "schema_version": 1,
                        "removed": "host-lock",
                        "revision": 2,
                    },
                    {"X-Request-Id": "req-unreg-ok"},
                )
            return self._send_json(404, {"error": "not_found"})

    return Handler


def _make_slow_p2p_register_handler(args):
    inflight_path = pathlib.Path(args.inflight_file)

    class Handler(BaseMockHandler):
        def do_POST(self):
            body = json.loads(self._read_body())
            inflight_path.write_text("1", encoding="utf-8")
            time.sleep(0.6)
            resp = {
                "schema_version": 1,
                "device_id": body["device_id"],
                "assigned_ip": "198.19.240.2",
                "bearer_token": "devtok-lock-test",
                "revision": 1,
                "peers": [
                    {
                        "device_id": body["device_id"],
                        "wg_p2p_pubkey": body["wg_p2p_pubkey"],
                        "assigned_ip": "198.19.240.2",
                        "endpoint_ip": None,
                        "endpoint_port": None,
                    }
                ],
            }
            self._send_json(200, resp, {"X-Request-Id": "req-slow"})

    return Handler


def _make_sse_bounds_handler(args):
    peer_b_pub = args.peer_b_pub
    log_file = args.log_file
    state = {"calls": 0}
    lock = threading.Lock()

    class Handler(BaseMockHandler):
        def do_GET(self):
            if self.path != "/v1/events":
                self.send_response(404)
                self.end_headers()
                return
            with lock:
                state["calls"] += 1
                call_n = state["calls"]
            last_id = self.headers.get("Last-Event-ID", "")
            req_id = self.headers.get("X-Request-Id", f"req-{call_n}")
            _log_jsonl(
                log_file,
                {
                    "call": call_n,
                    "last_event_id": last_id,
                    "ts": time.monotonic(),
                },
            )
            try:
                if call_n == 1:
                    self._send_sse_headers(req_id)
                    self.wfile.write(b": keepalive\n\n")
                    snap1 = {
                        "schema_version": 1,
                        "revision": 1,
                        "peers": [
                            {
                                "device_id": "peer-b",
                                "wg_p2p_pubkey": peer_b_pub,
                                "assigned_ip": "198.19.240.3",
                                "endpoint_ip": "198.51.100.10",
                                "endpoint_port": 11135,
                            }
                        ],
                    }
                    frame1 = (
                        f"id: 1\nevent: snapshot\n"
                        f"data: {json.dumps(snap1)}\n\n"
                    ).encode("utf-8")
                    self.wfile.write(frame1)
                    self.wfile.flush()
                    time.sleep(0.2)
                    line = b"data: " + (b"A" * 8192) + b"\n"
                    for _ in range(256):
                        self.wfile.write(line)
                        self.wfile.flush()
                    time.sleep(0.5)
                    return

                if call_n == 2:
                    self._send_sse_headers(req_id)
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    self.wfile.write(b"data: " + (b"B" * 524288))
                    self.wfile.flush()
                    time.sleep(0.5)
                    return

                if call_n == 3:
                    self._send_sse_headers(req_id)
                    snap2 = {
                        "schema_version": 1,
                        "revision": 2,
                        "peers": [
                            {
                                "device_id": "peer-b",
                                "wg_p2p_pubkey": peer_b_pub,
                                "assigned_ip": "198.19.240.3",
                                "endpoint_ip": "198.51.100.20",
                                "endpoint_port": 11135,
                            }
                        ],
                    }
                    frame2 = (
                        f"id: 2\nevent: snapshot\n"
                        f"data: {json.dumps(snap2)}\n\n"
                    ).encode("utf-8")
                    self.wfile.write(frame2)
                    self.wfile.flush()
                    time.sleep(0.2)
                    return

                self._send_json(
                    401,
                    {"schema_version": 1, "error": "invalid_token"},
                    {"X-Request-Id": req_id},
                )
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

    return Handler


def _make_e2e_windscribe_handler(args):
    psk = "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcGs="
    init_calls = []
    ep_calls = []
    inet_pub = args.inet_pub
    p2p_pub = args.p2p_pub
    sw_pub = args.sw_pub

    class Handler(BaseMockHandler):
        def do_POST(self):
            raw = self._read_body()
            path = urlparse(self.path).path
            if path == "/v1/endpoint":
                j = json.loads(raw)
                ep_ip = j.get("endpoint_ip")
                if j.get("endpoint_mode") == "direct":
                    ep_ip = "203.0.113.88"
                ep_calls.append(
                    {
                        "device_id": j.get("device_id"),
                        "mode": j.get("endpoint_mode"),
                        "ip": ep_ip,
                        "port": j.get("endpoint_port"),
                    }
                )
                return self._send_json(
                    200,
                    {
                        "schema_version": 1,
                        "revision": 5,
                        "endpoint_ip": ep_ip,
                        "endpoint_port": j.get("endpoint_port"),
                    },
                )
            p = {
                k: v[0]
                for k, v in parse_qs(raw, keep_blank_values=True).items()
            }
            if path == "/AuthToken/login":
                return self._send_json(200, {"data": {"token": "tok1"}})
            if path == "/Session":
                return self._send_json(
                    200,
                    {
                        "data": {
                            "session_auth_hash": "e2e-sess",
                            "is_premium": 1,
                        }
                    },
                )
            if path == "/WgConfigs/init":
                init_calls.append(p.get("device_id", ""))
                return self._send_json(
                    200,
                    {
                        "data": {
                            "config": {
                                "PresharedKey": psk,
                                "AllowedIPs": "0.0.0.0/0",
                                "HashedCIDR": ["100.64.0.0/10"],
                                "DNS": "10.255.255.3",
                            }
                        }
                    },
                )
            return self._send_json(200, {"errorCode": 404})

        def do_DELETE(self):
            if urlparse(self.path).path == "/Session":
                return self._send_json(200, {"data": {"success": 1}})
            return self._send_json(200, {"errorCode": 404})

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/calls":
                return self._send_json(
                    200, {"init_calls": init_calls, "ep_calls": ep_calls}
                )
            if path == "/MyIp":
                return self._send_json(
                    200, {"data": {"user_ip": "198.51.100.77"}}
                )
            if path == "/PortMap":
                return self._send_json(
                    200,
                    {
                        "data": {
                            "portmap": [
                                {
                                    "heading": "WireGuard",
                                    "use": "ip3",
                                    "ports": ["51820"],
                                }
                            ]
                        }
                    },
                )
            if path == "/Inventory/locations":
                return self._send_json(
                    200,
                    {
                        "data": {
                            "locations": [
                                {
                                    "id": 1,
                                    "name": "Test US",
                                    "country_code": "US",
                                    "short_name": "US",
                                    "datacenters": [
                                        {
                                            "id": 10,
                                            "city": "Primary",
                                            "nick": "p1",
                                            "iata": "TST",
                                            "status": 1,
                                            "p2p": 0,
                                            "premium": 0,
                                            "wg_pubkey": inet_pub,
                                            "wg_endpoint": "a",
                                            "ovpn_x509": "a",
                                            "link_speed": 10000,
                                        },
                                        {
                                            "id": 11,
                                            "city": "P2P",
                                            "nick": "p2",
                                            "iata": "P2P",
                                            "status": 1,
                                            "p2p": 1,
                                            "premium": 0,
                                            "wg_pubkey": p2p_pub,
                                            "wg_endpoint": "b",
                                            "ovpn_x509": "b",
                                            "link_speed": 10000,
                                        },
                                        {
                                            "id": 12,
                                            "city": "Switch",
                                            "nick": "sw",
                                            "iata": "SW",
                                            "status": 1,
                                            "p2p": 0,
                                            "premium": 0,
                                            "wg_pubkey": sw_pub,
                                            "wg_endpoint": "c",
                                            "ovpn_x509": "c",
                                            "link_speed": 10000,
                                        },
                                    ],
                                }
                            ]
                        }
                    },
                )
            if path == "/Inventory/servers":
                return self._send_json(
                    200,
                    {
                        "data": {
                            "servers": [
                                {
                                    "id": 1,
                                    "host": "inet1.test",
                                    "ip": "172.30.0.1",
                                    "ip2": "172.30.0.1",
                                    "ip3": "172.30.0.1",
                                    "ipv6": 0,
                                    "dc_id": 10,
                                    "weight": 10,
                                    "net_load": 10,
                                },
                                {
                                    "id": 2,
                                    "host": "p2p1.test",
                                    "ip": "172.30.11.2",
                                    "ip2": "172.30.11.2",
                                    "ip3": "172.30.11.2",
                                    "ipv6": 0,
                                    "dc_id": 11,
                                    "weight": 10,
                                    "net_load": 20,
                                },
                                {
                                    "id": 3,
                                    "host": "inet2.test",
                                    "ip": "172.30.12.2",
                                    "ip2": "172.30.12.2",
                                    "ip3": "172.30.12.2",
                                    "ipv6": 0,
                                    "dc_id": 12,
                                    "weight": 10,
                                    "net_load": 30,
                                },
                            ]
                        }
                    },
                )
            return self._send_json(200, {"errorCode": 404})

    return Handler


HANDLERS = {
    "e2e_windscribe": _make_e2e_windscribe_handler,
    "p2p_ctrl": _make_p2p_ctrl_handler,
    "p2p_remote_fields": _make_p2p_remote_fields_handler,
    "p2p_san_err": _make_p2p_san_err_handler,
    "slow_logout_unregister": _make_slow_logout_unregister_handler,
    "slow_p2p_register": _make_slow_p2p_register_handler,
    "sse_bounds": _make_sse_bounds_handler,
    "static_json": _make_static_json_handler,
    "ws_escape": _make_ws_escape_handler,
    "ws_san_err": _make_ws_san_err_handler,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--body-file", default="")
    parser.add_argument("--boot-sec", default="")
    parser.add_argument("--ctrl-sec", default="")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--inet-pub", default="")
    parser.add_argument("--inflight-file", default="")
    parser.add_argument("--log-file", default="")
    parser.add_argument("--mode", required=True, choices=sorted(HANDLERS))
    parser.add_argument("--mode-file", default="")
    parser.add_argument("--p2p-pub", default="")
    parser.add_argument("--peer-b-pub", default="")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--sw-pub", default="")
    parser.add_argument("--tls-cert", default="")
    parser.add_argument("--tls-key", default="")
    args = parser.parse_args()

    handler_cls = HANDLERS[args.mode](args)
    srv = http.server.ThreadingHTTPServer((args.host, args.port), handler_cls)
    srv.daemon_threads = True
    if args.tls_cert and args.tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    actual_port = srv.server_address[1]
    port_path = pathlib.Path(args.port_file)
    tmp_path = port_path.with_suffix(port_path.suffix + ".tmp")
    tmp_path.write_text(f"{actual_port}\n", encoding="utf-8")
    tmp_path.replace(port_path)
    srv.serve_forever()


if __name__ == "__main__":
    main()
