"""Scenario handler factories composing Windscribe and gcm-control routers."""

import pathlib
import threading
import time
from urllib.parse import urlparse

from mock_http.control_plane import (
    ControlPlaneHandler,
    build_ctrl_error,
    build_endpoint_response,
    build_peer,
    build_register_response,
    build_snapshot,
    build_unregister_response,
)
from mock_http.runtime import BaseMockHandler, log_jsonl, parse_fail_endpoints
from mock_http.windscribe import (
    WindscribeHandler,
    WindscribeState,
    build_auth_token,
    build_awg_params,
    build_error,
    build_locations,
    build_myip,
    build_portmap,
    build_servers,
    build_session,
    build_session_deleted,
    build_wg_config,
)


def make_windscribe_handler(args):
    """Canonical Windscribe API mock server."""
    state = WindscribeState(
        large_inventory=args.large_inventory,
        delay_ms=args.delay_ms,
        fail_endpoints=parse_fail_endpoints(args.fail_endpoint),
    )

    class Handler(WindscribeHandler):
        ws_state = state

    return Handler


def make_static_json_handler(args):
    """Serve raw JSON bytes from args.body_file on every GET."""
    body_path = pathlib.Path(args.body_file)

    class Handler(BaseMockHandler):
        def do_GET(self):
            self._send_bytes(
                200, body_path.read_bytes(), content_type="application/json"
            )

    return Handler


def make_ws_escape_handler(args):
    """Windscribe scenario injecting terminal escape sequences (CWE-150)."""
    mode_path = pathlib.Path(args.mode_file)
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

    class Handler(WindscribeHandler):
        enforce_headers = False
        enforce_session = False

        def do_GET(self):
            mode = mode_path.read_text(encoding="utf-8").strip()
            if mode == "err":
                return self._send_json(
                    200,
                    build_error(
                        500, "\x1b]0;ERR_TITLE\x07\x1b[31mBadErr\x1b[0m"
                    ),
                )
            parsed = urlparse(self.path)
            if parsed.path not in self.WS_GET_ROUTES:
                return self._send_json(200, build_error(404, "Not found"))
            self._dispatch_ws_get(parsed.path, parsed.query)

        def handle_get_portmap(self, _params):
            return self._send_json(
                200,
                build_portmap(
                    [{"heading": "WireGuard", "use": "ip3", "ports": ["443"]}]
                ),
            )

        def handle_get_locations(self, _params):
            return self._send_json(
                200,
                build_locations(
                    [
                        {
                            "id": 1,
                            "name": "US",
                            "country_code": "\x1b[33mUS\x1b[0m",
                            "short_name": "US",
                            "datacenters": [
                                {
                                    "id": 10,
                                    "city": (
                                        "\x1b]0;INERT_LOC_TITLE\x07TestCity"
                                    ),
                                    "nick": "\x1b[31mINERT_NICK\x1b[0m",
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
                ),
            )

        def handle_get_servers(self, _params):
            return self._send_json(
                200,
                build_servers(
                    [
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
                    ],
                    awg_config_id=None,
                ),
            )

        def handle_get_awg_params(self, _params):
            return self._send_json(
                200,
                build_awg_params(
                    [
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
                            "countries": ["\x1b]0;INERT_AWG_TITLE\x07US"],
                            **base_awg,
                        },
                    ]
                ),
            )

    return Handler


def make_ws_san_err_handler(_args):
    """Windscribe scenario returning OSC control sequences in error bodies."""
    osc_msg = "err\x1b]0;INERT_TITLE_MARKER\x07tail"
    osc_code = "999\x1b]0;INERT_TITLE_MARKER\x07"

    class Handler(WindscribeHandler):
        enforce_headers = False
        enforce_session = False

        def handle_post_wg_configs_init(self, _params):
            return self._send_json(200, build_error(999, osc_msg))

        def handle_post_auth_token_login(self, params):
            if params.get("username", "") == "u_auth_err":
                return self._send_json(200, build_error(999, osc_msg))
            return self._send_json(200, build_auth_token("tok_san"))

        def handle_post_session(self, params):
            code = 706 if params.get("username", "") == "u_sess_706" else 999
            return self._send_json(200, build_error(code, osc_msg))

        def do_POST(self):
            path = urlparse(self.path).path
            if path not in self.WS_POST_ROUTES:
                self._read_body()
                return self._send_json(404, build_error(404, osc_msg))
            super().do_POST()

        def do_DELETE(self):
            auth = self.headers.get("Authorization", "")
            if "logout-http500" in auth:
                return self._send_json(500, build_error(osc_code, osc_msg))
            return self._send_json(200, build_error(999, osc_msg))

    return Handler


def make_p2p_ctrl_handler(args):
    """Canonical gcm-control scenario with register/endpoint/unregister/SSE."""
    peer_b_pub = args.peer_b_pub
    log_file = args.log_file
    ctrl_sec = args.ctrl_sec
    boot_sec = args.boot_sec
    lock = threading.Lock()
    state = {"sse_calls": 0}

    class Handler(ControlPlaneHandler):
        def _require_edge(self, req_id):
            if self.headers.get("X-Control-Secret", "") != ctrl_sec:
                self._reply(403, build_ctrl_error("forbidden"), req_id)
                return False
            return True

        def handle_post_register(self, body, req_id):
            if not self._require_edge(req_id):
                return
            if self.headers.get("Authorization", "") != f"Bearer {boot_sec}":
                return self._reply(403, build_ctrl_error("forbidden"), req_id)
            log_jsonl(log_file, {"path": self.path, "body": body})
            peers = [
                build_peer(
                    body["device_id"], body["wg_p2p_pubkey"], "198.19.240.2"
                ),
                build_peer("peer-b", peer_b_pub, "198.19.240.3"),
            ]
            return self._reply(
                200,
                build_register_response(
                    body["device_id"],
                    "198.19.240.2",
                    "devtok-secret-123",
                    1,
                    peers,
                ),
                req_id,
            )

        def handle_post_endpoint(self, body, req_id):
            if not self._require_edge(req_id):
                return
            if self.headers.get("Authorization", "") != (
                "Bearer devtok-secret-123"
            ):
                return self._reply(
                    401, build_ctrl_error("invalid_token"), req_id
                )
            log_jsonl(log_file, {"path": self.path, "body": body})
            if body.get("endpoint_mode") == "direct":
                if body.get("endpoint_ip") is not None:
                    return self._reply(
                        422, build_ctrl_error("invalid_endpoint"), req_id
                    )
                return self._reply(
                    200,
                    build_endpoint_response(
                        2, "203.0.113.77", body.get("endpoint_port")
                    ),
                    req_id,
                )
            return self._reply(
                200,
                build_endpoint_response(
                    2, body.get("endpoint_ip"), body.get("endpoint_port")
                ),
                req_id,
            )

        def handle_post_unregister(self, body, req_id):
            if not self._require_edge(req_id):
                return
            if self.headers.get("Authorization", "") != (
                "Bearer devtok-secret-123"
            ):
                return self._reply(
                    401, build_ctrl_error("invalid_token"), req_id
                )
            log_jsonl(log_file, {"path": self.path, "body": body})
            return self._reply(
                200, build_unregister_response("host-a", 9), req_id
            )

        def handle_get_events(self, req_id):
            with lock:
                state["sse_calls"] += 1
                call_n = state["sse_calls"]
            last_id = self.headers.get("Last-Event-ID", "")
            log_jsonl(
                log_file,
                {"path": self.path, "call": call_n, "last_event_id": last_id},
            )
            if call_n == 2:
                self._send_sse_headers(req_id)
                self._send_sse_comment("connected")
                snap = build_snapshot(
                    2,
                    [
                        build_peer(
                            "peer-b",
                            peer_b_pub,
                            "198.19.240.3",
                            "198.51.100.55",
                            11135,
                        )
                    ],
                )
                self._send_sse_frame(2, "snapshot", snap)
                time.sleep(0.15)
                return
            if call_n == 3:
                return self._reply(
                    403, build_ctrl_error("forbidden", "proxy denied"), req_id
                )
            if call_n == 4:
                return self._reply(
                    401, build_ctrl_error("invalid_token", "removed"), req_id
                )
            if call_n >= 5:
                return self._reply(
                    403, build_ctrl_error("device_revoked"), req_id
                )
            self._send_sse_headers(req_id)
            self._send_sse_comment("ping")
            time.sleep(0.1)
            snap3 = build_snapshot(
                3,
                [
                    build_peer(
                        "peer-b",
                        peer_b_pub,
                        "198.19.240.3",
                        "198.51.100.44",
                        11135,
                    )
                ],
            )
            self._send_sse_frame(3, "snapshot", snap3)
            time.sleep(0.15)
            rogue = build_snapshot(
                4,
                [
                    build_peer(
                        "evil",
                        peer_b_pub,
                        "10.0.0.5",
                        "198.51.100.99",
                        443,
                    )
                ],
            )
            self._send_sse_frame(4, "snapshot", rogue)
            time.sleep(0.15)

    return Handler


def make_p2p_san_err_handler(_args):
    """gcm-control scenario returning OSC sequences in HTTP 500 errors."""

    class Handler(ControlPlaneHandler):
        def handle_post_unregister(self, _body, _req_id):
            obj = build_ctrl_error(
                "err_code",
                "unreg\x1b]0;INERT_TITLE_MARKER\x07tail",
                schema_version=None,
            )
            self._reply(500, obj, "req-san-500")

        def handle_post_register(self, _body, _req_id):
            self._send_osc_err()

        def handle_post_endpoint(self, _body, _req_id):
            self._send_osc_err()

        def _send_osc_err(self):
            obj = build_ctrl_error(
                "err\x1b]0;INERT_TITLE_MARKER\x07code",
                "msg\x1b]0;INERT_TITLE_MARKER\x07tail",
                schema_version=None,
            )
            self._reply(500, obj, "req-san-500")

    return Handler


def make_p2p_remote_fields_handler(_args):
    """gcm-control scenario returning malformed/escaped remote fields."""

    class Handler(ControlPlaneHandler):
        def handle_post_register(self, _body, _req_id):
            obj = {
                "assigned_ip": "\x1b]0;gcm-test-title\x07",
                "bearer_token": "tok-verify-123",
                "revision": 1,
                "peers": [],
            }
            self._reply(200, obj, "req-rf-200")

        def handle_post_endpoint(self, body, _req_id):
            did = body.get("device_id", "")
            if did == "dev-bad-rev":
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
            self._reply(200, obj, "req-rf-200")

    return Handler


def make_slow_logout_unregister_handler(args):
    """Combined Windscribe DELETE /Session + gcm-control /v1/unregister."""
    inflight_path = pathlib.Path(args.inflight_file)

    class Handler(WindscribeHandler, ControlPlaneHandler):
        enforce_headers = False
        enforce_session = False

        def handle_delete_session(self):
            inflight_path.write_text("delete_session", encoding="utf-8")
            time.sleep(0.6)
            return self._send_json(200, build_session_deleted())

        def do_POST(self):
            path = urlparse(self.path).path
            raw = self._read_body()
            self._dispatch_ctrl_post(path, raw)

        def handle_post_unregister(self, _body, _req_id):
            auth = self.headers.get("Authorization", "")
            inflight_path.write_text("unregister", encoding="utf-8")
            time.sleep(0.6)
            if auth == "Bearer fail-tok":
                return self._reply(
                    500,
                    build_ctrl_error(
                        "server_error", "injected", schema_version=None
                    ),
                    "req-unreg-fail",
                )
            return self._reply(
                200, build_unregister_response("host-lock", 2), "req-unreg-ok"
            )

    return Handler


def make_slow_p2p_register_handler(args):
    """Delayed gcm-control /v1/register for lock-free registration tests."""
    inflight_path = pathlib.Path(args.inflight_file)

    class Handler(ControlPlaneHandler):
        def handle_post_register(self, body, _req_id):
            inflight_path.write_text("1", encoding="utf-8")
            time.sleep(0.6)
            peer = build_peer(
                body["device_id"], body["wg_p2p_pubkey"], "198.19.240.2"
            )
            resp = build_register_response(
                body["device_id"],
                "198.19.240.2",
                "devtok-lock-test",
                1,
                [peer],
            )
            self._reply(200, resp, "req-slow")

    return Handler


def make_sse_bounds_handler(args):
    """gcm-control SSE scenario testing oversized frames and reconnects."""
    peer_b_pub = args.peer_b_pub
    log_file = args.log_file
    lock = threading.Lock()
    state = {"calls": 0}

    class Handler(ControlPlaneHandler):
        def handle_get_events(self, req_id):
            with lock:
                state["calls"] += 1
                call_n = state["calls"]
            last_id = self.headers.get("Last-Event-ID", "")
            effective_req = self.headers.get("X-Request-Id", f"req-{call_n}")
            log_jsonl(
                log_file,
                {
                    "call": call_n,
                    "last_event_id": last_id,
                    "ts": time.monotonic(),
                },
            )
            try:
                if call_n == 1:
                    self._send_sse_headers(effective_req)
                    self._send_sse_comment("keepalive")
                    snap1 = build_snapshot(
                        1,
                        [
                            build_peer(
                                "peer-b",
                                peer_b_pub,
                                "198.19.240.3",
                                "198.51.100.10",
                                11135,
                            )
                        ],
                    )
                    self._send_sse_frame(1, "snapshot", snap1)
                    time.sleep(0.2)
                    line = b"data: " + (b"A" * 8192) + b"\n"
                    for _ in range(256):
                        self.wfile.write(line)
                        self.wfile.flush()
                    time.sleep(0.5)
                    return

                if call_n == 2:
                    self._send_sse_headers(effective_req)
                    self._send_sse_comment("keepalive")
                    self.wfile.write(b"data: " + (b"B" * 524288))
                    self.wfile.flush()
                    time.sleep(0.5)
                    return

                if call_n == 3:
                    self._send_sse_headers(effective_req)
                    snap2 = build_snapshot(
                        2,
                        [
                            build_peer(
                                "peer-b",
                                peer_b_pub,
                                "198.19.240.3",
                                "198.51.100.20",
                                11135,
                            )
                        ],
                    )
                    self._send_sse_frame(2, "snapshot", snap2)
                    time.sleep(0.2)
                    return

                self._reply(
                    401, build_ctrl_error("invalid_token"), effective_req
                )
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

    return Handler


def make_e2e_windscribe_handler(args):
    """E2E Windscribe + /v1/endpoint + /calls mock using canonical builders."""
    lock = threading.Lock()
    init_calls = []
    ep_calls = []
    inet_pub = args.inet_pub
    p2p_pub = args.p2p_pub
    sw_pub = args.sw_pub

    class Handler(WindscribeHandler, ControlPlaneHandler):
        enforce_headers = False
        enforce_session = False

        def do_POST(self):
            path = urlparse(self.path).path
            raw = self._read_body()
            if path in self.CTRL_POST_ROUTES:
                return self._dispatch_ctrl_post(path, raw)
            if path not in self.WS_POST_ROUTES:
                return self._send_json(200, {"errorCode": 404})
            self._dispatch_ws_post(path, raw)

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/calls":
                with lock:
                    payload = {
                        "init_calls": list(init_calls),
                        "ep_calls": list(ep_calls),
                    }
                return self._send_json(200, payload)
            if parsed.path not in self.WS_GET_ROUTES:
                return self._send_json(200, {"errorCode": 404})
            self._dispatch_ws_get(parsed.path, parsed.query)

        def do_DELETE(self):
            path = urlparse(self.path).path
            if path not in self.WS_DELETE_ROUTES:
                return self._send_json(200, {"errorCode": 404})
            self._dispatch_ws_delete(path)

        def handle_post_endpoint(self, body, _req_id):
            ep_ip = body.get("endpoint_ip")
            if body.get("endpoint_mode") == "direct":
                ep_ip = "203.0.113.88"
            with lock:
                ep_calls.append(
                    {
                        "device_id": body.get("device_id"),
                        "mode": body.get("endpoint_mode"),
                        "ip": ep_ip,
                        "port": body.get("endpoint_port"),
                    }
                )
            return self._send_json(
                200,
                build_endpoint_response(5, ep_ip, body.get("endpoint_port")),
            )

        def handle_post_auth_token_login(self, _params):
            return self._send_json(200, build_auth_token("tok1"))

        def handle_post_session(self, _params):
            return self._send_json(200, build_session("e2e-sess", is_premium=1))

        def handle_post_wg_configs_init(self, params):
            with lock:
                init_calls.append(params.get("device_id", ""))
            return self._send_json(200, build_wg_config())

        def handle_get_myip(self, _params):
            return self._send_json(200, build_myip(user_ip="198.51.100.77"))

        def handle_get_portmap(self, _params):
            return self._send_json(
                200,
                build_portmap(
                    [{"heading": "WireGuard", "use": "ip3", "ports": ["51820"]}]
                ),
            )

        def handle_get_locations(self, _params):
            return self._send_json(
                200,
                build_locations(
                    [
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
                ),
            )

        def handle_get_servers(self, _params):
            return self._send_json(
                200,
                build_servers(
                    [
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
                    ],
                    awg_config_id=None,
                ),
            )

    return Handler


SCENARIOS = {
    "e2e_windscribe": make_e2e_windscribe_handler,
    "p2p_ctrl": make_p2p_ctrl_handler,
    "p2p_remote_fields": make_p2p_remote_fields_handler,
    "p2p_san_err": make_p2p_san_err_handler,
    "slow_logout_unregister": make_slow_logout_unregister_handler,
    "slow_p2p_register": make_slow_p2p_register_handler,
    "sse_bounds": make_sse_bounds_handler,
    "static_json": make_static_json_handler,
    "windscribe": make_windscribe_handler,
    "ws_escape": make_ws_escape_handler,
    "ws_san_err": make_ws_san_err_handler,
}
