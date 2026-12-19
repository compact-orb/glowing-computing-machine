#!/usr/bin/env python3
"""Mock Windscribe API server for Phase 1/2 offline verification."""

import argparse
import base64
import hashlib
import json
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SIG_TOKEN = "if_you_copy_this_you_might_die_a_painful_death"
ASCII_ART_B64 = base64.b64encode(b"\x1b[32m9421\x1b[0m\r\n").decode()


class MockState:
    def __init__(self, large_inventory=False, delay_ms=0, fail_endpoints=None):
        self.large_inventory = large_inventory
        self.delay_ms = delay_ms
        self.fail_endpoints = dict(fail_endpoints or {})
        self.lock = threading.Lock()
        self.active_sessions = {"valid-sess-hash": 1}
        self.retry_1310_seen = set()
        self.used_slots = set()
        self.slot_limit = 3
        self.deleted_sessions = []
        self.issued_tokens = set()
        self.token_seq = 0
        self.calls = []
        self.path_counts = Counter()


def make_handler(state: MockState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send_json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_headers(self, expect_form=False):
            ua = self.headers.get("User-Agent", "")
            if not ua.startswith("Windscribe/2.26.4 ("):
                return f"Bad User-Agent: {ua}"
            ct = self.headers.get("Content-Type", "")
            if expect_form:
                if "text/html" in ct:
                    return f"Forbidden Content-Type: {ct}"
                if "application/x-www-form-urlencoded" not in ct:
                    return f"Missing form Content-Type: {ct}"
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return f"Missing Authorization header: {auth}"
            return None

        def _bearer(self):
            return self.headers.get("Authorization", "")[7:]

        def _record_call(self, method, path, params):
            with state.lock:
                state.calls.append((method, path, dict(params)))
                state.path_counts[path] += 1

        def _maybe_delay_and_fault(self, path):
            if state.delay_ms > 0:
                time.sleep(state.delay_ms / 1000.0)
            fault = state.fail_endpoints.get(path)
            if fault == "close":
                self.close_connection = True
                return True
            if fault == "invalid_json":
                body = b"not-json{"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return True
            if fault == "701":
                self._send_json(
                    200, {"errorCode": 701, "errorMessage": "Session expired"}
                )
                return True
            if fault == "error500":
                self._send_json(
                    200, {"errorCode": 500, "errorMessage": "Injected error"}
                )
                return True
            return False

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode()
            path = urlparse(self.path).path
            if path == "/_mock/reset":
                with state.lock:
                    state.calls.clear()
                    state.path_counts.clear()
                return self._send_json(200, {"ok": True})
            params = {
                k: v[0]
                for k, v in parse_qs(raw, keep_blank_values=True).items()
            }
            self._record_call("POST", path, params)
            if self._maybe_delay_and_fault(path):
                return

            err = self._check_headers(expect_form=True)
            if err:
                return self._send_json(
                    400, {"errorCode": 500, "errorMessage": err}
                )
            if not params.get("platform") or not params.get("app_version"):
                return self._send_json(
                    200,
                    {
                        "errorCode": 500,
                        "errorMessage": "Missing platform/app_version",
                    },
                )

            if path == "/AuthToken/login":
                if self._bearer() != "0":
                    return self._send_json(
                        200, {"errorCode": 500, "errorMessage": "Need Bearer 0"}
                    )
                user = params.get("username", "")
                if user == "user_502":
                    return self._send_json(
                        200, {"errorCode": 502, "errorMessage": "Bad user"}
                    )
                if user == "user_707":
                    return self._send_json(
                        200, {"errorCode": 707, "errorMessage": "Rate limit"}
                    )
                state.token_seq += 1
                tok = f"tok_{user}_{state.token_seq}"
                state.issued_tokens.add(tok)
                resp = {"data": {"token": tok}}
                if user == "user_captcha":
                    resp["data"]["captcha"] = {"ascii_art": ASCII_ART_B64}
                return self._send_json(200, resp)

            if path == "/Session":
                if self._bearer() != "0":
                    return self._send_json(
                        200, {"errorCode": 500, "errorMessage": "Need Bearer 0"}
                    )
                tok = params.get("secure_token", "")
                sig = params.get("secure_token_sig", "")
                exp_sig = hashlib.sha256((tok + SIG_TOKEN).encode()).hexdigest()
                if sig != exp_sig or tok not in state.issued_tokens:
                    return self._send_json(
                        200, {"errorCode": 708, "errorMessage": "Bad sig"}
                    )
                state.issued_tokens.discard(tok)
                user = params.get("username", "")
                if user == "user_702" or params.get("password") == "wrongpass":
                    return self._send_json(
                        200, {"errorCode": 702, "errorMessage": "Bad creds"}
                    )
                if user == "user_706":
                    return self._send_json(
                        200,
                        {"errorCode": 706, "errorMessage": "Banned account"},
                    )
                if (
                    user == "user_captcha"
                    and params.get("captcha_solution") != "9421"
                ):
                    return self._send_json(
                        200, {"errorCode": 702, "errorMessage": "Bad captcha"}
                    )
                if user == "user_2fa":
                    c2fa = params.get("2fa_code", "")
                    if not c2fa:
                        return self._send_json(
                            200,
                            {"errorCode": 1340, "errorMessage": "Need 2FA"},
                        )
                    if c2fa != "123456":
                        return self._send_json(
                            200,
                            {"errorCode": 1341, "errorMessage": "Bad 2FA"},
                        )
                sess = f"1001:3:1700000000:sess-{user}"
                state.active_sessions[sess] = 1
                return self._send_json(
                    200, {"data": {"session_auth_hash": sess, "is_premium": 1}}
                )

            if path == "/WgConfigs/init":
                sess = self._bearer()
                if sess not in state.active_sessions:
                    return self._send_json(
                        200, {"errorCode": 701, "errorMessage": "Bad session"}
                    )
                dev = params.get("device_id", "")
                pub = params.get("wg_pubkey", "")
                if dev == "retry-1310" and dev not in state.retry_1310_seen:
                    state.retry_1310_seen.add(dev)
                    return self._send_json(
                        200, {"errorCode": 1310, "errorMessage": "Retry"}
                    )
                force = params.get("force_init", "0") == "1"
                if (
                    dev not in state.used_slots
                    and len(state.used_slots) >= state.slot_limit
                ):
                    if not force:
                        return self._send_json(
                            200,
                            {"errorCode": 1313, "errorMessage": "Key limit"},
                        )
                    state.used_slots.clear()
                state.used_slots.add(dev)
                return self._send_json(
                    200,
                    {
                        "data": {
                            "config": {
                                "PresharedKey": (
                                    "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcH"
                                    "NrcGs="
                                ),
                                "AllowedIPs": "0.0.0.0/0",
                                "AllowedIPsV6": "::/0",
                                "HashedCIDR": ["100.64.0.0/10"],
                                "HashedCIDRv6": ["fd00:1234::/48"],
                                "DNS": "10.255.255.3",
                                "wg_pubkey_echo": pub,
                            }
                        }
                    },
                )

            return self._send_json(
                404, {"errorCode": 404, "errorMessage": "Not found"}
            )

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/_mock/stats":
                with state.lock:
                    counts = dict(state.path_counts)
                return self._send_json(
                    200, {"counts": counts, "total": sum(counts.values())}
                )
            params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            self._record_call("GET", path, params)
            if self._maybe_delay_and_fault(path):
                return

            err = self._check_headers(expect_form=False)
            if err:
                return self._send_json(
                    400, {"errorCode": 500, "errorMessage": err}
                )

            if path == "/MyIp":
                if self._bearer() != "0":
                    return self._send_json(
                        200, {"errorCode": 500, "errorMessage": "Need Bearer 0"}
                    )
                return self._send_json(
                    200, {"data": {"user_ip": "203.0.113.55", "our_ip": 1}}
                )

            if self._bearer() not in state.active_sessions:
                return self._send_json(
                    200, {"errorCode": 701, "errorMessage": "Bad session"}
                )

            if path == "/PortMap":
                return self._send_json(
                    200,
                    {
                        "data": {
                            "portmap": [
                                {
                                    "heading": "IKEv2",
                                    "use": "ip",
                                    "ports": ["500"],
                                },
                                {
                                    "heading": "WireGuard",
                                    "use": "ip3",
                                    "ports": ["443", "53"],
                                },
                            ]
                        }
                    },
                )

            if path == "/Inventory/locations":
                locs = [
                    {
                        "id": 1,
                        "name": "US East",
                        "country_code": "US",
                        "short_name": "US-E",
                        "datacenters": [
                            {
                                "id": 10,
                                "city": "Ashburn",
                                "nick": "ash",
                                "iata": "IAD",
                                "status": 1,
                                "p2p": 1,
                                "premium": 1,
                                "wg_pubkey": (
                                    "f/HLeQf1Bp6MpVZIbpQzjg8/Zb5kQB6hpwtbIsBg"
                                    "CHE="
                                ),
                                "wg_endpoint": "ash.example.net",
                                "ovpn_x509": "ash",
                                "link_speed": 10000,
                            },
                            {
                                "id": 11,
                                "city": "Miami",
                                "nick": "mia",
                                "iata": "MIA",
                                "status": 1,
                                "p2p": 0,
                                "premium": 0,
                                "wg_pubkey": (
                                    "v8yTgxOMZjdZkCUoBVMUOiDBYgaNzQ9OfXc+uz2G"
                                    "UDc="
                                ),
                                "wg_endpoint": "mia.example.net",
                                "ovpn_x509": "mia",
                                "link_speed": 10000,
                            },
                            {
                                "id": 12,
                                "city": "Boston",
                                "nick": "bos",
                                "iata": "BOS",
                                "status": 1,
                                "p2p": 1,
                                "premium": 1,
                                "wg_pubkey": (
                                    "f/HLeQf1Bp6MpVZIbpQzjg8/Zb5kQB6hpwtbIsBg"
                                    "CHE="
                                ),
                                "wg_endpoint": "bos.example.net",
                                "ovpn_x509": "bos",
                                "link_speed": 10000,
                            },
                        ],
                    },
                    {
                        "id": 2,
                        "name": "Germany",
                        "country_code": "DE",
                        "short_name": "DE-C",
                        "datacenters": [
                            {
                                "id": 20,
                                "city": "Frankfurt",
                                "nick": "fra",
                                "iata": "FRA",
                                "status": 1,
                                "p2p": 1,
                                "premium": 1,
                                "wg_pubkey": (
                                    "f/HLeQf1Bp6MpVZIbpQzjg8/Zb5kQB6hpwtbIsBg"
                                    "CHE="
                                ),
                                "wg_endpoint": "fra.example.net",
                                "ovpn_x509": "fra",
                                "link_speed": 10000,
                            },
                            {
                                "id": 21,
                                "city": "Berlin",
                                "nick": "ber",
                                "iata": "BER",
                                "status": 1,
                                "p2p": 1,
                                "premium": 1,
                                "wg_pubkey": (
                                    "v8yTgxOMZjdZkCUoBVMUOiDBYgaNzQ9OfXc+uz2G"
                                    "UDc="
                                ),
                                "wg_endpoint": "ber.example.net",
                                "ovpn_x509": "ber",
                                "link_speed": 10000,
                            },
                        ],
                    },
                ]
                if state.large_inventory:
                    for idx in range(200, 750):
                        locs.append(
                            {
                                "id": idx,
                                "name": f"Filler {idx}",
                                "country_code": "XX",
                                "short_name": f"X{idx}",
                                "datacenters": [
                                    {
                                        "id": idx * 10,
                                        "city": f"City{idx}",
                                        "nick": f"c{idx}",
                                        "iata": "XXX",
                                        "status": 0,
                                        "p2p": 0,
                                        "premium": 1,
                                        "wg_pubkey": "A" * 43 + "=",
                                        "wg_endpoint": "pad.invalid",
                                        "ovpn_x509": "pad",
                                        "link_speed": 1000,
                                    }
                                ],
                            }
                        )
                return self._send_json(200, {"data": {"locations": locs}})

            if path == "/Inventory/servers":
                # Healthy server omits "fd" field completely.
                srvs = [
                    {
                        "id": 100,
                        "host": "us-east-fd.windscribe.com",
                        "ip": "198.51.100.1",
                        "ip2": "198.51.100.2",
                        "ip3": "198.51.100.3",
                        "ipv6": 0,
                        "dc_id": 10,
                        "weight": 5,
                        "net_load": 5,
                        "fd": 1,
                    },
                    {
                        "id": 101,
                        "host": "us-east-nullip3.windscribe.com",
                        "ip": "198.51.100.10",
                        "ip2": "198.51.100.11",
                        "ip3": None,
                        "ipv6": 1,
                        "dc_id": 10,
                        "weight": 10,
                        "net_load": 10,
                    },
                    {
                        "id": 102,
                        "host": "us-east-good.windscribe.com",
                        "ip": "198.51.100.20",
                        "ip2": "198.51.100.21",
                        "ip3": "198.51.100.22",
                        "ipv6": 0,
                        "dc_id": 10,
                        "weight": 10,
                        "net_load": 20,
                    },
                    {
                        "id": 103,
                        "host": "us-mia-nop2p.windscribe.com",
                        "ip": "198.51.100.30",
                        "ip2": "198.51.100.31",
                        "ip3": "198.51.100.32",
                        "ipv6": 1,
                        "dc_id": 11,
                        "weight": 10,
                        "net_load": 5,
                    },
                    {
                        "id": 104,
                        "host": "de-fra-b.windscribe.com",
                        "ip": "198.51.100.40",
                        "ip2": "198.51.100.41",
                        "ip3": "198.51.100.42",
                        "ipv6": 0,
                        "dc_id": 20,
                        "weight": 10,
                        "net_load": 15,
                    },
                    {
                        "id": 105,
                        "host": "de-fra-a.windscribe.com",
                        "ip": "198.51.100.43",
                        "ip2": "198.51.100.44",
                        "ip3": "198.51.100.45",
                        "ipv6": 0,
                        "dc_id": 20,
                        "weight": 10,
                        "net_load": 15,
                    },
                    {
                        "id": 106,
                        "host": "de-fra-hiw.windscribe.com",
                        "ip": "198.51.100.46",
                        "ip2": "198.51.100.47",
                        "ip3": "198.51.100.48",
                        "ipv6": 0,
                        "dc_id": 20,
                        "weight": 20,
                        "net_load": 15,
                    },
                    {
                        "id": 107,
                        "host": "de-fra-heavy.windscribe.com",
                        "ip": "198.51.100.49",
                        "ip2": "198.51.100.50",
                        "ip3": "198.51.100.51",
                        "ipv6": 0,
                        "dc_id": 20,
                        "weight": 50,
                        "net_load": 30,
                    },
                    {
                        "id": 108,
                        "host": "de-ber-z.windscribe.com",
                        "ip": "198.51.100.52",
                        "ip2": "198.51.100.53",
                        "ip3": "198.51.100.54",
                        "ipv6": 0,
                        "dc_id": 21,
                        "weight": 10,
                        "net_load": 15,
                    },
                    {
                        "id": 109,
                        "host": "de-ber-a.windscribe.com",
                        "ip": "198.51.100.55",
                        "ip2": "198.51.100.56",
                        "ip3": "198.51.100.57",
                        "ipv6": 0,
                        "dc_id": 21,
                        "weight": 10,
                        "net_load": 15,
                    },
                    {
                        "id": 110,
                        "host": "null-dc.windscribe.com",
                        "ip": "198.51.100.60",
                        "ip2": "198.51.100.61",
                        "ip3": "198.51.100.62",
                        "ipv6": 0,
                        "dc_id": None,
                        "weight": 99,
                        "net_load": 1,
                    },
                    {
                        "id": 111,
                        "host": "str-dc.windscribe.com",
                        "ip": "198.51.100.63",
                        "ip2": "198.51.100.64",
                        "ip3": "198.51.100.65",
                        "ipv6": 0,
                        "dc_id": "10",
                        "weight": 99,
                        "net_load": 1,
                    },
                ]
                if state.large_inventory:
                    for idx in range(200, 950):
                        srvs.append(
                            {
                                "id": idx * 10,
                                "host": f"pad-{idx}.windscribe.com",
                                "ip": "198.51.100.250",
                                "ip2": "198.51.100.251",
                                "ip3": "198.51.100.252",
                                "dc_id": idx * 10,
                                "weight": 1,
                                "net_load": 99,
                            }
                        )
                return self._send_json(
                    200,
                    {
                        "data": {
                            "amneziawg_config_id": "p2",
                            "servers": srvs,
                        }
                    },
                )

            if path == "/UnblockParams/amneziawg":
                if params.get("amneziawg_version") != "2.0.0":
                    return self._send_json(
                        200,
                        {"errorCode": 500, "errorMessage": "Bad awg version"},
                    )
                return self._send_json(
                    200,
                    {
                        "data": {
                            "params": [
                                {
                                    "id": "p1",
                                    "title": "Standard",
                                    "countries": ["IR", "RU"],
                                    "Jc": 4,
                                    "Jmin": 40,
                                    "Jmax": 70,
                                    "S1": 29,
                                    "S2": 87,
                                    "S3": 0,
                                    "S4": 0,
                                    "H1": "100-200",
                                    "H2": "300-400",
                                    "H3": "500-600",
                                    "H4": "700-800",
                                    "I1": "<b 0xc600>",
                                    "I2": "",
                                },
                                {
                                    "id": "p2",
                                    "title": "Hinted Preset",
                                    "countries": ["CN"],
                                    "Jc": 5,
                                    "Jmin": 10,
                                    "Jmax": 50,
                                    "S1": 15,
                                    "S2": 30,
                                    "S3": 10,
                                    "S4": 16,
                                    "H1": "97329410",
                                    "H2": "907372093",
                                    "H3": "1342305062",
                                    "H4": "1802786097",
                                    "I1": "<b 0xc601>",
                                    "I2": "<t>",
                                },
                                {
                                    "id": "p_bad",
                                    "title": "BadControl",
                                    "countries": [],
                                    "Jc": 1,
                                    "Jmin": 1,
                                    "Jmax": 2,
                                    "S1": 1,
                                    "S2": 2,
                                    "S3": 0,
                                    "S4": 0,
                                    "H1": "1",
                                    "H2": "2",
                                    "H3": "3",
                                    "H4": "4",
                                    "I1": "bad\nline",
                                },
                            ]
                        }
                    },
                )

            return self._send_json(
                404, {"errorCode": 404, "errorMessage": "Not found"}
            )

        def do_DELETE(self):
            parsed = urlparse(self.path)
            path = parsed.path
            err = self._check_headers(expect_form=False)
            if err:
                return self._send_json(
                    400, {"errorCode": 500, "errorMessage": err}
                )
            if path == "/Session":
                sess = self._bearer()
                state.deleted_sessions.append(sess)
                state.active_sessions.pop(sess, None)
                return self._send_json(200, {"data": {"success": 1}})
            return self._send_json(
                404, {"errorCode": 404, "errorMessage": "Not found"}
            )

    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--delay-ms", type=int, default=0)
    parser.add_argument("--fail-endpoint", action="append", default=[])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--large-inventory", action="store_true")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-file", default="")
    args = parser.parse_args()

    fail_map = {}
    for spec in args.fail_endpoint:
        if ":" in spec:
            ep, mode = spec.rsplit(":", 1)
            fail_map[ep] = mode

    state = MockState(
        large_inventory=args.large_inventory,
        delay_ms=args.delay_ms,
        fail_endpoints=fail_map,
    )
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    actual_port = srv.server_address[1]
    if args.port_file:
        with open(args.port_file, "w", encoding="utf-8") as fh:
            fh.write(f"{actual_port}\n")
    else:
        print(f"MOCK_WINDSCRIBE_PORT={actual_port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
