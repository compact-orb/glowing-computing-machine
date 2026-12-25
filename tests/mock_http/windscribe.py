"""Canonical Windscribe API router, state model, and response builders."""

import base64
import hashlib
import threading
from collections import Counter
from urllib.parse import parse_qs, urlparse

from mock_http.runtime import BaseMockHandler, maybe_delay_and_fault

SIG_TOKEN = "if_you_copy_this_you_might_die_a_painful_death"
ASCII_ART_B64 = base64.b64encode(b"\x1b[32m9421\x1b[0m\r\n").decode("ascii")
DEFAULT_PSK = "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcGs="
_PUBKEY_A = "f/HLeQf1Bp6MpVZIbpQzjg8/Zb5kQB6hpwtbIsBgCHE="
_PUBKEY_B = "v8yTgxOMZjdZkCUoBVMUOiDBYgaNzQ9OfXc+uz2GUDc="


def build_error(code, message):
    """Build a canonical Windscribe error envelope."""
    return {"errorCode": code, "errorMessage": message}


def build_auth_token(token, captcha_ascii_b64=None):
    """Build a canonical /AuthToken/login response."""
    data = {"token": token}
    if captcha_ascii_b64 is not None:
        data["captcha"] = {"ascii_art": captcha_ascii_b64}
    return {"data": data}


def build_session(session_hash, is_premium=1):
    """Build a canonical POST /Session response."""
    return {
        "data": {"session_auth_hash": session_hash, "is_premium": is_premium}
    }


def build_session_deleted(success=1):
    """Build a canonical DELETE /Session response."""
    return {"data": {"success": success}}


def build_wg_config(
    psk=DEFAULT_PSK,
    allowed_ips="0.0.0.0/0",
    allowed_ips_v6="::/0",
    hashed_cidr=None,
    hashed_cidr_v6=None,
    dns="10.255.255.3",
    wg_pubkey_echo=None,
):
    """Build a canonical /WgConfigs/init response."""
    cfg = {
        "PresharedKey": psk,
        "AllowedIPs": allowed_ips,
        "AllowedIPsV6": allowed_ips_v6,
        "HashedCIDR": (
            ["100.64.0.0/10"] if hashed_cidr is None else list(hashed_cidr)
        ),
        "HashedCIDRv6": (
            ["fd00:1234::/48"]
            if hashed_cidr_v6 is None
            else list(hashed_cidr_v6)
        ),
        "DNS": dns,
    }
    if wg_pubkey_echo is not None:
        cfg["wg_pubkey_echo"] = wg_pubkey_echo
    return {"data": {"config": cfg}}


def build_myip(user_ip="203.0.113.55", our_ip=1):
    """Build a canonical /MyIp response."""
    return {"data": {"user_ip": user_ip, "our_ip": our_ip}}


def build_portmap(entries=None):
    """Build a canonical /PortMap response."""
    if entries is None:
        entries = [
            {"heading": "IKEv2", "use": "ip", "ports": ["500"]},
            {"heading": "WireGuard", "use": "ip3", "ports": ["443", "53"]},
        ]
    return {"data": {"portmap": entries}}


def _default_locations(large_inventory=False):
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
                    "wg_pubkey": _PUBKEY_A,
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
                    "wg_pubkey": _PUBKEY_B,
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
                    "wg_pubkey": _PUBKEY_A,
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
                    "wg_pubkey": _PUBKEY_A,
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
                    "wg_pubkey": _PUBKEY_B,
                    "wg_endpoint": "ber.example.net",
                    "ovpn_x509": "ber",
                    "link_speed": 10000,
                },
            ],
        },
    ]
    if large_inventory:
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
    return locs


def build_locations(locations=None, large_inventory=False):
    """Build a canonical /Inventory/locations response."""
    if locations is None:
        locations = _default_locations(large_inventory=large_inventory)
    return {"data": {"locations": locations}}


def _default_servers(large_inventory=False):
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
    if large_inventory:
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
    return srvs


def build_servers(servers=None, large_inventory=False, awg_config_id="p2"):
    """Build a canonical /Inventory/servers response."""
    if servers is None:
        servers = _default_servers(large_inventory=large_inventory)
    data = {"servers": servers}
    if awg_config_id is not None:
        data["amneziawg_config_id"] = awg_config_id
    return {"data": data}


def _default_awg_params():
    return [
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


def build_awg_params(params=None):
    """Build a canonical /UnblockParams/amneziawg response."""
    if params is None:
        params = _default_awg_params()
    return {"data": {"params": params}}


class WindscribeState:
    """Thread-safe mutable state for the canonical Windscribe mock."""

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

    def record_call(self, method, path, params):
        with self.lock:
            self.calls.append((method, path, dict(params)))
            self.path_counts[path] += 1

    def reset_stats(self):
        with self.lock:
            self.calls.clear()
            self.path_counts.clear()

    def stats(self):
        with self.lock:
            counts = dict(self.path_counts)
        return {"counts": counts, "total": sum(counts.values())}

    def issue_token(self, user):
        with self.lock:
            self.token_seq += 1
            tok = f"tok_{user}_{self.token_seq}"
            self.issued_tokens.add(tok)
            return tok

    def consume_token(self, tok):
        with self.lock:
            if tok not in self.issued_tokens:
                return False
            self.issued_tokens.discard(tok)
            return True


class WindscribeHandler(BaseMockHandler):
    """Canonical Windscribe HTTP API handler with per-route methods."""

    ws_state = None
    enforce_headers = True
    enforce_session = True

    WS_POST_ROUTES = {
        "/AuthToken/login": "handle_post_auth_token_login",
        "/Session": "handle_post_session",
        "/WgConfigs/init": "handle_post_wg_configs_init",
    }
    WS_GET_ROUTES = {
        "/MyIp": "handle_get_myip",
        "/PortMap": "handle_get_portmap",
        "/Inventory/locations": "handle_get_locations",
        "/Inventory/servers": "handle_get_servers",
        "/UnblockParams/amneziawg": "handle_get_awg_params",
    }
    WS_DELETE_ROUTES = {
        "/Session": "handle_delete_session",
    }

    def _bearer(self):
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.startswith("Bearer ") else ""

    def _check_ws_headers(self, expect_form=False):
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

    def _parse_form(self, raw):
        return {
            k: v[0]
            for k, v in parse_qs(raw, keep_blank_values=True).items()
        }

    def _dispatch_ws_post(self, path, raw):
        if path == "/_mock/reset" and self.ws_state is not None:
            self.ws_state.reset_stats()
            return self._send_json(200, {"ok": True})
        params = self._parse_form(raw)
        if self.ws_state is not None:
            self.ws_state.record_call("POST", path, params)
            if maybe_delay_and_fault(
                self,
                self.ws_state.delay_ms,
                self.ws_state.fail_endpoints,
                path,
            ):
                return
        if self.enforce_headers:
            err = self._check_ws_headers(expect_form=True)
            if err:
                return self._send_json(400, build_error(500, err))
            if not params.get("platform") or not params.get("app_version"):
                return self._send_json(
                    200, build_error(500, "Missing platform/app_version")
                )
        method_name = self.WS_POST_ROUTES.get(path)
        if method_name is not None:
            return getattr(self, method_name)(params)
        return self._send_json(404, build_error(404, "Not found"))

    def _dispatch_ws_get(self, path, query):
        if path == "/_mock/stats" and self.ws_state is not None:
            return self._send_json(200, self.ws_state.stats())
        params = {k: v[0] for k, v in parse_qs(query).items()}
        if self.ws_state is not None:
            self.ws_state.record_call("GET", path, params)
            if maybe_delay_and_fault(
                self,
                self.ws_state.delay_ms,
                self.ws_state.fail_endpoints,
                path,
            ):
                return
        if self.enforce_headers:
            err = self._check_ws_headers(expect_form=False)
            if err:
                return self._send_json(400, build_error(500, err))
        if (
            self.enforce_session
            and path != "/MyIp"
            and self.ws_state is not None
            and self._bearer() not in self.ws_state.active_sessions
        ):
            return self._send_json(200, build_error(701, "Bad session"))
        method_name = self.WS_GET_ROUTES.get(path)
        if method_name is not None:
            return getattr(self, method_name)(params)
        return self._send_json(404, build_error(404, "Not found"))

    def _dispatch_ws_delete(self, path):
        if self.enforce_headers:
            err = self._check_ws_headers(expect_form=False)
            if err:
                return self._send_json(400, build_error(500, err))
        method_name = self.WS_DELETE_ROUTES.get(path)
        if method_name is not None:
            return getattr(self, method_name)()
        return self._send_json(404, build_error(404, "Not found"))

    def do_POST(self):
        path = urlparse(self.path).path
        raw = self._read_body()
        self._dispatch_ws_post(path, raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        self._dispatch_ws_get(parsed.path, parsed.query)

    def do_DELETE(self):
        path = urlparse(self.path).path
        self._dispatch_ws_delete(path)

    def handle_post_auth_token_login(self, params):
        if self._bearer() != "0":
            return self._send_json(200, build_error(500, "Need Bearer 0"))
        user = params.get("username", "")
        if user == "user_502":
            return self._send_json(200, build_error(502, "Bad user"))
        if user == "user_707":
            return self._send_json(200, build_error(707, "Rate limit"))
        tok = self.ws_state.issue_token(user)
        captcha = ASCII_ART_B64 if user == "user_captcha" else None
        return self._send_json(200, build_auth_token(tok, captcha))

    def handle_post_session(self, params):
        if self._bearer() != "0":
            return self._send_json(200, build_error(500, "Need Bearer 0"))
        tok = params.get("secure_token", "")
        sig = params.get("secure_token_sig", "")
        exp_sig = hashlib.sha256((tok + SIG_TOKEN).encode()).hexdigest()
        if sig != exp_sig or not self.ws_state.consume_token(tok):
            return self._send_json(200, build_error(708, "Bad sig"))
        user = params.get("username", "")
        if user == "user_702" or params.get("password") == "wrongpass":
            return self._send_json(200, build_error(702, "Bad creds"))
        if user == "user_706":
            return self._send_json(200, build_error(706, "Banned account"))
        if (
            user == "user_captcha"
            and params.get("captcha_solution") != "9421"
        ):
            return self._send_json(200, build_error(702, "Bad captcha"))
        if user == "user_2fa":
            c2fa = params.get("2fa_code", "")
            if not c2fa:
                return self._send_json(200, build_error(1340, "Need 2FA"))
            if c2fa != "123456":
                return self._send_json(200, build_error(1341, "Bad 2FA"))
        sess = f"1001:3:1700000000:sess-{user}"
        with self.ws_state.lock:
            self.ws_state.active_sessions[sess] = 1
        return self._send_json(200, build_session(sess, is_premium=1))

    def handle_post_wg_configs_init(self, params):
        sess = self._bearer()
        with self.ws_state.lock:
            if sess not in self.ws_state.active_sessions:
                return self._send_json(200, build_error(701, "Bad session"))
            dev = params.get("device_id", "")
            pub = params.get("wg_pubkey", "")
            if dev == "retry-1310" and dev not in self.ws_state.retry_1310_seen:
                self.ws_state.retry_1310_seen.add(dev)
                return self._send_json(200, build_error(1310, "Retry"))
            force = params.get("force_init", "0") == "1"
            if (
                dev not in self.ws_state.used_slots
                and len(self.ws_state.used_slots) >= self.ws_state.slot_limit
            ):
                if not force:
                    return self._send_json(200, build_error(1313, "Key limit"))
                self.ws_state.used_slots.clear()
            self.ws_state.used_slots.add(dev)
        return self._send_json(200, build_wg_config(wg_pubkey_echo=pub))

    def handle_get_myip(self, _params):
        if self._bearer() != "0":
            return self._send_json(200, build_error(500, "Need Bearer 0"))
        return self._send_json(200, build_myip())

    def handle_get_portmap(self, _params):
        return self._send_json(200, build_portmap())

    def handle_get_locations(self, _params):
        large = self.ws_state.large_inventory if self.ws_state else False
        return self._send_json(200, build_locations(large_inventory=large))

    def handle_get_servers(self, _params):
        large = self.ws_state.large_inventory if self.ws_state else False
        return self._send_json(200, build_servers(large_inventory=large))

    def handle_get_awg_params(self, params):
        if params.get("amneziawg_version") != "2.0.0":
            return self._send_json(200, build_error(500, "Bad awg version"))
        return self._send_json(200, build_awg_params())

    def handle_delete_session(self):
        if self.ws_state is not None:
            sess = self._bearer()
            with self.ws_state.lock:
                self.ws_state.deleted_sessions.append(sess)
                self.ws_state.active_sessions.pop(sess, None)
        return self._send_json(200, build_session_deleted())
