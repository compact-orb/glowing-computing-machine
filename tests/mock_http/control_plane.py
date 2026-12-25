"""Canonical gcm-control HTTP and SSE router and response builders."""

import json
from urllib.parse import urlparse

from mock_http.runtime import BaseMockHandler


def build_ctrl_error(error, message=None, schema_version=1):
    """Build a canonical gcm-control error payload."""
    obj = {}
    if schema_version is not None:
        obj["schema_version"] = schema_version
    obj["error"] = error
    if message is not None:
        obj["message"] = message
    return obj


def build_peer(
    device_id,
    wg_p2p_pubkey,
    assigned_ip,
    endpoint_ip=None,
    endpoint_port=None,
):
    """Build a canonical gcm-control peer entry."""
    return {
        "device_id": device_id,
        "wg_p2p_pubkey": wg_p2p_pubkey,
        "assigned_ip": assigned_ip,
        "endpoint_ip": endpoint_ip,
        "endpoint_port": endpoint_port,
    }


def build_register_response(
    device_id,
    assigned_ip,
    bearer_token,
    revision,
    peers,
    schema_version=1,
):
    """Build a canonical POST /v1/register response."""
    return {
        "schema_version": schema_version,
        "device_id": device_id,
        "assigned_ip": assigned_ip,
        "bearer_token": bearer_token,
        "revision": revision,
        "peers": peers,
    }


def build_endpoint_response(
    revision, endpoint_ip, endpoint_port, schema_version=1
):
    """Build a canonical POST /v1/endpoint response."""
    return {
        "schema_version": schema_version,
        "revision": revision,
        "endpoint_ip": endpoint_ip,
        "endpoint_port": endpoint_port,
    }


def build_unregister_response(removed, revision, schema_version=1):
    """Build a canonical POST /v1/unregister response."""
    return {
        "schema_version": schema_version,
        "removed": removed,
        "revision": revision,
    }


def build_snapshot(revision, peers, schema_version=1):
    """Build a canonical SSE snapshot event payload."""
    return {
        "schema_version": schema_version,
        "revision": revision,
        "peers": peers,
    }


def format_sse_frame(event_id, event_type, payload):
    """Format one SSE frame as UTF-8 bytes."""
    return (
        f"id: {event_id}\n"
        f"event: {event_type}\n"
        f"data: {json.dumps(payload)}\n\n"
    ).encode("utf-8")


def format_sse_comment(comment):
    """Format one SSE comment/keepalive frame as UTF-8 bytes."""
    return f": {comment}\n\n".encode("utf-8")


class ControlPlaneHandler(BaseMockHandler):
    """Canonical gcm-control HTTP/SSE router with per-route hooks."""

    CTRL_POST_ROUTES = {
        "/v1/register": "handle_post_register",
        "/v1/endpoint": "handle_post_endpoint",
        "/v1/unregister": "handle_post_unregister",
    }
    CTRL_GET_ROUTES = {
        "/v1/events": "handle_get_events",
    }

    def _reply(self, code, obj, req_id="mock-req"):
        self._send_json(code, obj, {"X-Request-Id": req_id})

    def _send_sse_frame(self, event_id, event_type, payload):
        self.wfile.write(format_sse_frame(event_id, event_type, payload))
        self.wfile.flush()

    def _send_sse_comment(self, comment):
        self.wfile.write(format_sse_comment(comment))
        self.wfile.flush()

    def _parse_json_body(self, raw):
        return json.loads(raw) if raw else {}

    def _dispatch_ctrl_post(self, path, raw):
        req_id = self.headers.get("X-Request-Id", "req")
        method_name = self.CTRL_POST_ROUTES.get(path)
        if method_name is not None:
            body = self._parse_json_body(raw)
            return getattr(self, method_name)(body, req_id)
        return self._reply(404, build_ctrl_error("not_found"), req_id)

    def _dispatch_ctrl_get(self, path):
        req_id = self.headers.get("X-Request-Id", "sse")
        method_name = self.CTRL_GET_ROUTES.get(path)
        if method_name is not None:
            return getattr(self, method_name)(req_id)
        return self._reply(404, build_ctrl_error("not_found"), req_id)

    def do_POST(self):
        path = urlparse(self.path).path
        raw = self._read_body()
        self._dispatch_ctrl_post(path, raw)

    def do_GET(self):
        path = urlparse(self.path).path
        self._dispatch_ctrl_get(path)

    def handle_post_register(self, _body, req_id):
        return self._reply(404, build_ctrl_error("not_found"), req_id)

    def handle_post_endpoint(self, _body, req_id):
        return self._reply(404, build_ctrl_error("not_found"), req_id)

    def handle_post_unregister(self, _body, req_id):
        return self._reply(404, build_ctrl_error("not_found"), req_id)

    def handle_get_events(self, req_id):
        return self._reply(404, build_ctrl_error("not_found"), req_id)
