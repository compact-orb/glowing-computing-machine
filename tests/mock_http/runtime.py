"""Shared HTTP/SSE server primitives, TLS wrapping, and fault hooks."""

import http.server
import json
import pathlib
import ssl
import threading
import time

_LOG_LOCK = threading.Lock()


class BaseMockHandler(http.server.BaseHTTPRequestHandler):
    """Base HTTP/1.1 handler with JSON, bytes, and SSE helpers."""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(length).decode("utf-8") if length > 0 else ""

    def _send_bytes(
        self,
        code,
        data,
        content_type="application/json",
        extra_headers=None,
        close=True,
    ):
        if close:
            self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if close:
            self.send_header("Connection", "close")
        if extra_headers:
            for key, val in extra_headers.items():
                self.send_header(key, val)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, code, obj, extra_headers=None, close=True):
        raw = json.dumps(obj).encode("utf-8")
        self._send_bytes(
            code,
            raw,
            content_type="application/json",
            extra_headers=extra_headers,
            close=close,
        )

    def _send_sse_headers(self, req_id):
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store, no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Request-Id", req_id)
        self.end_headers()


def log_jsonl(log_path, entry):
    """Append one JSON object line to log_path if configured."""
    if not log_path:
        return
    line = json.dumps(entry) + "\n"
    with _LOG_LOCK:
        with pathlib.Path(log_path).open("a", encoding="utf-8") as fh:
            fh.write(line)


def parse_fail_endpoints(specs):
    """Parse '/path:fault_mode' specs into a {path: mode} mapping."""
    fail_map = {}
    for spec in specs or ():
        if ":" in spec:
            endpoint, mode = spec.rsplit(":", 1)
            fail_map[endpoint] = mode
    return fail_map


def maybe_delay_and_fault(handler, delay_ms, fail_endpoints, path):
    """Apply optional delay and fault injection; return True if handled."""
    if delay_ms > 0:
        time.sleep(delay_ms / 1000.0)
    fault = (fail_endpoints or {}).get(path)
    if fault == "close":
        handler.close_connection = True
        return True
    if fault == "invalid_json":
        handler._send_bytes(200, b"not-json{", content_type="application/json")
        return True
    if fault == "701":
        handler._send_json(
            200, {"errorCode": 701, "errorMessage": "Session expired"}
        )
        return True
    if fault == "error500":
        handler._send_json(
            200, {"errorCode": 500, "errorMessage": "Injected error"}
        )
        return True
    return False


def create_server(host, port, handler_cls, tls_cert="", tls_key=""):
    """Create a ThreadingHTTPServer with optional TLS 1.3 wrapping."""
    srv = http.server.ThreadingHTTPServer((host, port), handler_cls)
    srv.daemon_threads = True
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(tls_cert, tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def write_port_file(port_file, actual_port):
    """Atomically write the bound TCP port to port_file."""
    port_path = pathlib.Path(port_file)
    tmp_path = port_path.with_suffix(port_path.suffix + ".tmp")
    tmp_path.write_text(f"{actual_port}\n", encoding="utf-8")
    tmp_path.replace(port_path)


def serve(
    handler_cls,
    host="127.0.0.1",
    port=0,
    port_file="",
    tls_cert="",
    tls_key="",
):
    """Bind, advertise port, and serve until terminated."""
    srv = create_server(
        host, port, handler_cls, tls_cert=tls_cert, tls_key=tls_key
    )
    actual_port = srv.server_address[1]
    if port_file:
        write_port_file(port_file, actual_port)
    else:
        print(f"MOCK_HTTP_PORT={actual_port}", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
