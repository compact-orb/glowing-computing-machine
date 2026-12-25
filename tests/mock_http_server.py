#!/usr/bin/env python3
"""Shared mock HTTP/SSE server CLI for glowing-computing-machine tests."""

import argparse

from mock_http.runtime import serve
from mock_http.scenarios import SCENARIOS


def _add_server_args(parser, port_file_required=True):
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument(
        "--port-file",
        default="" if not port_file_required else None,
        required=port_file_required,
    )
    parser.add_argument("--tls-cert", default="")
    parser.add_argument("--tls-key", default="")


def build_parser():
    """Build the subcommand-based CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Modular mock HTTP/SSE server for gcm test suites."
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    p_ws = sub.add_parser("windscribe", help="Canonical Windscribe API mock.")
    _add_server_args(p_ws, port_file_required=False)
    p_ws.add_argument("--delay-ms", type=int, default=0)
    p_ws.add_argument("--fail-endpoint", action="append", default=[])
    p_ws.add_argument("--large-inventory", action="store_true")

    p_static = sub.add_parser(
        "static_json", help="Serve static JSON bytes from a file."
    )
    _add_server_args(p_static)
    p_static.add_argument("--body-file", required=True)

    p_ws_esc = sub.add_parser(
        "ws_escape", help="Windscribe terminal escape sanitization fixture."
    )
    _add_server_args(p_ws_esc)
    p_ws_esc.add_argument("--mode-file", required=True)

    p_ws_san = sub.add_parser(
        "ws_san_err", help="Windscribe OSC error sanitization fixture."
    )
    _add_server_args(p_ws_san)

    p_p2p = sub.add_parser("p2p_ctrl", help="gcm-control HTTP and SSE mock.")
    _add_server_args(p_p2p)
    p_p2p.add_argument("--boot-sec", required=True)
    p_p2p.add_argument("--ctrl-sec", required=True)
    p_p2p.add_argument("--log-file", default="")
    p_p2p.add_argument("--peer-b-pub", required=True)

    p_p2p_san = sub.add_parser(
        "p2p_san_err", help="gcm-control HTTP 500 OSC error fixture."
    )
    _add_server_args(p_p2p_san)

    p_p2p_rf = sub.add_parser(
        "p2p_remote_fields", help="gcm-control malformed remote field fixture."
    )
    _add_server_args(p_p2p_rf)

    p_slow_lu = sub.add_parser(
        "slow_logout_unregister",
        help="Delayed Windscribe DELETE /Session + /v1/unregister fixture.",
    )
    _add_server_args(p_slow_lu)
    p_slow_lu.add_argument("--inflight-file", required=True)

    p_slow_reg = sub.add_parser(
        "slow_p2p_register",
        help="Delayed gcm-control /v1/register lock-timing fixture.",
    )
    _add_server_args(p_slow_reg)
    p_slow_reg.add_argument("--inflight-file", required=True)

    p_sse = sub.add_parser(
        "sse_bounds", help="gcm-control oversized SSE frame bounds fixture."
    )
    _add_server_args(p_sse)
    p_sse.add_argument("--log-file", default="")
    p_sse.add_argument("--peer-b-pub", required=True)

    p_e2e = sub.add_parser(
        "e2e_windscribe",
        help="End-to-end netns Windscribe + /v1/endpoint + /calls mock.",
    )
    _add_server_args(p_e2e)
    p_e2e.add_argument("--inet-pub", required=True)
    p_e2e.add_argument("--p2p-pub", required=True)
    p_e2e.add_argument("--sw-pub", required=True)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    handler_cls = SCENARIOS[args.mode](args)
    serve(
        handler_cls,
        host=args.host,
        port=args.port,
        port_file=args.port_file,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
    )


if __name__ == "__main__":
    main()
