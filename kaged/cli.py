"""CLI entrypoint for kaged."""

from __future__ import annotations

import argparse
import os

from .mcp_server import KagedMCPServer
from .runner import KagedRunner
from .server import create_server


def main() -> int:
    p = argparse.ArgumentParser(prog="kaged", description="Minimal fail-closed isolated command runner.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("serve")
    sp.add_argument("--host", default=os.environ.get("KAGED_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("KAGED_PORT", "8792")))
    sub.add_parser("mcp")
    args = p.parse_args()

    runner = KagedRunner()
    if args.cmd == "mcp":
        KagedMCPServer(runner).serve_stdio()
        return 0
    srv = create_server(runner, host=args.host, port=args.port, api_token=os.environ.get("KAGED_API_TOKEN") or None)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
