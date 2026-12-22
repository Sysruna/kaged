"""Stateless MCP 2026-07-28 + stdio JSON-RPC 2.0 server for kaged."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .errors import KagedError
from .guard import check_argv
from .runner import KagedRunner

MCP_PROTOCOL_VERSION = "2026-07-28"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "kaged_status",
        "description": "Return runner health and v0.2.2 receipt contract support.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "kaged_check_command",
        "description": "Validate an argv array fail-closed without executing.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {"argv": {"type": "array", "items": {"type": "string"}}},
            "required": ["argv"],
            "additionalProperties": False,
        },
    },
    {
        "name": "kaged_exec",
        "description": "Execute an approved argv command with limits and RFC 8785 JCS v0.2.2 execution receipt.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "argv": {"type": "array", "items": {"type": "string"}},
                "timeoutSec": {"type": "number"},
                "actorUrn": {"type": "string"},
                "targetUrn": {"type": "string"},
                "traceId": {"type": "string"},
            },
            "required": ["argv"],
            "additionalProperties": False,
        },
    },
]


class KagedMCPServer:
    def __init__(self, runner: KagedRunner):
        self.runner = runner

    def discover_payload(self) -> Dict[str, Any]:
        return {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "stateless": True,
            "contractsVersion": "0.2.2",
            "serverInfo": {
                "name": "kaged",
                "version": __version__,
                "serviceUrn": f"urn:x-sysruna:adapter:sysruna/kaged@{__version__}",
            },
            "capabilities": {"tools": {"listChanged": False}, "statelessDiscovery": True},
            "oauthProtectedResource": "/.well-known/oauth-protected-resource",
            "tools": TOOLS,
        }

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        mid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "notifications/initialized":
            return None
        if method == "server/discover":
            return {"jsonrpc": "2.0", "id": mid, "result": self.discover_payload()}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": "kaged", "version": __version__},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            try:
                if name == "kaged_status":
                    res = {"ok": True, "version": __version__, "contractsVersion": "0.2.2"}
                elif name == "kaged_check_command":
                    d = check_argv([str(x) for x in args.get("argv") or []], allowed_bins=self.runner.allowed_bins)
                    res = {"allowed": d.allowed, "reason": d.reason, "binary": d.binary}
                elif name == "kaged_exec":
                    res = self.runner.exec_argv(
                        [str(x) for x in args.get("argv") or []],
                        timeout_sec=args.get("timeoutSec"),
                        actor_urn=args.get("actorUrn"),
                        target_urn=args.get("targetUrn"),
                        trace_id=args.get("traceId"),
                    )
                else:
                    raise KagedError(f"Unknown tool: {name}", 404, "unknown_tool", retryable=False)
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(res)}], "isError": False}}
            except KagedError as exc:
                return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(exc.to_problem())}], "isError": True}}
        return None if mid is None else {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            resp = self.handle_message(json.loads(line))
            if resp is not None:
                stdout.write(json.dumps(resp) + "\n")
                stdout.flush()
