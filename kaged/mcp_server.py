"""Minimal zero-dependency MCP stdio server for kaged."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .errors import KagedError
from .guard import check_argv
from .runner import KagedRunner

TOOLS: List[Dict[str, Any]] = [
    {"name": "kaged_status", "description": "Return runner health.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "kaged_check_command", "description": "Validate an argv array fail-closed without executing.", "inputSchema": {"type": "object", "properties": {"argv": {"type": "array", "items": {"type": "string"}}}, "required": ["argv"], "additionalProperties": False}},
    {"name": "kaged_exec", "description": "Execute an approved argv command with limits and redacted receipt.", "inputSchema": {"type": "object", "properties": {"argv": {"type": "array", "items": {"type": "string"}}, "timeoutSec": {"type": "number"}}, "required": ["argv"], "additionalProperties": False}},
]


class KagedMCPServer:
    def __init__(self, runner: KagedRunner):
        self.runner = runner

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        mid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "kaged", "version": __version__}, "capabilities": {"tools": {}}}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}
            try:
                if name == "kaged_status":
                    res = {"ok": True, "version": __version__}
                elif name == "kaged_check_command":
                    d = check_argv([str(x) for x in args.get("argv") or []], allowed_bins=self.runner.allowed_bins)
                    res = {"allowed": d.allowed, "reason": d.reason, "binary": d.binary}
                elif name == "kaged_exec":
                    res = self.runner.exec_argv([str(x) for x in args.get("argv") or []], timeout_sec=args.get("timeoutSec"))
                else:
                    raise KagedError(f"Unknown tool: {name}", 404, "unknown_tool")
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
