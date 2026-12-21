"""HTTP API server for kaged (argv guard, isolated exec, EreOn manifest, RFC 9457)."""

from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from . import __version__
from .errors import KagedError
from .guard import check_argv
from .runner import KagedRunner


def build_manifest() -> Dict[str, Any]:
    return {
        "name": "kaged",
        "version": __version__,
        "status": "public",
        "layer": "execution",
        "repository": "https://github.com/Sysruna/kaged",
        "license": "Apache-2.0",
        "summary": "Minimal fail-closed isolated command and code execution runner with argv guards and redacted receipts.",
        "interfaces": ["http", "mcp"],
        "healthPath": "/health",
        "authModes": ["bearer", "ufq-id"],
        "mcpTools": ["kaged_status", "kaged_check_command", "kaged_exec"],
    }


class _KagedServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: Tuple[str, int], handler_cls, runner: KagedRunner, *, api_token: Optional[str] = None, ufq_verifier: Optional[Callable[[str, str], bool]] = None):
        self.runner = runner
        self.api_token = api_token
        self.ufq_verifier = ufq_verifier
        super().__init__(addr, handler_cls)


class KagedHandler(BaseHTTPRequestHandler):
    server: _KagedServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, obj: Dict[str, Any], content_type: str = "application/json; charset=utf-8") -> None:
        raw = json.dumps(obj, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        n = int(self.headers.get("Content-Length") or "0")
        if n <= 0:
            return {}
        if n > 262_144:
            raise KagedError("Payload too large", 413, "payload_too_large", "Payload Too Large")
        obj = json.loads(self.rfile.read(n).decode("utf-8"))
        if not isinstance(obj, dict):
            raise KagedError("JSON body must be an object", 400, "invalid_json", "Bad Request")
        return obj

    def _check_auth(self) -> None:
        ufq_id = (self.headers.get("X-UFQ-ID") or "").strip()
        ufq_sess = (self.headers.get("X-UFQ-Session") or "").strip()
        if ufq_id or ufq_sess:
            if self.server.ufq_verifier and self.server.ufq_verifier(ufq_sess, ufq_id):
                return
            raise KagedError("Invalid UFQ-ID session", 401, "unauthorized", "Unauthorized")
        if self.server.api_token:
            auth = (self.headers.get("Authorization") or "").strip()
            tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not hmac.compare_digest(tok, self.server.api_token):
                raise KagedError("Authentication required", 401, "unauthorized", "Unauthorized")

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        try:
            if method == "GET" and path == "/health":
                self._send(200, {"ok": True, "service": "kaged", "version": __version__})
                return
            if method == "GET" and path == "/.well-known/sysruna-service.json":
                self._send(200, build_manifest())
                return
            if method == "POST" and path == "/v1/check":
                self._check_auth()
                body = self._read_json()
                argv = body.get("argv")
                if not isinstance(argv, list):
                    raise KagedError("Field 'argv' must be a list", 400, "invalid_argv", "Bad Request")
                d = check_argv([str(x) for x in argv], allowed_bins=self.server.runner.allowed_bins)
                self._send(200, {"allowed": d.allowed, "reason": d.reason, "binary": d.binary})
                return
            if method == "POST" and path == "/v1/exec":
                self._check_auth()
                body = self._read_json()
                argv = body.get("argv")
                if not isinstance(argv, list):
                    raise KagedError("Field 'argv' must be a list", 400, "invalid_argv", "Bad Request")
                receipt = self.server.runner.exec_argv([str(x) for x in argv], timeout_sec=body.get("timeoutSec"))
                self._send(200, receipt)
                return
            raise KagedError("Not found", 404, "not_found", "Not Found")
        except KagedError as exc:
            self._send(exc.status, exc.to_problem(path), content_type="application/problem+json; charset=utf-8")
        except Exception:
            err = KagedError("Internal server error", 500, "internal_error", "Internal Server Error")
            self._send(500, err.to_problem(path), content_type="application/problem+json; charset=utf-8")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")


def create_server(runner: KagedRunner, host: str = "127.0.0.1", port: int = 8792, **kwargs: Any) -> _KagedServer:
    return _KagedServer((host, port), KagedHandler, runner, **kwargs)
