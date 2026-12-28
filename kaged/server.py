"""HTTP API server for kaged (argv guard, isolated exec, v0.2.2 receipts, MCP 2026-07-28, RFC 9457)."""

from __future__ import annotations

import hmac
import os
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from . import __version__
from .errors import KagedError
from .egress_policy import load_default_egress_config
from .ssh_grants import SshGrantStore, evaluate_egress_with_grants
from .guard import check_argv
from .mcp_server import KagedMCPServer
from .runner import KagedRunner

RECEIPT_PATH_RE = re.compile(r"^/v1/receipts/([A-Za-z0-9_.-]+)$")


def build_manifest() -> Dict[str, Any]:
    return {
        "name": "kaged",
        "service_urn": f"urn:x-sysruna:adapter:sysruna/kaged@{__version__}",
        "version": __version__,
        "contracts_version": "0.2.2",
        "mcp_protocol_version": "2026-07-28",
        "status": "public",
        "layer": "execution",
        "repository": "https://github.com/Sysruna/kaged",
        "license": "Apache-2.0",
        "summary": "Minimal fail-closed isolated command and code execution runner with argv guards, gVisor profile, and v0.2.2 JCS receipts.",
        "interfaces": ["http", "mcp"],
        "healthPath": "/health",
        "mcpEndpoint": "/mcp",
        "authModes": ["bearer", "ufq-id", "oauth2.1"],
        "mcpTools": ["kaged_status", "kaged_check_command", "kaged_exec"],
    }


class _KagedServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        addr: Tuple[str, int],
        handler_cls,
        runner: KagedRunner,
        *,
        api_token: Optional[str] = None,
        ufq_verifier: Optional[Callable[[str, str], bool]] = None,
    ):
        self.runner = runner
        self.mcp = KagedMCPServer(runner)
        self.ssh_grants = SshGrantStore(os.environ.get("KAGED_SSH_GRANTS_PATH") or None)
        self.api_token = api_token
        self.ufq_verifier = ufq_verifier
        super().__init__(addr, handler_cls)


class KagedHandler(BaseHTTPRequestHandler):
    server: _KagedServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _base_url(self) -> str:
        proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
        host = (self.headers.get("Host") or "localhost").strip()
        return f"{proto}://{host}"

    def _send(
        self,
        status: int,
        obj: Dict[str, Any],
        content_type: str = "application/json; charset=utf-8",
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        raw = json.dumps(obj, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for hk, hv in (extra_headers or {}).items():
            self.send_header(hk, hv)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        n = int(self.headers.get("Content-Length") or "0")
        if n <= 0:
            return {}
        if n > 262_144:
            raise KagedError("Payload too large", 413, "payload_too_large", "Payload Too Large", retryable=False)
        try:
            obj = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception as exc:
            raise KagedError("Invalid JSON body", 400, "invalid_json", "Bad Request", retryable=False) from exc
        if not isinstance(obj, dict):
            raise KagedError("JSON body must be an object", 400, "invalid_json", "Bad Request", retryable=False)
        return obj

    def _check_auth(self) -> None:
        ufq_id = (self.headers.get("X-UFQ-ID") or "").strip()
        ufq_sess = (self.headers.get("X-UFQ-Session") or "").strip()
        if ufq_id or ufq_sess:
            if self.server.ufq_verifier and self.server.ufq_verifier(ufq_sess, ufq_id):
                return
            raise KagedError("Invalid UFQ-ID session", 401, "unauthorized", "Unauthorized", retryable=False)
        if self.server.api_token:
            auth = (self.headers.get("Authorization") or "").strip()
            tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not hmac.compare_digest(tok, self.server.api_token):
                raise KagedError("Authentication required", 401, "unauthorized", "Unauthorized", retryable=False)

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        try:
            if method == "GET" and path in ("/health", "/healthz"):
                self._send(200, {"ok": True, "service": "kaged", "version": __version__, "contractsVersion": "0.2.2"})
                return
            if method == "GET" and path in ("/ready", "/readyz"):
                self._send(200, {"ok": True, "ready": True, "service": "kaged", "version": __version__})
                return
            if method == "GET" and path == "/.well-known/sysruna-service.json":
                self._send(200, build_manifest())
                return
            if method == "GET" and path == "/.well-known/oauth-protected-resource":
                self._send(
                    200,
                    {
                        "resource": self._base_url(),
                        "bearer_methods_supported": ["header"],
                        "scopes_supported": ["kaged:exec", "kaged:check"],
                        "mcp_protocol_version": "2026-07-28",
                        "resource_documentation": "https://github.com/Sysruna/kaged",
                    },
                )
                return
            if method == "POST" and path == "/mcp":
                body = self._read_json()
                if body.get("method") != "server/discover":
                    self._check_auth()
                resp = self.server.mcp.handle_message(body)
                self._send(200, resp or {"jsonrpc": "2.0", "result": None})
                return
            m_rcpt = RECEIPT_PATH_RE.match(path)
            if method == "GET" and m_rcpt:
                self._check_auth()
                rcpt = self.server.runner.get_receipt(m_rcpt.group(1))
                if not rcpt:
                    raise KagedError("Receipt not found", 404, "receipt_not_found", "Not Found", retryable=False)
                self._send(200, rcpt)
                return
            if method == "POST" and path == "/v1/check":
                self._check_auth()
                body = self._read_json()
                argv = body.get("argv")
                if not isinstance(argv, list):
                    raise KagedError("Field 'argv' must be a list", 400, "invalid_argv", "Bad Request", retryable=False)
                d = check_argv([str(x) for x in argv], allowed_bins=self.server.runner.allowed_bins)
                self._send(200, {"allowed": d.allowed, "reason": d.reason, "binary": d.binary})
                return
            if method == "POST" and path == "/v1/exec":
                self._check_auth()
                body = self._read_json()
                argv = body.get("argv")
                if not isinstance(argv, list):
                    raise KagedError("Field 'argv' must be a list", 400, "invalid_argv", "Bad Request", retryable=False)
                trace_hdr = (self.headers.get("X-Trace-Id") or self.headers.get("X-Request-Id") or "").strip() or None
                receipt = self.server.runner.exec_argv(
                    [str(x) for x in argv],
                    timeout_sec=body.get("timeoutSec"),
                    actor_urn=body.get("actorUrn"),
                    target_urn=body.get("targetUrn"),
                    policy_urn=body.get("policyUrn"),
                    policy_digest=body.get("policyDigest"),
                    trace_id=body.get("traceId") or trace_hdr,
                    span_id=body.get("spanId"),
                    risk_level=body.get("riskLevel") or body.get("risk_level"),
                    approval_id=body.get("approvalId") or body.get("approval_id"),
                    execution_tier=body.get("executionTier") or body.get("execution_tier"),
                )
                self._send(200, receipt)
                return
            if method == "POST" and path == "/v1/egress/check":
                body = self._read_json()
                host = str(body.get("host") or "").strip()
                try:
                    port = int(body.get("port") or 443)
                except (TypeError, ValueError):
                    raise KagedError("Field 'port' must be an integer", 400, "invalid_port", "Bad Request", retryable=False)
                cfg = load_default_egress_config()
                res = evaluate_egress_with_grants(
                    host, port, cfg, self.server.ssh_grants,
                    resolve_dns=bool(body.get("resolveDns", False)),
                )
                self._send(200, res)
                return
            if path == "/v1/egress/ssh-grants":
                self._check_auth()
                cfg = load_default_egress_config()
                if method == "GET":
                    self._send(200, {"ok": True, "grants": self.server.ssh_grants.list(cfg)})
                    return
                if method == "POST":
                    body = self._read_json()
                    raw_ttl = body.get("ttlSec")
                    ttl_sec = None if raw_ttl in (None, "", 0, "0") else int(raw_ttl)
                    res = self.server.ssh_grants.upsert(
                        str(body.get("host") or ""),
                        body.get("port"),
                        ttl_sec=ttl_sec,
                        source=str(body.get("source") or "manual"),
                        ref_id=body.get("refId") or None,
                        label=body.get("label") or None,
                        cfg=cfg,
                        check_dns=bool(body.get("checkDns", True)),
                    )
                    self._send(200 if res.get("ok") else int(res.get("status") or 400), res)
                    return
                if method == "DELETE":
                    body = self._read_json()
                    res = self.server.ssh_grants.remove(
                        key=body.get("key") or None,
                        host=body.get("host") or None,
                        port=int(body["port"]) if body.get("port") else None,
                        ref_id=body.get("refId") or None,
                        cfg=cfg,
                    )
                    self._send(200 if res.get("ok") else int(res.get("status") or 400), res)
                    return
            raise KagedError("Not found", 404, "not_found", "Not Found", retryable=False)
        except KagedError as exc:
            extra = {"WWW-Authenticate": 'Bearer realm="kaged"'} if exc.status == 401 else None
            self._send(exc.status, exc.to_problem(path), content_type="application/problem+json; charset=utf-8", extra_headers=extra)
        except Exception:
            err = KagedError("Internal server error", 500, "internal_error", "Internal Server Error", retryable=True)
            self._send(500, err.to_problem(path), content_type="application/problem+json; charset=utf-8")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")


def create_server(runner: KagedRunner, host: str = "127.0.0.1", port: int = 8792, **kwargs: Any) -> _KagedServer:
    return _KagedServer((host, port), KagedHandler, runner, **kwargs)
