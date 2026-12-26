"""Isolated subprocess runner with timeout, RLIMIT_NPROC fork guard, redaction, and v0.2.2 JCS receipts."""

from __future__ import annotations

from collections import OrderedDict
import datetime
import hashlib
import json
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Set

from . import __version__
from .errors import KagedError
from .guard import check_argv, redact_output

URN_RE = re.compile(
    r"^urn:x-sysruna:(contract|schema|policy|tool|receipt|event|role|overlay|api|catalog|task|agent|owner|adapter):"
    r"[a-z0-9][a-z0-9.-]{0,62}/[a-z0-9][a-z0-9._-]{0,63}@"
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$"
)


def jcs_dumps(obj: Any) -> str:
    """RFC 8785 deterministic JSON Canonicalization Scheme serializer."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def jcs_sha256(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs_dumps(obj).encode("utf-8")).hexdigest()


def _sanitize_urn_slug(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]", "-", os.path.basename(raw or "command").lower()).strip("-._")
    if not slug or not slug[0].isalnum():
        slug = "cmd-" + (slug or "exec")
    return slug[:63]


def _make_limits_fn(max_nproc: int, max_cpu_sec: int, max_mem_mb: int) -> Optional[Callable[[], None]]:
    if os.name != "posix":
        return None
    import resource

    def _apply() -> None:
        os.setsid()
        if max_cpu_sec > 0:
            resource.setrlimit(resource.RLIMIT_CPU, (max_cpu_sec, max_cpu_sec))
        if max_mem_mb > 0:
            mem_b = max_mem_mb * 1024 * 1024
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem_b, mem_b))
            except (ValueError, OSError):
                pass
        if max_nproc > 0:
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (max_nproc, max_nproc))
            except (ValueError, OSError):
                pass

    return _apply


class KagedRunner:
    def __init__(
        self,
        *,
        allowed_bins: Optional[Set[str]] = None,
        default_timeout_sec: float = 10.0,
        max_output_bytes: int = 32768,
        max_nproc: int = 0,
        max_cpu_sec: int = 10,
        max_mem_mb: int = 0,
    ):
        self.allowed_bins = allowed_bins
        self.default_timeout_sec = default_timeout_sec
        self.max_output_bytes = max_output_bytes
        self.max_nproc = max_nproc
        self.max_cpu_sec = max_cpu_sec
        self.max_mem_mb = max_mem_mb
        self._chain_lock = threading.Lock()
        self._prev_receipt_digest = "sha256:" + ("0" * 64)
        self._receipts: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

    def get_receipt(self, receipt_id: str) -> Optional[Dict[str, Any]]:
        with self._chain_lock:
            rec = self._receipts.get(receipt_id)
            return dict(rec) if rec else None

    def exec_argv(
        self,
        argv: List[str],
        *,
        timeout_sec: Optional[float] = None,
        cwd: Optional[str] = None,
        env_inject: Optional[Dict[str, str]] = None,
        max_nproc: Optional[int] = None,
        actor_urn: Optional[str] = None,
        target_urn: Optional[str] = None,
        policy_urn: Optional[str] = None,
        policy_digest: Optional[str] = None,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
        risk_level: Optional[str] = None,
        approval_id: Optional[str] = None,
        execution_tier: Optional[str] = None,
    ) -> Dict[str, Any]:
        eff_trace_id = (trace_id or "").strip() or f"tr_{uuid.uuid4().hex[:16]}"
        eff_span_id = (span_id or "").strip() or f"sp_{uuid.uuid4().hex[:12]}"
        eff_risk = str(risk_level or "").strip().upper()
        eff_approval = str(approval_id or "").strip()
        if eff_risk == "L3" and not eff_approval:
            raise KagedError(
                "L3 execution requires a non-empty approval_id from knokup/HITL.",
                status=403,
                code="approval_required",
                title="HITL Approval Required",
                retryable=False,
                trace_id=eff_trace_id,
            )
        if execution_tier and execution_tier not in ("tier1_api_shell", "tier2_compiled_script"):
            raise KagedError(
                f"Unsupported execution_tier '{execution_tier}'. Allowed: tier1_api_shell, tier2_compiled_script.",
                status=400,
                code="invalid_execution_tier",
                title="Bad Request",
                retryable=False,
                trace_id=eff_trace_id,
            )
        decision = check_argv(argv, allowed_bins=self.allowed_bins)
        if not decision.allowed:
            raise KagedError(
                f"Command rejected by kaged guard: {decision.reason}",
                status=403,
                code="guard_blocked",
                title="Command Blocked",
                retryable=False,
                trace_id=eff_trace_id,
            )

        receipt_id = f"kgr_{uuid.uuid4().hex[:12]}"
        timeout = min(max(0.2, float(timeout_sec if timeout_sec is not None else self.default_timeout_sec)), 60.0)
        workdir = cwd or tempfile.gettempdir()
        safe_env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": workdir}
        injected_vals: List[str] = []
        if env_inject:
            for k, v in env_inject.items():
                safe_env[str(k)] = str(v)
                if v:
                    injected_vals.append(str(v))

        preexec = _make_limits_fn(
            max_nproc if max_nproc is not None else self.max_nproc,
            self.max_cpu_sec,
            self.max_mem_mb,
        )
        t0 = time.monotonic()
        timed_out = False
        exit_code = -1
        raw_out = b""
        raw_err = b""

        try:
            proc = subprocess.Popen(
                argv,
                shell=False,
                cwd=workdir,
                env=safe_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=preexec,
            )
            try:
                raw_out, raw_err = proc.communicate(timeout=timeout)
                exit_code = int(proc.returncode)
            except subprocess.TimeoutExpired:
                timed_out = True
                if os.name == "posix":
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except OSError:
                        proc.kill()
                else:
                    proc.kill()
                raw_out, raw_err = proc.communicate()
                exit_code = 124
        except BlockingIOError:
            exit_code = 126
            raw_err = b"resource unavailable (EAGAIN)"
        except OSError as exc:
            if exc.errno == 11:
                exit_code = 126
                raw_err = b"resource unavailable (EAGAIN: fork limit reached)"
            else:
                exit_code = 127
                raw_err = str(exc).encode("utf-8", errors="replace")

        duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
        truncated = len(raw_out) > self.max_output_bytes or len(raw_err) > self.max_output_bytes
        out_txt = raw_out[: self.max_output_bytes].decode("utf-8", errors="replace")
        err_txt = raw_err[: self.max_output_bytes].decode("utf-8", errors="replace")

        scrub_out = redact_output(out_txt, injected_vals)
        scrub_err = redact_output(err_txt, injected_vals)
        redacted = (scrub_out != out_txt) or (scrub_err != err_txt)

        eff_actor = actor_urn if (actor_urn and URN_RE.match(actor_urn)) else f"urn:x-sysruna:agent:sysruna/kaged-runner@{__version__}"
        eff_target = target_urn if (target_urn and URN_RE.match(target_urn)) else f"urn:x-sysruna:tool:kaged/{_sanitize_urn_slug(decision.binary)}@{__version__}"
        issued_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Zero-PII/secret canonical digest payload (RFC 8785 JCS)
        digest_payload = {
            "argv_count": len(argv),
            "binary": decision.binary,
            "duration_ms": int(round(duration_ms)),
            "exit_code": int(exit_code),
            "redacted": bool(redacted),
            "stderr_digest": "sha256:" + hashlib.sha256(scrub_err.encode("utf-8")).hexdigest(),
            "stdout_digest": "sha256:" + hashlib.sha256(scrub_out.encode("utf-8")).hexdigest(),
            "timed_out": bool(timed_out),
            "truncated": bool(truncated),
        }
        payload_digest = jcs_sha256(digest_payload)

        with self._chain_lock:
            v022_receipt: Dict[str, Any] = {
                "receipt_version": "0.2.2",
                "receipt_id": receipt_id,
                "receipt_type": "execution",
                "issued_at": issued_at,
                "actor_urn": eff_actor,
                "target_urn": eff_target,
                "outcome": "ok" if exit_code == 0 else "failed",
                "payload_digest": payload_digest,
                "prev_receipt_digest": self._prev_receipt_digest,
                "trace_id": eff_trace_id,
                "span_id": eff_span_id,
                "counters": {
                    "exit_code": int(exit_code),
                    "duration_ms": int(round(duration_ms)),
                    "timed_out": bool(timed_out),
                    "truncated": bool(truncated),
                    "redacted": bool(redacted),
                },
            }
            if policy_urn and URN_RE.match(policy_urn):
                v022_receipt["policy_urn"] = policy_urn
            if policy_digest and re.fullmatch(r"sha256:[0-9a-f]{64}", policy_digest):
                v022_receipt["policy_digest"] = policy_digest
            self._prev_receipt_digest = jcs_sha256(v022_receipt)
            self._receipts[receipt_id] = v022_receipt
            while len(self._receipts) > 2048:
                self._receipts.popitem(last=False)

        return {
            "receiptId": receipt_id,
            "exitCode": exit_code,
            "stdout": scrub_out,
            "stderr": scrub_err,
            "durationMs": duration_ms,
            "timedOut": timed_out,
            "truncated": truncated,
            "redacted": redacted,
            "guardDecision": {"allowed": True, "binary": decision.binary, "reason": decision.reason},
            "receipt": v022_receipt,
        }
