"""Isolated subprocess runner with timeout, RLIMIT_NPROC fork guard, redaction, and receipts."""

from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Set

from .errors import KagedError
from .guard import check_argv, redact_output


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

    def exec_argv(
        self,
        argv: List[str],
        *,
        timeout_sec: Optional[float] = None,
        cwd: Optional[str] = None,
        env_inject: Optional[Dict[str, str]] = None,
        max_nproc: Optional[int] = None,
    ) -> Dict[str, Any]:
        decision = check_argv(argv, allowed_bins=self.allowed_bins)
        if not decision.allowed:
            raise KagedError(
                f"Command rejected by kaged guard: {decision.reason}",
                status=403,
                code="guard_blocked",
                title="Command Blocked",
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

        return {
            "receiptId": receipt_id,
            "exitCode": exit_code,
            "stdout": scrub_out,
            "stderr": scrub_err,
            "durationMs": duration_ms,
            "timedOut": timed_out,
            "truncated": truncated,
            "redacted": (scrub_out != out_txt) or (scrub_err != err_txt),
            "guardDecision": {"allowed": True, "binary": decision.binary, "reason": decision.reason},
        }
