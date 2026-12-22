"""Fail-closed argv-level command guard (zero shell invocation) and secret/PII redaction."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set

DEFAULT_ALLOWED_BINS: Set[str] = {
    "echo", "printf", "ls", "cat", "head", "tail", "wc", "sort", "uniq",
    "find", "grep", "rg", "sed", "awk", "cut", "tr", "diff", "python3", "python", "python.exe", "true", "false",
}

BLOCKED_FLAGS: Dict[str, Set[str]] = {
    "sort": {"--compress-program", "-o", "--output"},
    "find": {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls", "-fprint", "-fprintf"},
    "rg": {"--pre", "--pre-glob"},
    "sed": {"-i", "--in-place", "-f", "--file"},
    "awk": {"-i", "--include", "--load", "--exec", "--file", "-f"},
    "curl": {"--trace", "--trace-ascii", "-o", "--output", "-T", "--upload-file", "-F", "--form"},
}

SENSITIVE_PATH_RE = re.compile(
    r"(?:^|[\s=:,])(?:/etc(?:/|$|\s)|/proc(?:/|$|\s)|/root(?:/|$|\s)|/sys(?:/|$|\s)|/var/run/docker\.sock|/dev/(?:mem|kmem|sda|nvme))",
    re.IGNORECASE,
)

SECRET_TOKEN_PATTERNS = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"vk_live_[A-Za-z0-9]{12,}"),
)


@dataclass(frozen=True)
class GuardDecision:
    allowed: bool
    reason: str
    binary: str


def _normalize_path(arg: str) -> str:
    s = re.sub(r"/{2,}", "/", arg)
    s = re.sub(r"/\.(?=/|$)", "", s)
    for _ in range(6):
        nxt = re.sub(r"[^/\s]+/\.\.(?:/|$)", "", s)
        if nxt == s:
            break
        s = nxt
    return s


def _check_sed(args: List[str]) -> Optional[str]:
    joined = " ".join(args).replace("{", " ").replace("}", " ")
    sub_pat = re.compile(r"""(?:^|['";\s\d$!/])s([^\s\\'"])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[A-Za-z0-9]*""")
    if re.search(r"""(?:^|['";\s\d$!/])s([^\s\\'"])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[A-Za-z0-9]*[eEwW]""", joined):
        return "blocked_sed_exec_or_write_flag"
    stripped = sub_pat.sub(" ", joined)
    if re.search(r"""(?:^|['";\s\d$!/])[eEwW](?:\s*['";]|\s*$|\s+\S|/)""", stripped):
        return "blocked_sed_command"
    if re.search(r"""(?:^|['";\s\d$!/])[rR](?:\s+\S|/)""", stripped):
        return "blocked_sed_read_command"
    return None


def _check_awk(args: List[str]) -> Optional[str]:
    joined = " ".join(args)
    if re.search(r"\binplace\b|\bsystem\s*\(|\bgetline\b|\|", joined):
        return "blocked_awk_unsafe_feature"
    if re.search(r"\b(?:print|printf)\b[^;\n]*>", joined):
        return "blocked_awk_output_redirect"
    return None


def _check_uniq(args: List[str]) -> Optional[str]:
    positional = 0
    for a in args:
        if a == "--":
            continue
        if a == "-" or not a.startswith("-"):
            positional += 1
    if positional > 1:
        return "blocked_uniq_output_file"
    return None


def check_argv(argv: List[str], *, allowed_bins: Optional[Set[str]] = None) -> GuardDecision:
    """Validate an argv array fail-closed without invoking any shell."""
    if not argv or not str(argv[0]).strip():
        return GuardDecision(False, "empty_command", "")
    raw_bin = str(argv[0]).strip()
    binary = os.path.basename(raw_bin.replace("\\", "/"))
    allow = allowed_bins if allowed_bins is not None else DEFAULT_ALLOWED_BINS
    if binary not in allow:
        return GuardDecision(False, f"binary_not_allowed:{binary}", binary)

    args = [str(a) for a in argv[1:]]
    banned = BLOCKED_FLAGS.get(binary, set())

    for a in args:
        flag = a.split("=", 1)[0]
        if flag in banned:
            return GuardDecision(False, f"blocked_flag:{binary}:{flag}", binary)
        if binary == "sed" and a.startswith("-i"):
            return GuardDecision(False, "blocked_flag:sed:-i", binary)
        if binary == "sort" and a.startswith("-o"):
            return GuardDecision(False, "blocked_flag:sort:-o", binary)
        if binary == "find" and (a.startswith("-fprint") or a == "-fls"):
            return GuardDecision(False, f"blocked_flag:find:{a}", binary)

        if binary not in ("echo", "printf"):
            norm = _normalize_path(a)
            if re.search(r"(?:^|/)\.\.(?:/|$)", a):
                return GuardDecision(False, "blocked_path_traversal", binary)
            if binary == "python3" and a == "-c":
                pass
            elif SENSITIVE_PATH_RE.search(norm) or SENSITIVE_PATH_RE.search(a):
                return GuardDecision(False, "blocked_sensitive_path", binary)
            if a.startswith("/") and any(ch in a for ch in ("*", "?", "[")):
                return GuardDecision(False, "blocked_path_glob", binary)

    if binary == "sed":
        err = _check_sed(args)
        if err:
            return GuardDecision(False, err, binary)
    elif binary == "awk":
        err = _check_awk(args)
        if err:
            return GuardDecision(False, err, binary)
    elif binary == "uniq":
        err = _check_uniq(args)
        if err:
            return GuardDecision(False, err, binary)

    return GuardDecision(True, "ok", binary)


def redact_output(text: str, extra_secrets: Iterable[str] = ()) -> str:
    out = text or ""
    for sec in extra_secrets:
        if sec and len(sec) >= 4 and sec in out:
            out = out.replace(sec, "[REDACTED]")
    for pat in SECRET_TOKEN_PATTERNS:
        out = pat.sub("[REDACTED:TOKEN]", out)
    return out
