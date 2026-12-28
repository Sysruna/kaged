# SPDX-License-Identifier: Apache-2.0
"""Dynamic approval-gated TTL SSH grant store for egress control (stdlib only).

Reverse-ported from Sysruna's sandbox lab (`runa v5.16.0`):
- Enforces an un-bypassable security floor: RFC1918, loopback, link-local/metadata,
  CGNAT, IPv6 ULA/mapped private IPs, internal hostnames/suffixes, and single-label
  hosts are permanently rejected even when an operator requests approval.
- Supports atomic `0600` JSON persistence, TTL expiry pruning, `ref_id` revocation
  (e.g. Vault entry update/delete), and immutable static `env` entries.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Callable

from .egress_policy import (
    BLOCKED_EXACT,
    EgressConfig,
    INTERNAL_SUFFIXES,
    evaluate_egress,
    is_blocked_ip,
    normalize_host,
)

VALID_DYNAMIC_SOURCES = frozenset({"approval", "vault", "manual"})
MAX_GRANTS = 200
MIN_TTL_SEC = 60
MAX_TTL_SEC = 30 * 86400
_HOST_RE = re.compile(r"^[a-z0-9.-]+$")


def validate_dynamic_ssh_target(raw_host: str, raw_port: Any) -> dict[str, Any]:
    """Fail-closed validation for any dynamic SSH grant (approval / vault / manual)."""
    h = normalize_host(str(raw_host or ""))
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return {"ok": False, "status": 400, "reason": "invalid_port"}
    if not h or len(h) > 253 or any(ch in h for ch in (" ", "\t", "\n", "/", "@", "\\")):
        return {"ok": False, "status": 400, "reason": "invalid_host"}
    if port < 1 or port > 65535:
        return {"ok": False, "status": 400, "reason": "invalid_port"}
    if h in BLOCKED_EXACT or h.startswith(("sysruna-", "runa-")):
        return {"ok": False, "status": 403, "reason": "internal_host_blocked"}
    if any(h.endswith(sfx) for sfx in INTERNAL_SUFFIXES):
        return {"ok": False, "status": 403, "reason": "internal_suffix_blocked"}
    try:
        ip = ipaddress.ip_address(h)
        if is_blocked_ip(h):
            return {"ok": False, "status": 403, "reason": "private_ip_blocked"}
        key = f"[{h}]:{port}" if isinstance(ip, ipaddress.IPv6Address) else f"{h}:{port}"
        return {"ok": True, "host": h, "port": port, "key": key, "is_ip": True}
    except ValueError:
        pass
    if ":" in h or "." not in h or h.startswith(".") or ".." in h or not _HOST_RE.match(h):
        return {"ok": False, "status": 400, "reason": "invalid_host"}
    return {"ok": True, "host": h, "port": port, "key": f"{h}:{port}", "is_ip": False}


def _check_dns_public(host: str, resolver: Callable[[str], list[str]] | None = None) -> tuple[bool, str]:
    if resolver is not None:
        ips = resolver(host)
    else:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ips = list({str(info[4][0]) for info in infos if info and info[4]})
        except OSError:
            return True, "dns_transient_skip"
    for ip in ips:
        if is_blocked_ip(ip):
            return False, "private_ip_blocked"
    return True, "ok"


@dataclass
class SshGrant:
    key: str
    host: str
    port: int
    source: str
    ttl_sec: int | None
    created_at: float
    expires_at: float | None
    ref_id: str | None = None
    label: str | None = None

    def is_expired(self, now: float) -> bool:
        return self.expires_at is not None and self.expires_at <= now

    def to_public(self, now: float) -> dict[str, Any]:
        remaining = max(0, int(self.expires_at - now)) if self.expires_at is not None else None
        out: dict[str, Any] = {
            "key": self.key,
            "host": self.host,
            "port": self.port,
            "source": self.source,
            "ttlSec": self.ttl_sec,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
            "remainingSec": remaining,
            "removable": True,
        }
        if self.ref_id:
            out["refId"] = self.ref_id
        if self.label:
            out["label"] = self.label
        return out


class SshGrantStore:
    """Thread-safe TTL SSH grant table with atomic 0600 JSON persistence."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        clock: Callable[[], float] | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._path = Path(path) if path else None
        self._clock = clock or time.time
        self._dns_resolver = dns_resolver
        self._lock = threading.RLock()
        self._grants: dict[str, SshGrant] = {}
        self._load()

    def _load(self) -> None:
        if not self._path or not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        now = self._clock()
        for item in raw.get("grants", []) if isinstance(raw, dict) else []:
            v = validate_dynamic_ssh_target(item.get("host", ""), item.get("port", 0))
            if not v["ok"]:
                continue
            exp = item.get("expires_at")
            if exp is not None and float(exp) <= now:
                continue
            src = str(item.get("source") or "manual")
            if src not in VALID_DYNAMIC_SOURCES:
                src = "manual"
            self._grants[v["key"]] = SshGrant(
                key=v["key"],
                host=v["host"],
                port=v["port"],
                source=src,
                ttl_sec=int(item["ttl_sec"]) if item.get("ttl_sec") else None,
                created_at=float(item.get("created_at") or now),
                expires_at=float(exp) if exp is not None else None,
                ref_id=str(item["ref_id"])[:80] if item.get("ref_id") else None,
                label=str(item["label"])[:80] if item.get("label") else None,
            )

    def _persist(self) -> None:
        if not self._path:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        payload = json.dumps({"grants": [asdict(g) for g in self._grants.values()]}, indent=2)
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
        finally:
            try:
                os.chmod(str(tmp), 0o600)
            except OSError:
                pass
        os.replace(str(tmp), str(self._path))
        try:
            os.chmod(str(self._path), 0o600)
        except OSError:
            pass

    def prune(self) -> int:
        with self._lock:
            now = self._clock()
            expired = [k for k, g in self._grants.items() if g.is_expired(now)]
            for k in expired:
                del self._grants[k]
            if expired:
                self._persist()
            return len(expired)

    def list(self, cfg: EgressConfig | None = None) -> list[dict[str, Any]]:
        with self._lock:
            self.prune()
            now = self._clock()
            items: list[dict[str, Any]] = []
            if cfg:
                for key in sorted(cfg.allow_ssh_hosts):
                    host, _, port_s = key.rpartition(":")
                    items.append({
                        "key": key,
                        "host": host,
                        "port": int(port_s) if port_s.isdigit() else 22,
                        "source": "env",
                        "ttlSec": None,
                        "createdAt": None,
                        "expiresAt": None,
                        "remainingSec": None,
                        "removable": False,
                    })
            for g in self._grants.values():
                items.append(g.to_public(now))
            return items

    def upsert(
        self,
        host: str,
        port: Any,
        *,
        ttl_sec: int | None = None,
        source: str = "manual",
        ref_id: str | None = None,
        label: str | None = None,
        cfg: EgressConfig | None = None,
        check_dns: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            self.prune()
            v = validate_dynamic_ssh_target(host, port)
            if not v["ok"]:
                return v
            if cfg and v["key"] in cfg.allow_ssh_hosts:
                return {
                    "ok": True,
                    "alreadyEnv": True,
                    "grant": {
                        "key": v["key"], "host": v["host"], "port": v["port"],
                        "source": "env", "ttlSec": None, "expiresAt": None,
                        "remainingSec": None, "removable": False,
                    },
                }
            if source not in VALID_DYNAMIC_SOURCES:
                return {"ok": False, "status": 403, "reason": "invalid_source"}
            if not v["is_ip"] and check_dns:
                ok_dns, dns_reason = _check_dns_public(v["host"], self._dns_resolver)
                if not ok_dns:
                    return {"ok": False, "status": 403, "reason": dns_reason}
            if v["key"] not in self._grants and len(self._grants) >= MAX_GRANTS:
                return {"ok": False, "status": 429, "reason": "max_grants_exceeded"}
            clamped_ttl: int | None = None
            if ttl_sec is not None and int(ttl_sec) > 0:
                clamped_ttl = min(MAX_TTL_SEC, max(MIN_TTL_SEC, int(ttl_sec)))
            now = self._clock()
            grant = SshGrant(
                key=v["key"],
                host=v["host"],
                port=v["port"],
                source=source,
                ttl_sec=clamped_ttl,
                created_at=now,
                expires_at=(now + clamped_ttl) if clamped_ttl else None,
                ref_id=str(ref_id)[:80] if ref_id else None,
                label=str(label)[:80] if label else None,
            )
            self._grants[v["key"]] = grant
            self._persist()
            return {"ok": True, "grant": grant.to_public(now)}

    def remove(
        self,
        *,
        key: str | None = None,
        host: str | None = None,
        port: int | None = None,
        ref_id: str | None = None,
        cfg: EgressConfig | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self.prune()
            if ref_id:
                target_keys = [k for k, g in self._grants.items() if g.ref_id == ref_id]
                for k in target_keys:
                    del self._grants[k]
                if target_keys:
                    self._persist()
                return {"ok": True, "removed": target_keys}
            target_key = ""
            if key:
                target_key = str(key).strip().lower()
            elif host and port:
                h = normalize_host(str(host))
                target_key = f"[{h}]:{int(port)}" if ":" in h else f"{h}:{int(port)}"
            if not target_key:
                return {"ok": False, "status": 400, "reason": "missing_key_or_ref"}
            if cfg and target_key in cfg.allow_ssh_hosts and target_key not in self._grants:
                return {"ok": False, "status": 403, "reason": "env_grant_immutable"}
            existed = self._grants.pop(target_key, None) is not None
            if existed:
                self._persist()
            return {"ok": True, "removed": [target_key] if existed else []}

    def has_active(self, host: str, port: int) -> SshGrant | None:
        with self._lock:
            self.prune()
            h = normalize_host(host)
            key = f"[{h}]:{port}" if ":" in h else f"{h}:{port}"
            g = self._grants.get(key)
            if not g or g.is_expired(self._clock()):
                return None
            return g


def evaluate_egress_with_grants(
    host: str,
    port: int,
    cfg: EgressConfig | None = None,
    store: SshGrantStore | None = None,
    *,
    allow_ssh: bool = True,
    resolve_dns: bool = False,
) -> dict[str, Any]:
    """Check static egress allowlist first, then active dynamic TTL SSH grants."""
    base = evaluate_egress(host, port, cfg, allow_ssh=allow_ssh, resolve_dns=resolve_dns)
    if base.get("allow") or not allow_ssh or store is None:
        return base
    v = validate_dynamic_ssh_target(host, port)
    if not v["ok"]:
        return base
    grant = store.has_active(host, port)
    if grant is None:
        return base
    if resolve_dns and not v["is_ip"]:
        ok_dns, dns_reason = _check_dns_public(v["host"])
        if not ok_dns:
            return {"allow": False, "reason": dns_reason, "host": v["host"], "port": v["port"]}
    return {
        "allow": True,
        "reason": "ssh_dynamic_grant",
        "host": v["host"],
        "port": v["port"],
        "grantSource": grant.source,
    }
