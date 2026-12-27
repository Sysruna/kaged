# SPDX-License-Identifier: Apache-2.0
"""Fail-closed egress allowlist & SSRF/DNS-rebinding policy validator (stdlib only).

Battle-tested design reverse-ported from Sysruna's gVisor (runsc) sandbox stack.
Blocks loopback, RFC1918, link-local/metadata, CGNAT, IPv6 ULA/mapped private IPs,
internal container hostnames, and non-allowlisted domains/ports by default.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".docker", ".lan")
BLOCKED_EXACT = frozenset({"localhost", "metadata.google.internal", "kaged", "runa-hub", "runa-sandbox"})


@dataclass
class EgressConfig:
    allowed_ports: set[int] = field(default_factory=lambda: {80, 443})
    allow_hosts: list[str] = field(default_factory=list)
    allow_ssh_hosts: set[str] = field(default_factory=set)

    @classmethod
    def from_file(cls, path: str | Path) -> "EgressConfig":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        ports = {int(p) for p in raw.get("allowedPorts", [80, 443]) if 1 <= int(p) <= 65535}
        hosts = [normalize_host(str(h)) for h in raw.get("allowHosts", []) if str(h).strip()]
        ssh = {str(s).strip().lower() for s in raw.get("allowSshHosts", []) if ":" in str(s)}
        return cls(allowed_ports=ports, allow_hosts=hosts, allow_ssh_hosts=ssh)


def normalize_host(raw: str) -> str:
    h = (raw or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h.endswith("."):
        h = h[:-1]
    return h


def is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"))
    )


def _is_hard_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified


def _match_domain(host: str, allow_hosts: Iterable[str]) -> bool:
    for pat in allow_hosts:
        p = normalize_host(pat)
        if p.startswith("*."):
            suffix = p[1:]
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == p:
            return True
    return False


def evaluate_egress(
    host: str,
    port: int,
    cfg: EgressConfig | None = None,
    *,
    allow_ssh: bool = True,
    resolve_dns: bool = False,
) -> dict[str, object]:
    config = cfg or EgressConfig()
    h = normalize_host(host)
    if not h or not isinstance(port, int) or port < 1 or port > 65535:
        return {"allow": False, "reason": "invalid_target", "host": h, "port": port}
    if h in BLOCKED_EXACT or h.startswith(("sysruna-", "runa-")):
        return {"allow": False, "reason": "internal_host_blocked", "host": h, "port": port}
    if any(h.endswith(sfx) for sfx in INTERNAL_SUFFIXES):
        return {"allow": False, "reason": "internal_suffix_blocked", "host": h, "port": port}

    ssh_explicit = False
    if allow_ssh and f"{h}:{port}" in config.allow_ssh_hosts:
        try:
            ipaddress.ip_address(h)
            if _is_hard_forbidden_ip(h):
                return {"allow": False, "reason": "hard_forbidden_ip", "host": h, "port": port}
        except ValueError:
            pass
        ssh_explicit = True
    else:
        try:
            ipaddress.ip_address(h)
            return {"allow": False, "reason": "ip_literal_blocked", "host": h, "port": port}
        except ValueError:
            pass
        if "." not in h:
            return {"allow": False, "reason": "single_label_blocked", "host": h, "port": port}
        if port not in config.allowed_ports:
            return {"allow": False, "reason": "port_not_allowed", "host": h, "port": port}
        if not _match_domain(h, config.allow_hosts):
            return {"allow": False, "reason": "host_not_allowed", "host": h, "port": port}

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(h, port, proto=socket.IPPROTO_TCP)
        except OSError:
            return {"allow": False, "reason": "dns_failed", "host": h, "port": port}
        ips = sorted({str(info[4][0]) for info in infos})
        if not ips:
            return {"allow": False, "reason": "dns_empty", "host": h, "port": port}
        for ip in ips:
            if _is_hard_forbidden_ip(ip) if ssh_explicit else is_blocked_ip(ip):
                return {"allow": False, "reason": "private_ip_blocked", "host": h, "port": port}
        return {"allow": True, "reason": "ssh_allowlist" if ssh_explicit else "allowlist", "host": h, "port": port, "pinnedIp": ips[0]}

    return {"allow": True, "reason": "ssh_allowlist" if ssh_explicit else "allowlist", "host": h, "port": port}


def load_default_egress_config() -> EgressConfig:
    path = os.environ.get("KAGED_EGRESS_ALLOWLIST_PATH", "").strip()
    if path and Path(path).is_file():
        return EgressConfig.from_file(path)
    env_hosts = [normalize_host(x) for x in os.environ.get("KAGED_EGRESS_ALLOW_HOSTS", "").split(",") if x.strip()]
    env_ports = {int(x.strip()) for x in os.environ.get("KAGED_EGRESS_ALLOWED_PORTS", "").split(",") if x.strip().isdigit()}
    env_ssh = {x.strip().lower() for x in os.environ.get("KAGED_EGRESS_SSH_ALLOW_HOSTS", "").split(",") if ":" in x}
    return EgressConfig(
        allowed_ports=env_ports or {80, 443},
        allow_hosts=env_hosts,
        allow_ssh_hosts=env_ssh,
    )
