# SPDX-License-Identifier: Apache-2.0
"""Multi-backend sandbox driver profiles (all default-deny egress)."""
from __future__ import annotations
from typing import Any

DRIVER_PROFILES: dict[str, dict[str, Any]] = {
    "gvisor": {"backend": "runsc", "license": "Apache-2.0", "isolation": "userspace-kernel", "snapshotSupport": False, "defaultDenyEgress": True},
    "firecracker": {"backend": "kvm-microvm", "license": "Apache-2.0", "isolation": "hardware-vm", "snapshotSupport": True, "defaultDenyEgress": True},
    "pve-microvm": {"backend": "proxmox-kvm", "license": "Apache-2.0", "isolation": "hardware-vm", "snapshotSupport": True, "defaultDenyEgress": True},
    "libkrun": {"backend": "microsandbox", "license": "Apache-2.0", "isolation": "hardware-vm", "snapshotSupport": True, "defaultDenyEgress": True},
}

def list_driver_profiles() -> list[dict[str, Any]]:
    return [{"name": k, **v} for k, v in DRIVER_PROFILES.items()]
