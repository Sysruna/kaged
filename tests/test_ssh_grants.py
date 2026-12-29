# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from kaged.egress_policy import EgressConfig
from kaged.ssh_grants import (
    SshGrantStore,
    evaluate_egress_with_grants,
    validate_dynamic_ssh_target,
)


class TestSshGrants(unittest.TestCase):
    def test_hard_unbypassable_blocks(self) -> None:
        blocked = [
            ("192.168.100.190", 22),
            ("10.0.0.1", 22),
            ("172.16.0.5", 22),
            ("127.0.0.1", 22),
            ("169.254.169.254", 22),
            ("100.64.0.1", 22),
            ("0.0.0.0", 22),
            ("::1", 22),
            ("fc00::1", 22),
            ("fe80::1", 22),
            ("::ffff:192.168.100.1", 22),
            ("localhost", 22),
            ("runa-hub", 3001),
            ("sysruna-ereon", 8085),
            ("foo.internal", 22),
            ("box.local", 22),
            ("host.lan", 22),
        ]
        for host, port in blocked:
            res = validate_dynamic_ssh_target(host, port)
            self.assertFalse(res["ok"], f"Expected blocked: {host}:{port}")
            self.assertEqual(res["status"], 403, f"Expected 403 for {host}:{port}: {res}")
        self.assertTrue(validate_dynamic_ssh_target("nas.example.net", 12322)["ok"])
        self.assertEqual(validate_dynamic_ssh_target("nas.example.net", 0)["status"], 400)
        self.assertEqual(validate_dynamic_ssh_target("nas.example.net", 70000)["status"], 400)

    def test_ttl_expiry_env_immutability_persistence_and_ref_revoke(self) -> None:
        now = [1_700_000_000.0]
        cfg = EgressConfig(allow_hosts=["example.com"], allow_ssh_hosts={"static.example.net:11022"})
        with tempfile.TemporaryDirectory() as td:
            gp = Path(td) / "ssh-grants.json"
            store = SshGrantStore(gp, clock=lambda: now[0])

            self.assertFalse(evaluate_egress_with_grants("dyn.example.net", 12322, cfg, store)["allow"])
            added = store.upsert("dyn.example.net", 12322, ttl_sec=120, source="approval", ref_id="sec_1", cfg=cfg)
            self.assertTrue(added["ok"])
            self.assertTrue(evaluate_egress_with_grants("dyn.example.net", 12322, cfg, store)["allow"])
            # Different port remains denied
            self.assertFalse(evaluate_egress_with_grants("dyn.example.net", 22, cfg, store)["allow"])
            # Non-SSH mode remains denied
            self.assertFalse(evaluate_egress_with_grants("dyn.example.net", 12322, cfg, store, allow_ssh=False)["allow"])
            # File mode 0600
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(gp.stat().st_mode), 0o600)

            # Cannot spoof env source or delete env entry
            self.assertEqual(store.upsert("x.example.net", 2222, source="env", cfg=cfg)["status"], 403)
            self.assertEqual(store.remove(key="static.example.net:11022", cfg=cfg)["status"], 403)

            # Advance clock past TTL -> auto-expired
            now[0] += 121.0
            self.assertFalse(evaluate_egress_with_grants("dyn.example.net", 12322, cfg, store)["allow"])

            # Persistent vault grant survives reload and revokes by ref_id
            store.upsert("persist.example.net", 22022, ttl_sec=None, source="vault", ref_id="sec_v1", cfg=cfg)
            reloaded = SshGrantStore(gp, clock=lambda: now[0])
            self.assertTrue(evaluate_egress_with_grants("persist.example.net", 22022, cfg, reloaded)["allow"])
            rm = reloaded.remove(ref_id="sec_v1", cfg=cfg)
            self.assertEqual(rm["removed"], ["persist.example.net:22022"])
            self.assertFalse(evaluate_egress_with_grants("persist.example.net", 22022, cfg, reloaded)["allow"])

    def test_private_dns_rebinding_rejected(self) -> None:
        store = SshGrantStore(dns_resolver=lambda _h: ["192.168.1.50"])
        res = store.upsert("rebind.example.net", 2222, source="approval", check_dns=True)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "private_ip_blocked")


if __name__ == "__main__":
    unittest.main()
