# SPDX-License-Identifier: Apache-2.0
import unittest
from pathlib import Path

from kaged.egress_policy import EgressConfig, evaluate_egress, is_blocked_ip


class TestKagedEgressPolicy(unittest.TestCase):
    def setUp(self):
        self.cfg = EgressConfig(
            allowed_ports={80, 443},
            allow_hosts=["api.open-meteo.com", "*.wikipedia.org"],
            allow_ssh_hosts={"nas.example.net:11022", "127.0.0.1:22", "192.168.100.150:11022"},
        )

    def test_allowlist_and_wildcard(self):
        self.assertTrue(evaluate_egress("API.OPEN-METEO.COM.", 443, self.cfg)["allow"])
        self.assertTrue(evaluate_egress("ko.wikipedia.org", 443, self.cfg)["allow"])
        self.assertFalse(evaluate_egress("evilwikipedia.org", 443, self.cfg)["allow"])
        self.assertFalse(evaluate_egress("wikipedia.org", 443, self.cfg)["allow"])

    def test_blocks_internal_and_non_allowlisted(self):
        self.assertEqual(evaluate_egress("evil.com", 443, self.cfg)["reason"], "host_not_allowed")
        self.assertEqual(evaluate_egress("api.open-meteo.com", 22, self.cfg)["reason"], "port_not_allowed")
        self.assertEqual(evaluate_egress("sysruna-postgres", 5432, self.cfg)["reason"], "internal_host_blocked")
        self.assertEqual(evaluate_egress("169.254.169.254", 80, self.cfg)["reason"], "ip_literal_blocked")

    def test_ssh_allowlist_and_hard_forbidden_loopback(self):
        self.assertTrue(evaluate_egress("nas.example.net", 11022, self.cfg)["allow"])
        self.assertFalse(evaluate_egress("nas.example.net", 22, self.cfg)["allow"])
        self.assertTrue(evaluate_egress("192.168.100.150", 11022, self.cfg)["allow"])
        self.assertEqual(evaluate_egress("127.0.0.1", 22, self.cfg)["reason"], "hard_forbidden_ip")

    def test_blocked_ip_ranges(self):
        for ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "::ffff:169.254.169.254"):
            self.assertTrue(is_blocked_ip(ip), ip)
        self.assertFalse(is_blocked_ip("1.1.1.1"))

    def test_example_profile_loads(self):
        p = Path(__file__).resolve().parents[1] / "profiles" / "egress-allowlist.example.json"
        cfg = EgressConfig.from_file(p)
        self.assertIn("api.open-meteo.com", cfg.allow_hosts)
        self.assertEqual(cfg.allow_ssh_hosts, set())


if __name__ == "__main__":
    unittest.main()
