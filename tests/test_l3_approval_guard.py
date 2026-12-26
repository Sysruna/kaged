import unittest

from kaged.errors import KagedError
from kaged.runner import KagedRunner


class L3ApprovalGuardTest(unittest.TestCase):
    def test_l3_requires_approval_id_fail_closed(self):
        runner = KagedRunner()
        with self.assertRaises(KagedError) as ctx:
            runner.exec_argv(["echo", "hi"], risk_level="L3")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "approval_required")

    def test_l3_with_approval_id_and_tier2_profile_succeeds(self):
        runner = KagedRunner()
        rcpt = runner.exec_argv(
            ["echo", "approved"],
            risk_level="L3",
            approval_id="ap_test_123",
            execution_tier="tier2_compiled_script",
        )
        self.assertEqual(rcpt["exitCode"], 0)

    def test_invalid_execution_tier_rejected(self):
        runner = KagedRunner()
        with self.assertRaises(KagedError) as ctx:
            runner.exec_argv(["echo", "x"], execution_tier="tier9_magic")
        self.assertEqual(ctx.exception.status, 400)


if __name__ == "__main__":
    unittest.main()
