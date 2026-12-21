import json
import sys
import threading
import unittest
import urllib.error
import urllib.request

from kaged.errors import KagedError
from kaged.guard import check_argv
from kaged.runner import KagedRunner
from kaged.server import create_server


class KagedTestSuite(unittest.TestCase):
    def test_blocks_dangerous_flags_and_brace_bypasses(self) -> None:
        blocked = [
            ["rm", "-rf", "/"],
            ["sort", "--compress-program=sh", "file.txt"],
            ["sort", "-o", "/tmp/out", "file.txt"],
            ["find", ".", "-fls", "/tmp/out"],
            ["rg", "--pre=sh", "x"],
            ["sed", "-i", "s/a/b/", "file.txt"],
            ["sed", "{s/a/b/e}", "file.txt"],
            ["sed", "s/a/b/e", "file.txt"],
            ["awk", "-i", "inplace", "{print}"],
            ["awk", 'BEGIN{system("id")}'],
            ["uniq", "in.txt", "out.txt"],
            ["cat", "/etc/passwd"],
            ["cat", "/etc//passwd"],
            ["cat", "../../../etc/passwd"],
            ["cat", "/etc/passw?"],
        ]
        for argv in blocked:
            d = check_argv(argv)
            self.assertFalse(d.allowed, f"Should block {argv}, got {d}")

        self.assertTrue(check_argv(["echo", "hello"]).allowed)
        self.assertTrue(check_argv(["echo", "/etc/passwd"]).allowed)

    def test_exec_receipt_and_secret_masking(self) -> None:
        runner = KagedRunner()
        rec = runner.exec_argv(
            [sys.executable, "-c", "import os; print('LEAK=' + os.environ['DEMO_KEY'])"],
            env_inject={"DEMO_KEY": "SUPER_SECRET_DEMO_VALUE_12345"},
        )
        self.assertEqual(rec["exitCode"], 0)
        self.assertTrue(rec["redacted"])
        self.assertNotIn("SUPER_SECRET_DEMO_VALUE_12345", rec["stdout"])
        self.assertIn("[REDACTED]", rec["stdout"])
        for k in ("receiptId", "exitCode", "stdout", "stderr", "durationMs", "timedOut", "truncated", "redacted", "guardDecision"):
            self.assertIn(k, rec)

    def test_timeout_kills_process(self) -> None:
        runner = KagedRunner()
        rec = runner.exec_argv([sys.executable, "-c", "import time; time.sleep(5)"], timeout_sec=0.4)
        self.assertTrue(rec["timedOut"])
        self.assertEqual(rec["exitCode"], 124)

    def test_http_rfc9457_on_blocked_command(self) -> None:
        runner = KagedRunner()
        srv = create_server(runner, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/exec",
                data=json.dumps({"argv": ["sed", "{s/a/b/e}", "x"]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            self.assertIn("application/problem+json", ctx.exception.headers.get("Content-Type", ""))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
