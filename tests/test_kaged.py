import json
from pathlib import Path
import sys
import threading
import unittest
import urllib.error
import urllib.request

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

    def test_exec_v022_receipt_chain_and_secret_masking(self) -> None:
        runner = KagedRunner()
        rec1 = runner.exec_argv(
            [sys.executable, "-c", "import os; print('LEAK=' + os.environ['DEMO_KEY'])"],
            env_inject={"DEMO_KEY": "SUPER_SECRET_DEMO_VALUE_12345"},
            trace_id="tr_test001",
            span_id="sp_001",
        )
        self.assertEqual(rec1["exitCode"], 0)
        self.assertTrue(rec1["redacted"])
        self.assertNotIn("SUPER_SECRET_DEMO_VALUE_12345", rec1["stdout"])
        self.assertIn("[REDACTED]", rec1["stdout"])
        for k in ("receiptId", "exitCode", "stdout", "stderr", "durationMs", "timedOut", "truncated", "redacted", "guardDecision", "receipt"):
            self.assertIn(k, rec1)

        r1 = rec1["receipt"]
        self.assertEqual(r1["receipt_version"], "0.2.2")
        self.assertEqual(r1["receipt_type"], "execution")
        self.assertEqual(r1["outcome"], "ok")
        self.assertEqual(r1["prev_receipt_digest"], "sha256:" + ("0" * 64))
        self.assertEqual(r1["trace_id"], "tr_test001")

        # Second receipt links prev_receipt_digest to first receipt's JCS digest
        rec2 = runner.exec_argv([sys.executable, "-c", "print('ok')"])
        self.assertNotEqual(rec2["receipt"]["prev_receipt_digest"], r1["prev_receipt_digest"])

        # Validate against receipt.schema.json if jsonschema is installed
        schema_path = Path(__file__).resolve().parent.parent / "schemas" / "contracts" / "receipt.schema.json"
        if schema_path.exists():
            try:
                import jsonschema
                schema = json.loads(schema_path.read_text(encoding="utf-8"))
                jsonschema.validate(r1, schema)
                jsonschema.validate(rec2["receipt"], schema)
            except ImportError:
                pass

    def test_timeout_kills_process(self) -> None:
        runner = KagedRunner()
        rec = runner.exec_argv([sys.executable, "-c", "import time; time.sleep(5)"], timeout_sec=0.4)
        self.assertTrue(rec["timedOut"])
        self.assertEqual(rec["exitCode"], 124)
        self.assertEqual(rec["receipt"]["outcome"], "failed")

    def test_http_v022_problem_and_mcp_2026_07_28_discover(self) -> None:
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
            prob = json.loads(ctx.exception.read().decode("utf-8"))
            self.assertFalse(prob["retryable"])
            self.assertIn("trace_id", prob)

            mcp_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "server/discover"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(mcp_req, timeout=5) as resp:
                disc = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(disc["result"]["protocolVersion"], "2026-07-28")
                self.assertTrue(disc["result"]["stateless"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
