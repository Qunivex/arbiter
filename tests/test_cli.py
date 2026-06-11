"""CLI tests: lint exit codes, apply/rollback/verify against a live stack."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from arbiter.cli import main as cli_main
from tests.helpers import SAMPLE_POLICY, Stack


class CliLintTest(unittest.TestCase):
    def write(self, content: str) -> str:
        f = Path(tempfile.mkdtemp()) / "p.yaml"
        f.write_text(content, encoding="utf-8")
        return str(f)

    def test_lint_ok(self):
        self.assertEqual(cli_main(["lint", self.write(SAMPLE_POLICY)]), 0)

    def test_lint_errors_exit_2(self):
        bad = ("rules:\n  - name: all\n    verdict: DENY\n"
               "  - name: shadowed\n    action: x\n    verdict: ALLOW\n")
        self.assertEqual(cli_main(["lint", self.write(bad)]), 2)

    def test_lint_parse_error_exit_2(self):
        self.assertEqual(cli_main(["lint", self.write("{{{nope")]), 2)


class CliServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack = Stack()
        cls.seeded = cls.stack.seed()
        os.environ["ARBITER_ADMIN_URL"] = cls.stack.admin
        os.environ["ARBITER_ADMIN_TOKEN"] = "test-admin-token"

    @classmethod
    def tearDownClass(cls):
        cls.stack.close()
        os.environ.pop("ARBITER_ADMIN_URL", None)
        os.environ.pop("ARBITER_ADMIN_TOKEN", None)

    def test_apply_and_rollback_and_verify(self):
        f = Path(tempfile.mkdtemp()) / "p.yaml"
        f.write_text(SAMPLE_POLICY.replace("version: v1", "version: v2"),
                     encoding="utf-8")
        tid = self.seeded["tenant_id"]
        self.assertEqual(cli_main(["apply", str(f), "--tenant", tid,
                                   "--version", "v2"]), 0)
        self.assertEqual(cli_main(["rollback", "--tenant", tid]), 0)
        self.stack.decide(self.seeded["api_key"], "crm.read_users")
        self.assertEqual(cli_main(["verify-chain", "--tenant", tid]), 0)

    def test_simulate(self):
        self.stack.decide(self.seeded["api_key"], "crm.read_users")
        f = Path(tempfile.mkdtemp()) / "p.yaml"
        f.write_text("rules:\n  - name: deny_all\n    verdict: DENY\n",
                     encoding="utf-8")
        self.assertEqual(cli_main(["simulate", str(f), "--tenant",
                                   self.seeded["tenant_id"]]), 0)


class CliInitTest(unittest.TestCase):
    def test_init_writes_env(self):
        cwd = os.getcwd()
        try:
            os.chdir(tempfile.mkdtemp())
            self.assertEqual(cli_main(["init"]), 0)
            content = Path(".env").read_text()
            self.assertIn("ARBITER_KEY_SECRET=", content)
            self.assertNotIn("ARBITER_KEY_SECRET=\n", content)  # actually generated
            self.assertEqual(cli_main(["init"]), 1)             # refuses overwrite
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
