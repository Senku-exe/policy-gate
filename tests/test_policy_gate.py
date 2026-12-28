"""Unit tests for policy-gate."""

from __future__ import annotations

import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

from policy_gate.checker import evaluate_policy, to_markdown, to_sarif
from policy_gate.cli import main


class TestPolicyGate(unittest.TestCase):
    def test_clean_repo_scores_100_a_plus(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text("# Demo\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("# Sec\n", encoding="utf-8")
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "CODEOWNERS").write_text("* @subratsahu3\n", encoding="utf-8")
            (root / ".github" / "dependabot.yml").write_text("version: 2\n", encoding="utf-8")
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\npermissions:\n  contents: read\njobs:\n  t:\n    timeout-minutes: 5\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
                encoding="utf-8",
            )
            report = evaluate_policy(root)
            self.assertEqual(report["score"], 100)
            self.assertEqual(report["grade"], "A+")
            self.assertEqual(report["errors"], 0)
            self.assertEqual(report["warnings"], 0)
            self.assertIn("100/100 (A+)", to_markdown(report))

    def test_detects_script_injection_write_all_and_unpinned_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "bad.yml").write_text(
                "on: pull_request_target\n"
                "permissions: write-all\n"
                "jobs:\n"
                "  bad:\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "      - run: echo ${{ github.event.issue.title }}\n",
                encoding="utf-8",
            )
            report = evaluate_policy(root)
            rules = {f["rule_id"] for f in report["findings"]}
            self.assertIn("POL-002", rules)
            self.assertIn("POL-003", rules)
            self.assertIn("POL-004", rules)
            self.assertIn("POL-005", rules)
            self.assertIn("POL-006", rules)
            self.assertIn("POL-008", rules)
            self.assertIn("POL-009", rules)

            sarif = to_sarif(report)
            self.assertEqual(sarif["version"], "2.1.0")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["check", tmp, "--format", "json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["errors"], 3)


if __name__ == "__main__":
    unittest.main()
