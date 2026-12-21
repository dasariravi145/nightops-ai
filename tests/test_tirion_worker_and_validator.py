"""Focused tests for isolated Tirion coding worker and change validation."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from agents.change_validator import snapshot_approved_files, validate_isolated_changes
from agents.contracts import ApprovedScope
from integrations import budget
from integrations.tirion_worker import IsolatedTirionWorker, TirionTaskRequest


class TestTirionWorkerAndValidator(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "agents").mkdir()
        (self.root / "logs").mkdir()
        (self.root / "agents" / "helper.py").write_text(
            "def add(a, b):\n    return a + b\n",
            encoding="utf-8",
        )
        (self.root / "agents" / "safety.py").write_text("# protected\n", encoding="utf-8")
        self.patches = [
            patch.object(budget, "BUDGET_FILE", self.root / "logs" / "ai-budget.json"),
            patch.object(budget, "LEDGER_FILE", self.root / "logs" / "ai-budget-ledger.json"),
            patch.object(budget, "COUNTS", {"omega": 0, "tirion": 0}),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self._tmp.cleanup()

    def test_validator_rejects_unexpected_files_secrets_binary_and_syntax_errors(self):
        scope = ApprovedScope(
            workspace=str(self.root),
            allowed_files=("agents/helper.py",),
            allowed_operations=("read", "propose_patch"),
        )
        baseline = snapshot_approved_files(self.root, scope.allowed_files)

        with TemporaryDirectory() as iso_dir:
            iso = Path(iso_dir)
            (iso / "agents").mkdir()
            (iso / "agents" / "helper.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n",
                encoding="utf-8",
            )
            valid = validate_isolated_changes(self.root, iso, scope, baseline)
            self.assertTrue(valid["valid"])
            self.assertEqual(valid["changed_files"], ["agents/helper.py"])
            self.assertIn("def add(a: int, b: int) -> int:", valid["diffs"]["agents/helper.py"])

            # Unexpected file created
            (iso / "agents" / "extra.py").write_text("x = 1\n", encoding="utf-8")
            bad_extra = validate_isolated_changes(self.root, iso, scope, baseline)
            self.assertFalse(bad_extra["valid"])
            self.assertIn("Unexpected file", bad_extra["rejection_reason"])
            (iso / "agents" / "extra.py").unlink()

            # Hardcoded secret rejected
            fake_secret_line = "api_" + 'key = "dummy-test-value"\n'
            (iso / "agents" / "helper.py").write_text(
                fake_secret_line,
                encoding="utf-8",
            )
            bad_secret = validate_isolated_changes(self.root, iso, scope, baseline)
            self.assertFalse(bad_secret["valid"])
            self.assertIn("credential", bad_secret["rejection_reason"].lower())

            # Python syntax error rejected
            (iso / "agents" / "helper.py").write_text("def broken(:\n", encoding="utf-8")
            bad_syntax = validate_isolated_changes(self.root, iso, scope, baseline)
            self.assertFalse(bad_syntax["valid"])
            self.assertIn("syntax", bad_syntax["rejection_reason"].lower())

            # Binary NUL bytes rejected
            (iso / "agents" / "helper.py").write_bytes(b"\x00\xff")
            bad_bin = validate_isolated_changes(self.root, iso, scope, baseline)
            self.assertFalse(bad_bin["valid"])
            self.assertIn("Binary", bad_bin["rejection_reason"])

            # Missing/deleted approved file rejected
            (iso / "agents" / "helper.py").unlink()
            bad_del = validate_isolated_changes(self.root, iso, scope, baseline)
            self.assertFalse(bad_del["valid"])
            self.assertIn("deleted", bad_del["rejection_reason"].lower())

    def test_isolated_tirion_worker_rejects_forbidden_scope_and_stages_only_approved(self):
        forbidden_scope = ApprovedScope(
            workspace=str(self.root),
            allowed_files=("agents/safety.py",),
            allowed_operations=("read", "propose_patch"),
        )
        req_bad = TirionTaskRequest(
            task_id="FIX-BAD",
            session_id="sess-1",
            scope=forbidden_scope,
            instructions="Try modifying safety rules",
        )
        with self.assertRaises(PermissionError):
            req_bad.validate()

        good_scope = ApprovedScope(
            workspace=str(self.root),
            allowed_files=("agents/helper.py",),
            allowed_operations=("read", "propose_patch"),
        )
        req_good = TirionTaskRequest(
            task_id="FIX-001",
            session_id="sess-1",
            scope=good_scope,
            instructions="Add type hints to helper.py",
        )

        fake_bin = self.root / "fake_tirion"
        fake_bin.write_text("stub", encoding="utf-8")

        def fake_run_process(command, **kwargs):
            iso_cwd = Path(kwargs["cwd"])
            # Isolated workspace must NOT contain unrelated agents/safety.py
            self.assertFalse((iso_cwd / "agents" / "safety.py").exists())
            self.assertTrue((iso_cwd / "agents" / "helper.py").is_file())
            self.assertIn("--deny-tool", command)
            self.assertIn("shell", command)
            self.assertIn("fail-on-ask", command)
            self.assertNotIn("SONAR_TOKEN", kwargs["env"])

            res_idx = command.index("--result-file") + 1
            Path(command[res_idx]).write_text(
                json.dumps(
                    {
                        "session_id": "sess_mock",
                        "exit_classification": "success",
                        "exit_code": 0,
                        "outcome": {"status": "completed"},
                        "model_steps": 3,
                        "tools": {"calls": 3, "denials": 0},
                    }
                ),
                encoding="utf-8",
            )
            (iso_cwd / "agents" / "helper.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n",
                encoding="utf-8",
            )
            return Mock(returncode=0, stdout="Updated agents/helper.py", stderr="")

        with (
            patch("integrations.tirion_worker.resolve_tirion_executable", return_value=fake_bin),
            patch("integrations.tirion_worker.run_process", side_effect=fake_run_process),
        ):
            outcome = IsolatedTirionWorker().run_task(req_good)

        self.assertEqual(outcome["status"], "implemented")
        self.assertTrue(outcome["validation"]["valid"])
        self.assertEqual(outcome["tirion_meta"]["model_steps"], 3)
        # Original workspace stays unmodified until explicitly approved
        self.assertIn("def add(a, b):", (self.root / "agents" / "helper.py").read_text("utf-8"))
        # Unified budget counter & model request usage updated
        status = budget.unified_budget_status()
        self.assertEqual(status["providers"]["tirion"]["used"], 1)
        self.assertEqual(status["providers"]["tirion"]["model_requests"], 3)

    def test_exit_zero_with_invalid_edit_is_rejected_not_accepted(self):
        scope = ApprovedScope(
            workspace=str(self.root),
            allowed_files=("agents/helper.py",),
            allowed_operations=("read", "propose_patch"),
        )
        req = TirionTaskRequest(
            task_id="FIX-002",
            session_id="sess-2",
            scope=scope,
            instructions="Update helper",
        )
        fake_bin = self.root / "fake_tirion"
        fake_bin.write_text("stub", encoding="utf-8")

        def bad_edit(command, **kwargs):
            iso_cwd = Path(kwargs["cwd"])
            (iso_cwd / "agents" / "unexpected.py").write_text("x=1\n", encoding="utf-8")
            return Mock(returncode=0, stdout="Done", stderr="")

        with (
            patch("integrations.tirion_worker.resolve_tirion_executable", return_value=fake_bin),
            patch("integrations.tirion_worker.run_process", side_effect=bad_edit),
        ):
            outcome = IsolatedTirionWorker().run_task(req)

        self.assertEqual(outcome["status"], "rejected")
        self.assertFalse(outcome["validation"]["valid"])


if __name__ == "__main__":
    unittest.main()
