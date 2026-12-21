"""Focused tests for 10-stage quality gate pipeline, rollback, budget, and audit."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from agents import audit, journal, quality_pipeline, workflow_state
from agents.issue_prioritizer import EngineeringTaskProposal, RiskClassification
from agents.quality_pipeline import MANDATORY_STAGES, QualityGatePipeline
from integrations import budget, omega_bridge


def _proposal(file_path="agents/sample.py"):
    return EngineeringTaskProposal(
        task_id="FIX-11223344",
        title=f"Fix lint_defect in {file_path}",
        risk=RiskClassification(
            risk_level="low",
            category="lint_defect",
            requires_human_approval=True,
            auto_selectable=True,
            reasons=("Safe lint improvement",),
        ),
        issue_ids=("ISS-1",),
        allowed_files=(file_path,),
        description_fenced="<untrusted_data>Unused import</untrusted_data>",
        max_files=1,
        priority_score=55,
    )


class TestQualityPipelineAndBudget(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "agents").mkdir()
        (self.root / "logs").mkdir()
        (self.root / "agents" / "sample.py").write_text(
            "import os\nx = 1\n",
            encoding="utf-8",
        )
        self.patches = [
            patch.object(audit, "LOG_FILE", self.root / "logs" / "events.jsonl"),
            patch.object(budget, "BUDGET_FILE", self.root / "logs" / "ai-budget.json"),
            patch.object(budget, "LEDGER_FILE", self.root / "logs" / "ai-budget-ledger.json"),
            patch.object(budget, "COUNTS", {"omega": 0, "tirion": 0}),
            patch.object(journal, "ROOT", self.root),
            patch.object(journal, "JOURNAL", self.root / "logs" / "rollback.json"),
            patch.object(quality_pipeline, "PROPOSALS_DIR", self.root / "logs" / "proposals"),
        ]
        for p in self.patches:
            p.start()

        self.store = workflow_state.WorkflowStateStore(
            state_file=self.root / "logs" / "workflow-state.json",
            sync_legacy=False,
        )

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self._tmp.cleanup()

    def _valid_worker(self, new_content="x = 1\n"):
        worker = Mock()
        worker.run_task.return_value = {
            "status": "implemented",
            "failure_category": None,
            "exit_code": 0,
            "tirion_meta": {"model_steps": 2},
            "validation": {
                "valid": True,
                "changed_files": ["agents/sample.py"],
                "diffs": {"agents/sample.py": "--- a\n+++ b\n-import os\n"},
                "proposed_contents": {"agents/sample.py": new_content},
                "review": {"status": "review_passed", "findings": [], "approval": False},
                "diff_summary": {"files_changed": 1, "lines_added": 0, "lines_removed": 1},
            },
        }
        return worker

    def test_full_pipeline_creates_reviewable_proposal_and_redacts_audit(self):
        tester = Mock()
        tester.run_checks.return_value = {
            "status": "passed",
            "results": {
                "pytest": {"passed": True, "exit_code": 0},
                "ruff": {"passed": True, "exit_code": 0},
            },
        }
        sonar_adapter = Mock()
        sonar_adapter.analyze.return_value = {"status": "passed", "exit_code": 0}
        sonar_adapter.fetch_quality_gate.return_value = {
            "passed": True,
            "status": "passed",
            "raw_status": "OK",
            "conditions": [],
        }

        pipe = QualityGatePipeline(
            workspace=self.root,
            worker=self._valid_worker(),
            tester=tester,
            sonar_adapter=sonar_adapter,
            proposals_dir=self.root / "logs" / "proposals",
            state_store=self.store,
        )
        dummy_sonar_tok = "squ_" + "dummy_token_value_123456"
        dummy_sk = "sk-" + "dummyvalue1234567890"
        result = pipe.run(
            _proposal(),
            session_id="sess-ok",
            instructions=f"Remove unused import; bearer {dummy_sk}",
            sonar_token=dummy_sonar_tok,
        )

        self.assertEqual(result["status"], "awaiting_human_approval")
        self.assertTrue(result["all_mandatory_passed"])
        for stage in MANDATORY_STAGES:
            self.assertEqual(result["stage_results"][stage]["status"], "passed")
        self.assertTrue(Path(result["proposal_path"]).is_file())
        proposal_json = json.loads(Path(result["proposal_path"]).read_text(encoding="utf-8"))
        self.assertFalse(proposal_json["auto_merge"])
        self.assertTrue(proposal_json["human_approval_required"])

        # Audit log must never expose secrets
        log_text = (self.root / "logs" / "events.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(dummy_sonar_tok, log_text)
        self.assertNotIn(dummy_sk, log_text)

    def test_failed_quality_gate_blocks_and_rolls_back_applied_change(self):
        tester = Mock()
        tester.run_checks.return_value = {
            "status": "passed",
            "results": {
                "pytest": {"passed": True, "exit_code": 0},
                "ruff": {"passed": True, "exit_code": 0},
            },
        }
        sonar_adapter = Mock()
        sonar_adapter.analyze.return_value = {"status": "passed", "exit_code": 0}
        sonar_adapter.fetch_quality_gate.return_value = {
            "passed": False,
            "status": "blocked",
            "raw_status": "ERROR",
            "conditions": [{"metric": "coverage", "status": "ERROR"}],
        }

        pipe = QualityGatePipeline(
            workspace=self.root,
            worker=self._valid_worker("x = 42\n"),
            tester=tester,
            sonar_adapter=sonar_adapter,
            proposals_dir=self.root / "logs" / "proposals",
            state_store=self.store,
        )
        dummy_tok = "dummy"
        result = pipe.run(
            _proposal(),
            session_id="sess-rb",
            instructions="Update constant",
            apply_changes=True,
            approved_by_human=True,
            sonar_token=dummy_tok,
        )

        self.assertEqual(result["status"], "rolled_back")
        self.assertFalse(result["all_mandatory_passed"])
        # Original file content must be restored by rollback journal
        self.assertEqual(
            (self.root / "agents" / "sample.py").read_text(encoding="utf-8"),
            "import os\nx = 1\n",
        )
        self.assertFalse(journal.JOURNAL.exists())

    def test_missing_verification_prevents_acceptance(self):
        tester = Mock()
        tester.run_checks.return_value = {
            "status": "failed",
            "results": {"pytest": {"passed": True}},
        }
        pipe = QualityGatePipeline(
            workspace=self.root,
            worker=self._valid_worker(),
            tester=tester,
            sonar_adapter=Mock(),
            proposals_dir=self.root / "logs" / "proposals",
            state_store=self.store,
        )
        dummy_tok = "dummy"
        result = pipe.run(
            _proposal(),
            session_id="sess-missing",
            instructions="Fix lint",
            sonar_token=dummy_tok,
        )
        self.assertEqual(result["status"], "verification_failed")
        self.assertEqual(result["stage_results"]["lint_checks"]["status"], "failed")

    def test_budget_authorization_does_not_reset_and_degraded_mode_runs_deterministically(self):
        for _ in range(budget.LIMITS["tirion"]):
            budget.reserve_unified("tirion", task_id="T", session_id="S")
        self.assertEqual(budget.effective_remaining("tirion"), 0)

        with self.assertRaises(budget.BudgetExhausted):
            budget.reserve_unified("tirion", task_id="T", session_id="S")

        # Degraded deterministic mode runs without calling Tirion or claiming AI success
        adapter = Mock()
        adapter.fetch_issues.return_value = {
            "issues": [
                {
                    "issue_id": "ISS-1",
                    "file_path": "agents/sample.py",
                    "rule": "ruff:F401",
                    "severity": "MINOR",
                    "category": "CODE_SMELL",
                    "message": "Unused import",
                }
            ]
        }
        adapter.fetch_quality_gate.return_value = {"passed": False, "status": "blocked"}
        tester = Mock()
        tester.run_checks.return_value = {"status": "passed", "results": {}}

        dummy_tok = "dummy"
        with patch.object(omega_bridge, "ROOT", self.root):
            cycle = omega_bridge.run_autonomous_engineering_cycle(
                sonar_adapter=adapter,
                tester=tester,
                sonar_token=dummy_tok,
            )
        self.assertEqual(cycle["status"], "degraded_deterministic")
        self.assertEqual(cycle["operating_mode"], "degraded_deterministic")
        tester.run_checks.assert_called_once()

        # Operator authorization must be explicit and additive without resetting COUNTS
        with self.assertRaises(PermissionError):
            budget.authorize_budget_allocation(
                "tirion", 2, operator_note="no flag", authorized=False
            )

        budget.authorize_budget_allocation(
            "tirion", 2, operator_note="Hackathon phase 2 allowance", authorized=True
        )
        self.assertEqual(budget.COUNTS["tirion"], 12)
        self.assertEqual(budget.effective_remaining("tirion"), 2)


if __name__ == "__main__":
    unittest.main()
