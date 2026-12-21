"""Focused tests for pull-the-plug subprocess recovery and dashboard contracts."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agents import audit
from agents.dashboard_contracts import build_dashboard_snapshot
from agents.pull_the_plug_demo import run_pull_the_plug_demo
from agents.workflow_state import WorkflowStateStore
from integrations import budget, control


class TestPullThePlugAndDashboard(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "logs").mkdir()
        self.patches = [
            patch.object(audit, "LOG_FILE", self.root / "logs" / "events.jsonl"),
            patch.object(budget, "BUDGET_FILE", self.root / "logs" / "ai-budget.json"),
            patch.object(budget, "LEDGER_FILE", self.root / "logs" / "ai-budget-ledger.json"),
            patch.object(budget, "COUNTS", {"omega": 0, "tirion": 0}),
            patch.object(control, "STOP_FILE", self.root / "logs" / "STOP"),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self._tmp.cleanup()

    def test_real_subprocess_pull_the_plug_recovery_and_deduplication(self):
        outcome = run_pull_the_plug_demo(self.root, task_id="DEMO-PTP")
        self.assertEqual(outcome["mode"], "deterministic_local_subprocess")
        self.assertNotEqual(outcome["killed_returncode"], 0)
        self.assertEqual(outcome["resumed"]["status"], "completed")
        # Stage 1 ran ONLY ONCE across crash and restart
        self.assertEqual(outcome["stage1_execution_count"], 1)
        self.assertEqual(outcome["resumed"]["skipped_stages"], ["repo_inspection"])
        self.assertEqual(
            outcome["resumed"]["executed_stages"],
            ["apply_and_verify", "morning_report"],
        )
        # Interrupted partial transaction restored sandbox cleanly
        self.assertEqual(outcome["sandbox_a_after_recovery"], "original-a\n")
        self.assertFalse(outcome["sandbox_b_exists_after_recovery"])
        self.assertFalse(outcome["tx_journal_exists_after_recovery"])

        events = outcome["events_recorded"]
        for expected in (
            "recovery_started",
            "interrupted_transaction_detected",
            "transaction_restored",
            "checkpoint_loaded",
            "workflow_resumed",
            "completed_stage_skipped",
            "duplicate_execution_prevented",
            "checkpoint_saved",
            "recovery_completed",
        ):
            self.assertIn(expected, events)

    def test_dashboard_evidence_contracts_expose_sanitized_summary(self):
        store = WorkflowStateStore(
            state_file=self.root / "logs" / "workflow-state.json",
            sync_legacy=False,
        )
        sess = store.create_session("DASH-1")
        store.mark_stage_completed(
            "DASH-1",
            "repo_inspection",
            idempotency_key=f"DASH-1:{sess.session_id}:repo_inspection:v1",
            final_status="awaiting_approval",
        )
        raw_events = [
            {
                "event": "recovery_completed",
                "task_id": "DASH-1",
                "details": "ok",
            },
            {
                "event": "operator_review_required",
                "task_id": "DASH-1",
                "token": "squ_should_be_redacted",
                "details": "Authorization: Bearer secret-xyz-12345678",
            },
        ]
        snap = build_dashboard_snapshot(
            workspace=self.root,
            state_store=store,
            proposals=[
                {
                    "task_id": "DASH-1",
                    "title": "Fix lint",
                    "changed_files": ["agents/example.py"],
                    "status": "awaiting_human_approval",
                }
            ],
            audit_events=raw_events,
            sonar_gate={"status": "passed", "raw_status": "OK"},
            test_outcomes={"status": "passed", "passed": 25},
        )
        self.assertEqual(snap["recovery_count"], 1)
        self.assertEqual(snap["pending_tasks"], ["DASH-1"])
        self.assertEqual(snap["human_approval_requirements"][0]["task_id"], "DASH-1")
        self.assertEqual(snap["security_events"][0]["token"], "[REDACTED]")
        self.assertNotIn("secret-xyz-12345678", str(snap["security_events"]))
        self.assertEqual(snap["morning_report"]["awaiting_human_approval_task_ids"], ["DASH-1"])


if __name__ == "__main__":
    unittest.main()
