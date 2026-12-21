"""Focused tests for Omega-compatible persistent workflow state and idempotency."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agents import state as legacy_state
from agents import workflow_state
from agents.contracts import AgentHandoffContract, ApprovedScope
from agents.workflow_state import WorkflowStateStore


class TestWorkflowState(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "logs").mkdir()
        self.patches = [
            patch.object(workflow_state, "ROOT", self.root),
            patch.object(workflow_state, "STOP_FILE", self.root / "logs" / "STOP"),
            patch.object(legacy_state, "STATE_FILE", self.root / "logs" / "task-state.json"),
        ]
        for p in self.patches:
            p.start()
        self.store = WorkflowStateStore(
            state_file=self.root / "logs" / "workflow-state.json",
            sync_legacy=True,
        )

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self._tmp.cleanup()

    def test_session_lifecycle_idempotency_and_resume_boundary(self):
        session = self.store.create_session("TASK-101")
        self.assertEqual(session.status, "pending")
        self.assertTrue(session.session_id.startswith("sess_TASK-101_"))
        self.assertEqual(legacy_state.load_state()["TASK-101"], "running")

        handoff = AgentHandoffContract(
            contract_id="TASK-101-h1",
            task_id="TASK-101",
            session_id=session.session_id,
            from_agent="orchestrator",
            to_agent="investigator",
            stage="repo_inspection",
            idempotency_key="key-1",
            approved_scope=ApprovedScope(workspace=str(self.root)),
            status="succeeded",
        )
        updated = self.store.mark_stage_completed(
            "TASK-101",
            "repo_inspection",
            idempotency_key="key-1",
            agent="investigator",
            handoff=handoff,
            omega_run_id="wf_run_1",
            result_payload={"files": 10},
        )
        self.assertEqual(updated.completed_stages, ["repo_inspection"])
        self.assertEqual(updated.omega_run_id, "wf_run_1")
        self.assertTrue(self.store.should_skip_idempotent("TASK-101", "key-1"))
        self.assertEqual(len(updated.handoff_history), 1)

        # Repeated completion with the same idempotency key does not duplicate history/events
        events_before = len(updated.events)
        repeated = self.store.mark_stage_completed(
            "TASK-101",
            "repo_inspection",
            idempotency_key="key-1",
            result_payload={"files": 10},
        )
        self.assertEqual(len(repeated.events), events_before)

        boundary = self.store.compute_resume_boundary("TASK-101")
        self.assertTrue(boundary["can_resume"])
        self.assertEqual(boundary["next_stage"], "sonarqube_findings")

    def test_failure_retry_eligibility_and_stop_block_resume(self):
        self.store.create_session("TASK-102", max_retries=2)
        failed = self.store.mark_stage_failed(
            "TASK-102",
            "sonarqube_findings",
            category="service_unavailable",
            details="503",
        )
        self.assertTrue(failed.retry_eligible)
        self.assertEqual(failed.status, "failed")
        self.assertTrue(self.store.compute_resume_boundary("TASK-102")["can_resume"])

        # Auth failure is immediately non-retryable and blocks resume
        blocked = self.store.mark_stage_failed(
            "TASK-102",
            "sonarqube_findings",
            category="authentication",
            details="401",
        )
        self.assertFalse(blocked.retry_eligible)
        self.assertEqual(blocked.status, "blocked")
        boundary = self.store.compute_resume_boundary("TASK-102")
        self.assertFalse(boundary["can_resume"])
        self.assertEqual(boundary["reason"], "blocked_or_retries_exhausted")

        # STOP file blocks resume even on eligible sessions
        self.store.create_session("TASK-103")
        (self.root / "logs" / "STOP").touch()
        stop_boundary = self.store.compute_resume_boundary("TASK-103")
        self.assertFalse(stop_boundary["can_resume"])
        self.assertEqual(stop_boundary["reason"], "operator_stop")


if __name__ == "__main__":
    unittest.main()
