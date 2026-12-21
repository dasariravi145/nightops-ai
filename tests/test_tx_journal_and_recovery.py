"""Focused tests for multi-file transaction journal and crash recovery."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agents import audit, workflow_state
from agents.contracts import ApprovedScope
from agents.recovery_manager import RecoveryError, RecoveryManager
from agents.tx_journal import (
    TransactionConflictError,
    TransactionCorruptionError,
    TransactionJournal,
)
from agents.workflow_state import WorkflowStateStore, compute_integrity_sha256
from integrations import budget
from integrations.control import ExecutionStopped


class TestTransactionJournalAndRecovery(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "agents").mkdir()
        (self.root / "sandbox").mkdir()
        (self.root / "logs").mkdir()
        (self.root / "sandbox" / "a.md").write_text("orig-a\n", encoding="utf-8")
        (self.root / "sandbox" / "unrelated.md").write_text("keep-me\n", encoding="utf-8")

        self.patches = [
            patch.object(audit, "LOG_FILE", self.root / "logs" / "events.jsonl"),
            patch.object(budget, "BUDGET_FILE", self.root / "logs" / "ai-budget.json"),
            patch.object(budget, "LEDGER_FILE", self.root / "logs" / "ai-budget-ledger.json"),
            patch.object(budget, "COUNTS", {"omega": 0, "tirion": 0}),
        ]
        for p in self.patches:
            p.start()

        self.scope = ApprovedScope(
            workspace=str(self.root),
            allowed_files=("sandbox/a.md", "sandbox/created.md"),
            allowed_operations=("read", "propose_patch", "apply_patch"),
            requires_human_approval=True,
            approved_by_human=True,
        )
        self.tx = TransactionJournal(self.root)
        self.proposed = {"sandbox/a.md": "new-a\n", "sandbox/created.md": "new-created\n"}

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self._tmp.cleanup()

    def test_interruption_scenarios_one_through_six(self):
        # 1. Before prepare: no journal
        self.assertEqual(self.tx.recover()["action"], "none")

        # 2. After prepare, before modify
        self.tx.prepare(
            task_id="T1", session_id="S1", scope=self.scope, proposed_contents=self.proposed
        )
        res_prepared = self.tx.recover()
        self.assertEqual(res_prepared["action"], "rolled_back")
        self.assertEqual((self.root / "sandbox" / "a.md").read_text("utf-8"), "orig-a\n")
        self.assertFalse(self.tx.has_unresolved())

        # 3 & 4. Partial / full apply before verification (including created file removal)
        self.tx.prepare(
            task_id="T1", session_id="S1", scope=self.scope, proposed_contents=self.proposed
        )
        self.tx.apply_changes(self.proposed)
        self.assertEqual((self.root / "sandbox" / "a.md").read_text("utf-8"), "new-a\n")
        self.assertTrue((self.root / "sandbox" / "created.md").is_file())

        res_applied = self.tx.recover()
        self.assertEqual(res_applied["action"], "rolled_back")
        self.assertEqual(res_applied["restored_files"], ["sandbox/a.md"])
        self.assertEqual(res_applied["removed_created_files"], ["sandbox/created.md"])
        self.assertEqual((self.root / "sandbox" / "a.md").read_text("utf-8"), "orig-a\n")
        self.assertFalse((self.root / "sandbox" / "created.md").exists())
        # Unrelated file untouched
        self.assertEqual((self.root / "sandbox" / "unrelated.md").read_text("utf-8"), "keep-me\n")

        # 5. After verify before commit -> rolls back uncheckpointed transaction
        self.tx.prepare(
            task_id="T1", session_id="S1", scope=self.scope, proposed_contents=self.proposed
        )
        self.tx.apply_changes(self.proposed)
        self.tx.mark_verified()
        res_verified = self.tx.recover()
        self.assertEqual(res_verified["action"], "rolled_back")
        self.assertEqual((self.root / "sandbox" / "a.md").read_text("utf-8"), "orig-a\n")

        # 6. After commit before cleanup -> finalizes cleanup without undoing committed change
        self.tx.prepare(
            task_id="T1", session_id="S1", scope=self.scope, proposed_contents=self.proposed
        )
        self.tx.apply_changes(self.proposed)
        self.tx.mark_verified()
        self.tx.mark_committed()
        res_committed = self.tx.recover()
        self.assertEqual(res_committed["action"], "finalized_committed_cleanup")
        self.assertEqual((self.root / "sandbox" / "a.md").read_text("utf-8"), "new-a\n")
        self.assertFalse(self.tx.has_unresolved())

    def test_corrupted_journal_and_external_modification_fail_closed(self):
        self.tx.prepare(
            task_id="T2", session_id="S2", scope=self.scope, proposed_contents=self.proposed
        )
        self.tx.apply_changes(self.proposed)
        # External tamper after apply must raise TransactionConflictError and keep journal
        (self.root / "sandbox" / "a.md").write_text("tampered-by-other\n", encoding="utf-8")
        with self.assertRaises(TransactionConflictError):
            self.tx.recover()
        self.assertTrue(self.tx.has_unresolved())

        # Corrupted JSON or checksum mismatch must raise TransactionCorruptionError
        self.tx.journal_file.write_text("{bad json", encoding="utf-8")
        with self.assertRaises(TransactionCorruptionError):
            self.tx.recover()
        self.assertTrue(self.tx.has_unresolved())

    def test_corrupted_checkpoint_deduplication_and_stop_during_resume(self):
        store = WorkflowStateStore(
            state_file=self.root / "logs" / "workflow-state.json",
            sync_legacy=False,
        )
        with patch.object(workflow_state, "ROOT", self.root):
            sess = store.create_session("T3", stages=("s1", "s2", "s3"))
            cp_file = self.root / "logs" / "omega-checkpoints" / "T3.checkpoint.json"
            cp_file.parent.mkdir(parents=True, exist_ok=True)
            cp_data = {
                "schemaVersion": 1,
                "workflowRunId": "wf_t3",
                "checkpoint": {"phase": "after_superstep", "state": {"input": {}}},
            }
            cp_data["integritySha256"] = compute_integrity_sha256(cp_data)
            cp_file.write_text(json.dumps(cp_data), encoding="utf-8")

            store.mark_stage_completed(
                "T3",
                "s1",
                idempotency_key=f"T3:{sess.session_id}:s1:v1",
                omega_checkpoint_path="logs/omega-checkpoints/T3.checkpoint.json",
            )

            manager = RecoveryManager(
                self.root, state_store=store, stop_file=self.root / "logs" / "STOP"
            )

            # Corrupt checkpoint fails closed and records recovery_failed
            cp_data["workflowRunId"] = "tampered"
            cp_file.write_text(json.dumps(cp_data), encoding="utf-8")
            with self.assertRaises(RecoveryError):
                manager.prepare_resume("T3")

            # Restore valid checksum and resume cleanly skipping s1
            cp_data["workflowRunId"] = "wf_t3"
            cp_data["integritySha256"] = compute_integrity_sha256(cp_data)
            cp_file.write_text(json.dumps(cp_data), encoding="utf-8")

            called = []

            def runner(stage, _s):
                called.append(stage)
                if stage == "s2":
                    # Trigger STOP mid-resume after s2 completes
                    (self.root / "logs" / "STOP").touch()
                return {"ok": True}

            with self.assertRaises(ExecutionStopped):
                manager.resume_stages("T3", runner, stages=("s1", "s2", "s3"))

            self.assertEqual(called, ["s2"])
            events = [
                json.loads(line)["event"]
                for line in (self.root / "logs" / "events.jsonl").read_text("utf-8").splitlines()
            ]
            self.assertIn("completed_stage_skipped", events)
            self.assertIn("duplicate_execution_prevented", events)
            self.assertNotIn("recovery_completed", events)


if __name__ == "__main__":
    unittest.main()
