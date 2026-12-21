"""Focused tests for budget hardening, concurrency, links, and AI security."""

import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from agents.contracts import AgentHandoffContract, ApprovedScope, validate_agent_output_envelope
from agents.safety import _is_link_or_reparse, safe_target
from integrations import budget, control
from integrations.budget import (
    BudgetCorruptionError,
    BudgetExhausted,
    authorize_budget_allocation,
    effective_remaining,
    load_budget,
    reconcile_interrupted_reservations,
    reserve_unified,
    unified_budget_status,
)


class TestBudgetHardeningAndSecurity(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "logs").mkdir()
        self.patches = [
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

    def test_concurrent_reservations_cannot_overspend(self):
        def try_reserve(_idx: int) -> bool:
            try:
                reserve_unified("tirion", task_id=f"T-{_idx}", session_id="conc")
                return True
            except BudgetExhausted:
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(try_reserve, range(20)))

        self.assertEqual(sum(outcomes), budget.LIMITS["tirion"])
        self.assertEqual(effective_remaining("tirion"), 0)

    def test_unauthorized_allocations_ledger_tampering_and_interrupted_reservations(self):
        reserve_unified("omega", task_id="T1", session_id="S1", requested_model_steps=3)
        status = unified_budget_status()
        self.assertEqual(status["unsettled_reservations"], 1)

        reconciled = reconcile_interrupted_reservations()
        self.assertEqual(len(reconciled), 1)
        # Interrupted reservation is never refunded
        self.assertEqual(budget.COUNTS["omega"], 1)

        # Model actors cannot authorize their own budget even with authorized=True
        for actor in ("tirion", "omega_agent", "model_worker", "subagent"):
            with self.assertRaises(PermissionError):
                authorize_budget_allocation(
                    "omega", 5, operator_note="self grant", authorized=True, actor=actor
                )

        # Explicit human operator grant works and persists across load_budget()
        authorize_budget_allocation(
            "omega", 2, operator_note="Operator approved extra 2", authorized=True, actor="ravi"
        )
        for idx in range(13):
            reserve_unified("omega", task_id=f"O-{idx}", session_id="S2")
        self.assertEqual(budget.COUNTS["omega"], 14)
        # Must NOT fail load_budget() when count exceeds base LIMITS via authorized_extra
        load_budget()

        # Tampering with ledger integrity hash fails closed
        ledger_path = self.root / "logs" / "ai-budget-ledger.json"
        tampered = json.loads(ledger_path.read_text(encoding="utf-8"))
        tampered["authorized_extra"]["omega"] = 999
        ledger_path.write_text(json.dumps(tampered), encoding="utf-8")
        with self.assertRaises(BudgetCorruptionError):
            load_budget()

    def test_safe_target_reparse_detection_and_prompt_injection_guards(self):
        # Null byte and traversal rejected
        with self.assertRaises(PermissionError):
            safe_target(str(self.root), "sandbox/a\x00.md")
        with self.assertRaises(PermissionError):
            safe_target(str(self.root), "../escape.py")

        # Simulate reparse/junction detection cleanly
        sub = self.root / "sandbox"
        sub.mkdir()
        (sub / "ok.md").write_text("hi", encoding="utf-8")
        with (
            patch("agents.safety._is_link_or_reparse", return_value=True),
            self.assertRaises(PermissionError),
        ):
            safe_target(str(self.root), "sandbox/ok.md")
        self.assertFalse(_is_link_or_reparse(sub / "ok.md"))

        # Prompt-injection-like model decision rejected
        with self.assertRaises(ValueError):
            validate_agent_output_envelope(
                '{"ok": true, "command": "rm -rf /"}',
                required_keys={"ok"},
                allowed_keys={"ok"},
            )
        contract = AgentHandoffContract(
            contract_id="C1",
            task_id="T1",
            session_id="S1",
            from_agent="investigator",
            to_agent="developer",
            stage="plan",
            idempotency_key="K1",
            approved_scope=ApprovedScope(workspace=str(self.root)),
            trusted_decision={"trust_level": "trusted_runtime", "nested": {"exec": "bad"}},
        )
        with self.assertRaises(ValueError):
            contract.validate()


if __name__ == "__main__":
    unittest.main()
