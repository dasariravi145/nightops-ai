"""Durable restart recovery, idempotent resumption, and pull-the-plug harness."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

from agents import audit
from agents import journal as legacy_journal
from agents.platform_compat import exclusive_file_lock
from agents.tx_journal import (
    TransactionConflictError,
    TransactionCorruptionError,
    TransactionJournal,
)
from agents.workflow_state import (
    DEFAULT_STAGES,
    WorkflowSessionState,
    WorkflowStateCorruptionError,
    WorkflowStateStore,
    verify_omega_checkpoint_file,
)
from integrations.budget import reconcile_interrupted_reservations
from integrations.control import STOP_FILE, ExecutionStopped, checkpoint


class RecoveryError(RuntimeError):
    """Raised when crash recovery encounters corruption or unresolvable state."""


class RecoveryManager:
    """Reconcile interrupted transactions, verify checkpoints, and resume safely."""

    def __init__(
        self,
        workspace: Path,
        *,
        state_store: WorkflowStateStore | None = None,
        tx_journal: TransactionJournal | None = None,
        lock_file: Path | None = None,
        stop_file: Path | None = None,
    ) -> None:
        self.workspace = workspace.resolve()
        self.state_store = state_store or WorkflowStateStore(
            state_file=self.workspace / "logs" / "workflow-state.json",
            sync_legacy=False,
        )
        self.tx_journal = tx_journal or TransactionJournal(self.workspace)
        self.lock_file = lock_file or (self.workspace / "logs" / "recovery.lock")
        self.stop_file = stop_file or STOP_FILE

    def _emit(
        self,
        *,
        task_id: str,
        event: str,
        agent: str = "orchestrator",
        details: str = "",
        extra: dict[str, Any] | None = None,
    ) -> None:
        audit.record_structured_event(
            task_id=task_id,
            event=event,
            agent=agent,
            task_source="recovery_manager",
            verification={"details": details, **(extra or {})},
        )

    def recover_transactions(self, task_id: str = "SYSTEM") -> dict[str, Any]:
        """Recover any unresolved multi-file or legacy rollback journal fail-closed."""
        recovered_any = False
        tx_result: dict[str, Any] = {"recovered": False, "action": "none"}
        legacy_restored = False

        if self.tx_journal.has_unresolved():
            self._emit(
                task_id=task_id,
                event="interrupted_transaction_detected",
                details="tx-journal.json present",
            )
            try:
                tx_result = self.tx_journal.recover()
            except (TransactionCorruptionError, TransactionConflictError) as exc:
                self._emit(
                    task_id=task_id,
                    event="operator_review_required",
                    details=f"Transaction recovery blocked: {type(exc).__name__}",
                )
                self._emit(
                    task_id=task_id,
                    event="recovery_failed",
                    details=type(exc).__name__,
                )
                raise RecoveryError(str(exc)) from exc

            if tx_result.get("recovered"):
                recovered_any = True
                self._emit(
                    task_id=tx_result.get("task_id", task_id),
                    event="transaction_restored",
                    details=str(tx_result.get("action")),
                    extra={"restored_files": tx_result.get("restored_files", [])},
                )

        if legacy_journal.JOURNAL.exists() and (
            legacy_journal.ROOT.resolve() == self.workspace
        ):
            self._emit(
                task_id=task_id,
                event="interrupted_transaction_detected",
                details="legacy rollback.json present",
            )
            legacy_restored = legacy_journal.recover()
            if legacy_restored:
                recovered_any = True
                self._emit(
                    task_id=task_id,
                    event="transaction_restored",
                    details="legacy_rollback_restored",
                )

        return {
            "recovered": recovered_any,
            "tx_result": tx_result,
            "legacy_restored": legacy_restored,
        }

    def prepare_resume(self, task_id: str) -> dict[str, Any]:
        """Acquire recovery lock, validate state & checkpoint, and restore incomplete writes."""
        with exclusive_file_lock(self.lock_file, blocking=True):
            self._emit(task_id=task_id, event="recovery_started", details="Validating state")

            reconciled_budget = reconcile_interrupted_reservations()
            tx_outcome = self.recover_transactions(task_id)

            try:
                session = self.state_store.get_session(task_id)
            except WorkflowStateCorruptionError as exc:
                self._emit(task_id=task_id, event="recovery_failed", details=str(exc))
                raise RecoveryError(str(exc)) from exc

            if session is None:
                self._emit(task_id=task_id, event="recovery_failed", details="Unknown session")
                raise KeyError(f"Unknown workflow session for task {task_id}")

            checkpoint_envelope = None
            if session.omega_checkpoint_path:
                cp_path = Path(session.omega_checkpoint_path)
                if not cp_path.is_absolute():
                    cp_path = self.workspace / cp_path
                if cp_path.exists():
                    try:
                        checkpoint_envelope = verify_omega_checkpoint_file(cp_path)
                    except WorkflowStateCorruptionError as exc:
                        self._emit(
                            task_id=task_id,
                            event="recovery_failed",
                            details=str(exc),
                        )
                        raise RecoveryError(str(exc)) from exc
                    self._emit(
                        task_id=task_id,
                        event="checkpoint_loaded",
                        details=f"seq={session.checkpoint_sequence}",
                    )

            if self.stop_file.exists():
                self._emit(
                    task_id=task_id,
                    event="operator_review_required",
                    details="STOP file active after safe recovery",
                )
                return {
                    "can_resume": False,
                    "reason": "operator_stop",
                    "session": session,
                    "tx_outcome": tx_outcome,
                    "reconciled_budget": reconciled_budget,
                    "checkpoint_envelope": checkpoint_envelope,
                }

            boundary = self.state_store.compute_resume_boundary(
                task_id, tx_journal_file=self.tx_journal.journal_file
            )
            return {
                "can_resume": boundary["can_resume"],
                "reason": boundary.get("reason"),
                "boundary": boundary,
                "session": session,
                "tx_outcome": tx_outcome,
                "reconciled_budget": reconciled_budget,
                "checkpoint_envelope": checkpoint_envelope,
            }

    def resume_stages(
        self,
        task_id: str,
        stage_runner: Callable[[str, WorkflowSessionState], Any],
        *,
        stages: tuple[str, ...] = DEFAULT_STAGES,
    ) -> dict[str, Any]:
        """Skip completed stages idempotently and execute remaining stages cleanly."""
        plan = self.prepare_resume(task_id)
        session: WorkflowSessionState = plan["session"]

        if not plan["can_resume"]:
            return {
                "status": "halted",
                "reason": plan.get("reason"),
                "task_id": task_id,
                "session_id": session.session_id,
                "skipped_stages": [],
                "executed_stages": [],
                "tx_outcome": plan["tx_outcome"],
            }

        self._emit(
            task_id=task_id,
            event="workflow_resumed",
            details=f"Resuming at {plan['boundary']['next_stage']}",
        )

        skipped: list[str] = []
        executed: list[str] = []

        for stage in stages:
            if self.stop_file.exists():
                raise ExecutionStopped("Operator stop requested during recovery resume.")
            checkpoint()

            idem_key = f"{task_id}:{session.session_id}:{stage}:v1"
            if stage in session.completed_stages or self.state_store.should_skip_idempotent(
                task_id, idem_key
            ):
                skipped.append(stage)
                self._emit(
                    task_id=task_id,
                    event="completed_stage_skipped",
                    details=stage,
                )
                self._emit(
                    task_id=task_id,
                    event="duplicate_execution_prevented",
                    details=idem_key,
                )
                continue

            if stage not in session.pending_stages:
                continue

            result = stage_runner(stage, session)
            session = self.state_store.mark_stage_completed(
                task_id,
                stage,
                idempotency_key=idem_key,
                agent="orchestrator",
                result_payload=result,
            )
            self._emit(
                task_id=task_id,
                event="checkpoint_saved",
                details=f"stage={stage},seq={session.checkpoint_sequence}",
            )
            executed.append(stage)

        self._emit(
            task_id=task_id,
            event="recovery_completed",
            details=f"skipped={len(skipped)},executed={len(executed)}",
        )
        return {
            "status": "completed",
            "task_id": task_id,
            "session_id": session.session_id,
            "skipped_stages": skipped,
            "executed_stages": executed,
            "tx_outcome": plan["tx_outcome"],
            "final_session": session.to_dict(),
        }
