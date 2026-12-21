"""Omega-compatible persistent workflow state, checksums, and idempotency."""

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agents.contracts import AgentHandoffContract
from agents.platform_compat import exclusive_file_lock
from agents.safety import _is_link_or_reparse
from agents.state import load_state as load_legacy_state
from agents.state import save_state as save_legacy_state
from integrations.control import ROOT, STOP_FILE
from integrations.control import checkpoint as control_checkpoint

WORKFLOW_STATE_FILE = ROOT / "logs" / "workflow-state.json"
WORKFLOW_STATE_LOCK = ROOT / "logs" / "workflow-state.lock"
DEFAULT_WORKFLOW_ID = "nightops-engineering-workflow"
DEFAULT_WORKFLOW_VERSION = "1.0.0"

DEFAULT_STAGES = (
    "repo_inspection",
    "sonarqube_findings",
    "omega_coordination",
    "tirion_worker",
    "testing",
    "security_review",
    "quality_gate",
    "human_approval",
    "morning_report",
)

NON_RETRYABLE_CATEGORIES = frozenset({
    "authentication",
    "invalid_request",
    "policy_violation",
    "operator_stopped",
})

SESSION_STATUSES = frozenset({
    "pending",
    "running",
    "awaiting_approval",
    "completed",
    "failed",
    "blocked",
})


class WorkflowStateCorruptionError(ValueError):
    """Raised when persistent workflow state or checkpoint fails integrity checks."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _legacy_status_for(status: str) -> str:
    if status in {"pending", "awaiting_approval"}:
        return "running"
    if status in {"running", "completed", "failed", "blocked"}:
        return status
    return "blocked"


def compute_integrity_sha256(payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 checksum excluding top-level integrity fields."""
    body = {k: v for k, v in payload.items() if k not in {"integrity_sha256", "integritySha256"}}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_omega_checkpoint_file(checkpoint_path: Path) -> dict[str, Any]:
    """Load and verify a durable Omega checkpoint file, failing closed on corruption."""
    if _is_link_or_reparse(checkpoint_path):
        raise WorkflowStateCorruptionError("Symlinked Omega checkpoint is not allowed.")
    if not checkpoint_path.is_file():
        raise FileNotFoundError(f"Omega checkpoint not found: {checkpoint_path.name}")
    try:
        envelope = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WorkflowStateCorruptionError("Corrupted Omega checkpoint JSON.") from exc

    if not isinstance(envelope, dict):
        raise WorkflowStateCorruptionError("Omega checkpoint must be a JSON object.")

    for required in ("workflowRunId", "checkpoint"):
        if required not in envelope:
            raise WorkflowStateCorruptionError(f"Omega checkpoint missing '{required}'.")

    if not isinstance(envelope.get("workflowRunId"), str) or not envelope["workflowRunId"]:
        raise WorkflowStateCorruptionError("Omega checkpoint has invalid workflowRunId.")

    checkpoint_obj = envelope.get("checkpoint")
    if not isinstance(checkpoint_obj, dict) or not isinstance(checkpoint_obj.get("state"), dict):
        raise WorkflowStateCorruptionError("Omega checkpoint missing valid state object.")

    for list_field in ("completedNodeIds", "nextNodeIds"):
        val = checkpoint_obj.get(list_field)
        if val is not None and (
            not isinstance(val, list) or not all(isinstance(item, str) for item in val)
        ):
            raise WorkflowStateCorruptionError(
                f"Omega checkpoint has invalid {list_field} entries."
            )

    stored_hash = envelope.get("integritySha256")
    if isinstance(stored_hash, str):
        expected = compute_integrity_sha256(envelope)
        if stored_hash != expected:
            raise WorkflowStateCorruptionError("Omega checkpoint integrity checksum mismatch.")

    return envelope


@dataclass
class StageFailure:
    """Structured failure record for retry eligibility and diagnostics."""

    stage: str
    category: str
    timestamp: str
    retryable: bool
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "category": self.category,
            "timestamp": self.timestamp,
            "retryable": self.retryable,
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StageFailure":
        return cls(
            stage=str(data["stage"]),
            category=str(data["category"]),
            timestamp=str(data["timestamp"]),
            retryable=bool(data["retryable"]),
            details=str(data.get("details", "")),
        )


@dataclass
class WorkflowSessionState:
    """Persistent execution record aligned with Omega checkpoint resume semantics."""

    task_id: str
    session_id: str
    workflow_id: str = DEFAULT_WORKFLOW_ID
    workflow_version: str = DEFAULT_WORKFLOW_VERSION
    omega_run_id: str | None = None
    omega_checkpoint_path: str | None = None
    checkpoint_sequence: int = 0
    status: str = "pending"
    current_stage: str | None = None
    completed_stages: list[str] = field(default_factory=list)
    pending_stages: list[str] = field(default_factory=lambda: list(DEFAULT_STAGES))
    failed_stages: list[dict[str, Any]] = field(default_factory=list)
    stage_outcomes: dict[str, dict[str, Any]] = field(default_factory=dict)
    retry_count: int = 0
    max_retries: int = 3
    retry_eligible: bool = True
    handoff_history: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    resume_boundary: dict[str, Any] = field(default_factory=dict)
    idempotency_keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    created_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)

    def validate(self) -> None:
        if not self.task_id.strip() or not self.session_id.strip():
            raise ValueError("task_id and session_id are required.")
        if not isinstance(self.workflow_version, str) or not self.workflow_version.strip():
            raise ValueError("workflow_version must be a non-empty string.")
        if self.status not in SESSION_STATUSES:
            raise ValueError(f"Unsupported session status: {self.status}")
        if type(self.checkpoint_sequence) is not int or self.checkpoint_sequence < 0:
            raise ValueError("checkpoint_sequence must be a non-negative integer.")
        if type(self.retry_count) is not int or self.retry_count < 0:
            raise ValueError("retry_count must be a non-negative integer.")
        if type(self.max_retries) is not int or self.max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer.")
        if type(self.retry_eligible) is not bool:
            raise ValueError("retry_eligible must be a boolean.")

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "task_id": self.task_id,
            "session_id": self.session_id,
            "workflow_id": self.workflow_id,
            "workflow_version": self.workflow_version,
            "omega_run_id": self.omega_run_id,
            "omega_checkpoint_path": self.omega_checkpoint_path,
            "checkpoint_sequence": self.checkpoint_sequence,
            "status": self.status,
            "current_stage": self.current_stage,
            "completed_stages": list(self.completed_stages),
            "pending_stages": list(self.pending_stages),
            "failed_stages": list(self.failed_stages),
            "stage_outcomes": dict(self.stage_outcomes),
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "retry_eligible": self.retry_eligible,
            "handoff_history": list(self.handoff_history),
            "events": list(self.events),
            "resume_boundary": dict(self.resume_boundary),
            "idempotency_keys": dict(self.idempotency_keys),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        payload["integrity_sha256"] = compute_integrity_sha256(payload)
        return payload

    @classmethod
    def from_dict(
        cls, data: dict[str, Any], *, verify_integrity: bool = False
    ) -> "WorkflowSessionState":
        if not isinstance(data, dict):
            raise WorkflowStateCorruptionError("Workflow session state must be a dict.")
        if (
            verify_integrity
            and "integrity_sha256" in data
            and data.get("integrity_sha256") != compute_integrity_sha256(data)
        ):
            raise WorkflowStateCorruptionError(
                f"Session state checksum mismatch for {data.get('task_id')}."
            )
        session = cls(
            task_id=data["task_id"],
            session_id=data["session_id"],
            workflow_id=data.get("workflow_id", DEFAULT_WORKFLOW_ID),
            workflow_version=data.get("workflow_version", DEFAULT_WORKFLOW_VERSION),
            omega_run_id=data.get("omega_run_id"),
            omega_checkpoint_path=data.get("omega_checkpoint_path"),
            checkpoint_sequence=data.get("checkpoint_sequence", 0),
            status=data.get("status", "pending"),
            current_stage=data.get("current_stage"),
            completed_stages=list(data.get("completed_stages", [])),
            pending_stages=list(data.get("pending_stages", list(DEFAULT_STAGES))),
            failed_stages=list(data.get("failed_stages", [])),
            stage_outcomes=dict(data.get("stage_outcomes", {})),
            retry_count=data.get("retry_count", 0),
            max_retries=data.get("max_retries", 3),
            retry_eligible=data.get("retry_eligible", True),
            handoff_history=list(data.get("handoff_history", [])),
            events=list(data.get("events", [])),
            resume_boundary=dict(data.get("resume_boundary", {})),
            idempotency_keys=dict(data.get("idempotency_keys", {})),
            created_at=data.get("created_at", _utc_now()),
            updated_at=data.get("updated_at", _utc_now()),
        )
        session.validate()
        return session


class WorkflowStateStore:
    """Atomic, locked, checksum-verified persistence for workflow sessions."""

    def __init__(
        self,
        state_file: Path | None = None,
        lock_file: Path | None = None,
        *,
        sync_legacy: bool = True,
    ) -> None:
        self.state_file = state_file or WORKFLOW_STATE_FILE
        self.lock_file = lock_file or self.state_file.with_suffix(".lock")
        self.sync_legacy = sync_legacy

    def _read_unlocked(self) -> dict[str, Any]:
        if not self.state_file.exists():
            return {"schema_version": 2, "sessions": {}}
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise WorkflowStateCorruptionError("Corrupted workflow state JSON.") from exc
        if not isinstance(raw, dict) or not isinstance(raw.get("sessions"), dict):
            raise WorkflowStateCorruptionError("Corrupted workflow state schema.")
        if (
            "integrity_sha256" in raw
            and raw.get("integrity_sha256") != compute_integrity_sha256(raw)
        ):
            raise WorkflowStateCorruptionError("Workflow state file checksum mismatch.")
        return raw

    def _write_unlocked(self, payload: dict[str, Any]) -> None:
        payload["schema_version"] = 2
        payload["integrity_sha256"] = compute_integrity_sha256(payload)
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_file.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(self.state_file)

    def load_all(self) -> dict[str, WorkflowSessionState]:
        with exclusive_file_lock(self.lock_file, blocking=True):
            data = self._read_unlocked()
            return {
                task_id: WorkflowSessionState.from_dict(record, verify_integrity=True)
                for task_id, record in data["sessions"].items()
            }

    def get_session(self, task_id: str) -> WorkflowSessionState | None:
        sessions = self.load_all()
        return sessions.get(task_id)

    def create_session(
        self,
        task_id: str,
        *,
        workflow_id: str = DEFAULT_WORKFLOW_ID,
        workflow_version: str = DEFAULT_WORKFLOW_VERSION,
        stages: tuple[str, ...] = DEFAULT_STAGES,
        max_retries: int = 3,
        omega_run_id: str | None = None,
    ) -> WorkflowSessionState:
        control_checkpoint()
        with exclusive_file_lock(self.lock_file, blocking=True):
            data = self._read_unlocked()
            existing = data["sessions"].get(task_id)
            if existing is not None:
                return WorkflowSessionState.from_dict(existing, verify_integrity=True)

            session_id = f"sess_{task_id}_{uuid4().hex[:8]}"
            now = _utc_now()
            session = WorkflowSessionState(
                task_id=task_id,
                session_id=session_id,
                workflow_id=workflow_id,
                workflow_version=workflow_version,
                omega_run_id=omega_run_id,
                checkpoint_sequence=0,
                status="pending",
                current_stage=stages[0] if stages else None,
                completed_stages=[],
                pending_stages=list(stages),
                max_retries=max_retries,
                retry_eligible=True,
                events=[
                    {
                        "timestamp": now,
                        "stage": "init",
                        "agent": "orchestrator",
                        "event": "session_created",
                        "details": session_id,
                    }
                ],
                resume_boundary={
                    "next_stage": stages[0] if stages else None,
                    "superstep": 0,
                    "checkpoint_sequence": 0,
                    "checkpoint_phase": "initial",
                    "completed_node_ids": [],
                    "next_node_ids": [stages[0]] if stages else [],
                    "can_resume": True,
                },
                created_at=now,
                updated_at=now,
            )
            session.validate()
            data["sessions"][task_id] = session.to_dict()
            self._write_unlocked(data)
            self._sync_legacy(task_id, session.status)
            return session

    def should_skip_idempotent(self, task_id: str, idempotency_key: str) -> bool:
        session = self.get_session(task_id)
        if session is None:
            return False
        entry = session.idempotency_keys.get(idempotency_key)
        return isinstance(entry, dict) and entry.get("status") == "completed"

    def mark_stage_completed(
        self,
        task_id: str,
        stage: str,
        *,
        idempotency_key: str,
        agent: str = "orchestrator",
        handoff: AgentHandoffContract | None = None,
        resume_boundary: dict[str, Any] | None = None,
        result_payload: Any = None,
        omega_run_id: str | None = None,
        omega_checkpoint_path: str | None = None,
        checkpoint_sequence: int | None = None,
        final_status: str | None = None,
    ) -> WorkflowSessionState:
        control_checkpoint()
        with exclusive_file_lock(self.lock_file, blocking=True):
            data = self._read_unlocked()
            raw = data["sessions"].get(task_id)
            if raw is None:
                raise KeyError(f"Unknown workflow session for task {task_id}")
            session = WorkflowSessionState.from_dict(raw, verify_integrity=True)

            if session.idempotency_keys.get(idempotency_key, {}).get("status") == "completed":
                return session

            now = _utc_now()
            if stage not in session.completed_stages:
                session.completed_stages.append(stage)
            if stage in session.pending_stages:
                session.pending_stages.remove(stage)

            if handoff is not None:
                handoff.validate()
                session.handoff_history.append(handoff.to_dict())

            if omega_run_id is not None:
                session.omega_run_id = omega_run_id
            if omega_checkpoint_path is not None:
                session.omega_checkpoint_path = omega_checkpoint_path

            session.checkpoint_sequence = (
                checkpoint_sequence
                if checkpoint_sequence is not None
                else session.checkpoint_sequence + 1
            )

            canonical = json.dumps(result_payload, sort_keys=True, default=str)
            result_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            session.idempotency_keys[idempotency_key] = {
                "stage": stage,
                "status": "completed",
                "recorded_at": now,
                "result_sha256": result_hash,
            }
            session.stage_outcomes[stage] = {
                "status": "completed",
                "agent": agent,
                "recorded_at": now,
                "idempotency_key": idempotency_key,
                "result_sha256": result_hash,
            }

            next_stage = session.pending_stages[0] if session.pending_stages else None
            session.current_stage = next_stage
            if final_status is not None:
                session.status = final_status
            elif next_stage is None:
                session.status = "completed"
            elif next_stage == "human_approval":
                session.status = "awaiting_approval"
            else:
                session.status = "running"

            if resume_boundary is not None:
                session.resume_boundary = dict(resume_boundary)
            else:
                session.resume_boundary = {
                    "next_stage": next_stage,
                    "superstep": len(session.completed_stages),
                    "checkpoint_sequence": session.checkpoint_sequence,
                    "checkpoint_phase": "after_superstep" if next_stage else "finished",
                    "completed_node_ids": list(session.completed_stages),
                    "next_node_ids": [next_stage] if next_stage else [],
                    "can_resume": next_stage is not None and not STOP_FILE.exists(),
                }

            session.events.append(
                {
                    "timestamp": now,
                    "stage": stage,
                    "agent": agent,
                    "event": "stage_completed",
                    "details": idempotency_key,
                }
            )
            session.events = session.events[-50:]
            session.updated_at = now
            session.validate()
            data["sessions"][task_id] = session.to_dict()
            self._write_unlocked(data)
            self._sync_legacy(task_id, session.status)
            return session

    def mark_stage_started(
        self,
        task_id: str,
        stage: str,
        *,
        agent: str = "orchestrator",
        worker_pid: int | None = None,
        execution_mode: str | None = None,
        omega_run_id: str | None = None,
        checkpoint_sequence: int | None = None,
    ) -> WorkflowSessionState | None:
        """Record intermediate active stage start without marking completion prematurely."""
        control_checkpoint()
        with exclusive_file_lock(self.lock_file, blocking=True):
            data = self._read_unlocked()
            raw = data["sessions"].get(task_id)
            if raw is None:
                return None
            session = WorkflowSessionState.from_dict(raw, verify_integrity=True)
            if session.status in {"completed", "failed", "blocked"} or stage in session.completed_stages:
                return session

            now = _utc_now()
            session.status = "running"
            session.current_stage = stage
            if omega_run_id is not None:
                session.omega_run_id = omega_run_id
            if checkpoint_sequence is not None and checkpoint_sequence > session.checkpoint_sequence:
                session.checkpoint_sequence = checkpoint_sequence

            prev_outcome = session.stage_outcomes.get(stage)
            existing = dict(prev_outcome) if isinstance(prev_outcome, dict) else {}
            session.stage_outcomes[stage] = {
                **existing,
                "status": "running",
                "agent": agent,
                "started_at": existing.get("started_at") or now,
                "updated_at": now,
                "worker_pid": worker_pid,
                "execution_mode": execution_mode,
            }
            session.events.append(
                {
                    "timestamp": now,
                    "stage": stage,
                    "agent": agent,
                    "event": "stage_started",
                    "details": f"pid={worker_pid}" if worker_pid else "started",
                }
            )
            session.events = session.events[-50:]
            session.updated_at = now
            session.validate()
            data["sessions"][task_id] = session.to_dict()
            self._write_unlocked(data)
            self._sync_legacy(task_id, session.status)
            return session

    def mark_stage_failed(
        self,
        task_id: str,
        stage: str,
        *,
        category: str,
        agent: str = "orchestrator",
        details: str = "",
        retryable: bool | None = None,
    ) -> WorkflowSessionState:
        with exclusive_file_lock(self.lock_file, blocking=True):
            data = self._read_unlocked()
            raw = data["sessions"].get(task_id)
            if raw is None:
                raise KeyError(f"Unknown workflow session for task {task_id}")
            session = WorkflowSessionState.from_dict(raw, verify_integrity=True)

            now = _utc_now()
            is_retryable = (
                category not in NON_RETRYABLE_CATEGORIES
                if retryable is None
                else bool(retryable)
            )
            session.retry_count += 1
            session.retry_eligible = (
                is_retryable
                and session.retry_count < session.max_retries
                and not STOP_FILE.exists()
            )
            session.current_stage = stage
            session.failed_stages.append(
                StageFailure(
                    stage=stage,
                    category=category,
                    timestamp=now,
                    retryable=is_retryable,
                    details=details[:500],
                ).to_dict()
            )
            session.stage_outcomes[stage] = {
                "status": "failed",
                "agent": agent,
                "category": category,
                "recorded_at": now,
                "retryable": is_retryable,
            }
            session.status = "blocked" if not session.retry_eligible else "failed"
            session.resume_boundary = {
                "next_stage": stage if session.retry_eligible else None,
                "superstep": len(session.completed_stages),
                "checkpoint_sequence": session.checkpoint_sequence,
                "checkpoint_phase": "failed",
                "completed_node_ids": list(session.completed_stages),
                "next_node_ids": [stage] if session.retry_eligible else [],
                "can_resume": session.retry_eligible,
            }
            session.events.append(
                {
                    "timestamp": now,
                    "stage": stage,
                    "agent": agent,
                    "event": "stage_failed",
                    "details": f"{category}: {details[:200]}",
                }
            )
            session.updated_at = now
            session.validate()
            data["sessions"][task_id] = session.to_dict()
            self._write_unlocked(data)
            self._sync_legacy(task_id, session.status)
            return session

    def compute_resume_boundary(
        self,
        task_id: str,
        *,
        tx_journal_file: Path | None = None,
    ) -> dict[str, Any]:
        """Compute whether and from which boundary a saved session may safely resume."""
        session = self.get_session(task_id)
        if session is None:
            raise KeyError(f"Unknown workflow session for task {task_id}")

        stop_active = STOP_FILE.exists()
        legacy_journal = (ROOT / "logs" / "rollback.json").exists()
        tx_journal = (tx_journal_file or (ROOT / "logs" / "tx-journal.json")).exists()
        if stop_active or legacy_journal or tx_journal:
            reason = (
                "operator_stop"
                if stop_active
                else "unresolved_rollback_journal"
            )
            return {
                "task_id": task_id,
                "session_id": session.session_id,
                "can_resume": False,
                "reason": reason,
                "requires_transaction_recovery": legacy_journal or tx_journal,
                "next_stage": None,
                "completed_stages": list(session.completed_stages),
            }

        if session.omega_checkpoint_path:
            cp_path = Path(session.omega_checkpoint_path)
            if not cp_path.is_absolute():
                cp_path = ROOT / cp_path
            if cp_path.exists():
                verify_omega_checkpoint_file(cp_path)

        if session.status == "completed" or not session.pending_stages:
            return {
                "task_id": task_id,
                "session_id": session.session_id,
                "can_resume": False,
                "reason": "already_completed",
                "next_stage": None,
                "completed_stages": list(session.completed_stages),
            }

        if session.status == "blocked" or not session.retry_eligible:
            return {
                "task_id": task_id,
                "session_id": session.session_id,
                "can_resume": False,
                "reason": "blocked_or_retries_exhausted",
                "next_stage": None,
                "completed_stages": list(session.completed_stages),
            }

        next_stage = session.pending_stages[0]
        return {
            "task_id": task_id,
            "session_id": session.session_id,
            "workflow_id": session.workflow_id,
            "workflow_version": session.workflow_version,
            "omega_run_id": session.omega_run_id,
            "omega_checkpoint_path": session.omega_checkpoint_path,
            "checkpoint_sequence": session.checkpoint_sequence,
            "can_resume": True,
            "next_stage": next_stage,
            "completed_stages": list(session.completed_stages),
            "pending_stages": list(session.pending_stages),
            "idempotent_keys_count": len(session.idempotency_keys),
        }

    def _sync_legacy(self, task_id: str, status: str) -> None:
        if not self.sync_legacy:
            return
        legacy = load_legacy_state()
        legacy[task_id] = _legacy_status_for(status)
        save_legacy_state(legacy)
