"""Dedicated per-invocation scheduler session ledger preventing cross-session gap summing."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agents.platform_compat import exclusive_file_lock
from integrations.control import ROOT

SESSIONS_FILE = ROOT / "logs" / "sessions.json"
SESSIONS_LOCK = ROOT / "logs" / "sessions.lock"
MAX_SESSIONS_RETAINED = 100


def _utc_now_dt() -> datetime:
    return datetime.now(UTC)


def _utc_now_iso() -> str:
    return _utc_now_dt().isoformat()


def _parse_iso(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt
    except ValueError:
        return None


def _is_pid_running(pid: Any) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "posix":
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
    return pid == os.getpid()


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    serialized = json.dumps(payload, indent=2, sort_keys=True)
    with tmp_path.open("w", encoding="utf-8") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


def _sessions_paths(workspace: Path) -> tuple[Path, Path]:
    if workspace.resolve() == ROOT.resolve():
        return SESSIONS_FILE, SESSIONS_LOCK
    return workspace / "logs" / "sessions.json", workspace / "logs" / "sessions.lock"


def load_sessions_ledger(sessions_file: Path | None = None) -> dict[str, Any]:
    """Load persisted scheduler session ledger safely."""
    target = sessions_file or SESSIONS_FILE
    if not target.is_file():
        return {"schema_version": 1, "active_session_id": None, "sessions": []}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"schema_version": 1, "active_session_id": None, "sessions": []}
    if not isinstance(raw, dict) or not isinstance(raw.get("sessions"), list):
        return {"schema_version": 1, "active_session_id": None, "sessions": []}
    return raw


def _reconcile_stale_running_sessions(ledger: dict[str, Any]) -> None:
    """Mark leftover running records whose OS PID died as interrupted without extending end time."""
    for entry in ledger.get("sessions", []):
        if not isinstance(entry, dict):
            continue
        if entry.get("process_state") == "running" and not _is_pid_running(entry.get("pid")):
            start_dt = _parse_iso(entry.get("started_at"))
            hb_dt = _parse_iso(entry.get("last_heartbeat")) or start_dt
            if start_dt and hb_dt:
                entry["measured_active_seconds"] = max(0, int((hb_dt - start_dt).total_seconds()))
            entry["stopped_at"] = entry.get("last_heartbeat") or entry.get("started_at")
            entry["process_state"] = "interrupted"
            entry["completion_reason"] = "unexpected_interruption"
            if ledger.get("active_session_id") == entry.get("session_id"):
                ledger["active_session_id"] = None


def start_session_record(
    *,
    mode: str,
    configured_duration_seconds: int,
    workspace: Path = ROOT,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Register a fresh scheduler session invocation and reconcile dead leftovers."""
    sessions_file, lock_file = _sessions_paths(workspace)
    now = _utc_now_iso()
    sid = session_id or f"sess-{_utc_now_dt().strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:6]}"
    record: dict[str, Any] = {
        "session_id": sid,
        "pid": os.getpid(),
        "started_at": now,
        "last_heartbeat": now,
        "stopped_at": None,
        "mode": mode,
        "configured_duration_seconds": int(configured_duration_seconds),
        "measured_active_seconds": 0,
        "utc_elapsed_seconds": 0,
        "monotonic_elapsed_seconds": 0,
        "clock_discrepancy_seconds": 0,
        "qualifies_six_hour_window": False,
        "completion_reason": "running",
        "process_state": "running",
        "tasks_attempted": 0,
        "tasks_completed": 0,
        "investigations_completed": 0,
        "proposals_created": 0,
        "verification_failures": 0,
        "pending_approvals": 0,
        "applied_changes": 0,
        "recorded_task_keys": [],
    }
    with exclusive_file_lock(lock_file, busy_message="Sessions ledger locked."):
        ledger = load_sessions_ledger(sessions_file)
        _reconcile_stale_running_sessions(ledger)
        sessions = [s for s in ledger.get("sessions", []) if isinstance(s, dict)]
        sessions.append(record)
        ledger["sessions"] = sessions[-MAX_SESSIONS_RETAINED:]
        ledger["active_session_id"] = sid
        _atomic_write_json(sessions_file, ledger)
    return record


def _compute_timing_fields(
    start_dt: datetime,
    now_dt: datetime,
    monotonic_elapsed_seconds: int | None,
) -> dict[str, int]:
    utc_elapsed = max(0, int((now_dt - start_dt).total_seconds()))
    if monotonic_elapsed_seconds is None:
        return {
            "utc_elapsed_seconds": utc_elapsed,
            "monotonic_elapsed_seconds": utc_elapsed,
            "clock_discrepancy_seconds": 0,
            "measured_active_seconds": utc_elapsed,
        }
    mono_elapsed = max(0, int(monotonic_elapsed_seconds))
    return {
        "utc_elapsed_seconds": utc_elapsed,
        "monotonic_elapsed_seconds": mono_elapsed,
        "clock_discrepancy_seconds": abs(mono_elapsed - utc_elapsed),
        # Conservative minimum of monotonic and UTC wall elapsed; never adds seconds upward.
        "measured_active_seconds": min(mono_elapsed, utc_elapsed),
    }


def update_session_heartbeat(
    *,
    session_id: str,
    workspace: Path = ROOT,
    tasks_attempted_delta: int = 0,
    tasks_completed_delta: int = 0,
    investigations_completed_delta: int = 0,
    proposals_created_delta: int = 0,
    verification_failures_delta: int = 0,
    pending_approvals_delta: int = 0,
    applied_changes_delta: int = 0,
    monotonic_elapsed_seconds: int | None = None,
    record_task_key: str | None = None,
    current_task_id: str | None = None,
    current_stage: str | None = None,
    current_agent: str | None = None,
    current_operation: str | None = None,
    worker_pid: int | None = None,
) -> dict[str, Any] | None:
    """Update active session heartbeat, monotonic/UTC timing, and deduplicated counters."""
    sessions_file, lock_file = _sessions_paths(workspace)
    now_dt = _utc_now_dt()
    now_iso = now_dt.isoformat()
    with exclusive_file_lock(lock_file, busy_message="Sessions ledger locked."):
        ledger = load_sessions_ledger(sessions_file)
        target: dict[str, Any] | None = None
        for entry in ledger.get("sessions", []):
            if isinstance(entry, dict) and entry.get("session_id") == session_id:
                target = entry
                break
        if target is None:
            return None
        start_dt = _parse_iso(target.get("started_at")) or now_dt
        target["last_heartbeat"] = now_iso
        target.update(_compute_timing_fields(start_dt, now_dt, monotonic_elapsed_seconds))
        if current_task_id is not None:
            target["current_task_id"] = current_task_id
        if current_stage is not None:
            target["current_stage"] = current_stage
        if current_agent is not None:
            target["current_agent"] = current_agent
        if current_operation is not None:
            target["current_operation"] = current_operation
        if worker_pid is not None:
            target["worker_pid"] = worker_pid

        recorded_keys = list(target.get("recorded_task_keys") or [])
        apply_counters = True
        if record_task_key is not None:
            if record_task_key in recorded_keys:
                apply_counters = False
            else:
                recorded_keys.append(record_task_key)
                target["recorded_task_keys"] = recorded_keys[-200:]

        if apply_counters:
            for field, delta in (
                ("tasks_attempted", tasks_attempted_delta),
                ("tasks_completed", tasks_completed_delta),
                ("investigations_completed", investigations_completed_delta),
                ("proposals_created", proposals_created_delta),
                ("verification_failures", verification_failures_delta),
                ("pending_approvals", pending_approvals_delta),
                ("applied_changes", applied_changes_delta),
            ):
                target[field] = int(target.get(field) or 0) + int(delta)
        _atomic_write_json(sessions_file, ledger)
        return dict(target)


def finish_session_record(
    *,
    session_id: str,
    completion_reason: str,
    workspace: Path = ROOT,
    monotonic_elapsed_seconds: int | None = None,
) -> dict[str, Any] | None:
    """Finalize a session invocation with its verified process state and stop timestamp."""
    sessions_file, lock_file = _sessions_paths(workspace)
    now_dt = _utc_now_dt()
    now_iso = now_dt.isoformat()
    if completion_reason == "execution_window_elapsed":
        p_state = "completed"
    elif completion_reason in {"operator_stopped", "cancelled", "execution_cancelled"}:
        p_state = "cancelled"
    else:
        p_state = "stopped"

    with exclusive_file_lock(lock_file, busy_message="Sessions ledger locked."):
        ledger = load_sessions_ledger(sessions_file)
        target: dict[str, Any] | None = None
        for entry in ledger.get("sessions", []):
            if isinstance(entry, dict) and entry.get("session_id") == session_id:
                target = entry
                break
        if target is None:
            return None
        start_dt = _parse_iso(target.get("started_at")) or now_dt
        target["last_heartbeat"] = now_iso
        target["stopped_at"] = now_iso
        timing = _compute_timing_fields(start_dt, now_dt, monotonic_elapsed_seconds)
        target.update(timing)
        target["completion_reason"] = completion_reason
        target["process_state"] = p_state
        target["current_stage"] = None
        target["current_agent"] = None
        target["current_operation"] = completion_reason
        target["qualifies_six_hour_window"] = bool(
            completion_reason == "execution_window_elapsed"
            and timing["measured_active_seconds"] >= 21600
        )
        if ledger.get("active_session_id") == session_id:
            ledger["active_session_id"] = None
        _atomic_write_json(sessions_file, ledger)
        return dict(target)


def summarize_recorded_sessions(workspace: Path = ROOT) -> dict[str, Any]:
    """Return authoritative per-run and aggregate session accounting (never merging idle gaps)."""
    sessions_file, _ = _sessions_paths(workspace)
    ledger = load_sessions_ledger(sessions_file)
    entries = [dict(s) for s in ledger.get("sessions", []) if isinstance(s, dict)]

    # Read-only reconciliation in memory if a running PID has vanished
    for entry in entries:
        if entry.get("process_state") == "running" and not _is_pid_running(entry.get("pid")):
            start_dt = _parse_iso(entry.get("started_at"))
            hb_dt = _parse_iso(entry.get("last_heartbeat")) or start_dt
            if start_dt and hb_dt:
                entry["measured_active_seconds"] = max(0, int((hb_dt - start_dt).total_seconds()))
            entry["process_state"] = "interrupted"
            entry["completion_reason"] = "unexpected_interruption"

    newest_first = list(reversed(entries))
    active = next((s for s in newest_first if s.get("process_state") == "running"), None)
    latest = newest_first[0] if newest_first else None
    aggregate_seconds = sum(
        int(s.get("measured_active_seconds") or 0)
        for s in entries
        if isinstance(s.get("measured_active_seconds"), (int, float))
    )
    return {
        "has_sessions_ledger": sessions_file.is_file() and bool(entries),
        "scheduler_running": active is not None,
        "active_session": active,
        "latest_session": latest,
        "session_count": len(entries),
        "aggregate_measured_seconds": aggregate_seconds,
        "sessions": newest_first,
    }
