"""Read-only, sanitized dashboard and Morning Report contracts for NIGHTOPS AI."""

import json
import re
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.audit import sanitize_audit_value
from agents.contracts import fence_untrusted_text
from agents.recovery_telemetry import (
    RECOVERY_LIFECYCLE_STATES,
    is_verified_native_omega_recovery,
    load_recovery_telemetry,
)
from agents.repo_onboarding import get_active_repository
from agents.safety import _is_link_or_reparse
from agents.session_accounting import _is_pid_running, summarize_recorded_sessions
from agents.telemetry import (
    _resolve_git_revision,
    collect_host_resources,
    load_telemetry,
    read_coverage_summary,
    summarize_historical_sessions,
)
from agents.tx_journal import TransactionCorruptionError, TransactionJournal
from agents.workflow_state import (
    DEFAULT_WORKFLOW_ID,
    DEFAULT_WORKFLOW_VERSION,
    WorkflowStateCorruptionError,
    WorkflowStateStore,
    verify_omega_checkpoint_file,
)
from integrations import budget as budget_mod
from integrations import control as control_mod
from integrations.sonar import HOST as DEFAULT_LOCAL_SONAR_HOST
from integrations.sonar import (
    is_sonar_cloud_host,
    resolve_sonar_host,
    resolve_sonar_project_key,
)

MAX_RECENT_EVENTS = 200
MAX_PROPOSALS = 50
MAX_QUEUE_ITEMS = 100
_SESSION_SELECTOR_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def validate_session_selector(raw: str | None) -> str | None:
    """Validate optional session selector string, treating None/empty/'all' as aggregate mode."""
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned or cleaned.lower() == "all":
        return None
    if "\x00" in cleaned or ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ValueError("Invalid session selector characters.")
    if not _SESSION_SELECTOR_RE.fullmatch(cleaned):
        raise ValueError("Session selector must match safe identifier characters.")
    return cleaned
CONFIGURED_WINDOW_SECONDS = 6 * 60 * 60

AGENT_DEFINITIONS = (
    {
        "id": "orchestrator",
        "name": "Orchestrator",
        "runtime": "Future AGI Omega + Python Recovery",
        "responsibility": (
            "Coordinates the five-agent pipeline, durable checkpoints, recovery boundaries, "
            "and deterministic Morning Report synthesis."
        ),
    },
    {
        "id": "investigator",
        "name": "Investigator",
        "runtime": "Future AGI Omega + SonarQube Adapter",
        "responsibility": (
            "Consumes repository evidence and SonarQube findings without inventing issues "
            "or executing tools directly."
        ),
    },
    {
        "id": "developer",
        "name": "Developer",
        "runtime": "Future AGI Omega + Restricted Tirion Worker",
        "responsibility": (
            "Prepares narrow allowlist-scoped patches and dispatches isolated Tirion coding "
            "workers inside bounded staging copies."
        ),
    },
    {
        "id": "tester",
        "name": "Tester",
        "runtime": "Python Deterministic Test & Lint Runner",
        "responsibility": (
            "Executes pytest, Ruff lint checks, and filesystem security validation without "
            "weakening test assertions."
        ),
    },
    {
        "id": "reviewer",
        "name": "Reviewer",
        "runtime": "Python Diff Validator + Security Gate",
        "responsibility": (
            "Inspects diffs, rejects protected paths or leaked secrets, evaluates SonarQube "
            "quality gates, and requires human approval."
        ),
    },
)


def _redact_path_text(text: str, workspace: Path) -> str:
    ws_str = str(workspace.resolve())
    home_str = str(Path.home().resolve())
    cleaned = text.replace(ws_str, "<workspace>").replace(ws_str.replace("\\", "/"), "<workspace>")
    cleaned = cleaned.replace(home_str, "~").replace(home_str.replace("\\", "/"), "~")
    return cleaned


def _sanitize_for_ui(value: Any, workspace: Path, *, max_str: int = 600) -> Any:
    sanitized = sanitize_audit_value(value, max_str=max_str)
    if isinstance(sanitized, str):
        return _redact_path_text(sanitized, workspace)
    if isinstance(sanitized, dict):
        return {
            str(k): _sanitize_for_ui(v, workspace, max_str=max_str)
            for k, v in sanitized.items()
        }
    if isinstance(sanitized, list):
        return [_sanitize_for_ui(item, workspace, max_str=max_str) for item in sanitized]
    return sanitized


def _parse_iso(ts: str | None) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        parsed = datetime.fromisoformat(ts)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed
    except ValueError:
        return None


def _event_severity(event_name: str, payload: dict[str, Any]) -> str:
    lowered = event_name.lower()
    if any(k in lowered for k in ("fail", "corrupt", "conflict", "blocked", "error")):
        return "critical"
    if lowered in {"session_cancelled", "task_cancelled", "operator_stopped"}:
        return "warning"
    if "stopped" in lowered and "scheduler_stopped" not in lowered:
        return "warning"
    if any(
        k in lowered
        for k in (
            "interrupted",
            "rollback",
            "rolled_back",
            "recovery_required",
            "operator_review",
            "degraded",
            "rejected",
        )
    ):
        return "warning"
    if isinstance(payload.get("rollback_outcome"), str) and payload["rollback_outcome"].startswith(
        "rolled_back"
    ):
        return "warning"
    return "info"


def read_recent_audit_events(
    workspace: Path,
    *,
    log_file: Path | None = None,
    limit: int = MAX_RECENT_EVENTS,
) -> dict[str, Any]:
    """Read bounded recent audit events safely without loading unbounded logs."""
    clamped_limit = max(1, min(limit, MAX_RECENT_EVENTS))
    target = log_file or (workspace / "logs" / "events.jsonl")
    if not target.is_file():
        return {"events": [], "corrupt_count": 0, "truncated": False, "exists": False}

    tail: deque[str] = deque(maxlen=clamped_limit)
    total_lines = 0
    try:
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                total_lines += 1
                tail.append(stripped)
    except OSError:
        return {"events": [], "corrupt_count": 1, "truncated": False, "exists": True}

    events: list[dict[str, Any]] = []
    corrupt_count = 0
    for raw_line in tail:
        try:
            parsed = json.loads(raw_line)
        except json.JSONDecodeError:
            corrupt_count += 1
            continue
        if not isinstance(parsed, dict):
            corrupt_count += 1
            continue
        clean = _sanitize_for_ui(parsed, workspace)
        event_name = str(clean.get("event") or "unknown")
        if not clean.get("severity"):
            clean["severity"] = _event_severity(event_name, clean)
        events.append(clean)

    return {
        "events": events,
        "corrupt_count": corrupt_count,
        "truncated": total_lines > clamped_limit,
        "exists": True,
    }


def _read_budget_readonly(workspace: Path) -> dict[str, Any]:
    """Inspect unified budget without mutating or creating lock files on empty logs."""
    logs_dir = workspace / "logs"
    budget_file = logs_dir / "ai-budget.json"
    ledger_file = logs_dir / "ai-budget-ledger.json"

    if (
        budget_mod.BUDGET_FILE == budget_mod.Path(budget_mod.__file__).resolve().parent.parent
        / "logs/ai-budget.json"
        and workspace.resolve() != budget_mod.BUDGET_FILE.parent.parent.resolve()
    ):
        # Explicit workspace differs from module default: inspect workspace directly.
        if not budget_file.exists() and not ledger_file.exists():
            return _empty_budget_snapshot(initialized=False)
    elif not budget_mod.BUDGET_FILE.exists() and not ledger_file.exists():
        return _empty_budget_snapshot(initialized=False)

    try:
        if budget_file.exists() and workspace.resolve() == budget_file.parent.parent.resolve():
            snapshot = budget_mod.unified_budget_status()
            ledger = budget_mod.load_ledger()
        elif not budget_mod.BUDGET_FILE.exists() and not ledger_file.exists():
            return _empty_budget_snapshot(initialized=False)
        else:
            snapshot = budget_mod.unified_budget_status()
            ledger = budget_mod.load_ledger()
    except (budget_mod.BudgetCorruptionError, ValueError, OSError) as exc:
        snap = _empty_budget_snapshot(initialized=True)
        snap["corrupt"] = True
        snap["error"] = type(exc).__name__
        return snap

    return {
        **snapshot,
        "initialized": True,
        "corrupt": False,
        "quota_errors": _sanitize_for_ui(ledger.get("quota_errors", [])[-20:], workspace),
        "history": _sanitize_for_ui(ledger.get("history", [])[-25:], workspace),
        "pending_reservations_details": _sanitize_for_ui(
            [
                item
                for item in ledger.get("pending_reservations", [])
                if item.get("status") == "reserved_pending_settlement"
            ][-20:],
            workspace,
        ),
        "historical_baseline": {"omega": "12/12", "tirion": "8/12"},
        "billing_disclaimer": (
            "Application-level invocation counters only; not provider billing or verified quota."
        ),
    }


def _empty_budget_snapshot(*, initialized: bool) -> dict[str, Any]:
    return {
        "providers": {
            provider: {
                "used": 0,
                "base_limit": limit,
                "authorized_extra": 0,
                "effective_limit": limit,
                "remaining": limit,
                "model_requests": 0,
                "provider_degraded": False,
            }
            for provider, limit in budget_mod.LIMITS.items()
        },
        "operating_mode": "not_initialized" if not initialized else "degraded_deterministic",
        "sessions_count": 0,
        "unsettled_reservations": 0,
        "initialized": initialized,
        "corrupt": False,
        "quota_errors": [],
        "history": [],
        "pending_reservations_details": [],
        "historical_baseline": {"omega": "12/12", "tirion": "8/12"},
        "billing_disclaimer": (
            "Application-level invocation counters only; not provider billing or verified quota."
        ),
    }


def _load_change_proposals(workspace: Path) -> tuple[list[dict[str, Any]], int]:
    proposals_dir = workspace / "logs" / "change-proposals"
    if not proposals_dir.is_dir():
        return [], 0

    proposals: list[dict[str, Any]] = []
    corrupt = 0
    for item in sorted(proposals_dir.glob("*.json"))[:MAX_PROPOSALS]:
        try:
            raw = json.loads(item.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            corrupt += 1
            continue
        if not isinstance(raw, dict):
            corrupt += 1
            continue
        sanitized = _sanitize_for_ui(raw, workspace, max_str=1200)
        sanitized["proposal_file"] = item.name
        sanitized.pop("proposed_contents", None)
        raw_diffs = raw.get("diffs")
        if isinstance(raw_diffs, dict):
            sanitized["diff_preview"] = {
                str(k): _sanitize_for_ui(str(v)[:3500], workspace, max_str=3500)
                for k, v in list(raw_diffs.items())[:5]
            }
        sanitized.pop("diffs", None)
        proposals.append(sanitized)
    return proposals, corrupt


_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def _clean_checkpoint_str(value: Any, *, max_len: int = 160) -> str | None:
    if value is None:
        return None
    cleaned = _CTRL_CHARS_RE.sub("", str(value)).strip()
    return cleaned[:max_len] if cleaned else None


def _clean_checkpoint_str_list(values: Any, *, max_items: int = 32) -> list[str]:
    if not isinstance(values, list):
        return []
    result: list[str] = []
    for item in values[:max_items]:
        cleaned = _clean_checkpoint_str(item, max_len=120)
        if cleaned is not None:
            result.append(cleaned)
    return result


def _load_checkpoints_summary(workspace: Path) -> dict[str, Any]:
    cp_dir = workspace / "logs" / "omega-checkpoints"
    if _is_link_or_reparse(cp_dir) or not cp_dir.is_dir():
        return {"latest": None, "history": [], "corrupt_files": []}
    resolved_cp_dir = cp_dir.resolve()

    verified: list[dict[str, Any]] = []
    corrupt_files: list[str] = []
    for cp_file in sorted(resolved_cp_dir.glob("*.checkpoint.json"))[:20]:
        if _is_link_or_reparse(cp_file) or not cp_file.resolve().is_relative_to(resolved_cp_dir):
            corrupt_files.append(cp_file.name)
            continue
        try:
            env = verify_omega_checkpoint_file(cp_file)
            cp = env.get("checkpoint") or {}
            seq = env.get("checkpointSequence", 0)
            step = cp.get("superstep")
            verified.append(
                _sanitize_for_ui(
                    {
                        "file": cp_file.name,
                        "task_id": _clean_checkpoint_str(env.get("taskId")),
                        "session_id": _clean_checkpoint_str(env.get("sessionId")),
                        "workflow_id": _clean_checkpoint_str(env.get("workflowId")),
                        "workflow_version": _clean_checkpoint_str(env.get("workflowVersion"), max_len=40),
                        "workflow_run_id": _clean_checkpoint_str(env.get("workflowRunId")),
                        "checkpoint_sequence": seq if isinstance(seq, int) else 0,
                        "saved_at": _clean_checkpoint_str(env.get("savedAt"), max_len=64),
                        "phase": _clean_checkpoint_str(cp.get("phase"), max_len=64),
                        "superstep": step if isinstance(step, int) else None,
                        "completed_node_ids": _clean_checkpoint_str_list(
                            cp.get("completedNodeIds")
                        ),
                        "next_node_ids": _clean_checkpoint_str_list(cp.get("nextNodeIds")),
                    },
                    workspace,
                )
            )
        except (WorkflowStateCorruptionError, OSError, ValueError):
            corrupt_files.append(cp_file.name)

    history_entries: list[dict[str, Any]] = []
    for hist_file in sorted(resolved_cp_dir.glob("*.checkpoints.jsonl"))[:10]:
        if _is_link_or_reparse(hist_file) or not hist_file.resolve().is_relative_to(
            resolved_cp_dir
        ):
            corrupt_files.append(hist_file.name)
            continue
        try:
            lines = hist_file.read_text(encoding="utf-8", errors="replace").splitlines()[-25:]
        except OSError:
            continue
        for line in lines:
            if not line.strip():
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                corrupt_files.append(hist_file.name)
                continue
            if isinstance(parsed, dict):
                history_entries.append(_sanitize_for_ui(parsed, workspace))

    latest = max(
        verified,
        key=lambda item: (
            int(item.get("checkpoint_sequence") or 0),
            str(item.get("saved_at") or ""),
        ),
        default=None,
    )
    return {"latest": latest, "history": history_entries[-30:], "corrupt_files": corrupt_files}


def _load_queue_items(workspace: Path) -> list[dict[str, Any]]:
    queue_file = workspace / "tasks" / "queue.json"
    if not queue_file.is_file():
        return []
    try:
        data = json.loads(queue_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, list):
        return []
    items = []
    for entry in data[:MAX_QUEUE_ITEMS]:
        if isinstance(entry, dict):
            items.append(_sanitize_for_ui(entry, workspace))
    return items


def _resolve_tx_status(workspace: Path) -> dict[str, Any]:
    tx_journal = TransactionJournal(workspace)
    legacy_path = workspace / "logs" / "rollback.json"
    result: dict[str, Any] = {
        "tx_journal_present": tx_journal.has_unresolved(),
        "legacy_rollback_present": legacy_path.is_file(),
        "phase": None,
        "task_id": None,
        "entries_count": 0,
        "corrupt": False,
        "error": None,
    }
    if result["tx_journal_present"]:
        try:
            loaded = tx_journal.load()
            result["phase"] = loaded.get("phase")
            result["task_id"] = loaded.get("task_id")
            result["entries_count"] = len(loaded.get("entries") or [])
        except (TransactionCorruptionError, OSError, ValueError) as exc:
            result["corrupt"] = True
            result["error"] = type(exc).__name__
    return result


def _investigation_only_task_ids(proposals: list[dict[str, Any]]) -> set[str]:
    """Return task IDs whose latest artifact is a read-only completed investigation."""
    return {
        str(item.get("task_id") or "")
        for item in proposals
        if isinstance(item, dict)
        and item.get("status") == "completed_investigation"
        and not item.get("changed_files")
    }


def build_morning_report_summary(
    sessions: dict[str, dict[str, Any]],
    proposals: list[dict[str, Any]],
    budget_snapshot: dict[str, Any],
) -> dict[str, Any]:
    """Build sanitized morning report contract without raw credentials or full paths."""
    investigation_ids = _investigation_only_task_ids(proposals)
    completed = [
        tid
        for tid, s in sessions.items()
        if s.get("status") == "completed" or tid in investigation_ids
    ]
    awaiting = [
        tid
        for tid, s in sessions.items()
        if s.get("status") == "awaiting_approval" and tid not in investigation_ids
    ]
    failed_or_blocked = [
        tid for tid, s in sessions.items() if s.get("status") in {"failed", "blocked"}
    ]
    return {
        "schema_version": 1,
        "completed_task_ids": sorted(completed),
        "awaiting_human_approval_task_ids": sorted(awaiting),
        "failed_or_blocked_task_ids": sorted(failed_or_blocked),
        "reviewable_proposals": [
            {
                "task_id": str(item.get("task_id") or ""),
                "title": str(item.get("title") or ""),
                "changed_files": list(item.get("changed_files") or []),
                "status": str(item.get("status") or ""),
                "human_approval_required": True,
                "auto_merge": False,
            }
            for item in proposals
            if str(item.get("task_id") or "") not in investigation_ids
        ],
        "operating_mode": budget_snapshot.get("operating_mode", "degraded_deterministic"),
    }


def _parse_health_event_details(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Extract newest non-truncated engineering_health_checked JSON summary if present."""
    for ev in reversed(events):
        if ev.get("event") != "engineering_health_checked":
            continue
        raw = ev.get("details")
        if isinstance(raw, dict):
            return {**raw, "timestamp": ev.get("timestamp")}
        if isinstance(raw, str) and raw.strip().startswith("{"):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return {**parsed, "timestamp": ev.get("timestamp")}
            except json.JSONDecodeError:
                continue
    return None


def build_dashboard_snapshot(
    *,
    workspace: Path,
    state_store: WorkflowStateStore | None = None,
    proposals: list[dict[str, Any]] | None = None,
    audit_events: list[dict[str, Any]] | None = None,
    sonar_gate: dict[str, Any] | None = None,
    test_outcomes: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a strict, sanitized, read-only state summary for dashboard consumers."""
    ws = workspace.resolve()
    store = state_store or WorkflowStateStore(
        state_file=ws / "logs" / "workflow-state.json",
        sync_legacy=False,
    )
    state_corrupt = False
    state_error: str | None = None
    try:
        loaded = store.load_all()
        sessions_dict = {
            tid: _sanitize_for_ui(sess.to_dict(), ws) for tid, sess in loaded.items()
        }
    except (WorkflowStateCorruptionError, ValueError, OSError) as exc:
        sessions_dict = {}
        state_corrupt = True
        state_error = type(exc).__name__

    if audit_events is None:
        audit_res = read_recent_audit_events(ws)
        events = audit_res["events"]
        audit_corrupt = audit_res["corrupt_count"]
    else:
        events = [_sanitize_for_ui(ev, ws) for ev in audit_events[-MAX_RECENT_EVENTS:]]
        audit_corrupt = 0

    telemetry = load_telemetry(ws)
    health_ev = _parse_health_event_details(events)

    if proposals is None:
        proposals_list, proposals_corrupt = _load_change_proposals(ws)
    else:
        proposals_list = [_sanitize_for_ui(p, ws) for p in proposals[:MAX_PROPOSALS]]
        proposals_corrupt = 0

    budget_snapshot = (
        budget_mod.unified_budget_status()
        if state_store is not None
        else _read_budget_readonly(ws)
    )

    recovery_events = [
        ev
        for ev in events
        if ev.get("event")
        in {
            "recovery_started",
            "interrupted_transaction_detected",
            "transaction_restored",
            "checkpoint_loaded",
            "workflow_resumed",
            "completed_stage_skipped",
            "duplicate_execution_prevented",
            "recovery_completed",
            "recovery_failed",
            "operator_review_required",
        }
    ]
    security_events = [
        sanitize_audit_value(ev)
        for ev in events
        if ev.get("event")
        in {
            "operator_review_required",
            "recovery_failed",
            "interrupted_transaction_detected",
            "quality_pipeline_completed",
            "task_cancelled",
            "session_cancelled",
        }
    ][-25:]

    investigation_ids = _investigation_only_task_ids(proposals_list)
    completed_tasks = [
        tid
        for tid, s in sessions_dict.items()
        if s.get("status") == "completed" or tid in investigation_ids
    ]
    pending_tasks = [
        tid
        for tid, s in sessions_dict.items()
        if s.get("status") in {"pending", "running", "awaiting_approval"}
        and tid not in investigation_ids
    ]
    interrupted_tasks = [
        tid
        for tid, s in sessions_dict.items()
        if s.get("status") in {"failed", "blocked"} or bool(s.get("failed_stages"))
    ]

    checkpoint_progress = {
        tid: {
            "session_id": s.get("session_id"),
            "workflow_id": s.get("workflow_id"),
            "workflow_version": s.get("workflow_version"),
            "checkpoint_sequence": s.get("checkpoint_sequence", 0),
            "completed_stages": list(s.get("completed_stages") or []),
            "current_stage": s.get("current_stage"),
            "pending_stages": list(s.get("pending_stages") or []),
            "retry_eligible": bool(s.get("retry_eligible", False)),
        }
        for tid, s in sessions_dict.items()
    }

    agent_status = {
        role: "standby"
        for role in ("orchestrator", "investigator", "developer", "tester", "reviewer")
    }
    for s in sessions_dict.values():
        if s.get("status") == "running":
            agent_status["orchestrator"] = "active"

    sonar_host = resolve_sonar_host()
    stop_path = (
        control_mod.STOP_FILE
        if (ws / "logs" / "STOP").resolve() == control_mod.STOP_FILE.resolve()
        else (ws / "logs" / "STOP")
    )
    stop_active = stop_path.exists()

    tel_latest = telemetry.get("latest") or {}
    resolved_tests = test_outcomes
    if resolved_tests is None:
        if tel_latest.get("tests") and (
            tel_latest["tests"].get("available") or tel_latest["tests"].get("status")
        ):
            resolved_tests = {
                **tel_latest["tests"],
                "captured_at": tel_latest.get("captured_at"),
                "session_id": tel_latest.get("session_id"),
            }
        elif health_ev and isinstance(health_ev.get("tests"), dict):
            resolved_tests = {
                **health_ev["tests"],
                "available": health_ev["tests"].get("total") is not None,
                "captured_at": health_ev.get("timestamp"),
            }
        else:
            resolved_tests = {
                "status": "unavailable",
                "available": False,
                "reason": "No local test run recorded.",
            }

    tel_local_sonar = telemetry.get("sonar_local") or {}
    resolved_sonar = sonar_gate
    if resolved_sonar is None:
        if tel_local_sonar.get("available"):
            resolved_sonar = tel_local_sonar.get("quality_gate") or {
                "host": sonar_host,
                "source_mode": "local",
                "project_key": resolve_sonar_project_key(),
                "status": "unavailable",
            }
        else:
            resolved_sonar = {
                "host": sonar_host,
                "source_mode": "cloud" if is_sonar_cloud_host(sonar_host) else "local",
                "project_key": resolve_sonar_project_key(),
                "status": "unavailable",
            }

    return {
        "schema_version": 1,
        "session_status": {
            "total_sessions": len(sessions_dict),
            "emergency_stop_active": stop_active,
        },
        "agent_status": agent_status,
        "completed_tasks": sorted(completed_tasks),
        "pending_tasks": sorted(pending_tasks),
        "checkpoint_progress": checkpoint_progress,
        "recovery_count": sum(
            1 for ev in recovery_events if ev.get("event") == "recovery_completed"
        ),
        "interrupted_tasks": sorted(interrupted_tasks),
        "test_outcomes": sanitize_audit_value(resolved_tests),
        "sonar_quality_gate": sanitize_audit_value(resolved_sonar),
        "ai_usage": budget_snapshot,
        "security_events": security_events,
        "human_approval_requirements": [
            {
                "task_id": tid,
                "status": s.get("status"),
                "pending_stages": list(s.get("pending_stages") or []),
            }
            for tid, s in sessions_dict.items()
            if s.get("status") == "awaiting_approval" and tid not in investigation_ids
        ],
        "morning_report": build_morning_report_summary(
            sessions_dict, proposals_list, budget_snapshot
        ),
        "_diagnostics": {
            "state_corrupt": state_corrupt,
            "state_error": state_error,
            "audit_corrupt_count": audit_corrupt,
            "proposals_corrupt_count": proposals_corrupt,
            "telemetry_corrupt": bool(telemetry.get("corrupt")),
            "telemetry_error": telemetry.get("error"),
        },
        "_sessions_detail": sessions_dict,
        "_proposals_detail": proposals_list,
        "_recovery_events": recovery_events,
        "_telemetry": telemetry,
        "_health_event": health_ev,
    }


def build_command_center_snapshot(
    workspace: Path,
    *,
    preview_demo: bool = False,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Build complete sanitized Command Center state from real runtime evidence."""
    selected_selector = validate_session_selector(session_id)
    if preview_demo:
        return build_demo_preview_fixture()

    ws = workspace.resolve()
    base = build_dashboard_snapshot(workspace=ws)
    audit_res = read_recent_audit_events(ws)
    events = audit_res["events"]
    sessions = base.pop("_sessions_detail", {})
    proposals = base.pop("_proposals_detail", [])
    recovery_events = base.pop("_recovery_events", [])
    diagnostics = base.pop("_diagnostics", {})
    telemetry = base.pop("_telemetry", {})
    health_ev = base.pop("_health_event", None)

    checkpoints = _load_checkpoints_summary(ws)
    live_omega_states = _load_live_omega_states(ws)
    recovery_telemetry = load_recovery_telemetry(ws)
    tx_status = _resolve_tx_status(ws)
    queue_items = _load_queue_items(ws)
    stop_active = bool(base["session_status"]["emergency_stop_active"])

    runtime_evidence_exists = bool(
        sessions
        or events
        or proposals
        or checkpoints["latest"]
        or live_omega_states
        or recovery_telemetry.get("exists")
        or telemetry.get("exists")
        or tx_status["tx_journal_present"]
        or tx_status["legacy_rollback_present"]
        or base["ai_usage"].get("initialized")
    )

    overall_state = _derive_overall_runtime_state(
        sessions=sessions,
        events=events,
        tx_status=tx_status,
        diagnostics=diagnostics,
        checkpoints=checkpoints,
        budget_snapshot=base["ai_usage"],
        stop_active=stop_active,
        runtime_evidence_exists=runtime_evidence_exists,
    )
    if overall_state not in {"recovery_required", "cancelled"} and any(
        item.get("status") == "running" for item in live_omega_states.values()
    ):
        overall_state = "running"

    recorded_sessions = summarize_recorded_sessions(ws)
    sessions_catalog = summarize_historical_sessions(ws)
    session_meta = _build_session_metadata(
        sessions,
        events,
        overall_state,
        recorded_sessions=recorded_sessions,
        historical_sessions=sessions_catalog,
        live_omega_states=live_omega_states,
        budget_snapshot=base["ai_usage"],
    )
    eng_intel = _load_engineering_intelligence(ws, proposals)
    tasks_view = _build_tasks_view(
        sessions,
        proposals,
        queue_items,
        events,
        backlog_tasks=eng_intel["backlog_tasks"],
        live_omega_states=live_omega_states,
    )
    agents_view = _build_agents_view(
        sessions,
        events,
        proposals,
        overall_state,
        checkpoints=checkpoints,
        live_omega_states=live_omega_states,
    )
    security_quality = _build_security_and_quality_view(
        ws,
        proposals,
        events,
        base["sonar_quality_gate"],
        tx_status,
        telemetry=telemetry,
        health_ev=health_ev,
        runtime_evidence_exists=runtime_evidence_exists,
        findings=eng_intel.get("findings") or [],
    )
    recovery_center = _build_recovery_center_view(
        sessions,
        checkpoints,
        tx_status,
        recovery_events,
        historical_sessions=sessions_catalog,
        recovery_telemetry=recovery_telemetry,
    )
    # Enrich pre-ledger baseline model_requests honesty (never present unknown historical calls as 0)
    enriched_providers: dict[str, Any] = {}
    history_items = base["ai_usage"].get("history") or []
    for prov_name, prov_info in (base["ai_usage"].get("providers") or {}).items():
        p_copy = dict(prov_info)
        has_tracked_reqs = any(
            isinstance(h, dict) and h.get("provider") == prov_name and h.get("model_requests")
            for h in history_items
        )
        if int(p_copy.get("used") or 0) > 0 and int(p_copy.get("model_requests") or 0) == 0 and not has_tracked_reqs:
            p_copy["model_requests_unknown"] = True
            p_copy["model_requests_display"] = "Unknown (pre-ledger baseline)"
        else:
            p_copy["model_requests_unknown"] = False
            p_copy["model_requests_display"] = str(p_copy.get("model_requests") or 0)
        enriched_providers[prov_name] = p_copy

    host_resources = telemetry.get("host_resources") or collect_host_resources(ws)
    if isinstance(host_resources, dict) and "filesystem_label" not in host_resources:
        live_res = collect_host_resources(ws)
        host_resources = {
            **host_resources,
            "is_wsl": live_res.get("is_wsl", False),
            "filesystem_scope": live_res.get("filesystem_scope"),
            "filesystem_label": live_res.get("filesystem_label"),
        }
    ai_budget_enriched = {
        **base["ai_usage"],
        "providers": enriched_providers,
        "host_resources": host_resources,
    }
    observations = list(telemetry.get("observations") or [])
    workload_findings = list(telemetry.get("workload_findings") or [])

    tests_block = security_quality.get("tests") or {}
    cov_block = security_quality.get("coverage") or {}
    sonar_loc = security_quality.get("sonar_local") or {}
    sonar_cld = security_quality.get("sonar_cloud") or {}
    mqr_q = (sonar_loc.get("issues") or {}).get("mqr_counts", {}).get("quality") or {}
    failed_tasks_count = sum(
        1 for t in tasks_view if t.get("verification_status") in {"failed", "verification_failed"}
    )
    blocked_tasks_count = sum(
        1 for t in tasks_view if t.get("verification_status") == "blocked"
    )
    active_tasks_count = sum(
        1
        for t in tasks_view
        if t.get("verification_status") in {"running", "investigating", "implementing", "testing", "reviewing"}
    )
    local_new_cov = (sonar_loc.get("new_measures") or {}).get("new_coverage")
    if local_new_cov is None and sonar_loc.get("last_verified_historical"):
        local_new_cov = (
            sonar_loc["last_verified_historical"].get("new_measures") or {}
        ).get("new_coverage")

    tel_latest = telemetry.get("latest") or {}
    current_git_head = _resolve_git_revision(ws)
    repo_commit_raw = ((eng_intel.get("repository_workspace") or {}).get("git") or {}).get("commit")
    repo_commit = str(repo_commit_raw)[:12] if repo_commit_raw else None
    tel_commit = str(tel_latest.get("source_commit"))[:12] if tel_latest.get("source_commit") else None
    local_sonar_commit_raw = sonar_loc.get("analyzed_commit")
    local_sonar_commit = str(local_sonar_commit_raw)[:12] if local_sonar_commit_raw else None
    cloud_sonar_commit_raw = sonar_cld.get("analyzed_commit")
    cloud_sonar_commit = str(cloud_sonar_commit_raw)[:12] if cloud_sonar_commit_raw else None

    def _matches_head(cand: str | None) -> bool:
        if not current_git_head or not cand:
            return False
        a, b = str(current_git_head).lower(), str(cand).lower()
        return a.startswith(b) or b.startswith(a)

    if current_git_head and tel_commit:
        freshness = "verified_current" if _matches_head(tel_commit) else "stale_revision"
    elif repo_commit and tel_commit:
        freshness = "verified_current" if (repo_commit.startswith(tel_commit) or tel_commit.startswith(repo_commit)) else "stale_revision"
    else:
        freshness = "unavailable"

    repo_freshness = (
        ("verified_current" if _matches_head(repo_commit) else "stale_revision")
        if (current_git_head and repo_commit)
        else ("recorded" if repo_commit else "unavailable")
    )
    local_sonar_freshness = (
        ("verified_current" if _matches_head(local_sonar_commit) else "stale_revision")
        if (current_git_head and local_sonar_commit)
        else ("unknown_commit" if sonar_loc.get("available") else "unavailable")
    )
    cloud_sonar_freshness = (
        ("verified_current" if _matches_head(cloud_sonar_commit) else "stale_revision")
        if (current_git_head and cloud_sonar_commit)
        else ("unknown_commit" if sonar_cld.get("available") else "unavailable")
    )
    telemetry_provenance = {
        "captured_at": telemetry.get("last_updated") or tel_latest.get("captured_at"),
        "session_id": tel_latest.get("session_id"),
        "current_git_head": current_git_head,
        "source_commit": tel_commit,
        "repo_commit": repo_commit,
        "repo_registry_freshness": repo_freshness,
        "local_sonar_commit": local_sonar_commit,
        "local_sonar_freshness": local_sonar_freshness,
        "cloud_sonar_commit": cloud_sonar_commit,
        "cloud_sonar_freshness": cloud_sonar_freshness,
        "test_scope": tel_latest.get("test_scope") or "agents,integrations,entry_scripts",
        "measurement_source": tel_latest.get("measurement_source") or "telemetry_store",
        "freshness_status": freshness,
    }

    morning_report = build_morning_report_document(
        ws,
        session_id=selected_selector,
        snapshot_parts={
            "overall_state": overall_state,
            "session": session_meta,
            "tasks": tasks_view,
            "proposals": proposals,
            "security_and_quality": security_quality,
            "recovery_center": recovery_center,
            "ai_budget": ai_budget_enriched,
            "events": events,
            "summary": base["morning_report"],
            "workload_findings": workload_findings,
            "engineering_intelligence": eng_intel,
            "telemetry_provenance": telemetry_provenance,
            "telemetry": telemetry,
            "sessions_catalog": sessions_catalog,
            "sessions_ledger": recorded_sessions,
            "is_demo_preview": False,
        },
    )

    return {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "is_demo_preview": False,
        "runtime_evidence_available": runtime_evidence_exists,
        "overall_state": overall_state,
        "selected_session_id": (morning_report.get("session_overview") or {}).get("session_id"),
        "workspace_context": {
            "name": ws.name or "nightops-ai",
            "mode": base["ai_usage"].get("operating_mode", "not_initialized"),
        },
        "session": session_meta,
        "sessions_catalog": sessions_catalog,
        "sessions_ledger": recorded_sessions,
        "repository_workspace": eng_intel["repository_workspace"],
        "engineering_intelligence": eng_intel,
        "emergency_control": {
            "stop_active": stop_active,
            "stop_file": "logs/STOP",
            "instructions": (
                "Create logs/STOP (e.g. touch logs/STOP) to halt scheduler, workers, "
                "and verification pipelines safely."
            ),
            "read_only_dashboard": True,
        },
        "overview_metrics": {
            "completed_tasks": len(base["completed_tasks"]),
            "pending_tasks": len(base["pending_tasks"]),
            "active_tasks": active_tasks_count,
            "failed_tasks": failed_tasks_count,
            "blocked_tasks": blocked_tasks_count,
            "interrupted_tasks": len(base["interrupted_tasks"]),
            "queue_backlog": len(queue_items),
            "pending_human_approvals": len(base["human_approval_requirements"]),
            "recovery_count": base["recovery_count"],
            "tests_status": tests_block.get("status", "unavailable"),
            "tests_passed": tests_block.get("passed"),
            "tests_failed": tests_block.get("failed"),
            "tests_skipped": tests_block.get("skipped"),
            "tests_total": tests_block.get("total"),
            "overall_coverage_percent": cov_block.get("percent"),
            "sonar_new_coverage_percent": local_new_cov,
            "local_gate_status": sonar_loc.get("status", "unavailable"),
            "cloud_gate_status": sonar_cld.get("status", "not_configured"),
            "security_findings_count": mqr_q.get("SECURITY"),
            "reliability_findings_count": mqr_q.get("RELIABILITY"),
            "maintainability_findings_count": mqr_q.get("MAINTAINABILITY"),
            "coverage_gaps_count": len(security_quality.get("coverage_gaps") or []),
            "telemetry_last_updated": telemetry.get("last_updated"),
            "telemetry_observation_count": len(observations),
            "telemetry_provenance": telemetry_provenance,
            "active_agent": session_meta.get("current_agent"),
            "current_task_id": session_meta.get("current_task_id"),
            "current_operation": session_meta.get("current_operation"),
            "last_heartbeat": session_meta.get("last_heartbeat"),
            "live_worker_pid": session_meta.get("worker_pid"),
            "recovery_verified": (
                recovery_center.get("verification_tiers", {}).get("live_omega_native_recovery")
                == "verified_offline_omega_sdk"
            ),
        },
        "telemetry_history": observations,
        "workload_findings": workload_findings,
        "agents": agents_view,
        "tasks": tasks_view,
        "security_and_quality": security_quality,
        "recovery_center": recovery_center,
        "ai_budget": ai_budget_enriched,
        "recent_activity": events[-200:],
        "human_approval_requirements": base["human_approval_requirements"],
        "morning_report": morning_report,
        "diagnostics": {
            **diagnostics,
            "corrupt_checkpoints": checkpoints["corrupt_files"],
            "tx_corrupt": tx_status["corrupt"],
            "tx_error": tx_status["error"],
            "budget_corrupt": base["ai_usage"].get("corrupt", False),
            "recovery_telemetry_corrupt": bool(recovery_telemetry.get("corrupt")),
            "recovery_telemetry_error": recovery_telemetry.get("error"),
        },
    }


def _derive_overall_runtime_state(
    *,
    sessions: dict[str, dict[str, Any]],
    events: list[dict[str, Any]],
    tx_status: dict[str, Any],
    diagnostics: dict[str, Any],
    checkpoints: dict[str, Any],
    budget_snapshot: dict[str, Any],
    stop_active: bool,
    runtime_evidence_exists: bool,
) -> str:
    if (
        diagnostics.get("state_corrupt")
        or tx_status.get("corrupt")
        or checkpoints.get("corrupt_files")
        or budget_snapshot.get("corrupt")
    ):
        return "recovery_required"
    if stop_active:
        return "cancelled"
    if any(ev.get("event") in {"task_cancelled", "session_cancelled"} for ev in events):
        pass
    if tx_status.get("tx_journal_present") or tx_status.get("legacy_rollback_present"):
        return "recovery_required"
    if not runtime_evidence_exists:
        return "not_started"
    statuses = {str(s.get("status") or "") for s in sessions.values()}
    if "running" in statuses:
        return "running"
    if "failed" in statuses or "blocked" in statuses:
        return "failed"
    if "awaiting_approval" in statuses or "pending" in statuses:
        return "waiting"
    if budget_snapshot.get("operating_mode") == "degraded_deterministic":
        return "degraded_deterministic"
    if "completed" in statuses:
        return "completed"
    return "verification_pending"


def _load_engineering_intelligence(
    ws: Path,
    proposals: list[dict[str, Any]],
) -> dict[str, Any]:
    """Load onboarded repository profile, discovered findings, backlog, and funnel stats."""
    repo_file = ws / "logs" / "repositories.json"
    repo_profile = get_active_repository(repo_file) if repo_file.is_file() else None
    repo_sanitized = (
        _sanitize_for_ui(repo_profile, ws, max_str=400) if isinstance(repo_profile, dict) else None
    )

    findings_file = ws / "logs" / "findings.json"
    findings_doc: dict[str, Any] = {}
    if findings_file.is_file():
        try:
            raw_f = json.loads(findings_file.read_text(encoding="utf-8"))
            if isinstance(raw_f, dict):
                findings_doc = _sanitize_for_ui(raw_f, ws, max_str=400)
        except (OSError, json.JSONDecodeError):
            findings_doc = {}

    backlog_file = ws / "logs" / "backlog.json"
    backlog_tasks: list[dict[str, Any]] = []
    if backlog_file.is_file():
        try:
            raw_b = json.loads(backlog_file.read_text(encoding="utf-8"))
            if isinstance(raw_b, dict) and isinstance(raw_b.get("tasks"), dict):
                t_map = raw_b["tasks"]
                for tid in raw_b.get("ordered_task_ids") or sorted(t_map):
                    if tid in t_map and isinstance(t_map[tid], dict):
                        backlog_tasks.append(_sanitize_for_ui(t_map[tid], ws, max_str=400))
        except (OSError, json.JSONDecodeError):
            backlog_tasks = []

    findings_list = list(findings_doc.get("findings") or [])
    funnel = {
        "discovered": len(findings_list),
        "investigated": sum(
            1
            for t in backlog_tasks
            if int(t.get("attempts") or 0) > 0
            or str(t.get("state") or "")
            in {
                "investigating",
                "completed_investigation",
                "awaiting_approval",
                "completed",
                "applied",
            }
        ),
        "completed_investigations": sum(
            1 for p in proposals if p.get("status") == "completed_investigation"
        ),
        "proposed": sum(1 for p in proposals if p.get("changed_files")),
        "verified": sum(
            1
            for p in proposals
            if (p.get("verification_results") or {}).get("status") == "passed"
            or p.get("status") in {"awaiting_approval", "awaiting_human_approval", "applied"}
        ),
        "awaiting_approval": sum(
            1
            for p in proposals
            if p.get("status") in {"awaiting_approval", "awaiting_human_approval"}
        ),
        "applied": sum(1 for p in proposals if p.get("status") == "applied"),
        "rejected_or_blocked": sum(
            1 for p in proposals if p.get("status") in {"rejected", "blocked", "verification_failed"}
        ),
        "stale": sum(1 for p in proposals if p.get("stale") or p.get("status") == "stale"),
    }
    return {
        "repository_workspace": repo_sanitized,
        "findings_counts": findings_doc.get("counts") or {},
        "findings": findings_list[:60],
        "backlog_tasks": backlog_tasks[:60],
        "change_proposals": proposals[:30],
        "outcomes_funnel": funnel,
    }


def _load_live_omega_states(ws: Path) -> dict[str, dict[str, Any]]:
    """Load bounded per-task real-time Omega runtime telemetry without trusting dead PIDs as live."""
    cp_dir = ws / "logs" / "omega-checkpoints"
    if not cp_dir.is_dir() or _is_link_or_reparse(cp_dir):
        return {}
    states: dict[str, dict[str, Any]] = {}
    for path in sorted(cp_dir.glob("*.live.json"))[:40]:
        if _is_link_or_reparse(path) or not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        tid = str(raw.get("taskId") or "")
        if not tid:
            continue
        status = str(raw.get("status") or "unknown")
        worker_pid = raw.get("workerPid")
        if status == "running" and isinstance(worker_pid, int) and not _is_pid_running(worker_pid):
            status = "interrupted"
        clean = sanitize_audit_value(raw, max_str=300)
        clean["status"] = status
        states[tid] = clean
    return states


def _build_session_metadata(
    sessions: dict[str, dict[str, Any]],
    events: list[dict[str, Any]],
    overall_state: str,
    *,
    recorded_sessions: dict[str, Any] | None = None,
    historical_sessions: list[dict[str, Any]] | None = None,
    live_omega_states: dict[str, dict[str, Any]] | None = None,
    budget_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    live_items = list((live_omega_states or {}).values())
    active_live = next((item for item in live_items if item.get("status") == "running"), None)
    latest_live = max(
        live_items,
        key=lambda item: str(item.get("updatedAt") or ""),
        default=None,
    )
    latest_ev = events[-1] if events else None
    rec = recorded_sessions or {}
    if rec.get("has_sessions_ledger") and isinstance(rec.get("latest_session"), dict):
        active_or_latest = rec.get("active_session") or rec["latest_session"]
        is_running = bool(rec.get("scheduler_running")) or active_live is not None
        exec_mode = (
            (active_live or {}).get("executionMode")
            or ("live" if active_or_latest.get("mode") == "live" else "offline_deterministic")
        )
        return {
            "session_id": active_or_latest.get("session_id"),
            "workflow_id": DEFAULT_WORKFLOW_ID,
            "workflow_version": DEFAULT_WORKFLOW_VERSION,
            "workflow_run_id": (active_live or latest_live or {}).get("workflowRunId"),
            "checkpoint_sequence": (active_live or latest_live or {}).get("checkpointSequence"),
            "status": "running" if is_running else overall_state,
            "scheduler_running": bool(rec.get("scheduler_running")),
            "worker_running": active_live is not None,
            "process_state": "running" if active_live is not None else active_or_latest.get("process_state"),
            "completion_reason": active_or_latest.get("completion_reason"),
            "execution_mode": exec_mode,
            "current_task_id": (
                (active_live or {}).get("taskId")
                or active_or_latest.get("current_task_id")
                or (latest_ev.get("task_id") if latest_ev and is_running else None)
            ),
            "current_agent": (
                (active_live or {}).get("currentAgent")
                or active_or_latest.get("current_agent")
                or (latest_ev.get("agent") if latest_ev and is_running else None)
            ),
            "current_stage": (
                (active_live or {}).get("currentStage")
                or active_or_latest.get("current_stage")
            ),
            "current_operation": (
                f"{active_live.get('currentStage')} ({active_live.get('currentNodeId')})"
                if active_live
                else active_or_latest.get("current_operation")
            ),
            "worker_pid": (active_live or {}).get("workerPid") or active_or_latest.get("worker_pid"),
            "started_at": active_or_latest.get("started_at"),
            "last_heartbeat": (
                (active_live or {}).get("updatedAt")
                or active_or_latest.get("last_heartbeat")
                or active_or_latest.get("stopped_at")
            ),
            "updated_at": (
                (active_live or {}).get("updatedAt")
                or active_or_latest.get("stopped_at")
                or active_or_latest.get("last_heartbeat")
            ),
            "elapsed_seconds": int(active_or_latest.get("measured_active_seconds") or 0),
            "aggregate_elapsed_seconds": int(rec.get("aggregate_measured_seconds") or 0),
            "configured_window_seconds": int(
                active_or_latest.get("configured_duration_seconds") or CONFIGURED_WINDOW_SECONDS
            ),
            "session_count": int(rec.get("session_count") or 1),
            "is_historical": not is_running,
            "operating_mode": (budget_snapshot or {}).get("operating_mode"),
        }

    live_overlay: dict[str, Any] = {
        "worker_running": active_live is not None,
        "workflow_run_id": (active_live or latest_live or {}).get("workflowRunId"),
        "checkpoint_sequence": (active_live or latest_live or {}).get("checkpointSequence"),
        "execution_mode": (
            (active_live or latest_live or {}).get("executionMode")
            or (budget_snapshot or {}).get("operating_mode")
        ),
        "current_task_id": (active_live or {}).get("taskId"),
        "current_agent": (active_live or {}).get("currentAgent"),
        "current_stage": (active_live or {}).get("currentStage"),
        "current_operation": (
            f"{active_live.get('currentStage')} ({active_live.get('currentNodeId')})"
            if active_live
            else None
        ),
        "worker_pid": (active_live or {}).get("workerPid"),
        "last_heartbeat": (active_live or latest_live or {}).get("updatedAt"),
    }

    if historical_sessions:
        latest_hist = historical_sessions[-1]
        agg = sum(
            int(s.get("duration_seconds") or 0)
            for s in historical_sessions
            if isinstance(s.get("duration_seconds"), (int, float))
        )
        return {
            **live_overlay,
            "session_id": latest_hist.get("session_key"),
            "workflow_id": DEFAULT_WORKFLOW_ID,
            "workflow_version": DEFAULT_WORKFLOW_VERSION,
            "status": overall_state,
            "scheduler_running": False,
            "process_state": (
                "running"
                if active_live is not None
                else ("interrupted" if latest_hist.get("interrupted") else "completed")
            ),
            "completion_reason": "unexpected_interruption"
            if latest_hist.get("interrupted")
            else "execution_window_elapsed",
            "started_at": latest_hist.get("started_at"),
            "updated_at": live_overlay["last_heartbeat"] or latest_hist.get("ended_at"),
            "elapsed_seconds": latest_hist.get("duration_seconds") or 0,
            "aggregate_elapsed_seconds": agg,
            "configured_window_seconds": CONFIGURED_WINDOW_SECONDS,
            "session_count": len(historical_sessions),
            "is_historical": active_live is None,
        }

    if not sessions and not events:
        return {
            **live_overlay,
            "session_id": (active_live or {}).get("sessionId"),
            "workflow_id": DEFAULT_WORKFLOW_ID,
            "workflow_version": DEFAULT_WORKFLOW_VERSION,
            "status": overall_state,
            "scheduler_running": False,
            "process_state": "running" if active_live is not None else "idle",
            "started_at": (active_live or {}).get("startedAt"),
            "updated_at": live_overlay["last_heartbeat"],
            "elapsed_seconds": None,
            "aggregate_elapsed_seconds": 0,
            "configured_window_seconds": CONFIGURED_WINDOW_SECONDS,
            "session_count": 1 if active_live is not None else 0,
            "is_historical": False,
        }

    session_list = list(sessions.values())
    latest = max(
        session_list,
        key=lambda item: str(item.get("updated_at") or item.get("created_at") or ""),
        default={},
    )
    started_dt = _parse_iso(latest.get("created_at"))
    ended_dt = _parse_iso(latest.get("updated_at")) or started_dt
    elapsed = (
        max(0, int((ended_dt - started_dt).total_seconds()))
        if started_dt is not None and ended_dt is not None
        else None
    )
    return {
        **live_overlay,
        "session_id": latest.get("session_id"),
        "workflow_id": latest.get("workflow_id", DEFAULT_WORKFLOW_ID),
        "workflow_version": latest.get("workflow_version", DEFAULT_WORKFLOW_VERSION),
        "status": overall_state,
        "scheduler_running": latest.get("status") == "running",
        "process_state": "running" if active_live is not None else (latest.get("status") or "idle"),
        "started_at": started_dt.isoformat() if started_dt else None,
        "updated_at": live_overlay["last_heartbeat"] or (ended_dt.isoformat() if ended_dt else None),
        "elapsed_seconds": elapsed,
        "aggregate_elapsed_seconds": elapsed or 0,
        "configured_window_seconds": CONFIGURED_WINDOW_SECONDS,
        "session_count": len(session_list),
        "is_historical": latest.get("status") in {"completed", "failed", "blocked"},
    }


def _build_agents_view(
    sessions: dict[str, dict[str, Any]],
    events: list[dict[str, Any]],
    proposals: list[dict[str, Any]],
    overall_state: str,
    *,
    checkpoints: dict[str, Any] | None = None,
    live_omega_states: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    handoffs_by_agent: dict[str, list[dict[str, Any]]] = {
        defn["id"]: [] for defn in AGENT_DEFINITIONS
    }
    for sess in sessions.values():
        for h in sess.get("handoff_history") or []:
            frm = str(h.get("from_agent") or "")
            to = str(h.get("to_agent") or "")
            if frm in handoffs_by_agent:
                handoffs_by_agent[frm].append(h)
            if to in handoffs_by_agent and to != frm:
                handoffs_by_agent[to].append(h)

    events_by_agent: dict[str, list[dict[str, Any]]] = {
        defn["id"]: [] for defn in AGENT_DEFINITIONS
    }
    for ev in events:
        ag = str(ev.get("agent") or "")
        if ag in events_by_agent:
            events_by_agent[ag].append(ev)

    latest_sess = max(
        sessions.values(),
        key=lambda item: str(item.get("updated_at") or item.get("created_at") or ""),
        default={},
    )
    latest_cp = (checkpoints or {}).get("latest") or {}
    live_items = list((live_omega_states or {}).values())
    active_live = next((item for item in live_items if item.get("status") == "running"), None)
    interrupted_live = next((item for item in live_items if item.get("status") == "interrupted"), None)
    latest_tirion_ev = next(
        (
            ev
            for ev in reversed(events)
            if ev.get("tirion_outcome")
            or ev.get("stage") == "tirion_worker"
            or "tirion" in str(ev.get("event") or "").lower()
        ),
        None,
    )

    nodes: list[dict[str, Any]] = []
    for defn in AGENT_DEFINITIONS:
        ag_id = defn["id"]
        ag_events = events_by_agent[ag_id]
        ag_handoffs = handoffs_by_agent[ag_id]
        latest_ev = ag_events[-1] if ag_events else None

        status = "standby"
        if active_live and active_live.get("currentAgent") == ag_id:
            status = "running"
        elif interrupted_live and interrupted_live.get("currentAgent") == ag_id:
            status = "interrupted"
        elif overall_state == "not_started":
            status = "not_started"
        elif any(
            s.get("status") == "running" and s.get("current_stage")
            for s in sessions.values()
        ) and ag_id == "orchestrator":
            status = "running"
        elif latest_ev:
            ev_name = str(latest_ev.get("event") or "")
            ev_outcome = str(latest_ev.get("outcome") or "")
            if ev_name == "omega_stage_started" and ev_outcome == "running":
                status = "running"
            elif "fail" in ev_name or "error" in ev_name or ev_outcome == "failed":
                status = "failed"
            elif "skipped" in ev_name or "skipped" in ev_outcome:
                status = "skipped"
            elif "blocked" in ev_name:
                status = "blocked"
            elif "completed" in ev_name or "passed" in ev_name or "checked" in ev_name:
                status = "completed"
            else:
                status = "waiting"

        extra_ref = None
        tirion_telemetry: dict[str, Any] | None = None
        if ag_id == "developer":
            extra_ref = (
                "Historical Tirion evidence preserved: sess_456a6869b7c841a3 (contracts.py), "
                "sess_32d3832398b0bb1e (issue_prioritizer.py, partial)"
            )
            t_out = (latest_tirion_ev or {}).get("tirion_outcome") or {}
            if t_out:
                tirion_telemetry = {
                    "task_id": latest_tirion_ev.get("task_id"),
                    "timestamp": latest_tirion_ev.get("timestamp"),
                    "execution_mode": t_out.get("execution_mode")
                    or latest_tirion_ev.get("execution_mode")
                    or "offline_deterministic",
                    "status": t_out.get("status") or latest_tirion_ev.get("outcome"),
                    "invoked_live": bool(t_out.get("invoked_live")),
                    "message": (
                        t_out.get("message")
                        or (
                            "Live Tirion invocation skipped — offline execution mode."
                            if not t_out.get("invoked_live")
                            else "Live Tirion worker executed in isolated staging workspace."
                        )
                    ),
                    "worker_pid": latest_tirion_ev.get("worker_pid"),
                    "diff_available": bool(t_out.get("diff_available")),
                    "approval_required": bool(t_out.get("approval_required")),
                }
            elif overall_state != "not_started":
                tirion_telemetry = {
                    "status": "skipped_live_tirion",
                    "execution_mode": "offline_deterministic",
                    "invoked_live": False,
                    "message": "Live Tirion invocation skipped — offline execution mode.",
                }

        stage_duration = (latest_ev or {}).get("duration_seconds")
        if stage_duration is None and latest_ev and isinstance(latest_ev.get("details"), str) and latest_ev["details"].startswith("{"):
            try:
                parsed_det = json.loads(latest_ev["details"])
                if isinstance(parsed_det, dict) and parsed_det.get("elapsed_seconds") is not None:
                    stage_duration = parsed_det.get("elapsed_seconds")
            except json.JSONDecodeError:
                pass

        is_live_agent = bool(active_live and active_live.get("currentAgent") == ag_id)
        exec_mode = (
            active_live.get("executionMode")
            if is_live_agent
            else (
                (latest_ev or {}).get("execution_mode")
                or (
                    "offline_deterministic"
                    if overall_state in {"waiting", "degraded_deterministic", "completed"}
                    else overall_state
                )
            )
        )
        nodes.append(
            {
                **defn,
                "status": status,
                "execution_mode": exec_mode,
                "current_stage": (
                    active_live.get("currentStage")
                    if is_live_agent
                    else (latest_ev.get("stage") if latest_ev else None)
                ),
                "worker_pid": (
                    active_live.get("workerPid")
                    if is_live_agent
                    else (latest_ev.get("worker_pid") if latest_ev else None)
                ),
                "started_at": (latest_ev.get("started_at") if latest_ev else None),
                "completed_at": (latest_ev.get("completed_at") if latest_ev else None),
                "sanitized_task": (
                    active_live.get("taskId")
                    if is_live_agent
                    else (latest_ev.get("task_id") if latest_ev else None)
                ),
                "last_activity": (
                    active_live.get("updatedAt")
                    if is_live_agent
                    else (latest_ev.get("timestamp") if latest_ev else None)
                ),
                "stage_duration_seconds": stage_duration,
                "workflow_run_id": (
                    (active_live or {}).get("workflowRunId")
                    or (latest_ev or {}).get("workflow_run_id")
                    or latest_cp.get("workflow_run_id")
                    or latest_sess.get("omega_run_id")
                ),
                "checkpoint_sequence": (
                    (active_live or {}).get("checkpointSequence")
                    or (latest_ev or {}).get("checkpoint_sequence")
                    or (
                        latest_cp.get("checkpoint_sequence")
                        if latest_cp.get("checkpoint_sequence") is not None
                        else latest_sess.get("checkpoint_sequence")
                    )
                ),
                "recent_handoffs": ag_handoffs[-5:],
                "history": [
                    {
                        "timestamp": e.get("timestamp"),
                        "event": e.get("event"),
                        "task_id": e.get("task_id"),
                        "stage": e.get("stage"),
                        "outcome": e.get("outcome"),
                        "duration_seconds": e.get("duration_seconds"),
                        "severity": e.get("severity"),
                    }
                    for e in ag_events[-8:]
                ],
                "latest_outcome": (
                    {
                        "event": latest_ev.get("event"),
                        "timestamp": latest_ev.get("timestamp"),
                        "outcome": latest_ev.get("outcome"),
                        "details": (
                            latest_ev.get("details")
                            or (latest_ev.get("tirion_outcome") or {}).get("message")
                            or latest_ev.get("human_approval_status")
                        ),
                    }
                    if latest_ev
                    else None
                ),
                "tirion_telemetry": tirion_telemetry,
                "historical_reference": extra_ref,
                "proposals_count": len(proposals) if ag_id == "reviewer" else None,
            }
        )
    return nodes


def _build_tasks_view(
    sessions: dict[str, dict[str, Any]],
    proposals: list[dict[str, Any]],
    queue_items: list[dict[str, Any]],
    events: list[dict[str, Any]],
    *,
    backlog_tasks: list[dict[str, Any]] | None = None,
    live_omega_states: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for bt in backlog_tasks or []:
        tid = str(bt.get("task_id") or "")
        if not tid:
            continue
        state = str(bt.get("state") or "queued")
        by_id[tid] = {
            "task_id": tid,
            "source": f"discovery_backlog ({bt.get('category', 'engineering')})",
            "priority": str(bt.get("priority") or "medium"),
            "priority_score": bt.get("priority_score"),
            "priority_reasons": list(bt.get("priority_reasons") or []),
            "risk_classification": (
                f"{bt.get('risk_classification', 'low')} ({bt.get('category', 'engineering')})"
            ),
            "assigned_agent": "developer",
            "approved_scope": list(bt.get("allowed_files") or []),
            "current_stage": state,
            "verification_status": state,
            "human_approval_status": (
                "awaiting_human_approval"
                if bt.get("human_approval_required") and state == "awaiting_approval"
                else ("required" if bt.get("human_approval_required") else "not_required")
            ),
            "blocking_reason": (
                "Stale baseline detected"
                if bt.get("stale")
                else ("High risk requires operator authorization" if state == "blocked" else None)
            ),
            "workflow_run_id": None,
            "checkpoint_sequence": None,
            "updated_at": bt.get("last_seen_at") or bt.get("created_at"),
            "issue_info": fence_untrusted_text(
                "discovered_objective", str(bt.get("objective") or "")
            ),
            "handoff_history": [],
            "changed_files": [],
            "verification_outcomes": {},
            "rollback_info": None,
            "proposal_summary": None,
        }

    for q in queue_items:
        tid = str(q.get("id") or "")
        if not tid:
            continue
        by_id[tid] = {
            "task_id": tid,
            "source": "queue.json",
            "priority": str(q.get("priority") or ("medium" if q.get("approved") else "low")),
            "risk_classification": (
                "low (approved_doc_queue)" if q.get("approved") else "unapproved"
            ),
            "assigned_agent": "developer",
            "approved_scope": [q.get("path")] if q.get("path") else [],
            "current_stage": "queued",
            "verification_status": "verification_pending",
            "human_approval_status": "approved_in_queue" if q.get("approved") else "required",
            "blocking_reason": None,
            "workflow_run_id": None,
            "checkpoint_sequence": None,
            "updated_at": None,
            "issue_info": fence_untrusted_text(
                "queue_description", str(q.get("description") or "")
            ),
            "handoff_history": [],
            "changed_files": [],
            "verification_outcomes": {},
            "rollback_info": None,
            "proposal_summary": None,
        }

    proposals_by_id = {str(p.get("task_id") or ""): p for p in proposals if p.get("task_id")}
    pipeline_events = {
        str(ev.get("task_id") or ""): ev
        for ev in events
        if ev.get("event") == "quality_pipeline_completed" and ev.get("task_id")
    }

    for tid, sess in sessions.items():
        row = by_id.setdefault(
            tid,
            {
                "task_id": tid,
                "source": "workflow_state",
                "priority": "medium",
                "risk_classification": "unclassified",
                "assigned_agent": "orchestrator",
                "approved_scope": [],
                "current_stage": None,
                "verification_status": "verification_pending",
                "human_approval_status": "pending",
                "blocking_reason": None,
                "workflow_run_id": None,
                "checkpoint_sequence": None,
                "updated_at": None,
                "issue_info": None,
                "handoff_history": [],
                "changed_files": [],
                "verification_outcomes": {},
                "rollback_info": None,
                "proposal_summary": None,
            },
        )
        row["current_stage"] = sess.get("current_stage") or (
            sess.get("completed_stages", [])[-1] if sess.get("completed_stages") else "pending"
        )
        row["updated_at"] = sess.get("updated_at")
        row["workflow_run_id"] = sess.get("omega_run_id")
        row["checkpoint_sequence"] = sess.get("checkpoint_sequence")
        row["handoff_history"] = list(sess.get("handoff_history") or [])
        row["verification_outcomes"] = dict(sess.get("stage_outcomes") or {})
        st = sess.get("status")
        row["verification_status"] = st
        if st == "awaiting_approval":
            row["human_approval_status"] = "awaiting_human_approval"
            row["blocking_reason"] = "Waiting for explicit human review/approval."
        elif st == "completed":
            row["human_approval_status"] = "completed"
        elif st in {"failed", "blocked"}:
            row["blocking_reason"] = f"Workflow state is {st}."

    for tid, prop in proposals_by_id.items():
        row = by_id.setdefault(
            tid,
            {
                "task_id": tid,
                "source": "change_proposal",
                "priority": "medium",
                "risk_classification": "unclassified",
                "assigned_agent": "developer",
                "approved_scope": [],
                "current_stage": "human_review_readiness",
                "verification_status": "verification_pending",
                "human_approval_status": "awaiting_human_approval",
                "blocking_reason": None,
                "workflow_run_id": None,
                "checkpoint_sequence": None,
                "updated_at": prop.get("generated_at"),
                "issue_info": None,
                "handoff_history": [],
                "changed_files": [],
                "verification_outcomes": {},
                "rollback_info": None,
                "proposal_summary": None,
            },
        )
        risk = prop.get("risk")
        if isinstance(risk, dict) and (risk.get("risk_level") or risk.get("category")):
            row["priority"] = str(risk.get("risk_level") or row.get("priority") or "medium")
            row["risk_classification"] = (
                f"{risk.get('risk_level', 'unknown')} ({risk.get('category', 'n/a')})"
            )
        row["changed_files"] = list(prop.get("changed_files") or [])
        row["approved_scope"] = row["approved_scope"] or row["changed_files"]
        row["repo_id"] = prop.get("repo_id") or row.get("repo_id")
        row["finding_id"] = prop.get("finding_id") or (prop.get("finding_references") or [None])[0]
        row["tirion_session_id"] = prop.get("tirion_session_id")
        row["remediation_source"] = prop.get("remediation_source") or prop.get("generation_mode")
        row["source_revision"] = prop.get("source_revision") or prop.get("baseline_commit")
        row["workflow_run_id"] = prop.get("workflow_run_id") or row.get("workflow_run_id")
        p_status = str(prop.get("status") or row["verification_status"])
        row["verification_status"] = p_status
        if p_status == "completed_investigation" and not row["changed_files"]:
            row["human_approval_status"] = "not_required (investigation)"
            row["blocking_reason"] = None
        else:
            row["human_approval_status"] = (
                "awaiting_human_approval" if prop.get("human_approval_required") else "not_required"
            )
        row["updated_at"] = prop.get("updated_at") or prop.get("generated_at") or row["updated_at"]
        row["proposal_summary"] = {
            "proposal_id": prop.get("proposal_id"),
            "repo_id": prop.get("repo_id"),
            "finding_id": row.get("finding_id"),
            "tirion_session_id": prop.get("tirion_session_id"),
            "remediation_source": row.get("remediation_source"),
            "source_revision": row.get("source_revision"),
            "workflow_run_id": prop.get("workflow_run_id"),
            "title": prop.get("title") or prop.get("objective"),
            "proposal_file": prop.get("proposal_file"),
            "generation_mode": prop.get("generation_mode") or "tirion_isolated",
            "diff_summary": prop.get("diff_summary"),
            "diff_preview": prop.get("diff_preview"),
            "validation_results": prop.get("validation_results"),
            "security_review": prop.get("security_review"),
            "before_after_metrics": (prop.get("verification_results") or {}).get(
                "before_after_metrics"
            ),
            "stale": bool(prop.get("stale", False)),
            "sonar_gate": prop.get("sonar_gate"),
            "auto_merge": False,
        }

    for tid, pev in pipeline_events.items():
        if tid in by_id:
            row = by_id[tid]
            row["source"] = pev.get("task_source") or row["source"]
            row["rollback_info"] = pev.get("rollback_outcome")
            if pev.get("selected_issue"):
                row["issue_info"] = pev.get("selected_issue")

    for ev in events:
        tid = str(ev.get("task_id") or "")
        if tid not in by_id:
            continue
        row = by_id[tid]
        if ev.get("tirion_outcome"):
            row["tirion_outcome"] = ev.get("tirion_outcome")
        if ev.get("worker_pid"):
            row["worker_pid"] = ev.get("worker_pid")
        if ev.get("execution_mode"):
            row["execution_mode"] = ev.get("execution_mode")
        if ev.get("workflow_run_id"):
            row["workflow_run_id"] = ev.get("workflow_run_id")

    for tid, live_state in (live_omega_states or {}).items():
        if tid not in by_id:
            continue
        row = by_id[tid]
        row["workflow_run_id"] = live_state.get("workflowRunId") or row.get("workflow_run_id")
        row["worker_pid"] = live_state.get("workerPid") or row.get("worker_pid")
        if live_state.get("status") == "running":
            row["verification_status"] = "running"
            row["current_stage"] = live_state.get("currentStage") or row.get("current_stage")
            row["assigned_agent"] = live_state.get("currentAgent") or row.get("assigned_agent")

    return sorted(by_id.values(), key=lambda r: str(r.get("task_id") or ""))


def _build_security_and_quality_view(
    ws: Path,
    proposals: list[dict[str, Any]],
    events: list[dict[str, Any]],
    sonar_gate: dict[str, Any],
    tx_status: dict[str, Any],
    *,
    telemetry: dict[str, Any] | None = None,
    health_ev: dict[str, Any] | None = None,
    runtime_evidence_exists: bool = True,
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    latest_pipeline = next(
        (ev for ev in reversed(events) if ev.get("event") == "quality_pipeline_completed"),
        None,
    )
    verif = (latest_pipeline or {}).get("verification") or {}
    tel = telemetry or {}
    tel_latest = tel.get("latest") or {}

    unit_tests = verif.get("unit_tests")
    if not unit_tests:
        t_tel = tel_latest.get("tests") or {}
        if t_tel.get("available") or t_tel.get("status"):
            unit_tests = {**t_tel, "captured_at": tel_latest.get("captured_at")}
        elif health_ev and isinstance(health_ev.get("tests"), dict):
            unit_tests = {**health_ev["tests"], "captured_at": health_ev.get("timestamp")}
        else:
            unit_tests = {"status": "unavailable"}

    lint_checks = verif.get("lint_checks")
    if not lint_checks:
        r_tel = tel_latest.get("ruff") or {}
        if r_tel.get("status"):
            lint_checks = {**r_tel, "captured_at": tel_latest.get("captured_at")}
        elif health_ev and isinstance(health_ev.get("ruff"), dict):
            lint_checks = {**health_ev["ruff"], "captured_at": health_ev.get("timestamp")}
        else:
            lint_checks = {"status": "unavailable"}

    cov_tel = tel_latest.get("coverage") or {}
    if not cov_tel.get("available") and runtime_evidence_exists:
        disk_cov = read_coverage_summary(ws)
        if disk_cov.get("available"):
            cov_tel = {**disk_cov, "source": "coverage.xml", "is_historical": True}
    if cov_tel.get("available"):
        coverage_block = {
            "status": "passed",
            "available": True,
            "percent": cov_tel.get("line_coverage"),
            "lines_covered": cov_tel.get("lines_covered"),
            "lines_valid": cov_tel.get("lines_valid"),
            "is_historical": bool(cov_tel.get("is_historical", False)),
            "captured_at": tel_latest.get("captured_at"),
            "note": cov_tel.get("source") or "Persisted telemetry from coverage.xml",
        }
        coverage_gaps = list(cov_tel.get("files") or [])
    else:
        coverage_block = {
            "status": "unavailable",
            "available": False,
            "percent": None,
            "note": "No coverage.xml report recorded.",
        }
        coverage_gaps = []

    fs_tel = tel_latest.get("filesystem_checks") or {}
    if fs_tel:
        fs_block = {
            "status": "passed" if all(fs_tel.values()) else "failed",
            "checks": fs_tel,
            "captured_at": tel_latest.get("captured_at"),
        }
    elif health_ev and health_ev.get("filesystem_ok") is not None:
        fs_block = {
            "status": "passed" if health_ev["filesystem_ok"] else "failed",
            "captured_at": health_ev.get("timestamp"),
        }
    else:
        fs_block = {"status": "verification_pending"}

    reviewer_stage = verif.get("security_review")
    if not reviewer_stage:
        passed_props = [
            p
            for p in proposals
            if isinstance(p.get("security_review"), dict)
            and p["security_review"].get("status") == "review_passed"
        ]
        reviewer_stage = (
            {"status": "review_passed", "source": "proposal_security_review", "count": len(passed_props)}
            if passed_props
            else {"status": "unavailable"}
        )
    gate_from_ev = (latest_pipeline or {}).get("sonar_gate") or sonar_gate
    sonar_local = tel.get("sonar_local") or {
        "source_mode": "local",
        "status": gate_from_ev.get("status", "unavailable"),
        "available": gate_from_ev.get("status") not in (None, "unavailable"),
        "quality_gate": gate_from_ev,
        "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
        "measures": {},
        "new_measures": {},
        "recovery_hint": (
            "Start local nightops-sonarqube container and run a scan to inspect local metrics."
        ),
    }
    sonar_cloud = tel.get("sonar_cloud") or {
        "source_mode": "cloud",
        "configured": False,
        "status": "not_configured",
        "available": False,
        "connection_status": "not_connected",
        "project_url": "https://sonarqube.us/project/overview?id=dasariravi145_nightops-ai",
        "quality_gate": {"status": "not_configured", "source_mode": "cloud", "conditions": []},
        "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
        "measures": {},
        "new_measures": {},
        "note": (
            "Local Cloud polling not configured in this offline environment. "
            "Official SonarQube Cloud results may still exist at the linked project overview."
        ),
    }

    rejected_count = sum(
        1
        for ev in events
        if ev.get("human_approval_status") in {"rejected", "rolled_back"}
        or "rejected" in str(ev.get("event") or "").lower()
    )
    rollbacks = [
        ev.get("rollback_outcome")
        for ev in events
        if isinstance(ev.get("rollback_outcome"), str)
        and ev["rollback_outcome"] not in {"none", "not_applied_staged_only"}
    ]

    devops_sources = {
        "dockerfile_analysis",
        "compose_analysis",
        "cicd_analysis",
        "secret_scan",
        "git_health",
        "configuration_check",
    }
    devops_list = [f for f in (findings or []) if f.get("source_type") in devops_sources]

    return {
        "sonar_quality_gate": gate_from_ev,
        "sonar_local": sonar_local,
        "sonar_cloud": sonar_cloud,
        "local_vs_cloud_note": (
            "Local SonarQube Server gates are distinct from official SonarQube Cloud main-branch "
            "gates; unavailable services never report as passed."
        ),
        "mqr_vs_legacy_note": (
            "SonarQube MQR classifies impacts by Software Quality (SECURITY, RELIABILITY, "
            "MAINTAINABILITY) and impact severity, separate from legacy BUG/VULNERABILITY/CODE_SMELL."
        ),
        "tests": unit_tests,
        "lint": lint_checks,
        "coverage": coverage_block,
        "coverage_gaps": coverage_gaps,
        "custom_security_checks": {
            "status": (
                "findings_detected"
                if any(f.get("classification") == "confirmed_finding" for f in devops_list)
                else ("passed" if fs_block.get("status") == "passed" else "executed")
            ),
            "devops_and_security_count": len(devops_list),
            "confirmed_count": sum(
                1 for f in devops_list if f.get("classification") == "confirmed_finding"
            ),
            "items": devops_list[:20],
        },
        "reviewer_findings": {
            "status": reviewer_stage.get("status", "unavailable"),
            "disclaimer": (
                "Zero Reviewer static pattern findings do not imply the codebase is "
                "vulnerability-free."
            ),
        },
        "filesystem_checks": fs_block,
        "rejected_unauthorized_changes": rejected_count,
        "protected_path_violations": sum(
            1 for ev in events if "forbidden" in str(ev.get("details") or "").lower()
        ),
        "rollback_outcomes": rollbacks[-10:],
        "pending_security_review": sum(
            1 for p in proposals if p.get("status") == "awaiting_human_approval"
        ),
        "tx_journal_unresolved": tx_status["tx_journal_present"],
    }


def _build_recovery_lifecycle_steps(current_run: dict[str, Any] | None) -> list[dict[str, Any]]:
    labels = (
        ("ready", "Ready"),
        ("running", "Running"),
        ("checkpoint_saved", "Checkpoint Saved"),
        ("interrupted", "Interrupted"),
        ("restarting", "Restarting"),
        ("resuming", "Resuming"),
        ("verified", "Verified"),
    )
    if not isinstance(current_run, dict):
        return [
            {
                "key": key,
                "label": label,
                "status": "ready" if key == "ready" else "pending",
            }
            for key, label in labels
        ]
    state = str(current_run.get("lifecycle_state") or "ready")
    order = [k for k, _ in labels]
    if state == "failed":
        cur_idx = 3 if current_run.get("interrupted_at") else 1
        return [
            {
                "key": key,
                "label": label,
                "status": "completed" if idx < cur_idx else ("failed" if idx == cur_idx else "pending"),
            }
            for idx, (key, label) in enumerate(labels)
        ]
    cur_idx = order.index(state) if state in order else 0
    return [
        {
            "key": key,
            "label": label,
            "status": (
                "completed"
                if (idx < cur_idx or (state == "verified" and key == "verified"))
                else ("current" if idx == cur_idx else "pending")
            ),
        }
        for idx, (key, label) in enumerate(labels)
    ]


def _build_recovery_step_timestamps(current_run: dict[str, Any] | None) -> dict[str, str]:
    if not isinstance(current_run, dict):
        return {}
    mapping = {
        "ready": current_run.get("worker_startup_at"),
        "running": current_run.get("worker_startup_at"),
        "checkpoint_saved": current_run.get("checkpoint_saved_at"),
        "interrupted": current_run.get("interrupted_at"),
        "restarting": current_run.get("restarted_at"),
        "resuming": current_run.get("resumed_at"),
        "verified": current_run.get("recovery_completed_at"),
    }
    return {k: str(v) for k, v in mapping.items() if isinstance(v, str) and v}


def _build_recovery_center_view(
    sessions: dict[str, dict[str, Any]],
    checkpoints: dict[str, Any],
    tx_status: dict[str, Any],
    recovery_events: list[dict[str, Any]],
    *,
    historical_sessions: list[dict[str, Any]] | None = None,
    recovery_telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    completed_stages: list[str] = []
    interrupted_stage: str | None = None
    resume_boundary: dict[str, Any] = {}
    for sess in sessions.values():
        completed_stages.extend(sess.get("completed_stages") or [])
        if sess.get("failed_stages"):
            interrupted_stage = sess["failed_stages"][-1].get("stage")
        elif sess.get("status") in {"failed", "blocked", "running"} and sess.get("current_stage"):
            interrupted_stage = sess.get("current_stage")
        if sess.get("resume_boundary"):
            resume_boundary = sess["resume_boundary"]

    dup_prevented = sum(
        1 for ev in recovery_events if ev.get("event") == "duplicate_execution_prevented"
    )
    operator_review = [
        ev for ev in recovery_events if ev.get("event") == "operator_review_required"
    ]
    conflicts = [
        ev
        for ev in recovery_events
        if ev.get("event") == "recovery_failed" or "conflict" in str(ev).lower()
    ]
    observed_interruptions = [
        s
        for s in (historical_sessions or [])
        if s.get("interrupted")
    ]

    rt = recovery_telemetry or {}
    rt_runs = list(rt.get("runs") or [])
    current_recovery = rt.get("latest")
    verified_run = next(
        (r for r in reversed(rt_runs) if is_verified_native_omega_recovery(r)),
        current_recovery if is_verified_native_omega_recovery(current_recovery) else None,
    )
    if rt.get("corrupt"):
        omega_tier = "corrupt_recovery_telemetry"
    elif verified_run is not None:
        omega_tier = "verified_offline_omega_sdk"
    elif isinstance(current_recovery, dict):
        st_name = str(current_recovery.get("lifecycle_state") or "")
        omega_tier = (
            "failed_verification"
            if st_name == "failed"
            else ("in_progress" if st_name in RECOVERY_LIFECYCLE_STATES else "pending_ubuntu_integration")
        )
    else:
        omega_tier = "pending_ubuntu_integration"

    historical_resumes = [
        ev for ev in recovery_events if ev.get("event") == "workflow_resumed"
    ]
    active_states = {"ready", "running", "checkpoint_saved", "interrupted", "restarting", "resuming"}
    is_active_demo = bool(
        isinstance(current_recovery, dict)
        and str(current_recovery.get("lifecycle_state") or "") in active_states
    )
    active_recovery_demo = current_recovery if is_active_demo else None
    historical_verified = verified_run

    return {
        "latest_checkpoint": checkpoints["latest"],
        "checkpoint_history": checkpoints["history"],
        "completed_stages": completed_stages,
        "interrupted_stage": (
            (current_recovery or {}).get("interrupted_stage") or interrupted_stage
        ),
        "resume_boundary": resume_boundary,
        "transaction_status": tx_status,
        "duplicate_execution_prevented_count": dup_prevented,
        "operator_review_requirements": operator_review[-10:],
        "recovery_conflicts": conflicts[-10:],
        "observed_interruptions": observed_interruptions[-10:],
        "preserved_interruption_backup": (
            "/home/ravi/nightops-backups/unexpected-restart-20261220T094956Z"
            if observed_interruptions
            else None
        ),
        "recovery_timeline": recovery_events[-50:],
        "lifecycle_steps": _build_recovery_lifecycle_steps(current_recovery),
        "lifecycle_step_timestamps": _build_recovery_step_timestamps(current_recovery),
        "is_active_demo": is_active_demo,
        "active_recovery_demonstration": active_recovery_demo,
        "current_recovery_demonstration": current_recovery,
        "historical_verified_recovery": historical_verified,
        "verified_recovery_record": verified_run,
        "recovery_runs": rt_runs[-10:],
        "historical_recovery_evidence": historical_resumes[-10:],
        "historical_scheduler_resume_count": len(historical_resumes),
        "telemetry_corrupt": bool(rt.get("corrupt")),
        "telemetry_error": rt.get("error"),
        "verification_tiers": {
            "python_subprocess_recovery": "verified_isolated_subprocess_recovery",
            "mocked_unit_recovery_tests": "verified_unit_recovery_suite",
            "live_omega_native_recovery": omega_tier,
        },
        "safety_note": (
            "Browser controls are read-only. Verified native Omega recovery requires complete "
            "isolated start, interruption, PID termination confirmation, resume, checkpoint progression, "
            "and duplicate-stage prevention evidence (0 historical scheduler resumes does not erase "
            "separately verified isolated native Omega recovery evidence)."
        ),
    }


def _parse_iso_ts(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _resolve_selected_session_data(
    selector: str,
    *,
    sessions_catalog: list[dict[str, Any]],
    sessions_ledger: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Match a historical or active session strictly from recorded ledger and event logs."""
    cat_match = next(
        (
            item
            for item in sessions_catalog
            if isinstance(item, dict)
            and (item.get("session_key") == selector or item.get("session_id") == selector)
        ),
        None,
    )
    candidate_sid = (cat_match or {}).get("session_id") or selector
    ledger_sessions = [
        item
        for item in (sessions_ledger.get("sessions") or [])
        if isinstance(item, dict)
    ]
    ledger_match = next(
        (item for item in ledger_sessions if item.get("session_id") == candidate_sid),
        None,
    )
    if cat_match is None and ledger_match is None:
        raise KeyError(f"Unknown session selector: {selector}")

    resolved_sid = str(
        (ledger_match or {}).get("session_id")
        or (cat_match or {}).get("session_id")
        or (cat_match or {}).get("session_key")
    )
    started_at = (ledger_match or cat_match or {}).get("started_at")
    stopped_at = (ledger_match or {}).get("stopped_at") or (cat_match or {}).get("ended_at")
    start_dt = _parse_iso_ts(started_at)
    stop_dt = _parse_iso_ts(stopped_at)

    elapsed_val = (ledger_match or {}).get("measured_active_seconds")
    if elapsed_val is None and start_dt is not None and stop_dt is not None:
        elapsed_val = max(0, int((stop_dt - start_dt).total_seconds()))

    configured_window = (ledger_match or {}).get("configured_duration_seconds")
    if configured_window is None:
        configured_window = (cat_match or {}).get("configured_duration_seconds")

    if ledger_match is not None:
        raw_state = str(ledger_match.get("process_state") or "completed")
        is_six_hr = bool(ledger_match.get("qualifies_six_hour_window"))
        completion_reason = str(ledger_match.get("completion_reason") or "recorded")
        mode = str(ledger_match.get("mode") or (cat_match or {}).get("mode") or "offline")
    else:
        cat_status = str((cat_match or {}).get("status") or "")
        raw_state = (
            "interrupted"
            if (cat_match or {}).get("interrupted")
            else ("cancelled" if cat_status == "stopped_by_operator" else "completed")
        )
        is_six_hr = bool(
            elapsed_val is not None
            and elapsed_val >= CONFIGURED_WINDOW_SECONDS
            and raw_state == "completed"
        )
        completion_reason = cat_status or "recorded"
        mode = str((cat_match or {}).get("mode") or "unavailable")

    session_events: list[dict[str, Any]] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        ev_sid = ev.get("session_id")
        if ev_sid and ev_sid == resolved_sid:
            session_events.append(ev)
            continue
        ev_dt = _parse_iso_ts(ev.get("timestamp"))
        if (
            start_dt is not None
            and stop_dt is not None
            and ev_dt is not None
            and start_dt <= ev_dt <= stop_dt
        ):
            session_events.append(ev)

    return {
        "session_id": resolved_sid,
        "session_key": (cat_match or {}).get("session_key"),
        "started_at": started_at,
        "stopped_at": stopped_at,
        "elapsed_seconds": elapsed_val,
        "configured_window_seconds": configured_window,
        "overall_state": raw_state,
        "full_six_hour_completed": is_six_hr,
        "completion_reason": completion_reason,
        "operating_mode": mode,
        "ledger_match": ledger_match,
        "session_events": session_events,
    }


def _select_session_quality_metrics(
    telemetry: dict[str, Any],
    *,
    session_id: str,
    fallback_is_historical: bool = True,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return session-specific historical test, coverage, and local gate metrics or unavailable."""
    observations = [
        obs
        for obs in (telemetry.get("observations") or [])
        if isinstance(obs, dict) and obs.get("session_id") == session_id
    ]
    if not observations:
        return (
            {
                "available": False,
                "status": "unavailable",
                "is_historical": fallback_is_historical,
                "passed": None,
                "failed": None,
                "skipped": None,
                "total": None,
            },
            {
                "available": False,
                "status": "unavailable",
                "percent": None,
                "is_historical": fallback_is_historical,
            },
            {
                "source_mode": "local",
                "status": "unavailable",
                "passed": False,
                "raw_status": None,
                "is_historical": fallback_is_historical,
                "conditions": [],
            },
        )

    latest_obs = observations[-1]
    t_status = str(latest_obs.get("tests_status") or "unavailable")
    tests_hist = {
        "available": t_status in {"passed", "failed"},
        "status": t_status,
        "passed": latest_obs.get("tests_passed"),
        "failed": latest_obs.get("tests_failed"),
        "skipped": latest_obs.get("tests_skipped"),
        "total": latest_obs.get("tests_total"),
        "captured_at": latest_obs.get("timestamp"),
        "is_historical": True,
    }
    cov_pct = latest_obs.get("coverage_percent")
    cov_hist = {
        "available": cov_pct is not None,
        "status": "passed" if cov_pct is not None else "unavailable",
        "percent": cov_pct,
        "captured_at": latest_obs.get("timestamp"),
        "is_historical": True,
        "note": f"Historical observation from {session_id}",
    }
    gate_st = str(latest_obs.get("sonar_local_gate") or "unavailable")
    gate_hist = {
        "source_mode": "local",
        "status": gate_st,
        "passed": gate_st == "passed",
        "raw_status": "OK" if gate_st == "passed" else gate_st.upper(),
        "captured_at": latest_obs.get("timestamp"),
        "is_historical": True,
        "conditions": [],
    }
    return tests_hist, cov_hist, gate_hist


def build_morning_report_document(
    workspace: Path,
    *,
    snapshot_parts: dict[str, Any] | None = None,
    preview_demo: bool = False,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Deterministically generate structured Morning Report without AI requests."""
    selected_selector = validate_session_selector(session_id)
    if preview_demo and snapshot_parts is None:
        return build_demo_preview_fixture()["morning_report"]

    if snapshot_parts is None:
        snap = build_command_center_snapshot(
            workspace,
            preview_demo=preview_demo,
            session_id=selected_selector,
        )
        return snap["morning_report"]

    session = snapshot_parts["session"]
    tasks = snapshot_parts["tasks"]
    sec = snapshot_parts["security_and_quality"]
    rec = snapshot_parts["recovery_center"]
    budget_snap = snapshot_parts["ai_budget"]
    events = snapshot_parts["events"]
    summary = snapshot_parts["summary"]
    proposals = snapshot_parts.get("proposals", [])
    telemetry = snapshot_parts.get("telemetry") or {}
    sessions_catalog = snapshot_parts.get("sessions_catalog") or []
    sessions_ledger = snapshot_parts.get("sessions_ledger") or {}

    current_tests = sec["tests"]
    current_cov = sec.get("coverage", {"status": "unavailable"})
    current_gate = sec["sonar_quality_gate"]
    current_cloud = sec.get("sonar_cloud", {"status": "not_configured"})

    if selected_selector is not None:
        sel = _resolve_selected_session_data(
            selected_selector,
            sessions_catalog=sessions_catalog,
            sessions_ledger=sessions_ledger,
            events=events,
        )
        resolved_sid = sel["session_id"]
        ledger_match = sel["ledger_match"]
        sel_events = sel["session_events"]

        recorded_task_ids = [
            str(k).split(":", 1)[0]
            for k in ((ledger_match or {}).get("recorded_task_keys") or [])
            if str(k).strip()
        ]
        event_task_ids = [
            str(ev.get("task_id"))
            for ev in sel_events
            if isinstance(ev, dict) and ev.get("task_id") and str(ev.get("task_id")) != "SYSTEM"
        ]
        unique_session_tasks = list(dict.fromkeys([*recorded_task_ids, *event_task_ids]))

        sel_proposals = [
            p
            for p in proposals
            if isinstance(p, dict)
            and (
                p.get("session_id") == resolved_sid
                or (sel["started_at"] and sel["stopped_at"] and sel["started_at"] <= str(p.get("created_at") or "") <= sel["stopped_at"])
            )
        ]

        if ledger_match is not None:
            counters = {
                "tasks_attempted": int(ledger_match.get("tasks_attempted") or 0),
                "tasks_completed": int(ledger_match.get("tasks_completed") or 0),
                "investigations_completed": int(ledger_match.get("investigations_completed") or 0),
                "proposals_created": int(ledger_match.get("proposals_created") or 0),
                "verification_failures": int(ledger_match.get("verification_failures") or 0),
                "pending_approvals": int(ledger_match.get("pending_approvals") or 0),
                "applied_changes": int(ledger_match.get("applied_changes") or 0),
            }
            work_completed = unique_session_tasks[: counters["tasks_completed"]] or unique_session_tasks
            investigations_completed = unique_session_tasks[: counters["investigations_completed"]]
        else:
            work_completed = unique_session_tasks
            investigations_completed = [
                p.get("task_id") for p in sel_proposals if p.get("status") == "completed_investigation"
            ]
            counters = {
                "tasks_attempted": len(unique_session_tasks),
                "tasks_completed": len(work_completed),
                "investigations_completed": len(investigations_completed),
                "proposals_created": sum(1 for p in sel_proposals if p.get("changed_files")),
                "verification_failures": sum(1 for p in sel_proposals if p.get("status") == "verification_failed"),
                "pending_approvals": sum(1 for p in sel_proposals if p.get("status") == "awaiting_approval"),
                "applied_changes": sum(1 for p in sel_proposals if p.get("status") == "applied"),
            }

        tests_block, cov_block, gate_block = _select_session_quality_metrics(
            telemetry,
            session_id=resolved_sid,
            fallback_is_historical=True,
        )
        applied_ids = [
            p.get("proposal_id") for p in sel_proposals if p.get("status") == "applied"
        ]
        rejected_ids = [
            p.get("proposal_id") for p in sel_proposals if p.get("status") == "rejected"
        ]
        pending_ids = [
            p.get("task_id") for p in sel_proposals if p.get("status") == "awaiting_approval"
        ]
        failed_ids = [
            str(ev.get("task_id"))
            for ev in sel_events
            if ev.get("outcome") in {"failed", "verification_failed"} and ev.get("task_id")
        ]
        changes_proposed = [
            {
                "proposal_id": p.get("proposal_id"),
                "task_id": p.get("task_id"),
                "status": p.get("status"),
                "generation_mode": p.get("generation_mode"),
                "changed_files": list(p.get("changed_files") or []),
            }
            for p in sel_proposals
            if p.get("changed_files")
        ]
        sel_recovery_events = [
            ev
            for ev in sel_events
            if "recovery" in str(ev.get("event") or "").lower()
            or "rollback" in str(ev.get("event") or "").lower()
        ]
        return {
            **summary,
            "generated_at": datetime.now(UTC).isoformat(),
            "report_scope": "session",
            "selected_session_key": sel["session_key"],
            "is_demo_preview": bool(snapshot_parts.get("is_demo_preview")),
            "session_overview": {
                "session_id": resolved_sid,
                "workflow_id": session.get("workflow_id"),
                "workflow_version": session.get("workflow_version"),
                "overall_state": sel["overall_state"],
                "is_historical": resolved_sid != session.get("session_id"),
                "full_six_hour_completed": sel["full_six_hour_completed"],
            },
            "execution_duration": {
                "started_at": sel["started_at"],
                "updated_at": sel["stopped_at"],
                "elapsed_seconds": sel["elapsed_seconds"],
                "configured_window_seconds": sel["configured_window_seconds"],
            },
            "selected_session_counters": counters,
            "work_completed": work_completed,
            "work_skipped": [],
            "work_attempted_unsuccessful": failed_ids,
            "issues_discovered": [],
            "changes_proposed": changes_proposed,
            "investigations_completed": investigations_completed,
            "applied_changes": applied_ids,
            "rejected_proposals": rejected_ids,
            "repository_workspace": (snapshot_parts.get("engineering_intelligence") or {}).get("repository_workspace"),
            "findings_discovered_count": len(unique_session_tasks),
            "metric_provenance": snapshot_parts.get("telemetry_provenance"),
            "completion_reason": sel["completion_reason"],
            "operating_mode": sel["operating_mode"],
            "tests_executed": tests_block,
            "coverage_summary": cov_block,
            "quality_gate_results": gate_block,
            "current_quality_metrics": {
                "tests": current_tests,
                "coverage": current_cov,
                "quality_gate": current_gate,
                "sonar_cloud": current_cloud,
                "is_historical": False,
            },
            "sonar_cloud_status": {
                "status": "unavailable",
                "is_historical": True,
                "project_url": (current_cloud or {}).get("project_url"),
                "note": "Historical session predated live Cloud telemetry capture.",
            },
            "security_findings": sec["reviewer_findings"],
            "devops_findings": (sec.get("custom_security_checks") or {}).get("items", []),
            "failed_validations": failed_ids,
            "remaining_risks": [
                "Historical session view separates session-captured quality observations from current workspace telemetry."
            ],
            "recovery_events": sel_recovery_events[-20:],
            "remaining_backlog": {
                "coverage_gaps": [],
                "workload_findings": [],
            },
            "evidence_references": {
                "latest_checkpoint": (rec.get("latest_checkpoint") or {}).get("file"),
                "preserved_interruption_backup": rec.get("preserved_interruption_backup"),
                "audit_events_count": len(sel_events),
            },
            "ai_usage": {
                "operating_mode": sel["operating_mode"],
                "providers": budget_snap.get("providers"),
                "unsettled_reservations": budget_snap.get("unsettled_reservations", 0),
                "billing_disclaimer": budget_snap.get("billing_disclaimer"),
            },
            "degraded_periods": [
                ev for ev in sel_events if "degraded" in str(ev).lower()
            ][-10:],
            "pending_approvals": pending_ids,
            "recommended_next_actions": (
                ["Inspect staged local change proposals and approve or reject manually."]
                if pending_ids
                else ["Review verified session outcomes alongside current workspace SonarQube gate."]
            ),
            "known_limitations": [
                "Historical session metrics reflect telemetry recorded during that session window; missing telemetry fields remain explicitly unavailable.",
                "Current workspace quality metrics reflect the latest local verification baseline separately from historical runs.",
                "Local SonarQube server checks do not substitute for official SonarQube Cloud main-branch quality gates.",
            ],
        }

    degraded_events = [
        ev
        for ev in events
        if "degraded" in str(ev).lower()
        or budget_snap.get("operating_mode") == "degraded_deterministic"
    ]
    next_actions: list[str] = []
    if summary.get("awaiting_human_approval_task_ids"):
        next_actions.append("Inspect staged local change proposals and approve or reject manually.")
    if rec["transaction_status"]["tx_journal_present"]:
        next_actions.append(
            "Run RecoveryManager or python run_queue.py to reconcile unresolved journal."
        )
    if sec["sonar_quality_gate"].get("status") != "passed":
        next_actions.append("Verify local/cloud SonarQube service and inspect gate conditions.")
    if not next_actions:
        next_actions.append(
            "Complete Ubuntu runtime integration (Prompt 5/6) with @future-agi/omega-* v1.7.0."
        )

    workload_findings = snapshot_parts.get("workload_findings") or []
    skipped_tasks = [
        t["task_id"] for t in tasks if t.get("verification_status") in {"skipped", "unapproved"}
    ]
    is_six_hr = bool(
        session.get("elapsed_seconds") is not None
        and session.get("elapsed_seconds") >= CONFIGURED_WINDOW_SECONDS
        and snapshot_parts["overall_state"] == "completed"
    )
    latest_investigations = [
        p.get("task_id")
        for p in proposals
        if p.get("status") == "completed_investigation"
    ]
    latest_applied = [
        p.get("proposal_id")
        for p in proposals
        if p.get("status") == "applied"
    ]
    latest_work_completed = [
        t["task_id"]
        for t in tasks
        if t.get("verification_status") in {"completed", "completed_investigation"}
    ]

    return {
        **summary,
        "generated_at": datetime.now(UTC).isoformat(),
        "report_scope": "all_recorded",
        "selected_session_key": "all",
        "is_demo_preview": bool(snapshot_parts.get("is_demo_preview")),
        "session_overview": {
            "session_id": session.get("session_id") or "unavailable",
            "workflow_id": session.get("workflow_id"),
            "workflow_version": session.get("workflow_version"),
            "overall_state": snapshot_parts["overall_state"],
            "is_historical": session.get("is_historical", False),
            "full_six_hour_completed": is_six_hr,
        },
        "execution_duration": {
            "started_at": session.get("started_at"),
            "updated_at": session.get("updated_at"),
            "elapsed_seconds": session.get("elapsed_seconds"),
            "configured_window_seconds": session.get("configured_window_seconds"),
        },
        "selected_session_counters": {
            "tasks_attempted": int(session.get("tasks_attempted") or len(tasks)),
            "tasks_completed": int(session.get("tasks_completed") or len(latest_work_completed)),
            "investigations_completed": int(
                session.get("investigations_completed") or len(latest_investigations)
            ),
            "proposals_created": int(
                session.get("proposals_created")
                or sum(1 for p in proposals if p.get("changed_files"))
            ),
            "verification_failures": int(session.get("verification_failures") or 0),
            "pending_approvals": int(
                session.get("pending_approvals")
                or len(summary.get("awaiting_human_approval_task_ids") or [])
            ),
            "applied_changes": int(session.get("applied_changes") or len(latest_applied)),
        },
        "work_completed": latest_work_completed,
        "work_skipped": skipped_tasks,
        "work_attempted_unsuccessful": [
            t["task_id"]
            for t in tasks
            if t.get("verification_status")
            in {"failed", "blocked", "verification_failed", "rolled_back"}
        ],
        "issues_discovered": [t["issue_info"] for t in tasks if t.get("issue_info")][:20],
        "changes_proposed": [
            {
                "proposal_id": p.get("proposal_id"),
                "task_id": p.get("task_id"),
                "status": p.get("status"),
                "generation_mode": p.get("generation_mode"),
                "changed_files": list(p.get("changed_files") or []),
            }
            for p in proposals
            if p.get("changed_files")
        ],
        "investigations_completed": latest_investigations,
        "applied_changes": latest_applied,
        "rejected_proposals": [
            p.get("proposal_id")
            for p in proposals
            if p.get("status") == "rejected"
        ],
        "repository_workspace": (snapshot_parts.get("engineering_intelligence") or {}).get("repository_workspace"),
        "findings_discovered_count": ((snapshot_parts.get("engineering_intelligence") or {}).get("outcomes_funnel") or {}).get("discovered", 0),
        "metric_provenance": snapshot_parts.get("telemetry_provenance"),
        "completion_reason": session.get("completion_reason") or "recorded",
        "operating_mode": budget_snap.get("operating_mode"),
        "tests_executed": current_tests,
        "coverage_summary": current_cov,
        "quality_gate_results": current_gate,
        "current_quality_metrics": {
            "tests": current_tests,
            "coverage": current_cov,
            "quality_gate": current_gate,
            "sonar_cloud": current_cloud,
            "is_historical": False,
        },
        "sonar_cloud_status": current_cloud,
        "security_findings": sec["reviewer_findings"],
        "devops_findings": (sec.get("custom_security_checks") or {}).get("items", []),
        "failed_validations": [
            t["task_id"]
            for t in tasks
            if t.get("verification_status") in {"failed", "verification_failed", "blocked"}
        ],
        "remaining_risks": [
            lim
            for lim in [
                f"{len(summary.get('awaiting_human_approval_task_ids', []))} pending human approval(s)"
                if summary.get("awaiting_human_approval_task_ids")
                else None,
                "Cloud SonarQube gate not configured in offline environment"
                if (sec.get("sonar_cloud") or {}).get("status") == "not_configured"
                else None,
            ]
            if lim
        ],
        "recovery_events": rec["recovery_timeline"][-20:],
        "remaining_backlog": {
            "coverage_gaps": (sec.get("coverage_gaps") or [])[:15],
            "workload_findings": workload_findings[:20],
        },
        "evidence_references": {
            "latest_checkpoint": (rec.get("latest_checkpoint") or {}).get("file"),
            "preserved_interruption_backup": rec.get("preserved_interruption_backup"),
            "audit_events_count": len(events),
        },
        "ai_usage": {
            "operating_mode": budget_snap.get("operating_mode"),
            "providers": budget_snap.get("providers"),
            "unsettled_reservations": budget_snap.get("unsettled_reservations", 0),
            "billing_disclaimer": budget_snap.get("billing_disclaimer"),
        },
        "degraded_periods": degraded_events[-10:],
        "pending_approvals": summary.get("awaiting_human_approval_task_ids", []),
        "recommended_next_actions": next_actions,
        "known_limitations": [
            (
                "Local SonarQube server checks do not substitute for official SonarQube Cloud "
                "main-branch quality gates."
            ),
            "Zero static Reviewer findings do not guarantee vulnerability-free code.",
            "Application-level AI invocation counters are not provider billing charges.",
        ],
    }


def csv_safe_cell(value: Any) -> str:
    """Format a CSV cell safely while neutralizing spreadsheet formula injection."""
    if value is None:
        text = ""
    elif isinstance(value, (dict, list)):
        text = json.dumps(value, sort_keys=True)
    else:
        text = str(value)
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    if text and text[0] in ("=", "+", "-", "@", "\t"):
        text = "'" + text
    if any(ch in text for ch in (",", '"')):
        return '"' + text.replace('"', '""') + '"'
    return text


def render_morning_report_csv(report: dict[str, Any]) -> str:
    """Render Morning Report task, backlog, and verification rows as sanitized CSV."""
    ov = report.get("session_overview") or {}
    dur = report.get("execution_duration") or {}
    counters = report.get("selected_session_counters") or {}
    cur_qual = report.get("current_quality_metrics") or {}
    rows: list[list[Any]] = [
        ["section", "item", "status_or_metric", "details"],
        [
            "session",
            ov.get("session_id", "unavailable"),
            ov.get("overall_state", "unavailable"),
            (
                f"scope={report.get('report_scope', 'all_recorded')} "
                f"elapsed={dur.get('elapsed_seconds')} "
                f"configured={dur.get('configured_window_seconds')} "
                f"six_hour_completed={bool(ov.get('full_six_hour_completed'))}"
            ),
        ],
        [
            "counters",
            "session_outcomes",
            f"completed={counters.get('tasks_completed', len(report.get('work_completed') or []))}",
            (
                f"investigations={counters.get('investigations_completed', len(report.get('investigations_completed') or []))} "
                f"applied={counters.get('applied_changes', len(report.get('applied_changes') or []))}"
            ),
        ],
        [
            "tests",
            "pytest",
            (report.get("tests_executed") or {}).get("status", "unavailable"),
            (
                f"is_historical={bool((report.get('tests_executed') or {}).get('is_historical'))} "
                f"passed={(report.get('tests_executed') or {}).get('passed')} "
                f"failed={(report.get('tests_executed') or {}).get('failed')} "
                f"skipped={(report.get('tests_executed') or {}).get('skipped')}"
            ),
        ],
        [
            "coverage",
            "overall_line_coverage",
            (report.get("coverage_summary") or {}).get("status", "unavailable"),
            (
                f"is_historical={bool((report.get('coverage_summary') or {}).get('is_historical'))} "
                f"percent={(report.get('coverage_summary') or {}).get('percent')}"
            ),
        ],
        [
            "sonar_local",
            "quality_gate",
            (report.get("quality_gate_results") or {}).get("status", "unavailable"),
            (
                f"is_historical={bool((report.get('quality_gate_results') or {}).get('is_historical'))} "
                f"{(report.get('quality_gate_results') or {}).get('raw_status', '')}"
            ).strip(),
        ],
        [
            "current_workspace_quality",
            "baseline_gate",
            (cur_qual.get("quality_gate") or {}).get("status", "unavailable"),
            (
                f"tests={(cur_qual.get('tests') or {}).get('passed')} "
                f"coverage={(cur_qual.get('coverage') or {}).get('percent')}%"
            ),
        ],
        [
            "sonar_cloud",
            "quality_gate",
            (report.get("sonar_cloud_status") or {}).get("status", "not_configured"),
            "distinct_from_local",
        ],
    ]
    for tid in report.get("work_completed") or []:
        rows.append(["task", tid, "completed", ""])
    for tid in report.get("pending_approvals") or []:
        rows.append(["task", tid, "awaiting_human_approval", "manual_review_required"])
    for tid in report.get("work_attempted_unsuccessful") or []:
        rows.append(["task", tid, "unsuccessful_or_blocked", ""])
    for gap in (report.get("remaining_backlog") or {}).get("coverage_gaps") or []:
        rows.append(
            [
                "coverage_gap",
                gap.get("file", ""),
                f"{gap.get('coverage', '')}%",
                f"missed={gap.get('lines_missed', '')}",
            ]
        )
    return "\n".join(",".join(csv_safe_cell(c) for c in row) for row in rows) + "\n"


def render_morning_report_markdown(report: dict[str, Any]) -> str:
    """Render deterministic Markdown from a sanitized Morning Report object."""
    overview = report.get("session_overview") or {}
    dur = report.get("execution_duration") or {}
    ai = report.get("ai_usage") or {}
    providers = ai.get("providers") or {}
    omega_p = providers.get("omega") or {}
    tirion_p = providers.get("tirion") or {}

    banner = (
        "> **NON-EVIDENCE DEMONSTRATION PREVIEW** — Do not submit as hackathon runtime proof.\n\n"
        if report.get("is_demo_preview")
        else ""
    )
    elapsed_val = dur.get("elapsed_seconds")
    elapsed_str = elapsed_val if elapsed_val is not None else "unavailable"
    window_val = dur.get("configured_window_seconds")
    window_str = f"{window_val}s" if window_val is not None else "unavailable"
    gate_status = (report.get("quality_gate_results") or {}).get("status", "unavailable")
    counters = report.get("selected_session_counters") or {}
    cur_qual = report.get("current_quality_metrics") or {}
    cov_pct = (report.get("coverage_summary") or {}).get("percent")
    cov_str = f"{cov_pct}%" if cov_pct is not None else "unavailable"
    lines = [
        f"{banner}# NIGHTOPS AI — Morning Report",
        "",
        f"- **Generated At:** {report.get('generated_at', 'unavailable')}",
        f"- **Report Scope:** {report.get('report_scope', 'all_recorded')}",
        f"- **Session ID:** {overview.get('session_id', 'unavailable')}",
        f"- **Started At:** {dur.get('started_at') or 'unavailable'}",
        f"- **Overall State:** {overview.get('overall_state', 'unavailable')}",
        f"- **Six-Hour Completion:** {bool(overview.get('full_six_hour_completed'))}",
        f"- **Completion / Mode:** {report.get('completion_reason', 'recorded')} · {report.get('operating_mode', ai.get('operating_mode', 'unavailable'))}",
        f"- **Elapsed Seconds:** {elapsed_str}",
        f"- **Configured Window:** {window_str}",
        f"- **Completed Tasks Count:** {counters.get('tasks_completed', len(report.get('work_completed') or []))}",
        f"- **Investigations Completed Count:** {counters.get('investigations_completed', len(report.get('investigations_completed') or []))}",
        f"- **Applied Changes Count:** {counters.get('applied_changes', len(report.get('applied_changes') or []))}",
        f"- **Findings Discovered:** {report.get('findings_discovered_count', 0)}",
        "",
        "## Investigations & Proposed Changes",
        f"- **Investigations Completed:** {', '.join(report.get('investigations_completed') or []) or 'None.'}",
        f"- **Changes Proposed (Unapplied):** {len(report.get('changes_proposed') or [])}",
        f"- **Applied Changes:** {', '.join(report.get('applied_changes') or []) or 'None.'}",
        f"- **Rejected Proposals:** {', '.join(report.get('rejected_proposals') or []) or 'None.'}",
        "",
        "## Work Completed",
        ", ".join(report.get("work_completed") or []) or "None recorded.",
        "",
        "## Work Attempted / Unsuccessful",
        ", ".join(report.get("work_attempted_unsuccessful") or []) or "None recorded.",
        "",
        "## Pending Human Approvals",
        ", ".join(report.get("pending_approvals") or []) or "None.",
        "",
        "## Session Quality & Local Gate",
        f"- **Historical Quality Scope:** {bool((report.get('tests_executed') or {}).get('is_historical'))}",
        f"- **Tests Status:** {(report.get('tests_executed') or {}).get('status', 'unavailable')} ({(report.get('tests_executed') or {}).get('passed')})",
        f"- **Coverage:** {cov_str}",
        f"- **Quality Gate Status:** {gate_status}",
        "",
        "## Current Workspace Quality Baseline",
        f"- **Current Tests Passed:** {(cur_qual.get('tests') or {}).get('passed', 'unavailable')}",
        f"- **Current Coverage:** {(cur_qual.get('coverage') or {}).get('percent', 'unavailable')}%",
        f"- **Current Local SonarQube Gate:** {(cur_qual.get('quality_gate') or {}).get('status', 'unavailable')}",
        "",
        "## AI Usage (Application Counters)",
        f"- **Operating Mode:** {ai.get('operating_mode', 'unavailable')}",
        f"- **Omega:** {omega_p.get('used', 0)}/{omega_p.get('effective_limit', 12)}",
        f"- **Tirion:** {tirion_p.get('used', 0)}/{tirion_p.get('effective_limit', 12)}",
        "",
        "## Recommended Next Actions",
    ]
    for action in report.get("recommended_next_actions") or []:
        lines.append(f"- {action}")
    lines.append("")
    lines.append("## Known Limitations")
    for lim in report.get("known_limitations") or []:
        lines.append(f"- {lim}")
    lines.append("")
    return "\n".join(lines)


def build_demo_preview_fixture() -> dict[str, Any]:
    """Opt-in clearly labeled preview fixture for UI inspection when logs are empty."""
    now = datetime.now(UTC).isoformat()
    preview_budget = {
        **_empty_budget_snapshot(initialized=True),
        "operating_mode": "degraded_deterministic",
        "billing_disclaimer": (
            "DEMO PREVIEW DATA — Not real runtime telemetry or provider billing."
        ),
        "host_resources": {
            "available": True,
            "source": "demo_preview",
            "disk_used_percent": 42.0,
            "memory_used_percent": 51.0,
            "load_avg_1m": 0.45,
        },
    }
    preview_budget["providers"]["omega"]["used"] = 3
    preview_budget["providers"]["omega"]["remaining"] = 9
    preview_budget["providers"]["tirion"]["used"] = 2
    preview_budget["providers"]["tirion"]["remaining"] = 10

    preview_tasks = [
        {
            "task_id": "DEMO-FIX-101",
            "source": "demo_preview_fixture",
            "priority": "low",
            "risk_classification": "low (lint_defect)",
            "assigned_agent": "developer",
            "approved_scope": ["agents/example.py"],
            "current_stage": "human_approval",
            "verification_status": "awaiting_human_approval",
            "human_approval_status": "awaiting_human_approval",
            "blocking_reason": "Demo preview pending approval",
            "updated_at": now,
            "issue_info": {"message": "[DEMO PREVIEW] Remove unused import in sample module"},
            "handoff_history": [
                {
                    "from_agent": "investigator",
                    "to_agent": "developer",
                    "stage": "developer_prepare",
                    "status": "completed",
                }
            ],
            "changed_files": ["agents/example.py"],
            "verification_outcomes": {
                "unit_tests": {"status": "passed"},
                "lint_checks": {"status": "passed"},
            },
            "rollback_info": "tx_journal_clean",
            "proposal_summary": {
                "title": "[DEMO PREVIEW] Clean lint issue",
                "proposal_file": "demo-preview.json",
                "diff_summary": {"insertions": 1, "deletions": 1},
                "sonar_gate": {"status": "passed", "source_mode": "local"},
                "auto_merge": False,
            },
        }
    ]
    preview_sec = {
        "sonar_quality_gate": {
            "host": DEFAULT_LOCAL_SONAR_HOST,
            "source_mode": "local",
            "project_key": "nightops-ai",
            "status": "passed",
            "raw_status": "OK",
        },
        "sonar_local": {
            "source_mode": "local",
            "available": True,
            "status": "passed",
            "quality_gate": {"status": "passed", "raw_status": "OK", "conditions": []},
            "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
            "measures": {"coverage": "88.9"},
            "new_measures": {"new_coverage": "80.2"},
            "analyzed_at": now,
        },
        "sonar_cloud": {
            "source_mode": "cloud",
            "configured": False,
            "available": False,
            "status": "not_configured",
            "quality_gate": {"status": "not_configured", "conditions": []},
            "issues": {"total": 0, "items": []},
        },
        "tests": {
            "status": "passed",
            "available": True,
            "passed": 183,
            "failed": 0,
            "skipped": 0,
            "total": 183,
            "note": "DEMO PREVIEW ONLY",
        },
        "lint": {"status": "passed", "findings": 0},
        "coverage": {"status": "passed", "available": True, "percent": 88.9, "note": "Demo preview"},
        "coverage_gaps": [],
        "reviewer_findings": {
            "status": "passed",
            "disclaimer": "Demo preview — zero findings do not prove absence of vulnerabilities.",
        },
        "filesystem_checks": {"status": "passed"},
        "rejected_unauthorized_changes": 1,
        "protected_path_violations": 0,
        "rollback_outcomes": ["rolled_back:sandbox/demo.md"],
        "pending_security_review": 1,
        "tx_journal_unresolved": False,
    }
    preview_rec = {
        "latest_checkpoint": {
            "task_id": "DEMO-FIX-101",
            "session_id": "demo-session",
            "workflow_id": DEFAULT_WORKFLOW_ID,
            "workflow_version": DEFAULT_WORKFLOW_VERSION,
            "checkpoint_sequence": 2,
            "phase": "after_superstep",
            "superstep": 2,
            "completed_node_ids": ["input", "repo_inspection"],
            "next_node_ids": ["apply_and_verify"],
        },
        "checkpoint_history": [],
        "completed_stages": ["repo_inspection"],
        "interrupted_stage": "apply_and_verify",
        "resume_boundary": {"next_stage": "apply_and_verify"},
        "transaction_status": {
            "tx_journal_present": False,
            "legacy_rollback_present": False,
            "phase": "rolled_back",
            "corrupt": False,
        },
        "duplicate_execution_prevented_count": 1,
        "operator_review_requirements": [],
        "recovery_conflicts": [],
        "observed_interruptions": [],
        "recovery_timeline": [
            {
                "timestamp": now,
                "task_id": "DEMO-FIX-101",
                "event": "recovery_completed",
                "agent": "orchestrator",
                "severity": "info",
                "details": "[DEMO PREVIEW] Recovered partial write and resumed.",
            }
        ],
        "verification_tiers": {
            "python_subprocess_recovery": "demo_preview",
            "mocked_unit_recovery_tests": "demo_preview",
            "live_omega_native_recovery": "pending_ubuntu_integration_prompt5",
        },
        "safety_note": "Demonstration preview fixture only.",
    }
    preview_events = list(preview_rec["recovery_timeline"])
    preview_session = {
        "session_id": "demo-preview-session",
        "workflow_id": DEFAULT_WORKFLOW_ID,
        "workflow_version": DEFAULT_WORKFLOW_VERSION,
        "status": "waiting",
        "started_at": now,
        "updated_at": now,
        "elapsed_seconds": 124,
        "configured_window_seconds": CONFIGURED_WINDOW_SECONDS,
        "is_historical": True,
    }
    preview_summary = {
        "schema_version": 1,
        "completed_task_ids": [],
        "awaiting_human_approval_task_ids": ["DEMO-FIX-101"],
        "failed_or_blocked_task_ids": [],
        "reviewable_proposals": [
            {
                "task_id": "DEMO-FIX-101",
                "title": "[DEMO PREVIEW] Clean lint issue",
                "changed_files": ["agents/example.py"],
                "status": "awaiting_human_approval",
                "human_approval_required": True,
                "auto_merge": False,
            }
        ],
        "operating_mode": "degraded_deterministic",
    }
    morning = build_morning_report_document(
        Path("."),
        snapshot_parts={
            "overall_state": "waiting",
            "session": preview_session,
            "tasks": preview_tasks,
            "proposals": preview_tasks,
            "security_and_quality": preview_sec,
            "recovery_center": preview_rec,
            "ai_budget": preview_budget,
            "events": preview_events,
            "summary": preview_summary,
            "is_demo_preview": True,
        },
    )
    return {
        "schema_version": 1,
        "generated_at": now,
        "is_demo_preview": True,
        "runtime_evidence_available": False,
        "overall_state": "waiting",
        "workspace_context": {"name": "nightops-ai", "mode": "demo_preview"},
        "session": preview_session,
        "sessions_catalog": [],
        "emergency_control": {
            "stop_active": False,
            "stop_file": "logs/STOP",
            "instructions": "Create logs/STOP to halt execution safely.",
            "read_only_dashboard": True,
        },
        "overview_metrics": {
            "completed_tasks": 0,
            "pending_tasks": 1,
            "active_tasks": 0,
            "failed_tasks": 0,
            "blocked_tasks": 0,
            "interrupted_tasks": 0,
            "queue_backlog": 1,
            "pending_human_approvals": 1,
            "recovery_count": 1,
            "tests_status": "passed",
            "tests_passed": 183,
            "tests_failed": 0,
            "tests_skipped": 0,
            "tests_total": 183,
            "overall_coverage_percent": 88.9,
            "sonar_new_coverage_percent": "80.2",
            "local_gate_status": "passed",
            "cloud_gate_status": "not_configured",
        },
        "telemetry_history": [
            {
                "timestamp": now,
                "tests_passed": 183,
                "tests_failed": 0,
                "tests_skipped": 0,
                "coverage_percent": 88.9,
                "ruff_findings": 0,
            }
        ],
        "workload_findings": [],
        "agents": [
            {
                **defn,
                "status": "completed" if defn["id"] != "reviewer" else "waiting",
                "execution_mode": "demo_preview",
                "sanitized_task": "DEMO-FIX-101",
                "last_activity": now,
                "recent_handoffs": [],
                "history": [],
                "latest_outcome": {"event": "demo_preview", "timestamp": now, "details": "Preview"},
                "historical_reference": None,
                "proposals_count": 1 if defn["id"] == "reviewer" else None,
            }
            for defn in AGENT_DEFINITIONS
        ],
        "tasks": preview_tasks,
        "security_and_quality": preview_sec,
        "recovery_center": preview_rec,
        "ai_budget": preview_budget,
        "recent_activity": preview_events,
        "human_approval_requirements": [
            {
                "task_id": "DEMO-FIX-101",
                "status": "awaiting_approval",
                "pending_stages": ["human_approval"],
            }
        ],
        "morning_report": morning,
        "diagnostics": {
            "state_corrupt": False,
            "state_error": None,
            "audit_corrupt_count": 0,
            "proposals_corrupt_count": 0,
            "corrupt_checkpoints": [],
            "tx_corrupt": False,
            "tx_error": None,
            "budget_corrupt": False,
        },
    }
