"""Read-only, sanitized dashboard and Morning Report contracts for NIGHTOPS AI."""

import json
import re
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.audit import sanitize_audit_value
from agents.contracts import fence_untrusted_text
from agents.repo_onboarding import get_active_repository
from agents.safety import _is_link_or_reparse
from agents.session_accounting import summarize_recorded_sessions
from agents.telemetry import (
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
) -> dict[str, Any]:
    """Build complete sanitized Command Center state from real runtime evidence."""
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
    tx_status = _resolve_tx_status(ws)
    queue_items = _load_queue_items(ws)
    stop_active = bool(base["session_status"]["emergency_stop_active"])

    runtime_evidence_exists = bool(
        sessions
        or events
        or proposals
        or checkpoints["latest"]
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

    recorded_sessions = summarize_recorded_sessions(ws)
    sessions_catalog = summarize_historical_sessions(ws)
    session_meta = _build_session_metadata(
        sessions,
        events,
        overall_state,
        recorded_sessions=recorded_sessions,
        historical_sessions=sessions_catalog,
    )
    eng_intel = _load_engineering_intelligence(ws, proposals)
    tasks_view = _build_tasks_view(
        sessions,
        proposals,
        queue_items,
        events,
        backlog_tasks=eng_intel["backlog_tasks"],
    )
    agents_view = _build_agents_view(
        sessions, events, proposals, overall_state, checkpoints=checkpoints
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
    )
    recovery_center = _build_recovery_center_view(
        sessions,
        checkpoints,
        tx_status,
        recovery_events,
        historical_sessions=sessions_catalog,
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
    repo_commit = ((eng_intel.get("repository_workspace") or {}).get("git") or {}).get("commit")
    tel_commit = tel_latest.get("source_commit")
    freshness = (
        "stale_revision"
        if (repo_commit and tel_commit and not str(repo_commit).startswith(str(tel_commit)))
        else ("verified_current" if tel_latest.get("captured_at") else "unavailable")
    )
    telemetry_provenance = {
        "captured_at": telemetry.get("last_updated") or tel_latest.get("captured_at"),
        "session_id": tel_latest.get("session_id"),
        "source_commit": tel_commit,
        "repo_commit": str(repo_commit)[:12] if repo_commit else None,
        "test_scope": tel_latest.get("test_scope") or "agents,integrations,entry_scripts",
        "measurement_source": tel_latest.get("measurement_source") or "telemetry_store",
        "freshness_status": freshness,
    }

    morning_report = build_morning_report_document(
        ws,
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
            "is_demo_preview": False,
        },
    )

    return {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "is_demo_preview": False,
        "runtime_evidence_available": runtime_evidence_exists,
        "overall_state": overall_state,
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


def _build_session_metadata(
    sessions: dict[str, dict[str, Any]],
    events: list[dict[str, Any]],
    overall_state: str,
    *,
    recorded_sessions: dict[str, Any] | None = None,
    historical_sessions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    rec = recorded_sessions or {}
    if rec.get("has_sessions_ledger") and isinstance(rec.get("latest_session"), dict):
        active_or_latest = rec.get("active_session") or rec["latest_session"]
        is_running = bool(rec.get("scheduler_running"))
        return {
            "session_id": active_or_latest.get("session_id"),
            "workflow_id": DEFAULT_WORKFLOW_ID,
            "workflow_version": DEFAULT_WORKFLOW_VERSION,
            "status": "running" if is_running else overall_state,
            "scheduler_running": is_running,
            "process_state": active_or_latest.get("process_state"),
            "completion_reason": active_or_latest.get("completion_reason"),
            "started_at": active_or_latest.get("started_at"),
            "updated_at": active_or_latest.get("stopped_at") or active_or_latest.get("last_heartbeat"),
            "elapsed_seconds": int(active_or_latest.get("measured_active_seconds") or 0),
            "aggregate_elapsed_seconds": int(rec.get("aggregate_measured_seconds") or 0),
            "configured_window_seconds": int(
                active_or_latest.get("configured_duration_seconds") or CONFIGURED_WINDOW_SECONDS
            ),
            "session_count": int(rec.get("session_count") or 1),
            "is_historical": not is_running,
        }

    if historical_sessions:
        latest_hist = historical_sessions[-1]
        agg = sum(
            int(s.get("duration_seconds") or 0)
            for s in historical_sessions
            if isinstance(s.get("duration_seconds"), (int, float))
        )
        return {
            "session_id": latest_hist.get("session_key"),
            "workflow_id": DEFAULT_WORKFLOW_ID,
            "workflow_version": DEFAULT_WORKFLOW_VERSION,
            "status": overall_state,
            "scheduler_running": False,
            "process_state": "interrupted" if latest_hist.get("interrupted") else "completed",
            "completion_reason": "unexpected_interruption"
            if latest_hist.get("interrupted")
            else "execution_window_elapsed",
            "started_at": latest_hist.get("started_at"),
            "updated_at": latest_hist.get("ended_at"),
            "elapsed_seconds": latest_hist.get("duration_seconds") or 0,
            "aggregate_elapsed_seconds": agg,
            "configured_window_seconds": CONFIGURED_WINDOW_SECONDS,
            "session_count": len(historical_sessions),
            "is_historical": True,
        }

    if not sessions and not events:
        return {
            "session_id": None,
            "workflow_id": DEFAULT_WORKFLOW_ID,
            "workflow_version": DEFAULT_WORKFLOW_VERSION,
            "status": overall_state,
            "scheduler_running": False,
            "process_state": "idle",
            "started_at": None,
            "updated_at": None,
            "elapsed_seconds": None,
            "aggregate_elapsed_seconds": 0,
            "configured_window_seconds": CONFIGURED_WINDOW_SECONDS,
            "session_count": 0,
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
        "session_id": latest.get("session_id"),
        "workflow_id": latest.get("workflow_id", DEFAULT_WORKFLOW_ID),
        "workflow_version": latest.get("workflow_version", DEFAULT_WORKFLOW_VERSION),
        "status": overall_state,
        "scheduler_running": latest.get("status") == "running",
        "process_state": latest.get("status") or "idle",
        "started_at": started_dt.isoformat() if started_dt else None,
        "updated_at": ended_dt.isoformat() if ended_dt else None,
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

    nodes: list[dict[str, Any]] = []
    for defn in AGENT_DEFINITIONS:
        ag_id = defn["id"]
        ag_events = events_by_agent[ag_id]
        ag_handoffs = handoffs_by_agent[ag_id]
        latest_ev = ag_events[-1] if ag_events else None

        status = "standby"
        if overall_state == "not_started":
            status = "not_started"
        elif any(
            s.get("status") == "running" and s.get("current_stage")
            for s in sessions.values()
        ) and ag_id == "orchestrator":
            status = "running"
        elif latest_ev:
            ev_name = str(latest_ev.get("event") or "")
            if "fail" in ev_name or "error" in ev_name:
                status = "failed"
            elif "skipped" in ev_name:
                status = "skipped"
            elif "blocked" in ev_name:
                status = "blocked"
            elif "completed" in ev_name or "passed" in ev_name or "checked" in ev_name:
                status = "completed"
            else:
                status = "waiting"

        extra_ref = None
        if ag_id == "developer":
            extra_ref = (
                "Historical Tirion evidence preserved: sess_456a6869b7c841a3 (contracts.py), "
                "sess_32d3832398b0bb1e (issue_prioritizer.py, partial)"
            )

        stage_duration = None
        if latest_ev and isinstance(latest_ev.get("details"), str) and latest_ev["details"].startswith("{"):
            try:
                parsed_det = json.loads(latest_ev["details"])
                if isinstance(parsed_det, dict) and parsed_det.get("elapsed_seconds") is not None:
                    stage_duration = parsed_det.get("elapsed_seconds")
            except json.JSONDecodeError:
                pass

        nodes.append(
            {
                **defn,
                "status": status,
                "execution_mode": (
                    "offline_deterministic"
                    if overall_state in {"waiting", "degraded_deterministic", "completed"}
                    else overall_state
                ),
                "sanitized_task": latest_ev.get("task_id") if latest_ev else None,
                "last_activity": latest_ev.get("timestamp") if latest_ev else None,
                "stage_duration_seconds": stage_duration,
                "workflow_run_id": latest_cp.get("workflow_run_id") or latest_sess.get("omega_run_id"),
                "checkpoint_sequence": (
                    latest_cp.get("checkpoint_sequence")
                    if latest_cp.get("checkpoint_sequence") is not None
                    else latest_sess.get("checkpoint_sequence")
                ),
                "recent_handoffs": ag_handoffs[-5:],
                "history": [
                    {
                        "timestamp": e.get("timestamp"),
                        "event": e.get("event"),
                        "task_id": e.get("task_id"),
                        "severity": e.get("severity"),
                    }
                    for e in ag_events[-8:]
                ],
                "latest_outcome": (
                    {
                        "event": latest_ev.get("event"),
                        "timestamp": latest_ev.get("timestamp"),
                        "details": (
                            latest_ev.get("details") or latest_ev.get("human_approval_status")
                        ),
                    }
                    if latest_ev
                    else None
                ),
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
        p_status = str(prop.get("status") or row["verification_status"])
        row["verification_status"] = p_status
        if p_status == "completed_investigation" and not row["changed_files"]:
            row["human_approval_status"] = "not_required (investigation)"
            row["blocking_reason"] = None
        else:
            row["human_approval_status"] = (
                "awaiting_human_approval" if prop.get("human_approval_required") else "not_required"
            )
        row["updated_at"] = prop.get("generated_at") or row["updated_at"]
        row["proposal_summary"] = {
            "proposal_id": prop.get("proposal_id"),
            "title": prop.get("title") or prop.get("objective"),
            "proposal_file": prop.get("proposal_file"),
            "generation_mode": prop.get("generation_mode") or "tirion_isolated",
            "diff_summary": prop.get("diff_summary"),
            "diff_preview": prop.get("diff_preview"),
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
        "quality_gate": {"status": "not_configured", "source_mode": "cloud", "conditions": []},
        "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
        "measures": {},
        "new_measures": {},
        "note": (
            "Official SonarQube Cloud is not configured yet (requires public repo, "
            "SONAR_HOST_URL=https://sonarcloud.io, and SONAR_ORGANIZATION)."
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


def _build_recovery_center_view(
    sessions: dict[str, dict[str, Any]],
    checkpoints: dict[str, Any],
    tx_status: dict[str, Any],
    recovery_events: list[dict[str, Any]],
    *,
    historical_sessions: list[dict[str, Any]] | None = None,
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

    has_omega_resume = bool(
        checkpoints["latest"]
        and any(ev.get("event") == "workflow_resumed" for ev in recovery_events)
    )
    return {
        "latest_checkpoint": checkpoints["latest"],
        "checkpoint_history": checkpoints["history"],
        "completed_stages": completed_stages,
        "interrupted_stage": interrupted_stage,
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
        "verification_tiers": {
            "python_subprocess_recovery": "verified_isolated_subprocess_recovery",
            "mocked_unit_recovery_tests": "verified_unit_recovery_suite",
            "live_omega_native_recovery": (
                "verified_offline_omega_sdk"
                if has_omega_resume
                else "pending_ubuntu_integration"
            ),
        },
        "safety_note": (
            "Browser controls are read-only. Observed unexpected interruptions are distinguished "
            "from verified recovery tests."
        ),
    }


def build_morning_report_document(
    workspace: Path,
    *,
    snapshot_parts: dict[str, Any] | None = None,
    preview_demo: bool = False,
) -> dict[str, Any]:
    """Deterministically generate structured Morning Report without AI requests."""
    if preview_demo and snapshot_parts is None:
        return build_demo_preview_fixture()["morning_report"]

    if snapshot_parts is None:
        snap = build_command_center_snapshot(workspace, preview_demo=preview_demo)
        return snap["morning_report"]

    session = snapshot_parts["session"]
    tasks = snapshot_parts["tasks"]
    sec = snapshot_parts["security_and_quality"]
    rec = snapshot_parts["recovery_center"]
    budget_snap = snapshot_parts["ai_budget"]
    events = snapshot_parts["events"]
    summary = snapshot_parts["summary"]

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

    return {
        **summary,
        "generated_at": datetime.now(UTC).isoformat(),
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
        "work_completed": [
            t["task_id"]
            for t in tasks
            if t.get("verification_status") in {"completed", "completed_investigation"}
        ],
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
            for p in snapshot_parts.get("proposals", [])
            if p.get("changed_files")
        ],
        "investigations_completed": [
            p.get("task_id")
            for p in snapshot_parts.get("proposals", [])
            if p.get("status") == "completed_investigation"
        ],
        "applied_changes": [
            p.get("proposal_id")
            for p in snapshot_parts.get("proposals", [])
            if p.get("status") == "applied"
        ],
        "rejected_proposals": [
            p.get("proposal_id")
            for p in snapshot_parts.get("proposals", [])
            if p.get("status") == "rejected"
        ],
        "repository_workspace": (snapshot_parts.get("engineering_intelligence") or {}).get("repository_workspace"),
        "findings_discovered_count": ((snapshot_parts.get("engineering_intelligence") or {}).get("outcomes_funnel") or {}).get("discovered", 0),
        "metric_provenance": snapshot_parts.get("telemetry_provenance"),
        "completion_reason": session.get("completion_reason") or "recorded",
        "operating_mode": budget_snap.get("operating_mode"),
        "tests_executed": sec["tests"],
        "coverage_summary": sec.get("coverage", {"status": "unavailable"}),
        "quality_gate_results": sec["sonar_quality_gate"],
        "sonar_cloud_status": sec.get("sonar_cloud", {"status": "not_configured"}),
        "security_findings": sec["reviewer_findings"],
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
    rows: list[list[Any]] = [
        ["section", "item", "status_or_metric", "details"],
        [
            "session",
            (report.get("session_overview") or {}).get("session_id", "unavailable"),
            (report.get("session_overview") or {}).get("overall_state", "unavailable"),
            f"elapsed={(report.get('execution_duration') or {}).get('elapsed_seconds')}",
        ],
        [
            "tests",
            "pytest",
            (report.get("tests_executed") or {}).get("status", "unavailable"),
            (
                f"passed={(report.get('tests_executed') or {}).get('passed')} "
                f"failed={(report.get('tests_executed') or {}).get('failed')} "
                f"skipped={(report.get('tests_executed') or {}).get('skipped')}"
            ),
        ],
        [
            "coverage",
            "overall_line_coverage",
            (report.get("coverage_summary") or {}).get("status", "unavailable"),
            f"percent={(report.get('coverage_summary') or {}).get('percent')}",
        ],
        [
            "sonar_local",
            "quality_gate",
            (report.get("quality_gate_results") or {}).get("status", "unavailable"),
            (report.get("quality_gate_results") or {}).get("raw_status", ""),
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
    window_str = dur.get("configured_window_seconds", CONFIGURED_WINDOW_SECONDS)
    gate_status = (report.get("quality_gate_results") or {}).get("status", "unavailable")
    lines = [
        f"{banner}# NIGHTOPS AI — Morning Report",
        "",
        f"- **Generated At:** {report.get('generated_at', 'unavailable')}",
        f"- **Session ID:** {overview.get('session_id', 'unavailable')}",
        f"- **Overall State:** {overview.get('overall_state', 'unavailable')}",
        f"- **Completion / Mode:** {report.get('completion_reason', 'recorded')} · {report.get('operating_mode', ai.get('operating_mode', 'unavailable'))}",
        f"- **Elapsed Seconds:** {elapsed_str}",
        f"- **Configured Window:** {window_str}s",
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
        "## Tests & Quality Gate",
        f"- **Tests Status:** {(report.get('tests_executed') or {}).get('status', 'unavailable')}",
        f"- **Quality Gate Status:** {gate_status}",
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
