"""Structured and sanitized audit logging for NIGHTOPS AI."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.platform_compat import exclusive_file_lock

LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "events.jsonl"

AUDIT_REDACT_PATTERNS = (
    re.compile(r"(?i)authorization\s*[:=]\s*(?:bearer\s+)?['\"]?[^\s'\",;]+"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(
        r"(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*['\"]?[^\s'\",;]+"
    ),
    re.compile(r"\b(sk-|ghp_|AIza|squ_)[A-Za-z0-9._\-]{8,}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)

SENSITIVE_KEY_MARKERS = ("token", "secret", "password", "api_key", "authorization", "credential")


def sanitize_audit_value(value: Any, *, max_str: int = 800) -> Any:
    """Recursively redact sensitive keys/patterns before writing audit evidence."""
    if isinstance(value, str):
        sanitized = value
        for pattern in AUDIT_REDACT_PATTERNS:
            sanitized = pattern.sub("[REDACTED]", sanitized)
        return sanitized[:max_str]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if any(marker in key_str.lower() for marker in SENSITIVE_KEY_MARKERS):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = sanitize_audit_value(item, max_str=max_str)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [sanitize_audit_value(item, max_str=max_str) for item in value[:50]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return sanitize_audit_value(str(value), max_str=max_str)


def _append_audit_line(entry: dict[str, Any], *, log_file: Path | None = None) -> None:
    target = log_file or LOG_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target.with_suffix(".lock")
    with exclusive_file_lock(lock_path, blocking=True), target.open("a", encoding="utf-8") as log:
        log.write(json.dumps(entry, sort_keys=True) + "\n")
        log.flush()


def record_event(
    task_id: str,
    event: str,
    agent: str,
    details: str = "",
    *,
    log_file: Path | None = None,
) -> None:
    """Append one structured event to the audit log."""
    entry = {
        "timestamp": datetime.now(UTC).isoformat(),
        "task_id": task_id,
        "event": event,
        "agent": agent,
        "details": sanitize_audit_value(details, max_str=2000),
    }
    _append_audit_line(entry, log_file=log_file)


def record_structured_event(
    *,
    task_id: str,
    event: str,
    agent: str,
    task_source: str = "manual",
    handoff: dict[str, Any] | None = None,
    selected_issue: dict[str, Any] | None = None,
    risk_classification: dict[str, Any] | None = None,
    approved_scope: dict[str, Any] | None = None,
    tirion_outcome: dict[str, Any] | None = None,
    changed_files: list[str] | None = None,
    diff_summary: dict[str, Any] | None = None,
    verification: dict[str, Any] | None = None,
    sonar_gate: dict[str, Any] | None = None,
    human_approval_status: str | None = None,
    rollback_outcome: str | None = None,
    budget_usage: dict[str, Any] | None = None,
    session_id: str | None = None,
    workflow_run_id: str | None = None,
    repo_id: str | None = None,
    stage: str | None = None,
    worker_pid: int | None = None,
    execution_mode: str | None = None,
    started_at: str | None = None,
    completed_at: str | None = None,
    duration_seconds: float | None = None,
    outcome: str | None = None,
    checkpoint_sequence: int | None = None,
    heartbeat_at: str | None = None,
    error_reason: str | None = None,
    details: str | None = None,
    log_file: Path | None = None,
) -> dict[str, Any]:
    """Append a sanitized Morning-Report-ready structured pipeline evidence event."""
    payload: dict[str, Any] = {
        "timestamp": datetime.now(UTC).isoformat(),
        "task_id": task_id,
        "event": event,
        "agent": agent,
        "task_source": task_source,
        "handoff": sanitize_audit_value(handoff),
        "selected_issue": sanitize_audit_value(selected_issue),
        "risk_classification": sanitize_audit_value(risk_classification),
        "approved_scope": sanitize_audit_value(approved_scope),
        "tirion_outcome": sanitize_audit_value(tirion_outcome),
        "changed_files": sanitize_audit_value(changed_files or []),
        "diff_summary": sanitize_audit_value(diff_summary),
        "verification": sanitize_audit_value(verification),
        "sonar_gate": sanitize_audit_value(sonar_gate),
        "human_approval_status": human_approval_status,
        "rollback_outcome": rollback_outcome,
        "budget_usage": sanitize_audit_value(budget_usage),
    }
    optional_fields: dict[str, Any] = {
        "session_id": session_id,
        "workflow_run_id": workflow_run_id,
        "repo_id": repo_id,
        "stage": stage,
        "worker_pid": worker_pid,
        "execution_mode": execution_mode,
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_seconds": duration_seconds,
        "outcome": outcome,
        "checkpoint_sequence": checkpoint_sequence,
        "heartbeat_at": heartbeat_at,
        "error_reason": error_reason,
        "details": details,
    }
    for key, val in optional_fields.items():
        if val is not None:
            payload[key] = sanitize_audit_value(val, max_str=1200)

    _append_audit_line(payload, log_file=log_file)
    return payload
