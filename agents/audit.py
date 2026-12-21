"""Structured and sanitized audit logging for NIGHTOPS AI."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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


def record_event(task_id: str, event: str, agent: str, details: str = "") -> None:
    """Append one structured event to the audit log."""
    entry = {
        "timestamp": datetime.now(UTC).isoformat(),
        "task_id": task_id,
        "event": event,
        "agent": agent,
        "details": sanitize_audit_value(details, max_str=2000),
    }

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with LOG_FILE.open("a", encoding="utf-8") as log:
        log.write(json.dumps(entry) + "\n")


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
) -> dict[str, Any]:
    """Append a sanitized Morning-Report-ready structured pipeline evidence event."""
    payload = {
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

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as log:
        log.write(json.dumps(payload, sort_keys=True) + "\n")
    return payload
