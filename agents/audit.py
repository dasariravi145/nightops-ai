"""Structured audit logging for NIGHTOPS AI."""

import json
from datetime import UTC, datetime
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "events.jsonl"


def record_event(task_id: str, event: str, agent: str, details: str = "") -> None:
    """Append one structured event to the audit log."""
    entry = {
        "timestamp": datetime.now(UTC).isoformat(),
        "task_id": task_id,
        "event": event,
        "agent": agent,
        "details": details,
    }

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with LOG_FILE.open("a", encoding="utf-8") as log:
        log.write(json.dumps(entry) + "\n")
