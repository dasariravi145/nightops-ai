"""Persistent task state storage."""

import json
import os
from pathlib import Path

STATE_FILE = (
    Path(__file__).resolve().parent.parent
    / "logs" / "task-state.json"
)


def load_state():
    if not STATE_FILE.exists():
        return {}
    return json.loads(STATE_FILE.read_text(encoding="utf-8"))


def save_state(state):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = STATE_FILE.with_suffix(".tmp")

    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2)
        handle.flush()
        os.fsync(handle.fileno())

    temporary.replace(STATE_FILE)
