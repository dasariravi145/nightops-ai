"""Bound external AI requests during autonomous execution."""

import fcntl
import json
import os
from pathlib import Path

from integrations.control import checkpoint

LIMITS = {"omega": 12, "tirion": 12}
COUNTS = {"omega": 0, "tirion": 0}
BUDGET_FILE = Path(__file__).resolve().parent.parent / "logs/ai-budget.json"


def load_budget():
    if not BUDGET_FILE.exists():
        return

    data = json.loads(BUDGET_FILE.read_text())

    if set(data) != set(LIMITS):
        raise ValueError("Invalid budget state.")

    for provider, count in data.items():
        if type(count) is not int or not 0 <= count <= LIMITS[provider]:
            raise ValueError("Invalid invocation count.")

    COUNTS.update(data)


def save_budget():
    BUDGET_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = BUDGET_FILE.with_suffix(".tmp")

    with temporary.open("w") as handle:
        json.dump(COUNTS, handle)
        handle.flush()
        os.fsync(handle.fileno())

    temporary.replace(BUDGET_FILE)


class BudgetExhausted(RuntimeError):
    """Configured AI request limit reached."""


def reserve(provider):
    checkpoint()

    if provider not in LIMITS:
        raise ValueError("Unknown AI provider.")

    BUDGET_FILE.parent.mkdir(parents=True, exist_ok=True)
    lock_path = BUDGET_FILE.with_suffix(".lock")

    with lock_path.open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        checkpoint()
        load_budget()

        if COUNTS[provider] >= LIMITS[provider]:
            raise BudgetExhausted(f"{provider} request limit reached.")

        COUNTS[provider] += 1
        save_budget()


def remaining(provider):
    return LIMITS[provider] - COUNTS[provider]


def budget_status():
    return {
        provider: {
            "used": COUNTS[provider],
            "remaining": remaining(provider),
            "limit": LIMITS[provider],
        }
        for provider in LIMITS
    }


load_budget()
