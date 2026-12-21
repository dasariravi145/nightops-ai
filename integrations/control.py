"""Shared execution cancellation controls."""

import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STOP_FILE = ROOT / "logs" / "STOP"
SESSION_DEADLINE = None


class ExecutionStopped(RuntimeError):
    """Execution cancelled by the operator or runtime guardrail."""


class SessionDeadlineReached(ExecutionStopped):
    """Execution stopped cleanly because the configured session window elapsed."""


def checkpoint():
    if STOP_FILE.exists():
        raise ExecutionStopped("Operator stop requested.")
    if SESSION_DEADLINE is not None and time.monotonic() >= SESSION_DEADLINE:
        raise SessionDeadlineReached("Session deadline reached.")


def interruptible_wait(seconds):
    deadline = time.monotonic() + seconds

    while True:
        checkpoint()
        remaining = deadline - time.monotonic()

        if remaining <= 0:
            return

        time.sleep(min(1, remaining))
