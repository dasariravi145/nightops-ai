"""Bounded recovery for external agent calls."""

import subprocess

from integrations.control import checkpoint, interruptible_wait


def run_with_retry(operation, *args):
    """Retry transient failures with bounded backoff."""
    for attempt in range(3):
        checkpoint()
        try:
            return operation(*args)
        except subprocess.CalledProcessError as exc:
            error = (exc.stderr or "").lower()
            transient = any(
                marker in error
                for marker in (
                    "429",
                    "503",
                    "502",
                    "rate limit",
                    "temporarily unavailable",
                    "connection reset",
                )
            )
            if not transient or attempt == 2:
                raise
            interruptible_wait(30 * (2**attempt))
