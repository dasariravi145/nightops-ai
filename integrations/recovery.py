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
            if failure_category(exc) == "rate_limited":
                raise
            error = ((exc.stderr or "") + "\n" + (exc.stdout or "")).lower()
            transient = any(
                marker in error
                for marker in (
                    "429",
                    "503",
                    "502",
                    "rate limit",
                    "temporarily unavailable",
                    "connection reset",
                    "resource_exhausted",
                    "service unavailable",
                    "overloaded",
                )
            )
            if not transient or attempt == 2:
                raise
            interruptible_wait(30 * (2**attempt))


def failure_category(exc):
    if not isinstance(exc, subprocess.CalledProcessError):
        return type(exc).__name__

    message = ((exc.stderr or "") + "\n" + (exc.stdout or "")).lower()

    categories = {
        "model_request_limit_exceeded": (
            "max-model-requests",
            "max_model_requests",
            "model request limit",
            "model_request_limit",
        ),
        "rate_limited": ("429", "rate limit", "resource_exhausted"),
        "authentication": ("401", "403", "unauthorized", "invalid api key"),
        "service_unavailable": ("502", "503", "overloaded", "unavailable"),
        "connection_failure": ("connection reset", "connection refused"),
        "invalid_request": ("400", "invalid argument"),
    }

    for category, markers in categories.items():
        if any(marker in message for marker in markers):
            return category

    return f"external_process_exit_{exc.returncode}"
