"""Prevent concurrent NIGHTOPS scheduler runs."""

from contextlib import contextmanager

from agents.platform_compat import exclusive_file_lock
from integrations.control import ROOT

LOCK_FILE = ROOT / "logs" / "scheduler.lock"


@contextmanager
def scheduler_lock():
    try:
        with exclusive_file_lock(
            LOCK_FILE,
            blocking=False,
            busy_message="NIGHTOPS scheduler is already running.",
        ):
            yield
    except BlockingIOError as exc:
        raise RuntimeError("NIGHTOPS scheduler is already running.") from exc
