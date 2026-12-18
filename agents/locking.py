"""Prevent concurrent NIGHTOPS scheduler runs."""

import fcntl
from contextlib import contextmanager

from agents.workflow import ROOT

LOCK_FILE = ROOT / "logs" / "scheduler.lock"


@contextmanager
def scheduler_lock():
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)

    with LOCK_FILE.open("a+", encoding="utf-8") as handle:
        try:
            fcntl.flock(
                handle.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError as exc:
            raise RuntimeError("NIGHTOPS scheduler is already running.") from exc

        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
