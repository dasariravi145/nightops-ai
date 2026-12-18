"""Time-bounded NIGHTOPS scheduler."""

import time

from agents.audit import record_event
from agents.locking import scheduler_lock
from agents.workflow import STOP_FILE
from run_queue import run_tasks as run_queue

DURATION = 6 * 60 * 60
INTERVAL = 60


def run_session():
    started = time.monotonic()

    record_event("SYSTEM", "scheduler_started", "orchestrator", "Six-hour execution window")

    try:
        while time.monotonic() - started < DURATION:
            if STOP_FILE.exists():
                break

            run_queue()

            for _ in range(INTERVAL):
                if STOP_FILE.exists():
                    return
                if time.monotonic() - started >= DURATION:
                    return
                time.sleep(1)
    finally:
        elapsed = int(time.monotonic() - started)
        record_event("SYSTEM", "scheduler_stopped", "orchestrator", f"Elapsed seconds: {elapsed}")


def main():
    with scheduler_lock():
        run_session()


if __name__ == "__main__":
    main()
