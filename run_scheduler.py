"""Time-bounded NIGHTOPS scheduler."""

import time

from agents.audit import record_event
from agents.journal import JOURNAL
from agents.locking import scheduler_lock
from agents.maintenance import maintenance_cycle
from agents.monitor import monitor_cycle
from agents.workflow import STOP_FILE
from integrations import control
from run_queue import run_tasks as run_queue

DURATION = 6 * 60 * 60
INTERVAL = 60
MONITOR_INTERVAL = 15 * 60


def run_session():
    started = time.monotonic()
    next_monitor = started

    record_event("SYSTEM", "scheduler_started", "orchestrator", "Six-hour execution window")

    control.SESSION_DEADLINE = started + DURATION
    try:
        while time.monotonic() - started < DURATION:
            if STOP_FILE.exists():
                break

            run_queue()
            if JOURNAL.exists():
                record_event("SYSTEM", "recovery_required", "orchestrator")
                return

            if time.monotonic() >= next_monitor:
                control.checkpoint()
                maintenance_cycle()
                monitor_cycle()
                next_monitor = time.monotonic() + MONITOR_INTERVAL

            for _ in range(INTERVAL):
                if STOP_FILE.exists():
                    return
                if time.monotonic() - started >= DURATION:
                    return
                time.sleep(1)
    except control.ExecutionStopped:
        record_event("SYSTEM", "session_cancelled", "orchestrator")
    finally:
        control.SESSION_DEADLINE = None
        elapsed = int(time.monotonic() - started)
        record_event("SYSTEM", "scheduler_stopped", "orchestrator", f"Elapsed seconds: {elapsed}")


def main():
    with scheduler_lock():
        run_session()


if __name__ == "__main__":
    main()
