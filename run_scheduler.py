"""Time-bounded NIGHTOPS scheduler."""

import json
import subprocess
import time

from agents.audit import record_event
from agents.journal import JOURNAL
from agents.locking import scheduler_lock
from agents.maintenance import maintenance_cycle
from agents.monitor import monitor_cycle
from agents.regression_agent import regression_cycle
from agents.workflow import STOP_FILE
from integrations import control
from integrations.budget import budget_status, remaining
from run_queue import run_tasks as run_queue

DURATION = 6 * 60 * 60
INTERVAL = 60
MONITOR_INTERVAL = 15 * 60
REGRESSION_INTERVAL = 90 * 60
MAX_REGRESSION_BATCHES = 2


def run_session():
    started = time.monotonic()
    next_monitor = started
    next_regression = started
    regression_batches = 0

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

            if (
                time.monotonic() >= next_regression
                and regression_batches < MAX_REGRESSION_BATCHES
                and remaining("omega") > 0
                and remaining("tirion") > 0
            ):
                regression_batches += 1
                try:
                    result = regression_cycle()
                except control.ExecutionStopped:
                    raise
                except (
                    RuntimeError,
                    ValueError,
                    OSError,
                    TypeError,
                    subprocess.SubprocessError,
                ) as exc:
                    record_event(
                        "REGRESSION",
                        "batch_failed",
                        "orchestrator",
                        type(exc).__name__,
                    )

                else:
                    if result["passed"] != result["accepted"]:
                        record_event("SYSTEM", "regression_failure", "orchestrator")
                        raise RuntimeError("AI regression mismatch.")

                record_event(
                    "SYSTEM",
                    "ai_budget_status",
                    "orchestrator",
                    json.dumps(budget_status()),
                )
                next_regression = time.monotonic() + REGRESSION_INTERVAL

            for _ in range(INTERVAL):
                if STOP_FILE.exists():
                    return
                if time.monotonic() - started >= DURATION:
                    return
                time.sleep(1)
    except control.ExecutionStopped:
        record_event("SYSTEM", "session_cancelled", "orchestrator")
    finally:
        if STOP_FILE.exists():
            outcome = "operator_stopped"
        elif time.monotonic() - started >= DURATION:
            outcome = "execution_window_elapsed"
        else:
            outcome = "ended_early"

        record_event("SYSTEM", "session_outcome", "orchestrator", outcome)

        control.SESSION_DEADLINE = None
        elapsed = int(time.monotonic() - started)
        record_event("SYSTEM", "scheduler_stopped", "orchestrator", f"Elapsed seconds: {elapsed}")


def main():
    with scheduler_lock():
        run_session()


if __name__ == "__main__":
    main()
