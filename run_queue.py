"""Run approved NIGHTOPS tasks with persistent state."""

import hashlib
import json
import subprocess

from requests.exceptions import RequestException

from agents.audit import record_event
from agents.executor import execute_task
from agents.journal import JOURNAL, recover
from agents.locking import scheduler_lock
from agents.manifest import validate_queue
from agents.state import load_state, save_state
from agents.telemetry import load_telemetry, update_scheduler_telemetry_state
from agents.tx_journal import TransactionJournal
from agents.workflow import ROOT, STOP_FILE
from integrations.control import ExecutionStopped, checkpoint
from integrations.recovery import failure_category


def run_tasks(*, offline: bool = False):
    if recover():
        record_event("SYSTEM", "startup_recovery", "orchestrator", "Previous change restored")
    tx_journal = TransactionJournal(ROOT)
    if tx_journal.has_unresolved():
        tx_res = tx_journal.recover()
        if tx_res.get("recovered"):
            record_event(
                "SYSTEM",
                "transaction_restored",
                "orchestrator",
                str(tx_res.get("action")),
            )

    state = load_state()
    raw_queue = (ROOT / "tasks/queue.json").read_text(encoding="utf-8")
    queue = json.loads(raw_queue)

    validate_queue(queue)

    if offline:
        queue_hash = hashlib.sha256(raw_queue.encode("utf-8")).hexdigest()[:16]
        tel = load_telemetry(ROOT)
        sched_state = dict(tel.get("scheduler_state") or {})
        if sched_state.get("last_queue_hash") != queue_hash:
            sched_state["last_queue_hash"] = queue_hash
            update_scheduler_telemetry_state(ROOT, scheduler_state=sched_state)
            record_event(
                "SYSTEM",
                "queue_validated_offline",
                "orchestrator",
                f"Validated {len(queue)} queued tasks in offline mode (hash={queue_hash}).",
            )
        return

    for item in queue:
        if STOP_FILE.exists() or JOURNAL.exists():
            break

        task_id = item["id"]

        if item.get("approved") is not True:
            continue

        if state.get(task_id) in {"completed", "failed", "blocked"}:
            continue

        try:
            checkpoint()
        except ExecutionStopped:
            break

        state[task_id] = "running"
        save_state(state)

        try:
            result = execute_task(item)
        except ExecutionStopped:
            state[task_id] = "blocked"
            save_state(state)
            record_event(task_id, "task_cancelled", "orchestrator")
            break
        except (
            RuntimeError,
            OSError,
            ValueError,
            KeyError,
            subprocess.SubprocessError,
            RequestException,
        ) as exc:
            state[task_id] = "failed"
            save_state(state)
            record_event(task_id, "task_failed", "orchestrator", failure_category(exc))
            if STOP_FILE.exists() or JOURNAL.exists():
                break
            continue

        state[task_id] = result["status"]
        save_state(state)

    print(json.dumps(state, indent=2))


def main():
    with scheduler_lock():
        run_tasks()


if __name__ == "__main__":
    main()
