"""NIGHTOPS AI - application entry point."""

import json
from datetime import UTC, datetime

from agents.audit import record_event
from agents.orchestrator import Orchestrator, Task


def get_status() -> dict:
    """Return the current NIGHTOPS AI system status."""
    return {
        "project": "NIGHTOPS AI",
        "status": "initializing",
        "agents": [
            "orchestrator",
            "investigator",
            "developer",
            "tester",
            "reviewer",
        ],
        "timestamp": datetime.now(UTC).isoformat(),
    }


def create_task(task_id: str, description: str) -> Task:
    """Create, validate, and record a new engineering task."""
    task = Task(task_id=task_id, description=description)
    Orchestrator().validate_task(task)
    record_event(
        task_id=task.task_id,
        event="task_created",
        agent="orchestrator",
        details=task.description,
    )
    return task


if __name__ == "__main__":
    print(json.dumps(get_status(), indent=2))
    task = create_task("TASK-001", "Inspect repository health")
    print(f"\nCreated task: {task.task_id} [{task.status}]")
