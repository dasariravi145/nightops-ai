"""Run one NIGHTOPS engineering task."""

import json
from uuid import uuid4

from agents.workflow import Workflow
from main import create_task


def main():
    task = create_task(
        f"TASK-{uuid4().hex[:8]}",
        "Inspect repository health and prepare improvements",
    )
    report = Workflow().execute(task)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
