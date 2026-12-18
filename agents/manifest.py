"""Validate approved task manifests."""

import re

from agents.safety import safe_target
from agents.workflow import ROOT


def validate_queue(queue):
    if not isinstance(queue, list):
        raise TypeError("Invalid task queue.")

    ids = set()
    paths = set()

    for item in queue:
        task_id = item["id"]
        path = item["path"]

        if not re.fullmatch(r"[A-Z]+-[0-9]+", task_id):
            raise ValueError("Invalid task ID.")

        if not item["description"].strip():
            raise ValueError("Empty task description.")

        if type(item["approved"]) is not bool:
            raise ValueError("Invalid approval value.")

        target = safe_target(str(ROOT), path)

        if target.parent != ROOT / "sandbox":
            raise PermissionError("Invalid task directory.")

        if target.suffix != ".md":
            raise PermissionError("Invalid file type.")

        if task_id in ids or target in paths:
            raise ValueError("Duplicate task ID or path.")

        ids.add(task_id)
        paths.add(target)

    return queue
