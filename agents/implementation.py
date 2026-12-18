"""Approval-gated implementation with rollback."""

from pathlib import Path

from agents.audit import record_event
from agents.journal import clear, prepare, recover
from agents.orchestrator import Orchestrator
from agents.safety import safe_target
from agents.workflow import ROOT, Workflow


def implement(task, workspace, path, content, approved=False):
    if Path(workspace).resolve() != ROOT.resolve():
        raise PermissionError("Unexpected workspace.")

    coordinator = Orchestrator()
    target = safe_target(workspace, path)

    if not approved:
        coordinator.transition_and_record(task, "awaiting_approval")
        return {"status": "awaiting_approval"}

    if target.parent != ROOT / "sandbox":
        raise PermissionError("Only sandbox files are allowed.")
    if target.suffix != ".md":
        raise PermissionError("Only Markdown files are allowed.")

    Workflow().checkpoint()
    prepare(path)

    coordinator.transition_and_record(task, "implementing", approved=True)

    accepted = False

    try:
        Workflow().checkpoint()
        coordinator.apply_change(task, workspace, path, content, approved=True)
        review = coordinator.review_changes(task, workspace, [path])
        if review["status"] != "review_passed":
            return {"status": "blocked", "file": path}

        report = Workflow().verify(task, {"file": path})
        accepted = report["status"] == "completed"
        if not accepted:
            report["status"] = "blocked"
        return report
    finally:
        if accepted:
            clear()
        else:
            recover()

            record_event(task.task_id, "change_rolled_back", "developer", path)
            coordinator.transition_and_record(task, "blocked")
