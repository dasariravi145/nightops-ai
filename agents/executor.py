"""Execute approved documentation tasks."""

from agents.evidence import collect_evidence
from agents.implementation import implement
from agents.orchestrator import Task
from agents.workflow import ROOT, Workflow
from integrations.omega import run_omega
from integrations.recovery import run_with_retry
from integrations.tirion import run_tirion


def execute_task(item):
    task = Task(
        task_id=item["id"],
        description=item["description"],
        requires_human_approval=True,
    )

    if item.get("approved") is not True:
        return {"status": "awaiting_approval"}

    workflow = Workflow()
    workflow.stage(task, "investigating")
    evidence = collect_evidence(str(ROOT))
    workflow.log(task, "investigator", "evidence_collected", evidence)

    analysis = run_with_retry(
        run_omega,
        f"Analyze this engineering task: {task.description}.\n"
        f"Measured repository evidence: {evidence}\n"
        "Do not invent findings. Do not use tools or modify files.",
    )
    workflow.log(task, "investigator", "omega_completed")

    workflow.checkpoint()

    content = run_with_retry(
        run_tirion,
        f"Task: {task.description}\n"
        f"Evidence: {evidence}\n"
        f"Analysis: {analysis['answer']}\n"
        "Return the completed Markdown report, not an execution plan. "
        "Include concrete findings supported by supplied evidence. "
        "Do not return XML planning tags or invented measurements. "
        "Do not use tools or modify files.",
    )

    if not content.strip():
        raise RuntimeError("Empty document generated.")

    planning_tags = (
        "<objective>",
        "<prompted_by>",
        "<acceptance_criteria>",
        "<steps>",
    )

    if any(tag in content.lower() for tag in planning_tags):
        raise ValueError("Planning output is not a completed report.")

    workflow.log(task, "developer", "tirion_completed")
    workflow.checkpoint()

    return implement(
        task,
        str(ROOT),
        item["path"],
        content,
        approved=True,
    )
