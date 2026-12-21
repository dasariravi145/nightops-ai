"""NIGHTOPS AI workflow coordinator."""

from dataclasses import dataclass

from agents.contracts import AgentHandoffContract, ApprovedScope, HandoffEvidence

AGENTS = {
    "orchestrator",
    "investigator",
    "developer",
    "tester",
    "reviewer",
}

AGENT_RESPONSIBILITIES = {
    "orchestrator": "Coordinate workflow, scheduling, handoffs, state, and morning report.",
    "investigator": "Consume repo and SonarQube evidence and identify actionable issues.",
    "developer": "Prepare restricted engineering tasks for the Tirion coding worker.",
    "tester": "Invoke deterministic pytest, ruff, and security regression checks.",
    "reviewer": "Evaluate security, test outcomes, quality gates, and approval requirements.",
}

STATUSES = {
    "pending",
    "investigating",
    "awaiting_approval",
    "implementing",
    "testing",
    "reviewing",
    "completed",
    "failed",
    "blocked",
}


@dataclass
class Task:
    task_id: str
    description: str
    assigned_agent: str = "orchestrator"
    status: str = "pending"
    requires_human_approval: bool = False


class Orchestrator:
    """Validates tasks and controls workflow transitions."""

    def validate_task(self, task: Task) -> None:
        if not task.task_id.strip() or not task.description.strip():
            raise ValueError("Task ID and description are required.")
        if task.assigned_agent not in AGENTS:
            raise ValueError("Unknown agent.")
        if task.status not in STATUSES:
            raise ValueError("Unknown task status.")

    def transition(self, task: Task, new_status: str, approved: bool = False) -> Task:
        self.validate_task(task)

        if new_status not in STATUSES:
            raise ValueError("Unknown task status.")

        if new_status == "implementing" and task.requires_human_approval and not approved:
            task.status = "awaiting_approval"
            return task

        task.status = new_status
        return task

    def transition_and_record(
        self, task: Task, new_status: str, approved: bool = False
    ) -> Task:
        """Change task status and record the actual transition."""
        from agents.audit import record_event

        previous_status = task.status
        self.transition(task, new_status, approved)

        if task.status != previous_status:
            record_event(
                task_id=task.task_id,
                event="status_changed",
                agent="orchestrator",
                details=f"{previous_status} -> {task.status}",
            )

        return task

    def review_changes(self, task, workspace, changed_files):
        """Run an independent review and record its result."""
        from agents.audit import record_event
        from agents.reviewer import Reviewer

        self.transition_and_record(task, "reviewing")
        result = Reviewer().review(workspace, changed_files)

        record_event(
            task_id=task.task_id,
            event="code_reviewed",
            agent="reviewer",
            details=result["status"],
        )
        return result
    def apply_change(self, task, workspace, relative_path, content, approved=False):
        """Apply a code change through the approval-gated Developer."""
        from agents.audit import record_event
        from agents.developer import Developer

        result = Developer().write_file(
            workspace, relative_path, content, approved
        )

        record_event(
            task_id=task.task_id,
            event="code_changed",
            agent="developer",
            details=result["file"],
        )
        return result

    def create_handoff_contract(
        self,
        task: Task,
        *,
        session_id: str,
        from_agent: str,
        to_agent: str,
        stage: str,
        workspace: str,
        allowed_files: tuple[str, ...] = (),
        allowed_operations: tuple[str, ...] = ("read", "analyze"),
        evidence: tuple[HandoffEvidence, ...] = (),
        model_suggestions: tuple[str, ...] = (),
        trusted_decision: dict | None = None,
    ) -> AgentHandoffContract:
        """Build and strictly validate a structured handoff contract between agents."""
        self.validate_task(task)
        contract = AgentHandoffContract(
            contract_id=f"{task.task_id}-{stage}",
            task_id=task.task_id,
            session_id=session_id,
            from_agent=from_agent,
            to_agent=to_agent,
            stage=stage,
            idempotency_key=f"{task.task_id}:{session_id}:{stage}:v1",
            approved_scope=ApprovedScope(
                workspace=workspace,
                allowed_files=allowed_files,
                allowed_operations=allowed_operations,
                requires_human_approval=True,
                approved_by_human=False,
            ),
            evidence=evidence,
            status="pending",
            model_suggestions=model_suggestions,
            trusted_decision=trusted_decision
            or {"trust_level": "trusted_runtime", "requires_human_approval": True},
        )
        contract.validate()
        return contract
