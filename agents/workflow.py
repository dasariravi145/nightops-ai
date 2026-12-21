"""NIGHTOPS AI autonomous engineering workflow."""

import subprocess
from pathlib import Path

try:
    from requests.exceptions import RequestException
except ImportError:  # pragma: no cover - optional in bare stdlib dev environments
    class RequestException(OSError):
        """Fallback exception type when requests is not installed."""

from agents.audit import record_event
from agents.investigator import Investigator
from agents.orchestrator import Orchestrator, Task
from agents.tester import Tester
from integrations.control import checkpoint
from integrations.omega import run_omega
from integrations.recovery import run_with_retry
from integrations.sonar import SonarAdapter
from integrations.tirion import run_tirion

ROOT = Path(__file__).resolve().parent.parent
STOP_FILE = ROOT / "logs" / "STOP"


class WorkflowStopped(RuntimeError):
    """Raised when an operator requests a safe stop."""


class Workflow:
    """Coordinate bounded engineering tasks."""

    def __init__(self):
        self.orchestrator = Orchestrator()

    def checkpoint(self):
        if STOP_FILE.exists():
            raise WorkflowStopped("Operator stop requested.")
        checkpoint()

    def stage(self, task, status):
        self.checkpoint()
        self.orchestrator.transition_and_record(task, status)

    def log(self, task, agent, event, details=""):
        record_event(task.task_id, event, agent, details)

    def execute(self, task: Task) -> dict:
        self.orchestrator.validate_task(task)
        report = {"task_id": task.task_id}

        try:
            self.stage(task, "investigating")
            inventory = Investigator().inspect(str(ROOT))
            report["file_count"] = inventory["file_count"]
            self.log(task, "investigator", "inspection_completed", str(inventory["file_count"]))

            self.checkpoint()
            report["stage"] = "omega"
            analysis = run_with_retry(
                run_omega,
                f"Task: {task.description}\n"
                f"Repository file count: {inventory['file_count']}\n"
                "Suggest practical repository health checks.",
            )
            report["analysis"] = analysis["answer"]
            self.log(task, "investigator", "omega_completed")

            self.checkpoint()
            report["stage"] = "tirion"
            plan = run_with_retry(
                run_tirion,
                f"Task: {task.description}\n"
                f"Analysis: {analysis['answer']}\n"
                "Prepare a read-only engineering plan. "
                "Do not use tools or modify files.",
            )
            if not plan.strip():
                raise RuntimeError("Tirion returned an empty plan.")

            report["plan"] = plan
            self.log(task, "developer", "tirion_plan_completed")

            return self.verify(task, report)

        except WorkflowStopped:
            self.orchestrator.transition_and_record(task, "blocked")
        except (
            RuntimeError,
            OSError,
            ValueError,
            KeyError,
            subprocess.SubprocessError,
            RequestException,
        ) as exc:
            self.log(
                task,
                "orchestrator",
                "execution_failed",
                f"{report.get('stage', 'workflow')}: "
                f"{type(exc).__name__}; "
                f"exit_code={getattr(exc, 'returncode', 'n/a')}",
            )
            self.orchestrator.transition_and_record(task, "failed")

        report["status"] = task.status
        return report

    def verify(self, task, report):
        self.stage(task, "testing")
        checks = Tester().run_checks(str(ROOT))
        report["tests"] = checks["status"]
        self.log(task, "tester", "checks_completed", checks["status"])

        if checks["status"] != "passed":
            self.orchestrator.transition_and_record(task, "failed")
        else:
            self.stage(task, "reviewing")
            quality = SonarAdapter().analyze()
            report["quality_gate"] = quality["status"]
            self.log(task, "reviewer", "sonar_quality_gate", quality["status"])

            self.checkpoint()
            status = "completed" if quality["status"] == "passed" else "blocked"
            self.orchestrator.transition_and_record(task, status)

        report["status"] = task.status
        return report

    def coordinate_with_omega(
        self,
        task: Task,
        *,
        approved_files: tuple[str, ...] = (),
        mode: str = "dry-run",
    ) -> dict:
        """Delegate workflow coordination to the Omega runtime bridge with persistent state."""
        from integrations.omega_bridge import run_omega_coordinated_workflow

        self.orchestrator.validate_task(task)
        self.checkpoint()
        self.stage(task, "investigating")
        result = run_omega_coordinated_workflow(
            task.task_id,
            task.description,
            approved_files=approved_files,
            mode=mode,
        )
        if result["omega_output"].get("status") == "waiting":
            self.orchestrator.transition_and_record(task, "awaiting_approval")
        return result
