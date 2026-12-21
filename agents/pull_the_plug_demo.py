"""Reproducible pull-the-plug subprocess crash and durable resume harness."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from agents import audit
from agents.contracts import ApprovedScope
from agents.recovery_manager import RecoveryManager
from agents.tx_journal import TransactionJournal
from agents.workflow_state import WorkflowStateStore, compute_integrity_sha256
from integrations import budget, control

DEMO_STAGES = ("repo_inspection", "apply_and_verify", "morning_report")


def _isolate_demo_runtime(logs: Path) -> None:
    """Keep all demo logs, budget locks, and STOP markers inside the temp workspace."""
    audit.LOG_FILE = logs / "events.jsonl"
    budget.BUDGET_FILE = logs / "ai-budget.json"
    budget.LEDGER_FILE = logs / "ai-budget-ledger.json"
    control.STOP_FILE = logs / "STOP"


def _worker_step_1_and_hang(workspace: Path, task_id: str) -> int:
    """Child process entrypoint: completes stage 1, writes partial tx, then hangs."""
    logs = workspace / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    _isolate_demo_runtime(logs)

    store = WorkflowStateStore(state_file=logs / "workflow-state.json", sync_legacy=False)
    session = store.create_session(task_id, stages=DEMO_STAGES)

    # Record stage 1 execution marker to verify it never executes twice
    marker = logs / "stage1_runs.log"
    marker.write_text(
        (marker.read_text(encoding="utf-8") if marker.exists() else "") + "run\n",
        encoding="utf-8",
    )

    # Persist an Omega-compatible checkpoint envelope
    cp_file = logs / "omega-checkpoints" / f"{task_id}.checkpoint.json"
    cp_file.parent.mkdir(parents=True, exist_ok=True)
    cp_base = {
        "schemaVersion": 1,
        "sessionId": session.session_id,
        "workflowId": "nightops-engineering-workflow",
        "workflowVersion": "1.0.0",
        "taskId": task_id,
        "workflowRunId": f"wf_{task_id}_demo",
        "checkpointSequence": 1,
        "checkpoint": {
            "phase": "after_superstep",
            "superstep": 1,
            "completedNodeIds": ["input", "repo_inspection"],
            "nextNodeIds": ["apply_and_verify"],
            "state": {"input": {"taskId": task_id}},
        },
    }
    cp_base["integritySha256"] = compute_integrity_sha256(cp_base)
    cp_file.write_text(json.dumps(cp_base, indent=2), encoding="utf-8")

    store.mark_stage_completed(
        task_id,
        "repo_inspection",
        idempotency_key=f"{task_id}:{session.session_id}:repo_inspection:v1",
        agent="investigator",
        omega_run_id=cp_base["workflowRunId"],
        omega_checkpoint_path=str(cp_file.relative_to(workspace)),
        checkpoint_sequence=1,
        result_payload={"evidence_files": 2},
    )

    # Start multi-file transaction for stage 2 and mutate disk before crashing
    target_a = workspace / "sandbox" / "a.md"
    scope = ApprovedScope(
        workspace=str(workspace),
        allowed_files=("sandbox/a.md", "sandbox/b.md"),
        allowed_operations=("read", "propose_patch", "apply_patch"),
        requires_human_approval=True,
        approved_by_human=True,
    )
    tx = TransactionJournal(workspace)
    proposed = {"sandbox/a.md": "partial-a\n", "sandbox/b.md": "partial-b\n"}
    tx.prepare(
        task_id=task_id,
        session_id=session.session_id,
        scope=scope,
        proposed_contents=proposed,
    )
    tx.apply_changes(proposed)

    # Signal parent that partial state is durably on disk, then wait to be terminated
    (logs / "ready_to_kill.flag").write_text(target_a.read_text(encoding="utf-8"), encoding="utf-8")
    time.sleep(60)
    return 0


def _worker_resume(workspace: Path, task_id: str) -> int:
    """Second child process entrypoint: recovers partial tx and resumes remaining stages."""
    logs = workspace / "logs"
    _isolate_demo_runtime(logs)
    manager = RecoveryManager(workspace, stop_file=logs / "STOP")

    def run_stage(stage: str, _session) -> dict[str, Any]:
        if stage == "repo_inspection":
            marker = logs / "stage1_runs.log"
            marker.write_text(
                (marker.read_text(encoding="utf-8") if marker.exists() else "") + "run\n",
                encoding="utf-8",
            )
            return {"status": "inspected"}
        if stage == "apply_and_verify":
            return {"status": "applied_and_verified"}
        return {"status": "morning_report_ready"}

    result = manager.resume_stages(task_id, run_stage, stages=DEMO_STAGES)
    sys.stdout.write(json.dumps(result, sort_keys=True))
    return 0


def run_pull_the_plug_demo(workspace: Path, task_id: str = "DEMO-001") -> dict[str, Any]:
    """Execute a real child-process termination and durable resume in an isolated workspace."""
    root = workspace.resolve()
    (root / "sandbox").mkdir(parents=True, exist_ok=True)
    (root / "logs").mkdir(parents=True, exist_ok=True)
    (root / "sandbox" / "a.md").write_text("original-a\n", encoding="utf-8")

    repo_root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(repo_root), "PYTHONDONTWRITEBYTECODE": "1"}

    with subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--crash-phase", str(root), task_id],
        cwd=repo_root,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as child:
        flag = root / "logs" / "ready_to_kill.flag"
        deadline = time.monotonic() + 15.0
        while not flag.exists():
            if child.poll() is not None:
                out, err = child.communicate()
                raise RuntimeError(
                    f"Crash-phase child exited early ({child.returncode}): {err or out}"
                )
            if time.monotonic() >= deadline:
                child.kill()
                child.communicate(timeout=5)
                raise TimeoutError("Timed out waiting for crash-phase child checkpoint.")
            time.sleep(0.05)

        # Simulate unexpected power-off / process kill mid-stage
        child.kill()
        child.communicate(timeout=5)
        killed_returncode = child.returncode

    resumed_proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--resume-phase", str(root), task_id],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    resumed_payload = json.loads(resumed_proc.stdout)
    stage1_runs = (root / "logs" / "stage1_runs.log").read_text(encoding="utf-8").splitlines()
    events = [
        json.loads(line)["event"]
        for line in (root / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    return {
        "killed_returncode": killed_returncode,
        "resumed": resumed_payload,
        "stage1_execution_count": len(stage1_runs),
        "sandbox_a_after_recovery": (root / "sandbox" / "a.md").read_text(encoding="utf-8"),
        "sandbox_b_exists_after_recovery": (root / "sandbox" / "b.md").exists(),
        "tx_journal_exists_after_recovery": (root / "logs" / "tx-journal.json").exists(),
        "events_recorded": events,
        "mode": "deterministic_local_subprocess",
    }


def main() -> int:
    if len(sys.argv) != 4:
        return 2
    mode, ws, tid = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
    if mode == "--crash-phase":
        return _worker_step_1_and_hang(ws, tid)
    if mode == "--resume-phase":
        return _worker_resume(ws, tid)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
