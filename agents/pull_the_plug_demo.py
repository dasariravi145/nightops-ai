"""Reproducible pull-the-plug subprocess crash and durable resume harness."""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from agents import audit
from agents.contracts import ApprovedScope
from agents.recovery_manager import RecoveryManager
from agents.safety import _is_link_or_reparse, safe_target
from agents.tx_journal import TransactionJournal
from agents.workflow_state import WorkflowStateStore, compute_integrity_sha256
from integrations import budget, control

DEMO_STAGES = ("repo_inspection", "apply_and_verify", "morning_report")
REPO_ROOT = Path(__file__).resolve().parent.parent
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def _validate_task_id(task_id: str) -> str:
    """Validate task_id strictly against path traversal and separator characters."""
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
        raise ValueError("Invalid task_id for pull-the-plug demo.")
    return task_id


def _validate_demo_workspace(workspace: Path) -> Path:
    """Validate that demo workspace is an isolated non-repo directory without symlinks."""
    raw = str(workspace)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise PermissionError("Unsafe demo workspace path.")
    if _is_link_or_reparse(workspace):
        raise PermissionError("Symlinked or junction demo workspace is not allowed.")
    resolved = workspace.resolve()
    if not resolved.is_dir() or _is_link_or_reparse(resolved):
        raise ValueError("Demo workspace must be an existing directory.")
    if resolved == REPO_ROOT or (resolved / ".git").exists() or resolved.parent == resolved:
        raise PermissionError("Pull-the-plug demo requires an isolated non-repository workspace.")
    if resolved == Path.home().resolve():
        raise PermissionError("Pull-the-plug demo cannot execute directly in home root.")
    return resolved


def _safe_demo_child(workspace_root: Path, *parts: str) -> Path:
    """Resolve and validate a demo-owned path inside workspace_root without symlinks."""
    candidate = workspace_root
    for part in parts:
        if not part or part in {".", ".."} or "/" in part or "\\" in part or "\x00" in part:
            raise PermissionError("Unsafe demo path segment.")
        candidate = candidate / part
        if _is_link_or_reparse(candidate):
            raise PermissionError("Symlinks and junctions are not allowed inside demo workspace.")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(workspace_root):
        raise PermissionError("Demo path escapes isolated workspace.")
    if resolved.exists() and resolved.is_file() and resolved.stat().st_nlink != 1:
        raise PermissionError("Hardlinked files are not allowed inside demo workspace.")
    return resolved


def _isolate_demo_runtime(logs: Path) -> None:
    """Keep all demo logs, budget locks, and STOP markers inside the temp workspace."""
    audit.LOG_FILE = logs / "events.jsonl"
    budget.BUDGET_FILE = logs / "ai-budget.json"
    budget.LEDGER_FILE = logs / "ai-budget-ledger.json"
    control.STOP_FILE = logs / "STOP"


def _worker_step_1_and_hang(workspace: Path, task_id: str) -> int:
    """Child process entrypoint: completes stage 1, writes partial tx, then hangs."""
    ws = _validate_demo_workspace(workspace)
    safe_tid = _validate_task_id(task_id)
    logs = _safe_demo_child(ws, "logs")
    logs.mkdir(parents=True, exist_ok=True)
    _isolate_demo_runtime(logs)

    state_file = _safe_demo_child(ws, "logs", "workflow-state.json")
    store = WorkflowStateStore(state_file=state_file, sync_legacy=False)
    session = store.create_session(safe_tid, stages=DEMO_STAGES)

    # Record stage 1 execution marker to verify it never executes twice
    marker = _safe_demo_child(ws, "logs", "stage1_runs.log")
    marker.write_text(
        (marker.read_text(encoding="utf-8") if marker.exists() else "") + "run\n",
        encoding="utf-8",
    )

    # Persist an Omega-compatible checkpoint envelope
    cp_dir = _safe_demo_child(ws, "logs", "omega-checkpoints")
    cp_dir.mkdir(parents=True, exist_ok=True)
    cp_file = _safe_demo_child(ws, "logs", "omega-checkpoints", f"{safe_tid}.checkpoint.json")
    cp_base = {
        "schemaVersion": 1,
        "sessionId": session.session_id,
        "workflowId": "nightops-engineering-workflow",
        "workflowVersion": "1.0.0",
        "taskId": safe_tid,
        "workflowRunId": f"wf_{safe_tid}_demo",
        "checkpointSequence": 1,
        "checkpoint": {
            "phase": "after_superstep",
            "superstep": 1,
            "completedNodeIds": ["input", "repo_inspection"],
            "nextNodeIds": ["apply_and_verify"],
            "state": {"input": {"taskId": safe_tid}},
        },
    }
    cp_base["integritySha256"] = compute_integrity_sha256(cp_base)
    cp_file.write_text(json.dumps(cp_base, indent=2), encoding="utf-8")

    store.mark_stage_completed(
        safe_tid,
        "repo_inspection",
        idempotency_key=f"{safe_tid}:{session.session_id}:repo_inspection:v1",
        agent="investigator",
        omega_run_id=cp_base["workflowRunId"],
        omega_checkpoint_path=str(cp_file.relative_to(ws)),
        checkpoint_sequence=1,
        result_payload={"evidence_files": 2},
    )

    # Start multi-file transaction for stage 2 and mutate disk before crashing
    target_a = safe_target(str(ws), "sandbox/a.md")
    scope = ApprovedScope(
        workspace=str(ws),
        allowed_files=("sandbox/a.md", "sandbox/b.md"),
        allowed_operations=("read", "propose_patch", "apply_patch"),
        requires_human_approval=True,
        approved_by_human=True,
    )
    tx = TransactionJournal(ws)
    proposed = {"sandbox/a.md": "partial-a\n", "sandbox/b.md": "partial-b\n"}
    tx.prepare(
        task_id=safe_tid,
        session_id=session.session_id,
        scope=scope,
        proposed_contents=proposed,
    )
    tx.apply_changes(proposed)

    # Signal parent that partial state is durably on disk, then wait to be terminated
    ready_flag = _safe_demo_child(ws, "logs", "ready_to_kill.flag")
    ready_flag.write_text(target_a.read_text(encoding="utf-8"), encoding="utf-8")
    time.sleep(60)
    return 0


def _worker_resume(workspace: Path, task_id: str) -> int:
    """Second child process entrypoint: recovers partial tx and resumes remaining stages."""
    ws = _validate_demo_workspace(workspace)
    safe_tid = _validate_task_id(task_id)
    logs = _safe_demo_child(ws, "logs")
    logs.mkdir(parents=True, exist_ok=True)
    _isolate_demo_runtime(logs)
    stop_file = _safe_demo_child(ws, "logs", "STOP")
    manager = RecoveryManager(ws, stop_file=stop_file)

    def run_stage(stage: str, _session) -> dict[str, Any]:
        if stage == "repo_inspection":
            marker = _safe_demo_child(ws, "logs", "stage1_runs.log")
            marker.write_text(
                (marker.read_text(encoding="utf-8") if marker.exists() else "") + "run\n",
                encoding="utf-8",
            )
            return {"status": "inspected"}
        if stage == "apply_and_verify":
            return {"status": "applied_and_verified"}
        return {"status": "morning_report_ready"}

    result = manager.resume_stages(safe_tid, run_stage, stages=DEMO_STAGES)
    sys.stdout.write(json.dumps(result, sort_keys=True))
    return 0


def run_pull_the_plug_demo(workspace: Path, task_id: str = "DEMO-001") -> dict[str, Any]:
    """Execute a real child-process termination and durable resume in an isolated workspace."""
    root = _validate_demo_workspace(workspace)
    safe_tid = _validate_task_id(task_id)
    sandbox_dir = _safe_demo_child(root, "sandbox")
    logs_dir = _safe_demo_child(root, "logs")
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)
    sandbox_a = _safe_demo_child(root, "sandbox", "a.md")
    sandbox_a.write_text("original-a\n", encoding="utf-8")

    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT), "PYTHONDONTWRITEBYTECODE": "1"}

    with subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--crash-phase", str(root), safe_tid],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as child:
        flag = _safe_demo_child(root, "logs", "ready_to_kill.flag")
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
        [sys.executable, str(Path(__file__).resolve()), "--resume-phase", str(root), safe_tid],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    resumed_payload = json.loads(resumed_proc.stdout)
    stage1_runs = (
        _safe_demo_child(root, "logs", "stage1_runs.log").read_text(encoding="utf-8").splitlines()
    )
    events_file = _safe_demo_child(root, "logs", "events.jsonl")
    events = [
        json.loads(line)["event"]
        for line in events_file.read_text(encoding="utf-8").splitlines()
    ]
    return {
        "killed_returncode": killed_returncode,
        "resumed": resumed_payload,
        "stage1_execution_count": len(stage1_runs),
        "sandbox_a_after_recovery": _safe_demo_child(root, "sandbox", "a.md").read_text(
            encoding="utf-8"
        ),
        "sandbox_b_exists_after_recovery": _safe_demo_child(root, "sandbox", "b.md").exists(),
        "tx_journal_exists_after_recovery": _safe_demo_child(
            root, "logs", "tx-journal.json"
        ).exists(),
        "events_recorded": events,
        "mode": "deterministic_local_subprocess",
    }


def main(argv: list[str] | None = None) -> int:
    cli_args = sys.argv[1:] if argv is None else argv
    if len(cli_args) != 3:
        return 2
    mode, ws_raw, tid_raw = cli_args
    try:
        if mode == "--crash-phase":
            return _worker_step_1_and_hang(Path(ws_raw), tid_raw)
        if mode == "--resume-phase":
            return _worker_resume(Path(ws_raw), tid_raw)
    except (ValueError, PermissionError, OSError):
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
