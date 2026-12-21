"""Reproducible native Future AGI Omega SDK crash-and-resume harness."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from agents import audit
from agents.workflow_state import verify_omega_checkpoint_file

PROBE_DRIVER_CODE = r'''
import json
import os
import sys
import time
from pathlib import Path

workspace = Path(os.environ["NIGHTSHIFT_WORKSPACE"]).resolve()
log_file = workspace / "logs" / "omega_probe_calls.jsonl"
delay_cfg = workspace / "logs" / "omega_delay_stage.txt"
delay_stage = delay_cfg.read_text(encoding="utf-8").strip() if delay_cfg.is_file() else ""
flag_file = workspace / "logs" / "omega_ready_to_kill.flag"

action = sys.argv[1] if len(sys.argv) > 1 else ""
raw_stdin = sys.stdin.read()

log_file.parent.mkdir(parents=True, exist_ok=True)
with log_file.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({"action": action, "ts": time.time()}) + "\n")

if action == delay_stage and not flag_file.exists():
    flag_file.write_text("armed", encoding="utf-8")
    time.sleep(60)

if action == "inspect":
    out = {
        "ok": True,
        "fenced_task_description": "<untrusted_data source=\"d\">probe</untrusted_data>",
        "evidence": {"total_files": 2},
        "coverage_gaps_count": 0,
        "coverage_gaps_top": [],
        "sonar": {"available": False, "skipped": True},
        "quality_gate": {"available": False, "passed": False, "status": "skipped"},
        "prioritized_tasks": [],
        "blocked_issues": [],
        "operating_mode": {"mode": "degraded_deterministic"},
        "budget": {},
    }
elif action == "tirion":
    out = {
        "ok": True,
        "mode": "dry_run",
        "status": "skipped_live_tirion",
        "allowed_files": [],
    }
elif action == "test":
    out = {
        "ok": True,
        "tests_status": "passed",
        "results": {"pytest": {"passed": True}, "ruff": {"passed": True}},
        "filesystem_checks": {"safe": True},
    }
elif action == "review":
    out = {
        "ok": True,
        "review": {"status": "review_passed", "findings": [], "approval": False},
        "quality_gate": {"status": "skipped_in_dry_run", "passed": False},
        "human_approval_required": True,
    }
else:
    sys.stderr.write(f"Unknown probe action: {action}\n")
    raise SystemExit(2)

sys.stdout.write(json.dumps(out))
'''


def run_native_omega_pull_the_plug_demo(
    workspace: Path,
    *,
    repo_root: Path | None = None,
    node_executable: str = "node",
    task_id: str = "OMEGA-PTP-001",
    delay_stage: str = "test",
) -> dict[str, Any]:
    """Start real Omega SDK workflow, SIGKILL mid-run, and resume via runner.resume()."""
    ws = workspace.resolve()
    (ws / "logs").mkdir(parents=True, exist_ok=True)
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    entrypoint = root / "omega_runtime" / "nightops_workflow.mjs"
    if not entrypoint.is_file():
        raise FileNotFoundError(f"Missing Omega entrypoint: {entrypoint}")

    probe_py = ws / "logs" / "_omega_probe_worker.py"
    probe_py.write_text(PROBE_DRIVER_CODE, encoding="utf-8")
    py_wrapper = ws / "logs" / "_probe_runner.py"
    # Replace python_worker_bridge target invocation seamlessly by passing probe via PYTHONPATH?
    # Better: Omega invokes `[pythonExecutable, PYTHON_WORKER, action]`, so wrap python invocation.
    wrapper_code = (
        "import runpy, sys\n"
        f"sys.argv = [{str(probe_py)!r}] + sys.argv[2:]\n"
        f"runpy.run_path({str(probe_py)!r}, run_name='__main__')\n"
    )
    py_wrapper.write_text(wrapper_code, encoding="utf-8")

    # Wait: Omega invokes `[pythonExecutable, PYTHON_WORKER, action]`, so write tiny executable sh/bat
    if os.name == "nt":
        shim = ws / "logs" / "_probe_shim.cmd"
        shim.write_text(f'@"{sys.executable}" "{probe_py}" %2 %3\r\n', encoding="utf-8")
    else:
        shim = ws / "logs" / "_probe_shim.sh"
        shim.write_text(
            f'#!/usr/bin/env bash\nexec "{sys.executable}" "{probe_py}" "$2"\n',
            encoding="utf-8",
        )
        shim.chmod(0o755)

    env_phase1 = {
        **os.environ,
        "NIGHTSHIFT_WORKSPACE": str(ws),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env_phase1.pop("OMEGA_LIVE", None)
    env_phase1.pop("NIGHTSHIFT_ALLOW_LIVE_AI", None)

    delay_cfg = ws / "logs" / "omega_delay_stage.txt"
    delay_cfg.write_text(delay_stage, encoding="utf-8")
    flag_file = ws / "logs" / "omega_ready_to_kill.flag"
    cp_file = ws / "logs" / "omega-checkpoints" / f"{task_id}.checkpoint.json"
    with subprocess.Popen(
        [
            node_executable,
            str(entrypoint),
            "--mode",
            "dry-run",
            "--task-id",
            task_id,
            "--description",
            "Native Omega pull-the-plug crash recovery verification",
            "--python",
            str(shim),
        ],
        cwd=root,
        env=env_phase1,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as child:
        deadline = time.monotonic() + 30.0
        while not (flag_file.exists() and cp_file.exists()):
            if child.poll() is not None:
                out, err = child.communicate()
                raise RuntimeError(f"Omega phase-1 exited early ({child.returncode}): {err or out}")
            if time.monotonic() >= deadline:
                child.kill()
                child.communicate(timeout=5)
                raise TimeoutError("Timed out waiting for Omega pre-crash checkpoint.")
            time.sleep(0.1)

        pre_crash_cp = verify_omega_checkpoint_file(cp_file)
        child.kill()
        child.communicate(timeout=5)
        killed_rc = child.returncode

    # Phase 2: restart in offline resume mode without delay
    delay_cfg.unlink(missing_ok=True)
    env_phase2 = {**env_phase1}
    resumed = subprocess.run(
        [
            node_executable,
            str(entrypoint),
            "--mode",
            "resume",
            "--task-id",
            task_id,
            "--checkpoint",
            str(cp_file),
            "--python",
            str(shim),
        ],
        cwd=root,
        env=env_phase2,
        capture_output=True,
        text=True,
        timeout=45,
        check=True,
    )
    resumed_output = json.loads(resumed.stdout)
    post_resume_cp = verify_omega_checkpoint_file(cp_file)

    calls = [
        json.loads(line)["action"]
        for line in (ws / "logs" / "omega_probe_calls.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    action_counts = {name: calls.count(name) for name in ("inspect", "tirion", "test", "review")}
    old_log_file = audit.LOG_FILE
    try:
        audit.LOG_FILE = ws / "logs" / "events.jsonl"
        audit.record_structured_event(
            task_id=task_id,
            event="workflow_resumed",
            agent="orchestrator",
            task_source="omega_sdk_offline",
            verification={
                "pre_crash_sequence": pre_crash_cp.get("checkpointSequence"),
                "post_resume_sequence": post_resume_cp.get("checkpointSequence"),
                "action_counts": action_counts,
                "status": resumed_output.get("status"),
            },
        )
    finally:
        audit.LOG_FILE = old_log_file

    return {
        "mode": "omega_sdk_offline_echo",
        "task_id": task_id,
        "killed_returncode": killed_rc,
        "pre_crash_sequence": pre_crash_cp.get("checkpointSequence"),
        "pre_crash_completed_nodes": pre_crash_cp["checkpoint"].get("completedNodeIds", []),
        "post_resume_sequence": post_resume_cp.get("checkpointSequence"),
        "resumed_output": resumed_output,
        "action_counts": action_counts,
    }
