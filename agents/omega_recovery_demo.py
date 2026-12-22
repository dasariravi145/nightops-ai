"""Reproducible native Future AGI Omega SDK crash-and-resume harness."""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agents import audit
from agents.platform_compat import resolve_node_executable
from agents.pull_the_plug_demo import _safe_demo_child, _validate_demo_workspace, _validate_task_id
from agents.recovery_telemetry import record_recovery_telemetry
from agents.safety import _is_link_or_reparse
from agents.workflow_state import compute_integrity_sha256, verify_omega_checkpoint_file

REPO_ROOT = Path(__file__).resolve().parent.parent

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
    fh.write(
        json.dumps(
            {
                "action": action,
                "ts": time.time(),
                "pid": os.getpid(),
                "ppid": os.getppid(),
            }
        )
        + "\n"
    )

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


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _prepare_probe_environment(ws: Path, root: Path, *, task_id: str, delay_stage: str) -> tuple[Path, Path, Path, Path, Path]:
    (ws / "logs").mkdir(parents=True, exist_ok=True)
    entrypoint = root / "omega_runtime" / "nightops_workflow.mjs"
    if not entrypoint.is_file():
        raise FileNotFoundError(f"Missing Omega entrypoint: {entrypoint}")

    probe_py = ws / "logs" / "_omega_probe_worker.py"
    probe_py.write_text(PROBE_DRIVER_CODE, encoding="utf-8")
    py_wrapper = ws / "logs" / "_probe_runner.py"
    wrapper_code = (
        "import runpy, sys\n"
        f"sys.argv = [{str(probe_py)!r}] + sys.argv[2:]\n"
        f"runpy.run_path({str(probe_py)!r}, run_name='__main__')\n"
    )
    py_wrapper.write_text(wrapper_code, encoding="utf-8")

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

    delay_cfg = ws / "logs" / "omega_delay_stage.txt"
    delay_cfg.write_text(delay_stage, encoding="utf-8")
    flag_file = ws / "logs" / "omega_ready_to_kill.flag"
    cp_file = ws / "logs" / "omega-checkpoints" / f"{task_id}.checkpoint.json"
    return entrypoint, shim, delay_cfg, flag_file, cp_file


def _verify_owned_worker_process(pid: int, *, task_id: str, ws: Path, expected_uid: int | None) -> None:
    """Fail closed unless OS process is verified as this demo's owned Omega worker."""
    if type(pid) is not int or pid <= 0:
        raise PermissionError("Invalid worker PID; refusing termination.")
    if os.name == "posix":
        proc_dir = Path(f"/proc/{pid}")
        if not proc_dir.is_dir():
            raise ProcessLookupError(f"Owned worker PID {pid} is no longer running.")
        if expected_uid is not None and proc_dir.stat().st_uid != expected_uid:
            raise PermissionError("Refusing to terminate process owned by a different user.")
        cmdline_raw = (proc_dir / "cmdline").read_bytes().decode("utf-8", errors="replace")
        if "nightops_workflow.mjs" not in cmdline_raw or task_id not in cmdline_raw:
            raise PermissionError("Process cmdline mismatch; refusing arbitrary PID termination.")


def _terminate_owned_pid(pid: int, *, pgid: int | None = None) -> tuple[int, bool]:
    """Terminate verified owned worker and confirm exit."""
    if os.name == "posix":
        try:
            if isinstance(pgid, int) and pgid > 0:
                os.killpg(pgid, signal.SIGKILL)
            else:
                os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return -9, True
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                waited_pid, status = os.waitpid(pid, os.WNOHANG)
                if waited_pid == pid:
                    return -(os.WTERMSIG(status)) if os.WIFSIGNALED(status) else os.WEXITSTATUS(status), True
            except ChildProcessError:
                pass
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return -9, True
            time.sleep(0.05)
        return -9, False
    raise NotImplementedError("Isolated PID termination helper requires POSIX.")


def _read_probe_actions(ws: Path) -> tuple[dict[str, int], list[int]]:
    probe_log = ws / "logs" / "omega_probe_calls.jsonl"
    if not probe_log.is_file():
        return {"inspect": 0, "tirion": 0, "test": 0, "review": 0}, []
    entries = [
        json.loads(line)
        for line in probe_log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    actions = [e.get("action") for e in entries if isinstance(e, dict)]
    ppids: list[int] = []
    for e in entries:
        ppid = e.get("ppid") if isinstance(e, dict) else None
        if isinstance(ppid, int) and ppid > 0 and ppid not in ppids:
            ppids.append(ppid)
    counts = {name: actions.count(name) for name in ("inspect", "tirion", "test", "review")}
    return counts, ppids


def _resolve_trusted_publish_workspace(
    publish_workspace: Path | None,
    *,
    owned_record: dict[str, Any] | None = None,
) -> Path | None:
    """Never derive a publish destination from untrusted owned-worker.json file content."""
    if publish_workspace is None:
        return None
    raw = str(publish_workspace)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise PermissionError("Unsafe publish workspace path.")
    if _is_link_or_reparse(publish_workspace):
        raise PermissionError("Symlinked or junction publish workspace is not allowed.")
    resolved = Path(os.path.realpath(publish_workspace))
    if not resolved.is_dir() or resolved.parent == resolved:
        raise PermissionError("Publish workspace must be an existing non-root directory.")
    if owned_record is not None:
        recorded = owned_record.get("publish_workspace")
        if recorded is not None and str(recorded) != str(resolved):
            raise PermissionError("owned-worker.json publish_workspace binding mismatch.")
    return resolved


def _publish_telemetry_if_requested(
    publish_workspace: Path | None,
    record: dict[str, Any],
) -> None:
    trusted_pub = _resolve_trusted_publish_workspace(publish_workspace)
    if trusted_pub is not None:
        record_recovery_telemetry(trusted_pub, record)


def _base_telemetry_record(
    *,
    recovery_id: str,
    task_id: str,
    lifecycle_state: str,
    workflow_id: str = "nightops-engineering-workflow",
    workflow_run_id: str | None = None,
    demo_workspace: str = "",
) -> dict[str, Any]:
    return {
        "recovery_id": recovery_id,
        "task_id": task_id,
        "workflow_id": workflow_id,
        "workflow_run_id": workflow_run_id,
        "recovery_mode": "native_omega_offline_recovery",
        "lifecycle_state": lifecycle_state,
        "demo_workspace": demo_workspace,
        "mocked": False,
        "verified": False,
        "termination_confirmed": False,
        "no_duplicate_stage_execution": False,
    }


def _resolve_node_arg(node_executable: str) -> str:
    if node_executable != "node":
        return node_executable
    try:
        return str(resolve_node_executable())
    except FileNotFoundError:
        return node_executable


def start_native_omega_recovery_phase(
    workspace: Path,
    *,
    repo_root: Path | None = None,
    node_executable: str = "node",
    task_id: str = "OMEGA-PTP-001",
    delay_stage: str = "test",
    publish_workspace: Path | None = None,
) -> dict[str, Any]:
    """Start isolated Omega worker, wait for durable pre-crash checkpoint, and keep owned worker paused."""
    ws = _validate_demo_workspace(workspace)
    safe_tid = _validate_task_id(task_id)
    node_executable = _resolve_node_arg(node_executable)
    root = (repo_root or REPO_ROOT).resolve()
    entrypoint, shim, _delay_cfg, flag_file, cp_file = _prepare_probe_environment(
        ws, root, task_id=safe_tid, delay_stage=delay_stage
    )
    recovery_id = f"rec-{safe_tid}-{uuid4().hex[:8]}"
    started_at = _utc_now_iso()
    env_phase1 = {
        **os.environ,
        "NIGHTSHIFT_WORKSPACE": str(ws),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env_phase1.pop("OMEGA_LIVE", None)
    env_phase1.pop("NIGHTSHIFT_ALLOW_LIVE_AI", None)

    _publish_telemetry_if_requested(
        publish_workspace,
        {
            **_base_telemetry_record(
                recovery_id=recovery_id,
                task_id=safe_tid,
                lifecycle_state="running",
                demo_workspace=str(ws),
            ),
            "worker_startup_at": started_at,
        },
    )

    stdout_path = _safe_demo_child(ws, "logs", "phase1_stdout.log")
    stderr_path = _safe_demo_child(ws, "logs", "phase1_stderr.log")
    popen_kwargs: dict[str, Any] = {
        "cwd": root,
        "env": env_phase1,
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    with stdout_path.open("w", encoding="utf-8") as out_f, stderr_path.open("w", encoding="utf-8") as err_f:
        child = subprocess.Popen(
            [
                node_executable,
                str(entrypoint),
                "--mode",
                "dry-run",
                "--task-id",
                safe_tid,
                "--description",
                "Native Omega pull-the-plug crash recovery verification",
                "--python",
                str(shim),
            ],
            stdout=out_f,
            stderr=err_f,
            **popen_kwargs,
        )

    deadline = time.monotonic() + 30.0
    while not (flag_file.exists() and cp_file.exists()):
        if child.poll() is not None:
            raise RuntimeError(f"Omega phase-1 exited early ({child.returncode}).")
        if time.monotonic() >= deadline:
            child.kill()
            raise TimeoutError("Timed out waiting for Omega pre-crash checkpoint.")
        time.sleep(0.1)

    pre_cp = verify_omega_checkpoint_file(cp_file)
    cp_saved_at = _utc_now_iso()
    pgid = os.getpgid(child.pid) if hasattr(os, "getpgid") and os.name == "posix" else None
    uid = os.getuid() if hasattr(os, "getuid") else None
    owned = {
        "schema_version": 1,
        "recovery_id": recovery_id,
        "task_id": safe_tid,
        "demo_dir": str(ws),
        "publish_workspace": str(publish_workspace.resolve()) if publish_workspace else None,
        "node_executable": node_executable,
        "repo_root": str(root),
        "original_pid": child.pid,
        "original_pgid": pgid,
        "uid": uid,
        "workflow_run_id": pre_cp.get("workflowRunId"),
        "pre_checkpoint_sequence": int(pre_cp.get("checkpointSequence") or 0),
        "pre_completed_nodes": list(pre_cp["checkpoint"].get("completedNodeIds") or []),
        "pre_next_nodes": list(pre_cp["checkpoint"].get("nextNodeIds") or []),
        "delay_stage": delay_stage,
        "worker_startup_at": started_at,
        "worker_startup_mono": time.monotonic(),
        "checkpoint_saved_at": cp_saved_at,
        "lifecycle_state": "checkpoint_saved",
    }
    owned["integrity_sha256"] = compute_integrity_sha256(owned)
    owned_file = _safe_demo_child(ws, "logs", "owned-worker.json")
    owned_file.write_text(json.dumps(owned, indent=2, sort_keys=True), encoding="utf-8")

    snapshot_rec = {
        **_base_telemetry_record(
            recovery_id=recovery_id,
            task_id=safe_tid,
            workflow_run_id=str(pre_cp.get("workflowRunId") or ""),
            lifecycle_state="checkpoint_saved",
            demo_workspace=str(ws),
        ),
        "original_pid": child.pid,
        "worker_startup_at": started_at,
        "checkpoint_saved_at": cp_saved_at,
        "pre_checkpoint_sequence": owned["pre_checkpoint_sequence"],
        "completed_nodes_before_crash": owned["pre_completed_nodes"],
        "interrupted_stage": delay_stage,
    }
    _publish_telemetry_if_requested(publish_workspace, snapshot_rec)
    return owned


def interrupt_native_omega_recovery_phase(
    workspace: Path,
    *,
    publish_workspace: Path | None = None,
) -> dict[str, Any]:
    """Terminate only the verified owned worker inside workspace and verify checkpoint durability."""
    ws = _validate_demo_workspace(workspace)
    owned_file = _safe_demo_child(ws, "logs", "owned-worker.json")
    if not owned_file.is_file():
        raise FileNotFoundError("No owned-worker.json found; run 'start' phase first.")
    owned = json.loads(owned_file.read_text(encoding="utf-8"))
    if owned.get("integrity_sha256") != compute_integrity_sha256(owned):
        raise ValueError("owned-worker.json integrity verification failed; refusing action.")
    if str(owned.get("demo_dir")) != str(ws):
        raise PermissionError("owned-worker.json workspace mismatch.")

    safe_tid = _validate_task_id(str(owned["task_id"]))
    orig_pid = int(owned["original_pid"])
    _verify_owned_worker_process(
        orig_pid,
        task_id=safe_tid,
        ws=ws,
        expected_uid=owned.get("uid"),
    )
    cp_file = _safe_demo_child(ws, "logs", "omega-checkpoints", f"{safe_tid}.checkpoint.json")
    pre_cp = verify_omega_checkpoint_file(cp_file)
    interrupted_at = _utc_now_iso()
    interrupted_mono = time.monotonic()
    killed_rc, confirmed = _terminate_owned_pid(orig_pid, pgid=owned.get("original_pgid"))
    confirmed_at = _utc_now_iso()
    if not confirmed:
        raise RuntimeError(f"Failed to confirm termination of owned worker PID {orig_pid}.")

    owned.update(
        {
            "killed_returncode": killed_rc,
            "termination_confirmed": True,
            "interrupted_at": interrupted_at,
            "interrupted_mono": interrupted_mono,
            "termination_confirmed_at": confirmed_at,
            "lifecycle_state": "interrupted",
        }
    )
    owned["integrity_sha256"] = compute_integrity_sha256(owned)
    owned_file.write_text(json.dumps(owned, indent=2, sort_keys=True), encoding="utf-8")

    pub_ws = _resolve_trusted_publish_workspace(publish_workspace, owned_record=owned)
    _publish_telemetry_if_requested(
        pub_ws,
        {
            **_base_telemetry_record(
                recovery_id=str(owned["recovery_id"]),
                task_id=safe_tid,
                workflow_run_id=str(pre_cp.get("workflowRunId") or ""),
                lifecycle_state="interrupted",
                demo_workspace=str(ws),
            ),
            "original_pid": orig_pid,
            "worker_startup_at": owned.get("worker_startup_at"),
            "checkpoint_saved_at": owned.get("checkpoint_saved_at"),
            "interrupted_at": interrupted_at,
            "termination_confirmed": True,
            "termination_confirmed_at": confirmed_at,
            "killed_returncode": killed_rc,
            "pre_checkpoint_sequence": owned.get("pre_checkpoint_sequence"),
            "completed_nodes_before_crash": owned.get("pre_completed_nodes"),
            "interrupted_stage": owned.get("delay_stage"),
        },
    )
    return owned


def resume_native_omega_recovery_phase(
    workspace: Path,
    *,
    publish_workspace: Path | None = None,
) -> dict[str, Any]:
    """Restart worker in Omega resume mode from verified checkpoint and publish verified telemetry."""
    ws = _validate_demo_workspace(workspace)
    owned_file = _safe_demo_child(ws, "logs", "owned-worker.json")
    if not owned_file.is_file():
        raise FileNotFoundError("No owned-worker.json found; run 'start' and 'interrupt' first.")
    owned = json.loads(owned_file.read_text(encoding="utf-8"))
    if owned.get("integrity_sha256") != compute_integrity_sha256(owned):
        raise ValueError("owned-worker.json integrity verification failed; refusing resume.")
    if not owned.get("termination_confirmed"):
        raise RuntimeError("Cannot resume before worker termination is confirmed.")

    safe_tid = _validate_task_id(str(owned["task_id"]))
    root = REPO_ROOT.resolve()
    node_executable = _resolve_node_arg("node")
    entrypoint = root / "omega_runtime" / "nightops_workflow.mjs"
    shim = _safe_demo_child(ws, "logs", "_probe_shim.cmd" if os.name == "nt" else "_probe_shim.sh")
    cp_file = _safe_demo_child(ws, "logs", "omega-checkpoints", f"{safe_tid}.checkpoint.json")
    pre_cp = verify_omega_checkpoint_file(cp_file)
    delay_cfg = _safe_demo_child(ws, "logs", "omega_delay_stage.txt")
    delay_cfg.unlink(missing_ok=True)

    pub_ws = _resolve_trusted_publish_workspace(publish_workspace, owned_record=owned)
    restarted_at = _utc_now_iso()
    resume_mono_start = time.monotonic()
    base_snapshot = {
        **_base_telemetry_record(
            recovery_id=str(owned["recovery_id"]),
            task_id=safe_tid,
            workflow_run_id=str(pre_cp.get("workflowRunId") or ""),
            lifecycle_state="restarting",
            demo_workspace=str(ws),
        ),
        "original_pid": owned.get("original_pid"),
        "worker_startup_at": owned.get("worker_startup_at"),
        "checkpoint_saved_at": owned.get("checkpoint_saved_at"),
        "interrupted_at": owned.get("interrupted_at"),
        "termination_confirmed": True,
        "termination_confirmed_at": owned.get("termination_confirmed_at"),
        "restarted_at": restarted_at,
        "pre_checkpoint_sequence": owned.get("pre_checkpoint_sequence"),
        "completed_nodes_before_crash": owned.get("pre_completed_nodes"),
        "interrupted_stage": owned.get("delay_stage"),
    }
    _publish_telemetry_if_requested(pub_ws, base_snapshot)

    env_phase2 = {
        **os.environ,
        "NIGHTSHIFT_WORKSPACE": str(ws),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env_phase2.pop("OMEGA_LIVE", None)
    env_phase2.pop("NIGHTSHIFT_ALLOW_LIVE_AI", None)

    with subprocess.Popen(
        [
            node_executable,
            str(entrypoint),
            "--mode",
            "resume",
            "--task-id",
            safe_tid,
            "--checkpoint",
            str(cp_file),
            "--python",
            str(shim),
        ],
        cwd=root,
        env=env_phase2,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as child2:
        restarted_pid = child2.pid
        resumed_at = _utc_now_iso()
        _publish_telemetry_if_requested(
            pub_ws,
            {
                **base_snapshot,
                "lifecycle_state": "resuming",
                "restarted_pid": restarted_pid,
                "resumed_at": resumed_at,
            },
        )
        out2, err2 = child2.communicate(timeout=45)
        if child2.returncode != 0:
            raise RuntimeError(f"Omega resume failed ({child2.returncode}): {err2 or out2}")

    resumed_output = json.loads(out2)
    post_cp = verify_omega_checkpoint_file(cp_file)
    completed_at = _utc_now_iso()
    interrupted_mono = owned.get("interrupted_mono")
    recovery_duration = round(
        time.monotonic() - (float(interrupted_mono) if interrupted_mono is not None else resume_mono_start),
        3,
    )
    action_counts, _ = _read_probe_actions(ws)
    pre_seq = int(pre_cp.get("checkpointSequence") or 0)
    post_seq = int(post_cp.get("checkpointSequence") or 0)
    no_dup = (
        action_counts.get("inspect", 0) == 1
        and action_counts.get("tirion", 0) == 1
        and action_counts.get("review", 0) == 1
        and post_seq > pre_seq
        and int(owned["original_pid"]) != int(restarted_pid)
    )
    verified_record = {
        **base_snapshot,
        "lifecycle_state": "verified" if no_dup else "failed",
        "verified": bool(no_dup),
        "restarted_pid": restarted_pid,
        "resumed_at": resumed_at,
        "recovery_completed_at": completed_at,
        "recovery_duration_seconds": recovery_duration,
        "post_checkpoint_sequence": post_seq,
        "resumed_status": resumed_output.get("status"),
        "resumed_stage": (pre_cp["checkpoint"].get("nextNodeIds") or [None])[0],
        "completed_nodes_after_resume": list(post_cp["checkpoint"].get("completedNodeIds") or []),
        "stage_execution_counts": action_counts,
        "no_duplicate_stage_execution": no_dup,
    }
    _publish_telemetry_if_requested(pub_ws, verified_record)
    return {
        "mode": "omega_sdk_offline_echo",
        "task_id": safe_tid,
        "recovery_id": owned["recovery_id"],
        "original_pid": owned["original_pid"],
        "restarted_pid": restarted_pid,
        "killed_returncode": owned.get("killed_returncode"),
        "termination_confirmed": True,
        "worker_startup_at": owned.get("worker_startup_at"),
        "checkpoint_saved_at": owned.get("checkpoint_saved_at"),
        "interrupted_at": owned.get("interrupted_at"),
        "termination_confirmed_at": owned.get("termination_confirmed_at"),
        "restarted_at": restarted_at,
        "resumed_at": resumed_at,
        "recovery_completed_at": completed_at,
        "recovery_duration_seconds": recovery_duration,
        "pre_crash_sequence": pre_seq,
        "pre_crash_completed_nodes": owned.get("pre_completed_nodes", []),
        "post_resume_sequence": post_seq,
        "resumed_output": resumed_output,
        "action_counts": action_counts,
        "no_duplicate_stage_execution": no_dup,
    }


def run_native_omega_pull_the_plug_demo(
    workspace: Path,
    *,
    repo_root: Path | None = None,
    node_executable: str = "node",
    task_id: str = "OMEGA-PTP-001",
    delay_stage: str = "test",
    publish_workspace: Path | None = None,
) -> dict[str, Any]:
    """Start real Omega SDK workflow, SIGKILL mid-run, and resume via runner.resume()."""
    ws = workspace.resolve()
    (ws / "logs").mkdir(parents=True, exist_ok=True)
    node_executable = _resolve_node_arg(node_executable)
    root = (repo_root or Path(__file__).resolve().parent.parent).resolve()
    safe_tid = _validate_task_id(task_id)
    entrypoint, shim, delay_cfg, flag_file, cp_file = _prepare_probe_environment(
        ws, root, task_id=safe_tid, delay_stage=delay_stage
    )
    recovery_id = f"rec-{safe_tid}-{uuid4().hex[:8]}"
    startup_at = _utc_now_iso()
    env_phase1 = {
        **os.environ,
        "NIGHTSHIFT_WORKSPACE": str(ws),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env_phase1.pop("OMEGA_LIVE", None)
    env_phase1.pop("NIGHTSHIFT_ALLOW_LIVE_AI", None)

    with subprocess.Popen(
        [
            node_executable,
            str(entrypoint),
            "--mode",
            "dry-run",
            "--task-id",
            safe_tid,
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
        orig_pid = getattr(child, "pid", None)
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

        cp_saved_at = _utc_now_iso()
        pre_crash_cp = verify_omega_checkpoint_file(cp_file)
        interrupted_at = _utc_now_iso()
        interrupted_mono = time.monotonic()
        child.kill()
        child.communicate(timeout=5)
        killed_rc = child.returncode
        confirmed_at = _utc_now_iso()

    # Phase 2: restart in offline resume mode without delay
    delay_cfg.unlink(missing_ok=True)
    restarted_at = _utc_now_iso()
    env_phase2 = {**env_phase1}
    resumed = subprocess.run(
        [
            node_executable,
            str(entrypoint),
            "--mode",
            "resume",
            "--task-id",
            safe_tid,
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
    resumed_at = restarted_at
    completed_at = _utc_now_iso()
    recovery_duration = round(time.monotonic() - interrupted_mono, 3)
    resumed_output = json.loads(resumed.stdout)
    post_resume_cp = verify_omega_checkpoint_file(cp_file)

    action_counts, ppids = _read_probe_actions(ws)
    if orig_pid is None and ppids:
        orig_pid = ppids[0]
    restarted_pid = ppids[1] if len(ppids) >= 2 else None

    old_log_file = audit.LOG_FILE
    try:
        audit.LOG_FILE = ws / "logs" / "events.jsonl"
        audit.record_structured_event(
            task_id=safe_tid,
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

    pre_seq = int(pre_crash_cp.get("checkpointSequence") or 0)
    post_seq = int(post_resume_cp.get("checkpointSequence") or 0)
    distinct_pids = (
        isinstance(orig_pid, int)
        and isinstance(restarted_pid, int)
        and orig_pid > 0
        and restarted_pid > 0
        and orig_pid != restarted_pid
    )
    no_dup = (
        action_counts.get("inspect", 0) == 1
        and action_counts.get("tirion", 0) == 1
        and action_counts.get("review", 0) == 1
        and post_seq > pre_seq
    )

    if publish_workspace is not None:
        pub_record = {
            **_base_telemetry_record(
                recovery_id=recovery_id,
                task_id=safe_tid,
                workflow_run_id=str(pre_crash_cp.get("workflowRunId") or ""),
                lifecycle_state="verified" if (no_dup and distinct_pids) else "failed",
                demo_workspace=str(ws),
            ),
            "original_pid": orig_pid,
            "restarted_pid": restarted_pid,
            "worker_startup_at": startup_at,
            "checkpoint_saved_at": cp_saved_at,
            "interrupted_at": interrupted_at,
            "termination_confirmed": True,
            "termination_confirmed_at": confirmed_at,
            "killed_returncode": killed_rc,
            "restarted_at": restarted_at,
            "resumed_at": resumed_at,
            "recovery_completed_at": completed_at,
            "recovery_duration_seconds": recovery_duration,
            "pre_checkpoint_sequence": pre_seq,
            "post_checkpoint_sequence": post_seq,
            "completed_nodes_before_crash": list(
                pre_crash_cp["checkpoint"].get("completedNodeIds", [])
            ),
            "completed_nodes_after_resume": list(
                post_resume_cp["checkpoint"].get("completedNodeIds", [])
            ),
            "interrupted_stage": delay_stage,
            "resumed_stage": (pre_crash_cp["checkpoint"].get("nextNodeIds") or [None])[0],
            "resumed_status": resumed_output.get("status"),
            "stage_execution_counts": action_counts,
            "no_duplicate_stage_execution": no_dup,
            "verified": bool(no_dup and distinct_pids),
        }
        _publish_telemetry_if_requested(publish_workspace, pub_record)

    return {
        "mode": "omega_sdk_offline_echo",
        "recovery_id": recovery_id,
        "task_id": safe_tid,
        "original_pid": orig_pid,
        "restarted_pid": restarted_pid,
        "killed_returncode": killed_rc,
        "worker_startup_at": startup_at,
        "checkpoint_saved_at": cp_saved_at,
        "interrupted_at": interrupted_at,
        "termination_confirmed_at": confirmed_at,
        "restarted_at": restarted_at,
        "resumed_at": resumed_at,
        "recovery_completed_at": completed_at,
        "recovery_duration_seconds": recovery_duration,
        "pre_crash_sequence": pre_seq,
        "pre_crash_completed_nodes": pre_crash_cp["checkpoint"].get("completedNodeIds", []),
        "post_resume_sequence": post_seq,
        "resumed_output": resumed_output,
        "action_counts": action_counts,
        "no_duplicate_stage_execution": no_dup,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for isolated native Omega crash-and-resume recovery verification."""
    parser = argparse.ArgumentParser(
        description="Isolated native Future AGI Omega pull-the-plug recovery demonstration CLI."
    )
    sub = parser.add_subparsers(dest="phase", required=True)

    for name in ("run", "start", "interrupt", "resume"):
        sp = sub.add_parser(name)
        sp.add_argument(
            "--demo-dir",
            type=Path,
            required=True,
            help="Isolated non-repository workspace directory.",
        )
        sp.add_argument(
            "--publish-workspace",
            type=Path,
            default=REPO_ROOT,
            help="Target dashboard workspace to receive bounded logs/recovery-telemetry.json.",
        )
        if name in {"run", "start"}:
            sp.add_argument("--task-id", default="OMEGA-PTP-001")
            sp.add_argument("--delay-stage", default="test", choices=("inspect", "tirion", "test", "review"))

    args = parser.parse_args(argv)
    demo_dir = _validate_demo_workspace(args.demo_dir)
    pub_ws = args.publish_workspace.resolve()

    if args.phase == "start":
        res = start_native_omega_recovery_phase(
            demo_dir,
            task_id=args.task_id,
            delay_stage=args.delay_stage,
            publish_workspace=pub_ws,
        )
    elif args.phase == "interrupt":
        res = interrupt_native_omega_recovery_phase(demo_dir, publish_workspace=pub_ws)
    elif args.phase == "resume":
        res = resume_native_omega_recovery_phase(demo_dir, publish_workspace=pub_ws)
    else:
        res = run_native_omega_pull_the_plug_demo(
            demo_dir,
            task_id=args.task_id,
            delay_stage=args.delay_stage,
            publish_workspace=pub_ws,
        )

    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
