"""Isolated, budget-enforced Tirion coding worker with diff validation."""

import json
import os
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from agents.audit import record_structured_event
from agents.change_validator import (
    FORBIDDEN_CHANGE_PATHS,
    snapshot_approved_files,
    validate_isolated_changes,
)
from agents.contracts import ApprovedScope, fence_untrusted_text
from agents.platform_compat import (
    resolve_isolated_tirion_home,
    resolve_tirion_executable,
    worker_child_env,
)
from agents.safety import safe_target
from integrations.budget import record_usage_outcome, reserve_unified
from integrations.control import checkpoint
from integrations.process import run_process
from integrations.recovery import failure_category
from integrations.tirion import build_coding_command


@dataclass(frozen=True)
class TirionTaskRequest:
    """Structured coding task passed to the isolated Tirion worker."""

    task_id: str
    session_id: str
    scope: ApprovedScope
    instructions: str
    issue_context_fenced: str = ""
    max_model_requests: int = 4
    timeout_seconds: int = 120
    staging_dir: str | None = None

    def validate(self) -> None:
        if not self.task_id.strip() or not self.session_id.strip():
            raise ValueError("task_id and session_id are required.")
        self.scope.validate()
        if not self.scope.allowed_files:
            raise PermissionError("Isolated Tirion worker requires explicit allowed_files.")
        if "propose_patch" not in self.scope.allowed_operations and (
            "apply_patch" not in self.scope.allowed_operations
        ):
            raise PermissionError("Scope must permit propose_patch or apply_patch.")
        if type(self.max_model_requests) is not int or not 1 <= self.max_model_requests <= 8:
            raise ValueError("max_model_requests must be between 1 and 8.")
        if type(self.timeout_seconds) is not int or not 15 <= self.timeout_seconds <= 300:
            raise ValueError("timeout_seconds must be between 15 and 300.")
        if not self.instructions.strip():
            raise ValueError("instructions must be non-empty.")

        root = Path(self.scope.workspace).resolve()
        for rel in self.scope.allowed_files:
            norm = safe_target(str(root), rel).resolve().relative_to(root).as_posix()
            if norm in FORBIDDEN_CHANGE_PATHS:
                raise PermissionError(f"Forbidden path in Tirion scope: {norm}")


def _stage_isolated_workspace(
    source_root: Path,
    isolated_root: Path,
    baseline_snapshot: dict[str, bytes],
) -> None:
    """Copy ONLY approved source files into an isolated staging directory."""
    for rel_posix, raw_bytes in baseline_snapshot.items():
        src = source_root / rel_posix
        if src.is_symlink() or src.stat().st_nlink != 1:
            raise PermissionError(f"Refusing symlink/hardlink source: {rel_posix}")
        dest = isolated_root / rel_posix
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw_bytes)


def _classify_worker_failure(
    exc: subprocess.CalledProcessError,
    meta: dict[str, Any],
    max_model_requests: int,
) -> str:
    """Classify worker failure, separating model-step exhaustion from provider outage."""
    exit_cls = str(meta.get("exit_classification") or "").lower()
    steps = int(meta.get("model_steps") or 0)
    if meta.get("available") and exit_cls == "incomplete" and steps >= max_model_requests:
        return "model_request_limit_exceeded"
    return failure_category(exc)


def _parse_sanitized_result_json(result_file: Path) -> dict[str, Any]:
    if not result_file.is_file():
        return {"available": False, "model_steps": 0, "exit_classification": "missing"}
    try:
        raw = json.loads(result_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"available": False, "model_steps": 0, "exit_classification": "malformed"}
    if not isinstance(raw, dict):
        return {"available": False, "model_steps": 0, "exit_classification": "malformed"}

    tools = raw.get("tools") if isinstance(raw.get("tools"), dict) else {}
    return {
        "available": True,
        "tirion_session_id": str(raw.get("session_id") or ""),
        "exit_classification": str(raw.get("exit_classification") or ""),
        "exit_code": raw.get("exit_code"),
        "outcome_status": str((raw.get("outcome") or {}).get("status") or ""),
        "model_steps": int(raw.get("model_steps") or 0),
        "tool_calls": int(tools.get("calls") or 0),
        "tool_denials": int(tools.get("denials") or 0),
        "sandbox_degraded": bool(raw.get("sandbox_degraded", False)),
    }


def _build_worker_prompt(request: TirionTaskRequest, allowed_files: list[str]) -> str:
    fenced_task = fence_untrusted_text("task_instructions", request.instructions, max_chars=2500)
    lines = [
        f"Task ID: {request.task_id}",
        f"Approved relative files (ONLY modify these files): {', '.join(allowed_files)}",
        "Constraints:",
        "- Modify only the listed approved files inside this isolated workspace.",
        "- Do not create unrelated files, do not run shell commands, and do not access networks.",
        "- Preserve existing security controls, quality gates, and test assertions.",
        fenced_task,
    ]
    if request.issue_context_fenced:
        lines.append(request.issue_context_fenced)
    return "\n\n".join(lines)


class IsolatedTirionWorker:
    """Execute bounded Tirion coding tasks in a disposable isolated workspace."""

    isolation_limitations = (
        "Isolated staging workspace restricts visible files to the explicit allowlist and "
        "Tirion denies shell/network/subagent tools under fail-on-ask; on Windows hosts "
        "without process-container support, read confinement relies on directory staging "
        "plus Windows restricted-token write isolation rather than a full VM."
    )

    def __init__(
        self,
        *,
        tirion_home: str | Path | None = None,
        require_isolated_tirion_home: bool = False,
    ) -> None:
        self.tirion_home = tirion_home
        self.require_isolated_tirion_home = require_isolated_tirion_home

    def run_task(
        self,
        request: TirionTaskRequest,
        *,
        manage_budget: bool = True,
    ) -> dict[str, Any]:
        """Run Tirion in an isolated copy of approved files and validate resulting diffs."""
        checkpoint()
        request.validate()

        source_root = Path(request.scope.workspace).resolve()
        isolated_tirion_home = resolve_isolated_tirion_home(
            self.tirion_home,
            require=self.require_isolated_tirion_home,
            forbidden_roots=(source_root,),
        )
        executable = resolve_tirion_executable()
        if not executable.is_file():
            raise FileNotFoundError(
                f"Tirion executable not found at {executable}; failing closed."
            )
        if (
            os.name == "posix"
            and executable.suffix.lower() == ".exe"
            and os.environ.get("NIGHTSHIFT_ALLOW_WSL_WINDOWS_TIRION") != "1"
        ):
            raise PermissionError(
                "WSL-to-Windows tirion.exe process cancellation cannot be guaranteed; "
                "failing closed."
            )

        baseline = snapshot_approved_files(source_root, request.scope.allowed_files)
        log_target = source_root / "logs" / "events.jsonl"
        record_structured_event(
            task_id=request.task_id,
            session_id=request.session_id,
            event="tirion_task_received",
            agent="developer",
            stage="tirion_worker",
            execution_mode="live_isolated",
            approved_scope={"allowed_files": list(request.scope.allowed_files)},
            tirion_outcome={
                "status": "task_received",
                "execution_mode": "live_isolated",
                "invoked_live": True,
                "process_state": "preparing",
                "message": "Isolated Tirion task accepted for allowlisted workspace staging.",
            },
            log_file=log_target,
        )
        if manage_budget:
            reserve_unified(
                "tirion",
                task_id=request.task_id,
                session_id=request.session_id,
                requested_model_steps=request.max_model_requests,
            )

        with (
            TemporaryDirectory(prefix="nightops-tirion-iso-") as iso_dir,
            TemporaryDirectory(prefix="nightops-tirion-meta-") as meta_dir,
        ):
            iso_root = Path(iso_dir)
            _stage_isolated_workspace(source_root, iso_root, baseline)

            result_file = Path(meta_dir) / "tirion-result.json"
            prompt_file = Path(meta_dir) / "tirion-prompt.txt"
            prompt = _build_worker_prompt(request, sorted(baseline.keys()))
            prompt_file.write_text(prompt, encoding="utf-8")
            command = build_coding_command(
                iso_root,
                f"@{prompt_file}",
                max_model_requests=request.max_model_requests,
                timeout_seconds=request.timeout_seconds,
                result_file=result_file,
            )

            started_at_iso = datetime.now(UTC).isoformat()
            started_mono = time.monotonic()
            record_structured_event(
                task_id=request.task_id,
                session_id=request.session_id,
                event="tirion_worker_started",
                agent="developer",
                stage="tirion_worker",
                worker_pid=os.getpid(),
                execution_mode="live_isolated",
                started_at=started_at_iso,
                tirion_outcome={
                    "status": "running",
                    "execution_mode": "live_isolated",
                    "invoked_live": True,
                    "process_state": "running",
                    "max_model_requests": request.max_model_requests,
                },
                log_file=log_target,
            )
            try:
                completed = run_process(
                    command,
                    cwd=iso_root,
                    env=worker_child_env(os.environ, tirion_home=isolated_tirion_home),
                    timeout=request.timeout_seconds + 15,
                    check=True,
                )
            except subprocess.CalledProcessError as exc:
                meta = _parse_sanitized_result_json(result_file)
                category = _classify_worker_failure(exc, meta, request.max_model_requests)
                quota_marker = category if category == "rate_limited" else None
                completed_iso = datetime.now(UTC).isoformat()
                elapsed_sec = round(time.monotonic() - started_mono, 3)
                partial_validation: dict[str, Any] = {
                    "valid": False,
                    "rejection_reason": category,
                    "changed_files": [],
                    "proposed_contents": {},
                    "diffs": {},
                    "diff_summary": {},
                }
                if meta.get("exit_classification") == "incomplete":
                    probed = validate_isolated_changes(
                        source_root,
                        iso_root,
                        request.scope,
                        baseline,
                    )
                    if probed.get("changed_files"):
                        partial_validation = probed
                        partial_validation["incomplete_provenance"] = True
                if manage_budget:
                    record_usage_outcome(
                        "tirion",
                        task_id=request.task_id,
                        session_id=request.session_id,
                        actual_model_requests=meta.get("model_steps", 0),
                        outcome=f"failed:{category}",
                        quota_error=quota_marker,
                    )
                has_partial_patch = bool(partial_validation.get("changed_files"))
                record_structured_event(
                    task_id=request.task_id,
                    session_id=request.session_id,
                    event="tirion_worker_failed",
                    agent="developer",
                    stage="tirion_worker",
                    worker_pid=os.getpid(),
                    execution_mode="live_isolated",
                    started_at=started_at_iso,
                    completed_at=completed_iso,
                    duration_seconds=elapsed_sec,
                    outcome=f"failed:{category}",
                    error_reason=category,
                    changed_files=list(partial_validation.get("changed_files") or []),
                    diff_summary=partial_validation.get("diff_summary"),
                    tirion_outcome={
                        "status": "failed",
                        "failure_category": category,
                        "execution_mode": "live_isolated",
                        "invoked_live": True,
                        "process_state": "failed",
                        "engineering_output_available": bool(meta.get("available")),
                        "diff_available": has_partial_patch,
                        "validation_outcome": (
                            "incomplete_patch_preserved"
                            if has_partial_patch and partial_validation.get("valid")
                            else "failed"
                        ),
                        "approval_required": False,
                    },
                    log_file=log_target,
                )
                return {
                    "status": "failed",
                    "failure_category": category,
                    "exit_code": exc.returncode,
                    "worker_pid": os.getpid(),
                    "started_at": started_at_iso,
                    "completed_at": completed_iso,
                    "duration_seconds": elapsed_sec,
                    "isolated_tirion_home_bound": isolated_tirion_home is not None,
                    "tirion_meta": meta,
                    "validation": partial_validation,
                    "isolation_limitations": self.isolation_limitations,
                }
            except subprocess.TimeoutExpired:
                completed_iso = datetime.now(UTC).isoformat()
                elapsed_sec = round(time.monotonic() - started_mono, 3)
                if manage_budget:
                    record_usage_outcome(
                        "tirion",
                        task_id=request.task_id,
                        session_id=request.session_id,
                        actual_model_requests=request.max_model_requests,
                        outcome="timed_out",
                    )
                record_structured_event(
                    task_id=request.task_id,
                    session_id=request.session_id,
                    event="tirion_worker_failed",
                    agent="developer",
                    stage="tirion_worker",
                    worker_pid=os.getpid(),
                    execution_mode="live_isolated",
                    started_at=started_at_iso,
                    completed_at=completed_iso,
                    duration_seconds=elapsed_sec,
                    outcome="timeout",
                    error_reason="timeout",
                    tirion_outcome={
                        "status": "failed",
                        "failure_category": "timeout",
                        "execution_mode": "live_isolated",
                        "invoked_live": True,
                        "process_state": "timed_out",
                        "engineering_output_available": False,
                        "diff_available": False,
                        "validation_outcome": "timeout",
                        "approval_required": False,
                    },
                    log_file=log_target,
                )
                return {
                    "status": "failed",
                    "failure_category": "timeout",
                    "exit_code": None,
                    "worker_pid": os.getpid(),
                    "started_at": started_at_iso,
                    "completed_at": completed_iso,
                    "duration_seconds": elapsed_sec,
                    "tirion_meta": {"available": False, "exit_classification": "timeout"},
                    "validation": {"valid": False, "rejection_reason": "timeout"},
                    "isolation_limitations": self.isolation_limitations,
                }

            meta = _parse_sanitized_result_json(result_file)
            actual_steps = meta.get("model_steps", 0) or 1
            if manage_budget:
                record_usage_outcome(
                    "tirion",
                    task_id=request.task_id,
                    session_id=request.session_id,
                    actual_model_requests=actual_steps,
                    outcome=meta.get("outcome_status") or "completed",
                )

            # Never accept changes on exit code 0 alone: validate diff, scope, syntax, review
            validation = validate_isolated_changes(
                source_root,
                iso_root,
                request.scope,
                baseline,
            )
            elapsed_sec = round(time.monotonic() - started_mono, 3)
            completed_iso = datetime.now(UTC).isoformat()
            if not validation["valid"]:
                record_structured_event(
                    task_id=request.task_id,
                    session_id=request.session_id,
                    event="tirion_worker_rejected",
                    agent="developer",
                    stage="tirion_worker",
                    worker_pid=os.getpid(),
                    execution_mode="live_isolated",
                    started_at=started_at_iso,
                    completed_at=completed_iso,
                    duration_seconds=elapsed_sec,
                    outcome="validation_rejected",
                    error_reason=str(validation.get("rejection_reason") or "validation_rejected"),
                    tirion_outcome={
                        "status": "rejected",
                        "execution_mode": "live_isolated",
                        "invoked_live": True,
                        "process_state": "completed",
                        "engineering_output_available": bool(meta.get("available")),
                        "diff_available": False,
                        "validation_outcome": "rejected",
                        "approval_required": False,
                    },
                    log_file=log_target,
                )
                return {
                    "status": "rejected",
                    "failure_category": "validation_rejected",
                    "exit_code": completed.returncode,
                    "worker_pid": os.getpid(),
                    "started_at": started_at_iso,
                    "completed_at": completed_iso,
                    "duration_seconds": elapsed_sec,
                    "tirion_meta": meta,
                    "validation": validation,
                    "sanitized_output": fence_untrusted_text(
                        "tirion_stdout", completed.stdout, max_chars=1000
                    ),
                    "isolation_limitations": self.isolation_limitations,
                }

            staged_dir: str | None = None
            if request.staging_dir and validation["changed_files"]:
                stage_root = Path(request.staging_dir).resolve()
                stage_root.mkdir(parents=True, exist_ok=True)
                for rel in validation["changed_files"]:
                    target_stage = safe_target(str(stage_root), rel)
                    target_stage.parent.mkdir(parents=True, exist_ok=True)
                    target_stage.write_text(
                        validation["proposed_contents"][rel], encoding="utf-8"
                    )
                manifest = {
                    "task_id": request.task_id,
                    "session_id": request.session_id,
                    "changed_files": validation["changed_files"],
                    "baseline_hashes": validation.get("baseline_hashes", {}),
                    "proposed_hashes": validation.get("proposed_hashes", {}),
                }
                (stage_root / "proposal-manifest.json").write_text(
                    json.dumps(manifest, indent=2, sort_keys=True),
                    encoding="utf-8",
                )
                staged_dir = str(stage_root)

            has_changes = bool(validation["changed_files"])
            record_structured_event(
                task_id=request.task_id,
                session_id=request.session_id,
                event="tirion_worker_completed",
                agent="developer",
                stage="tirion_worker",
                worker_pid=os.getpid(),
                execution_mode="live_isolated",
                started_at=started_at_iso,
                completed_at=completed_iso,
                duration_seconds=elapsed_sec,
                outcome="implemented" if has_changes else "unchanged",
                changed_files=list(validation["changed_files"]),
                diff_summary=validation.get("diff_summary"),
                human_approval_status="awaiting_approval" if has_changes else "not_required",
                tirion_outcome={
                    "status": "implemented" if has_changes else "unchanged",
                    "execution_mode": "live_isolated",
                    "invoked_live": True,
                    "process_state": "completed",
                    "engineering_output_available": bool(meta.get("available") or has_changes),
                    "diff_available": has_changes,
                    "validation_outcome": "passed",
                    "approval_required": has_changes,
                    "model_steps": meta.get("model_steps", 0),
                },
                log_file=log_target,
            )
            return {
                "status": "implemented" if has_changes else "unchanged",
                "failure_category": None,
                "exit_code": completed.returncode,
                "worker_pid": os.getpid(),
                "started_at": started_at_iso,
                "completed_at": completed_iso,
                "duration_seconds": elapsed_sec,
                "isolated_tirion_home_bound": isolated_tirion_home is not None,
                "tirion_meta": meta,
                "validation": validation,
                "staged_proposal_dir": staged_dir,
                "sanitized_output": fence_untrusted_text(
                    "tirion_stdout", completed.stdout, max_chars=1000
                ),
                "isolation_limitations": self.isolation_limitations,
            }
