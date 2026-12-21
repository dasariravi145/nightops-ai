"""Isolated, budget-enforced Tirion coding worker with diff validation."""

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from agents.change_validator import (
    FORBIDDEN_CHANGE_PATHS,
    snapshot_approved_files,
    validate_isolated_changes,
)
from agents.contracts import ApprovedScope, fence_untrusted_text
from agents.platform_compat import (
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

    def run_task(self, request: TirionTaskRequest) -> dict[str, Any]:
        """Run Tirion in an isolated copy of approved files and validate resulting diffs."""
        checkpoint()
        request.validate()

        source_root = Path(request.scope.workspace).resolve()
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

            try:
                completed = run_process(
                    command,
                    cwd=iso_root,
                    env=worker_child_env(os.environ),
                    timeout=request.timeout_seconds + 15,
                    check=True,
                )
            except subprocess.CalledProcessError as exc:
                category = failure_category(exc)
                meta = _parse_sanitized_result_json(result_file)
                quota_marker = category if category == "rate_limited" else None
                record_usage_outcome(
                    "tirion",
                    task_id=request.task_id,
                    session_id=request.session_id,
                    actual_model_requests=meta.get("model_steps", 0),
                    outcome=f"failed:{category}",
                    quota_error=quota_marker,
                )
                return {
                    "status": "failed",
                    "failure_category": category,
                    "exit_code": exc.returncode,
                    "tirion_meta": meta,
                    "validation": {"valid": False, "rejection_reason": category},
                    "isolation_limitations": self.isolation_limitations,
                }
            except subprocess.TimeoutExpired:
                record_usage_outcome(
                    "tirion",
                    task_id=request.task_id,
                    session_id=request.session_id,
                    actual_model_requests=request.max_model_requests,
                    outcome="timed_out",
                )
                return {
                    "status": "failed",
                    "failure_category": "timeout",
                    "exit_code": None,
                    "tirion_meta": {"available": False, "exit_classification": "timeout"},
                    "validation": {"valid": False, "rejection_reason": "timeout"},
                    "isolation_limitations": self.isolation_limitations,
                }

            meta = _parse_sanitized_result_json(result_file)
            actual_steps = meta.get("model_steps", 0) or 1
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
            if not validation["valid"]:
                return {
                    "status": "rejected",
                    "failure_category": "validation_rejected",
                    "exit_code": completed.returncode,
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

            return {
                "status": "implemented" if validation["changed_files"] else "unchanged",
                "failure_category": None,
                "exit_code": completed.returncode,
                "tirion_meta": meta,
                "validation": validation,
                "staged_proposal_dir": staged_dir,
                "sanitized_output": fence_untrusted_text(
                    "tirion_stdout", completed.stdout, max_chars=1000
                ),
                "isolation_limitations": self.isolation_limitations,
            }
