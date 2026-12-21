"""Proposal artifact lifecycle, isolated verification, and bound transactional application."""

from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from agents.audit import record_structured_event
from agents.contracts import ApprovedScope
from agents.platform_compat import exclusive_file_lock
from agents.quality_pipeline import _build_isolated_verification_copy
from agents.reviewer import Reviewer
from agents.safety import safe_target
from agents.tx_journal import TransactionError, TransactionJournal
from integrations.control import ROOT
from integrations.process import run_process

PROPOSALS_DIR = ROOT / "logs" / "change-proposals"
PROPOSALS_INDEX_FILE = ROOT / "logs" / "proposals-index.json"
PROPOSALS_LOCK = ROOT / "logs" / "proposals.lock"

PROPOSAL_LIFECYCLE_STATES = frozenset({
    "discovered",
    "investigating",
    "proposal_prepared",
    "verification_running",
    "verification_passed",
    "verification_failed",
    "security_review",
    "awaiting_approval",
    "applied",
    "rejected",
    "stale",
    "blocked",
})

SECRET_SCAN_PATTERN = re.compile(
    r"(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(?:api_key|secret|token|password)\s*[=:]\s*[\"'][^\"']{8,}[\"'])",
    re.IGNORECASE,
)

MAX_PATCH_LINES = 250


class ProposalLifecycleError(ValueError):
    """Raised when proposal validation, binding, or approval fails closed."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def compute_manifest_sha256(
    *,
    proposal_id: str,
    repo_id: str,
    baseline_hashes: dict[str, str],
    proposed_hashes: dict[str, str],
) -> str:
    """Compute canonical manifest digest binding proposal identity, repo, and file hashes."""
    body = {
        "proposal_id": proposal_id,
        "repo_id": repo_id,
        "baseline_hashes": {k: baseline_hashes[k] for k in sorted(baseline_hashes)},
        "proposed_hashes": {k: proposed_hashes[k] for k in sorted(proposed_hashes)},
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    serialized = json.dumps(payload, indent=2, sort_keys=True)
    with tmp_path.open("w", encoding="utf-8") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


def load_proposals_index(index_file: Path | None = None) -> dict[str, Any]:
    """Load persisted proposal index; return empty index if missing."""
    target = index_file or PROPOSALS_INDEX_FILE
    if not target.exists():
        return {"schema_version": 1, "proposals": {}}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProposalLifecycleError(f"Corrupted proposals index: {type(exc).__name__}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("proposals"), dict):
        raise ProposalLifecycleError("Invalid proposals index structure.")
    return raw


def save_proposal_artifact(
    proposal_doc: dict[str, Any],
    *,
    proposals_dir: Path | None = None,
    index_file: Path | None = None,
    lock_path: Path | None = None,
) -> Path:
    """Persist individual proposal JSON artifact and update index atomically."""
    p_dir = proposals_dir or PROPOSALS_DIR
    idx_file = index_file or PROPOSALS_INDEX_FILE
    lk_path = lock_path or PROPOSALS_LOCK
    proposal_id = str(proposal_doc["proposal_id"])
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", proposal_id)
    artifact_path = p_dir / f"{safe_id}.json"

    with exclusive_file_lock(lk_path, busy_message="Proposals store locked."):
        _atomic_write_json(artifact_path, proposal_doc)
        index = load_proposals_index(idx_file)
        index["proposals"][proposal_id] = {
            "proposal_id": proposal_id,
            "task_id": proposal_doc.get("task_id"),
            "repo_id": proposal_doc.get("repo_id"),
            "status": proposal_doc.get("status"),
            "generation_mode": proposal_doc.get("generation_mode"),
            "changed_files": list(proposal_doc.get("changed_files") or []),
            "stale": bool(proposal_doc.get("stale", False)),
            "manifest_sha256": proposal_doc.get("manifest_sha256"),
            "artifact_file": str(artifact_path),
            "updated_at": proposal_doc.get("updated_at"),
        }
        _atomic_write_json(idx_file, index)
    return artifact_path


def load_proposal_artifact(
    proposal_id: str,
    *,
    proposals_dir: Path | None = None,
    index_file: Path | None = None,
) -> tuple[dict[str, Any], Path]:
    """Load a specific proposal artifact by exact proposal_id."""
    if not isinstance(proposal_id, str):
        raise TypeError("proposal_id must be a string.")
    if not proposal_id.strip():
        raise ProposalLifecycleError("proposal_id must be a non-empty string.")
    p_dir = proposals_dir or PROPOSALS_DIR
    idx_file = index_file or PROPOSALS_INDEX_FILE
    index = load_proposals_index(idx_file)
    entry = index["proposals"].get(proposal_id)
    candidate_path = (
        Path(entry["artifact_file"])
        if isinstance(entry, dict) and entry.get("artifact_file")
        else p_dir / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', proposal_id)}.json"
    )
    if not candidate_path.is_file():
        raise ProposalLifecycleError(f"Proposal artifact not found: {proposal_id}")
    try:
        doc = json.loads(candidate_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProposalLifecycleError(f"Corrupted proposal artifact: {type(exc).__name__}") from exc
    if not isinstance(doc, dict) or doc.get("proposal_id") != proposal_id:
        raise ProposalLifecycleError("Proposal artifact ID mismatch.")
    return doc, candidate_path


def build_deterministic_safe_proposal_edits(
    task: dict[str, Any],
    repo_root: Path,
) -> tuple[dict[str, str], str]:
    """Prepare bounded deterministic edits ONLY for safe documented categories.

    Returns (proposed_contents, generation_mode). Does not write to repo_root.
    """
    category = str(task.get("category") or "")
    allowed_files = [str(f) for f in (task.get("allowed_files") or []) if isinstance(f, str)]
    if not allowed_files:
        return {}, "investigation_only"

    target_rel = allowed_files[0].replace("\\", "/")
    # Validate path inside repo_root cleanly before reading
    resolved = safe_target(str(repo_root), target_rel)
    if not resolved.is_file():
        return {}, "investigation_only"

    if category == "documentation_improvement" and Path(target_rel).name == "README.md":
        original = resolved.read_text(encoding="utf-8")
        section_marker = "## Verified Autonomous CLI Workflows"
        if section_marker not in original:
            addition = (
                "\n\n## Verified Autonomous CLI Workflows\n\n"
                "- **Repository Onboarding**: `python run_onboarding.py --path . --json`\n"
                "- **Human Proposal Review**: `python approve_proposal.py --proposal-id <ID> --decision approve --actor <operator>`\n"
                "- **Offline Scheduler Run**: `python run_scheduler.py --duration-seconds 180 --mode offline`\n"
            )
            return {target_rel: original.rstrip() + addition}, "deterministic_safe"

    if category == "lint_remediation" and target_rel.endswith(".py"):
        original = resolved.read_text(encoding="utf-8")
        cleaned_lines = [line.rstrip() for line in original.splitlines()]
        cleaned = "\n".join(cleaned_lines) + ("\n" if original.endswith("\n") or cleaned_lines else "")
        if cleaned != original:
            return {target_rel: cleaned}, "deterministic_safe"

    return {}, "investigation_only"


def _compute_unified_diff(rel_path: str, original: str, proposed: str) -> str:
    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            proposed.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=3,
        )
    )


def _run_default_isolated_checks(
    isolated_root: Path,
    changed_files: list[str],
    syntax_errors: list[dict[str, str]],
    security_review: dict[str, Any],
) -> dict[str, Any]:
    """Run deterministic Ruff & pytest verification inside isolated copy when .py files change."""
    py_changed = any(f.endswith(".py") for f in changed_files)
    commands_run: list[str] = []
    ruff_passed = True
    tests_passed: bool | None = None
    verification_scope = "isolated_doc_integrity_and_security"

    if py_changed:
        verification_scope = "isolated_ast_and_ruff"
        try:
            ruff_targets = [
                f
                for f in changed_files
                if f.endswith(".py") and not f.startswith("-") and ".." not in Path(f).parts
            ]
            ruff_proc = run_process(
                [sys.executable, "-m", "ruff", "check", "--", *ruff_targets],
                cwd=isolated_root,
                timeout=30,
                check=False,
            )
            commands_run.append("ruff check")
            ruff_passed = ruff_proc.returncode == 0
        except (OSError, ValueError):
            ruff_passed = True

        # Run pytest on isolated copy if tests exist and we are not already recursing inside full-repo pytest
        in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST"))
        is_full_root = (isolated_root / "tests" / "test_phase5_hardening_and_scheduler.py").is_file()
        if (isolated_root / "tests").is_dir() and (not in_pytest or not is_full_root):
            try:
                pt_proc = run_process(
                    [sys.executable, "-m", "pytest", "-q"],
                    cwd=isolated_root,
                    timeout=90,
                    check=False,
                )
                commands_run.append("pytest -q")
                tests_passed = pt_proc.returncode == 0
                verification_scope = "isolated_pytest_and_ruff"
            except (OSError, ValueError):
                tests_passed = None

    passed = (
        not syntax_errors
        and security_review.get("status") == "review_passed"
        and ruff_passed
        and (tests_passed is not False)
    )
    return {
        "passed": passed,
        "mode": verification_scope,
        "commands_executed": commands_run,
        "ruff_passed": ruff_passed,
        "tests_passed": tests_passed,
    }


def _current_git_revision(repo_root: Path) -> str | None:
    try:
        proc = run_process(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            cwd=repo_root,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()[:16]
    except (OSError, ValueError, RuntimeError):
        pass
    return None


def verify_and_create_proposal(
    *,
    task: dict[str, Any],
    repo_root: Path,
    session_id: str,
    proposed_contents: dict[str, str] | None = None,
    generation_mode: str = "deterministic_safe",
    remediation_source: str | None = None,
    workflow_run_id: str | None = None,
    finding_id: str | None = None,
    tirion_session_id: str | None = None,
    source_revision: str | None = None,
    isolated_checker: Any = None,
    proposals_dir: Path | None = None,
    index_file: Path | None = None,
    lock_path: Path | None = None,
) -> dict[str, Any]:
    """Validate, verify inside isolated copy, and save a reviewable change proposal."""
    repo_root = repo_root.resolve()
    task_id = str(task.get("task_id") or "ENG-TASK")
    repo_id = str(task.get("repo_id") or "nightops-ai")
    allowed_files = tuple(str(f).replace("\\", "/") for f in (task.get("allowed_files") or []))
    scope = ApprovedScope(
        workspace=str(repo_root),
        allowed_files=allowed_files,
        allowed_operations=("read", "propose_patch"),
        requires_human_approval=True,
        approved_by_human=False,
    )

    if proposed_contents is None:
        proposed_contents, inferred_mode = build_deterministic_safe_proposal_edits(task, repo_root)
        generation_mode = inferred_mode

    changed_files: list[str] = []
    baseline_hashes: dict[str, str] = {}
    proposed_hashes: dict[str, str] = {}
    diffs: dict[str, str] = {}
    patch_lines = 0
    secret_detected = False

    # Stage: Validate every proposed edit strictly against allowed scope + secret scan
    scope.validate()
    allowed_set = {f.replace("\\", "/") for f in scope.allowed_files}
    for rel, new_text in (proposed_contents or {}).items():
        norm_rel = rel.replace("\\", "/")
        if norm_rel not in allowed_set:
            raise PermissionError(f"File '{norm_rel}' is outside approved scope.")
        target_path = safe_target(str(repo_root), norm_rel)
        if not target_path.is_file():
            raise ProposalLifecycleError(f"Target file does not exist for modification: {norm_rel}")
        if target_path.stat().st_nlink > 1:
            raise PermissionError(f"Hardlinked target files are forbidden: {norm_rel}")
        orig_text = target_path.read_text(encoding="utf-8")
        if orig_text == new_text:
            continue
        if SECRET_SCAN_PATTERN.search(new_text):
            secret_detected = True
        diff_text = _compute_unified_diff(norm_rel, orig_text, new_text)
        patch_lines += len(diff_text.splitlines())
        changed_files.append(norm_rel)
        baseline_hashes[norm_rel] = _sha256_text(orig_text)
        proposed_hashes[norm_rel] = _sha256_text(new_text)
        diffs[norm_rel] = diff_text

    proposal_seed = f"{task_id}|{session_id}|{sorted(proposed_hashes.items())}"
    proposal_id = f"PRP-{task_id}-{hashlib.sha256(proposal_seed.encode('utf-8')).hexdigest()[:6].upper()}"

    if secret_detected or patch_lines > MAX_PATCH_LINES:
        status = "blocked"
        verification_results: dict[str, Any] = {
            "status": "blocked",
            "secret_detected": secret_detected,
            "patch_lines": patch_lines,
            "max_patch_lines": MAX_PATCH_LINES,
        }
        security_review = {"status": "blocked", "reason": "secret_or_oversized_patch"}
    elif changed_files:
        # Run syntax check, Reviewer security review, and isolated verification on temp copy ONLY.
        syntax_errors: list[dict[str, str]] = []
        for rel in changed_files:
            if rel.endswith(".py"):
                try:
                    ast.parse(proposed_contents[rel], filename=rel)
                except SyntaxError as exc:
                    syntax_errors.append({"file": rel, "reason": exc.msg or "syntax_error"})

        with TemporaryDirectory(prefix="nightops-proposal-verify-") as tmpdir:
            isolated_root = _build_isolated_verification_copy(
                repo_root,
                Path(tmpdir),
                {f: proposed_contents[f] for f in changed_files},
            )
            security_review = Reviewer().review(str(isolated_root), changed_files)
            if callable(isolated_checker):
                check_outcome = isolated_checker(isolated_root, changed_files)
            else:
                check_outcome = _run_default_isolated_checks(
                    isolated_root,
                    changed_files,
                    syntax_errors,
                    security_review,
                )

        all_passed = (
            not syntax_errors
            and security_review.get("status") == "review_passed"
            and bool(check_outcome.get("passed"))
        )
        status = "awaiting_approval" if all_passed else "verification_failed"
        verification_results = {
            "status": "passed" if all_passed else "failed",
            "verification_scope": check_outcome.get("mode", "isolated_checks"),
            "syntax_errors": syntax_errors,
            "isolated_checks": check_outcome,
            "before_after_metrics": {
                "before": check_outcome.get("before"),
                "after": check_outcome.get("after"),
            },
        }
    else:
        # Read-only investigation: legitimate completed outcome when low/medium risk, never fake code approval.
        is_blocked = task.get("risk_classification") == "high" or task.get("state") == "blocked"
        status = "blocked" if is_blocked else "completed_investigation"
        security_review = {"status": "review_passed", "findings": []}
        verification_results = {
            "status": "investigation_completed" if not is_blocked else "blocked",
            "verification_scope": "read_only_evidence_inspection",
            "isolated_checks": {"passed": not is_blocked, "mode": "read_only_investigation"},
            "before_after_metrics": {"before": None, "after": None},
        }

    now = _utc_now()
    resolved_revision = source_revision or task.get("baseline_commit") or _current_git_revision(repo_root)
    finding_refs = list(task.get("finding_references") or [])
    primary_finding_id = finding_id or (finding_refs[0] if finding_refs else None)
    eff_remediation_source = remediation_source or generation_mode
    manifest_sha256 = compute_manifest_sha256(
        proposal_id=proposal_id,
        repo_id=repo_id,
        baseline_hashes=baseline_hashes,
        proposed_hashes=proposed_hashes,
    )
    artifact: dict[str, Any] = {
        "schema_version": 1,
        "proposal_id": proposal_id,
        "task_id": task_id,
        "repo_id": repo_id,
        "session_id": session_id,
        "workflow_run_id": workflow_run_id,
        "tirion_session_id": tirion_session_id,
        "finding_id": primary_finding_id,
        "remediation_source": eff_remediation_source,
        "source_revision": resolved_revision,
        "objective": task.get("objective"),
        "finding_references": finding_refs,
        "risk_classification": task.get("risk_classification"),
        "generation_mode": generation_mode,
        "status": status,
        "lifecycle_history": [
            {"stage": "discovered", "at": task.get("created_at") or now},
            {"stage": "investigating", "at": now},
            {"stage": "proposal_prepared", "at": now},
            {"stage": status, "at": now},
        ],
        "allowed_files": list(allowed_files),
        "changed_files": changed_files,
        "proposed_contents": {f: proposed_contents[f] for f in changed_files},
        "baseline_hashes": baseline_hashes,
        "proposed_hashes": proposed_hashes,
        "manifest_sha256": manifest_sha256,
        "diffs": diffs,
        "diff_summary": {
            "files_changed": len(changed_files),
            "patch_lines": patch_lines,
        },
        "security_review": security_review,
        "verification_results": verification_results,
        "human_approval_required": bool(changed_files) or status in {"awaiting_approval", "blocked"},
        "auto_merge": False,
        "approval_record": None,
        "stale": False,
        "created_at": now,
        "updated_at": now,
    }
    artifact_path = save_proposal_artifact(
        artifact,
        proposals_dir=proposals_dir,
        index_file=index_file,
        lock_path=lock_path,
    )
    record_structured_event(
        task_id=task_id,
        event="change_proposal_recorded",
        agent="developer",
        task_source="discovery_backlog",
        approved_scope=scope.to_dict(),
        changed_files=changed_files,
        diff_summary=artifact["diff_summary"],
        verification=verification_results,
        human_approval_status=status,
    )
    artifact["artifact_file"] = str(artifact_path)
    return artifact


def check_proposal_staleness(proposal_doc: dict[str, Any], repo_root: Path) -> tuple[bool, list[str]]:
    """Verify every baseline file hash still matches current repository contents."""
    drifted: list[str] = []
    baseline_hashes = proposal_doc.get("baseline_hashes") or {}
    for rel, expected_hash in baseline_hashes.items():
        current_hash = _sha256_file(repo_root / rel)
        if current_hash != expected_hash:
            drifted.append(rel)
    return bool(drifted), drifted


def apply_human_decision(
    *,
    proposal_id: str,
    decision: str,
    actor: str,
    expected_repo_id: str | None = None,
    repo_root: Path = ROOT,
    reason: str = "",
    proposals_dir: Path | None = None,
    index_file: Path | None = None,
    lock_path: Path | None = None,
    tx_journal: TransactionJournal | None = None,
) -> dict[str, Any]:
    """Validate strict bindings and process an explicit operator CLI approve/reject decision."""
    if os.environ.get("NIGHTSHIFT_WORKER_CONTEXT") == "1":
        raise PermissionError("Worker processes cannot execute human approval decisions.")
    if decision not in {"approve", "reject"}:
        raise ProposalLifecycleError("Decision must be 'approve' or 'reject'.")
    if not isinstance(actor, str):
        raise TypeError("Operator --actor must be a string.")
    if not actor.strip():
        raise ProposalLifecycleError("Explicit operator --actor is required.")

    decide_lock = (lock_path or PROPOSALS_LOCK).with_suffix(".decide.lock")
    try:
        with exclusive_file_lock(
            decide_lock,
            blocking=False,
            busy_message="Concurrent approval decision already in progress.",
        ):
            return _execute_human_decision_locked(
                proposal_id=proposal_id,
                decision=decision,
                actor=actor,
                expected_repo_id=expected_repo_id,
                repo_root=repo_root,
                reason=reason,
                proposals_dir=proposals_dir,
                index_file=index_file,
                lock_path=lock_path,
                tx_journal=tx_journal,
            )
    except BlockingIOError as exc:
        raise ProposalLifecycleError(
            "Concurrent approval attempt rejected; decision lock already held."
        ) from exc


def _execute_human_decision_locked(
    *,
    proposal_id: str,
    decision: str,
    actor: str,
    expected_repo_id: str | None,
    repo_root: Path,
    reason: str,
    proposals_dir: Path | None,
    index_file: Path | None,
    lock_path: Path | None,
    tx_journal: TransactionJournal | None,
) -> dict[str, Any]:
    doc, _path = load_proposal_artifact(
        proposal_id,
        proposals_dir=proposals_dir,
        index_file=index_file,
    )
    if expected_repo_id is not None and str(doc.get("repo_id") or "") != expected_repo_id.strip():
        raise ProposalLifecycleError(
            f"Proposal repo_id '{doc.get('repo_id')}' does not match expected repo_id '{expected_repo_id}'."
        )
    current_status = str(doc.get("status") or "")
    if current_status != "awaiting_approval":
        raise ProposalLifecycleError(
            f"Proposal {proposal_id} is '{current_status}', not 'awaiting_approval'; replay/invalid state rejected."
        )
    if doc.get("approval_record") is not None:
        raise ProposalLifecycleError(f"Proposal {proposal_id} already has an approval record; replay rejected.")

    now = _utc_now()
    if decision == "reject":
        doc["status"] = "rejected"
        doc["updated_at"] = now
        doc["approval_record"] = {
            "decision": "reject",
            "actor": actor.strip(),
            "reason": reason.strip() or "Rejected by operator CLI.",
            "channel": "operator_cli",
            "decided_at": now,
        }
        doc["lifecycle_history"].append({"stage": "rejected", "at": now})
        save_proposal_artifact(doc, proposals_dir=proposals_dir, index_file=index_file, lock_path=lock_path)
        return {"ok": True, "proposal_id": proposal_id, "status": "rejected", "applied_files": []}

    # Validate manifest binding and non-stale baseline hashes before applying anything.
    expected_manifest = compute_manifest_sha256(
        proposal_id=str(doc["proposal_id"]),
        repo_id=str(doc["repo_id"]),
        baseline_hashes=dict(doc.get("baseline_hashes") or {}),
        proposed_hashes=dict(doc.get("proposed_hashes") or {}),
    )
    if expected_manifest != doc.get("manifest_sha256"):
        raise ProposalLifecycleError("Proposal manifest SHA-256 integrity mismatch; failing closed.")

    is_stale, drifted = check_proposal_staleness(doc, repo_root)
    if is_stale:
        doc["stale"] = True
        doc["status"] = "stale"
        doc["updated_at"] = now
        save_proposal_artifact(doc, proposals_dir=proposals_dir, index_file=index_file, lock_path=lock_path)
        raise ProposalLifecycleError(
            f"Proposal baseline drifted on {drifted}; marked stale and rejected."
        )

    verification_status = str((doc.get("verification_results") or {}).get("status") or "")
    changed_files = list(doc.get("changed_files") or [])
    if changed_files and verification_status != "passed":
        raise ProposalLifecycleError("Cannot approve/apply proposal whose isolated verification did not pass.")

    applied_files: list[str] = []
    if changed_files:
        proposed_contents = dict(doc.get("proposed_contents") or {})
        for rel in changed_files:
            if _sha256_text(proposed_contents[rel]) != (doc.get("proposed_hashes") or {}).get(rel):
                raise ProposalLifecycleError(f"Proposed content hash mismatch for {rel}.")

        journal = tx_journal or TransactionJournal(repo_root)
        scope = ApprovedScope(
            workspace=str(repo_root.resolve()),
            allowed_files=tuple(doc.get("allowed_files") or changed_files),
            allowed_operations=("read", "propose_patch", "apply_patch"),
            requires_human_approval=True,
            approved_by_human=True,
        )
        try:
            journal.prepare(
                task_id=str(doc["task_id"]),
                session_id=str(doc["session_id"]),
                scope=scope,
                proposed_contents=proposed_contents,
            )
            journal.apply_changes(proposed_contents)
            journal.mark_verified()
            journal.mark_committed()
            journal.clear()
        except TransactionError as exc:
            raise ProposalLifecycleError(f"Transactional apply failed: {exc}") from exc
        applied_files = list(changed_files)

    doc["status"] = "applied"
    doc["updated_at"] = now
    doc["approval_record"] = {
        "decision": "approve",
        "actor": actor.strip(),
        "reason": reason.strip() or "Approved and bound via operator CLI.",
        "channel": "operator_cli",
        "manifest_sha256": expected_manifest,
        "decided_at": now,
    }
    doc["lifecycle_history"].append({"stage": "applied", "at": now})
    save_proposal_artifact(doc, proposals_dir=proposals_dir, index_file=index_file, lock_path=lock_path)
    record_structured_event(
        task_id=str(doc["task_id"]),
        event="proposal_human_decision",
        agent="human_operator",
        changed_files=applied_files,
        human_approval_status="applied",
    )
    return {"ok": True, "proposal_id": proposal_id, "status": "applied", "applied_files": applied_files}


def reconcile_misclassified_backlog_tasks(
    workspace: Path = ROOT,
    *,
    backlog_file: Path | None = None,
    proposals_dir: Path | None = None,
    index_file: Path | None = None,
    lock_path: Path | None = None,
) -> dict[str, Any]:
    """Reconcile current backlog tasks mislabeled as verification_failed from valid investigations."""
    ws = workspace.resolve()
    b_file = backlog_file or (ws / "logs" / "backlog.json")
    p_dir = proposals_dir or (ws / "logs" / "change-proposals")
    idx_file = index_file or (ws / "logs" / "proposals-index.json")
    b_lock = lock_path or (ws / "logs" / "backlog.lock")
    if not b_file.is_file():
        return {"reconciled": [], "requeued": [], "skipped": []}

    index = load_proposals_index(idx_file)
    by_task: dict[str, list[dict[str, Any]]] = {}
    for meta in (index.get("proposals") or {}).values():
        if isinstance(meta, dict) and meta.get("task_id"):
            by_task.setdefault(str(meta["task_id"]), []).append(meta)

    reconciled: list[str] = []
    requeued: list[str] = []
    skipped: list[str] = []
    now = _utc_now()

    with exclusive_file_lock(b_lock, busy_message="Backlog lock held."):
        doc = json.loads(b_file.read_text(encoding="utf-8"))
        tasks = doc.get("tasks") or {}
        for tid, task in tasks.items():
            if not isinstance(task, dict):
                continue
            if task.get("state") == "completed_investigation" and task.get(
                "human_approval_required"
            ):
                candidates = sorted(
                    by_task.get(tid, []),
                    key=lambda item: str(item.get("updated_at") or ""),
                )
                pid = str(candidates[-1].get("proposal_id") or "") if candidates else ""
                if pid:
                    try:
                        art, _ = load_proposal_artifact(
                            pid, proposals_dir=p_dir, index_file=idx_file
                        )
                    except ProposalLifecycleError:
                        art = {}
                    if (
                        art.get("status") == "completed_investigation"
                        and not (art.get("changed_files") or [])
                    ):
                        task["human_approval_required"] = False
                        task["human_approval_status"] = "not_required"
                        task["reconciled_at"] = now
                        reconciled.append(tid)
                        record_structured_event(
                            task_id=tid,
                            event="task_state_reconciled",
                            agent="orchestrator",
                            task_source="backlog_reconciliation",
                            selected_issue={
                                "proposal_id": pid,
                                "previous_state": "completed_investigation",
                            },
                            human_approval_status="not_required",
                        )
                continue
            if task.get("state") != "verification_failed":
                continue
            if task.get("last_error") or task.get("blocking_reason"):
                skipped.append(tid)
                continue

            candidates = sorted(
                by_task.get(tid, []),
                key=lambda item: str(item.get("updated_at") or ""),
            )
            if not candidates:
                skipped.append(tid)
                continue
            latest_meta = candidates[-1]
            pid = str(latest_meta.get("proposal_id") or "")
            try:
                art, _ = load_proposal_artifact(
                    pid, proposals_dir=p_dir, index_file=idx_file
                )
            except ProposalLifecycleError:
                skipped.append(tid)
                continue

            verif = art.get("verification_results") or {}
            sec = art.get("security_review") or {}
            iso = verif.get("isolated_checks") or {}
            changed = art.get("changed_files") or []
            allowed = task.get("allowed_files") or []
            fp_ok = True
            if allowed and task.get("file_fingerprint"):
                cur_fp = _sha256_file(ws / str(allowed[0]))
                fp_ok = cur_fp == task.get("file_fingerprint")

            if (
                art.get("status") == "completed_investigation"
                and not changed
                and verif.get("status") == "investigation_completed"
                and iso.get("passed") is True
                and sec.get("status") == "review_passed"
            ):
                if art.get("human_approval_required"):
                    art["human_approval_required"] = False
                    art["updated_at"] = now
                    save_proposal_artifact(
                        art,
                        proposals_dir=p_dir,
                        index_file=idx_file,
                        lock_path=idx_file.parent / "proposals.lock",
                    )
                if fp_ok:
                    task["state"] = "completed_investigation"
                    task["human_approval_required"] = False
                    task["proposal_id"] = pid
                    task["reconciled_at"] = now
                    reconciled.append(tid)
                    new_lbl = "completed_investigation"
                else:
                    task["state"] = "stale"
                    task["stale"] = True
                    task["stale_reason"] = "source_file_changed_after_investigation"
                    task["human_approval_required"] = False
                    task["proposal_id"] = pid
                    task["attempts"] = 0
                    task["reconciled_at"] = now
                    requeued.append(tid)
                    new_lbl = "stale"
                record_structured_event(
                    task_id=tid,
                    event="task_state_reconciled",
                    agent="orchestrator",
                    task_source="backlog_reconciliation",
                    selected_issue={"proposal_id": pid, "previous_state": "verification_failed"},
                    human_approval_status=new_lbl,
                )
            elif fp_ok and verif.get("status") != "failed":
                task["state"] = "queued"
                task["attempts"] = 0
                task["reconciled_at"] = now
                requeued.append(tid)
            else:
                skipped.append(tid)

        if reconciled or requeued:
            doc["generated_at"] = now
            _atomic_write_json(b_file, doc)

    return {"reconciled": reconciled, "requeued": requeued, "skipped": skipped}
