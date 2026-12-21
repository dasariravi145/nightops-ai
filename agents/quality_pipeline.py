"""Ten-stage quality gate pipeline for Tirion-proposed engineering changes."""

import ast
import json
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from agents import journal as rollback_journal
from agents.audit import record_structured_event
from agents.change_validator import FORBIDDEN_CHANGE_PATHS
from agents.contracts import AgentHandoffContract, ApprovedScope, HandoffEvidence
from agents.issue_prioritizer import EngineeringTaskProposal
from agents.reviewer import Reviewer
from agents.safety import PROTECTED_DIRS, PROTECTED_SUFFIXES, safe_target
from agents.tester import Tester
from agents.tx_journal import MAX_TX_FILES, TransactionError, TransactionJournal
from agents.workflow import ROOT
from agents.workflow_state import WorkflowStateStore
from integrations.budget import unified_budget_status
from integrations.control import checkpoint
from integrations.process import run_process
from integrations.sonar import SonarAdapter, SonarError
from integrations.tirion_worker import IsolatedTirionWorker, TirionTaskRequest

PROPOSALS_DIR = ROOT / "logs" / "change-proposals"


def _build_isolated_verification_copy(
    source_root: Path,
    dest_root: Path,
    proposed_contents: dict[str, str],
) -> Path:
    """Create a read/test copy of source_root with proposed changes overlaid cleanly."""
    excluded_dirs = PROTECTED_DIRS | {"sandbox", "node_modules"}
    for entry in source_root.iterdir():
        if entry.is_symlink() or entry.name in excluded_dirs:
            continue
        if entry.name.lower().startswith(".env") or entry.suffix.lower() in PROTECTED_SUFFIXES:
            continue
        dest_entry = dest_root / entry.name
        if entry.is_dir():
            shutil.copytree(
                entry,
                dest_entry,
                symlinks=False,
                ignore=shutil.ignore_patterns(
                    "__pycache__", "*.pyc", ".env*", "*.key", "*.pem", "node_modules"
                ),
            )
        elif entry.is_file() and entry.stat().st_nlink == 1:
            shutil.copy2(entry, dest_entry)

    for rel, content in proposed_contents.items():
        target = safe_target(str(dest_root), rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return dest_root

PIPELINE_STATUSES = (
    "proposed",
    "implemented",
    "verification_pending",
    "verification_failed",
    "quality_gate_passed",
    "awaiting_human_approval",
    "rejected",
    "rolled_back",
)

MANDATORY_STAGES = (
    "scope_validation",
    "tirion_execution",
    "diff_validation",
    "security_review",
    "syntax_validation",
    "unit_tests",
    "lint_checks",
    "sonarqube_analysis",
    "quality_gate_verification",
    "human_review_readiness",
)


def _save_change_proposal(
    proposals_dir: Path,
    task_id: str,
    payload: dict[str, Any],
) -> Path:
    proposals_dir.mkdir(parents=True, exist_ok=True)
    safe_id = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in task_id)
    target = proposals_dir / f"{safe_id}.json"
    tmp = target.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    tmp.replace(target)
    return target


class QualityGatePipeline:
    """Coordinate scope, Tirion execution, verification, SonarQube gate, and proposal staging."""

    def __init__(
        self,
        *,
        workspace: Path | None = None,
        worker: IsolatedTirionWorker | None = None,
        tester: Tester | None = None,
        reviewer: Reviewer | None = None,
        sonar_adapter: SonarAdapter | None = None,
        proposals_dir: Path | None = None,
        state_store: WorkflowStateStore | None = None,
    ) -> None:
        self.workspace = (workspace or ROOT).resolve()
        self.worker = worker or IsolatedTirionWorker()
        self.tester = tester or Tester()
        self.reviewer = reviewer or Reviewer()
        self.sonar = sonar_adapter or SonarAdapter()
        self.proposals_dir = proposals_dir or PROPOSALS_DIR
        self.state_store = state_store or WorkflowStateStore()
        self.tx_journal = TransactionJournal(self.workspace)

    def run(
        self,
        proposal: EngineeringTaskProposal,
        *,
        session_id: str,
        instructions: str,
        apply_changes: bool = False,
        approved_by_human: bool = False,
        run_sonar_scan: bool = True,
        sonar_token: str | None = None,
        task_source: str = "sonarqube",
    ) -> dict[str, Any]:
        """Execute the 10-stage verification pipeline and return a reviewable proposal."""
        checkpoint()
        stage_results: dict[str, dict[str, Any]] = {
            stage: {"status": "pending"} for stage in MANDATORY_STAGES
        }
        status = "proposed"
        rollback_outcome = "not_needed"
        proposal_path: str | None = None

        scope = ApprovedScope(
            workspace=str(self.workspace),
            allowed_files=proposal.allowed_files,
            allowed_operations=(
                ("read", "propose_patch", "apply_patch")
                if apply_changes
                else ("read", "propose_patch")
            ),
            requires_human_approval=True,
            approved_by_human=approved_by_human,
            max_files=proposal.max_files,
        )

        # Stage 1: Scope validation
        try:
            scope.validate()
            if not proposal.risk.auto_selectable:
                raise PermissionError("Task risk classification blocks automated delegation.")
            if not scope.allowed_files:
                raise PermissionError("No approved target files in task scope.")
            for rel in scope.allowed_files:
                norm = (
                    safe_target(str(self.workspace), rel)
                    .resolve()
                    .relative_to(self.workspace)
                    .as_posix()
                )
                if norm in FORBIDDEN_CHANGE_PATHS:
                    raise PermissionError(f"Forbidden target path in scope: {norm}")
            if apply_changes and (not approved_by_human or len(scope.allowed_files) > MAX_TX_FILES):
                raise PermissionError(
                    "Live workspace application requires human approval "
                    f"and <= {MAX_TX_FILES} files."
                )
            stage_results["scope_validation"] = {"status": "passed"}
        except (ValueError, PermissionError) as exc:
            stage_results["scope_validation"] = {"status": "failed", "reason": str(exc)}
            return self._finalize(
                proposal=proposal,
                session_id=session_id,
                task_source=task_source,
                scope=scope,
                status="rejected",
                stage_results=stage_results,
                rollback_outcome=rollback_outcome,
                proposal_path=proposal_path,
                tirion_outcome={"status": "skipped"},
            )

        # Stage 2: Tirion execution (isolated workspace with retained staging directory)
        staging_dir = str(
            self.proposals_dir.parent / "staged-proposals" / f"{proposal.task_id}-{session_id}"
        )
        request = TirionTaskRequest(
            task_id=proposal.task_id,
            session_id=session_id,
            scope=scope,
            instructions=instructions,
            issue_context_fenced=proposal.description_fenced,
            staging_dir=staging_dir,
        )
        tirion_result = self.worker.run_task(request)
        if tirion_result.get("status") not in {"implemented", "unchanged"}:
            stage_results["tirion_execution"] = {
                "status": "failed",
                "failure_category": tirion_result.get("failure_category"),
            }
            return self._finalize(
                proposal=proposal,
                session_id=session_id,
                task_source=task_source,
                scope=scope,
                status="rejected",
                stage_results=stage_results,
                rollback_outcome=rollback_outcome,
                proposal_path=proposal_path,
                tirion_outcome=tirion_result,
            )
        stage_results["tirion_execution"] = {
            "status": "passed",
            "tirion_status": tirion_result.get("status"),
        }

        # Stage 3: Diff validation
        validation = tirion_result.get("validation") or {}
        if not validation.get("valid"):
            stage_results["diff_validation"] = {
                "status": "failed",
                "reason": validation.get("rejection_reason"),
            }
            return self._finalize(
                proposal=proposal,
                session_id=session_id,
                task_source=task_source,
                scope=scope,
                status="rejected",
                stage_results=stage_results,
                rollback_outcome=rollback_outcome,
                proposal_path=proposal_path,
                tirion_outcome=tirion_result,
                validation=validation,
            )
        changed_files = list(validation.get("changed_files") or [])
        stage_results["diff_validation"] = {
            "status": "passed",
            "diff_summary": validation.get("diff_summary"),
        }
        status = "implemented" if changed_files else "proposed"

        # Optional transactional apply inside workspace when explicitly human-approved
        applied_files: list[str] = []
        if apply_changes and changed_files:
            tx_contents = {
                rel: validation["proposed_contents"][rel] for rel in changed_files
            }
            self.tx_journal.prepare(
                task_id=proposal.task_id,
                session_id=session_id,
                scope=scope,
                proposed_contents=tx_contents,
            )
            self.tx_journal.apply_changes(tx_contents)
            applied_files = list(changed_files)

        status = "verification_pending"
        verification_passed = False
        try:
            # Stage 4: Security review
            review = (
                self.reviewer.review(str(self.workspace), applied_files)
                if applied_files
                else validation["review"]
            )
            if review.get("status") != "review_passed":
                stage_results["security_review"] = {
                    "status": "failed",
                    "findings": review.get("findings", []),
                }
                status = "verification_failed"
                return self._finalize(
                    proposal=proposal,
                    session_id=session_id,
                    task_source=task_source,
                    scope=scope,
                    status=status,
                    stage_results=stage_results,
                    rollback_outcome=self._maybe_rollback(applied_files),
                    proposal_path=proposal_path,
                    tirion_outcome=tirion_result,
                    validation=validation,
                )
            stage_results["security_review"] = {"status": "passed"}

            # Stage 5: Syntax validation
            for rel in changed_files:
                if rel.endswith(".py"):
                    code = (
                        (self.workspace / rel).read_text(encoding="utf-8")
                        if applied_files
                        else validation["proposed_contents"][rel]
                    )
                    try:
                        ast.parse(code, filename=rel)
                    except SyntaxError as exc:
                        stage_results["syntax_validation"] = {
                            "status": "failed",
                            "file": rel,
                            "reason": exc.msg,
                        }
                        return self._finalize(
                            proposal=proposal,
                            session_id=session_id,
                            task_source=task_source,
                            scope=scope,
                            status="verification_failed",
                            stage_results=stage_results,
                            rollback_outcome=self._maybe_rollback(applied_files),
                            proposal_path=proposal_path,
                            tirion_outcome=tirion_result,
                            validation=validation,
                        )
            stage_results["syntax_validation"] = {"status": "passed"}

            # Stages 6 & 7: Unit tests + Lint checks on actual proposed changes (not untouched repo)
            if changed_files and not applied_files and validation.get("proposed_contents"):
                with TemporaryDirectory(prefix="nightops-verify-") as verify_dir:
                    verify_root = _build_isolated_verification_copy(
                        self.workspace,
                        Path(verify_dir),
                        validation["proposed_contents"],
                    )
                    checks = self.tester.run_checks(str(verify_root))
            else:
                checks = self.tester.run_checks(str(self.workspace))
            results_map = checks.get("results") or {}
            pytest_res = results_map.get("pytest")
            ruff_res = results_map.get("ruff")

            tests_ok = bool(pytest_res and pytest_res.get("passed") is True)
            lint_ok = bool(ruff_res and ruff_res.get("passed") is True)
            stage_results["unit_tests"] = {
                "status": "passed" if tests_ok else "failed",
                "exit_code": pytest_res.get("exit_code") if pytest_res else None,
            }
            stage_results["lint_checks"] = {
                "status": "passed" if lint_ok else "failed",
                "exit_code": ruff_res.get("exit_code") if ruff_res else None,
            }
            if not tests_ok or not lint_ok:
                return self._finalize(
                    proposal=proposal,
                    session_id=session_id,
                    task_source=task_source,
                    scope=scope,
                    status="verification_failed",
                    stage_results=stage_results,
                    rollback_outcome=self._maybe_rollback(applied_files),
                    proposal_path=proposal_path,
                    tirion_outcome=tirion_result,
                    validation=validation,
                )

            # Stages 8 & 9: SonarQube analysis & Quality Gate verification
            sonar_analysis, gate_result = self._run_sonar_stages(
                run_sonar_scan=run_sonar_scan,
                sonar_token=sonar_token,
            )
            stage_results["sonarqube_analysis"] = sonar_analysis
            stage_results["quality_gate_verification"] = gate_result
            if sonar_analysis["status"] != "passed" or gate_result["status"] != "passed":
                return self._finalize(
                    proposal=proposal,
                    session_id=session_id,
                    task_source=task_source,
                    scope=scope,
                    status="verification_failed",
                    stage_results=stage_results,
                    rollback_outcome=self._maybe_rollback(applied_files),
                    proposal_path=proposal_path,
                    tirion_outcome=tirion_result,
                    validation=validation,
                    sonar_gate=gate_result,
                )

            status = "quality_gate_passed"
            if applied_files:
                self.tx_journal.mark_verified()
                self.tx_journal.mark_committed()
            verification_passed = True

            # Stage 10: Human review readiness (local proposal only, never auto-merge)
            from agents.proposals import (
                compute_manifest_sha256,
                save_proposal_artifact,
            )

            now_iso = datetime.now(UTC).isoformat()
            repo_id = str(getattr(proposal, "repo_id", None) or self.workspace.name or "nightops-ai")
            source_rev: str | None = None
            try:
                rev_proc = run_process(
                    ["git", "-C", str(self.workspace), "rev-parse", "HEAD"],
                    cwd=self.workspace,
                    timeout=10,
                    check=False,
                )
                if rev_proc.returncode == 0 and rev_proc.stdout.strip():
                    source_rev = rev_proc.stdout.strip()[:16]
            except (OSError, ValueError, RuntimeError):
                pass

            proposal_id = f"PRP-{proposal.task_id}-{session_id.replace(':', '-')}"
            baseline_hashes = dict(validation.get("baseline_hashes", {}))
            proposed_hashes = dict(validation.get("proposed_hashes", {}))
            manifest_sha = compute_manifest_sha256(
                proposal_id=proposal_id,
                repo_id=repo_id,
                baseline_hashes=baseline_hashes,
                proposed_hashes=proposed_hashes,
            )
            diffs_map = dict(validation.get("diffs", {}))
            proposal_doc = {
                "schema_version": 1,
                "proposal_id": proposal_id,
                "generated_at": now_iso,
                "created_at": now_iso,
                "updated_at": now_iso,
                "task_id": proposal.task_id,
                "repo_id": repo_id,
                "session_id": session_id,
                "workflow_run_id": getattr(proposal, "workflow_run_id", None),
                "finding_id": proposal.issue_ids[0] if proposal.issue_ids else None,
                "remediation_source": "tirion_isolated",
                "generation_mode": "tirion_isolated",
                "source_revision": source_rev,
                "title": proposal.title,
                "issue_ids": list(proposal.issue_ids),
                "risk": proposal.risk.to_dict(),
                "allowed_files": list(proposal.allowed_files),
                "changed_files": changed_files,
                "proposed_contents": dict(validation.get("proposed_contents", {})),
                "baseline_hashes": baseline_hashes,
                "proposed_hashes": proposed_hashes,
                "manifest_sha256": manifest_sha,
                "staged_proposal_dir": tirion_result.get("staged_proposal_dir"),
                "diffs": diffs_map,
                "diff_summary": validation.get("diff_summary", {}),
                "stage_results": stage_results,
                "validation_results": {
                    "status": "passed",
                    "isolated_checks": stage_results,
                },
                "security_review": stage_results.get("security_review", {"status": "review_passed"}),
                "sonar_gate": gate_result,
                "human_approval_required": True,
                "auto_merge": False,
                "auto_deploy": False,
                "stale": False,
                "status": "awaiting_approval",
            }
            saved = save_proposal_artifact(
                proposal_doc,
                proposals_dir=self.proposals_dir,
                index_file=self.proposals_dir.parent / "proposals-index.json",
                lock_path=self.proposals_dir.parent / "proposals.lock",
            )
            proposal_path = str(saved)
            stage_results["human_review_readiness"] = {
                "status": "passed",
                "proposal_id": proposal_id,
                "proposal_file": proposal_path,
            }
            status = "awaiting_human_approval"

            if applied_files and verification_passed:
                self.tx_journal.clear()
                rollback_outcome = "cleared_after_verification"

            return self._finalize(
                proposal=proposal,
                session_id=session_id,
                task_source=task_source,
                scope=scope,
                status=status,
                stage_results=stage_results,
                rollback_outcome=rollback_outcome,
                proposal_path=proposal_path,
                tirion_outcome=tirion_result,
                validation=validation,
                sonar_gate=gate_result,
            )
        finally:
            if applied_files and not verification_passed and self.tx_journal.has_unresolved():
                try:
                    self.tx_journal.recover()
                except TransactionError:
                    pass
            if applied_files and not verification_passed and rollback_journal.JOURNAL.exists():
                rollback_journal.recover()

    def _run_sonar_stages(
        self,
        *,
        run_sonar_scan: bool,
        sonar_token: str | None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            if run_sonar_scan:
                scan = self.sonar.analyze(token=sonar_token)
                analysis = {
                    "status": "passed" if scan.get("status") == "passed" else "failed",
                    "exit_code": scan.get("exit_code"),
                }
            else:
                analysis = {"status": "failed", "reason": "sonarqube_analysis_not_executed"}

            gate = self.sonar.fetch_quality_gate(token=sonar_token)
            gate_ok = bool(gate.get("passed") is True and gate.get("status") == "passed")
            gate_stage = {
                "status": "passed" if gate_ok else "failed",
                "raw_status": gate.get("raw_status"),
                "conditions": gate.get("conditions", []),
            }
            return analysis, gate_stage
        except (SonarError, RuntimeError, OSError, ValueError) as exc:
            err_name = type(exc).__name__
            return (
                {"status": "failed", "error": err_name},
                {"status": "failed", "error": err_name},
            )

    def _maybe_rollback(self, applied_files: list[str]) -> str:
        if not applied_files:
            return "not_applied_staged_only"
        if self.tx_journal.has_unresolved():
            outcome = self.tx_journal.recover()
            if outcome.get("recovered"):
                return f"rolled_back:{','.join(applied_files)}"
        if rollback_journal.JOURNAL.exists():
            rollback_journal.recover()
            return f"rolled_back:{','.join(applied_files)}"
        return "rolled_back"

    def _finalize(
        self,
        *,
        proposal: EngineeringTaskProposal,
        session_id: str,
        task_source: str,
        scope: ApprovedScope,
        status: str,
        stage_results: dict[str, dict[str, Any]],
        rollback_outcome: str,
        proposal_path: str | None,
        tirion_outcome: dict[str, Any],
        validation: dict[str, Any] | None = None,
        sonar_gate: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if rollback_outcome.startswith("rolled_back"):
            status = "rolled_back"

        validation_data = validation or {}
        changed_files = list(validation_data.get("changed_files") or [])
        diff_summary = validation_data.get("diff_summary") or {}

        evidence = HandoffEvidence(
            source="quality_pipeline",
            trust_level="trusted_runtime",
            summary=f"Pipeline finished with status={status}",
            metrics={"changed_files": len(changed_files), "rollback": rollback_outcome},
        )
        handoff = AgentHandoffContract(
            contract_id=f"{proposal.task_id}-pipeline",
            task_id=proposal.task_id,
            session_id=session_id,
            from_agent="reviewer",
            to_agent="orchestrator",
            stage="human_approval",
            idempotency_key=f"{proposal.task_id}:{session_id}:quality_pipeline:v1",
            approved_scope=scope,
            evidence=(evidence,),
            status=(
                "awaiting_approval"
                if status == "awaiting_human_approval"
                else ("failed" if status in {"verification_failed", "rolled_back"} else "blocked")
            ),
            trusted_decision={
                "trust_level": "trusted_runtime",
                "pipeline_status": status,
                "human_approval_required": True,
            },
        )

        record_structured_event(
            task_id=proposal.task_id,
            event="quality_pipeline_completed",
            agent="reviewer",
            task_source=task_source,
            handoff=handoff.to_dict(),
            selected_issue={"issue_ids": list(proposal.issue_ids)},
            risk_classification=proposal.risk.to_dict(),
            approved_scope=scope.to_dict(),
            tirion_outcome={
                "status": tirion_outcome.get("status"),
                "failure_category": tirion_outcome.get("failure_category"),
                "exit_code": tirion_outcome.get("exit_code"),
                "tirion_meta": tirion_outcome.get("tirion_meta"),
            },
            changed_files=changed_files,
            diff_summary=diff_summary,
            verification=stage_results,
            sonar_gate=sonar_gate,
            human_approval_status=(
                "pending_human_approval" if status == "awaiting_human_approval" else status
            ),
            rollback_outcome=rollback_outcome,
            budget_usage=unified_budget_status(),
        )

        return {
            "task_id": proposal.task_id,
            "session_id": session_id,
            "status": status,
            "all_mandatory_passed": all(
                stage_results[s].get("status") == "passed" for s in MANDATORY_STAGES
            ),
            "stage_results": stage_results,
            "changed_files": changed_files,
            "diffs": validation_data.get("diffs", {}),
            "diff_summary": diff_summary,
            "proposal_path": proposal_path,
            "rollback_outcome": rollback_outcome,
            "human_approval_required": True,
        }
