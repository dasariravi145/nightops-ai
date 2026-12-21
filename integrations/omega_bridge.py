"""Python bridge to the official Future AGI Omega Node.js ESM runtime."""

import os
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agents.audit import record_structured_event
from agents.contracts import (
    AgentHandoffContract,
    ApprovedScope,
    HandoffEvidence,
    fence_untrusted_text,
    validate_agent_output_envelope,
)
from agents.evidence import collect_evidence
from agents.issue_prioritizer import select_engineering_tasks, summarize_blocked_issues
from agents.platform_compat import (
    parse_node_version,
    resolve_node_executable,
    scrub_child_env,
    worker_child_env,
)
from agents.proposals import verify_and_create_proposal
from agents.quality_pipeline import QualityGatePipeline
from agents.safety import safe_target
from agents.tester import Tester
from agents.workflow_state import (
    DEFAULT_STAGES,
    WorkflowStateStore,
    verify_omega_checkpoint_file,
)
from integrations.budget import (
    BudgetExhausted,
    effective_remaining,
    operating_mode,
    unified_budget_status,
)
from integrations.control import checkpoint
from integrations.process import run_process
from integrations.sonar import SonarAdapter, SonarError

ROOT = Path(__file__).resolve().parent.parent
OMEGA_RUNTIME_DIR = ROOT / "omega_runtime"
OMEGA_ENTRYPOINT = OMEGA_RUNTIME_DIR / "nightops_workflow.mjs"
MIN_NODE_VERSION = (22, 18, 0)

FIVE_AGENT_PIPELINE = (
    ("orchestrator", "investigator", "repo_inspection", ("read", "analyze")),
    ("investigator", "developer", "omega_coordination", ("read", "analyze", "propose_patch")),
    ("developer", "tester", "tirion_worker", ("read", "propose_patch", "test")),
    ("tester", "reviewer", "security_review", ("read", "test", "review")),
    ("reviewer", "orchestrator", "morning_report", ("read", "review")),
)


def inspect_omega_runtime() -> dict[str, Any]:
    """Check Node.js compatibility and official @future-agi/omega-* package availability."""
    node_bin = resolve_node_executable()
    package_dir = OMEGA_RUNTIME_DIR / "node_modules" / "@future-agi"
    required = ("omega-core", "omega-sdk", "omega-memory")
    installed = {name: (package_dir / name).is_dir() for name in required}

    node_version_str = ""
    node_ok = False
    try:
        proc = run_process([node_bin, "--version"], cwd=ROOT, timeout=15, check=True)
        node_version_str = proc.stdout.strip()
        node_ok = parse_node_version(node_version_str) >= MIN_NODE_VERSION
    except (OSError, ValueError, RuntimeError) as exc:
        node_version_str = f"unavailable ({type(exc).__name__})"

    return {
        "node_executable": node_bin,
        "node_version": node_version_str,
        "node_meets_minimum": node_ok,
        "minimum_node_version": ".".join(str(x) for x in MIN_NODE_VERSION),
        "entrypoint_exists": OMEGA_ENTRYPOINT.is_file(),
        "packages_installed": installed,
        "ready": node_ok and OMEGA_ENTRYPOINT.is_file() and all(installed.values()),
    }


def build_five_agent_handoff_plan(
    *,
    task_id: str,
    session_id: str,
    workspace: str,
    description: str,
    approved_files: tuple[str, ...] = (),
    evidence_summary: str = "",
) -> list[AgentHandoffContract]:
    """Construct validated structured handoffs for the five-agent pipeline."""
    fenced_description = fence_untrusted_text("task_description", description)
    base_evidence = HandoffEvidence(
        source="repo_inspection",
        trust_level="trusted_runtime",
        summary=evidence_summary or "Deterministic repository inspection prepared.",
        metrics={"approved_file_count": len(approved_files)},
    )

    contracts: list[AgentHandoffContract] = []
    for index, (from_agent, to_agent, stage, ops) in enumerate(FIVE_AGENT_PIPELINE, start=1):
        scope = ApprovedScope(
            workspace=workspace,
            allowed_files=approved_files if "propose_patch" in ops else (),
            allowed_operations=ops,
            requires_human_approval=True,
            approved_by_human=False,
        )
        contract = AgentHandoffContract(
            contract_id=f"{task_id}-handoff-{index}",
            task_id=task_id,
            session_id=session_id,
            from_agent=from_agent,
            to_agent=to_agent,
            stage=stage,
            idempotency_key=f"{task_id}:{session_id}:{stage}:v1",
            approved_scope=scope,
            evidence=(base_evidence,),
            status="pending",
            model_suggestions=(fenced_description,),
            trusted_decision={
                "trust_level": "trusted_runtime",
                "requires_human_approval": True,
                "stage": stage,
            },
        )
        contract.validate()
        contracts.append(contract)
    return contracts


def run_omega_coordinated_workflow(
    task_id: str,
    description: str,
    *,
    approved_files: tuple[str, ...] = (),
    mode: str = "dry-run",
    query_sonar: bool = False,
    run_sonar_gate: bool = False,
    state_store: WorkflowStateStore | None = None,
    workspace: Path | None = None,
    checkpoint_path: str | None = None,
    authorize_live: bool = False,
    scheduler_session_id: str | None = None,
    repo_id: str = "nightops-ai",
) -> dict[str, Any]:
    """Coordinate a task through the Omega workflow runtime with persistent state."""
    checkpoint()
    if mode not in {"dry-run", "live", "resume"}:
        raise ValueError("mode must be 'dry-run', 'live', or 'resume'.")

    ws = (workspace or ROOT).resolve()
    store = state_store or WorkflowStateStore(
        state_file=ws / "logs" / "workflow-state.json",
        sync_legacy=False,
    )
    session = store.create_session(task_id, stages=DEFAULT_STAGES)
    if mode == "live":
        if not authorize_live and os.environ.get("NIGHTSHIFT_ALLOW_LIVE_AI") != "1":
            raise PermissionError(
                "Live Omega execution requires explicit trusted host operator authorization."
            )
        op = operating_mode()
        if not op["omega_available"] or effective_remaining("omega") < 1:
            raise BudgetExhausted("Omega AI allowance exhausted or provider degraded.")

    evidence_json = collect_evidence(str(ws))
    handoffs = build_five_agent_handoff_plan(
        task_id=task_id,
        session_id=session.session_id,
        workspace=str(ws),
        description=description,
        approved_files=approved_files,
        evidence_summary=f"Collected repository evidence ({len(evidence_json)} bytes).",
    )

    runtime_info = inspect_omega_runtime()
    if not runtime_info["ready"]:
        raise RuntimeError(
            "Omega Node.js runtime is not ready: "
            f"node={runtime_info['node_version']}, "
            f"packages={runtime_info['packages_installed']}."
        )

    safe_task_id = str(task_id or "").strip()
    if not safe_task_id or safe_task_id.startswith("-") or not re.fullmatch(
        r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$", safe_task_id
    ):
        raise ValueError("Invalid task_id for Omega coordination.")

    safe_desc = " ".join(str(description or "").replace("\x00", "").splitlines()).strip()
    if not safe_desc:
        safe_desc = "Inspect repository health"
    if safe_desc.startswith("-"):
        safe_desc = f"Task: {safe_desc.lstrip('- ') or 'Inspect repository health'}"
    safe_desc = safe_desc[:500]

    safe_approved_files: list[str] = []
    for rel_path in approved_files:
        if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("-"):
            raise PermissionError("Invalid approved file path for Omega workflow.")
        normalized = safe_target(str(ws), rel_path).resolve().relative_to(ws).as_posix()
        if normalized.startswith("-"):
            raise PermissionError("Invalid approved file path for Omega workflow.")
        safe_approved_files.append(normalized)

    safe_checkpoint: str | None = None
    if checkpoint_path:
        cp_raw = str(checkpoint_path).strip()
        if (
            not cp_raw
            or cp_raw.startswith("-")
            or "\x00" in cp_raw
            or ".." in Path(cp_raw).parts
            or Path(cp_raw).suffix.lower() != ".json"
        ):
            raise PermissionError("Invalid checkpoint path for Omega workflow.")
        safe_checkpoint = cp_raw

    command = [
        runtime_info["node_executable"],
        str(OMEGA_ENTRYPOINT),
        "--mode",
        mode,
        "--task-id",
        safe_task_id,
        "--description",
        safe_desc,
        "--python",
        sys.executable,
        "--session-id",
        str(scheduler_session_id or session.session_id),
        "--repo-id",
        str(repo_id or "nightops-ai"),
    ]
    for rel_path in safe_approved_files:
        command.extend(["--approved-file", rel_path])
    if query_sonar:
        command.append("--query-sonar")
    if run_sonar_gate:
        command.append("--run-sonar-gate")
    if safe_checkpoint:
        command.extend(["--checkpoint", safe_checkpoint])

    child_env = (
        scrub_child_env(os.environ)
        if mode != "live"
        else scrub_child_env(
            os.environ,
            allow_keys=frozenset(
                {"OMEGA_MODEL_API_KEY", "OMEGA_MODEL_BASE_URL", "NIGHTSHIFT_ALLOW_LIVE_AI"}
            ),
        )
    )
    child_env["NIGHTSHIFT_WORKSPACE"] = str(ws)
    child_env["NIGHTSHIFT_WORKER_CONTEXT"] = "1"
    if mode != "live":
        # Enforce offline deterministic behavior even if parent shell had OMEGA_LIVE set.
        child_env.pop("OMEGA_LIVE", None)
        child_env.pop("NIGHTSHIFT_ALLOW_LIVE_AI", None)
        child_env.update(worker_child_env(child_env))

    exec_mode_label = "live" if mode == "live" else "offline_deterministic"
    started_at_iso = datetime.now(UTC).isoformat()
    started_mono = time.monotonic()
    log_target = ws / "logs" / "events.jsonl"
    store.mark_stage_started(
        task_id,
        "repo_inspection" if mode != "resume" else "omega_coordination",
        agent="orchestrator",
        execution_mode=exec_mode_label,
    )
    record_structured_event(
        task_id=task_id,
        session_id=str(scheduler_session_id or session.session_id),
        repo_id=repo_id,
        event="omega_workflow_started",
        agent="orchestrator",
        stage="omega_coordination",
        execution_mode=exec_mode_label,
        started_at=started_at_iso,
        outcome="running",
        details=f"mode={mode} approved_files={len(safe_approved_files)}",
        log_file=log_target,
    )

    try:
        completed = run_process(
            command,
            cwd=ws,
            env=child_env,
            timeout=300,
            check=True,
        )
    except Exception as exc:
        record_structured_event(
            task_id=task_id,
            session_id=str(scheduler_session_id or session.session_id),
            repo_id=repo_id,
            event="omega_workflow_failed",
            agent="orchestrator",
            stage="omega_coordination",
            execution_mode=exec_mode_label,
            started_at=started_at_iso,
            completed_at=datetime.now(UTC).isoformat(),
            duration_seconds=round(time.monotonic() - started_mono, 3),
            outcome="failed",
            error_reason=type(exc).__name__,
            log_file=log_target,
        )
        raise

    parsed = validate_agent_output_envelope(
        completed.stdout,
        required_keys={"ok", "taskId", "workflowRunId", "status", "steps"},
        allowed_keys={
            "ok",
            "mode",
            "taskId",
            "workflowRunId",
            "status",
            "checkpointPath",
            "memoryFile",
            "steps",
        },
    )

    cp_file = str(parsed.get("checkpointPath") or "")
    cp_seq = session.checkpoint_sequence + 1
    if cp_file and Path(cp_file).is_file():
        verified_cp = verify_omega_checkpoint_file(Path(cp_file))
        cp_seq = int(verified_cp.get("checkpointSequence") or cp_seq)

    store.mark_stage_completed(
        task_id,
        "repo_inspection" if mode != "resume" else "omega_coordination",
        idempotency_key=(
            f"{task_id}:{session.session_id}:"
            f"{'repo_inspection' if mode != 'resume' else 'omega_coordination'}:v1"
        ),
        agent="investigator" if mode != "resume" else "orchestrator",
        handoff=handoffs[0] if mode != "resume" else handoffs[1],
        omega_run_id=str(parsed["workflowRunId"]),
        omega_checkpoint_path=cp_file,
        checkpoint_sequence=cp_seq,
        result_payload=parsed,
        final_status="awaiting_approval" if parsed["status"] == "waiting" else "running",
    )
    record_structured_event(
        task_id=task_id,
        session_id=str(scheduler_session_id or session.session_id),
        workflow_run_id=str(parsed["workflowRunId"]),
        repo_id=repo_id,
        event="workflow_resumed" if mode == "resume" else "omega_workflow_executed",
        agent="orchestrator",
        stage="human_approval" if parsed["status"] == "waiting" else "omega_coordination",
        execution_mode=exec_mode_label,
        started_at=started_at_iso,
        completed_at=datetime.now(UTC).isoformat(),
        duration_seconds=round(time.monotonic() - started_mono, 3),
        checkpoint_sequence=cp_seq,
        outcome=str(parsed["status"]),
        details=f"run_id={parsed['workflowRunId']} mode={mode} status={parsed['status']}",
        log_file=log_target,
    )
    return {
        "session_id": session.session_id,
        "omega_output": parsed,
        "handoffs_prepared": len(handoffs),
        "runtime_id": uuid4().hex[:8],
    }


def run_autonomous_engineering_cycle(
    *,
    sonar_adapter: SonarAdapter | None = None,
    pipeline: QualityGatePipeline | None = None,
    tester: Tester | None = None,
    sonar_token: str | None = None,
    max_tasks: int = 1,
    apply_changes: bool = False,
    approved_by_human: bool = False,
) -> dict[str, Any]:
    """Run SonarQube -> risk prioritization -> Tirion/pipeline -> verification cycle."""
    checkpoint()
    adapter = sonar_adapter or SonarAdapter()
    pipe = pipeline or QualityGatePipeline(sonar_adapter=adapter)
    det_tester = tester or Tester()

    try:
        issues_report = adapter.fetch_issues(token=sonar_token)
        gate_before = adapter.fetch_quality_gate(token=sonar_token)
    except (SonarError, RuntimeError, ValueError) as exc:
        record_structured_event(
            task_id="SONAR-DISCOVERY",
            event="sonar_unavailable",
            agent="investigator",
            task_source="sonarqube",
            sonar_gate={"status": "blocked", "error": type(exc).__name__},
            budget_usage=unified_budget_status(),
        )
        return {
            "status": "blocked",
            "reason": f"sonar_unavailable:{type(exc).__name__}",
            "operating_mode": operating_mode()["mode"],
            "proposals": [],
            "blocked_issues": [],
            "results": [],
        }

    issues = issues_report.get("issues", [])
    proposals = select_engineering_tasks(issues, str(ROOT), max_tasks=max_tasks)
    blocked = summarize_blocked_issues(issues, str(ROOT))

    mode_info = operating_mode()
    if not proposals:
        return {
            "status": "no_actionable_tasks",
            "operating_mode": mode_info["mode"],
            "gate_before": gate_before,
            "proposals": [],
            "blocked_issues": blocked,
            "results": [],
        }

    # Degraded deterministic mode when AI allowance is exhausted or quota degraded
    if not mode_info["tirion_available"]:
        checks = det_tester.run_checks(str(ROOT))
        record_structured_event(
            task_id=proposals[0].task_id,
            event="degraded_deterministic_only",
            agent="tester",
            task_source="sonarqube",
            selected_issue={"issue_ids": list(proposals[0].issue_ids)},
            risk_classification=proposals[0].risk.to_dict(),
            verification={"deterministic_status": checks["status"]},
            sonar_gate=gate_before,
            budget_usage=unified_budget_status(),
        )
        return {
            "status": "degraded_deterministic",
            "operating_mode": mode_info["mode"],
            "deterministic_checks": checks,
            "proposals": [p.to_dict() for p in proposals],
            "blocked_issues": blocked,
            "results": [],
        }

    results = []
    for prop in proposals:
        checkpoint()
        instructions = (
            f"Resolve prioritized {prop.risk.category} findings ({', '.join(prop.issue_ids)}) "
            f"in {', '.join(prop.allowed_files)} without weakening tests or security controls."
        )
        outcome = pipe.run(
            prop,
            session_id=f"eng-{prop.task_id}-{uuid4().hex[:6]}",
            instructions=instructions,
            apply_changes=apply_changes,
            approved_by_human=approved_by_human,
            sonar_token=sonar_token,
            task_source="sonarqube",
        )
        results.append(outcome)

    return {
        "status": "completed",
        "operating_mode": operating_mode()["mode"],
        "gate_before": gate_before,
        "proposals": [p.to_dict() for p in proposals],
        "blocked_issues": blocked,
        "results": results,
    }


def run_discovered_task_through_omega(
    task: dict[str, Any],
    *,
    workspace: Path | None = None,
    mode: str = "dry-run",
    state_store: WorkflowStateStore | None = None,
    prepare_proposal: bool = True,
    proposed_contents: dict[str, str] | None = None,
    remediation_source: str | None = None,
    isolated_checker: Any = None,
    scheduler_session_id: str | None = None,
    repo_id: str | None = None,
) -> dict[str, Any]:
    """Execute a discovered backlog task through the native Omega five-agent runtime."""
    checkpoint()
    if not isinstance(task, dict) or not task.get("task_id"):
        raise ValueError("Discovered task must be a mapping containing 'task_id'.")

    ws = (workspace or ROOT).resolve()
    task_id = str(task["task_id"])
    effective_repo_id = str(repo_id or task.get("repo_id") or "nightops-ai")
    allowed_files = tuple(str(f) for f in (task.get("allowed_files") or []) if isinstance(f, str))
    description = (
        f"[{task.get('category', 'engineering')}] {task.get('objective', 'Inspect discovered finding')} "
        f"(findings={','.join(task.get('finding_references') or [])})"
    )

    omega_result = run_omega_coordinated_workflow(
        task_id,
        description,
        approved_files=allowed_files,
        mode=mode,
        state_store=state_store,
        workspace=ws,
        scheduler_session_id=scheduler_session_id,
        repo_id=effective_repo_id,
    )

    omega_run_id = str((omega_result.get("omega_output") or {}).get("workflowRunId") or "")
    finding_refs = list(task.get("finding_references") or [])
    proposal_doc = None
    if prepare_proposal:
        proposal_doc = verify_and_create_proposal(
            task=task,
            repo_root=ws,
            session_id=str(omega_result["session_id"]),
            proposed_contents=proposed_contents,
            remediation_source=remediation_source,
            workflow_run_id=omega_run_id or None,
            finding_id=finding_refs[0] if finding_refs else None,
            source_revision=task.get("baseline_commit"),
            isolated_checker=isolated_checker,
            proposals_dir=ws / "logs" / "change-proposals",
            index_file=ws / "logs" / "proposals-index.json",
            lock_path=ws / "logs" / "proposals.lock",
        )
        if (
            isinstance(proposal_doc, dict)
            and proposal_doc.get("status") == "completed_investigation"
            and not proposal_doc.get("changed_files")
        ):
            ws_store = state_store or WorkflowStateStore(
                state_file=ws / "logs" / "workflow-state.json",
                sync_legacy=False,
            )
            if task_id in ws_store.load_all():
                ws_store.mark_stage_completed(
                    task_id,
                    "omega_coordination",
                    idempotency_key=(
                        f"{task_id}:{omega_result['session_id']}:completed_investigation:v1"
                    ),
                    agent="orchestrator",
                    final_status="completed",
                )

    record_structured_event(
        task_id=task_id,
        session_id=str(scheduler_session_id or omega_result["session_id"]),
        workflow_run_id=str((omega_result.get("omega_output") or {}).get("workflowRunId") or ""),
        repo_id=effective_repo_id,
        event="discovered_task_omega_completed",
        agent="orchestrator",
        stage="final_verification",
        execution_mode="live" if mode == "live" else "offline_deterministic",
        task_source="discovery_backlog",
        outcome=str((proposal_doc or {}).get("status") or "completed"),
        human_approval_status=(proposal_doc or {}).get("status", "awaiting_approval"),
        changed_files=(proposal_doc or {}).get("changed_files", []),
        diff_summary=(proposal_doc or {}).get("diff_summary", {}),
        budget_usage=unified_budget_status(),
        log_file=ws / "logs" / "events.jsonl",
    )
    return {
        "ok": True,
        "task_id": task_id,
        "omega": omega_result,
        "proposal": proposal_doc,
    }
