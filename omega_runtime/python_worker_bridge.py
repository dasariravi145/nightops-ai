"""Deterministic Python worker bridge invoked by Omega CommandSubagentRunner."""

import json
import os
import signal
import sys
from pathlib import Path

ROOT = (
    Path(os.environ["NIGHTSHIFT_WORKSPACE"]).resolve()
    if os.environ.get("NIGHTSHIFT_WORKSPACE")
    else Path(__file__).resolve().parent.parent
)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.audit import sanitize_audit_value
from agents.contracts import ApprovedScope, fence_untrusted_text
from agents.discovery import BACKLOG_FILE, run_engineering_discovery
from agents.evidence import collect_evidence
from agents.filesystem_checks import filesystem_cycle
from agents.intelligence import coverage_gaps
from agents.issue_prioritizer import (
    select_engineering_tasks,
    summarize_blocked_issues,
)
from agents.journal import JOURNAL
from agents.proposals import verify_and_create_proposal
from agents.repo_onboarding import REPOSITORIES_FILE, get_active_repository
from agents.reviewer import Reviewer
from agents.tester import Tester
from agents.tx_journal import TransactionJournal
from agents.workflow import STOP_FILE
from agents.workflow_state import WorkflowStateStore
from integrations.budget import (
    operating_mode,
    record_usage_outcome,
    reserve_unified,
    unified_budget_status,
)
from integrations.sonar import SonarAdapter, SonarError
from integrations.tirion_worker import IsolatedTirionWorker, TirionTaskRequest


def _read_stdin_payload() -> dict:
    raw = sys.stdin.read().strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise TypeError("Worker input payload must be a JSON object.")
    return parsed


def _check_safety_prerequisites() -> None:
    if STOP_FILE.exists():
        raise RuntimeError("Operator STOP file present; aborting worker step.")
    if JOURNAL.exists() or TransactionJournal(ROOT).has_unresolved():
        raise RuntimeError("Unresolved rollback journal present; recovery required.")


def _handle_inspect(payload: dict) -> dict:
    _check_safety_prerequisites()
    workspace = str(ROOT)
    evidence = json.loads(collect_evidence(workspace))
    gaps = coverage_gaps()

    sonar_data: dict
    gate_data: dict
    proposals: list[dict] = []
    blocked_summary: list[dict] = []

    if payload.get("query_sonar", False):
        try:
            adapter = SonarAdapter()
            sonar_data = adapter.fetch_issues()
            gate_data = adapter.fetch_quality_gate()
            selected = select_engineering_tasks(sonar_data["issues"], workspace)
            proposals = [item.to_dict() for item in selected]
            blocked_summary = summarize_blocked_issues(sonar_data["issues"], workspace)
        except (SonarError, RuntimeError, ValueError) as exc:
            sonar_data = {"available": False, "error_type": type(exc).__name__}
            gate_data = {"available": False, "passed": False, "status": "blocked"}
    else:
        sonar_data = {"available": False, "skipped": True}
        gate_data = {"available": False, "passed": False, "status": "skipped"}

    active_repo = get_active_repository(REPOSITORIES_FILE) if REPOSITORIES_FILE.exists() else None
    backlog_top: list[dict] = []
    discovered_count = 0
    if payload.get("run_discovery"):
        discovery = run_engineering_discovery(
            ROOT,
            repo_id=str((active_repo or {}).get("repo_id") or "nightops-ai"),
            baseline_commit=((active_repo or {}).get("git") or {}).get("commit"),
            probe_sonar=bool(payload.get("query_sonar", False)),
            run_fs_checks=False,
        )
        discovered_count = discovery["findings"]["counts"]["total"]
        backlog_doc = discovery["backlog"]
        ordered = backlog_doc.get("ordered_task_ids", [])[:5]
        backlog_top = [backlog_doc["tasks"][tid] for tid in ordered if tid in backlog_doc["tasks"]]
    elif BACKLOG_FILE.is_file():
        try:
            backlog_doc = json.loads(BACKLOG_FILE.read_text(encoding="utf-8"))
            ordered = backlog_doc.get("ordered_task_ids", [])[:5]
            tasks_map = backlog_doc.get("tasks") or {}
            backlog_top = [tasks_map[tid] for tid in ordered if tid in tasks_map]
        except (OSError, json.JSONDecodeError):
            backlog_top = []

    raw_description = str(payload.get("description", ""))
    return {
        "ok": True,
        "fenced_task_description": fence_untrusted_text("task_description", raw_description),
        "evidence": evidence,
        "active_repository": active_repo,
        "discovered_findings_count": discovered_count,
        "backlog_tasks_top": backlog_top,
        "coverage_gaps_count": len(gaps),
        "coverage_gaps_top": gaps[:5],
        "sonar": sonar_data,
        "quality_gate": gate_data,
        "prioritized_tasks": proposals,
        "blocked_issues": blocked_summary,
        "operating_mode": operating_mode(),
        "budget": unified_budget_status(),
    }


def _handle_test(_payload: dict) -> dict:
    _check_safety_prerequisites()
    checks = Tester().run_checks(str(ROOT))
    fs_checks = filesystem_cycle()
    return {
        "ok": checks["status"] == "passed" and all(fs_checks.values()),
        "tests_status": checks["status"],
        "results": checks.get("results", {}),
        "filesystem_checks": fs_checks,
    }


def _handle_review(payload: dict) -> dict:
    _check_safety_prerequisites()
    changed_files = payload.get("changed_files", [])
    if not isinstance(changed_files, list) or not all(isinstance(p, str) for p in changed_files):
        raise ValueError("changed_files must be a list of relative path strings.")

    review = Reviewer().review(str(ROOT), changed_files)
    run_sonar_gate = bool(payload.get("run_sonar_gate", False))
    if run_sonar_gate:
        adapter = SonarAdapter()
        scan = adapter.analyze()
        try:
            gate = adapter.fetch_quality_gate()
        except (SonarError, RuntimeError, ValueError) as exc:
            gate = {"status": "blocked", "passed": False, "error": type(exc).__name__}
        quality = {
            "status": "passed"
            if scan["status"] == "passed" and gate.get("passed") is True
            else "blocked",
            "scan": scan,
            "gate": gate,
        }
    else:
        quality = {"status": "skipped_in_dry_run", "passed": False}

    passed = review["status"] == "review_passed" and quality["status"] in {
        "passed",
        "skipped_in_dry_run",
    }
    return {
        "ok": passed,
        "review": review,
        "quality_gate": quality,
        "human_approval_required": True,
    }


def _handle_tirion(payload: dict) -> dict:
    _check_safety_prerequisites()
    task_id = str(payload.get("taskId") or "TASK-OMEGA")
    idem_key = str(payload.get("idempotencyKey") or "")
    if idem_key and WorkflowStateStore().should_skip_idempotent(task_id, idem_key):
        return {
            "ok": True,
            "status": "skipped_idempotent",
            "idempotency_key": idem_key,
            "duplicate_prevented": True,
        }

    if payload.get("dry_run", True):
        proposal_summary = None
        if payload.get("prepare_offline_proposal") or (
            isinstance(payload.get("backlog_task"), dict)
        ):
            task_obj = payload.get("backlog_task") or {
                "task_id": task_id,
                "repo_id": str(payload.get("repo_id") or "nightops-ai"),
                "category": str(payload.get("category") or "documentation_improvement"),
                "objective": str(payload.get("prompt") or ""),
                "allowed_files": list(payload.get("allowed_files", [])),
                "risk_classification": str(payload.get("risk_classification") or "low"),
            }
            proposal_summary = verify_and_create_proposal(
                task=task_obj,
                repo_root=ROOT,
                session_id=str(payload.get("sessionId") or f"omega-{task_id}"),
            )
        return {
            "ok": True,
            "mode": "dry_run",
            "status": (
                "deterministic_proposal_prepared"
                if proposal_summary
                else "skipped_live_tirion"
            ),
            "live_tirion_invoked": False,
            "allowed_files": list(payload.get("allowed_files", [])),
            **({"proposal": proposal_summary} if proposal_summary else {}),
        }

    # Live Tirion worker execution requires explicit trusted operator authorization.
    if os.environ.get("NIGHTSHIFT_ALLOW_LIVE_AI") != "1":
        raise PermissionError(
            "Live Tirion execution blocked without trusted operator authorization."
        )

    scope = ApprovedScope(
        workspace=str(ROOT),
        allowed_files=tuple(payload.get("allowed_files", [])),
        allowed_operations=("read", "propose_patch"),
        requires_human_approval=True,
        approved_by_human=False,
    )
    request = TirionTaskRequest(
        task_id=task_id,
        session_id=str(payload.get("sessionId") or "omega-session"),
        scope=scope,
        instructions=str(payload.get("prompt") or "").strip(),
        issue_context_fenced=str(payload.get("issueContextFenced") or ""),
        max_model_requests=int(payload.get("maxModelRequests") or 4),
    )
    return IsolatedTirionWorker().run_task(request)


def _handle_reserve_budget(payload: dict) -> dict:
    _check_safety_prerequisites()
    snapshot = reserve_unified(
        str(payload.get("provider") or "omega"),
        task_id=str(payload.get("taskId") or "SYSTEM"),
        session_id=str(payload.get("sessionId") or "omega-session"),
        requested_model_steps=int(payload.get("requestedModelSteps") or 1),
    )
    return {"ok": True, "budget": snapshot}


def _handle_record_budget(payload: dict) -> dict:
    snapshot = record_usage_outcome(
        str(payload.get("provider") or "omega"),
        task_id=str(payload.get("taskId") or "SYSTEM"),
        session_id=str(payload.get("sessionId") or "omega-session"),
        actual_model_requests=int(payload.get("actualModelRequests") or 0),
        outcome=str(payload.get("outcome") or "completed"),
        quota_error=payload.get("quotaError"),
    )
    return {"ok": True, "budget": snapshot}


HANDLERS = {
    "inspect": _handle_inspect,
    "test": _handle_test,
    "review": _handle_review,
    "tirion": _handle_tirion,
    "reserve_budget": _handle_reserve_budget,
    "record_budget": _handle_record_budget,
}


def _handle_termination_signal(signum: int, _frame: object) -> None:
    """Translate termination signals into SystemExit so finally cleanups kill child PGIDs."""
    raise SystemExit(128 + signum)


def main() -> int:
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_termination_signal)
    if len(sys.argv) < 2 or sys.argv[1] not in HANDLERS:
        sys.stderr.write(
            "Usage: python_worker_bridge.py "
            "<inspect|test|review|tirion|reserve_budget|record_budget>\n"
        )
        return 2

    action = sys.argv[1]
    try:
        payload = _read_stdin_payload()
        result = HANDLERS[action](payload)
        sys.stdout.write(json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:  # noqa: BLE001
        safe_msg = sanitize_audit_value(
            str(exc).replace(str(ROOT), "<workspace>"),
            max_str=400,
        )
        sys.stderr.write(
            json.dumps({"ok": False, "error": type(exc).__name__, "message": safe_msg})
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
