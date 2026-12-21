"""Time-bounded NIGHTOPS scheduler with native Omega orchestration and CLI modes."""

import argparse
import inspect
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

from agents.audit import record_event
from agents.dashboard_contracts import (
    build_morning_report_document,
    render_morning_report_markdown,
)
from agents.discovery import run_engineering_discovery
from agents.journal import JOURNAL
from agents.locking import scheduler_lock
from agents.maintenance import maintenance_cycle
from agents.monitor import monitor_cycle
from agents.recovery_manager import RecoveryManager
from agents.regression_agent import regression_cycle
from agents.repo_onboarding import get_active_repository
from agents.session_accounting import (
    finish_session_record,
    start_session_record,
    update_session_heartbeat,
)
from agents.tx_journal import TransactionJournal
from agents.workflow import ROOT, STOP_FILE
from agents.workflow_state import WorkflowStateCorruptionError, WorkflowStateStore
from agents.workload import run_deterministic_workload
from integrations import control
from integrations.budget import budget_status, operating_mode, remaining
from integrations.omega_bridge import (
    inspect_omega_runtime,
    run_discovered_task_through_omega,
    run_omega_coordinated_workflow,
)
from run_queue import run_tasks as run_queue

DURATION = 6 * 60 * 60
INTERVAL = 60
MONITOR_INTERVAL = 15 * 60
REGRESSION_INTERVAL = 90 * 60
MAX_REGRESSION_BATCHES = 2


def _write_morning_report(workspace: Path) -> None:
    logs_dir = workspace / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    report = build_morning_report_document(workspace)
    json_path = logs_dir / "morning-report.json"
    md_path = logs_dir / "morning-report.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    md_path.write_text(render_morning_report_markdown(report), encoding="utf-8")


MAX_BACKLOG_RETRIES = 2


def _select_discovered_backlog_task(workspace: Path) -> dict[str, Any] | None:
    """Fairly select highest-priority queued discovered task respecting dependencies & retries."""
    backlog_file = workspace / "logs" / "backlog.json"
    if not backlog_file.is_file():
        return None
    try:
        doc = json.loads(backlog_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    tasks = doc.get("tasks") or {}
    ordered = doc.get("ordered_task_ids") or sorted(tasks)
    for tid in ordered:
        task = tasks.get(tid)
        if not isinstance(task, dict):
            continue
        state = str(task.get("state") or "")
        if state not in {"queued", "failed"}:
            continue
        if task.get("stale") is True:
            continue
        if int(task.get("attempts") or 0) >= MAX_BACKLOG_RETRIES:
            continue
        deps = task.get("dependencies") or []
        if any(
            str((tasks.get(d) or {}).get("state") or "")
            not in {"completed", "completed_investigation"}
            for d in deps
        ):
            continue
        return dict(task)
    return None


def _update_backlog_task_outcome(
    workspace: Path,
    task_id: str,
    *,
    state: str,
    error: str | None = None,
    blocking_reason: str | None = None,
    proposal_id: str | None = None,
) -> int:
    backlog_file = workspace / "logs" / "backlog.json"
    if not backlog_file.is_file():
        return 0
    try:
        doc = json.loads(backlog_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    tasks = doc.get("tasks")
    if not isinstance(tasks, dict) or task_id not in tasks:
        return 0
    entry = tasks[task_id]
    next_attempt = int(entry.get("attempts") or 0) + 1
    entry["state"] = state
    if state == "completed_investigation":
        entry["human_approval_required"] = False
        entry["human_approval_status"] = "not_required"
    elif state == "awaiting_approval":
        entry["human_approval_required"] = True
    entry["attempts"] = next_attempt
    if proposal_id:
        entry["proposal_id"] = proposal_id
    if error:
        entry["last_error"] = str(error)[:240]
    else:
        entry.pop("last_error", None)
    if blocking_reason:
        entry["blocking_reason"] = str(blocking_reason)[:240]
    elif state in {"completed", "completed_investigation", "awaiting_approval"}:
        entry.pop("blocking_reason", None)
    tmp = backlog_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, backlog_file)
    return next_attempt


def _classify_omega_task_outcome(res: Any) -> dict[str, Any]:
    """Fail-closed task lifecycle and session counter classification from Omega/proposal output."""
    if not isinstance(res, dict):
        return {
            "state": "verification_failed",
            "error": "missing_omega_task_result",
            "blocking_reason": "Omega task response missing or invalid.",
            "proposal_id": None,
            "counters": {"tasks_attempted_delta": 1, "verification_failures_delta": 1},
        }
    prop = res.get("proposal")
    if not isinstance(prop, dict):
        return {
            "state": "verification_failed",
            "error": "missing_proposal_artifact",
            "blocking_reason": "No verification/investigation artifact recorded.",
            "proposal_id": None,
            "counters": {"tasks_attempted_delta": 1, "verification_failures_delta": 1},
        }

    proposal_id = str(prop.get("proposal_id") or "") or None
    prop_status = str(prop.get("status") or "")
    verif = prop.get("verification_results")
    sec = prop.get("security_review")
    changed = prop.get("changed_files")
    if not isinstance(verif, dict) or not isinstance(sec, dict) or not isinstance(changed, list):
        return {
            "state": "verification_failed",
            "error": "malformed_verification_evidence",
            "blocking_reason": "Verification or security review evidence malformed.",
            "proposal_id": proposal_id,
            "counters": {"tasks_attempted_delta": 1, "verification_failures_delta": 1},
        }

    verif_status = str(verif.get("status") or "")
    iso = verif.get("isolated_checks")
    iso_passed = isinstance(iso, dict) and iso.get("passed") is True
    sec_passed = sec.get("status") == "review_passed"
    omega_info = res.get("omega")
    omega_ok = omega_info is None or (
        isinstance(omega_info, dict) and isinstance(omega_info.get("omega_output"), dict)
    )

    if prop_status == "stale" or prop.get("stale") is True:
        return {
            "state": "stale",
            "error": None,
            "blocking_reason": "Source baseline changed before verification.",
            "proposal_id": proposal_id,
            "counters": {"tasks_attempted_delta": 1},
        }

    if prop_status == "blocked":
        reason = str(sec.get("reason") or "blocked_by_security_policy")
        return {
            "state": "blocked",
            "error": reason,
            "blocking_reason": reason,
            "proposal_id": proposal_id,
            "counters": {"tasks_attempted_delta": 1},
        }

    if prop_status == "awaiting_approval":
        if changed and verif_status == "passed" and iso_passed and sec_passed and omega_ok:
            return {
                "state": "awaiting_approval",
                "error": None,
                "blocking_reason": None,
                "proposal_id": proposal_id,
                "counters": {
                    "tasks_attempted_delta": 1,
                    "tasks_completed_delta": 1,
                    "proposals_created_delta": 1,
                    "pending_approvals_delta": 1,
                },
            }
        return {
            "state": "verification_failed",
            "error": "proposal_empty_or_unverified",
            "blocking_reason": "Non-empty verified change required for awaiting_approval.",
            "proposal_id": proposal_id,
            "counters": {"tasks_attempted_delta": 1, "verification_failures_delta": 1},
        }

    if prop_status == "completed_investigation":
        has_evidence = bool(prop.get("objective") or prop.get("finding_references"))
        if (
            not changed
            and verif_status == "investigation_completed"
            and iso_passed
            and sec_passed
            and omega_ok
            and has_evidence
        ):
            return {
                "state": "completed_investigation",
                "error": None,
                "blocking_reason": None,
                "proposal_id": proposal_id,
                "counters": {
                    "tasks_attempted_delta": 1,
                    "tasks_completed_delta": 1,
                    "investigations_completed_delta": 1,
                },
            }
        return {
            "state": "verification_failed",
            "error": "incomplete_investigation_evidence",
            "blocking_reason": "Investigation missing validated evidence or failed checks.",
            "proposal_id": proposal_id,
            "counters": {"tasks_attempted_delta": 1, "verification_failures_delta": 1},
        }

    reason = (
        f"{prop_status or 'verification_failed'}:{verif_status or sec.get('status') or 'failed'}"
    )
    return {
        "state": "verification_failed",
        "error": reason,
        "blocking_reason": f"Verification failed ({reason}).",
        "proposal_id": proposal_id,
        "counters": {"tasks_attempted_delta": 1, "verification_failures_delta": 1},
    }


def _select_omega_task(workspace: Path) -> tuple[str, str, tuple[str, ...]] | None:
    """Select the next eligible approved task fairly without starving on waiting approvals."""
    terminal_or_waiting = {"completed", "awaiting_approval", "failed", "blocked"}
    sessions: dict[str, Any] = {}
    try:
        store = WorkflowStateStore(
            state_file=workspace / "logs" / "workflow-state.json",
            sync_legacy=False,
        )
        sessions = store.load_all()
    except (WorkflowStateCorruptionError, OSError, ValueError):
        sessions = {}

    queue_file = workspace / "tasks" / "queue.json"
    if queue_file.is_file():
        try:
            items = json.loads(queue_file.read_text(encoding="utf-8"))
            if isinstance(items, list):
                approved_entries = [
                    entry
                    for entry in items
                    if isinstance(entry, dict) and entry.get("approved") is True
                ]
                for entry in approved_entries:
                    tid = str(entry.get("id") or "OMEGA-CYCLE")
                    sess = sessions.get(tid)
                    if sess is not None and sess.status in terminal_or_waiting:
                        continue
                    desc = str(entry.get("description") or "Inspect repository health")
                    path = str(entry.get("path") or "").strip()
                    return tid, desc, ((path,) if path else ())
                if approved_entries:
                    # All approved queue items are already awaiting human approval or finished.
                    return None
        except (OSError, json.JSONDecodeError):
            pass
    return "OMEGA-SESSION", "Autonomous repository health and security verification", ()


def _run_omega_coordination_cycle(
    workspace: Path,
    *,
    mode: str,
    authorize_live: bool,
    session_id: str | None = None,
) -> dict:
    runtime = inspect_omega_runtime()
    if not runtime["ready"]:
        record_event(
            "SYSTEM",
            "omega_runtime_unavailable",
            "orchestrator",
            f"node={runtime['node_version']}, packages={runtime['packages_installed']}",
        )
        return {"executed": False, "reason": "omega_runtime_unavailable"}

    discovered_task = _select_discovered_backlog_task(workspace)
    if discovered_task is not None:
        tid = str(discovered_task["task_id"])
        if session_id:
            update_session_heartbeat(
                session_id=session_id,
                workspace=workspace,
                current_task_id=tid,
                current_stage="omega_coordination",
                current_agent="orchestrator",
                current_operation=f"running:{tid}",
            )
        try:
            omega_mode = "live" if mode == "live" else "dry-run"
            res = run_discovered_task_through_omega(
                discovered_task,
                workspace=workspace,
                mode=omega_mode,
                prepare_proposal=True,
                scheduler_session_id=session_id,
            )
            outcome = _classify_omega_task_outcome(res)
            attempt_no = _update_backlog_task_outcome(
                workspace,
                tid,
                state=outcome["state"],
                error=outcome["error"],
                blocking_reason=outcome["blocking_reason"],
                proposal_id=outcome["proposal_id"],
            )
            return {
                "executed": True,
                "mode": omega_mode,
                "discovered_task_id": tid,
                "attempt_no": attempt_no,
                "task_state": outcome["state"],
                "counters": outcome["counters"],
                "result": res,
            }
        except control.ExecutionStopped:
            raise
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            err_name = type(exc).__name__
            attempt_no = _update_backlog_task_outcome(
                workspace,
                tid,
                state="failed",
                error=err_name,
                blocking_reason=f"Execution error: {err_name}",
            )
            record_event("SYSTEM", "discovered_task_failed", "orchestrator", f"{tid}:{err_name}")
            return {
                "executed": False,
                "reason": f"task_failed:{tid}",
                "discovered_task_id": tid,
                "attempt_no": attempt_no,
                "error": err_name,
                "counters": {"tasks_attempted_delta": 1, "verification_failures_delta": 1},
            }

    selected = _select_omega_task(workspace)
    if selected is None:
        return {
            "executed": False,
            "reason": "all_approved_tasks_waiting_or_completed",
        }
    task_id, desc, approved_files = selected
    cp_path = workspace / "logs" / "omega-checkpoints" / f"{task_id}.checkpoint.json"
    omega_mode = "live" if mode == "live" else ("resume" if cp_path.is_file() else "dry-run")

    result = run_omega_coordinated_workflow(
        task_id,
        desc,
        approved_files=approved_files,
        mode=omega_mode,
        state_store=None,
        workspace=workspace,
        checkpoint_path=str(cp_path) if cp_path.is_file() else None,
        authorize_live=authorize_live,
        scheduler_session_id=session_id,
    )
    record_event(
        task_id,
        "omega_session_cycle_completed",
        "orchestrator",
        f"omega_mode={omega_mode}, status={result['omega_output'].get('status')}",
    )
    return {"executed": True, "mode": omega_mode, "result": result}


def _resolve_intervals(duration_seconds: int, interval_seconds: int | None) -> tuple[int, int]:
    if interval_seconds is not None:
        return max(1, interval_seconds), max(15, min(MONITOR_INTERVAL, duration_seconds // 3 or 15))
    if duration_seconds <= 600:
        return 10, max(30, min(60, duration_seconds // 3))
    return INTERVAL, MONITOR_INTERVAL


def _invoke_monitor_cycle(session_id: str, mode: str) -> Any:
    try:
        sig = inspect.signature(monitor_cycle)
        if "session_id" in sig.parameters:
            return monitor_cycle(session_id=session_id, mode=mode)
    except (TypeError, ValueError):
        pass
    return monitor_cycle()


def _invoke_run_queue(mode: str) -> Any:
    return run_queue(offline=True) if mode == "offline" else run_queue()


def run_session(
    *,
    duration_seconds: int | None = None,
    mode: str = "offline",
    authorize_live: bool = False,
    max_cycles: int | None = None,
    interval_seconds: int | None = None,
    workspace: Path | None = None,
):
    if mode not in {"offline", "live"}:
        raise ValueError("Scheduler mode must be 'offline' or 'live'.")

    target_ws = (workspace or ROOT).resolve()
    duration = DURATION if duration_seconds is None else max(1, int(duration_seconds))
    loop_interval, monitor_interval = _resolve_intervals(duration, interval_seconds)

    if mode == "live":
        if not authorize_live and os.environ.get("NIGHTSHIFT_ALLOW_LIVE_AI") != "1":
            raise PermissionError(
                "Live scheduler mode requires explicit --authorize-live or "
                "NIGHTSHIFT_ALLOW_LIVE_AI=1."
            )
        op_mode = operating_mode()
        if not op_mode["omega_available"]:
            raise RuntimeError("Omega AI allowance exhausted or degraded; refusing live mode.")

    previous_offline_env = os.environ.get("NIGHTSHIFT_OFFLINE_ONLY")
    if mode == "offline":
        os.environ["NIGHTSHIFT_OFFLINE_ONLY"] = "1"
    else:
        os.environ.pop("NIGHTSHIFT_OFFLINE_ONLY", None)

    started = time.monotonic()
    next_monitor = started
    next_regression = started
    next_omega = started
    regression_batches = 0
    cycles = 0
    waiting_notice_emitted = False
    session_rec = start_session_record(
        mode=mode,
        configured_duration_seconds=duration,
        workspace=target_ws,
    )
    active_session_id = str(session_rec["session_id"])

    record_event(
        "SYSTEM",
        "scheduler_started",
        "orchestrator",
        f"session_id={active_session_id} window={duration}s mode={mode}",
    )

    control.SESSION_DEADLINE = started + duration
    deadline_hit = False
    try:
        while time.monotonic() - started < duration:
            if STOP_FILE.exists():
                break

            # Recover any unfinished transactions before launching work
            if TransactionJournal(target_ws).has_unresolved():
                RecoveryManager(target_ws, stop_file=STOP_FILE).recover_transactions("SYSTEM")

            if mode == "offline":
                run_queue(offline=True)
            else:
                run_queue()
            if JOURNAL.exists() or TransactionJournal(target_ws).has_unresolved():
                record_event("SYSTEM", "recovery_required", "orchestrator")
                return

            now = time.monotonic()
            if now >= next_omega:
                control.checkpoint()
                try:
                    omega_res = _run_omega_coordination_cycle(
                        target_ws,
                        mode=mode,
                        authorize_live=authorize_live,
                        session_id=active_session_id,
                    )
                    if isinstance(omega_res, dict) and omega_res.get("discovered_task_id"):
                        c_map = dict(omega_res.get("counters") or {})
                        tid_done = str(omega_res["discovered_task_id"])
                        att_no = int(omega_res.get("attempt_no") or 1)
                        update_session_heartbeat(
                            session_id=active_session_id,
                            workspace=target_ws,
                            tasks_attempted_delta=int(c_map.get("tasks_attempted_delta", 0)),
                            tasks_completed_delta=int(c_map.get("tasks_completed_delta", 0)),
                            investigations_completed_delta=int(
                                c_map.get("investigations_completed_delta", 0)
                            ),
                            proposals_created_delta=int(c_map.get("proposals_created_delta", 0)),
                            verification_failures_delta=int(
                                c_map.get("verification_failures_delta", 0)
                            ),
                            pending_approvals_delta=int(c_map.get("pending_approvals_delta", 0)),
                            monotonic_elapsed_seconds=max(0, int(time.monotonic() - started)),
                            record_task_key=f"{tid_done}:{att_no}",
                        )
                    elif isinstance(omega_res, dict) and omega_res.get("executed"):
                        update_session_heartbeat(
                            session_id=active_session_id,
                            workspace=target_ws,
                            tasks_attempted_delta=1,
                            monotonic_elapsed_seconds=max(0, int(time.monotonic() - started)),
                        )
                    elif (
                        isinstance(omega_res, dict)
                        and omega_res.get("reason") == "all_approved_tasks_waiting_or_completed"
                        and not waiting_notice_emitted
                    ):
                        waiting_notice_emitted = True
                        record_event(
                            "SYSTEM",
                            "scheduler_waiting_human_approval",
                            "orchestrator",
                            "All approved queue tasks completed or awaiting human approval; continuing deterministic monitoring.",
                        )
                except control.ExecutionStopped:
                    raise
                except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
                    record_event(
                        "SYSTEM",
                        "omega_cycle_degraded",
                        "orchestrator",
                        type(exc).__name__,
                    )
                next_omega = time.monotonic() + monitor_interval

            if time.monotonic() >= next_monitor:
                control.checkpoint()
                active_repo = (
                    get_active_repository(target_ws / "logs" / "repositories.json")
                    if (target_ws / "logs" / "repositories.json").is_file()
                    else None
                )
                if active_repo is not None:
                    run_engineering_discovery(
                        target_ws,
                        repo_id=str(active_repo.get("repo_id") or "nightops-ai"),
                        baseline_commit=(active_repo.get("git") or {}).get("commit"),
                        probe_sonar=False,
                        run_fs_checks=False,
                        findings_file=target_ws / "logs" / "findings.json",
                        backlog_file=target_ws / "logs" / "backlog.json",
                        lock_path=target_ws / "logs" / "backlog.lock",
                    )
                maintenance_cycle()
                run_deterministic_workload(target_ws)
                _invoke_monitor_cycle(active_session_id, mode)
                _write_morning_report(target_ws)
                next_monitor = time.monotonic() + monitor_interval

            update_session_heartbeat(
                session_id=active_session_id,
                workspace=target_ws,
                monotonic_elapsed_seconds=max(0, int(time.monotonic() - started)),
            )

            if (
                mode == "live"
                and time.monotonic() >= next_regression
                and regression_batches < MAX_REGRESSION_BATCHES
                and remaining("omega") > 0
                and remaining("tirion") > 0
            ):
                regression_batches += 1
                try:
                    result = regression_cycle()
                except control.ExecutionStopped:
                    raise
                except (
                    RuntimeError,
                    ValueError,
                    OSError,
                    TypeError,
                    subprocess.SubprocessError,
                ) as exc:
                    record_event(
                        "REGRESSION",
                        "batch_failed",
                        "orchestrator",
                        type(exc).__name__,
                    )
                else:
                    if result["passed"] != result["accepted"]:
                        record_event("SYSTEM", "regression_failure", "orchestrator")
                        raise RuntimeError("AI regression mismatch.")

                record_event(
                    "SYSTEM",
                    "ai_budget_status",
                    "orchestrator",
                    json.dumps(budget_status()),
                )
                next_regression = time.monotonic() + REGRESSION_INTERVAL

            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break

            for _ in range(loop_interval):
                if STOP_FILE.exists():
                    return
                if time.monotonic() - started >= duration:
                    return
                time.sleep(1)
    except control.SessionDeadlineReached:
        deadline_hit = True
        record_event("SYSTEM", "session_deadline_reached", "orchestrator", f"window={duration}s")
    except control.ExecutionStopped:
        record_event("SYSTEM", "session_cancelled", "orchestrator")
    finally:
        ended_monotonic = time.monotonic()
        elapsed = max(0, int(ended_monotonic - started))
        if STOP_FILE.exists():
            outcome = "operator_stopped"
        elif deadline_hit or (ended_monotonic - started) >= duration:
            outcome = "execution_window_elapsed"
        else:
            outcome = "ended_early"

        try:
            final_rec = finish_session_record(
                session_id=active_session_id,
                completion_reason=outcome,
                workspace=target_ws,
                monotonic_elapsed_seconds=elapsed,
            )
            if (
                isinstance(final_rec, dict)
                and int(final_rec.get("clock_discrepancy_seconds") or 0) > 2
            ):
                record_event(
                    "SYSTEM",
                    "session_clock_discrepancy",
                    "orchestrator",
                    (
                        f"monotonic={final_rec.get('monotonic_elapsed_seconds')}s "
                        f"utc={final_rec.get('utc_elapsed_seconds')}s "
                        f"diff={final_rec.get('clock_discrepancy_seconds')}s"
                    ),
                )
            if (target_ws / "logs").is_dir():
                _write_morning_report(target_ws)
        except OSError:
            pass

        record_event("SYSTEM", "session_outcome", "orchestrator", outcome)
        if previous_offline_env is None:
            os.environ.pop("NIGHTSHIFT_OFFLINE_ONLY", None)
        else:
            os.environ["NIGHTSHIFT_OFFLINE_ONLY"] = previous_offline_env
        control.SESSION_DEADLINE = None
        record_event("SYSTEM", "scheduler_stopped", "orchestrator", f"Elapsed seconds: {elapsed}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run bounded autonomous NIGHTOPS AI overnight scheduler."
    )
    parser.add_argument(
        "--duration-seconds",
        type=int,
        default=DURATION,
        help="Execution window in seconds (e.g., 180 or 21600).",
    )
    parser.add_argument(
        "--mode",
        choices=("offline", "live"),
        default="offline",
        help="Execution mode: deterministic offline Omega SDK or operator-authorized live mode.",
    )
    parser.add_argument(
        "--authorize-live",
        action="store_true",
        help="Explicit operator authorization flag required alongside budget for live mode.",
    )
    parser.add_argument(
        "--max-cycles",
        type=int,
        default=None,
        help="Optional cycle bound for controlled testing.",
    )
    parser.add_argument(
        "--interval-seconds",
        type=int,
        default=None,
        help="Optional polling loop sleep interval override in seconds.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    with scheduler_lock():
        run_session(
            duration_seconds=args.duration_seconds,
            mode=args.mode,
            authorize_live=args.authorize_live,
            max_cycles=args.max_cycles,
            interval_seconds=args.interval_seconds,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
