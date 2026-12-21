"""Targeted Prompt 9.1 tests for task lifecycle, session counters, timing, deadline, and reconciliation."""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest

import run_scheduler
from agents.discovery import build_backlog_from_findings, discover_repository_findings
from agents.proposals import reconcile_misclassified_backlog_tasks, save_proposal_artifact
from agents.session_accounting import (
    finish_session_record,
    start_session_record,
    summarize_recorded_sessions,
    update_session_heartbeat,
)
from integrations import control
from integrations.process import run_process
from omega_runtime import python_worker_bridge
from tests.test_prompt8_autonomous_intelligence import _init_temp_git_repo


def test_task_lifecycle_classification_and_counters() -> None:
    # 1. Evidence-backed read-only investigation -> completed_investigation, NOT proposal
    inv_outcome = run_scheduler._classify_omega_task_outcome(
        {
            "omega": {"omega_output": {"status": "waiting"}},
            "proposal": {
                "proposal_id": "PRP-INV-1",
                "status": "completed_investigation",
                "objective": "Add unit tests for omega.py",
                "finding_references": ["FND-1"],
                "changed_files": [],
                "security_review": {"status": "review_passed"},
                "verification_results": {
                    "status": "investigation_completed",
                    "isolated_checks": {"mode": "read_only_investigation", "passed": True},
                },
            },
        }
    )
    assert inv_outcome["state"] == "completed_investigation"
    assert inv_outcome["error"] is None
    assert inv_outcome["counters"] == {
        "tasks_attempted_delta": 1,
        "tasks_completed_delta": 1,
        "investigations_completed_delta": 1,
    }

    # 2. Empty completed_investigation WITHOUT evidence must fail closed
    empty_bad = run_scheduler._classify_omega_task_outcome(
        {
            "proposal": {
                "proposal_id": "PRP-INV-BAD",
                "status": "completed_investigation",
                "objective": "",
                "finding_references": [],
                "changed_files": [],
                "security_review": {"status": "review_passed"},
                "verification_results": {
                    "status": "investigation_completed",
                    "isolated_checks": {"passed": True},
                },
            }
        }
    )
    assert empty_bad["state"] == "verification_failed"
    assert empty_bad["error"] == "incomplete_investigation_evidence"

    # 3. Non-empty verified code/doc proposal -> awaiting_approval + proposal counter
    prop_outcome = run_scheduler._classify_omega_task_outcome(
        {
            "omega": {"omega_output": {"status": "waiting"}},
            "proposal": {
                "proposal_id": "PRP-DOC-1",
                "status": "awaiting_approval",
                "changed_files": ["README.md"],
                "security_review": {"status": "review_passed"},
                "verification_results": {
                    "status": "passed",
                    "isolated_checks": {"passed": True},
                },
            },
        }
    )
    assert prop_outcome["state"] == "awaiting_approval"
    assert prop_outcome["counters"]["proposals_created_delta"] == 1
    assert prop_outcome["counters"]["pending_approvals_delta"] == 1

    # 4. awaiting_approval with empty changed_files must fail closed
    empty_prop = run_scheduler._classify_omega_task_outcome(
        {
            "proposal": {
                "proposal_id": "PRP-EMPTY",
                "status": "awaiting_approval",
                "changed_files": [],
                "security_review": {"status": "review_passed"},
                "verification_results": {"status": "passed", "isolated_checks": {"passed": True}},
            }
        }
    )
    assert empty_prop["state"] == "verification_failed"
    assert empty_prop["error"] == "proposal_empty_or_unverified"

    # 5. Stale, blocked, missing, malformed, and failed verification states
    assert (
        run_scheduler._classify_omega_task_outcome(
            {
                "proposal": {
                    "status": "stale",
                    "stale": True,
                    "changed_files": [],
                    "security_review": {"status": "review_passed"},
                    "verification_results": {"status": "failed"},
                }
            }
        )["state"]
        == "stale"
    )
    assert (
        run_scheduler._classify_omega_task_outcome(
            {
                "proposal": {
                    "status": "blocked",
                    "changed_files": [],
                    "security_review": {"status": "blocked", "reason": "secret_detected"},
                    "verification_results": {"status": "blocked"},
                }
            }
        )["state"]
        == "blocked"
    )
    assert (
        run_scheduler._classify_omega_task_outcome(None)["error"]
        == "missing_omega_task_result"
    )
    assert (
        run_scheduler._classify_omega_task_outcome({"proposal": {"changed_files": "bad"}})["error"]
        == "malformed_verification_evidence"
    )


def test_session_counters_timing_dedup_and_interrupted_recovery(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir()
    rec = start_session_record(
        mode="offline",
        configured_duration_seconds=300,
        workspace=tmp_path,
        session_id="sess-cnt-1",
    )
    assert rec["investigations_completed"] == 0

    # Duplicate record_task_key must prevent double increment on replay/retry
    hb1 = update_session_heartbeat(
        session_id="sess-cnt-1",
        workspace=tmp_path,
        tasks_attempted_delta=1,
        tasks_completed_delta=1,
        investigations_completed_delta=1,
        proposals_created_delta=0,
        monotonic_elapsed_seconds=120,
        record_task_key="ENG-C2CBB975:1",
    )
    assert hb1 is not None
    assert hb1["tasks_attempted"] == 1
    assert hb1["tasks_completed"] == 1
    assert hb1["investigations_completed"] == 1
    assert hb1["proposals_created"] == 0

    hb2 = update_session_heartbeat(
        session_id="sess-cnt-1",
        workspace=tmp_path,
        tasks_attempted_delta=1,
        tasks_completed_delta=1,
        investigations_completed_delta=1,
        monotonic_elapsed_seconds=125,
        record_task_key="ENG-C2CBB975:1",
    )
    assert hb2 is not None
    assert hb2["tasks_attempted"] == 1
    assert hb2["investigations_completed"] == 1

    # Simulate UTC discrepancy (monotonic 300s vs UTC 287s): conservative minimum kept, never added up
    t0 = datetime.now(UTC) - timedelta(seconds=287)
    ledger_p = tmp_path / "logs" / "sessions.json"
    data = json.loads(ledger_p.read_text(encoding="utf-8"))
    data["sessions"][0]["started_at"] = t0.isoformat()
    ledger_p.write_text(json.dumps(data), encoding="utf-8")

    fin = finish_session_record(
        session_id="sess-cnt-1",
        completion_reason="execution_window_elapsed",
        workspace=tmp_path,
        monotonic_elapsed_seconds=300,
    )
    assert fin is not None
    assert fin["process_state"] == "completed"
    assert fin["monotonic_elapsed_seconds"] == 300
    assert 285 <= fin["utc_elapsed_seconds"] <= 290
    assert fin["clock_discrepancy_seconds"] >= 10
    assert fin["measured_active_seconds"] == fin["utc_elapsed_seconds"]
    assert fin["qualifies_six_hour_window"] is False

    # Dead orphan session recovery marks interrupted without fabricating 6h completion
    data = json.loads(ledger_p.read_text(encoding="utf-8"))
    data["sessions"].append(
        {
            "session_id": "sess-orphan",
            "pid": 99999999,
            "started_at": "2026-12-20T05:00:00+00:00",
            "last_heartbeat": "2026-12-20T05:10:00+00:00",
            "stopped_at": None,
            "mode": "offline",
            "configured_duration_seconds": 21600,
            "measured_active_seconds": 0,
            "completion_reason": "running",
            "process_state": "running",
        }
    )
    ledger_p.write_text(json.dumps(data), encoding="utf-8")
    summary = summarize_recorded_sessions(tmp_path)
    orphan = next(s for s in summary["sessions"] if s["session_id"] == "sess-orphan")
    assert orphan["process_state"] == "interrupted"
    assert orphan["measured_active_seconds"] == 600


def test_deadline_cancellation_is_not_logged_as_omega_degraded(tmp_path: Path, monkeypatch) -> None:
    ws = tmp_path / "dl_ws"
    (ws / "logs").mkdir(parents=True)
    (ws / "tasks").mkdir(parents=True)
    (ws / "tasks" / "queue.json").write_text("[]", encoding="utf-8")

    events_seen: list[tuple[str, str, str]] = []
    monkeypatch.setattr(run_scheduler, "ROOT", ws)
    monkeypatch.setattr(run_scheduler, "STOP_FILE", ws / "logs" / "STOP")
    monkeypatch.setattr(control, "STOP_FILE", ws / "logs" / "STOP")
    monkeypatch.setattr(run_scheduler, "JOURNAL", ws / "logs" / "rollback.json")
    monkeypatch.setattr(
        run_scheduler,
        "record_event",
        lambda tid, ev, ag="orchestrator", det="": events_seen.append((tid, ev, det)),
    )
    monkeypatch.setattr(run_scheduler, "run_queue", lambda offline=False: None)
    monkeypatch.setattr(
        run_scheduler,
        "_run_omega_coordination_cycle",
        Mock(side_effect=control.SessionDeadlineReached("Session deadline reached.")),
    )

    run_scheduler.run_session(duration_seconds=5, mode="offline", workspace=ws)
    event_names = [ev for _, ev, _ in events_seen]
    assert "session_deadline_reached" in event_names
    assert "omega_cycle_degraded" not in event_names
    assert "session_cancelled" not in event_names
    assert ("SYSTEM", "session_outcome", "execution_window_elapsed") in events_seen


def test_backlog_dedup_and_reconciliation_for_completed_investigations(tmp_path: Path) -> None:
    repo = tmp_path / "rec_repo"
    _init_temp_git_repo(repo)
    (repo / "coverage.xml").write_text(
        '<coverage line-rate="0.2" lines-covered="2" lines-valid="10">'
        "<sources><source>" + str(repo) + "</source></sources>"
        '<packages><package><classes>'
        '<class filename="agents/mod.py" line-rate="0.2"><lines>'
        + "".join(f'<line number="{i}" hits="0"/>' for i in range(1, 11))
        + "</lines></class></classes></package></packages></coverage>",
        encoding="utf-8",
    )

    findings = discover_repository_findings(repo, repo_id="rec_repo", run_fs_checks=False)
    bl1 = build_backlog_from_findings(findings, repo)
    mod_tid = next(tid for tid, t in bl1["tasks"].items() if "agents/mod.py" in (t.get("allowed_files") or []))

    # Simulate pre-9.1 misclassified verification_failed state paired with valid completed_investigation artifact
    (repo / "logs").mkdir(exist_ok=True)
    bl1["tasks"][mod_tid]["state"] = "verification_failed"
    bl1["tasks"][mod_tid]["attempts"] = 1
    bfile = repo / "logs" / "backlog.json"
    pdir = repo / "logs" / "change-proposals"
    idx = repo / "logs" / "proposals-index.json"
    plk = repo / "logs" / "proposals.lock"
    blk = repo / "logs" / "backlog.lock"
    bfile.write_text(json.dumps(bl1, indent=2), encoding="utf-8")

    save_proposal_artifact(
        {
            "schema_version": 1,
            "proposal_id": f"PRP-{mod_tid}-FIX1",
            "task_id": mod_tid,
            "repo_id": "rec_repo",
            "status": "completed_investigation",
            "changed_files": [],
            "human_approval_required": True,
            "security_review": {"status": "review_passed"},
            "verification_results": {
                "status": "investigation_completed",
                "isolated_checks": {"mode": "read_only_investigation", "passed": True},
            },
            "updated_at": "2026-12-20T12:41:00+00:00",
        },
        proposals_dir=pdir,
        index_file=idx,
        lock_path=plk,
    )

    rec = reconcile_misclassified_backlog_tasks(
        repo,
        backlog_file=bfile,
        proposals_dir=pdir,
        index_file=idx,
        lock_path=blk,
    )
    assert rec["reconciled"] == [mod_tid]
    reconciled_bl = json.loads(bfile.read_text(encoding="utf-8"))
    assert reconciled_bl["tasks"][mod_tid]["state"] == "completed_investigation"
    assert reconciled_bl["tasks"][mod_tid]["human_approval_required"] is False

    # Re-discovery with unchanged agents/mod.py preserves completed_investigation without repeating
    bl2 = build_backlog_from_findings(findings, repo, existing_backlog=reconciled_bl)
    assert bl2["tasks"][mod_tid]["state"] == "completed_investigation"
    assert bl2["tasks"][mod_tid]["stale"] is False

    # Editing agents/mod.py reopens task due to new evidence hash
    (repo / "agents" / "mod.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
    findings_after = discover_repository_findings(repo, repo_id="rec_repo", run_fs_checks=False)
    bl3 = build_backlog_from_findings(findings_after, repo, existing_backlog=bl2)
    assert bl3["tasks"][mod_tid]["state"] == "queued"
    assert bl3["tasks"][mod_tid]["reopened_reason"] == "new_evidence_after_file_change"


def test_worker_bridge_termination_signal_and_grandchild_cleanup(
    tmp_path: Path, monkeypatch
) -> None:
    sig_num = getattr(signal, "SIGTERM", 15)
    with pytest.raises(SystemExit) as exc_info:
        python_worker_bridge._handle_termination_signal(sig_num, None)
    assert exc_info.value.code == 128 + sig_num

    if os.name != "posix":
        return

    repo_root = str(Path(__file__).resolve().parent.parent)
    pid_file = tmp_path / "grandchild.pid"
    child_script = tmp_path / "grandchild.py"
    child_script.write_text(
        f"import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    worker_script = tmp_path / "worker.py"
    worker_script.write_text(
        "import signal, sys\n"
        f"sys.path.insert(0, {repo_root!r})\n"
        "from integrations.process import run_process\n"
        "from omega_runtime.python_worker_bridge import _handle_termination_signal\n"
        "signal.signal(signal.SIGTERM, _handle_termination_signal)\n"
        f"run_process([sys.executable, {str(child_script)!r}], timeout=30)\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(control, "SESSION_DEADLINE", time.monotonic() + 0.6)
    with pytest.raises(control.ExecutionStopped):
        run_process([sys.executable, str(worker_script)], timeout=30)

    assert pid_file.exists(), "Worker should have started grandchild before cancellation"
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 1.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.05)
    assert not alive, f"Grandchild {grandchild_pid} leaked after worker SIGTERM unwind"


def test_completed_investigation_not_pending_approval_in_morning_report(tmp_path: Path) -> None:
    from agents.dashboard_contracts import build_morning_report_summary

    (tmp_path / "logs").mkdir(parents=True, exist_ok=True)
    backlog_file = tmp_path / "logs" / "backlog.json"
    backlog_file.write_text(
        json.dumps(
            {
                "tasks": {
                    "ENG-INV": {
                        "task_id": "ENG-INV",
                        "state": "queued",
                        "human_approval_required": True,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    run_scheduler._update_backlog_task_outcome(
        tmp_path, "ENG-INV", state="completed_investigation", proposal_id="PRP-INV-1"
    )
    updated = json.loads(backlog_file.read_text(encoding="utf-8"))
    assert updated["tasks"]["ENG-INV"]["state"] == "completed_investigation"
    assert updated["tasks"]["ENG-INV"]["human_approval_required"] is False
    assert updated["tasks"]["ENG-INV"]["human_approval_status"] == "not_required"

    summary = build_morning_report_summary(
        sessions={
            "ENG-INV": {"status": "awaiting_approval"},
            "ENG-PATCH": {"status": "awaiting_approval"},
        },
        proposals=[
            {
                "task_id": "ENG-INV",
                "title": "Investigation",
                "changed_files": [],
                "status": "completed_investigation",
            },
            {
                "task_id": "ENG-PATCH",
                "title": "Fix bug",
                "changed_files": ["agents/a.py"],
                "status": "awaiting_approval",
            },
        ],
        budget_snapshot={"operating_mode": "degraded_deterministic"},
    )
    assert summary["completed_task_ids"] == ["ENG-INV"]
    assert summary["awaiting_human_approval_task_ids"] == ["ENG-PATCH"]
    assert [p["task_id"] for p in summary["reviewable_proposals"]] == ["ENG-PATCH"]
