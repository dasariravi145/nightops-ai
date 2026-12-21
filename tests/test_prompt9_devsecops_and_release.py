"""Tests for Prompt 9 DevSecOps hardening, Docker bind/Sonar guards, provenance, and evidence export."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

import export_run_evidence
import run_dashboard
from agents.dashboard_contracts import build_command_center_snapshot
from agents.discovery import build_backlog_from_findings, discover_repository_findings
from agents.proposals import verify_and_create_proposal
from agents.session_accounting import finish_session_record, start_session_record
from integrations.sonar import SonarAuthError, validate_trusted_sonar_host
from tests.test_prompt8_autonomous_intelligence import _init_temp_git_repo


def test_container_bind_and_sonar_docker_local_guards(tmp_path: Path) -> None:
    # Default bind rejects 0.0.0.0
    with pytest.raises(ValueError):
        run_dashboard.validate_loopback_host("0.0.0.0")

    # Even allow_container_bind=True requires container runtime indicator
    with (
        patch.dict(os.environ, {"NIGHTOPS_CONTAINER_RUNTIME": "0"}, clear=False),
        patch("run_dashboard.Path.is_file", return_value=False),
        pytest.raises(ValueError),
    ):
        run_dashboard.validate_loopback_host("0.0.0.0", allow_container_bind=True)

    with patch.dict(os.environ, {"NIGHTOPS_CONTAINER_RUNTIME": "1"}):
        assert run_dashboard.validate_loopback_host("0.0.0.0", allow_container_bind=True) == "0.0.0.0"

    # Host header remains strict even inside container mode
    assert run_dashboard._is_valid_host_header("127.0.0.1:8765", 8765) is True
    assert run_dashboard._is_valid_host_header("evil.example:8765", 8765) is False

    # Sonar Docker gateway host allowed only when SONAR_ALLOW_DOCKER_LOCAL=1
    with (
        patch.dict(os.environ, {"SONAR_ALLOW_DOCKER_LOCAL": "0"}),
        pytest.raises(SonarAuthError),
    ):
        validate_trusted_sonar_host("http://host.docker.internal:9000")
    with patch.dict(os.environ, {"SONAR_ALLOW_DOCKER_LOCAL": "1"}):
        assert validate_trusted_sonar_host("http://host.docker.internal:9000") == "http://host.docker.internal:9000"
    with pytest.raises(SonarAuthError):
        validate_trusted_sonar_host("http://external.example:9000")


def test_coverage_tasks_unblocked_and_real_isolated_pytest_verification(tmp_path: Path) -> None:
    repo = tmp_path / "cov_repo"
    _init_temp_git_repo(repo)
    (repo / "agents" / "safety.py").write_text("SAFE = True\n", encoding="utf-8")
    (repo / "coverage.xml").write_text(
        '<coverage line-rate="0.5" lines-covered="10" lines-valid="20">'
        '<sources><source>' + str(repo) + "</source></sources>"
        '<packages><package><classes>'
        '<class filename="agents/safety.py" line-rate="0.1"><lines>'
        + "".join(f'<line number="{i}" hits="0"/>' for i in range(1, 12))
        + "</lines></class></classes></package></packages></coverage>",
        encoding="utf-8",
    )

    findings = discover_repository_findings(repo, repo_id="cov_repo", run_fs_checks=False)
    prior_blocked = {
        "tasks": {
            # Force pre-existing blocked state from earlier rules; must reopen to queued
        }
    }
    backlog1 = build_backlog_from_findings(findings, repo)
    safety_tasks = [t for t in backlog1["tasks"].values() if "agents/safety.py" in (t.get("allowed_files") or [])]
    assert safety_tasks
    tid = safety_tasks[0]["task_id"]
    assert safety_tasks[0]["risk_classification"] == "low"
    assert safety_tasks[0]["state"] == "queued"

    prior_blocked["tasks"][tid] = {**safety_tasks[0], "state": "blocked", "risk_classification": "high"}
    backlog2 = build_backlog_from_findings(findings, repo, existing_backlog=prior_blocked)
    assert backlog2["tasks"][tid]["state"] == "queued"

    # Investigation-only produces completed_investigation (not fake awaiting_approval)
    inv_prop = verify_and_create_proposal(
        task=safety_tasks[0],
        repo_root=repo,
        session_id="sess-inv-p9",
        proposals_dir=repo / "logs" / "change-proposals",
        index_file=repo / "logs" / "proposals-index.json",
        lock_path=repo / "logs" / "proposals.lock",
    )
    assert inv_prop["status"] == "completed_investigation"
    assert inv_prop["verification_results"]["verification_scope"] == "read_only_evidence_inspection"

    # Real isolated pytest failure rejects .py code proposal even when syntax is valid
    failing_test_task = {
        "task_id": "ENG-PYFAIL",
        "repo_id": "cov_repo",
        "category": "lint_remediation",
        "allowed_files": ["agents/mod.py"],
        "risk_classification": "low",
    }
    # Modify tests/test_mod.py in repo to call add(1, 2) == 3 and break add() in proposed content
    (repo / "tests" / "test_mod.py").write_text(
        "from agents.mod import add\ndef test_add():\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    bad_code_prop = verify_and_create_proposal(
        task=failing_test_task,
        repo_root=repo,
        session_id="sess-pyfail",
        proposed_contents={"agents/mod.py": "def add(a, b):\n    return a - b\n"},
        proposals_dir=repo / "logs" / "change-proposals",
        index_file=repo / "logs" / "proposals-index.json",
        lock_path=repo / "logs" / "proposals.lock",
    )
    assert bad_code_prop["status"] == "verification_failed"
    assert bad_code_prop["verification_results"]["verification_scope"] == "isolated_pytest_and_ruff"
    assert "pytest -q" in bad_code_prop["verification_results"]["isolated_checks"]["commands_executed"]


def test_evidence_export_and_dashboard_provenance(tmp_path: Path) -> None:
    from integrations import budget as budget_mod

    ws = tmp_path / "exp_ws"
    (ws / "logs").mkdir(parents=True)
    (ws / "logs" / "ai-budget.json").write_text(json.dumps({"omega": 12, "tirion": 8}), encoding="utf-8")
    (ws / "logs" / "events.jsonl").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-20T12:00:05+00:00",
                "task_id": "ENG-1",
                "event": "session_check",
                "agent": "orchestrator",
                "details": f"Workspace {ws} ok",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    sess = start_session_record(mode="offline", configured_duration_seconds=180, workspace=ws, session_id="sess-exp-1")
    finish_session_record(session_id=sess["session_id"], completion_reason="execution_window_elapsed", workspace=ws)

    with (
        patch.object(budget_mod, "BUDGET_FILE", ws / "logs" / "ai-budget.json"),
        patch.object(budget_mod, "LEDGER_FILE", ws / "logs" / "ai-budget-ledger.json"),
        patch.object(budget_mod, "COUNTS", {"omega": 12, "tirion": 8}),
    ):
        snap = build_command_center_snapshot(ws)
        assert snap["ai_budget"]["providers"]["omega"]["model_requests_display"] == "Unknown (pre-ledger baseline)"
        assert "telemetry_provenance" in snap["overview_metrics"]

    out_dir = tmp_path / "bundle"
    assert (
        export_run_evidence.main(["--session-id", "sess-exp-1", "--workspace", str(ws), "--out-dir", str(out_dir)])
        == 0
    )
    manifest = json.loads((out_dir / "evidence-manifest.json").read_text(encoding="utf-8"))
    assert manifest["is_six_hour_completed"] is False
    for fname, digest in manifest["artifacts_sha256"].items():
        assert hashlib.sha256((out_dir / fname).read_bytes()).hexdigest() == digest
        assert str(ws) not in (out_dir / fname).read_text(encoding="utf-8")

    assert (
        export_run_evidence.main(["--session-id", "sess-missing", "--workspace", str(ws), "--out-dir", str(out_dir)])
        == 1
    )


def test_prompt9_approval_bindings_tampering_concurrency_and_rollback(tmp_path: Path) -> None:
    from agents.proposals import ProposalLifecycleError, apply_human_decision
    from agents.tx_journal import TransactionJournal

    repo = tmp_path / "approval_repo"
    _init_temp_git_repo(repo)
    pdir = repo / "logs" / "change-proposals"
    idx = repo / "logs" / "proposals-index.json"
    plk = repo / "logs" / "proposals.lock"

    task = {
        "task_id": "ENG-BIND1",
        "repo_id": "approval_repo",
        "category": "documentation_improvement",
        "allowed_files": ["README.md"],
        "risk_classification": "low",
    }
    prop = verify_and_create_proposal(
        task=task,
        repo_root=repo,
        session_id="sess-bind-1",
        proposals_dir=pdir,
        index_file=idx,
        lock_path=plk,
    )
    assert prop["status"] == "awaiting_approval"

    # 1. Incorrect proposal ID
    with pytest.raises(ProposalLifecycleError):
        apply_human_decision(
            proposal_id="PRP-NONEXISTENT",
            decision="approve",
            actor="ravi",
            repo_root=repo,
            proposals_dir=pdir,
            index_file=idx,
            lock_path=plk,
        )

    # 2. Incorrect repository ID binding
    with pytest.raises(ProposalLifecycleError):
        apply_human_decision(
            proposal_id=prop["proposal_id"],
            decision="approve",
            actor="ravi",
            expected_repo_id="wrong-repo",
            repo_root=repo,
            proposals_dir=pdir,
            index_file=idx,
            lock_path=plk,
        )

    # 3. Unauthorized file scope rejected during verification
    with pytest.raises(PermissionError):
        verify_and_create_proposal(
            task=task,
            repo_root=repo,
            session_id="sess-unauth-file",
            proposed_contents={"pyproject.toml": "tamper = true\n"},
            proposals_dir=pdir,
            index_file=idx,
            lock_path=plk,
        )

    # 4. Modified proposal manifest fails closed
    art_path = Path(prop["artifact_file"])
    tampered = json.loads(art_path.read_text(encoding="utf-8"))
    orig_manifest = tampered["manifest_sha256"]
    tampered["manifest_sha256"] = "0" * 64
    art_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ProposalLifecycleError):
        apply_human_decision(
            proposal_id=prop["proposal_id"],
            decision="approve",
            actor="ravi",
            expected_repo_id="approval_repo",
            repo_root=repo,
            proposals_dir=pdir,
            index_file=idx,
            lock_path=plk,
        )
    tampered["manifest_sha256"] = orig_manifest
    art_path.write_text(json.dumps(tampered), encoding="utf-8")

    # 5. Concurrent approval lock contention fails closed (mock non-blocking lock held)
    with (
        patch("agents.proposals.exclusive_file_lock", side_effect=BlockingIOError("held")),
        pytest.raises(ProposalLifecycleError),
    ):
        apply_human_decision(
            proposal_id=prop["proposal_id"],
            decision="approve",
            actor="ravi",
            expected_repo_id="approval_repo",
            repo_root=repo,
            proposals_dir=pdir,
            index_file=idx,
            lock_path=plk,
        )

    # 6. Transaction journal clean verify + successful bound approval with exact repo_id
    tx = TransactionJournal(repo)
    assert (repo / "README.md").is_file()
    res = apply_human_decision(
        proposal_id=prop["proposal_id"],
        decision="approve",
        actor="ravi",
        expected_repo_id="approval_repo",
        repo_root=repo,
        proposals_dir=pdir,
        index_file=idx,
        lock_path=plk,
        tx_journal=tx,
    )
    assert res["status"] == "applied"
    assert not tx.has_unresolved()


def test_tester_readonly_root_uses_private_temp_coverage(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from agents.tester import Tester

    with (
        patch("agents.tester.os.access", return_value=False),
        patch(
            "agents.tester.run_process",
            return_value=SimpleNamespace(returncode=0, stdout="1 passed in 0.1s\nAll checks passed!\n", stderr=""),
        ) as run_mock,
    ):
        res = Tester().run_checks(str(tmp_path))
    assert res["status"] == "passed"
    cov_flags = [arg for arg in run_mock.call_args_list[0].args[0] if str(arg).startswith("--cov-report=xml:")]
    assert len(cov_flags) == 1
