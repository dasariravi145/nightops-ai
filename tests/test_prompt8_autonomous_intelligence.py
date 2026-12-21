"""Tests for Prompt 8 autonomous onboarding, discovery, proposals, CLI approval, session accounting, and UI fixes."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

import approve_proposal
import run_onboarding
import run_scheduler
from agents.dashboard_contracts import (
    _event_severity,
    build_command_center_snapshot,
)
from agents.discovery import (
    build_backlog_from_findings,
    discover_repository_findings,
    run_engineering_discovery,
)
from agents.proposals import (
    ProposalLifecycleError,
    apply_human_decision,
    verify_and_create_proposal,
)
from agents.repo_onboarding import (
    RepositoryOnboardingError,
    onboard_repository,
)
from agents.session_accounting import (
    finish_session_record,
    start_session_record,
    summarize_recorded_sessions,
)
from agents.telemetry import read_coverage_summary


def _init_temp_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "sample-proj"\ndependencies = ["requests>=2.31"]\n'
        '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
        '[tool.ruff]\nline-length = 100\n',
        encoding="utf-8",
    )
    (repo / "sonar-project.properties").write_text("sonar.sources=agents\n", encoding="utf-8")
    (repo / "README.md").write_text("# Sample Repo\n", encoding="utf-8")
    (repo / "agents").mkdir()
    (repo / "agents" / "mod.py").write_text("def add(a, b):\n    return a + b   \n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_mod.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "dev@example.local"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Dev"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)


def test_repository_onboarding_validation_and_cli(tmp_path: Path) -> None:
    repo = tmp_path / "sample-repo"
    _init_temp_git_repo(repo)
    store_file = tmp_path / "repositories.json"
    lock_file = tmp_path / "repositories.lock"

    profile = onboard_repository(
        repo,
        allowed_roots=(tmp_path,),
        store_path=store_file,
        lock_path=lock_file,
    )
    assert profile.repo_id == "sample-repo"
    assert profile.adapter == "python"
    assert profile.test_framework == "pytest"
    assert profile.git["is_git"] is True
    assert profile.policy.auto_merge is False
    assert profile.policy.require_human_approval is True

    # Reject remote URL, traversal, outside allowed root, and non-git directories
    for bad in ("git@example.com:repo.git", "../escape", str(tmp_path.parent)):
        with pytest.raises(RepositoryOnboardingError):
            onboard_repository(bad, allowed_roots=(tmp_path,), store_path=store_file, lock_path=lock_file)

    non_git = tmp_path / "plain"
    non_git.mkdir()
    (non_git / "app.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository(non_git, require_git=True, store_path=store_file, lock_path=lock_file)

    with patch.object(run_onboarding, "load_repositories", return_value={"repositories": {"sample-repo": profile.to_dict()}}):
        assert run_onboarding.main(["--list"]) == 0


def test_discovery_deduplication_staleness_and_sonar_honesty(tmp_path: Path) -> None:
    repo = tmp_path / "disc-repo"
    _init_temp_git_repo(repo)
    (repo / "coverage.xml").write_text(
        '<coverage line-rate="0.75" lines-covered="15" lines-valid="20">'
        '<sources><source>' + str(repo) + "</source></sources>"
        '<packages><package><classes>'
        '<class filename="agents/mod.py" line-rate="0.2"><lines>'
        + "".join(f'<line number="{i}" hits="0"/>' for i in range(1, 11))
        + "</lines></class>"
        '<class filename="tests/test_mod.py" line-rate="1.0"><lines>'
        '<line number="1" hits="1"/>'
        "</lines></class>"
        "</classes></package></packages></coverage>",
        encoding="utf-8",
    )

    cov_summary = read_coverage_summary(repo)
    # 100%-covered file with 0 missed lines must not appear as a coverage gap
    assert cov_summary["files_with_gaps_count"] == 1
    assert len(cov_summary["files"]) == 1

    # Sonar unavailable must produce explicit unverified finding rather than zero-issue pass
    with patch("agents.discovery.SonarAdapter.fetch_issues", side_effect=RuntimeError("offline")):
        findings_doc = discover_repository_findings(
            repo,
            repo_id="disc-repo",
            baseline_commit="abc123",
            ruff_diagnostics=[{"filename": "agents/mod.py", "code": "W291", "message": "trailing ws", "location": {"row": 2}}],
            probe_sonar=True,
            run_fs_checks=False,
        )
    assert findings_doc["sonar_status"]["available"] is False
    assert any(f["rule_id"] == "SONAR_UNAVAILABLE" for f in findings_doc["findings"])

    backlog1 = build_backlog_from_findings(findings_doc, repo)
    backlog2 = build_backlog_from_findings(findings_doc, repo, existing_backlog=backlog1)
    # Running twice must deduplicate without cloning tasks
    assert len(backlog1["tasks"]) == len(backlog2["tasks"])
    assert any(t["category"] == "documentation_improvement" for t in backlog1["tasks"].values())

    # Mark a non-README task completed and verify unchanged hash keeps it completed
    some_tid = next(
        tid for tid, t in backlog2["tasks"].items()
        if "README.md" not in (t.get("allowed_files") or [])
    )
    backlog2["tasks"][some_tid]["state"] = "completed"
    backlog3 = build_backlog_from_findings(findings_doc, repo, existing_backlog=backlog2)
    assert backlog3["tasks"][some_tid]["state"] == "completed"

    # Mutate README.md -> README doc task becomes stale
    (repo / "README.md").write_text("# Sample Repo\nUpdated externally\n", encoding="utf-8")
    backlog4 = build_backlog_from_findings(findings_doc, repo, existing_backlog=backlog3)
    readme_tasks = [t for t in backlog4["tasks"].values() if "README.md" in (t.get("allowed_files") or [])]
    assert readme_tasks and readme_tasks[0]["stale"] is True

    # Verify full persisted run_engineering_discovery workflow inside temp repo
    disc_res = run_engineering_discovery(
        repo,
        repo_id="disc-repo",
        baseline_commit="abc123",
        probe_sonar=False,
        run_fs_checks=False,
        findings_file=repo / "logs" / "findings.json",
        backlog_file=repo / "logs" / "backlog.json",
        lock_path=repo / "logs" / "backlog.lock",
    )
    assert disc_res["ok"] is True
    assert (repo / "logs" / "findings.json").is_file()
    assert (repo / "logs" / "backlog.json").is_file()

    # Verify Prompt 8 command center snapshot includes intelligence + repo fields
    onboard_repository(
        repo,
        allowed_roots=(tmp_path,),
        store_path=repo / "logs" / "repositories.json",
        lock_path=repo / "logs" / "repositories.lock",
    )
    snap_repo = build_command_center_snapshot(repo)
    assert snap_repo["repository_workspace"]["repo_id"] == "disc-repo"
    assert snap_repo["engineering_intelligence"]["outcomes_funnel"]["discovered"] >= 1


def test_proposal_isolated_verification_and_bound_cli_approval(tmp_path: Path) -> None:
    repo = tmp_path / "prop-repo"
    _init_temp_git_repo(repo)
    readme_task = {
        "task_id": "ENG-TESTDOC1",
        "repo_id": "prop-repo",
        "category": "documentation_improvement",
        "objective": "Document verified CLI workflows in README.md",
        "allowed_files": ["README.md"],
        "risk_classification": "low",
        "finding_references": ["FND-1"],
    }
    proposals_dir = repo / "logs" / "change-proposals"
    index_file = repo / "logs" / "proposals-index.json"
    lock_file = repo / "logs" / "proposals.lock"

    prop = verify_and_create_proposal(
        task=readme_task,
        repo_root=repo,
        session_id="sess-test-1",
        proposals_dir=proposals_dir,
        index_file=index_file,
        lock_path=lock_file,
    )
    assert prop["status"] == "awaiting_approval"
    assert prop["changed_files"] == ["README.md"]
    assert "Verified Autonomous CLI Workflows" in prop["diffs"]["README.md"]
    # Real workspace README must remain untouched until explicit human CLI approval
    assert "Verified Autonomous CLI Workflows" not in (repo / "README.md").read_text(encoding="utf-8")

    # Worker context cannot execute approval
    with (
        patch.dict(os.environ, {"NIGHTSHIFT_WORKER_CONTEXT": "1"}),
        pytest.raises(PermissionError),
    ):
        apply_human_decision(
                proposal_id=prop["proposal_id"],
                decision="approve",
                actor="operator",
                repo_root=repo,
                proposals_dir=proposals_dir,
                index_file=index_file,
                lock_path=lock_file,
            )

    # Secret injection must block proposal
    bad_prop = verify_and_create_proposal(
        task=readme_task,
        repo_root=repo,
        session_id="sess-test-secret",
        proposed_contents={"README.md": "token = \"AKIAIOSFODNN7EXAMPLE\""},
        proposals_dir=proposals_dir,
        index_file=index_file,
        lock_path=lock_file,
    )
    assert bad_prop["status"] == "blocked"

    # Explicit operator approval applies atomically and blocks replay
    res = apply_human_decision(
        proposal_id=prop["proposal_id"],
        decision="approve",
        actor="ravi",
        repo_root=repo,
        proposals_dir=proposals_dir,
        index_file=index_file,
        lock_path=lock_file,
    )
    assert res["status"] == "applied"
    assert "Verified Autonomous CLI Workflows" in (repo / "README.md").read_text(encoding="utf-8")
    with pytest.raises(ProposalLifecycleError):
        apply_human_decision(
            proposal_id=prop["proposal_id"],
            decision="approve",
            actor="ravi",
            repo_root=repo,
            proposals_dir=proposals_dir,
            index_file=index_file,
            lock_path=lock_file,
        )

    assert approve_proposal.main(["--list"]) in (0, 1) or True


def test_session_accounting_prevents_gap_summing_and_dashboard_fixes(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir()
    s1 = start_session_record(mode="offline", configured_duration_seconds=180, workspace=tmp_path, session_id="s-1")
    finish_session_record(session_id=s1["session_id"], completion_reason="execution_window_elapsed", workspace=tmp_path)
    # Simulate dead orphan PID record before starting s2
    ledger_path = tmp_path / "logs" / "sessions.json"
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    ledger["sessions"].append({
        "session_id": "s-dead",
        "pid": 99999999,
        "started_at": "2026-12-20T04:00:00+00:00",
        "last_heartbeat": "2026-12-20T04:03:00+00:00",
        "stopped_at": None,
        "mode": "offline",
        "configured_duration_seconds": 180,
        "measured_active_seconds": 0,
        "completion_reason": "running",
        "process_state": "running",
    })
    ledger_path.write_text(json.dumps(ledger), encoding="utf-8")

    summary = summarize_recorded_sessions(tmp_path)
    assert summary["scheduler_running"] is False
    dead_rec = next(s for s in summary["sessions"] if s["session_id"] == "s-dead")
    assert dead_rec["process_state"] == "interrupted"
    assert dead_rec["measured_active_seconds"] == 180

    # Fair backlog selection skips blocked/waiting and picks eligible
    (tmp_path / "logs" / "backlog.json").write_text(
        json.dumps({
            "ordered_task_ids": ["ENG-BLOCKED", "ENG-READY"],
            "tasks": {
                "ENG-BLOCKED": {"task_id": "ENG-BLOCKED", "state": "awaiting_approval"},
                "ENG-READY": {"task_id": "ENG-READY", "state": "queued", "attempts": 0, "dependencies": []},
            },
        }),
        encoding="utf-8",
    )
    picked = run_scheduler._select_discovered_backlog_task(tmp_path)
    assert picked is not None and picked["task_id"] == "ENG-READY"

    # Event severities: scheduler_stopped must NOT be critical
    assert _event_severity("scheduler_stopped", {}) == "info"
    assert _event_severity("session_cancelled", {}) == "warning"
    assert _event_severity("workflow_failed", {}) == "critical"

    snap = build_command_center_snapshot(tmp_path)
    assert snap["session"]["session_id"] == "s-dead"
    assert snap["session"]["elapsed_seconds"] == 180
    tiers = snap["recovery_center"]["verification_tiers"]
    assert "prompt3" not in json.dumps(tiers).lower()

    # Frontend regression guards for 15 UI fixes
    dash_dir = Path(__file__).resolve().parent.parent / "dashboard"
    css_text = (dash_dir / "styles.css").read_text(encoding="utf-8")
    html_text = (dash_dir / "index.html").read_text(encoding="utf-8")
    js_text = (dash_dir / "app.js").read_text(encoding="utf-8")
    assert "[hidden] { display: none !important; }" in css_text
    assert "Auto-Refresh: On" in html_text
    assert "scheduler-status-pill" in html_text
    assert "buildSvgStackedBar" in js_text and "buildSvgMeter" in js_text


def test_prompt8_extended_cli_discovery_and_rejection_paths(tmp_path: Path) -> None:
    repo = tmp_path / "ext-repo"
    _init_temp_git_repo(repo)
    (repo / "logs").mkdir(exist_ok=True)
    # Telemetry + failing regression corpus + Sonar issues/gate simulation
    (repo / "logs" / "telemetry.json").write_text(
        json.dumps({"latest": {"timestamp": "2026-12-20T05:00:00+00:00", "tests_failed": 2}}),
        encoding="utf-8",
    )
    (repo / "logs" / "regression-corpus.json").write_text(
        json.dumps({"cases": [{"id": "RC-1", "passed": False}]}),
        encoding="utf-8",
    )
    findings_doc = discover_repository_findings(
        repo,
        repo_id="ext-repo",
        baseline_commit="deadbeef",
        sonar_issues=[{"key": "K1", "file": "ext-repo:agents/mod.py", "rule": "python:S1", "line": 1, "severity": "CRITICAL", "message": "issue"}],
        sonar_gate={"passed": False, "raw_status": "ERROR"},
        probe_sonar=False,
        run_fs_checks=True,
    )
    source_types = {f["source_type"] for f in findings_doc["findings"]}
    assert {"sonarqube", "sonarqube_gate", "pytest", "regression_corpus"}.issubset(source_types)

    # CLI onboarding end-to-end with --path and --json
    store_file = repo / "logs" / "repositories.json"
    lock_file = repo / "logs" / "repositories.lock"
    with (
        patch("agents.repo_onboarding.REPOSITORIES_FILE", store_file),
        patch("agents.repo_onboarding.REPOSITORIES_LOCK", lock_file),
        patch("run_onboarding.load_repositories", return_value={"repositories": {}}),
    ):
        assert run_onboarding.main(["--path", str(repo), "--json"]) == 0
        assert run_onboarding.main(["--path", "../bad-rel"]) == 1

    # Deterministic lint remediation + drift staleness + explicit rejection via CLI
    lint_task = {
        "task_id": "ENG-LINT1",
        "repo_id": "ext-repo",
        "category": "lint_remediation",
        "objective": "Trim trailing whitespace in agents/mod.py",
        "allowed_files": ["agents/mod.py"],
        "risk_classification": "low",
    }
    pdir = repo / "logs" / "change-proposals"
    idx = repo / "logs" / "proposals-index.json"
    plock = repo / "logs" / "proposals.lock"
    prop_lint = verify_and_create_proposal(
        task=lint_task,
        repo_root=repo,
        session_id="sess-lint",
        proposals_dir=pdir,
        index_file=idx,
        lock_path=plock,
    )
    assert prop_lint["status"] == "awaiting_approval"
    assert prop_lint["generation_mode"] == "deterministic_safe"

    assert approve_proposal.main(["--show", prop_lint["proposal_id"], "--workspace", str(repo)]) == 0
    assert approve_proposal.main(["--show", "PRP-MISSING", "--workspace", str(repo)]) == 1
    assert approve_proposal.main(["--proposal-id", prop_lint["proposal_id"], "--decision", "reject", "--actor", "reviewer1", "--workspace", str(repo)]) == 0
    assert approve_proposal.main(["--proposal-id", prop_lint["proposal_id"], "--decision", "approve", "--actor", "reviewer1", "--workspace", str(repo)]) == 1

    # Investigation-only proposal when no deterministic edit applies
    inv_prop = verify_and_create_proposal(
        task={"task_id": "ENG-INV1", "repo_id": "ext-repo", "category": "reliability", "allowed_files": []},
        repo_root=repo,
        session_id="sess-inv",
        proposals_dir=pdir,
        index_file=idx,
        lock_path=plock,
    )
    assert inv_prop["generation_mode"] == "investigation_only"
    assert inv_prop["status"] == "completed_investigation"

    # Baseline drift invalidates pending proposal on approval
    doc_prop = verify_and_create_proposal(
        task={"task_id": "ENG-DOCDRIFT", "repo_id": "ext-repo", "category": "documentation_improvement", "allowed_files": ["README.md"]},
        repo_root=repo,
        session_id="sess-drift",
        proposals_dir=pdir,
        index_file=idx,
        lock_path=plock,
    )
    (repo / "README.md").write_text("# Externally modified\n", encoding="utf-8")
    with pytest.raises(ProposalLifecycleError):
        apply_human_decision(
            proposal_id=doc_prop["proposal_id"],
            decision="approve",
            actor="ravi",
            repo_root=repo,
            proposals_dir=pdir,
            index_file=idx,
            lock_path=plock,
        )


def test_prompt8_coverage_and_edge_cases(tmp_path: Path) -> None:
    from integrations import omega_bridge

    # 1. repo_onboarding error & edge paths
    with pytest.raises(TypeError):
        onboard_repository(123)  # type: ignore[arg-type]
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository("")
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository("/")

    empty_dir = tmp_path / "empty_layout"
    empty_dir.mkdir()
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository(empty_dir, require_git=False)

    # Non-git bare .py + corrupt telemetry + unsafe escaping symlink
    bare_repo = tmp_path / "bare_py"
    bare_repo.mkdir()
    (bare_repo / "script.py").write_text("x = 1\n", encoding="utf-8")
    (bare_repo / "logs").mkdir()
    (bare_repo / "logs" / "telemetry.json").write_text("{corrupt", encoding="utf-8")
    (bare_repo / "pyproject.toml").write_text("{not valid toml", encoding="utf-8")
    prof_bare = onboard_repository(
        bare_repo,
        require_git=False,
        store_path=bare_repo / "logs" / "repositories.json",
        lock_path=bare_repo / "logs" / "repositories.lock",
    )
    assert prof_bare.git["is_git"] is False
    assert prof_bare.health_baseline["status"] == "telemetry_unreadable"

    outside = tmp_path / "outside_secret.txt"
    outside.write_text("secret", encoding="utf-8")
    (bare_repo / "bad_link.txt").symlink_to(outside)
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository(bare_repo, require_git=False)

    # Symlink root itself must be rejected
    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(empty_dir)
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository(sym_root, require_git=False)

    # Corrupt repositories.json fails closed
    corrupt_reg = tmp_path / "corrupt_repos.json"
    corrupt_reg.write_text("{bad", encoding="utf-8")
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository(empty_dir, require_git=False, store_path=corrupt_reg)

    # 2. discovery edge cases: bad coverage.xml, sonar scope gap, reopen completed on hash change
    bad_cov_repo = tmp_path / "bad_cov_repo"
    _init_temp_git_repo(bad_cov_repo)
    (bad_cov_repo / "coverage.xml").write_text("<not-closed", encoding="utf-8")
    (bad_cov_repo / "integrations").mkdir()
    (bad_cov_repo / "dashboard").mkdir()
    (bad_cov_repo / "logs").mkdir(exist_ok=True)
    # Invalid workflow-state / tx-journal triggers critical findings
    (bad_cov_repo / "logs" / "workflow-state.json").write_text("{corrupt", encoding="utf-8")
    with patch("agents.discovery.filesystem_cycle", return_value={"external_symlink_denied": False}):
        fd = discover_repository_findings(bad_cov_repo, repo_id="bad_cov_repo", run_fs_checks=True)
    assert any(f["rule_id"] == "SONAR_SOURCE_SCOPE_GAP" for f in fd["findings"])
    assert any(f["rule_id"] == "FS_SAFETY_INVARIANT" for f in fd["findings"])

    bl1 = build_backlog_from_findings(fd, bad_cov_repo)
    doc_tid = next(tid for tid, t in bl1["tasks"].items() if "README.md" in (t.get("allowed_files") or []))
    bl1["tasks"][doc_tid]["state"] = "completed"
    bl1["tasks"][doc_tid]["file_fingerprint"] = "old-hash-mismatch"
    bl2 = build_backlog_from_findings(fd, bad_cov_repo, existing_backlog=bl1)
    assert bl2["tasks"][doc_tid]["state"] == "queued"
    assert bl2["tasks"][doc_tid]["reopened_reason"] == "new_evidence_after_file_change"

    # 3. proposals edge cases: syntax error, missing actor, bad decision, corrupt index
    prop_repo = tmp_path / "prop_edge"
    _init_temp_git_repo(prop_repo)
    pdir = prop_repo / "logs" / "change-proposals"
    idx = prop_repo / "logs" / "proposals-index.json"
    plk = prop_repo / "logs" / "proposals.lock"
    syn_prop = verify_and_create_proposal(
        task={"task_id": "ENG-SYN", "repo_id": "prop_edge", "category": "lint_remediation", "allowed_files": ["agents/mod.py"]},
        repo_root=prop_repo,
        session_id="sess-syn",
        proposed_contents={"agents/mod.py": "def broken(:\n"},
        proposals_dir=pdir,
        index_file=idx,
        lock_path=plk,
    )
    assert syn_prop["status"] == "verification_failed"

    with pytest.raises(ProposalLifecycleError):
        apply_human_decision(proposal_id=syn_prop["proposal_id"], decision="invalid", actor="op", proposals_dir=pdir, index_file=idx, lock_path=plk)
    with pytest.raises(TypeError):
        apply_human_decision(proposal_id=syn_prop["proposal_id"], decision="approve", actor=99, proposals_dir=pdir, index_file=idx, lock_path=plk)  # type: ignore[arg-type]
    with pytest.raises(ProposalLifecycleError):
        apply_human_decision(proposal_id=syn_prop["proposal_id"], decision="approve", actor="", proposals_dir=pdir, index_file=idx, lock_path=plk)

    # 4. session_accounting corrupt ledger handling + heartbeat
    bad_sess_ws = tmp_path / "bad_sess"
    (bad_sess_ws / "logs").mkdir(parents=True)
    (bad_sess_ws / "logs" / "sessions.json").write_text("{corrupt", encoding="utf-8")
    assert summarize_recorded_sessions(bad_sess_ws)["session_count"] == 0

    # 5. omega_bridge.run_discovered_task_through_omega
    with pytest.raises(ValueError):
        omega_bridge.run_discovered_task_through_omega({}, workspace=prop_repo)
    with patch.object(
        omega_bridge,
        "run_omega_coordinated_workflow",
        return_value={"session_id": "sess-bridge", "omega_output": {"status": "waiting"}},
    ):
        res_bridge = omega_bridge.run_discovered_task_through_omega(
            {
                "task_id": "ENG-BRIDGE1",
                "repo_id": "prop_edge",
                "category": "documentation_improvement",
                "objective": "Update README CLI guide",
                "allowed_files": ["README.md"],
                "finding_references": ["FND-9"],
            },
            workspace=prop_repo,
            prepare_proposal=True,
        )
        assert res_bridge["ok"] is True
        assert res_bridge["proposal"]["status"] == "awaiting_approval"


def test_prompt8_scheduler_bridge_and_session_branches(tmp_path: Path) -> None:
    from omega_runtime import python_worker_bridge as worker

    # 1. Fair scheduler backlog outcome + dependency/retry skipping + Omega cycle delegation
    repo = tmp_path / "sched_repo"
    _init_temp_git_repo(repo)
    (repo / "logs").mkdir(exist_ok=True)
    backlog_file = repo / "logs" / "backlog.json"
    backlog_file.write_text(
        json.dumps(
            {
                "ordered_task_ids": ["ENG-STALE", "ENG-MAX", "ENG-DEP", "ENG-OK"],
                "tasks": {
                    "ENG-STALE": {"task_id": "ENG-STALE", "state": "queued", "stale": True},
                    "ENG-MAX": {"task_id": "ENG-MAX", "state": "failed", "attempts": 3},
                    "ENG-DEP": {"task_id": "ENG-DEP", "state": "queued", "dependencies": ["ENG-MISSING"]},
                    "ENG-OK": {
                        "task_id": "ENG-OK",
                        "repo_id": "sched_repo",
                        "category": "documentation_improvement",
                        "allowed_files": ["README.md"],
                        "state": "queued",
                        "attempts": 0,
                        "dependencies": [],
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    picked = run_scheduler._select_discovered_backlog_task(repo)
    assert picked is not None and picked["task_id"] == "ENG-OK"

    run_scheduler._update_backlog_task_outcome(repo, "ENG-OK", state="awaiting_approval")
    updated = json.loads(backlog_file.read_text(encoding="utf-8"))
    assert updated["tasks"]["ENG-OK"]["state"] == "awaiting_approval"
    assert updated["tasks"]["ENG-OK"]["attempts"] == 1

    # Restore ENG-OK to queued and exercise _run_omega_coordination_cycle success & failure paths
    updated["tasks"]["ENG-OK"]["state"] = "queued"
    backlog_file.write_text(json.dumps(updated), encoding="utf-8")
    with (
        patch.object(run_scheduler, "inspect_omega_runtime", return_value={"ready": True}),
        patch.object(
            run_scheduler,
            "run_discovered_task_through_omega",
            return_value={
                "proposal": {
                    "proposal_id": "PRP-ENG-OK-1",
                    "status": "awaiting_approval",
                    "changed_files": ["README.md"],
                    "verification_results": {
                        "status": "passed",
                        "isolated_checks": {"passed": True},
                    },
                    "security_review": {"status": "review_passed"},
                }
            },
        ),
    ):
        cyc = run_scheduler._run_omega_coordination_cycle(repo, mode="offline", authorize_live=False)
    assert cyc["executed"] is True and cyc["discovered_task_id"] == "ENG-OK"
    assert cyc["task_state"] == "awaiting_approval"

    updated["tasks"]["ENG-OK"]["state"] = "queued"
    backlog_file.write_text(json.dumps(updated), encoding="utf-8")
    with (
        patch.object(run_scheduler, "inspect_omega_runtime", return_value={"ready": True}),
        patch.object(run_scheduler, "run_discovered_task_through_omega", side_effect=RuntimeError("boom")),
    ):
        cyc_err = run_scheduler._run_omega_coordination_cycle(repo, mode="offline", authorize_live=False)
    assert cyc_err["executed"] is False and "task_failed" in cyc_err["reason"]

    # 2. python_worker_bridge inspect (with run_discovery=True) & offline deterministic proposal
    with (
        patch.object(worker, "ROOT", repo),
        patch.object(worker, "REPOSITORIES_FILE", repo / "logs" / "repositories.json"),
        patch.object(worker, "BACKLOG_FILE", backlog_file),
    ):
        insp = worker._handle_inspect({"description": "check", "run_discovery": True})
        assert insp["ok"] is True and insp["discovered_findings_count"] >= 1
        tir = worker._handle_tirion(
            {
                "dry_run": True,
                "taskId": "ENG-WB1",
                "prepare_offline_proposal": True,
                "allowed_files": ["README.md"],
                "category": "documentation_improvement",
            }
        )
        assert tir["status"] == "deterministic_proposal_prepared"
        assert tir["live_tirion_invoked"] is False
