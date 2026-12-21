"""Offline security, proposal verification, scheduler, and coverage tests."""

import io
import json
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

import run_scheduler
from agents import (
    audit,
    contracts,
    dashboard_contracts,
    evidence,
    intelligence,
    maintenance,
    monitor,
    omega_recovery_demo,
    quality_pipeline,
    workflow_state,
)
from agents import journal as legacy_journal
from agents.issue_prioritizer import EngineeringTaskProposal, RiskClassification
from agents.quality_pipeline import QualityGatePipeline
from agents.recovery_manager import RecoveryError, RecoveryManager
from integrations import budget, control, omega_bridge, sonar, tirion_worker
from integrations.tirion_worker import IsolatedTirionWorker, TirionTaskRequest
from omega_runtime import python_worker_bridge as worker
from run_dashboard import (
    DASHBOARD_DIR,
    _is_valid_host_header,
    create_dashboard_server,
    validate_unprivileged_port,
)


def _sample_proposal(file_path="agents/sample.py"):
    return EngineeringTaskProposal(
        task_id="FIX-P5-1",
        title=f"Fix lint in {file_path}",
        risk=RiskClassification(
            risk_level="low",
            category="lint_defect",
            requires_human_approval=True,
            auto_selectable=True,
            reasons=("Safe lint improvement",),
        ),
        issue_ids=("ISS-1",),
        allowed_files=(file_path,),
        description_fenced="<untrusted_data>Unused import</untrusted_data>",
        max_files=1,
        priority_score=50,
    )


def test_untrusted_sonar_host_blocks_credentials():
    with pytest.raises(sonar.SonarAuthError):
        sonar.resolve_sonar_host("https://evil.attacker.example")
    with pytest.raises(sonar.SonarAuthError):
        sonar.resolve_sonar_host("http://sonarcloud.io")
    with pytest.raises(sonar.SonarAuthError):
        sonar.resolve_sonar_host("https://user:pass@sonarcloud.io")
    assert sonar.resolve_sonar_host("http://127.0.0.1:9000/") == "http://127.0.0.1:9000"
    assert sonar.resolve_sonar_host("https://sonarcloud.io/") == "https://sonarcloud.io"


def test_budget_worker_context_model_steps_and_duplicate_settlement(tmp_path, monkeypatch):
    monkeypatch.setattr(budget, "BUDGET_FILE", tmp_path / "logs" / "ai-budget.json")
    monkeypatch.setattr(budget, "LEDGER_FILE", tmp_path / "logs" / "ai-budget-ledger.json")
    monkeypatch.setattr(budget, "COUNTS", {"omega": 0, "tirion": 0})
    monkeypatch.setattr(control, "STOP_FILE", tmp_path / "logs" / "STOP")

    monkeypatch.setenv("NIGHTSHIFT_WORKER_CONTEXT", "1")
    with pytest.raises(PermissionError):
        budget.authorize_budget_allocation(
            "omega", 1, operator_note="from worker", authorized=True, actor="ravi"
        )
    monkeypatch.delenv("NIGHTSHIFT_WORKER_CONTEXT")

    budget.reserve_unified("tirion", task_id="T1", session_id="S1", requested_model_steps=48)
    ledger = budget.load_ledger()
    res_id = ledger["pending_reservations"][0]["reservation_id"]

    # Exceeding model-request ceiling fails even when invocation count < LIMITS
    with pytest.raises(budget.BudgetExhausted):
        budget.reserve_unified("tirion", task_id="T2", session_id="S1", requested_model_steps=1)

    budget.record_usage_outcome(
        "tirion",
        task_id="T1",
        session_id="S1",
        actual_model_requests=3,
        outcome="done",
        reservation_id=res_id,
    )
    with pytest.raises(ValueError):
        budget.record_usage_outcome(
            "tirion",
            task_id="T1",
            session_id="S1",
            actual_model_requests=1,
            outcome="dup",
            reservation_id=res_id,
        )


def test_pipeline_validates_proposed_changes_in_isolated_copy_and_retains_staging(
    tmp_path, monkeypatch
):
    (tmp_path / "agents").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "logs").mkdir()
    (tmp_path / "agents" / "sample.py").write_text("import os\nx = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_sample.py").write_text("assert True\n", encoding="utf-8")

    monkeypatch.setattr(audit, "LOG_FILE", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setattr(budget, "BUDGET_FILE", tmp_path / "logs" / "ai-budget.json")
    monkeypatch.setattr(budget, "LEDGER_FILE", tmp_path / "logs" / "ai-budget-ledger.json")
    monkeypatch.setattr(budget, "COUNTS", {"omega": 0, "tirion": 0})
    monkeypatch.setattr(quality_pipeline, "PROPOSALS_DIR", tmp_path / "logs" / "change-proposals")

    seen_test_workspaces = []

    class IsolatedCheckTester:
        def run_checks(self, ws):
            seen_test_workspaces.append(Path(ws).resolve())
            content = (Path(ws) / "agents" / "sample.py").read_text(encoding="utf-8")
            # Ensure tests run on the PROPOSED edit ("x = 99\n"), not original ("import os...")
            assert content == "x = 99\n"
            return {
                "status": "passed",
                "results": {
                    "pytest": {"passed": True, "exit_code": 0},
                    "ruff": {"passed": True, "exit_code": 0},
                },
            }

    worker_mock = Mock()
    worker_mock.run_task.return_value = {
        "status": "implemented",
        "failure_category": None,
        "exit_code": 0,
        "tirion_meta": {"model_steps": 1},
        "staged_proposal_dir": str(tmp_path / "logs" / "staged-proposals" / "FIX-P5-1-sess-iso"),
        "validation": {
            "valid": True,
            "changed_files": ["agents/sample.py"],
            "diffs": {"agents/sample.py": "--- a\n+++ b\n"},
            "proposed_contents": {"agents/sample.py": "x = 99\n"},
            "baseline_hashes": {"agents/sample.py": "abc"},
            "proposed_hashes": {"agents/sample.py": "def"},
            "review": {"status": "review_passed", "findings": [], "approval": False},
            "diff_summary": {"files_changed": 1},
        },
    }
    sonar_mock = Mock()
    sonar_mock.analyze.return_value = {"status": "passed", "exit_code": 0}
    sonar_mock.fetch_quality_gate.return_value = {"passed": True, "status": "passed", "raw_status": "OK"}

    pipe = QualityGatePipeline(
        workspace=tmp_path,
        worker=worker_mock,
        tester=IsolatedCheckTester(),
        sonar_adapter=sonar_mock,
        proposals_dir=tmp_path / "logs" / "change-proposals",
    )
    dummy_tok = "dummy"
    out = pipe.run(
        _sample_proposal(),
        session_id="sess-iso",
        instructions="Clean unused import",
        apply_changes=False,
        sonar_token=dummy_tok,
    )
    assert out["status"] == "awaiting_human_approval"
    assert len(seen_test_workspaces) == 1
    assert seen_test_workspaces[0] != tmp_path.resolve()
    # Original workspace must remain unmodified
    assert (tmp_path / "agents" / "sample.py").read_text(encoding="utf-8") == "import os\nx = 1\n"


def test_tirion_worker_staging_retention_and_failure_branches(tmp_path, monkeypatch):
    (tmp_path / "agents").mkdir()
    (tmp_path / "logs").mkdir()
    target = tmp_path / "agents" / "demo.py"
    target.write_text("x = 1\n", encoding="utf-8")
    fake_exe = tmp_path / "tirion"
    fake_exe.write_text("exe", encoding="utf-8")
    win_exe = tmp_path / "tirion.exe"
    win_exe.write_text("exe", encoding="utf-8")

    monkeypatch.setattr(budget, "BUDGET_FILE", tmp_path / "logs" / "ai-budget.json")
    monkeypatch.setattr(budget, "LEDGER_FILE", tmp_path / "logs" / "ai-budget-ledger.json")
    monkeypatch.setattr(budget, "COUNTS", {"omega": 0, "tirion": 0})
    monkeypatch.setattr(tirion_worker, "resolve_tirion_executable", lambda: fake_exe)

    scope = contracts.ApprovedScope(
        workspace=str(tmp_path),
        allowed_files=("agents/demo.py",),
        allowed_operations=("read", "propose_patch"),
    )
    stage_dir = tmp_path / "logs" / "retained-stage"
    req = TirionTaskRequest(
        task_id="TW-1",
        session_id="S-1",
        scope=scope,
        instructions="Set x = 2",
        staging_dir=str(stage_dir),
    )

    def fake_run_process(cmd, cwd, **kwargs):
        (Path(cwd) / "agents" / "demo.py").write_text("x = 2\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(tirion_worker, "run_process", fake_run_process)
    res = IsolatedTirionWorker().run_task(req)
    assert res["status"] == "implemented"
    assert (stage_dir / "agents" / "demo.py").read_text(encoding="utf-8") == "x = 2\n"
    assert (stage_dir / "proposal-manifest.json").is_file()

    monkeypatch.setattr(
        tirion_worker,
        "run_process",
        Mock(side_effect=subprocess.TimeoutExpired(["tirion"], 30)),
    )
    timeout_res = IsolatedTirionWorker().run_task(req)
    assert timeout_res["failure_category"] == "timeout"

    monkeypatch.setattr(
        tirion_worker,
        "run_process",
        Mock(side_effect=subprocess.CalledProcessError(1, ["tirion"], stderr="429 rate limit")),
    )
    err_res = IsolatedTirionWorker().run_task(req)
    assert err_res["status"] == "failed"

    if tirion_worker.os.name == "posix":
        monkeypatch.setattr(tirion_worker, "resolve_tirion_executable", lambda: win_exe)
        monkeypatch.delenv("NIGHTSHIFT_ALLOW_WSL_WINDOWS_TIRION", raising=False)
        with pytest.raises(PermissionError):
            IsolatedTirionWorker().run_task(req)


def test_python_worker_bridge_branches_and_sanitized_errors(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(worker, "ROOT", tmp_path)
    monkeypatch.setattr(worker, "STOP_FILE", tmp_path / "STOP")
    monkeypatch.setattr(worker, "JOURNAL", tmp_path / "rollback.json")
    (tmp_path / "logs").mkdir()

    # Inspect with SonarAdapter failure -> fail closed
    monkeypatch.setattr(worker, "collect_evidence", Mock(return_value='{"total_files": 1}'))
    monkeypatch.setattr(worker, "coverage_gaps", Mock(return_value=[]))
    monkeypatch.setattr(worker, "operating_mode", Mock(return_value={"mode": "offline"}))
    monkeypatch.setattr(worker, "unified_budget_status", Mock(return_value={}))
    monkeypatch.setattr(
        worker,
        "SonarAdapter",
        Mock(side_effect=sonar.SonarUnavailableError("down")),
    )
    inspected = worker._handle_inspect({"query_sonar": True, "description": "x"})
    assert inspected["quality_gate"]["status"] == "blocked"

    # Review with run_sonar_gate=True
    rev_mock = Mock()
    rev_mock.review.return_value = {"status": "review_passed"}
    monkeypatch.setattr(worker, "Reviewer", Mock(return_value=rev_mock))
    sonar_ok = Mock()
    sonar_ok.analyze.return_value = {"status": "passed"}
    sonar_ok.fetch_quality_gate.return_value = {"passed": True, "status": "passed"}
    monkeypatch.setattr(worker, "SonarAdapter", Mock(return_value=sonar_ok))
    reviewed = worker._handle_review({"changed_files": ["a.py"], "run_sonar_gate": True})
    assert reviewed["ok"] is True

    # Live tirion blocked without NIGHTSHIFT_ALLOW_LIVE_AI=1
    monkeypatch.delenv("NIGHTSHIFT_ALLOW_LIVE_AI", raising=False)
    with pytest.raises(PermissionError):
        worker._handle_tirion({"dry_run": False, "allowed_files": ["a.py"], "prompt": "hi"})

    # Budget endpoints
    monkeypatch.setattr(worker, "reserve_unified", Mock(return_value={"mode": "ok"}))
    monkeypatch.setattr(worker, "record_usage_outcome", Mock(return_value={"recorded": 1}))
    assert worker._handle_reserve_budget({"provider": "omega"})["ok"] is True
    assert worker._handle_record_budget({"provider": "omega"})["ok"] is True

    # Main error redaction strips ROOT path
    monkeypatch.setattr(worker.sys, "argv", ["worker", "test"])
    monkeypatch.setattr(worker.sys, "stdin", io.StringIO("{}"))
    monkeypatch.setitem(
        worker.HANDLERS,
        "test",
        Mock(side_effect=RuntimeError(f"Failed reading {tmp_path} Bearer tok-secret-99999")),
    )
    assert worker.main() == 1
    err_payload = json.loads(capsys.readouterr().err)
    assert str(tmp_path) not in err_payload["message"]
    assert "tok-secret-99999" not in err_payload["message"]


def test_scheduler_cli_modes_and_offline_omega_cycle(tmp_path, monkeypatch):
    (tmp_path / "logs").mkdir()
    (tmp_path / "tasks").mkdir()
    (tmp_path / "tasks" / "queue.json").write_text(
        json.dumps([{"id": "DOC-1", "description": "Check", "path": "sandbox/a.md", "approved": True}]),
        encoding="utf-8",
    )
    args_3m = run_scheduler.parse_args(["--duration-seconds", "180", "--mode", "offline"])
    assert args_3m.duration_seconds == 180
    assert args_3m.mode == "offline"

    args_6h = run_scheduler.parse_args(["--duration-seconds", "21600", "--mode", "offline"])
    assert args_6h.duration_seconds == 21600

    monkeypatch.delenv("NIGHTSHIFT_ALLOW_LIVE_AI", raising=False)
    with pytest.raises(PermissionError):
        run_scheduler.run_session(duration_seconds=5, mode="live", workspace=tmp_path)

    monkeypatch.setattr(run_scheduler, "ROOT", tmp_path)
    monkeypatch.setattr(run_scheduler, "STOP_FILE", tmp_path / "logs" / "STOP")
    monkeypatch.setattr(run_scheduler, "JOURNAL", tmp_path / "logs" / "rollback.json")
    monkeypatch.setattr(run_scheduler, "run_queue", Mock())
    monkeypatch.setattr(run_scheduler, "maintenance_cycle", Mock(return_value={"findings": 0}))
    monkeypatch.setattr(run_scheduler, "monitor_cycle", Mock(return_value={"checks": "passed"}))
    monkeypatch.setattr(audit, "LOG_FILE", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setattr(budget, "BUDGET_FILE", tmp_path / "logs" / "ai-budget.json")
    monkeypatch.setattr(budget, "LEDGER_FILE", tmp_path / "logs" / "ai-budget-ledger.json")
    monkeypatch.setattr(budget, "COUNTS", {"omega": 0, "tirion": 0})

    omega_calls = []
    monkeypatch.setattr(
        run_scheduler,
        "inspect_omega_runtime",
        Mock(return_value={"ready": True, "node_version": "v22.23.5", "packages_installed": {}}),
    )

    def fake_omega(*args, **kwargs):
        omega_calls.append((args, kwargs))
        return {"omega_output": {"status": "waiting"}}

    monkeypatch.setattr(run_scheduler, "run_omega_coordinated_workflow", fake_omega)
    run_scheduler.run_session(
        duration_seconds=180,
        mode="offline",
        max_cycles=1,
        workspace=tmp_path,
    )
    assert len(omega_calls) == 1
    assert omega_calls[0][1]["mode"] == "dry-run"
    assert (tmp_path / "logs" / "morning-report.json").is_file()
    assert (tmp_path / "logs" / "morning-report.md").is_file()


def test_evidence_intelligence_monitor_maintenance_and_dashboard_edge_paths(tmp_path, monkeypatch):
    (tmp_path / "agents").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "logs").mkdir()
    (tmp_path / "agents" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_mod.py").write_text("assert True\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Hi\n", encoding="utf-8")
    (tmp_path / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (tmp_path / "sonar-project.properties").write_text("sonar.projectKey=test\n", encoding="utf-8")
    (tmp_path / "coverage.xml").write_text(
        f'<coverage line-rate="0.9" lines-covered="9" lines-valid="10">'
        f"<sources><source>{tmp_path}</source></sources>"
        f'<packages><package><classes><class filename="agents/mod.py" line-rate="0.5">'
        f'<lines><line number="1" hits="0"/></lines></class></classes></package></packages>'
        f"</coverage>",
        encoding="utf-8",
    )

    ev = json.loads(evidence.collect_evidence(tmp_path))
    assert ev["coverage"]["available"] is True
    assert ev["syntax"]["errors"] == 0

    monkeypatch.setattr(intelligence, "ROOT", tmp_path)
    gaps = intelligence.coverage_gaps()
    assert gaps and gaps[0]["missing_lines"] == [1]

    fake_resp = Mock()
    fake_resp.json.return_value = {"total": 1, "issues": [{"rule": "S1", "severity": "MINOR"}]}
    fake_req = SimpleNamespace(get=Mock(return_value=fake_resp))
    monkeypatch.setattr(intelligence, "requests", fake_req)
    dummy_tok = "dummy"
    sf = intelligence.sonar_findings(host_url="https://sonarcloud.io", token=dummy_tok)
    assert sf["total"] == 1
    assert fake_req.get.call_args.kwargs["headers"]["Authorization"] == "Bearer dummy"

    monkeypatch.setattr(monitor, "ROOT", tmp_path)
    monkeypatch.setattr(audit, "LOG_FILE", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setattr(monitor, "Tester", Mock(return_value=Mock(run_checks=Mock(return_value={"status": "passed"}))))
    monkeypatch.setattr(monitor, "collect_evidence", Mock(return_value='{"total_files": 2}'))
    monkeypatch.setattr(monitor, "engineering_backlog", Mock(return_value={"coverage_gaps": []}))
    monkeypatch.setattr(monitor, "replay_corpus", Mock(return_value={"failed": 0}))
    monkeypatch.setattr(monitor, "filesystem_cycle", Mock(return_value={"safe": True}))
    assert monitor.monitor_cycle()["checks"] == "passed"

    monkeypatch.setattr(maintenance, "ROOT", tmp_path)
    monkeypatch.setattr(
        maintenance,
        "run_process",
        Mock(return_value=subprocess.CompletedProcess(["ruff"], 0, stdout="[]", stderr="")),
    )
    assert maintenance.maintenance_cycle()["findings"] == 0

    assert validate_unprivileged_port(8765, allow_ephemeral=False) == 8765
    server = create_dashboard_server(
        host="127.0.0.1",
        port=0,
        workspace=tmp_path,
        assets_dir=DASHBOARD_DIR,
        allow_preview=True,
    )
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        with urlopen(Request(f"{base}/api/health?preview=demo", method="HEAD"), timeout=5) as resp:
            assert resp.status == 200
        with urlopen(f"{base}/api/activity?limit=10&severity=info&q=none", timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["count"] == 0
        with pytest.raises(HTTPError) as exc:
            urlopen(f"{base}/api/activity?limit=notint", timeout=5)
        assert exc.value.code == 400
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=3)


def test_additional_recovery_control_omega_bridge_preview_and_scheduler_paths(
    tmp_path, monkeypatch
):
    (tmp_path / "logs").mkdir()
    monkeypatch.setattr(audit, "LOG_FILE", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setattr(control, "STOP_FILE", tmp_path / "logs" / "STOP")

    # Preview fixture & markdown export carry explicit non-evidence warning banner
    preview = dashboard_contracts.build_command_center_snapshot(tmp_path, preview_demo=True)
    assert preview["is_demo_preview"] is True
    md = dashboard_contracts.render_morning_report_markdown(preview["morning_report"])
    assert "NON-EVIDENCE DEMONSTRATION PREVIEW" in md
    assert (
        dashboard_contracts.build_morning_report_document(tmp_path, preview_demo=True)[
            "is_demo_preview"
        ]
        is True
    )

    # IPv6 host validation + interruptible_wait
    assert _is_valid_host_header("[::1]:8765", 8765) is True
    assert _is_valid_host_header("bad:host:port", 8765) is False
    monkeypatch.setattr(control, "SESSION_DEADLINE", None)
    control.interruptible_wait(0.01)

    # omega_bridge degraded deterministic mode when tirion is exhausted
    monkeypatch.setattr(omega_bridge, "ROOT", tmp_path)
    monkeypatch.setattr(
        omega_bridge,
        "operating_mode",
        lambda: {"mode": "degraded_deterministic", "omega_available": False, "tirion_available": False},
    )
    monkeypatch.setattr(omega_bridge, "unified_budget_status", dict)
    bad_sonar = Mock()
    bad_sonar.fetch_issues.side_effect = sonar.SonarUnavailableError("down")
    dummy_tok = "dummy"
    blocked_cycle = omega_bridge.run_autonomous_engineering_cycle(
        sonar_adapter=bad_sonar, sonar_token=dummy_tok
    )
    assert blocked_cycle["status"] == "blocked"

    ok_sonar = Mock()
    ok_sonar.fetch_issues.return_value = {
        "issues": [
            {
                "issue_id": "L-1",
                "file_path": "agents/mod.py",
                "rule": "ruff:F401",
                "severity": "MINOR",
                "category": "CODE_SMELL",
                "message": "Unused import",
            }
        ]
    }
    ok_sonar.fetch_quality_gate.return_value = {"status": "passed", "passed": True}
    (tmp_path / "agents").mkdir()
    (tmp_path / "agents" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    det_tester = Mock(run_checks=Mock(return_value={"status": "passed"}))
    degraded_cycle = omega_bridge.run_autonomous_engineering_cycle(
        sonar_adapter=ok_sonar, tester=det_tester, sonar_token=dummy_tok
    )
    assert degraded_cycle["status"] == "degraded_deterministic"

    # RecoveryManager legacy journal & corrupt checkpoint fail-closed paths
    monkeypatch.setattr(legacy_journal, "ROOT", tmp_path)
    monkeypatch.setattr(legacy_journal, "JOURNAL", tmp_path / "logs" / "rollback.json")
    (tmp_path / "logs" / "rollback.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(legacy_journal, "recover", lambda: True)
    mgr = RecoveryManager(tmp_path, stop_file=tmp_path / "logs" / "STOP")
    assert mgr.recover_transactions("R1")["legacy_restored"] is True

    store = workflow_state.WorkflowStateStore(
        state_file=tmp_path / "logs" / "workflow-state.json", sync_legacy=False
    )
    sess = store.create_session("R-STOP")
    bad_cp = tmp_path / "logs" / "bad.checkpoint.json"
    bad_cp.write_text("{corrupt", encoding="utf-8")
    store.mark_stage_completed(
        "R-STOP",
        "repo_inspection",
        idempotency_key=f"R-STOP:{sess.session_id}:repo_inspection:v1",
        omega_checkpoint_path=str(bad_cp),
    )
    mgr_corrupt = RecoveryManager(
        tmp_path, state_store=store, stop_file=tmp_path / "logs" / "STOP"
    )
    with pytest.raises(RecoveryError):
        mgr_corrupt.prepare_resume("R-STOP")

    # Omega native pull-the-plug demo harness validation (mocked subprocess path)
    demo_ws = tmp_path / "demo_ws"
    (demo_ws / "logs" / "omega-checkpoints").mkdir(parents=True)
    cp_file = demo_ws / "logs" / "omega-checkpoints" / "DEMO-NATIVE.checkpoint.json"
    cp_obj = {
        "schemaVersion": 1,
        "sessionId": "omega-DEMO-NATIVE",
        "workflowId": "nightops-engineering-workflow",
        "workflowVersion": "1.0.0",
        "taskId": "DEMO-NATIVE",
        "workflowRunId": "wf_1",
        "checkpointSequence": 5,
        "checkpoint": {
            "phase": "after_superstep",
            "superstep": 4,
            "completedNodeIds": ["input", "inspect_evidence", "tirion_worker"],
            "nextNodeIds": ["deterministic_tests"],
            "state": {"input": {"taskId": "DEMO-NATIVE"}},
        },
    }
    cp_obj["integritySha256"] = workflow_state.compute_integrity_sha256(cp_obj)
    cp_file.write_text(json.dumps(cp_obj), encoding="utf-8")
    (demo_ws / "logs" / "omega_ready_to_kill.flag").write_text("armed", encoding="utf-8")
    (demo_ws / "logs" / "omega_probe_calls.jsonl").write_text(
        json.dumps({"action": "inspect"})
        + "\n"
        + json.dumps({"action": "tirion"})
        + "\n"
        + json.dumps({"action": "test"})
        + "\n"
        + json.dumps({"action": "review"})
        + "\n",
        encoding="utf-8",
    )

    class FakePopen:
        returncode = -9

        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def poll(self):
            return None

        def kill(self):
            return None

        def communicate(self, timeout=None):
            return "", ""

    monkeypatch.setattr(omega_recovery_demo.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(
        omega_recovery_demo.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 0, stdout=json.dumps({"ok": True, "status": "waiting"}), stderr=""
        ),
    )
    demo_res = omega_recovery_demo.run_native_omega_pull_the_plug_demo(
        demo_ws, task_id="DEMO-NATIVE"
    )
    assert demo_res["killed_returncode"] == -9
    assert demo_res["action_counts"]["inspect"] == 1
    assert demo_res["resumed_output"]["status"] == "waiting"

    # Scheduler main CLI entry point
    from agents import locking as locking_mod

    monkeypatch.setattr(locking_mod, "LOCK_FILE", tmp_path / "scheduler.lock")
    called = []
    monkeypatch.setattr(run_scheduler, "run_session", lambda **kw: called.append(kw))
    assert run_scheduler.main(["--duration-seconds", "180", "--mode", "offline"]) == 0
    assert called[0]["duration_seconds"] == 180
    assert called[0]["mode"] == "offline"

    # Dashboard contracts load proposals, checkpoints, and tx_journal cleanly
    (tmp_path / "logs" / "change-proposals").mkdir(parents=True)
    (tmp_path / "logs" / "change-proposals" / "PROP-1.json").write_text(
        json.dumps(
            {
                "task_id": "PROP-1",
                "title": "Fix lint",
                "risk": {"risk_level": "low", "category": "lint_defect"},
                "changed_files": ["agents/mod.py"],
                "status": "awaiting_human_approval",
                "human_approval_required": True,
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "logs" / "omega-checkpoints").mkdir(parents=True)
    cp_snap_file = tmp_path / "logs" / "omega-checkpoints" / "PROP-1.checkpoint.json"
    cp_snap = {
        "schemaVersion": 1,
        "sessionId": "omega-PROP-1",
        "workflowId": "nightops-engineering-workflow",
        "workflowVersion": "1.0.0",
        "taskId": "PROP-1",
        "workflowRunId": "wf_prop_1",
        "checkpointSequence": 2,
        "checkpoint": {
            "phase": "waiting",
            "superstep": 9,
            "completedNodeIds": ["input"],
            "nextNodeIds": ["human_approval"],
            "state": {"input": {"taskId": "PROP-1"}},
        },
    }
    cp_snap["integritySha256"] = workflow_state.compute_integrity_sha256(cp_snap)
    cp_snap_file.write_text(json.dumps(cp_snap), encoding="utf-8")
    snap_loaded = dashboard_contracts.build_command_center_snapshot(tmp_path)
    assert snap_loaded["recovery_center"]["latest_checkpoint"]["task_id"] == "PROP-1"
    assert any(t["task_id"] == "PROP-1" for t in snap_loaded["tasks"])

    # Scheduler offline Omega unavailability + STOP early exit
    monkeypatch.setattr(
        run_scheduler,
        "inspect_omega_runtime",
        lambda: {"ready": False, "node_version": "missing", "packages_installed": {}},
    )
    unavail = run_scheduler._run_omega_coordination_cycle(
        tmp_path, mode="offline", authorize_live=False
    )
    assert unavail["reason"] == "omega_runtime_unavailable"


def test_new_coverage_pull_the_plug_inprocess_and_scheduler_recovery(tmp_path, monkeypatch):
    from agents import pull_the_plug_demo
    from agents.tx_journal import TransactionJournal

    ws = tmp_path / "ptp_inproc"
    (ws / "sandbox").mkdir(parents=True)
    (ws / "logs").mkdir(parents=True)
    (ws / "sandbox" / "a.md").write_text("original-a\n", encoding="utf-8")

    monkeypatch.setattr(pull_the_plug_demo.time, "sleep", lambda _s: None)
    monkeypatch.setattr(sys, "argv", ["ptp", "--crash-phase", str(ws), "INPROC-1"])
    assert pull_the_plug_demo.main() == 0
    assert (ws / "logs" / "ready_to_kill.flag").is_file()
    monkeypatch.setattr(sys, "argv", ["ptp", "--resume-phase", str(ws), "INPROC-1"])
    assert pull_the_plug_demo.main() == 0
    assert (ws / "sandbox" / "a.md").read_text(encoding="utf-8") == "original-a\n"
    monkeypatch.setattr(sys, "argv", ["ptp", "only-one-arg"])
    assert pull_the_plug_demo.main() == 2

    # RecoveryManager STOP-active halt after transaction recovery
    stop_ws = tmp_path / "stop_ws"
    (stop_ws / "logs").mkdir(parents=True)
    (stop_ws / "sandbox").mkdir(parents=True)
    (stop_ws / "sandbox" / "x.md").write_text("orig\n", encoding="utf-8")
    monkeypatch.setattr(audit, "LOG_FILE", stop_ws / "logs" / "events.jsonl")
    store = workflow_state.WorkflowStateStore(
        state_file=stop_ws / "logs" / "workflow-state.json", sync_legacy=False
    )
    sess = store.create_session("REC-1")
    scope = contracts.ApprovedScope(
        workspace=str(stop_ws),
        allowed_files=("sandbox/x.md",),
        allowed_operations=("read", "propose_patch", "apply_patch"),
        requires_human_approval=True,
        approved_by_human=True,
    )
    tx = TransactionJournal(stop_ws)
    tx.prepare(
        task_id="REC-1",
        session_id=sess.session_id,
        scope=scope,
        proposed_contents={"sandbox/x.md": "mutated\n"},
    )
    tx.apply_changes({"sandbox/x.md": "mutated\n"})
    (stop_ws / "logs" / "STOP").write_text("stop", encoding="utf-8")
    mgr = RecoveryManager(stop_ws, state_store=store, stop_file=stop_ws / "logs" / "STOP")
    res = mgr.resume_stages("REC-1", lambda _s, _sess: {})
    assert res["status"] == "halted"
    assert res["reason"] == "operator_stop"
    assert (stop_ws / "sandbox" / "x.md").read_text(encoding="utf-8") == "orig\n"

    # Scheduler live mode authorization + early STOP exit
    sched_ws = tmp_path / "sched_live"
    (sched_ws / "logs").mkdir(parents=True)
    monkeypatch.setattr(run_scheduler, "ROOT", sched_ws)
    monkeypatch.setattr(run_scheduler, "STOP_FILE", sched_ws / "logs" / "STOP")
    monkeypatch.setattr(run_scheduler, "JOURNAL", sched_ws / "logs" / "rollback.json")
    monkeypatch.setattr(run_scheduler, "run_queue", Mock())
    monkeypatch.setattr(run_scheduler, "maintenance_cycle", Mock(return_value={"findings": 0}))
    monkeypatch.setattr(run_scheduler, "monitor_cycle", Mock(return_value={"checks": "passed"}))
    monkeypatch.setattr(run_scheduler, "_run_omega_coordination_cycle", Mock(return_value={}))
    monkeypatch.setattr(run_scheduler, "remaining", lambda _p: 0)
    monkeypatch.setattr(
        run_scheduler,
        "operating_mode",
        lambda: {"mode": "full_ai", "omega_available": True, "tirion_available": True},
    )
    monkeypatch.setattr(audit, "LOG_FILE", sched_ws / "logs" / "events.jsonl")
    run_scheduler.run_session(
        duration_seconds=5,
        mode="live",
        authorize_live=True,
        max_cycles=1,
        workspace=sched_ws,
    )
    assert (sched_ws / "logs" / "morning-report.json").is_file()


def test_dashboard_cli_main_and_edge_http_responses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import http.client
    import threading

    import run_dashboard

    ws = tmp_path / "dash_ws"
    (ws / "logs").mkdir(parents=True)
    (ws / "tasks").mkdir(parents=True)
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "index.html").write_text("<html>ok</html>", encoding="utf-8")
    (assets / "styles.css").write_bytes(b"a" * (run_dashboard.MAX_RESPONSE_BYTES + 10))

    srv = run_dashboard.create_dashboard_server(
        host="127.0.0.1", port=0, workspace=ws, assets_dir=assets
    )
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        for method in ("PATCH", "OPTIONS", "PUT", "DELETE"):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(method, "/api/health", headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 405
            conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("HEAD", "/api/health", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 200
        conn.close()

        # app.js is missing from custom assets_dir -> 404
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/app.js", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 404
        conn.close()

        # styles.css exceeds MAX_RESPONSE_BYTES -> 500
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/styles.css", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        assert resp.status == 500
        assert body["error"] == "response_too_large"
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()

    # Exercise run_dashboard.main() with mocked server
    class _FakeServer:
        server_address = ("127.0.0.1", 8765)
        closed = False

        def serve_forever(self) -> None:
            raise KeyboardInterrupt

        def shutdown(self) -> None:
            pass

        def server_close(self) -> None:
            self.closed = True

    fake = _FakeServer()
    monkeypatch.setattr(run_dashboard, "create_dashboard_server", lambda **kwargs: fake)
    assert run_dashboard.main(["--port", "8765", "--workspace", str(ws)]) == 0
    assert fake.closed is True


def test_scheduler_stop_during_wait_and_recovery_branch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import run_scheduler
    from agents import audit
    from agents import tx_journal as tx_mod
    from agents.contracts import ApprovedScope
    from integrations import control

    ws = tmp_path / "sched_stop"
    (ws / "logs").mkdir(parents=True)
    (ws / "tasks").mkdir(parents=True)
    (ws / "tasks" / "queue.json").write_text("[]", encoding="utf-8")
    stop_file = ws / "STOP"

    monkeypatch.setattr(run_scheduler, "ROOT", ws)
    monkeypatch.setattr(run_scheduler, "STOP_FILE", stop_file)
    monkeypatch.setattr(run_scheduler, "JOURNAL", ws / "rollback.json")
    monkeypatch.setattr(run_scheduler, "maintenance_cycle", lambda: None)
    monkeypatch.setattr(run_scheduler, "monitor_cycle", lambda: None)
    monkeypatch.setattr(run_scheduler, "run_queue", lambda offline=False: None)
    monkeypatch.setattr(run_scheduler, "_run_omega_coordination_cycle", lambda *a, **kw: {"status": "ok"})
    monkeypatch.setattr(control, "STOP_FILE", stop_file)
    monkeypatch.setattr(audit, "LOG_FILE", ws / "logs" / "events.jsonl")

    # Seed an unresolved transaction to exercise TransactionJournal recovery branch
    tj = tx_mod.TransactionJournal(ws)
    target = ws / "sample.txt"
    target.write_text("orig", encoding="utf-8")
    scope = ApprovedScope(
        workspace=str(ws),
        allowed_files=("sample.txt",),
        allowed_operations=("apply_patch",),
        approved_by_human=True,
    )
    tj.prepare(
        task_id="TASK-REC",
        session_id="sess-rec",
        scope=scope,
        proposed_contents={"sample.txt": "updated"},
    )
    tj.apply_changes({"sample.txt": "updated"})

    # Trigger STOP during sleep loop on cycle 1
    orig_sleep = run_scheduler.time.sleep

    def _trigger_stop(_sec: float) -> None:
        stop_file.write_text("stop", encoding="utf-8")
        orig_sleep(0)

    monkeypatch.setattr(run_scheduler.time, "sleep", _trigger_stop)
    run_scheduler.run_session(duration_seconds=5, mode="offline", workspace=ws)
    assert not tj.has_unresolved()


def test_omega_bridge_autonomous_engineering_cycle_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agents import audit
    from integrations import omega_bridge as ob

    monkeypatch.setattr(audit, "LOG_FILE", tmp_path / "events.jsonl")

    class _EmptySonar:
        def fetch_issues(self, token=None):
            return {"issues": []}

        def fetch_quality_gate(self, token=None):
            return {"status": "OK", "passed": True}

    monkeypatch.setattr(ob, "operating_mode", lambda: {"mode": "offline_deterministic", "tirion_available": False})
    res_empty = ob.run_autonomous_engineering_cycle(sonar_adapter=_EmptySonar())
    assert res_empty["status"] == "no_actionable_tasks"

    class _FakeSonar:
        def fetch_issues(self, token=None):
            return {"issues": [{"key": "I1", "severity": "MINOR", "component": "p:run_queue.py", "message": "m"}]}

        def fetch_quality_gate(self, token=None):
            return {"status": "OK", "passed": True}

    class _FakeRisk:
        category = "code_quality"

        def to_dict(self):
            return {"category": "code_quality"}

    class _FakeProp:
        task_id = "SQ-1"
        issue_ids = ("I1",)
        allowed_files = ("run_queue.py",)
        risk = _FakeRisk()

        def to_dict(self):
            return {"task_id": "SQ-1"}

    class _FakePipeline:
        def run(self, prop, **kwargs):
            return {"status": "awaiting_human_approval", "task_id": prop.task_id}

    monkeypatch.setattr(ob, "select_engineering_tasks", lambda issues, root, max_tasks=1: [_FakeProp()])
    monkeypatch.setattr(ob, "summarize_blocked_issues", lambda issues, root: [])
    monkeypatch.setattr(ob, "operating_mode", lambda: {"mode": "live", "tirion_available": True})
    res_done = ob.run_autonomous_engineering_cycle(
        sonar_adapter=_FakeSonar(),
        pipeline=_FakePipeline(),
        max_tasks=1,
    )
    assert res_done["status"] == "completed"
    assert len(res_done["results"]) == 1


def test_platform_compat_helpers_and_scrub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agents import platform_compat as pc

    assert pc.resolve_tirion_executable("/custom/tirion") == Path("/custom/tirion")
    monkeypatch.delenv("NIGHTSHIFT_TIRION_PATH", raising=False)
    monkeypatch.setattr(pc, "which", lambda name: "/usr/bin/tirion" if name == "tirion" else None)
    monkeypatch.setattr(pc.os, "name", "posix")
    assert pc.resolve_tirion_executable() in {
        Path("/usr/bin/tirion"),
        Path("/mnt/c/Users/ADMIN/AppData/Local/Programs/tirion/tirion.exe"),
    }

    monkeypatch.setattr(pc, "which", lambda name: "wslpath" if name == "wslpath" else None)
    monkeypatch.setattr(pc.subprocess, "check_output", lambda *a, **kw: "D:\\temp\n")
    assert pc.format_workspace_for_tirion(tmp_path) == "D:\\temp"

    assert pc.resolve_node_executable("/custom/node") == "/custom/node"
    monkeypatch.delenv("NIGHTSHIFT_NODE_PATH", raising=False)
    monkeypatch.setattr(pc, "which", lambda name: "/usr/bin/node" if name == "node" else None)
    assert pc.resolve_node_executable() == "/usr/bin/node"

    assert pc.parse_node_version("v22.23.5-lts") == (22, 23, 5)
    with pytest.raises(ValueError):
        pc.parse_node_version("22.23")

    scrubbed = pc.scrub_child_env(
        {"PATH": "/bin", "OPENAI_API_KEY": "secret", "SONAR_TOKEN": "tok", "SAFE": "1"},
        allow_keys=frozenset({"SONAR_TOKEN"}),
    )
    assert scrubbed == {"PATH": "/bin", "SONAR_TOKEN": "tok", "SAFE": "1"}


def test_run_queue_tasks_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import run_queue
    from agents import audit, journal

    ws = tmp_path / "rq_ws"
    (ws / "tasks").mkdir(parents=True)
    (ws / "logs").mkdir(parents=True)
    queue_data = [
        {"id": "T-UNAPPROVED", "approved": False, "file": "a.py", "prompt": "p"},
        {"id": "T-DONE", "approved": True, "file": "a.py", "prompt": "p"},
        {"id": "T-OK", "approved": True, "file": "a.py", "prompt": "p"},
        {"id": "T-ERR", "approved": True, "file": "b.py", "prompt": "p"},
    ]
    (ws / "tasks" / "queue.json").write_text(json.dumps(queue_data), encoding="utf-8")

    state = {"T-DONE": "completed"}
    monkeypatch.setattr(run_queue, "ROOT", ws)
    monkeypatch.setattr(run_queue, "STOP_FILE", ws / "STOP")
    monkeypatch.setattr(run_queue, "JOURNAL", ws / "rollback.json")
    monkeypatch.setattr(journal, "JOURNAL", ws / "rollback.json")
    monkeypatch.setattr(audit, "LOG_FILE", ws / "logs" / "events.jsonl")
    monkeypatch.setattr(run_queue, "recover", lambda: False)
    monkeypatch.setattr(run_queue, "validate_queue", lambda q: None)
    monkeypatch.setattr(run_queue, "load_state", lambda: dict(state))
    monkeypatch.setattr(run_queue, "save_state", lambda s: state.update(s))
    monkeypatch.setattr(run_queue, "checkpoint", lambda: None)

    def _exec(item: dict) -> dict:
        if item["id"] == "T-ERR":
            raise RuntimeError("boom")
        return {"status": "completed"}

    monkeypatch.setattr(run_queue, "execute_task", _exec)
    run_queue.run_tasks(offline=False)
    assert state["T-OK"] == "completed"
    assert state["T-ERR"] == "failed"


def test_contracts_validation_error_branches(tmp_path: Path) -> None:
    from agents.contracts import AgentHandoffContract, ApprovedScope, HandoffEvidence

    ev = HandoffEvidence(
        source="sonar",
        trust_level="trusted_runtime",
        summary="ok",
        metrics={"k": 1},
        artifact_refs=("a.json",),
    )
    d = ev.to_dict()
    assert HandoffEvidence.from_dict(d).summary == "ok"

    with pytest.raises(ValueError):
        HandoffEvidence.from_dict({**d, "extra": 1})
    with pytest.raises(ValueError):
        HandoffEvidence.from_dict({"source": "sonar", "trust_level": "trusted_runtime"})
    with pytest.raises(ValueError):
        HandoffEvidence(source="s", trust_level="bad", summary="ok").validate()
    with pytest.raises(ValueError):
        HandoffEvidence.from_dict({**d, "content_sha256": "0" * 64})

    scope = ApprovedScope(
        workspace=str(tmp_path),
        allowed_files=("a.py",),
        allowed_operations=("apply_patch",),
        requires_human_approval=False,
        approved_by_human=False,
    )
    contract = AgentHandoffContract(
        contract_id="C1",
        task_id="T1",
        session_id="S1",
        from_agent="developer",
        to_agent="reviewer",
        stage="review",
        idempotency_key="K1",
        status="pending",
        approved_scope=scope,
        evidence=(ev,),
        outcome={},
        model_suggestions=("s1",),
        trusted_decision={"action": "hold"},
    )
    with pytest.raises(ValueError):
        contract.validate()


def test_quality_pipeline_sonar_and_rollback_helpers(tmp_path: Path) -> None:
    from agents.quality_pipeline import QualityGatePipeline
    from integrations.sonar import SonarError

    class _SonarOK:
        def analyze(self, token=None):
            return {"status": "passed", "exit_code": 0}

        def fetch_quality_gate(self, token=None):
            return {"status": "passed", "passed": True, "raw_status": "OK", "conditions": []}

    pipe = QualityGatePipeline(workspace=tmp_path, sonar_adapter=_SonarOK())
    a1, g1 = pipe._run_sonar_stages(run_sonar_scan=True, sonar_token=None)
    assert a1["status"] == "passed" and g1["status"] == "passed"
    a2, _ = pipe._run_sonar_stages(run_sonar_scan=False, sonar_token=None)
    assert a2["status"] == "failed"
    assert pipe._maybe_rollback([]) == "not_applied_staged_only"

    class _SonarErr:
        def analyze(self, token=None):
            raise SonarError("down")

        def fetch_quality_gate(self, token=None):
            raise SonarError("down")

    pipe_err = QualityGatePipeline(workspace=tmp_path, sonar_adapter=_SonarErr())
    a3, g3 = pipe_err._run_sonar_stages(run_sonar_scan=True, sonar_token=None)
    assert a3["status"] == "failed" and g3["status"] == "failed"


def test_dashboard_contracts_checkpoint_and_queue_edge_cases(tmp_path: Path) -> None:
    from agents.dashboard_contracts import _load_checkpoints_summary, _load_queue_items

    ws = tmp_path / "dc_ws"
    cp_dir = ws / "logs" / "omega-checkpoints"
    cp_dir.mkdir(parents=True)
    (cp_dir / "bad.checkpoint.json").write_text("{corrupt", encoding="utf-8")
    (cp_dir / "hist.checkpoints.jsonl").write_text(
        "\n{bad\n" + json.dumps({"event": "cp", "seq": 1}) + "\n",
        encoding="utf-8",
    )
    cp_sum = _load_checkpoints_summary(ws)
    assert "bad.checkpoint.json" in cp_sum["corrupt_files"]
    assert "hist.checkpoints.jsonl" in cp_sum["corrupt_files"]
    assert len(cp_sum["history"]) == 1

    assert _load_queue_items(ws) == []
    (ws / "tasks").mkdir(parents=True)
    (ws / "tasks" / "queue.json").write_text("{bad", encoding="utf-8")
    assert _load_queue_items(ws) == []
    (ws / "tasks" / "queue.json").write_text('{"not": "list"}', encoding="utf-8")
    assert _load_queue_items(ws) == []
    (ws / "tasks" / "queue.json").write_text(json.dumps([{"id": "T1"}]), encoding="utf-8")
    assert len(_load_queue_items(ws)) == 1


def test_contracts_from_dict_and_output_envelope(tmp_path: Path) -> None:
    from agents.contracts import (
        AgentHandoffContract,
        ApprovedScope,
        HandoffEvidence,
        validate_agent_output_envelope,
    )

    scope = ApprovedScope(
        workspace=str(tmp_path),
        allowed_files=("a.py",),
        allowed_operations=("read",),
        requires_human_approval=True,
        approved_by_human=False,
    )
    ev = HandoffEvidence(source="sonar", trust_level="trusted_runtime", summary="ok")
    c = AgentHandoffContract(
        contract_id="C1",
        task_id="T1",
        session_id="S1",
        from_agent="orchestrator",
        to_agent="investigator",
        stage="inspect",
        idempotency_key="K1",
        status="pending",
        approved_scope=scope,
        evidence=(ev,),
    )
    cd = c.to_dict()
    assert AgentHandoffContract.from_dict(cd).contract_id == "C1"
    with pytest.raises(ValueError):
        AgentHandoffContract.from_dict({**cd, "extra": 1})
    with pytest.raises(ValueError):
        AgentHandoffContract.from_dict({"contract_id": "C1"})
    with pytest.raises(TypeError):
        AgentHandoffContract.from_dict({**cd, "approved_scope": "bad"})

    for bad in ("", "<objective>x</objective>", "```json\n{}\n```", "{bad"):
        with pytest.raises(ValueError):
            validate_agent_output_envelope(bad)
    with pytest.raises(TypeError):
        validate_agent_output_envelope(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        validate_agent_output_envelope({"a": 1}, required_keys={"b"})
    with pytest.raises(ValueError):
        validate_agent_output_envelope({"a": 1, "b": 2}, allowed_keys={"a"})
    assert validate_agent_output_envelope('{"a": 1}', required_keys={"a"}, allowed_keys={"a"}) == {"a": 1}


def test_budget_effective_and_authorization_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from integrations import budget

    monkeypatch.setattr(budget, "BUDGET_FILE", tmp_path / "ai-budget.json")
    monkeypatch.setattr(budget, "LEDGER_FILE", tmp_path / "ai-budget-ledger.json")
    monkeypatch.delenv(budget.WORKER_CONTEXT_ENV, raising=False)
    monkeypatch.setattr(budget, "COUNTS", {"omega": 1, "tirion": 2})

    assert budget.effective_limit("omega") >= 1
    assert budget.effective_remaining("omega") >= 0
    with pytest.raises(ValueError):
        budget.effective_limit("unknown")
    with pytest.raises(PermissionError):
        budget.authorize_budget_allocation("omega", 1, operator_note="n", authorized=False)
    with pytest.raises(PermissionError):
        budget.authorize_budget_allocation("omega", 1, operator_note="n", authorized=True, actor="omega_agent")
    with pytest.raises(ValueError):
        budget.authorize_budget_allocation("unknown", 1, operator_note="n", authorized=True)
    with pytest.raises(ValueError):
        budget.authorize_budget_allocation("omega", 0, operator_note="n", authorized=True)
    with pytest.raises(ValueError):
        budget.authorize_budget_allocation("omega", 1, operator_note=" ", authorized=True)


def test_workflow_state_validation_and_checksum_errors() -> None:
    from agents.workflow_state import WorkflowSessionState, WorkflowStateCorruptionError

    for kwargs in (
        {"task_id": " ", "session_id": "S1"},
        {"task_id": "T1", "session_id": "S1", "workflow_version": " "},
        {"task_id": "T1", "session_id": "S1", "status": "invalid_status"},
        {"task_id": "T1", "session_id": "S1", "checkpoint_sequence": -1},
        {"task_id": "T1", "session_id": "S1", "retry_count": -1},
        {"task_id": "T1", "session_id": "S1", "max_retries": -1},
        {"task_id": "T1", "session_id": "S1", "retry_eligible": "yes"},
    ):
        with pytest.raises(ValueError):
            WorkflowSessionState(**kwargs).validate()  # type: ignore[arg-type]

    with pytest.raises(WorkflowStateCorruptionError):
        WorkflowSessionState.from_dict("not-a-dict")  # type: ignore[arg-type]

    s = WorkflowSessionState(task_id="T1", session_id="S1").to_dict()
    s["integrity_sha256"] = "0" * 64
    with pytest.raises(WorkflowStateCorruptionError):
        WorkflowSessionState.from_dict(s, verify_integrity=True)


def test_approved_scope_validation_error_branches(tmp_path: Path) -> None:
    from agents.contracts import ApprovedScope

    ws = str(tmp_path)
    for kwargs in (
        {"workspace": " ", "allowed_files": ("a.py",)},
        {"workspace": ws, "allowed_files": ("a.py",), "max_files": 0},
        {"workspace": ws, "allowed_files": ("a.py", "b.py"), "max_files": 1},
        {"workspace": ws, "allowed_files": ("a.py",), "allowed_operations": ()},
        {"workspace": ws, "allowed_files": ("a.py",), "requires_human_approval": "yes"},
        {"workspace": ws, "allowed_files": ("a.py",), "approved_by_human": "yes"},
        {"workspace": ws + "\x00x", "allowed_files": ("a.py",)},
        {"workspace": str(tmp_path / "missing_dir"), "allowed_files": ("a.py",)},
        {"workspace": ws, "allowed_files": ("../escape.py",)},
        {"workspace": ws, "allowed_files": (".git/config",)},
    ):
        with pytest.raises(ValueError):
            ApprovedScope(**kwargs).validate()  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ApprovedScope(workspace=ws, allowed_files="a.py").validate()  # type: ignore[arg-type]


def test_sonar_token_and_issue_normalization_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from integrations import sonar

    assert sonar.resolve_sonar_token(" explicit-tok ") == "explicit-tok"
    with pytest.raises(RuntimeError):
        sonar.resolve_sonar_token("   ")
    monkeypatch.setattr(sonar.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.delenv("SONAR_TOKEN", raising=False)
    with pytest.raises(RuntimeError):
        sonar.resolve_sonar_token(None)

    assert sonar._extract_file_path("nightops-ai:agents/audit.py", "nightops-ai") == "agents/audit.py"
    assert sonar._extract_file_path("agents\\audit.py", "nightops-ai") == "agents/audit.py"

    with pytest.raises(sonar.SonarMalformedResponseError):
        sonar.normalize_sonar_issue("bad", project_key="nightops-ai", source_mode="local")  # type: ignore[arg-type]
    with pytest.raises(sonar.SonarMalformedResponseError):
        sonar.normalize_sonar_issue({"key": "K1"}, project_key="nightops-ai", source_mode="local")


def test_agent_handoff_contract_validate_field_guards(tmp_path: Path) -> None:
    from agents.contracts import AgentHandoffContract, ApprovedScope, HandoffEvidence

    scope = ApprovedScope(workspace=str(tmp_path), allowed_files=("a.py",), allowed_operations=("read",))
    ev = HandoffEvidence(source="sonar", trust_level="trusted_runtime", summary="ok")
    base = {
        "contract_id": "C1",
        "task_id": "T1",
        "session_id": "S1",
        "from_agent": "orchestrator",
        "to_agent": "investigator",
        "stage": "inspect",
        "idempotency_key": "K1",
        "status": "pending",
        "approved_scope": scope,
        "evidence": (ev,),
        "outcome": {},
        "model_suggestions": ("s",),
        "trusted_decision": {"action": "hold"},
    }
    for bad_field, bad_val in (
        ("contract_id", " "),
        ("task_id", " "),
        ("session_id", " "),
        ("from_agent", "rogue"),
        ("to_agent", "rogue"),
        ("stage", " "),
        ("idempotency_key", " "),
        ("status", "unknown"),
    ):
        with pytest.raises(ValueError):
            AgentHandoffContract(**{**base, bad_field: bad_val}).validate()  # type: ignore[arg-type]

    for bad_field, bad_val in (
        ("approved_scope", "bad"),
        ("evidence", "bad"),
        ("evidence", ("bad",)),
        ("outcome", "bad"),
        ("model_suggestions", "bad"),
        ("model_suggestions", (123,)),
        ("trusted_decision", "bad"),
    ):
        with pytest.raises(TypeError):
            AgentHandoffContract(**{**base, bad_field: bad_val}).validate()  # type: ignore[arg-type]


def test_handoff_evidence_validate_field_guards() -> None:
    from agents.contracts import HandoffEvidence

    for bad_field, bad_val in (
        ("source", " "),
        ("summary", " "),
        ("artifact_refs", (" ",)),
    ):
        with pytest.raises(ValueError):
            HandoffEvidence(
                **{
                    "source": "sonar",
                    "trust_level": "trusted_runtime",
                    "summary": "ok",
                    bad_field: bad_val,
                }  # type: ignore[arg-type]
            ).validate()

    for bad_field, bad_val in (
        ("metrics", "not-dict"),
        ("artifact_refs", "not-tuple"),
    ):
        with pytest.raises(TypeError):
            HandoffEvidence(
                **{
                    "source": "sonar",
                    "trust_level": "trusted_runtime",
                    "summary": "ok",
                    bad_field: bad_val,
                }  # type: ignore[arg-type]
            ).validate()


def test_contracts_from_dict_type_and_ref_guards(tmp_path: Path) -> None:
    from agents.contracts import AgentHandoffContract, ApprovedScope, HandoffEvidence

    scope = ApprovedScope(workspace=str(tmp_path), allowed_files=("a.py",), allowed_operations=("read",))
    sd = scope.to_dict()
    with pytest.raises(TypeError):
        ApprovedScope.from_dict("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ApprovedScope.from_dict({**sd, "extra": 1})
    with pytest.raises(ValueError):
        ApprovedScope.from_dict({})
    with pytest.raises(ValueError):
        ApprovedScope.from_dict({**sd, "allowed_files": "bad"})

    with pytest.raises(TypeError):
        HandoffEvidence.from_dict("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        HandoffEvidence.from_dict({"source": "s", "trust_level": "trusted_runtime", "summary": "ok", "artifact_refs": "bad"})

    ev = HandoffEvidence(source="s", trust_level="trusted_runtime", summary="ok")
    cd = AgentHandoffContract(
        contract_id="C1",
        task_id="T1",
        session_id="S1",
        from_agent="orchestrator",
        to_agent="investigator",
        stage="inspect",
        idempotency_key="K1",
        status="pending",
        approved_scope=scope,
        evidence=(ev,),
    ).to_dict()
    with pytest.raises(TypeError):
        AgentHandoffContract.from_dict("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AgentHandoffContract.from_dict({**cd, "evidence": "bad"})
    with pytest.raises(ValueError):
        AgentHandoffContract.from_dict({**cd, "model_suggestions": "bad"})
