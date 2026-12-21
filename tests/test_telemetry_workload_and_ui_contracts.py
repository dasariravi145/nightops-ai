"""Tests for structured telemetry, scheduler fairness, Sonar MQR, and UI contracts."""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from unittest.mock import patch
from urllib.request import urlopen

import pytest

from agents import audit
from agents.dashboard_contracts import (
    build_command_center_snapshot,
    csv_safe_cell,
    render_morning_report_csv,
)
from agents.telemetry import (
    MAX_OBSERVATIONS,
    classify_sonar_issues,
    collect_host_resources,
    load_telemetry,
    parse_pytest_counts,
    parse_ruff_findings,
    probe_sonarqube_telemetry,
    read_coverage_summary,
    record_telemetry_observation,
    summarize_historical_sessions,
)
from agents.workflow_state import WorkflowStateStore
from agents.workload import run_deterministic_workload
from integrations import budget, control, sonar
from run_dashboard import DASHBOARD_DIR, create_dashboard_server


def test_pytest_ruff_and_coverage_parsers(tmp_path: Path) -> None:
    empty_pt = parse_pytest_counts("")
    assert empty_pt["available"] is False

    ok_pt = parse_pytest_counts("183 passed, 2 skipped in 24.51s\n")
    assert ok_pt["available"] is True
    assert ok_pt["passed"] == 183
    assert ok_pt["skipped"] == 2
    assert ok_pt["failed"] == 0
    assert ok_pt["total"] == 185
    assert ok_pt["duration_seconds"] == pytest.approx(24.51)

    assert parse_ruff_findings("All checks passed!\n", True)["findings"] == 0
    assert parse_ruff_findings("Found 7 errors.\n", False)["findings"] == 7
    assert parse_ruff_findings("unknown", False)["findings"] is None

    assert read_coverage_summary(tmp_path)["available"] is False
    (tmp_path / "coverage.xml").write_text("{bad xml", encoding="utf-8")
    assert read_coverage_summary(tmp_path)["available"] is False

    (tmp_path / "agents").mkdir()
    mod_file = tmp_path / "agents" / "sample.py"
    mod_file.write_text("x = 1\ny = 2\n", encoding="utf-8")
    (tmp_path / "coverage.xml").write_text(
        f"""<coverage line-rate="0.5" lines-covered="1" lines-valid="2">
  <sources><source>{tmp_path}</source></sources>
  <packages><package name="agents"><classes>
    <class filename="agents/sample.py" line-rate="0.5">
      <lines><line number="1" hits="1"/><line number="2" hits="0"/></lines>
    </class>
  </classes></package></packages>
</coverage>""",
        encoding="utf-8",
    )
    cov = read_coverage_summary(tmp_path)
    assert cov["available"] is True
    assert cov["line_coverage"] == pytest.approx(50.0)
    assert cov["files"][0]["file"] == "agents/sample.py"
    assert cov["files"][0]["lines_missed"] == 1

    res = collect_host_resources(tmp_path)
    assert res["available"] is True
    assert res["disk_total_gb"] is not None


def test_sonar_mqr_vs_legacy_and_disconnected_historical_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    classified = classify_sonar_issues(
        [
            {
                "issue_id": "I1",
                "rule": "python:S5332",
                "legacy_type": "VULNERABILITY",
                "legacy_severity": "CRITICAL",
                "mqr_impacts": [{"softwareQuality": "SECURITY", "severity": "HIGH"}],
            },
            {
                "issue_id": "I2",
                "rule": "python:S1192",
                "category": "CODE_SMELL",
                "severity": "MINOR",
                "mqr_impacts": [],
            },
        ]
    )
    assert classified["mqr_counts"]["quality"]["SECURITY"] == 1
    assert classified["mqr_counts"]["severity"]["HIGH"] == 1
    assert classified["legacy_counts"]["type"]["VULNERABILITY"] == 1
    assert classified["legacy_counts"]["type"]["CODE_SMELL"] == 1

    # Mock connected local SonarQube first, then disconnected on second probe
    monkeypatch.delenv("SONAR_HOST_URL", raising=False)
    monkeypatch.delenv("SONAR_ORGANIZATION", raising=False)

    with (
        patch.object(
            sonar.SonarAdapter,
            "fetch_quality_gate",
            return_value={
                "source_mode": "local",
                "project_key": "nightops-ai",
                "raw_status": "OK",
                "passed": True,
                "status": "passed",
                "conditions": [{"metric": "new_coverage", "status": "OK", "comparator": "LT", "threshold": "80", "actual": "80.2"}],
            },
        ),
        patch.object(
            sonar.SonarAdapter,
            "fetch_issues",
            return_value={"total": 0, "issues": []},
        ),
        patch.object(
            sonar.SonarAdapter,
            "fetch_measures",
            return_value={"metrics": {"coverage": "88.9"}, "new_metrics": {"new_coverage": "80.2"}},
        ),
    ):
        probe_ok = probe_sonarqube_telemetry(tmp_path, token="tok")
        assert probe_ok["sonar_local"]["available"] is True
        assert probe_ok["sonar_cloud"]["status"] == "not_configured"
        record_telemetry_observation(tmp_path, session_id="s1", mode="offline", sonar_probe=probe_ok)

    with patch.object(
        sonar.SonarAdapter,
        "fetch_quality_gate",
        side_effect=sonar.SonarUnavailableError("down"),
    ):
        probe_down = probe_sonarqube_telemetry(tmp_path, token="tok")
        assert probe_down["sonar_local"]["available"] is False
        saved = record_telemetry_observation(tmp_path, session_id="s1", mode="offline", sonar_probe=probe_down)
        assert saved["sonar_local"]["available"] is False
        assert saved["sonar_local"]["last_verified_historical"]["is_historical"] is True


def test_telemetry_ring_buffer_and_corrupt_recovery(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir(parents=True)
    for i in range(MAX_OBSERVATIONS + 5):
        record_telemetry_observation(
            tmp_path,
            session_id="s-ring",
            mode="offline",
            tests_summary={"available": True, "passed": i, "failed": 0, "skipped": 0, "total": i},
        )
    loaded = load_telemetry(tmp_path)
    assert loaded["observation_count"] == MAX_OBSERVATIONS
    assert loaded["observations"][-1]["tests_passed"] == MAX_OBSERVATIONS + 4

    (tmp_path / "logs" / "telemetry.json").write_text("{corrupt", encoding="utf-8")
    corrupt_state = load_telemetry(tmp_path)
    assert corrupt_state["corrupt"] is True
    record_telemetry_observation(tmp_path, session_id="s2", mode="offline")
    assert (tmp_path / "logs" / "telemetry.corrupt.json").is_file()


def test_scheduler_fairness_workload_and_session_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import run_queue
    import run_scheduler
    from agents import journal as journal_mod

    ws = tmp_path / "fair_ws"
    (ws / "logs").mkdir(parents=True)
    (ws / "tasks").mkdir(parents=True)
    (ws / "sandbox").mkdir(parents=True)
    (ws / "README.md").write_text("run_scheduler.py run_dashboard.py run_queue.py", encoding="utf-8")
    (ws / "LICENSE").write_text("MIT", encoding="utf-8")
    (ws / ".gitignore").write_text("logs/\n", encoding="utf-8")
    (ws / "pyproject.toml").write_text("[project]\nname='nightops'\n", encoding="utf-8")
    (ws / "sonar-project.properties").write_text("sonar.projectKey=nightops-ai\n", encoding="utf-8")
    (ws / ".github" / "workflows").mkdir(parents=True)
    (ws / ".github" / "workflows" / "sonarcloud.yml").write_text("name: sonar\n", encoding="utf-8")
    (ws / "omega_runtime").mkdir()
    (ws / "omega_runtime" / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "@future-agi/omega-core": "1.7.0",
                    "@future-agi/omega-sdk": "1.7.0",
                    "@future-agi/omega-memory": "1.7.0",
                }
            }
        ),
        encoding="utf-8",
    )
    queue = [
        {"id": "DOC-001", "description": "One", "path": "sandbox/1.md", "approved": True},
        {"id": "DOC-002", "description": "Two", "path": "sandbox/2.md", "approved": True},
    ]
    (ws / "tasks" / "queue.json").write_text(json.dumps(queue), encoding="utf-8")

    # DOC-001 is awaiting approval -> scheduler must select DOC-002 instead of repeating DOC-001
    store = WorkflowStateStore(state_file=ws / "logs" / "workflow-state.json", sync_legacy=False)
    s1 = store.create_session("DOC-001")
    store.mark_stage_completed(
        "DOC-001",
        "repo_inspection",
        idempotency_key=f"DOC-001:{s1.session_id}:repo_inspection:v1",
        final_status="awaiting_approval",
    )
    picked = run_scheduler._select_omega_task(ws)
    assert picked is not None and picked[0] == "DOC-002"

    # When DOC-002 also awaits approval -> _select_omega_task returns None instead of looping
    s2 = store.create_session("DOC-002")
    store.mark_stage_completed(
        "DOC-002",
        "repo_inspection",
        idempotency_key=f"DOC-002:{s2.session_id}:repo_inspection:v1",
        final_status="awaiting_approval",
    )
    assert run_scheduler._select_omega_task(ws) is None

    # Queue validation emits audit event only once per unchanged hash
    monkeypatch.setattr(run_queue, "ROOT", ws)
    monkeypatch.setattr(journal_mod, "JOURNAL", ws / "logs" / "rollback.json")
    monkeypatch.setattr(audit, "LOG_FILE", ws / "logs" / "events.jsonl")
    run_queue.run_tasks(offline=True)
    run_queue.run_tasks(offline=True)
    lines = (ws / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    q_events = [ln for ln in lines if "queue_validated_offline" in ln]
    assert len(q_events) == 1

    # Deterministic workload runs cleanly without modifying source files
    monkeypatch.setattr(control, "STOP_FILE", ws / "logs" / "STOP")
    findings = run_deterministic_workload(ws)
    assert len(findings) == 5
    assert any(f["id"] == "WK-MANIFEST" and f["status"] == "passed" for f in findings)

    # Historical sessions parser marks interrupted session without scheduler_stopped
    audit.record_event("SYSTEM", "scheduler_started", "orchestrator", "window=21600s mode=offline")
    sessions = summarize_historical_sessions(ws)
    assert len(sessions) == 1 and sessions[0]["interrupted"] is True


def test_csv_formula_protection_and_ui_control_bindings(tmp_path: Path) -> None:
    assert csv_safe_cell("=CMD()") == "'=CMD()"
    assert csv_safe_cell("+1+1") == "'+1+1"
    assert csv_safe_cell("-2+3") == "'-2+3"
    assert csv_safe_cell("@SUM(A1)") == "'@SUM(A1)"

    (tmp_path / "logs").mkdir()
    (tmp_path / "tasks").mkdir()
    (tmp_path / "tasks" / "queue.json").write_text("[]", encoding="utf-8")
    snap = build_command_center_snapshot(tmp_path, preview_demo=True)
    csv_text = render_morning_report_csv(snap["morning_report"])
    assert "session,demo-preview-session" in csv_text

    # Verify HTTP routes including CSV export & theme-init.js
    with (
        patch.object(audit, "LOG_FILE", tmp_path / "logs" / "events.jsonl"),
        patch.object(budget, "BUDGET_FILE", tmp_path / "logs" / "ai-budget.json"),
        patch.object(budget, "LEDGER_FILE", tmp_path / "logs" / "ai-budget-ledger.json"),
        patch.object(control, "STOP_FILE", tmp_path / "logs" / "STOP"),
    ):
        srv = create_dashboard_server(
            host="127.0.0.1", port=0, workspace=tmp_path, assets_dir=DASHBOARD_DIR, allow_preview=True
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            with urlopen(f"{base}/theme-init.js", timeout=5) as resp:
                assert resp.status == 200
            with urlopen(f"{base}/api/morning-report?format=csv&preview=demo", timeout=5) as resp:
                assert resp.status == 200
                assert "text/csv" in resp.headers.get("Content-Type", "")
            with urlopen(f"{base}/api/activity?preview=demo&task=DEMO&from=2020-01-01", timeout=5) as resp:
                assert resp.status == 200
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)

    # Verify every DOM element ID referenced via getElementById in app.js exists in index.html or is created by app.js
    html_src = (DASHBOARD_DIR / "index.html").read_text(encoding="utf-8")
    js_src = (DASHBOARD_DIR / "app.js").read_text(encoding="utf-8")
    referenced_ids = set(re.findall(r'getElementById\("([a-zA-Z0-9_-]+)"\)', js_src))
    for elem_id in referenced_ids:
        assert (
            f'id="{elem_id}"' in html_src or f'id: "{elem_id}"' in js_src
        ), f"Missing element id in index.html or app.js: {elem_id}"


def test_workload_and_sonar_measures_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agents import workload

    ws = tmp_path / "wk_edge"
    ws.mkdir()
    (ws / "logs").mkdir()
    (ws / "agents").mkdir()
    (ws / "agents" / "bad.py").write_text("KEY = 'sk-' + 'ignored'\n", encoding="utf-8")
    (ws / "agents" / "secret_hit.py").write_text(
        f'T = "{"sk-"}{"A" * 20}"\n', encoding="utf-8"
    )
    cp_dir = ws / "logs" / "omega-checkpoints"
    cp_dir.mkdir(parents=True)
    (cp_dir / "bad.checkpoint.json").write_text("{corrupt", encoding="utf-8")
    (ws / "coverage.xml").write_text(
        f"""<coverage line-rate="0.75" lines-covered="3" lines-valid="4">
  <sources><source>{ws}</source></sources>
  <packages><package name="agents"><classes>
    <class filename="agents/bad.py" line-rate="0.75">
      <lines><line number="1" hits="0"/></lines>
    </class>
  </classes></package></packages>
</coverage>""",
        encoding="utf-8",
    )

    monkeypatch.setattr(control, "STOP_FILE", ws / "logs" / "STOP")
    monkeypatch.setattr(audit, "LOG_FILE", ws / "logs" / "events.jsonl")
    findings = workload.run_deterministic_workload(ws)
    by_id = {f["id"]: f for f in findings}
    assert by_id["WK-MANIFEST"]["status"] == "warning"
    assert by_id["WK-SECRET-HYGIENE"]["status"] == "failed"
    assert by_id["WK-CHECKPOINT-INTEGRITY"]["status"] == "warning"
    assert by_id["WK-DOCS"]["status"] == "warning"
    assert by_id["WK-COVERAGE"]["status"] == "warning"

    # Exercise SonarAdapter.fetch_measures
    monkeypatch.delenv("SONAR_HOST_URL", raising=False)
    monkeypatch.delenv("SONAR_ORGANIZATION", raising=False)
    adapter = sonar.SonarAdapter()
    with patch.object(
        sonar,
        "_http_get_json",
        return_value={
            "component": {
                "measures": [
                    {"metric": "coverage", "value": "88.9"},
                    {"metric": "new_coverage", "period": {"value": "80.2"}},
                ]
            }
        },
    ):
        m = adapter.fetch_measures(token="tok")
        assert m["metrics"]["coverage"] == "88.9"
        assert m["new_metrics"]["new_coverage"] == "80.2"


def test_change_validator_and_tx_journal_error_guards(tmp_path: Path) -> None:
    from agents.change_validator import snapshot_approved_files, validate_isolated_changes
    from agents.contracts import ApprovedScope
    from agents.tx_journal import TransactionCorruptionError, TransactionJournal

    ws = tmp_path / "cv_ws"
    iso = tmp_path / "cv_iso"
    ws.mkdir()
    iso.mkdir()
    (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
    (iso / "a.py").write_text("x = 2\n", encoding="utf-8")

    (ws / ".env").write_text("X=1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        snapshot_approved_files(tmp_path / "missing", ("a.py",))
    with pytest.raises(ValueError):
        snapshot_approved_files(ws, ())
    with pytest.raises(PermissionError):
        snapshot_approved_files(ws, (".env",))
    with pytest.raises(FileNotFoundError):
        snapshot_approved_files(ws, ("nonexistent.py",))

    snap = snapshot_approved_files(ws, ("a.py",))
    scope = ApprovedScope(workspace=str(ws), allowed_files=("a.py",), allowed_operations=("read",))

    # Original mutated out-of-band
    (ws / "a.py").write_text("x = 999\n", encoding="utf-8")
    res_mut = validate_isolated_changes(ws, iso, scope, snap)
    assert not res_mut["valid"]

    # Unexpected file created in iso
    (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
    (iso / "extra.py").write_text("y = 1\n", encoding="utf-8")
    res_extra = validate_isolated_changes(ws, iso, scope, snap)
    assert not res_extra["valid"]

    # TransactionJournal load guards
    tj = TransactionJournal(ws)
    (ws / "logs").mkdir(exist_ok=True)
    with pytest.raises(FileNotFoundError):
        tj.load()
    tj.journal_file.write_text("[]", encoding="utf-8")
    with pytest.raises(TransactionCorruptionError):
        tj.load()
    tj.journal_file.write_text(json.dumps({"schema_version": 1}), encoding="utf-8")
    with pytest.raises(TransactionCorruptionError):
        tj.load()
    tj.journal_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "task_id": "T1",
                "session_id": "S1",
                "phase": "bad_phase",
                "entries": [{"path": "a.py"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(TransactionCorruptionError):
        tj.load()
    tj.journal_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "task_id": "T1",
                "session_id": "S1",
                "phase": "prepared",
                "entries": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(TransactionCorruptionError):
        tj.load()


def test_scheduler_edge_paths_and_telemetry_session_closure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import run_scheduler

    ws = tmp_path / "sched_edges"
    (ws / "logs").mkdir(parents=True)
    (ws / "tasks").mkdir(parents=True)
    (ws / "tasks" / "queue.json").write_text("{corrupt", encoding="utf-8")
    # Corrupt queue falls back cleanly to OMEGA-SESSION
    picked = run_scheduler._select_omega_task(ws)
    assert picked[0] == "OMEGA-SESSION"

    # Intervals for >600s and explicit interval_seconds
    assert run_scheduler._resolve_intervals(21600, None) == (60, 900)
    assert run_scheduler._resolve_intervals(180, 5) == (5, 60)

    # Historical sessions: stopped cleanly vs interrupted
    monkeypatch.setattr(audit, "LOG_FILE", ws / "logs" / "events.jsonl")
    audit.record_event("SYSTEM", "scheduler_started", "orchestrator", "window=180s mode=offline")
    audit.record_event("SYSTEM", "scheduler_stopped", "orchestrator", "Elapsed seconds: 180")
    audit.record_event("SYSTEM", "scheduler_started", "orchestrator", "window=21600s mode=offline")
    audit.record_event("SYSTEM", "scheduler_started", "orchestrator", "window=180s mode=offline")
    sess = summarize_historical_sessions(ws)
    assert len(sess) == 3
    assert sess[0]["interrupted"] is False
    assert sess[1]["interrupted"] is True
    assert sess[2]["interrupted"] is True


def test_dashboard_contracts_health_fallback_and_budget_readonly(tmp_path: Path) -> None:
    ws = tmp_path / "dc_fallback"
    (ws / "logs").mkdir(parents=True)
    (ws / "tasks").mkdir(parents=True)
    (ws / "tasks" / "queue.json").write_text("[]", encoding="utf-8")

    # Compact engineering_health_checked fallback when telemetry.json is absent
    (ws / "logs" / "events.jsonl").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-20T05:00:00+00:00",
                "task_id": "MONITOR",
                "event": "engineering_health_checked",
                "agent": "tester",
                "details": json.dumps(
                    {
                        "checks": "passed",
                        "tests": {"status": "passed", "passed": 10, "failed": 0, "skipped": 0, "total": 10},
                        "ruff": {"status": "passed", "findings": 0},
                        "filesystem_ok": True,
                    }
                ),
            }
        )
        + "\n",
        encoding="utf-8",
    )
    # Valid ai-budget.json + valid ledger
    (ws / "logs" / "ai-budget.json").write_text(json.dumps({"omega": 12, "tirion": 8}), encoding="utf-8")
    snap = build_command_center_snapshot(ws)
    assert snap["security_and_quality"]["tests"]["status"] == "passed"
    assert snap["security_and_quality"]["lint"]["status"] == "passed"
    assert snap["security_and_quality"]["filesystem_checks"]["status"] == "passed"

    # CSV of actual workspace morning report includes expected rows
    csv_out = render_morning_report_csv(snap["morning_report"])
    assert "tests,pytest,passed" in csv_out
