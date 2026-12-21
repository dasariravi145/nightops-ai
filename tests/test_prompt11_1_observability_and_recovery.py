"""Focused tests for Prompt 11.1 real-time observability and native Omega recovery."""

from __future__ import annotations

import json
import os
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import pytest

from agents import audit, omega_recovery_demo
from agents.contracts import ApprovedScope
from agents.dashboard_contracts import build_command_center_snapshot
from agents.recovery_telemetry import (
    is_verified_native_omega_recovery,
    load_recovery_telemetry,
    record_recovery_telemetry,
)
from agents.workflow_state import WorkflowStateStore, compute_integrity_sha256
from integrations import tirion_worker
from omega_runtime import python_worker_bridge
from run_dashboard import create_dashboard_server


def test_python_worker_bridge_emits_intermediate_events_and_offline_tirion_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    (ws / "logs").mkdir(parents=True)
    monkeypatch.setattr(python_worker_bridge, "ROOT", ws)
    monkeypatch.setattr(audit, "LOG_FILE", ws / "logs" / "events.jsonl")

    store = WorkflowStateStore(state_file=ws / "logs" / "workflow-state.json", sync_legacy=False)
    store.create_session("ENG-LIVE-1")

    monkeypatch.setitem(
        python_worker_bridge.HANDLERS,
        "tirion",
        lambda payload: {
            "ok": True,
            "mode": "dry_run",
            "status": "skipped_live_tirion",
            "allowed_files": ["agents/x.py"],
        },
    )
    out = python_worker_bridge._execute_instrumented_stage(
        "tirion",
        {
            "taskId": "ENG-LIVE-1",
            "sessionId": "omega-ENG-LIVE-1",
            "workflowRunId": "wf_run_live_1",
            "repoId": "nightops-ai",
            "executionMode": "offline_deterministic",
            "checkpointSequence": 3,
            "dry_run": True,
        },
    )
    assert out["status"] == "skipped_live_tirion"
    assert out["reason"] == "Live Tirion invocation skipped — offline execution mode."

    events = [
        json.loads(line)
        for line in (ws / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [ev["event"] for ev in events] == ["omega_stage_started", "omega_stage_completed"]
    assert events[0]["agent"] == "developer"
    assert events[0]["stage"] == "tirion_worker"
    assert events[0]["worker_pid"] == os.getpid()
    assert events[0]["workflow_run_id"] == "wf_run_live_1"
    assert events[1]["tirion_outcome"]["invoked_live"] is False
    assert (
        events[1]["tirion_outcome"]["message"]
        == "Live Tirion invocation skipped — offline execution mode."
    )

    sess = store.get_session("ENG-LIVE-1")
    assert sess is not None
    # mark_stage_started preserves running state without prematurely completing the stage
    assert "tirion_worker" not in sess.completed_stages
    assert sess.stage_outcomes["tirion_worker"]["status"] == "running"


def test_generic_workflow_resumed_does_not_qualify_and_recovery_survives_200_events(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    (ws / "logs" / "omega-checkpoints").mkdir(parents=True)

    # Create a generic checkpoint and >210 events containing workflow_resumed ONLY
    cp_file = ws / "logs" / "omega-checkpoints" / "T1.checkpoint.json"
    cp_doc = {
        "schemaVersion": 1,
        "workflowRunId": "wf_generic",
        "checkpointSequence": 2,
        "checkpoint": {"state": {}, "completedNodeIds": ["input"], "nextNodeIds": ["test"]},
    }
    cp_doc["integritySha256"] = compute_integrity_sha256(cp_doc)
    cp_file.write_text(json.dumps(cp_doc), encoding="utf-8")

    with (ws / "logs" / "events.jsonl").open("w", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {
                    "timestamp": "2026-12-20T09:00:00+00:00",
                    "task_id": "T1",
                    "event": "workflow_resumed",
                    "agent": "orchestrator",
                }
            )
            + "\n"
        )
        for i in range(215):
            fh.write(
                json.dumps(
                    {
                        "timestamp": "2026-12-20T10:00:00+00:00",
                        "task_id": "SYSTEM",
                        "event": f"filler_{i}",
                        "agent": "orchestrator",
                    }
                )
                + "\n"
            )

    snap_unverified = build_command_center_snapshot(ws)
    assert (
        snap_unverified["recovery_center"]["verification_tiers"]["live_omega_native_recovery"]
        == "pending_ubuntu_integration"
    )

    # Now publish complete verified native Omega recovery telemetry independently of events.jsonl cap
    record_recovery_telemetry(
        ws,
        {
            "recovery_id": "rec-OMEGA-PTP-001",
            "task_id": "OMEGA-PTP-001",
            "workflow_id": "nightops-engineering-workflow",
            "workflow_run_id": "wf_native_1",
            "recovery_mode": "native_omega_offline_recovery",
            "lifecycle_state": "verified",
            "original_pid": 11111,
            "restarted_pid": 22222,
            "worker_startup_at": "2026-12-21T18:00:00+00:00",
            "checkpoint_saved_at": "2026-12-21T18:00:02+00:00",
            "interrupted_at": "2026-12-21T18:00:03+00:00",
            "termination_confirmed": True,
            "termination_confirmed_at": "2026-12-21T18:00:03+00:00",
            "restarted_at": "2026-12-21T18:00:04+00:00",
            "resumed_at": "2026-12-21T18:00:04+00:00",
            "recovery_completed_at": "2026-12-21T18:00:06+00:00",
            "recovery_duration_seconds": 3.0,
            "pre_checkpoint_sequence": 5,
            "post_checkpoint_sequence": 10,
            "stage_execution_counts": {"inspect": 1, "tirion": 1, "test": 2, "review": 1},
            "no_duplicate_stage_execution": True,
            "verified": True,
            "mocked": False,
        },
    )
    snap_verified = build_command_center_snapshot(ws)
    rc = snap_verified["recovery_center"]
    assert rc["verification_tiers"]["live_omega_native_recovery"] == "verified_offline_omega_sdk"
    assert rc["current_recovery_demonstration"]["original_pid"] == 11111
    assert rc["current_recovery_demonstration"]["restarted_pid"] == 22222
    assert rc["lifecycle_steps"][-1] == {"key": "verified", "label": "Verified", "status": "completed"}


def test_recovery_telemetry_fails_closed_on_tampering_or_malformed_records(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "logs").mkdir(parents=True)

    # Same PID must not qualify as verified recovery
    assert not is_verified_native_omega_recovery(
        {
            "recovery_mode": "native_omega_offline_recovery",
            "lifecycle_state": "verified",
            "original_pid": 500,
            "restarted_pid": 500,
            "termination_confirmed": True,
            "pre_checkpoint_sequence": 5,
            "post_checkpoint_sequence": 10,
            "no_duplicate_stage_execution": True,
            "interrupted_at": "2026-12-21T18:00:03+00:00",
            "resumed_at": "2026-12-21T18:00:04+00:00",
            "verified": True,
            "mocked": False,
        }
    )

    with pytest.raises(ValueError):
        record_recovery_telemetry(ws, {"task_id": "X", "lifecycle_state": "bad_state"})

    record_recovery_telemetry(
        ws,
        {
            "recovery_id": "rec-1",
            "task_id": "OMEGA-PTP-001",
            "recovery_mode": "native_omega_offline_recovery",
            "lifecycle_state": "interrupted",
            "original_pid": 1234,
        },
    )
    tel_file = ws / "logs" / "recovery-telemetry.json"
    tampered = json.loads(tel_file.read_text(encoding="utf-8"))
    tampered["latest"]["original_pid"] = 9999
    tel_file.write_text(json.dumps(tampered), encoding="utf-8")

    loaded = load_recovery_telemetry(ws)
    assert loaded["corrupt"] is True
    assert loaded["error"] == "RecoveryTelemetryChecksumMismatch"
    assert loaded["latest"] is None


def test_omega_recovery_demo_ownership_validation_rejects_arbitrary_pid(
    tmp_path: Path,
) -> None:
    demo_ws = tmp_path / "demo-ws"
    (demo_ws / "logs").mkdir(parents=True)
    owned = {
        "schema_version": 1,
        "recovery_id": "rec-1",
        "task_id": "OMEGA-PTP-001",
        "demo_dir": str(demo_ws.resolve()),
        "original_pid": 1,  # init/PID 1 is never owned by nightops_workflow.mjs
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "termination_confirmed": False,
    }
    owned["integrity_sha256"] = compute_integrity_sha256(owned)
    (demo_ws / "logs" / "owned-worker.json").write_text(json.dumps(owned), encoding="utf-8")

    with pytest.raises((PermissionError, ProcessLookupError, NotImplementedError)):
        omega_recovery_demo.interrupt_native_omega_recovery_phase(demo_ws)

    # Zero/negative PID must be rejected before OS process inspection
    bad_pid = dict(owned, original_pid=0)
    bad_pid["integrity_sha256"] = compute_integrity_sha256(bad_pid)
    (demo_ws / "logs" / "owned-worker.json").write_text(json.dumps(bad_pid), encoding="utf-8")
    with pytest.raises(PermissionError):
        omega_recovery_demo.interrupt_native_omega_recovery_phase(demo_ws)

    # Also verify CLI parser rejects repo root as demo_dir
    with pytest.raises(PermissionError):
        omega_recovery_demo.main(["run", "--demo-dir", str(omega_recovery_demo.REPO_ROOT)])


def test_isolated_tirion_worker_emits_structured_telemetry_without_live_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "repo"
    (ws / "logs").mkdir(parents=True)
    (ws / "agents").mkdir()
    target = ws / "agents" / "mod.py"
    target.write_text("x = 1\n", encoding="utf-8")
    fake_exe = tmp_path / ("tirion.exe" if os.name == "nt" else "tirion")
    fake_exe.write_text("stub", encoding="utf-8")

    monkeypatch.setattr(tirion_worker, "resolve_tirion_executable", lambda: fake_exe)
    monkeypatch.setattr(tirion_worker, "reserve_unified", lambda *a, **kw: None)
    monkeypatch.setattr(tirion_worker, "record_usage_outcome", lambda *a, **kw: None)
    monkeypatch.setenv("NIGHTSHIFT_ALLOW_WSL_WINDOWS_TIRION", "1")

    def fake_run(cmd, cwd=None, env=None, timeout=None, check=True):
        # Mutate the staged copy in iso_root cleanly
        (Path(cwd) / "agents" / "mod.py").write_text("x = 2\n", encoding="utf-8")

        class _Done:
            returncode = 0
            stdout = "updated"
            stderr = ""

        return _Done()

    monkeypatch.setattr(tirion_worker, "run_process", fake_run)
    monkeypatch.setattr(
        tirion_worker,
        "validate_isolated_changes",
        lambda *a, **kw: {
            "valid": True,
            "changed_files": ["agents/mod.py"],
            "proposed_contents": {"agents/mod.py": "x = 2\n"},
            "baseline_hashes": {"agents/mod.py": "a"},
            "proposed_hashes": {"agents/mod.py": "b"},
            "diff_summary": {"files_changed": 1},
        },
    )

    worker = tirion_worker.IsolatedTirionWorker()
    req = tirion_worker.TirionTaskRequest(
        task_id="ENG-T1",
        session_id="sess-t1",
        scope=ApprovedScope(
            workspace=str(ws),
            allowed_files=("agents/mod.py",),
            allowed_operations=("read", "propose_patch"),
            requires_human_approval=True,
            approved_by_human=False,
        ),
        instructions="Clean up sample assignment cleanly.",
    )
    res = worker.run_task(req)
    assert res["status"] == "implemented"

    evs = [
        json.loads(line)
        for line in (ws / "logs" / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [e["event"] for e in evs] == [
        "tirion_task_received",
        "tirion_worker_started",
        "tirion_worker_completed",
    ]
    assert evs[-1]["tirion_outcome"]["diff_available"] is True
    assert evs[-1]["tirion_outcome"]["approval_required"] is True
    assert evs[-1]["changed_files"] == ["agents/mod.py"]


def test_dashboard_http_serves_live_recovery_and_preserves_read_only(tmp_path: Path) -> None:
    ws = tmp_path / "dash-ws"
    (ws / "logs").mkdir(parents=True)
    record_recovery_telemetry(
        ws,
        {
            "recovery_id": "rec-http-1",
            "task_id": "OMEGA-PTP-001",
            "workflow_id": "nightops-engineering-workflow",
            "workflow_run_id": "wf_http_1",
            "recovery_mode": "native_omega_offline_recovery",
            "lifecycle_state": "interrupted",
            "original_pid": 43210,
            "interrupted_stage": "test",
            "pre_checkpoint_sequence": 4,
            "termination_confirmed": True,
            "interrupted_at": "2026-12-21T18:10:00+00:00",
        },
    )
    server = create_dashboard_server(port=0, workspace=ws)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/snapshot", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        assert resp.status == 200
        payload = json.loads(resp.read().decode("utf-8"))
        assert (
            payload["recovery_center"]["current_recovery_demonstration"]["lifecycle_state"]
            == "interrupted"
        )
        assert (
            payload["recovery_center"]["current_recovery_demonstration"]["original_pid"] == 43210
        )

        # POST mutation must stay rejected (405 Method Not Allowed)
        conn.request("POST", "/api/snapshot", body="{}", headers={"Host": f"127.0.0.1:{port}"})
        post_resp = conn.getresponse()
        post_resp.read()
        assert post_resp.status == 405
    finally:
        server.shutdown()
        server.server_close()


def test_live_omega_state_reflected_in_agents_and_offline_tirion_status(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "logs" / "omega-checkpoints").mkdir(parents=True)
    live_file = ws / "logs" / "omega-checkpoints" / "ENG-TEST.live.json"
    live_file.write_text(
        json.dumps(
            {
                "taskId": "ENG-TEST",
                "sessionId": "sess-1",
                "workflowRunId": "wf_live_9",
                "workerPid": os.getpid(),  # alive current test PID
                "executionMode": "offline_deterministic",
                "status": "running",
                "currentNodeId": "tirion_worker",
                "currentStage": "tirion_worker",
                "currentAgent": "developer",
                "checkpointSequence": 4,
                "updatedAt": "2026-12-21T18:05:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    snap = build_command_center_snapshot(ws)
    assert snap["overall_state"] == "running"
    assert snap["session"]["worker_running"] is True
    assert snap["session"]["current_agent"] == "developer"
    dev = next(a for a in snap["agents"] if a["id"] == "developer")
    assert dev["status"] == "running"
    assert dev["worker_pid"] == os.getpid()
    assert dev["tirion_telemetry"]["invoked_live"] is False
    assert (
        dev["tirion_telemetry"]["message"]
        == "Live Tirion invocation skipped — offline execution mode."
    )


def test_dashboard_frontend_contains_ist_dual_time_and_adaptive_activity_sync() -> None:
    app_js = (Path(__file__).resolve().parent.parent / "dashboard" / "app.js").read_text(
        encoding="utf-8"
    )
    assert "19800000" in app_js
    assert "IST" in app_js
    assert "formatUtcTimestamp" in app_js
    assert "desiredPollIntervalMs" in app_js
    assert "hasActiveActivityFilter" in app_js
    assert "innerHTML" not in app_js


def test_process_node_validation_allows_safe_session_and_repo_ids() -> None:
    from agents.platform_compat import resolve_node_executable
    from integrations import process as proc_mod

    node_exe = resolve_node_executable()
    cmd = proc_mod._validate_command(
        [
            node_exe,
            str(proc_mod._OMEGA_ENTRYPOINT),
            "--mode",
            "dry-run",
            "--task-id",
            "ENG-123",
            "--session-id",
            "sess-20261221-abc123",
            "--repo-id",
            "nightops-ai",
        ]
    )
    assert "--session-id" in cmd
    assert "--repo-id" in cmd

    with pytest.raises(PermissionError):
        proc_mod._validate_command(
            [
                node_exe,
                str(proc_mod._OMEGA_ENTRYPOINT),
                "--mode",
                "dry-run",
                "--task-id",
                "ENG-123",
                "--session-id",
                "-bad-flag",
            ]
        )


def test_compute_integrity_sha256_preserves_utf8_parity() -> None:
    payload = {"message": "Live Tirion invocation skipped — offline execution mode."}
    expected = compute_integrity_sha256(payload)
    # Must hash UTF-8 directly rather than \\u2014 ASCII escape so Node & Python match
    import hashlib

    raw_utf8 = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert expected == hashlib.sha256(raw_utf8.encode("utf-8")).hexdigest()
