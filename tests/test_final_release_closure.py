"""Regression tests for final release security hardening, recovery lifecycle, and Cloud provenance."""

from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agents import (
    cross_platform_handoff,
    dashboard_contracts,
    devops_demo,
    omega_recovery_demo,
    recovery_telemetry,
    telemetry,
)
from agents.workflow_state import compute_integrity_sha256
from integrations import sonar
from run_dashboard import create_dashboard_server


def test_cross_platform_handoff_rejects_traversal_sibling_prefix_drive_and_unc(
    tmp_path: Path,
) -> None:
    ws = devops_demo.create_container_devops_fixture(tmp_path / "ws", init_git=False)
    logs_dir = ws / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    sibling_dir = tmp_path / "ws-evil"
    sibling_dir.mkdir(parents=True, exist_ok=True)
    sibling_req = sibling_dir / "tirion-handoff-request.json"
    sibling_req.write_text("{}", encoding="utf-8")
    outside_key = tmp_path / "outside.key"
    outside_key.write_text("secret", encoding="utf-8")

    # Parent traversal, sibling prefix bypass, unauthorized absolute, drive-relative, UNC
    for bad in (
        "../outside.json",
        "../../escape.json",
        str(sibling_req),
        str(outside_key),
        "C:evil.json",
        r"\\server\share\req.json",
        "//server/share/req.json",
        "sub/nested.json",
        "req.txt",
        "bad\x00.json",
    ):
        with pytest.raises((PermissionError, ValueError)):
            cross_platform_handoff._resolve_cli_filename(
                bad,
                trusted_dir=logs_dir,
                allowed_suffixes=frozenset({".json"}),
            )

    # CLI rejects external auth_key_file and external request/result paths before execution
    with pytest.raises(PermissionError):
        cross_platform_handoff.main(
            [
                "execute",
                "--request",
                "tirion-handoff-request.json",
                "--workspace",
                str(ws),
                "--result",
                "tirion-handoff-result.json",
                "--auth-key-file",
                str(outside_key),
                "--require-hmac",
            ]
        )


def test_cross_platform_handoff_rejects_symlinks_reparse_oversized_and_malformed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = devops_demo.create_container_devops_fixture(tmp_path / "ws-sym", init_git=False)
    logs_dir = ws / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    real_target = tmp_path / "real.json"
    real_target.write_text("{}", encoding="utf-8")

    # Symlinked envelope file
    sym_req = logs_dir / "sym-req.json"
    try:
        sym_req.symlink_to(real_target)
    except OSError:
        pass
    else:
        with pytest.raises(PermissionError, match="Symlink"):
            cross_platform_handoff._read_verified_envelope(
                sym_req,
                expected_kind="tirion_handoff_request",
                trusted_dir=logs_dir,
            )

    # Symlinked parent directory (logs/)
    ws2 = devops_demo.create_container_devops_fixture(tmp_path / "ws-sym-dir", init_git=False)
    external_logs = tmp_path / "ext-logs"
    external_logs.mkdir()
    try:
        (ws2 / "logs").symlink_to(external_logs, target_is_directory=True)
    except OSError:
        pass
    else:
        with pytest.raises(PermissionError, match="Symlink"):
            cross_platform_handoff._trusted_handoff_dir(ws2, create=False)

    # Simulated Windows junction/reparse point via _is_link_or_reparse
    reparse_file = logs_dir / "reparse.json"
    reparse_file.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        cross_platform_handoff,
        "_is_link_or_reparse",
        lambda p: Path(p).name == "reparse.json",
    )
    with pytest.raises(PermissionError, match="Symlinked|junction|reparse"):
        cross_platform_handoff._resolve_trusted_file(
            reparse_file,
            allowed_suffixes=frozenset({".json"}),
            trusted_dir=logs_dir,
        )
    monkeypatch.undo()

    # Oversized envelope and malformed JSON rejected
    oversized = logs_dir / "oversized.json"
    oversized.write_bytes(b"{" + b" " * (cross_platform_handoff.MAX_ENVELOPE_BYTES + 16) + b"}")
    with pytest.raises(ValueError, match="maximum permitted size"):
        cross_platform_handoff._read_verified_envelope(
            oversized,
            expected_kind="tirion_handoff_request",
            trusted_dir=logs_dir,
        )

    malformed = logs_dir / "malformed.json"
    malformed.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed"):
        cross_platform_handoff._read_verified_envelope(
            malformed,
            expected_kind="tirion_handoff_request",
            trusted_dir=logs_dir,
        )

    # Oversized HMAC key file rejected
    big_key = logs_dir / "big.key"
    big_key.write_bytes(b"k" * (cross_platform_handoff.MAX_HMAC_KEY_BYTES + 10))
    with pytest.raises(ValueError, match="maximum permitted size"):
        cross_platform_handoff._resolve_hmac_secret(auth_key_file=big_key, trusted_dir=logs_dir)

    # Unsafe overwrite=False refuses replacing existing handoff result
    existing = logs_dir / "existing-res.json"
    existing.write_text('{"ok": true}', encoding="utf-8")
    with pytest.raises(PermissionError, match="replay/overwrite"):
        cross_platform_handoff._atomic_write_json(
            existing,
            {"ok": False},
            trusted_dir=logs_dir,
            overwrite=False,
        )


def test_cross_platform_handoff_rejects_stale_baseline_and_bad_hmac(tmp_path: Path) -> None:
    ws = devops_demo.create_container_devops_fixture(tmp_path / "ws-drift", init_git=False)
    logs_dir = ws / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    req_path = logs_dir / "req.json"
    res_path = logs_dir / "res.json"
    key = b"unit-hmac-secret-12345"

    cross_platform_handoff.prepare_cross_platform_tirion_handoff(
        workspace=ws,
        repo_id="ws-drift",
        task_id="ENG-DRIFT-1",
        finding_id="FND-1",
        workflow_run_id="wf-1",
        session_id="sess-1",
        allowed_files=("Dockerfile",),
        instructions="Harden USER directive.",
        issue_context_fenced="USER root",
        request_path=req_path,
        reserve_budget=False,
        hmac_key=key,
        require_hmac=True,
        trusted_dir=logs_dir,
    )
    # Wrong HMAC key rejected
    with pytest.raises(PermissionError, match="HMAC"):
        cross_platform_handoff._read_verified_envelope(
            req_path,
            expected_kind="tirion_handoff_request",
            secret=b"wrong-key",
            require_hmac=True,
            trusted_dir=logs_dir,
        )

    # Baseline drift detected before worker invocation
    (ws / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    iso_home = tmp_path / "iso-home"
    (iso_home / "config").mkdir(parents=True)
    (iso_home / "auth").mkdir(parents=True)
    (iso_home / "config" / "user-settings.toml").write_text("schema_version = 1\n", encoding="utf-8")
    (iso_home / "auth" / "provider-credentials.json").write_text("{}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Baseline file hash drift"):
        cross_platform_handoff.execute_windows_tirion_handoff(
            request_path=req_path,
            workspace=ws,
            result_path=res_path,
            require_windows=False,
            hmac_key=key,
            require_hmac=True,
            tirion_home=iso_home,
            trusted_dir=logs_dir,
        )


def test_recovery_telemetry_and_omega_demo_reject_untrusted_publish_paths(tmp_path: Path) -> None:
    pub_ws = tmp_path / "trusted-pub"
    pub_ws.mkdir()
    other_ws = tmp_path / "other-pub"
    other_ws.mkdir()

    # Never fall back to file-content publish_workspace when caller passes None
    assert (
        omega_recovery_demo._resolve_trusted_publish_workspace(
            None,
            owned_record={"publish_workspace": str(other_ws)},
        )
        is None
    )
    # Mismatch between trusted caller publish_workspace and owned-worker.json fails closed
    with pytest.raises(PermissionError, match="mismatch"):
        omega_recovery_demo._resolve_trusted_publish_workspace(
            pub_ws,
            owned_record={"publish_workspace": str(other_ws)},
        )
    # Valid match succeeds
    assert omega_recovery_demo._resolve_trusted_publish_workspace(
        pub_ws,
        owned_record={"publish_workspace": str(pub_ws.resolve())},
    ) == Path(os.path.realpath(pub_ws))

    # Symlinked logs directory fails closed in load_recovery_telemetry
    sym_ws = tmp_path / "sym-ws"
    sym_ws.mkdir()
    ext_logs = tmp_path / "ext-rec-logs"
    ext_logs.mkdir()
    try:
        (sym_ws / "logs").symlink_to(ext_logs, target_is_directory=True)
    except OSError:
        pass
    else:
        loaded = recovery_telemetry.load_recovery_telemetry(sym_ws)
        assert loaded["corrupt"] is True
        assert loaded["error"] == "SymlinkedRecoveryTelemetry"


def test_dashboard_json_escapes_html_delimiters_losslessly(tmp_path: Path) -> None:
    ws = tmp_path / "dash-xss"
    (ws / "logs" / "omega-checkpoints").mkdir(parents=True)
    evil_payload = {
        "schemaVersion": 1,
        "taskId": "<script>alert(1)</script>",
        "workflowRunId": "wf-xss&1",
        "checkpointSequence": 1,
        "checkpoint": {
            "state": {"msg": "<b>bad</b>\u2028line"},
            "completedNodeIds": ["input"],
            "nextNodeIds": ["done"],
        },
    }
    evil_payload["integritySha256"] = compute_integrity_sha256(evil_payload)
    (ws / "logs" / "omega-checkpoints" / "xss.checkpoint.json").write_text(
        json.dumps(evil_payload), encoding="utf-8"
    )

    server = create_dashboard_server(workspace=ws, port=0)
    port = server.server_address[1]
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/snapshot", timeout=5) as resp:
            raw_text = resp.read().decode("utf-8")
            assert resp.headers["X-Content-Type-Options"] == "nosniff"
            assert resp.headers["Content-Type"].startswith("application/json")
            assert "<script>" not in raw_text
            parsed = json.loads(raw_text)
            assert parsed["recovery_center"]["latest_checkpoint"]["task_id"] == "<script>alert(1)</script>"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_recovery_lifecycle_separates_active_demo_and_historical_verified() -> None:
    historical_verified = {
        "recovery_id": "rec-hist-1",
        "task_id": "OMEGA-HIST-1",
        "recovery_mode": "native_omega_offline_recovery",
        "lifecycle_state": "verified",
        "mocked": False,
        "verified": True,
        "original_pid": 1001,
        "restarted_pid": 1002,
        "termination_confirmed": True,
        "pre_checkpoint_sequence": 5,
        "post_checkpoint_sequence": 10,
        "no_duplicate_stage_execution": True,
        "interrupted_at": "2026-12-21T19:20:25Z",
        "resumed_at": "2026-12-21T19:20:26Z",
        "recovery_completed_at": "2026-12-21T19:20:31Z",
    }
    active_interrupted = {
        "recovery_id": "rec-live-2",
        "task_id": "OMEGA-LIVE-2",
        "recovery_mode": "native_omega_offline_recovery",
        "lifecycle_state": "interrupted",
        "mocked": False,
        "verified": False,
        "original_pid": 2001,
        "termination_confirmed": True,
        "pre_checkpoint_sequence": 5,
        "worker_startup_at": "2026-12-22T06:00:00Z",
        "checkpoint_saved_at": "2026-12-22T06:00:02Z",
        "interrupted_at": "2026-12-22T06:00:03Z",
    }
    rc = dashboard_contracts._build_recovery_center_view(
        {},
        {"latest": None, "history": []},
        {"tx_journal_present": False},
        [],
        recovery_telemetry={"runs": [historical_verified, active_interrupted], "latest": active_interrupted},
    )
    assert rc["is_active_demo"] is True
    assert rc["active_recovery_demonstration"]["recovery_id"] == "rec-live-2"
    assert rc["historical_verified_recovery"]["recovery_id"] == "rec-hist-1"
    assert rc["historical_scheduler_resume_count"] == 0
    statuses = {step["key"]: step["status"] for step in rc["lifecycle_steps"]}
    assert statuses["ready"] == "completed"
    assert statuses["running"] == "completed"
    assert statuses["checkpoint_saved"] == "completed"
    assert statuses["interrupted"] == "current"
    assert statuses["restarting"] == "pending"
    assert statuses["resuming"] == "pending"
    assert statuses["verified"] == "pending"
    # Verify failed state stops at failed stage
    failed_steps = dashboard_contracts._build_recovery_lifecycle_steps(
        {"lifecycle_state": "failed", "interrupted_at": "2026-12-22T06:00:03Z"}
    )
    fmap = {s["key"]: s["status"] for s in failed_steps}
    assert fmap["interrupted"] == "failed"
    assert fmap["verified"] == "pending"


def test_public_cloud_snapshot_and_revision_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert sonar.format_sonar_rating("1.0") == "A"
    assert sonar.format_sonar_rating("3.0") == "C"
    assert sonar.format_sonar_rating("5") == "E"
    assert sonar.format_sonar_rating("bad") is None
    assert sonar._extract_new_period_value({"periods": [{"index": 1, "value": "80.5"}]}) == "80.5"
    assert sonar._extract_new_period_value({"period": {"value": "81.2"}}) == "81.2"

    # Untrusted / non-HTTPS host rejected
    with pytest.raises(sonar.SonarAuthError):
        sonar.fetch_public_cloud_snapshot(host_url="http://sonarqube.us")
    with pytest.raises(sonar.SonarAuthError):
        sonar.fetch_public_cloud_snapshot(host_url="https://evil.example.com")

    def _fake_get(url: str, *, params: dict, timeout: int, headers: dict):
        assert "Authorization" not in headers
        resp = MagicMock()
        resp.status_code = 200
        if "qualitygates/project_status" in url:
            resp.json.return_value = {
                "projectStatus": {
                    "status": "ERROR",
                    "conditions": [
                        {
                            "metricKey": "new_security_rating",
                            "status": "ERROR",
                            "comparator": "GT",
                            "errorThreshold": "1",
                            "actualValue": "3",
                        }
                    ],
                }
            }
        elif "measures/component" in url:
            resp.json.return_value = {
                "component": {
                    "measures": [
                        {"metric": "security_rating", "value": "5.0"},
                        {"metric": "new_security_rating", "periods": [{"index": 1, "value": "3.0"}]},
                        {"metric": "new_coverage", "periods": [{"index": 1, "value": "80.51"}]},
                        {"metric": "new_duplicated_lines_density", "periods": [{"index": 1, "value": "0.74"}]},
                    ]
                }
            }
        elif "project_analyses/search" in url:
            resp.json.return_value = {
                "analyses": [{"date": "2026-12-21T21:36:23+0000", "revision": "1b40746868f7260ec3f1"}]
            }
        else:
            resp.json.return_value = {"total": 0, "issues": []}
        return resp

    monkeypatch.setattr(sonar.requests, "get", _fake_get)
    cloud = sonar.fetch_public_cloud_snapshot()
    assert cloud["status"] == "blocked"
    assert cloud["connection_status"] == "connected"
    assert cloud["security_rating"] == "E"
    assert cloud["new_security_rating"] == "C"
    assert cloud["analyzed_commit"] == "1b40746868f7260ec3f1"
    assert cloud["new_measures"]["new_coverage"] == "80.51"

    # Revision provenance compares live Git HEAD against stale registry/test/sonar commits
    ws = tmp_path / "prov-ws"
    (ws / "logs").mkdir(parents=True)
    (ws / "logs" / "repositories.json").write_text(
        json.dumps(
            {
                "active_repo_id": "nightops-ai",
                "repositories": {
                    "nightops-ai": {
                        "repo_id": "nightops-ai",
                        "adapter": "python",
                        "git": {"branch": "main", "commit": "6e21157fc25e", "is_git": True, "dirty": False},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(telemetry, "_resolve_git_revision", lambda _ws: "6e21157fc25e")
    telemetry.record_telemetry_observation(
        ws,
        session_id="old-sess",
        mode="offline",
        tests_summary={"available": True, "passed": 242, "failed": 0, "skipped": 0, "total": 242},
        coverage_summary={"available": True, "line_coverage": 88.23, "files": []},
        sonar_probe={"sonar_local": {"available": True, "status": "passed", "new_measures": {"new_coverage": "81.2"}}, "sonar_cloud": cloud},
        local_sonar_commit="6e21157fc25e",
    )
    monkeypatch.setattr(dashboard_contracts, "_resolve_git_revision", lambda _ws: "1b40746868f7")
    snap = dashboard_contracts.build_command_center_snapshot(ws)
    prov = snap["overview_metrics"]["telemetry_provenance"]
    assert prov["current_git_head"] == "1b40746868f7"
    assert prov["repo_registry_freshness"] == "stale_revision"
    assert prov["freshness_status"] == "stale_revision"
    assert prov["local_sonar_freshness"] == "stale_revision"
    assert prov["cloud_sonar_freshness"] == "verified_current"

    # probe_sonarqube_telemetry with probe_public_cloud=True handles connected and unavailable
    monkeypatch.setattr(
        telemetry,
        "_probe_single_sonar_target",
        lambda **kw: {
            "source_mode": kw["source_mode"],
            "configured": True,
            "available": True,
            "status": "passed",
            "project_key": kw["project_key"],
            "quality_gate": {"status": "passed", "conditions": []},
            "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
            "measures": {},
            "new_measures": {},
        },
    )
    probe_connected = telemetry.probe_sonarqube_telemetry(ws, token="tok", probe_public_cloud=True)
    assert probe_connected["sonar_cloud"]["connection_status"] == "connected"
    assert probe_connected["sonar_cloud"]["status"] == "blocked"
    assert probe_connected["sonar_cloud"]["new_security_rating"] == "C"

    def _fail_get(*args, **kwargs):
        raise RuntimeError("offline")

    monkeypatch.setattr(sonar.requests, "get", _fail_get)
    probe_offline = telemetry.probe_sonarqube_telemetry(ws, token="tok", probe_public_cloud=True)
    assert probe_offline["sonar_cloud"]["connection_status"] == "unavailable"
    assert probe_offline["sonar_cloud"]["status"] == "unavailable"
    assert "https://sonarqube.us/project/overview" in probe_offline["sonar_cloud"]["project_url"]


def test_handoff_recovery_and_sonar_error_branches_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = devops_demo.create_container_devops_fixture(tmp_path / "ws-extra", init_git=False)
    logs_dir = ws / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    # Workspace root / traversal / missing / non-directory validation
    with pytest.raises(PermissionError):
        cross_platform_handoff._validate_handoff_workspace(Path("/"))
    with pytest.raises(PermissionError):
        cross_platform_handoff._validate_handoff_workspace(ws / ".." / ws.name)
    with pytest.raises(ValueError):
        cross_platform_handoff._validate_handoff_workspace(tmp_path / "does-not-exist")
    with pytest.raises(PermissionError):
        cross_platform_handoff._resolve_trusted_file(
            logs_dir / "req.json",
            allowed_suffixes=frozenset({".json"}),
            trusted_dir=None,
        )
    with pytest.raises(PermissionError):
        cross_platform_handoff._resolve_trusted_file(
            tmp_path / "other.json",
            allowed_suffixes=frozenset({".json"}),
            trusted_dir=logs_dir,
        )
    with pytest.raises(PermissionError):
        cross_platform_handoff._validate_safe_filename("a/b.json", allowed_suffixes=frozenset({".json"}))
    with pytest.raises(PermissionError):
        cross_platform_handoff._validate_safe_filename(".hidden.json", allowed_suffixes=frozenset({".json"}))

    # Hardlink & missing file rejection in bounded readers
    real_f = logs_dir / "real.json"
    real_f.write_text('{"ok": true}', encoding="utf-8")
    hard_f = logs_dir / "hard.json"
    try:
        os.link(real_f, hard_f)
    except OSError:
        pass
    else:
        with pytest.raises(PermissionError, match="Hardlinked"):
            cross_platform_handoff._read_regular_bytes_bounded(
                hard_f, max_bytes=1024, label="Handoff file"
            )
    with pytest.raises(FileNotFoundError):
        cross_platform_handoff._read_regular_bytes_bounded(
            logs_dir / "missing.json", max_bytes=1024, label="Handoff file"
        )

    # prepare_cross_platform_tirion_handoff guard clauses
    with pytest.raises(PermissionError, match="HMAC key is required"):
        cross_platform_handoff.prepare_cross_platform_tirion_handoff(
            workspace=ws,
            repo_id="ws-extra",
            task_id="T1",
            finding_id="F1",
            workflow_run_id="wf1",
            session_id="s1",
            allowed_files=("Dockerfile",),
            instructions="fix",
            issue_context_fenced="ctx",
            request_path=logs_dir / "r.json",
            reserve_budget=False,
            require_hmac=True,
        )
    with pytest.raises(PermissionError, match="allowed_files"):
        cross_platform_handoff.prepare_cross_platform_tirion_handoff(
            workspace=ws,
            repo_id="ws-extra",
            task_id="T1",
            finding_id="F1",
            workflow_run_id="wf1",
            session_id="s1",
            allowed_files=(),
            instructions="fix",
            issue_context_fenced="ctx",
            request_path=logs_dir / "r.json",
            reserve_budget=False,
        )
    with pytest.raises(ValueError, match="workflow_run_id"):
        cross_platform_handoff.prepare_cross_platform_tirion_handoff(
            workspace=ws,
            repo_id="ws-extra",
            task_id="T1",
            finding_id=" ",
            workflow_run_id="wf1",
            session_id="s1",
            allowed_files=("Dockerfile",),
            instructions="fix",
            issue_context_fenced="ctx",
            request_path=logs_dir / "r.json",
            reserve_budget=False,
        )

    # recovery_telemetry fail-closed validation and corruption handling
    with pytest.raises(PermissionError):
        recovery_telemetry._validate_workspace_root(Path("/"))
    with pytest.raises(PermissionError):
        recovery_telemetry._validate_workspace_root(ws / ".." / ws.name)
    with pytest.raises(ValueError, match="Invalid recovery telemetry record"):
        recovery_telemetry.record_recovery_telemetry(ws, {"task_id": "", "lifecycle_state": "bad"})
    assert recovery_telemetry._validate_run_record("not-a-dict") is None
    assert recovery_telemetry._validate_run_record(
        {"task_id": "T", "lifecycle_state": "ready", "recovery_mode": "unknown"}
    ) is None
    assert recovery_telemetry._validate_run_record(
        {"task_id": "T", "lifecycle_state": "ready", "recovery_mode": "native_omega_offline_recovery", "original_pid": -1}
    ) is None
    assert recovery_telemetry._validate_run_record(
        {"task_id": "T", "lifecycle_state": "ready", "recovery_mode": "native_omega_offline_recovery", "pre_checkpoint_sequence": -2}
    ) is None
    assert recovery_telemetry._validate_run_record(
        {"task_id": "T", "lifecycle_state": "ready", "recovery_mode": "native_omega_offline_recovery", "recovery_duration_seconds": True}
    ) is None

    rt_file = logs_dir / "recovery-telemetry.json"
    rt_file.write_text('{"schema_version": 99}', encoding="utf-8")
    assert recovery_telemetry.load_recovery_telemetry(ws)["error"] == "InvalidRecoveryTelemetrySchema"
    bad_runs = {"schema_version": 1, "runs": "oops", "latest": None}
    bad_runs["integrity_sha256"] = compute_integrity_sha256(bad_runs)
    rt_file.write_text(json.dumps(bad_runs), encoding="utf-8")
    assert recovery_telemetry.load_recovery_telemetry(ws)["error"] == "InvalidRecoveryRunsList"
    bad_item = {"schema_version": 1, "runs": [{"bad": True}], "latest": None}
    bad_item["integrity_sha256"] = compute_integrity_sha256(bad_item)
    rt_file.write_text(json.dumps(bad_item), encoding="utf-8")
    assert recovery_telemetry.load_recovery_telemetry(ws)["error"] == "MalformedRecoveryRunRecord"
    bad_latest = {"schema_version": 1, "runs": [], "latest": {"bad": True}}
    bad_latest["integrity_sha256"] = compute_integrity_sha256(bad_latest)
    rt_file.write_text(json.dumps(bad_latest), encoding="utf-8")
    assert recovery_telemetry.load_recovery_telemetry(ws)["error"] == "MalformedLatestRecoveryRecord"
    rt_file.write_text("{broken-json", encoding="utf-8")
    assert recovery_telemetry.load_recovery_telemetry(ws)["corrupt"] is True

    # SonarCloud helper error paths
    with pytest.raises(sonar.SonarAuthError):
        sonar.build_sonar_cloud_project_url(host_url="http://localhost:9000")
    for status, exc_cls in (
        (403, sonar.SonarAuthError),
        (502, sonar.SonarUnavailableError),
        (400, sonar.SonarMalformedResponseError),
    ):
        resp = MagicMock()
        resp.status_code = status
        monkeypatch.setattr(sonar.requests, "get", lambda *a, _r=resp, **kw: _r)
        with pytest.raises(exc_cls):
            sonar._public_http_get_json("https://sonarqube.us/api/test", params={})
    bad_json = MagicMock()
    bad_json.status_code = 200
    bad_json.json.side_effect = ValueError("bad json")
    monkeypatch.setattr(sonar.requests, "get", lambda *a, **kw: bad_json)
    with pytest.raises(sonar.SonarMalformedResponseError):
        sonar._public_http_get_json("https://sonarqube.us/api/test", params={})
    list_root = MagicMock()
    list_root.status_code = 200
    list_root.json.return_value = []
    monkeypatch.setattr(sonar.requests, "get", lambda *a, **kw: list_root)
    with pytest.raises(sonar.SonarMalformedResponseError):
        sonar._public_http_get_json("https://sonarqube.us/api/test", params={})

    # Configured Cloud env path in probe_sonarqube_telemetry
    monkeypatch.setenv("SONAR_HOST_URL", "https://sonarqube.us")
    monkeypatch.setenv("SONAR_ORGANIZATION", "dasariravi145")
    monkeypatch.setattr(
        telemetry,
        "_probe_single_sonar_target",
        lambda **kw: {
            "source_mode": kw["source_mode"],
            "configured": True,
            "available": True,
            "status": "passed",
            "project_key": kw["project_key"],
            "quality_gate": {"status": "passed", "conditions": []},
            "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
            "measures": {"security_rating": "1.0"},
            "new_measures": {"new_security_rating": "1.0"},
        },
    )
    res_cfg = telemetry.probe_sonarqube_telemetry(ws, token="tok")
    assert res_cfg["sonar_cloud"]["security_rating"] == "A"
    assert res_cfg["sonar_cloud"]["connection_status"] == "connected"
    assert res_cfg["sonar_cloud"]["project_url"].startswith("https://sonarqube.us/")
