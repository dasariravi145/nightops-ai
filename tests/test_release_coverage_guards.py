"""Targeted regression tests for security, recovery, Compose, Sonar, and dashboard edge paths."""

from __future__ import annotations

import json
import os
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import run_dashboard
from agents import (
    cross_platform_handoff,
    devops_analyzer,
    devops_demo,
    omega_recovery_demo,
    recovery_telemetry,
)
from agents.workflow_state import compute_integrity_sha256
from integrations import sonar


def _make_fake_home(base: Path) -> Path:
    home = base / "iso-home"
    (home / "config").mkdir(parents=True, exist_ok=True)
    (home / "auth").mkdir(parents=True, exist_ok=True)
    (home / "config" / "user-settings.toml").write_text("schema_version = 1\n", encoding="utf-8")
    (home / "auth" / "provider-credentials.json").write_text("{}\n", encoding="utf-8")
    return home


def test_omega_recovery_demo_process_guards_and_tampered_owned_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "omega-guards"
    (ws / "logs" / "omega-checkpoints").mkdir(parents=True)
    pub_ws = tmp_path / "pub"
    pub_ws.mkdir()

    # _verify_owned_worker_process fail-closed checks
    with pytest.raises(PermissionError, match="Invalid worker PID"):
        omega_recovery_demo._verify_owned_worker_process(0, task_id="T1", ws=ws, expected_uid=None)
    if os.name == "posix":
        with pytest.raises(ProcessLookupError):
            omega_recovery_demo._verify_owned_worker_process(
                99999999, task_id="T1", ws=ws, expected_uid=None
            )
        with pytest.raises(PermissionError, match="different user"):
            omega_recovery_demo._verify_owned_worker_process(
                os.getpid(), task_id="T1", ws=ws, expected_uid=os.getuid() + 1
            )
        with pytest.raises(PermissionError, match="cmdline mismatch"):
            omega_recovery_demo._verify_owned_worker_process(
                os.getpid(), task_id="NO_SUCH_TASK", ws=ws, expected_uid=os.getuid()
            )

        # _terminate_owned_pid handles already-exited PID and real owned child process
        rc, confirmed = omega_recovery_demo._terminate_owned_pid(99999999)
        assert rc == -9 and confirmed is True
        child = subprocess.Popen(["sleep", "30"], start_new_session=True)
        try:
            krc, kconf = omega_recovery_demo._terminate_owned_pid(child.pid, pgid=child.pid)
            assert kconf is True and isinstance(krc, int)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)

    # _resolve_node_arg fallback & explicit override
    assert omega_recovery_demo._resolve_node_arg("/custom/node") == "/custom/node"
    monkeypatch.setattr(
        omega_recovery_demo,
        "resolve_node_executable",
        lambda: (_ for _ in ()).throw(FileNotFoundError("missing")),
    )
    assert omega_recovery_demo._resolve_node_arg("node") == "node"

    # _resolve_trusted_publish_workspace rejects root, traversal, symlink
    with pytest.raises(PermissionError):
        omega_recovery_demo._resolve_trusted_publish_workspace(Path("/"))
    with pytest.raises(PermissionError):
        omega_recovery_demo._resolve_trusted_publish_workspace(pub_ws / ".." / pub_ws.name)
    sym_pub = tmp_path / "sym-pub"
    try:
        sym_pub.symlink_to(pub_ws, target_is_directory=True)
    except OSError:
        pass
    else:
        with pytest.raises(PermissionError, match="Symlinked"):
            omega_recovery_demo._resolve_trusted_publish_workspace(sym_pub)

    # interrupt / resume fail closed when owned-worker.json is missing, tampered, or mismatched
    with pytest.raises(FileNotFoundError):
        omega_recovery_demo.interrupt_native_omega_recovery_phase(ws)
    with pytest.raises(FileNotFoundError):
        omega_recovery_demo.resume_native_omega_recovery_phase(ws)

    owned_file = ws / "logs" / "owned-worker.json"
    bad_owned = {"task_id": "T1", "demo_dir": str(ws), "original_pid": 123, "integrity_sha256": "bad"}
    owned_file.write_text(json.dumps(bad_owned), encoding="utf-8")
    with pytest.raises(ValueError, match="integrity"):
        omega_recovery_demo.interrupt_native_omega_recovery_phase(ws)
    with pytest.raises(ValueError, match="integrity"):
        omega_recovery_demo.resume_native_omega_recovery_phase(ws)

    wrong_dir = {"task_id": "T1", "demo_dir": str(tmp_path), "original_pid": 123, "termination_confirmed": False}
    wrong_dir["integrity_sha256"] = compute_integrity_sha256(wrong_dir)
    owned_file.write_text(json.dumps(wrong_dir), encoding="utf-8")
    with pytest.raises(PermissionError, match="mismatch"):
        omega_recovery_demo.interrupt_native_omega_recovery_phase(ws)
    with pytest.raises(RuntimeError, match="termination is confirmed"):
        omega_recovery_demo.resume_native_omega_recovery_phase(ws)

    # run_native_omega_pull_the_plug_demo publishes verified recovery telemetry when requested
    cp_file = ws / "logs" / "omega-checkpoints" / "DEMO-PUB.checkpoint.json"
    cp_pre = {
        "schemaVersion": 1,
        "taskId": "DEMO-PUB",
        "workflowId": "nightops-engineering-workflow",
        "workflowRunId": "wf_pub_1",
        "checkpointSequence": 5,
        "checkpoint": {"state": {"taskId": "DEMO-PUB"}, "completedNodeIds": ["input"], "nextNodeIds": ["deterministic_tests"]},
    }
    cp_pre["integritySha256"] = compute_integrity_sha256(cp_pre)
    cp_file.write_text(json.dumps(cp_pre), encoding="utf-8")
    (ws / "logs" / "omega_ready_to_kill.flag").write_text("armed", encoding="utf-8")
    (ws / "logs" / "omega_probe_calls.jsonl").write_text(
        "\n".join(json.dumps({"action": a, "ppid": p}) for a, p in (("inspect", 501), ("tirion", 501), ("test", 502), ("review", 502))) + "\n",
        encoding="utf-8",
    )

    class _FakeChild:
        pid = 501
        returncode = -9

        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def poll(self):
            return None

        def kill(self):
            return None

        def communicate(self, timeout=None):
            return "", ""

    def _fake_run(*a, **kw):
        cp_post = {
            **{k: v for k, v in cp_pre.items() if k != "integritySha256"},
            "checkpointSequence": 10,
            "checkpoint": {"state": {"taskId": "DEMO-PUB"}, "completedNodeIds": ["input", "deterministic_tests"], "nextNodeIds": ["human_approval"]},
        }
        cp_post["integritySha256"] = compute_integrity_sha256(cp_post)
        cp_file.write_text(json.dumps(cp_post), encoding="utf-8")
        return subprocess.CompletedProcess(a[0], 0, stdout=json.dumps({"ok": True, "status": "waiting"}), stderr="")

    monkeypatch.setattr(omega_recovery_demo.subprocess, "Popen", _FakeChild)
    monkeypatch.setattr(omega_recovery_demo.subprocess, "run", _fake_run)
    res = omega_recovery_demo.run_native_omega_pull_the_plug_demo(
        ws, task_id="DEMO-PUB", publish_workspace=pub_ws
    )
    assert res["no_duplicate_stage_execution"] is True
    loaded_rt = recovery_telemetry.load_recovery_telemetry(pub_ws)
    assert loaded_rt["latest"]["verified"] is True
    assert loaded_rt["latest"]["post_checkpoint_sequence"] == 10


def test_cross_platform_handoff_additional_guards_and_finalize_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = devops_demo.create_container_devops_fixture(tmp_path / "ws-hnd", init_git=False)
    logs_dir = ws / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    secret = b"guard-hmac-key"

    # _atomic_write_json rejects oversized payload and non-symlink directory checks
    with pytest.raises(ValueError, match="maximum permitted size"):
        cross_platform_handoff._atomic_write_json(
            logs_dir / "huge.json",
            {"blob": "x" * (cross_platform_handoff.MAX_ENVELOPE_BYTES + 100)},
            trusted_dir=logs_dir,
        )

    # _read_verified_envelope rejects non-dict JSON and invalid schema/kind
    arr_file = logs_dir / "arr.json"
    arr_file.write_text("[]", encoding="utf-8")
    with pytest.raises(TypeError, match="JSON object"):
        cross_platform_handoff._read_verified_envelope(
            arr_file, expected_kind="tirion_handoff_request", trusted_dir=logs_dir
        )
    bad_schema = logs_dir / "bad-schema.json"
    bad_schema.write_text(json.dumps({"schema_version": 99, "kind": "wrong"}), encoding="utf-8")
    with pytest.raises(ValueError, match="schema/kind"):
        cross_platform_handoff._read_verified_envelope(
            bad_schema, expected_kind="tirion_handoff_request", trusted_dir=logs_dir
        )

    # Missing auth_hmac_sha256 tag when require_hmac=True
    unsigned = {
        "schema_version": 1,
        "kind": "tirion_handoff_request",
        "credentials_included": False,
    }
    unsigned["integrity_sha256"] = compute_integrity_sha256(unsigned)
    unsigned_path = logs_dir / "unsigned.json"
    unsigned_path.write_text(json.dumps(unsigned), encoding="utf-8")
    with pytest.raises(PermissionError, match="Missing auth_hmac_sha256"):
        cross_platform_handoff._read_verified_envelope(
            unsigned_path,
            expected_kind="tirion_handoff_request",
            secret=secret,
            require_hmac=True,
            trusted_dir=logs_dir,
        )

    # execute_windows_tirion_handoff rejects non-Windows when require_windows=True & credentials_included=True
    if os.name != "nt":
        with pytest.raises(PermissionError, match="Windows host"):
            cross_platform_handoff.execute_windows_tirion_handoff(
                request_path=unsigned_path,
                workspace=ws,
                result_path=logs_dir / "r.json",
                require_windows=True,
            )
    cred_env = {
        "schema_version": 1,
        "kind": "tirion_handoff_request",
        "credentials_included": True,
    }
    cred_env = cross_platform_handoff._seal_envelope(cred_env, secret)
    cred_path = logs_dir / "cred.json"
    cred_path.write_text(json.dumps(cred_env), encoding="utf-8")
    with pytest.raises(ValueError, match="never carry credentials"):
        cross_platform_handoff.execute_windows_tirion_handoff(
            request_path=cred_path,
            workspace=ws,
            result_path=logs_dir / "res-cred.json",
            require_windows=False,
            hmac_key=secret,
            require_hmac=True,
            tirion_home=_make_fake_home(tmp_path),
            trusted_dir=logs_dir,
        )

    # finalize rejects baseline mismatch, disallowed modified file, and proposed content hash mismatch
    req_path = logs_dir / "f-req.json"
    req = cross_platform_handoff.prepare_cross_platform_tirion_handoff(
        workspace=ws,
        repo_id="ws-hnd",
        task_id="ENG-F-1",
        finding_id="FND-F-1",
        workflow_run_id="wf-f-1",
        session_id="sess-f-1",
        allowed_files=("Dockerfile",),
        instructions="fix",
        issue_context_fenced="USER root",
        request_path=req_path,
        reserve_budget=False,
        hmac_key=secret,
        require_hmac=True,
        trusted_dir=logs_dir,
    )
    base_res = {
        "schema_version": 1,
        "kind": "tirion_handoff_result",
        "handoff_id": req["handoff_id"],
        "replay_nonce": req["replay_nonce"],
        "repo_id": req["repo_id"],
        "task_id": req["task_id"],
        "finding_id": req["finding_id"],
        "workflow_run_id": req["workflow_run_id"],
        "session_id": req["session_id"],
        "status": "implemented",
        "baseline_hashes": {"Dockerfile": "deadbeef"},
        "changed_files": ["Dockerfile"],
        "proposed_contents": {"Dockerfile": "FROM scratch\n"},
        "proposed_hashes": {"Dockerfile": "bad"},
    }
    res_bad_base = logs_dir / "res-bad-base.json"
    res_bad_base.write_text(json.dumps(cross_platform_handoff._seal_envelope(base_res, secret)), encoding="utf-8")
    with pytest.raises(ValueError, match="Baseline hash mismatch"):
        cross_platform_handoff.finalize_cross_platform_tirion_handoff(
            request_path=req_path,
            result_path=res_bad_base,
            task={"task_id": "ENG-F-1", "allowed_files": ["Dockerfile"]},
            workspace=ws,
            settle_budget=False,
            hmac_key=secret,
            require_hmac=True,
            trusted_dir=logs_dir,
        )

    bad_scope = {**base_res, "baseline_hashes": req["baseline_hashes"], "changed_files": ["app.py"]}
    res_bad_scope = logs_dir / "res-bad-scope.json"
    res_bad_scope.write_text(json.dumps(cross_platform_handoff._seal_envelope(bad_scope, secret)), encoding="utf-8")
    with pytest.raises(PermissionError, match="outside allowed_files"):
        cross_platform_handoff.finalize_cross_platform_tirion_handoff(
            request_path=req_path,
            result_path=res_bad_scope,
            task={"task_id": "ENG-F-1", "allowed_files": ["Dockerfile"]},
            workspace=ws,
            settle_budget=False,
            hmac_key=secret,
            require_hmac=True,
            trusted_dir=logs_dir,
        )

    bad_prop = {**base_res, "baseline_hashes": req["baseline_hashes"]}
    res_bad_prop = logs_dir / "res-bad-prop.json"
    res_bad_prop.write_text(json.dumps(cross_platform_handoff._seal_envelope(bad_prop, secret)), encoding="utf-8")
    with pytest.raises(ValueError, match="Proposed content checksum mismatch"):
        cross_platform_handoff.finalize_cross_platform_tirion_handoff(
            request_path=req_path,
            result_path=res_bad_prop,
            task={"task_id": "ENG-F-1", "allowed_files": ["Dockerfile"]},
            workspace=ws,
            settle_budget=False,
            hmac_key=secret,
            require_hmac=True,
            trusted_dir=logs_dir,
        )

    # _trusted_handoff_dir rejects non-directory logs path
    ws_file_logs = tmp_path / "ws-file-logs"
    ws_file_logs.mkdir()
    (ws_file_logs / "logs").write_text("not-a-dir", encoding="utf-8")
    with pytest.raises(PermissionError, match="regular directory"):
        cross_platform_handoff._trusted_handoff_dir(ws_file_logs, create=False)

    # _resolve_trusted_file rejects non-existent file when must_exist=True
    with pytest.raises(FileNotFoundError):
        cross_platform_handoff._resolve_trusted_file(
            logs_dir / "missing-req.json",
            allowed_suffixes=frozenset({".json"}),
            trusted_dir=logs_dir,
            must_exist=True,
        )

    # _is_canonical_child handles sibling prefix cleanly
    assert cross_platform_handoff._is_canonical_child(tmp_path / "ws", tmp_path / "ws-evil" / "a.json") is False


def test_recovery_telemetry_verification_and_devops_compose_and_sonar_edge_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # is_verified_native_omega_recovery rejects every incomplete / invalid case
    valid = {
        "recovery_mode": "native_omega_offline_recovery",
        "mocked": False,
        "verified": True,
        "lifecycle_state": "verified",
        "original_pid": 100,
        "restarted_pid": 200,
        "termination_confirmed": True,
        "pre_checkpoint_sequence": 5,
        "post_checkpoint_sequence": 10,
        "no_duplicate_stage_execution": True,
        "interrupted_at": "2026-12-22T01:00:00Z",
        "resumed_at": "2026-12-22T01:00:02Z",
    }
    assert recovery_telemetry.is_verified_native_omega_recovery(valid) is True
    assert recovery_telemetry.is_verified_native_omega_recovery(None) is False
    for bad_patch in (
        {"recovery_mode": "python_subprocess_recovery"},
        {"mocked": True},
        {"lifecycle_state": "interrupted"},
        {"original_pid": 0},
        {"restarted_pid": 100},
        {"termination_confirmed": False},
        {"post_checkpoint_sequence": 5},
        {"no_duplicate_stage_execution": False},
    ):
        assert recovery_telemetry.is_verified_native_omega_recovery({**valid, **bad_patch}) is False

    # Oversized recovery telemetry fails closed
    ws = tmp_path / "rt-size"
    (ws / "logs").mkdir(parents=True)
    rt_path = ws / "logs" / "recovery-telemetry.json"
    rt_path.write_bytes(b"{" + b" " * (recovery_telemetry.MAX_RECOVERY_TELEMETRY_BYTES + 10) + b"}")
    assert recovery_telemetry.load_recovery_telemetry(ws)["corrupt"] is True

    # Hardlinked recovery telemetry rejected
    good_f = ws / "logs" / "other.json"
    good_f.write_text("{}", encoding="utf-8")
    rt_path.unlink()
    try:
        os.link(good_f, rt_path)
    except OSError:
        pass
    else:
        assert recovery_telemetry.load_recovery_telemetry(ws)["corrupt"] is True

    # devops_analyzer analyze_compose_file invalid config & privileged service detection
    comp_ws = tmp_path / "compose-ws"
    comp_ws.mkdir()
    comp_file = comp_ws / "compose.yaml"
    comp_file.write_text(
        "services:\n  web:\n    image: alpine:3.20\n    privileged: true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        devops_analyzer,
        "run_process",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout="", stderr="invalid"),
    )
    findings, _meta = devops_analyzer.analyze_compose_file(
        comp_ws,
        comp_file,
        repo_id="compose-ws",
        baseline_commit=None,
        docker_env={"cli_available": True, "compose_available": True, "daemon_available": True},
    )
    rule_ids = {f.rule_id for f in findings}
    assert "DEVOPS_COMPOSE_INVALID" in rule_ids
    assert "DEVOPS_COMPOSE_PRIVILEGED" in rule_ids

    # sonar normalize / cloud missing status / http error guards
    with pytest.raises(sonar.SonarMalformedResponseError):
        sonar.normalize_sonar_issue("bad", project_key="p", source_mode="cloud")
    with pytest.raises(sonar.SonarMalformedResponseError):
        sonar.normalize_sonar_issue({"key": "1"}, project_key="p", source_mode="cloud")
    missing_st = MagicMock()
    missing_st.status_code = 200
    missing_st.json.return_value = {"projectStatus": {}}
    monkeypatch.setattr(sonar.requests, "get", lambda *a, **kw: missing_st)
    with pytest.raises(sonar.SonarMalformedResponseError, match="projectStatus.status"):
        sonar.fetch_public_cloud_snapshot()
    monkeypatch.setattr(
        sonar.requests, "get", lambda *a, **kw: (_ for _ in ()).throw(OSError("boom"))
    )
    with pytest.raises(sonar.SonarUnavailableError):
        sonar._public_http_get_json("https://sonarqube.us/api/test", params={})


def test_dashboard_server_validation_and_error_responses(tmp_path: Path) -> None:
    # Port and Host header edge checks
    with pytest.raises(ValueError):
        run_dashboard.validate_unprivileged_port("8765")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        run_dashboard.validate_unprivileged_port(80)
    assert run_dashboard._is_valid_host_header(None, 8765) is False
    assert run_dashboard._is_valid_host_header("[::1", 8765) is False
    assert run_dashboard._is_valid_host_header("[::1]extra", 8765) is False
    assert run_dashboard._is_valid_host_header("evil.example.com:8765", 8765) is False
    assert run_dashboard._is_valid_host_header("127.0.0.1:9999", 8765) is False
    assert run_dashboard._has_unsafe_path_tokens("/api/snapshot%00") is True

    # Missing asset & symlinked asset ignored safely by _load_trusted_static_assets
    assets_dir = tmp_path / "assets"
    assets_dir.mkdir()
    outside = tmp_path / "outside.js"
    outside.write_text("alert(1)", encoding="utf-8")
    try:
        (assets_dir / "app.js").symlink_to(outside)
    except OSError:
        pass
    loaded = run_dashboard._load_trusted_static_assets(assets_dir)
    assert loaded["index.html"][2] == "asset_not_found"
    if (assets_dir / "app.js").is_symlink():
        assert loaded["app.js"][2] == "asset_not_found"

    # Server HTTP 400 invalid_limit, 400 invalid_session, 404 asset_not_found
    ws = tmp_path / "dash-err"
    (ws / "logs").mkdir(parents=True)
    server = run_dashboard.create_dashboard_server(workspace=ws, assets_dir=assets_dir, port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for path, expected in (
            ("/api/activity?limit=abc", 400),
            ("/api/snapshot?session=../bad", 400),
            ("/api/morning-report?format=xml", 400),
            ("/api/unknown", 404),
            ("/index.html", 404),
        ):
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5)
            assert exc.value.code == expected
            exc.value.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_writer_guards_and_sonar_compose_recovery_extra_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # run_dashboard writer guards (bad content type, bad body type, CRLF header, oversized body)
    handler = object.__new__(run_dashboard.DashboardRequestHandler)
    sent: list[tuple[str, object]] = []
    handler.send_response = lambda code: sent.append(("status", code))  # type: ignore[method-assign]
    handler.send_header = lambda k, v: sent.append((k, v))  # type: ignore[method-assign]
    handler.end_headers = lambda: sent.append(("end", True))  # type: ignore[method-assign]
    import io

    handler.wfile = io.BytesIO()
    with pytest.raises(ValueError, match="static asset content type"):
        handler._write_static_asset(200, b"x", "text/plain")
    with pytest.raises(TypeError, match="immutable bytes"):
        handler._write_static_asset(200, "x", "text/html; charset=utf-8")  # type: ignore[arg-type]
    handler._write_static_asset(
        200,
        b"x" * (run_dashboard.MAX_RESPONSE_BYTES + 2),
        "text/html; charset=utf-8",
        head_only=True,
    )
    assert ("status", 500) in sent

    sent.clear()
    with pytest.raises(ValueError, match="non-executable API response"):
        handler._write_bytes(200, b"x", "text/html; charset=utf-8")
    with pytest.raises(TypeError, match="immutable bytes"):
        handler._write_bytes(200, "x", "application/json; charset=utf-8")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid response header"):
        handler._write_bytes(
            200,
            b"{}",
            "application/json; charset=utf-8",
            extra_headers={"X-Bad": "a\r\nb"},
        )
    handler._write_bytes(
        200,
        b"x" * (run_dashboard.MAX_RESPONSE_BYTES + 2),
        "application/json; charset=utf-8",
    )
    assert b"response_too_large" in handler.wfile.getvalue()

    # devops_analyzer docker env & compose missing/error paths
    monkeypatch.setattr(devops_analyzer, "which", lambda _cmd: None)
    assert devops_analyzer.check_docker_environment()["status"] == "blocked_by_environment"
    monkeypatch.setattr(devops_analyzer, "which", lambda _cmd: "/usr/bin/docker")
    monkeypatch.setattr(
        devops_analyzer.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout="", stderr="no daemon"),
    )
    assert devops_analyzer.check_docker_environment()["daemon_available"] is False
    monkeypatch.setattr(
        devops_analyzer.subprocess,
        "run",
        lambda *a, **kw: (_ for _ in ()).throw(subprocess.SubprocessError("boom")),
    )
    assert devops_analyzer.check_docker_environment()["reason"] == "SubprocessError"
    assert devops_analyzer._file_sha256(tmp_path / "missing.yml") is None
    assert devops_analyzer._parse_compose_services(tmp_path / "missing.yml") == {}

    # cross_platform_handoff valid flat CLI filename & workspace_hint API resolution
    ws = tmp_path / "hnd-extra"
    (ws / "logs").mkdir(parents=True)
    flat = cross_platform_handoff._resolve_cli_filename(
        "tirion-handoff-request.json",
        trusted_dir=ws / "logs",
        allowed_suffixes=frozenset({".json"}),
    )
    assert flat == (ws / "logs" / "tirion-handoff-request.json").resolve()
    resolved, base = cross_platform_handoff._resolve_api_file_and_dir(
        ws / "logs" / "a.json",
        allowed_suffixes=frozenset({".json"}),
        trusted_dir=None,
        workspace_hint=ws,
        must_exist=False,
    )
    assert resolved.parent == base == (ws / "logs").resolve()
    with pytest.raises(PermissionError):
        cross_platform_handoff._resolve_api_file_and_dir(
            Path("../bad.json"),
            allowed_suffixes=frozenset({".json"}),
            trusted_dir=None,
        )

    # recovery_telemetry update existing recovery_id and latest=None fallback
    rec1 = {
        "recovery_id": "rec-1",
        "task_id": "T1",
        "recovery_mode": "native_omega_offline_recovery",
        "lifecycle_state": "running",
    }
    recovery_telemetry.record_recovery_telemetry(ws, rec1)
    updated = recovery_telemetry.record_recovery_telemetry(ws, {**rec1, "lifecycle_state": "checkpoint_saved"})
    assert len(updated["runs"]) == 1
    assert updated["latest"]["lifecycle_state"] == "checkpoint_saved"
    rt_file = ws / "logs" / "recovery-telemetry.json"
    raw_rt = json.loads(rt_file.read_text(encoding="utf-8"))
    raw_rt["latest"] = None
    raw_rt["integrity_sha256"] = compute_integrity_sha256(raw_rt)
    rt_file.write_text(json.dumps(raw_rt), encoding="utf-8")
    assert recovery_telemetry.load_recovery_telemetry(ws)["latest"]["recovery_id"] == "rec-1"

    # sonar adapter validation & error paths
    with pytest.raises(sonar.SonarAuthError):
        sonar.validate_trusted_sonar_host("https://user:pass@sonarqube.us")
    with pytest.raises(sonar.SonarAuthError):
        sonar.validate_trusted_sonar_host("http://sonarqube.us")
    with pytest.raises(RuntimeError, match="token required"):
        sonar.resolve_sonar_token("   ")
    monkeypatch.setenv("SONAR_HOST_URL", "https://sonarqube.us")
    monkeypatch.delenv("SONAR_ORGANIZATION", raising=False)
    adapter = sonar.SonarAdapter(host_url="https://sonarqube.us", project_key="nightops-ai")
    with pytest.raises(sonar.SonarAuthError):
        adapter.fetch_issues(token="tok")
    with pytest.raises(sonar.SonarAuthError):
        adapter.fetch_quality_gate(token="tok")
    with pytest.raises(sonar.SonarAuthError):
        adapter.fetch_measures(token="tok")
    with pytest.raises(ValueError):
        adapter.fetch_issues(token="tok", page_size=0)
    with pytest.raises(ValueError):
        adapter.fetch_issues(token="tok", max_pages=0)

    # omega_recovery_demo CLI run dispatch
    demo_dir = tmp_path / "omega-cli-run"
    demo_dir.mkdir()
    monkeypatch.setattr(
        omega_recovery_demo,
        "run_native_omega_pull_the_plug_demo",
        lambda *a, **kw: {"ok": True},
    )
    assert omega_recovery_demo.main(["run", "--demo-dir", str(demo_dir), "--publish-workspace", str(ws)]) == 0


def test_targeted_new_code_security_and_error_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # devops_analyzer linear ENV/ARG edge cases + Compose parser edge cases
    assert devops_analyzer._is_sensitive_docker_var_name("") is False
    assert devops_analyzer._parse_docker_env_or_arg("ENV    ") is None
    assert devops_analyzer._parse_docker_env_or_arg("ENV =value") is None
    assert devops_analyzer._parse_docker_env_or_arg("ENV FOO$BAR") is None
    assert devops_analyzer._parse_docker_env_or_arg("ENV FOO= ") is None
    comp = tmp_path / "compose-opts.yaml"
    comp.write_text(
        "services:\n"
        "  app:\n"
        "    image: python:3.12-slim\n"
        "    user: root\n"
        "    network_mode: host\n"
        "    pid: host\n"
        "    cap_add:\n"
        "      - SYS_ADMIN\n"
        "    security_opt:\n"
        "      - seccomp:unconfined\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n"
        "    ports:\n"
        "      - '0.0.0.0:8080:8080'\n",
        encoding="utf-8",
    )
    parsed_svcs = devops_analyzer._parse_compose_services(comp)
    assert parsed_svcs["app"]["network_mode"][0] == "host"
    assert parsed_svcs["app"]["pid"][0] == "host"
    assert any("SYS_ADMIN" in str(x) for x in parsed_svcs["app"]["cap_add"])
    assert any("seccomp:unconfined" in str(x) for x in parsed_svcs["app"]["security_opt"])
    assert any("docker.sock" in str(x) for x in parsed_svcs["app"]["volumes"])

    # sonar public Cloud helper branches (format_sonar_rating, periods fallback, partial failures, malformed issues)
    assert sonar.format_sonar_rating("") is None
    assert sonar.format_sonar_rating("B") == "B"
    assert sonar._extract_new_period_value({"periods": [{"index": 2, "value": "77.0"}]}) == "77.0"
    assert sonar._extract_new_period_value({"periods": []}) is None
    monkeypatch.setattr(
        sonar,
        "requests",
        None,
    )
    with pytest.raises(sonar.SonarUnavailableError):
        sonar._public_http_get_json("https://sonarqube.us/api/system/status", params={})
    fake_req = MagicMock()
    monkeypatch.setattr(sonar, "requests", fake_req)

    def _cloud_get(url: str, *, params: dict, timeout: int, headers: dict):
        r = MagicMock()
        r.status_code = 200
        if "qualitygates/project_status" in url:
            r.json.return_value = {"projectStatus": {"status": "OK", "conditions": []}}
        elif "measures/component" in url:
            r.json.return_value = {
                "component": {
                    "measures": [
                        "skip-non-dict",
                        {"metric": " ", "value": "1"},
                        {"metric": "coverage", "value": "81.0"},
                        {"metric": "new_coverage", "periods": [{"index": 1, "value": "82.0"}]},
                    ]
                }
            }
        elif "project_analyses/search" in url:
            r.json.return_value = {"analyses": [{"date": "2026-12-22T06:00:00Z", "revision": "abc123def456"}]}
        else:
            r.json.return_value = {
                "total": 2,
                "issues": [
                    {"bad": "missing-key"},
                    {"key": "ISS-1", "rule": "py:S1", "severity": "MINOR", "component": "p:a.py", "message": "ok"},
                ],
            }
        return r

    fake_req.get.side_effect = _cloud_get
    snap = sonar.fetch_public_cloud_snapshot(project_key="p")
    assert snap["status"] == "passed"
    assert snap["new_measures"]["new_coverage"] == "82.0"
    assert len(snap["issues_list"]) == 1
    assert snap["issues_total"] == 2

    def _cloud_partial_err(url: str, *, params: dict, timeout: int, headers: dict):
        if "qualitygates/project_status" in url:
            r = MagicMock()
            r.status_code = 200
            r.json.return_value = {"projectStatus": {"status": "OK", "conditions": []}}
            return r
        raise OSError("partial timeout")

    fake_req.get.side_effect = _cloud_partial_err
    partial = sonar.fetch_public_cloud_snapshot(project_key="p")
    assert partial["measures"] == {} and partial["analyzed_commit"] is None and partial["issues_list"] == []

    # cross_platform_handoff link/canonical/atomic write/read error branches
    ws = tmp_path / "hnd-cov"
    logs_dir = ws / "logs"
    logs_dir.mkdir(parents=True)
    assert cross_platform_handoff._has_unsafe_raw_tokens("") is True
    with monkeypatch.context() as mp:
        mp.setattr(cross_platform_handoff.os.path, "commonpath", lambda _parts: (_ for _ in ()).throw(ValueError("diff drives")))
        assert cross_platform_handoff._is_canonical_child(ws, logs_dir) is False
    with pytest.raises(PermissionError, match="regular file"):
        cross_platform_handoff._read_regular_bytes_bounded(logs_dir, max_bytes=1024, label="Handoff file")
    with monkeypatch.context() as mp:
        mp.setattr(cross_platform_handoff, "_is_link_or_reparse", lambda p: Path(p).name == "sym-parent")
        with pytest.raises(PermissionError, match="Symlinks"):
            cross_platform_handoff._reject_link_chain(ws / "sym-parent" / "x.json", stop_at=ws)
        with pytest.raises(PermissionError, match="Symlinked trusted"):
            cross_platform_handoff._resolve_trusted_file(
                ws / "sym-parent" / "x.json",
                allowed_suffixes=frozenset({".json"}),
                trusted_dir=ws / "sym-parent",
            )
    with pytest.raises(PermissionError, match="Drive-relative"):
        cross_platform_handoff._resolve_trusted_file(
            Path("C:relative.json"),
            allowed_suffixes=frozenset({".json"}),
            trusted_dir=logs_dir,
        )
    with monkeypatch.context() as mp:
        mp.setattr(cross_platform_handoff, "_is_link_or_reparse", lambda p: Path(p).name == "badlink.json")
        with pytest.raises(PermissionError, match="Symlinked|reparse|junction"):
            cross_platform_handoff._atomic_write_json(logs_dir / "badlink.json", {"a": 1}, trusted_dir=logs_dir)
    # _atomic_write_json cleans up temp file when fsync fails
    with monkeypatch.context() as mp:
        mp.setattr(cross_platform_handoff.os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError("fsync fail")))
        with pytest.raises(OSError, match="fsync fail"):
            cross_platform_handoff._atomic_write_json(logs_dir / "fail.json", {"a": 1}, trusted_dir=logs_dir)
    # _atomic_write_json cleans up temp file when os.replace fails
    with monkeypatch.context() as mp:
        mp.setattr(cross_platform_handoff.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("replace fail")))
        with pytest.raises(OSError, match="replace fail"):
            cross_platform_handoff._atomic_write_json(logs_dir / "fail2.json", {"a": 1}, trusted_dir=logs_dir)

    # recovery_telemetry symlink & write/replace error cleanup
    with monkeypatch.context() as mp:
        mp.setattr(recovery_telemetry, "_is_link_or_reparse", lambda p: Path(p).name == "recovery-telemetry.json")
        with pytest.raises(PermissionError, match="Symlinked"):
            recovery_telemetry.recovery_telemetry_path(ws)
    with pytest.raises(PermissionError, match="regular file"):
        recovery_telemetry._read_regular_bytes_bounded(logs_dir)
    with monkeypatch.context() as mp:
        mp.setattr(recovery_telemetry.os, "fsync", lambda _fd: (_ for _ in ()).throw(OSError("disk")))
        with pytest.raises(OSError, match="disk"):
            recovery_telemetry._atomic_write_json(logs_dir / "recovery-telemetry.json", {"a": 1})
    with monkeypatch.context() as mp:
        mp.setattr(recovery_telemetry.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("rep")))
        with pytest.raises(OSError, match="rep"):
            recovery_telemetry._atomic_write_json(logs_dir / "recovery-telemetry.json", {"a": 1})

    # run_dashboard non-reg asset, symlinked assets_dir, read failure, and session_not_found 404
    with pytest.raises(PermissionError, match="regular file"):
        run_dashboard._read_regular_asset_bytes(logs_dir)
    assets_dir = tmp_path / "dash-assets"
    assets_dir.mkdir()
    (assets_dir / "index.html").write_text("<html></html>", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(run_dashboard, "_is_link_or_reparse", lambda p: Path(p) == assets_dir)
        with pytest.raises(PermissionError, match="symlink"):
            run_dashboard._load_trusted_static_assets(assets_dir)
        with pytest.raises(PermissionError, match="symlink"):
            run_dashboard.create_dashboard_server(workspace=ws, assets_dir=assets_dir, port=0)
    with monkeypatch.context() as mp:
        mp.setattr(run_dashboard, "_read_regular_asset_bytes", lambda _p: (_ for _ in ()).throw(OSError("read err")))
        loaded_err = run_dashboard._load_trusted_static_assets(assets_dir)
        assert loaded_err["index.html"][2] == "asset_read_failed"

    srv = run_dashboard.create_dashboard_server(workspace=ws, assets_dir=assets_dir, port=0)
    srv.static_assets["index.html"] = (None, "text/html; charset=utf-8", "asset_read_failed")
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        for path, code in (("/api/snapshot?session=sess-nonexistent", 404), ("/index.html", 500)):
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5)
            assert exc.value.code == code
            exc.value.close()
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
