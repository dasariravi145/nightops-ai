"""Tests for Prompt 11.3 cross-platform handoff, replay guards, and Docker fixture."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from agents import cross_platform_handoff, devops_demo, platform_compat
from agents.devops_analyzer import analyze_dockerfile
from agents.workflow_state import compute_integrity_sha256


def _make_fake_isolated_tirion_home(base_dir: Path) -> Path:
    home = base_dir / "iso-tirion-home"
    (home / "config").mkdir(parents=True, exist_ok=True)
    (home / "auth").mkdir(parents=True, exist_ok=True)
    (home / "config" / "user-settings.toml").write_text("schema_version = 1\n", encoding="utf-8")
    (home / "auth" / "provider-credentials.json").write_text("{}\n", encoding="utf-8")
    return home


def test_cross_platform_handoff_binding_replay_and_drift_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = devops_demo.create_container_devops_fixture(tmp_path / "demo-11-3", init_git=False)
    df_findings = analyze_dockerfile(
        ws, ws / "Dockerfile", repo_id="devops-container-demo", baseline_commit=None
    )
    root_finding = next(f for f in df_findings if f.rule_id == "DEVOPS_DOCKERFILE_ROOT_USER")

    req_path = ws / "logs" / "tirion-handoff-request.json"
    res_path = ws / "logs" / "tirion-handoff-result.json"

    req_env = cross_platform_handoff.prepare_cross_platform_tirion_handoff(
        workspace=ws,
        repo_id="devops-container-demo",
        task_id="ENG-CONTAINER-001",
        finding_id=root_finding.finding_id,
        workflow_run_id="workflow_run_demo_11_3",
        session_id="sess-demo-11-3",
        allowed_files=("Dockerfile",),
        instructions="Switch Dockerfile to non-root USER 1000:1000.",
        issue_context_fenced="USER root detected",
        request_path=req_path,
        max_model_requests=3,
        reserve_budget=False,
    )
    assert req_env["credentials_included"] is False
    assert "Dockerfile" in req_env["baseline_hashes"]

    # Request <= 6 works; > 6 model requests fails closed
    req_6 = cross_platform_handoff.prepare_cross_platform_tirion_handoff(
        workspace=ws,
        repo_id="devops-container-demo",
        task_id="ENG-CONTAINER-001",
        finding_id=root_finding.finding_id,
        workflow_run_id="workflow_run_demo_11_3",
        session_id="sess-demo-11-3",
        allowed_files=("Dockerfile",),
        instructions="Switch Dockerfile to non-root USER 1000:1000.",
        issue_context_fenced="USER root detected",
        request_path=ws / "logs" / "ok-6.json",
        max_model_requests=6,
        reserve_budget=False,
    )
    assert req_6["max_model_requests"] == 6

    with pytest.raises(ValueError, match="max_model_requests"):
        cross_platform_handoff.prepare_cross_platform_tirion_handoff(
            workspace=ws,
            repo_id="devops-container-demo",
            task_id="ENG-CONTAINER-001",
            finding_id=root_finding.finding_id,
            workflow_run_id="workflow_run_demo_11_3",
            session_id="sess-demo-11-3",
            allowed_files=("Dockerfile",),
            instructions="Too many steps",
            issue_context_fenced="USER root",
            request_path=ws / "logs" / "bad.json",
            max_model_requests=7,
            reserve_budget=False,
        )

    # Mock Windows worker execution cleanly
    new_df = devops_demo.CONTAINER_BASELINE_DOCKERFILE.replace("USER root", "USER 1000:1000").replace(
        "COPY --chown=0:0", "COPY --chown=1000:1000"
    )

    class _FakeIsoWorker:
        def run_task(self, request, *, manage_budget=True):
            assert manage_budget is False
            return {
                "status": "implemented",
                "exit_code": 0,
                "worker_pid": os.getpid(),
                "started_at": "2026-12-21T19:00:00+00:00",
                "completed_at": "2026-12-21T19:00:02+00:00",
                "duration_seconds": 2.0,
                "tirion_meta": {"tirion_session_id": "sess_fake_1", "model_steps": 1},
                "validation": {
                    "valid": True,
                    "changed_files": ["Dockerfile"],
                    "proposed_contents": {"Dockerfile": new_df},
                    "diffs": {"Dockerfile": "-USER root\n+USER 1000:1000\n"},
                    "diff_summary": {"files_changed": 1},
                },
            }

    res_env = cross_platform_handoff.execute_windows_tirion_handoff(
        request_path=req_path,
        workspace=ws,
        result_path=res_path,
        worker=_FakeIsoWorker(),
        require_windows=False,
        tirion_home=_make_fake_isolated_tirion_home(tmp_path),
    )
    assert res_env["status"] == "implemented"
    assert res_env["model_steps"] == 1

    # Replay attempt must fail closed
    with pytest.raises(PermissionError, match="replay"):
        cross_platform_handoff.execute_windows_tirion_handoff(
            request_path=req_path,
            workspace=ws,
            result_path=res_path,
            worker=_FakeIsoWorker(),
            require_windows=False,
        )

    # Finalize stages proposal with full metadata
    task_doc = {
        "task_id": "ENG-CONTAINER-001",
        "repo_id": "devops-container-demo",
        "finding_references": [root_finding.finding_id],
        "allowed_files": ["Dockerfile"],
        "objective": "Switch container runtime to non-root USER 1000:1000",
        "risk_classification": "medium",
    }
    final = cross_platform_handoff.finalize_cross_platform_tirion_handoff(
        request_path=req_path,
        result_path=res_path,
        task=task_doc,
        workspace=ws,
        settle_budget=False,
    )
    prop = final["proposal"]
    assert prop is not None
    assert prop["remediation_source"] == "tirion_isolated"
    assert prop["workflow_run_id"] == "workflow_run_demo_11_3"
    assert prop["tirion_session_id"] == "sess_fake_1"
    assert prop["finding_id"] == root_finding.finding_id
    assert prop["status"] == "awaiting_approval"

    # Tampered handoff checksum fails closed
    tampered = json.loads(res_path.read_text(encoding="utf-8"))
    tampered["status"] = "failed"
    res_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="checksum mismatch"):
        cross_platform_handoff.finalize_cross_platform_tirion_handoff(
            request_path=req_path,
            result_path=res_path,
            task=task_doc,
            workspace=ws,
            settle_budget=False,
        )

    # Ensure untampered helper compute_integrity_sha256 remains importable & validated
    assert compute_integrity_sha256({"a": 1})


def test_cross_platform_handoff_hmac_authentication_and_tamper_rejection(tmp_path: Path) -> None:
    ws = devops_demo.create_container_devops_fixture(tmp_path / "demo-hmac", init_git=False)
    req_path = ws / "logs" / "tirion-handoff-request.json"
    res_path = ws / "logs" / "tirion-handoff-result.json"
    secret = "ephemeral-host-handoff-secret-xyz"

    req_env = cross_platform_handoff.prepare_cross_platform_tirion_handoff(
        workspace=ws,
        repo_id="devops-hmac-demo",
        task_id="ENG-HMAC-001",
        finding_id="FND-HMAC-001",
        workflow_run_id="workflow_hmac_001",
        session_id="sess-hmac-001",
        allowed_files=("Dockerfile",),
        instructions="Switch Dockerfile to non-root user.",
        issue_context_fenced="USER root detected",
        request_path=req_path,
        max_model_requests=6,
        reserve_budget=False,
        hmac_key=secret,
        require_hmac=True,
    )
    assert req_env["auth_scheme"] == "hmac-sha256"
    assert isinstance(req_env["auth_hmac_sha256"], str)
    assert secret not in req_path.read_text(encoding="utf-8")

    # Omitting HMAC key or using wrong key rejects even before worker runs
    class _NeverWorker:
        def run_task(self, request, *, manage_budget=True):
            raise AssertionError("Worker must not execute on unauthenticated handoff")

    with pytest.raises(PermissionError, match="HMAC"):
        cross_platform_handoff.execute_windows_tirion_handoff(
            request_path=req_path,
            workspace=ws,
            result_path=res_path,
            worker=_NeverWorker(),
            require_windows=False,
            require_hmac=True,
        )

    # Recomputing unkeyed SHA-256 after tampering does not defeat HMAC check
    raw = json.loads(req_path.read_text(encoding="utf-8"))
    raw["instructions"] = "Tampered prompt"
    raw["integrity_sha256"] = compute_integrity_sha256(raw)
    tampered_path = ws / "logs" / "tampered-req.json"
    tampered_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(PermissionError, match="HMAC"):
        cross_platform_handoff.execute_windows_tirion_handoff(
            request_path=tampered_path,
            workspace=ws,
            result_path=res_path,
            worker=_NeverWorker(),
            require_windows=False,
            hmac_key=secret,
            require_hmac=True,
        )


def test_isolated_tirion_home_binding_and_fail_closed_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NIGHTSHIFT_TIRION_HOME", raising=False)
    monkeypatch.delenv("TIRION_HOME", raising=False)

    # Missing isolated TIRION_HOME fails closed when required
    with pytest.raises(PermissionError, match="Dedicated isolated TIRION_HOME"):
        platform_compat.resolve_isolated_tirion_home(require=True)

    # Legacy ~/.tirion or AppData/Local/Tirion fallback is forbidden
    legacy_dir = tmp_path / "legacy-home" / ".tirion"
    (legacy_dir / "config").mkdir(parents=True)
    (legacy_dir / "auth").mkdir(parents=True)
    (legacy_dir / "config" / "user-settings.toml").write_text("schema_version = 1\n", encoding="utf-8")
    (legacy_dir / "auth" / "provider-credentials.json").write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path / "legacy-home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "legacy-home"))
    with pytest.raises(PermissionError, match="legacy Tirion credential home"):
        platform_compat.validate_tirion_home_dir(legacy_dir, forbid_legacy=True)

    # Missing auth store or overlapping workspace fails closed
    incomplete_dir = tmp_path / "incomplete-tirion"
    (incomplete_dir / "config").mkdir(parents=True)
    (incomplete_dir / "config" / "user-settings.toml").write_text("schema_version = 1\n", encoding="utf-8")
    with pytest.raises(PermissionError, match="missing required"):
        platform_compat.validate_tirion_home_dir(incomplete_dir)

    ws = devops_demo.create_container_devops_fixture(tmp_path / "ws-overlap", init_git=False)
    valid_home = _make_fake_isolated_tirion_home(tmp_path)
    assert (
        platform_compat.resolve_isolated_tirion_home(valid_home, require=True, forbidden_roots=(ws,))
        == valid_home.resolve()
    )
    with pytest.raises(PermissionError, match="overlap workspace"):
        platform_compat.resolve_isolated_tirion_home(ws, require=True, forbidden_roots=(ws,))

    # Symlinked TIRION_HOME fails closed
    link_dir = tmp_path / "symlink-tirion-home"
    try:
        link_dir.symlink_to(valid_home, target_is_directory=True)
    except OSError:
        pass
    else:
        with pytest.raises(PermissionError, match="non-symlink"):
            platform_compat.validate_tirion_home_dir(link_dir)

    # worker_child_env strips arbitrary TIRION_* secrets while binding only validated TIRION_HOME
    child_env = platform_compat.worker_child_env(
        {
            "PATH": "/usr/bin",
            "TIRION_GOOGLE_KEY": "secret-should-be-stripped",
            "GOOGLE_API_KEY": "secret-should-be-stripped",
            "TIRION_HOME": str(incomplete_dir),
        },
        tirion_home=valid_home,
    )
    assert child_env["NIGHTSHIFT_WORKER_CONTEXT"] == "1"
    assert child_env["TIRION_HOME"] == str(valid_home.resolve())
    assert "TIRION_GOOGLE_KEY" not in child_env
    assert "GOOGLE_API_KEY" not in child_env


def test_tirion_worker_forwards_explicit_tirion_home_and_rejects_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agents.contracts import ApprovedScope
    from integrations import tirion_worker

    monkeypatch.delenv("NIGHTSHIFT_TIRION_HOME", raising=False)
    monkeypatch.delenv("TIRION_HOME", raising=False)
    ws = devops_demo.create_container_devops_fixture(tmp_path / "demo-home-bind", init_git=False)
    fake_exe = tmp_path / "fake_tirion"
    fake_exe.write_text("stub", encoding="utf-8")
    monkeypatch.setattr(tirion_worker, "resolve_tirion_executable", lambda: fake_exe)
    monkeypatch.setattr(tirion_worker, "checkpoint", lambda: None)

    req = tirion_worker.TirionTaskRequest(
        task_id="ENG-HOME-001",
        session_id="sess-home-001",
        scope=ApprovedScope(
            workspace=str(ws),
            allowed_files=("Dockerfile",),
            allowed_operations=("read", "propose_patch"),
            requires_human_approval=True,
            approved_by_human=False,
        ),
        instructions="Switch container user to non-root.",
        max_model_requests=6,
        timeout_seconds=120,
    )
    with pytest.raises(PermissionError, match="Dedicated isolated TIRION_HOME"):
        tirion_worker.IsolatedTirionWorker(require_isolated_tirion_home=True).run_task(
            req, manage_budget=False
        )

    valid_home = _make_fake_isolated_tirion_home(tmp_path)
    captured_env: dict[str, str] = {}

    def _fake_run(command, *, cwd, env, timeout, check):
        captured_env.update(env)
        res_file = Path(command[command.index("--result-file") + 1])
        res_file.write_text(
            json.dumps(
                {
                    "session_id": "sess_home_ok",
                    "exit_classification": "success",
                    "exit_code": 0,
                    "outcome": {"status": "completed"},
                    "model_steps": 1,
                    "tools": {"calls": 1, "denials": 0},
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(tirion_worker, "run_process", _fake_run)
    out = tirion_worker.IsolatedTirionWorker(
        tirion_home=valid_home,
        require_isolated_tirion_home=True,
    ).run_task(req, manage_budget=False)
    assert out["isolated_tirion_home_bound"] is True
    assert captured_env["TIRION_HOME"] == str(valid_home.resolve())
    assert captured_env["NIGHTSHIFT_WORKER_CONTEXT"] == "1"


def test_cross_platform_handoff_cli_env_hmac_and_mismatch_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agents import omega_recovery_demo

    ws = devops_demo.create_container_devops_fixture(tmp_path / "demo-cli", init_git=False)
    valid_home = _make_fake_isolated_tirion_home(tmp_path)
    key_file = ws / "logs" / "handoff.key"
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text("cli-secret-key-material\n", encoding="utf-8")

    # Reject empty / invalid auth_key_file and support NIGHTSHIFT_HANDOFF_HMAC_KEY env
    empty_key = tmp_path / "empty.key"
    empty_key.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        cross_platform_handoff._resolve_hmac_secret(auth_key_file=empty_key)

    monkeypatch.setenv("NIGHTSHIFT_HANDOFF_HMAC_KEY", "env-secret-abc")
    assert cross_platform_handoff._resolve_hmac_secret() == b"env-secret-abc"
    monkeypatch.delenv("NIGHTSHIFT_HANDOFF_HMAC_KEY")

    req_path = ws / "logs" / "tirion-handoff-request.json"
    res_path = ws / "logs" / "tirion-handoff-result.json"
    cross_platform_handoff.prepare_cross_platform_tirion_handoff(
        workspace=ws,
        repo_id="demo-cli",
        task_id="ENG-CLI-001",
        finding_id="FND-CLI-001",
        workflow_run_id="wf-cli-001",
        session_id="sess-cli-001",
        allowed_files=("Dockerfile",),
        instructions="Switch Dockerfile user to non-root.",
        issue_context_fenced="USER root",
        request_path=req_path,
        max_model_requests=4,
        reserve_budget=False,
        auth_key_file=key_file,
        require_hmac=True,
    )

    monkeypatch.setattr(
        cross_platform_handoff.IsolatedTirionWorker,
        "run_task",
        lambda self, req, *, manage_budget=True: {
            "status": "unchanged",
            "exit_code": 0,
            "worker_pid": 4321,
            "started_at": "2026-12-21T20:00:00+00:00",
            "completed_at": "2026-12-21T20:00:01+00:00",
            "duration_seconds": 1.0,
            "tirion_meta": {"tirion_session_id": "sess_cli", "model_steps": 1},
            "validation": {"valid": True, "changed_files": [], "proposed_contents": {}, "diffs": {}, "diff_summary": {}},
        },
    )
    res_obj = cross_platform_handoff.execute_windows_tirion_handoff(
        request_path=req_path,
        workspace=ws,
        result_path=res_path,
        require_windows=False,
        auth_key_file=key_file,
        require_hmac=True,
        tirion_home=valid_home,
    )
    assert res_obj["status"] == "unchanged"
    assert res_obj["isolated_tirion_home_bound"] is True

    cli_res_path = ws / "logs" / "cli-res.json"
    with monkeypatch.context() as mp:
        mp.setattr(
            cross_platform_handoff,
            "execute_windows_tirion_handoff",
            lambda **kw: {**res_obj, "proposed_contents": {}},
        )
        rc = cross_platform_handoff.main(
            [
                "execute",
                "--request",
                str(req_path),
                "--workspace",
                str(ws),
                "--result",
                str(cli_res_path),
                "--auth-key-file",
                str(key_file),
                "--require-hmac",
                "--tirion-home",
                str(valid_home),
            ]
        )
        assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["status"] == "unchanged"

    # Tampered binding (task_id mismatch sealed with valid key) fails closed
    bad_res = json.loads(res_path.read_text(encoding="utf-8"))
    bad_res["task_id"] = "ENG-OTHER"
    bad_res = cross_platform_handoff._seal_envelope(bad_res, key_file.read_bytes().strip())
    bad_res_path = ws / "logs" / "bad-res.json"
    bad_res_path.write_text(json.dumps(bad_res), encoding="utf-8")
    with pytest.raises(ValueError, match="binding mismatch"):
        cross_platform_handoff.finalize_cross_platform_tirion_handoff(
            request_path=req_path,
            result_path=bad_res_path,
            task={"task_id": "ENG-CLI-001", "repo_id": "demo-cli", "allowed_files": ["Dockerfile"]},
            workspace=ws,
            settle_budget=False,
            auth_key_file=key_file,
            require_hmac=True,
        )

    # Also validate three-phase Omega recovery CLI & start/interrupt/resume with mocked Popen
    demo_dir = tmp_path / "omega-ptp-unit"
    demo_dir.mkdir()
    pub_ws = tmp_path / "pub-ws"
    pub_ws.mkdir()

    def _write_cp(cp_path: Path, seq: int, completed: list[str], next_nodes: list[str], run_id: str) -> None:
        cp_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schemaVersion": 1,
            "taskId": "OMEGA-PTP-UNIT",
            "workflowId": "nightops-engineering-workflow",
            "workflowRunId": run_id,
            "checkpointSequence": seq,
            "savedAt": "2026-12-21T20:00:00Z",
            "checkpoint": {
                "state": {"taskId": "OMEGA-PTP-UNIT"},
                "completedNodeIds": completed,
                "nextNodeIds": next_nodes,
                "superstep": seq,
            },
        }
        payload["integritySha256"] = compute_integrity_sha256(payload)
        cp_path.write_text(json.dumps(payload), encoding="utf-8")

    class _MockPopen:
        _next_pid = 9001

        def __init__(self, cmd, **kwargs):
            self.pid = _MockPopen._next_pid
            _MockPopen._next_pid += 1
            self.returncode = 0
            self._cmd = cmd
            ws_env = Path(kwargs["env"]["NIGHTSHIFT_WORKSPACE"])
            cp_path = ws_env / "logs" / "omega-checkpoints" / "OMEGA-PTP-UNIT.checkpoint.json"
            probe_log = ws_env / "logs" / "omega_probe_calls.jsonl"
            if "--mode" in cmd and cmd[cmd.index("--mode") + 1] == "dry-run":
                (ws_env / "logs" / "omega_ready_to_kill.flag").write_text("armed", encoding="utf-8")
                _write_cp(
                    cp_path,
                    5,
                    ["input", "inspect_evidence", "investigator_analyze", "developer_prepare", "tirion_worker"],
                    ["deterministic_tests"],
                    "wf_run_unit_1",
                )
                probe_log.write_text(
                    "\n".join(json.dumps({"action": a, "ppid": self.pid}) for a in ("inspect", "tirion")) + "\n",
                    encoding="utf-8",
                )
            else:
                _write_cp(
                    cp_path,
                    10,
                    [
                        "input",
                        "inspect_evidence",
                        "investigator_analyze",
                        "developer_prepare",
                        "tirion_worker",
                        "deterministic_tests",
                        "tester_summarize",
                        "security_review_gate",
                        "reviewer_evaluate",
                    ],
                    ["human_approval"],
                    "wf_run_unit_1",
                )
                with probe_log.open("a", encoding="utf-8") as fh:
                    fh.write("\n".join(json.dumps({"action": a, "ppid": self.pid}) for a in ("test", "review")) + "\n")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def poll(self):
            return None

        def communicate(self, timeout=None):
            return json.dumps({"ok": True, "status": "waiting", "workflowRunId": "wf_run_unit_1"}), ""

        def kill(self):
            return None

    monkeypatch.setattr(omega_recovery_demo.subprocess, "Popen", _MockPopen)
    monkeypatch.setattr(omega_recovery_demo, "_verify_owned_worker_process", lambda *a, **kw: None)
    monkeypatch.setattr(omega_recovery_demo, "_terminate_owned_pid", lambda pid, **kw: (-9, True))
    monkeypatch.setattr(omega_recovery_demo.os, "getpgid", lambda pid: pid, raising=False)

    assert omega_recovery_demo.main(["start", "--demo-dir", str(demo_dir), "--publish-workspace", str(pub_ws), "--task-id", "OMEGA-PTP-UNIT"]) == 0
    _ = capsys.readouterr().out
    assert omega_recovery_demo.main(["interrupt", "--demo-dir", str(demo_dir), "--publish-workspace", str(pub_ws)]) == 0
    _ = capsys.readouterr().out
    assert omega_recovery_demo.main(["resume", "--demo-dir", str(demo_dir), "--publish-workspace", str(pub_ws)]) == 0
    resumed = json.loads(capsys.readouterr().out)
    assert resumed["post_resume_sequence"] == 10
    assert resumed["no_duplicate_stage_execution"] is True


def test_tirion_worker_classifies_model_limit_and_preserves_incomplete_patch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agents.contracts import ApprovedScope
    from integrations import tirion_worker

    ws = devops_demo.create_container_devops_fixture(tmp_path / "demo-limit", init_git=False)
    fake_exe = tmp_path / "fake_tirion"
    fake_exe.write_text("stub", encoding="utf-8")
    monkeypatch.setattr(tirion_worker, "resolve_tirion_executable", lambda: fake_exe)
    monkeypatch.setattr(tirion_worker, "checkpoint", lambda: None)

    def _fake_run_process(command, *, cwd, env, timeout, check):
        res_idx = command.index("--result-file") + 1
        res_file = Path(command[res_idx])
        # Simulate Tirion writing a Dockerfile fix, then exhausting max-model-requests=6
        new_df = devops_demo.CONTAINER_BASELINE_DOCKERFILE.replace("USER root", "USER 1000:1000")
        (Path(cwd) / "Dockerfile").write_text(new_df, encoding="utf-8")
        res_file.write_text(
            json.dumps(
                {
                    "session_id": "sess_limit_test",
                    "exit_classification": "incomplete",
                    "exit_code": 1,
                    "outcome": {"status": "incomplete"},
                    "model_steps": 6,
                    "tools": {"calls": 5, "denials": 0},
                    "sandbox_degraded": False,
                }
            ),
            encoding="utf-8",
        )
        raise subprocess.CalledProcessError(1, command, stderr="max-model-requests reached")

    monkeypatch.setattr(tirion_worker, "run_process", _fake_run_process)

    req = tirion_worker.TirionTaskRequest(
        task_id="ENG-LIMIT-001",
        session_id="sess-limit-001",
        scope=ApprovedScope(
            workspace=str(ws),
            allowed_files=("Dockerfile",),
            allowed_operations=("read", "propose_patch"),
            requires_human_approval=True,
            approved_by_human=False,
        ),
        instructions="Switch container user to non-root.",
        max_model_requests=6,
        timeout_seconds=120,
    )
    out = tirion_worker.IsolatedTirionWorker().run_task(req, manage_budget=False)
    assert out["status"] == "failed"
    assert out["failure_category"] == "model_request_limit_exceeded"
    assert out["validation"]["changed_files"] == ["Dockerfile"]
    assert out["validation"]["incomplete_provenance"] is True
    assert "USER root" in (ws / "Dockerfile").read_text(encoding="utf-8")
