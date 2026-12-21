"""Security regression tests for Prompt 10 SonarQube Cloud findings and Python analysis config."""

from __future__ import annotations

import http.client
import json
import os
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

import export_run_evidence
import run_dashboard
from agents.pull_the_plug_demo import (
    REPO_ROOT,
    _worker_resume,
    _worker_step_1_and_hang,
    run_pull_the_plug_demo,
)
from agents.pull_the_plug_demo import main as ptp_main
from agents.session_accounting import finish_session_record, start_session_record
from integrations import omega_bridge, tirion
from integrations.process import run_process


def test_finding1_dashboard_xss_content_type_headers_and_symlink_boundaries(
    tmp_path: Path,
) -> None:
    from agents.workflow_state import compute_integrity_sha256

    ws = tmp_path / "dash_sec_ws"
    (ws / "logs" / "omega-checkpoints").mkdir(parents=True)
    (ws / "tasks").mkdir(parents=True)
    (ws / "logs" / "events.jsonl").write_text(
        json.dumps(
            {
                "timestamp": "2026-12-21T12:00:00+00:00",
                "task_id": "Q-XSS",
                "event": "task_checked",
                "agent": "reviewer",
                "details": "<img src=x onerror=alert(1)>",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (ws / "tasks" / "queue.json").write_text("[]", encoding="utf-8")

    # Malicious script payload inside a signed Omega checkpoint (Issue A flow)
    cp_env = {
        "schemaVersion": 1,
        "taskId": "TASK-XSS",
        "sessionId": "sess-xss",
        "workflowId": "wf",
        "workflowVersion": "1.0.0",
        "workflowRunId": "run-<script>alert(1)</script>",
        "checkpointSequence": 2,
        "checkpoint": {
            "phase": "after_superstep",
            "superstep": 1,
            "completedNodeIds": ["<svg/onload=alert(1)>"],
            "nextNodeIds": ["final"],
            "state": {"input": {"taskId": "TASK-XSS"}},
        },
    }
    cp_env["integritySha256"] = compute_integrity_sha256(cp_env)
    (ws / "logs" / "omega-checkpoints" / "TASK-XSS.checkpoint.json").write_text(
        json.dumps(cp_env), encoding="utf-8"
    )
    if os.name == "posix":
        (ws / "logs" / "omega-checkpoints" / "LINK.checkpoint.json").symlink_to(
            tmp_path / "secret.txt"
        )

    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "index.html").write_text("<html><body>NIGHTOPS</body></html>", encoding="utf-8")
    (assets / "styles.css").write_text("body { color: #fff; }", encoding="utf-8")
    secret_target = tmp_path / "secret.txt"
    secret_target.write_text("<script>alert(9)</script>", encoding="utf-8")

    if os.name == "posix":
        (assets / "app.js").symlink_to(secret_target)

    srv = run_dashboard.create_dashboard_server(
        host="127.0.0.1",
        port=0,
        workspace=ws,
        assets_dir=assets,
        allow_preview=False,
    )
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        for ep in ("/api/snapshot", "/api/health", "/api/morning-report"):
            with urlopen(f"{base}{ep}", timeout=5) as resp:
                raw_body = resp.read().decode("utf-8")
                assert "&lt;" not in raw_body
                parsed_json = json.loads(raw_body)
                assert isinstance(parsed_json, dict)
                assert resp.headers.get("Content-Type") == "application/json; charset=utf-8"
                assert resp.headers.get("X-Content-Type-Options") == "nosniff"
                assert resp.headers.get("X-Download-Options") == "noopen"
                assert resp.headers.get("X-Frame-Options") == "DENY"
                assert "script-src 'self'" in (
                    resp.headers.get("Content-Security-Policy") or ""
                )
                if ep == "/api/snapshot":
                    latest_cp = parsed_json["recovery_center"]["latest_checkpoint"]
                    assert latest_cp["workflow_run_id"] == "run-<script>alert(1)</script>"
                    assert latest_cp["completed_node_ids"] == ["<svg/onload=alert(1)>"]
                    assert parsed_json["recent_activity"][0]["details"] == "<img src=x onerror=alert(1)>"
                    if os.name == "posix":
                        assert "LINK.checkpoint.json" in (
                            parsed_json["diagnostics"]["corrupt_checkpoints"]
                        )

        # Unexpected morning-report format rejected with 400
        with pytest.raises(HTTPError) as fmt_exc:
            urlopen(f"{base}/api/morning-report?format=html", timeout=5)
        assert fmt_exc.value.code == 400

        # Symlinked static asset must never be served
        if os.name == "posix":
            with pytest.raises(HTTPError) as sym_exc:
                urlopen(f"{base}/app.js", timeout=5)
            assert sym_exc.value.code == 404

        # Verify HEAD preserves response headers cleanly with zero body
        with urlopen(Request(f"{base}/index.html", method="HEAD"), timeout=5) as resp:
            assert resp.status == 200
            assert resp.read() == b""
            assert resp.headers.get("Content-Type") == "text/html; charset=utf-8"

        # CRLF, HTML/JS in _write_bytes, or JSON in _write_static_asset rejected strictly
        handler = object.__new__(run_dashboard.DashboardRequestHandler)
        for bad_api_ct in ("image/svg+xml", "text/html; charset=utf-8", "text/javascript; charset=utf-8"):
            with pytest.raises(ValueError):
                handler._write_bytes(200, b"<svg/>", bad_api_ct)
        with pytest.raises(ValueError):
            handler._write_static_asset(200, b"{}", "application/json; charset=utf-8")
        with pytest.raises(ValueError):
            handler._write_bytes(
                200,
                b"{}",
                "application/json; charset=utf-8",
                extra_headers={"X-Test": "bad\r\nInjected: true"},
            )

        # Unknown static routes remain 404 / traversal stays 400
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/secret.txt", headers={"Host": f"127.0.0.1:{port}"})
        r = conn.getresponse()
        r.read()
        assert r.status == 404
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=3)


def test_findings2_and_3_pull_the_plug_path_traversal_and_symlink_blocks(
    tmp_path: Path,
) -> None:
    iso = tmp_path / "isolated_demo"
    iso.mkdir()

    # Invalid task_id traversal attempts fail closed
    for bad_tid in ("../escape", "bad/slash", r"bad\backslash", ".hidden", "task\x00x", ""):
        with pytest.raises(ValueError):
            _worker_step_1_and_hang(iso, bad_tid)
        with pytest.raises(ValueError):
            _worker_resume(iso, bad_tid)
        with pytest.raises(ValueError):
            run_pull_the_plug_demo(iso, task_id=bad_tid)
        assert ptp_main(["--crash-phase", str(iso), bad_tid]) == 2

    # Repository / git workspaces rejected to prevent demo mutating source repo
    git_ws = tmp_path / "repo_ws"
    (git_ws / ".git").mkdir(parents=True)
    with pytest.raises(PermissionError):
        _worker_step_1_and_hang(git_ws, "DEMO-1")
    with pytest.raises(PermissionError):
        _worker_step_1_and_hang(REPO_ROOT, "DEMO-1")

    # Traversal tokens in workspace path rejected
    with pytest.raises(PermissionError):
        _worker_step_1_and_hang(iso / ".." / "isolated_demo", "DEMO-1")

    # Symlinked child logs directory rejected
    if os.name == "posix":
        ext_dir = tmp_path / "outside"
        ext_dir.mkdir()
        (iso / "logs").symlink_to(ext_dir)
        with pytest.raises(PermissionError):
            _worker_step_1_and_hang(iso, "DEMO-1")


def test_finding4_export_run_evidence_traversal_and_final_run_protection(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "exp_ws"
    (ws / "logs").mkdir(parents=True)
    (ws / "runs" / "final-run").mkdir(parents=True)
    sentinel = ws / "runs" / "final-run" / "evidence-manifest.json"
    sentinel.write_text('{"protected": true}', encoding="utf-8")

    sess = start_session_record(
        mode="offline",
        configured_duration_seconds=180,
        workspace=ws,
        session_id="sess-sec-exp-1",
    )
    finish_session_record(
        session_id=sess["session_id"],
        completion_reason="execution_window_elapsed",
        workspace=ws,
    )

    # 1. Invalid session_id traversal patterns rejected
    for bad_sid in ("../bad", "sess/sub", r"sess\sub", "sess\x00x", ""):
        with pytest.raises(ValueError):
            export_run_evidence.export_session_evidence(
                session_id=bad_sid,
                workspace=ws,
                out_dir=tmp_path / "out",
            )
        assert (
            export_run_evidence.main(
                ["--session-id", bad_sid, "--workspace", str(ws), "--out-dir", str(tmp_path / "out")]
            )
            == 1
        )

    # 2. Cannot overwrite runs/final-run (workspace or authoritative ROOT)
    with pytest.raises(PermissionError):
        export_run_evidence.export_session_evidence(
            session_id="sess-sec-exp-1",
            workspace=ws,
            out_dir=ws / "runs" / "final-run",
        )
    assert sentinel.read_text(encoding="utf-8") == '{"protected": true}'

    # 3. Cannot write into source, logs, .git, or workspace root
    for bad_out in (
        ws,
        ws / "agents",
        ws / "logs",
        ws / ".." / "escape",
        tmp_path / ".git" / "x",
    ):
        with pytest.raises(PermissionError):
            export_run_evidence.export_session_evidence(
                session_id="sess-sec-exp-1",
                workspace=ws,
                out_dir=bad_out,
            )

    # 4. Symlinked target file inside valid out_dir fails closed
    valid_out = tmp_path / "valid_bundle"
    valid_out.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("do-not-overwrite", encoding="utf-8")
    if os.name == "posix":
        (valid_out / "execution-summary.md").symlink_to(secret)
        with pytest.raises(PermissionError):
            export_run_evidence.export_session_evidence(
                session_id="sess-sec-exp-1",
                workspace=ws,
                out_dir=valid_out,
            )
        assert secret.read_text(encoding="utf-8") == "do-not-overwrite"

    # 5. Legitimate named in-repo runs/<name> export works without touching final-run
    smoke_out = ws / "runs" / "smoke-bundle"
    manifest = export_run_evidence.export_session_evidence(
        session_id="sess-sec-exp-1",
        workspace=ws,
        out_dir=smoke_out,
    )
    assert manifest["session_id"] == "sess-sec-exp-1"
    assert (smoke_out / "evidence-manifest.json").is_file()


def test_finding5_run_process_command_and_argument_injection_blocks(
    tmp_path: Path,
) -> None:
    # 1. Shell, executable override, empty/non-list, NUL/newline injection rejected
    with pytest.raises(PermissionError):
        run_process([sys.executable, "-c", "print(1)"], shell=True)
    with pytest.raises(PermissionError):
        run_process([sys.executable, "-c", "print(1)"], executable="/bin/sh")
    with pytest.raises(ValueError):
        run_process("echo unsafe")
    with pytest.raises(ValueError):
        run_process([sys.executable, "-c", "print(1\x00)"])
    with pytest.raises(TypeError):
        run_process([sys.executable, 123])  # type: ignore[list-item]

    # 2. Unauthorized executables blocked
    for bad_cmd in (
        ["sh", "-c", "id"],
        ["bash", "-lc", "id"],
        ["cmd", "/c", "echo hi"],
        ["powershell", "-Command", "Write-Host 1"],
        ["curl", "https://example.com"],
    ):
        with pytest.raises(PermissionError):
            run_process(bad_cmd)

    # 3. Argument injection blocked across allowlisted binaries
    bad_arg_cmds = [
        [sys.executable, "-m", "http.server", "8080"],
        [sys.executable, "-m", "ruff", "check", "--", "-evil.py"],
        [sys.executable, "-m", "ruff", "check", "--config=/tmp/evil.toml"],
        [sys.executable, "-m", "pytest", "-o", "addopts=--version"],
        ["git", "-C", str(tmp_path), "clone", "https://example.com/repo.git"],
        ["git", "-C", str(tmp_path), "-c", "core.fsmonitor=id", "status"],
        ["git", "--upload-pack=evil", "status"],
        ["node", "-e", "console.log(1)"],
        ["node", str(tmp_path / "other.js")],
        ["pysonar", "--help"],
        ["omega", "run", "--input", "hello"],
        ["tirion", "--mode", "build", "--prompt", "hello"],
    ]
    for bad in bad_arg_cmds:
        with pytest.raises(PermissionError):
            run_process(bad)

    # 4. Caller trust boundaries reject leading option flags
    with pytest.raises(ValueError):
        tirion.run_tirion("--shell-sandbox=none")
    with pytest.raises(ValueError):
        tirion.build_coding_command(tmp_path, "--help")
    with pytest.raises(ValueError):
        omega_bridge.run_omega_coordinated_workflow("--mode", "desc", workspace=tmp_path)

    # Verify normalized description starting with "-" never injects a CLI flag
    (tmp_path / "logs").mkdir(exist_ok=True)
    with (
        patch.object(omega_bridge, "inspect_omega_runtime", return_value={
            "node_executable": "node",
            "ready": True,
        }),
        patch.object(
            omega_bridge,
            "run_process",
            return_value=SimpleNamespace(
                stdout=json.dumps(
                    {
                        "ok": True,
                        "mode": "dry-run",
                        "taskId": "T1",
                        "workflowRunId": "wf1",
                        "status": "waiting",
                        "steps": [],
                    }
                )
            ),
        ) as proc_mock,
    ):
        omega_bridge.run_omega_coordinated_workflow(
            "T1",
            "--malicious-flag",
            workspace=tmp_path,
        )
        sent_cmd = proc_mock.call_args.args[0]
        desc_idx = sent_cmd.index("--description") + 1
        assert not sent_cmd[desc_idx].startswith("-")

    # 5. Legitimate command shapes pass _validate_command with trusted binaries
    from integrations.process import _validate_command

    repo_root = REPO_ROOT
    assert Path(_validate_command(["pysonar"])[0]).name == "pysonar"
    assert Path(_validate_command(["omega", "--version"])[0]).name == "omega"
    assert _validate_command(["omega", "--version"])[1:] == ["--version"]
    assert Path(_validate_command(["tirion", "--version"])[0]).name == "tirion"
    assert Path(_validate_command(["node", "--version"])[0]).name == "node"
    git_validated = _validate_command(["git", "-C", str(repo_root), "rev-parse", "HEAD"])
    assert Path(git_validated[0]).name == "git" and git_validated[1:] == [
        "-C",
        str(repo_root),
        "rev-parse",
        "HEAD",
    ]
    ruff_validated = _validate_command(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--output-format",
            "json",
            "--select",
            "TRY004",
            "--stdin-filename",
            "agents/safety.py",
            "-",
        ]
    )
    assert ruff_validated[:4] == [sys.executable, "-m", "ruff", "check"]
    pytest_validated = _validate_command(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "--cov=agents",
            "--cov-report=xml",
        ]
    )
    assert pytest_validated[:3] == [sys.executable, "-m", "pytest"]
    omega_script = str(repo_root / "omega_runtime" / "nightops_workflow.mjs")
    assert _validate_command(
        [
            "node",
            omega_script,
            "--mode",
            "dry-run",
            "--task-id",
            "TASK-1",
            "--description",
            "Inspect repo",
            "--approved-file",
            "agents/safety.py",
            "--query-sonar",
        ]
    )[1] == omega_script

    # 6. Reject untrusted explicit binary paths & unsafe node --python / --checkpoint overrides
    for bad_exe in (
        ["/tmp/attacker/git", "status", "--porcelain"],
        ["/tmp/attacker/node", "--version"],
        ["/tmp/attacker/python", "-c", "print(1)"],
        ["/tmp/attacker/tirion", "--version"],
        ["/tmp/attacker/omega", "--version"],
        ["/tmp/attacker/pysonar"],
        ["node", omega_script, "--python", "/bin/sh"],
        ["node", omega_script, "--checkpoint", "../escape.json"],
        ["node", omega_script, "--checkpoint", "not_json.txt"],
        ["node", omega_script, "--description", "x" * 501],
    ):
        with pytest.raises(PermissionError):
            _validate_command(bad_exe)


def test_finding5_validator_exhaustive_branches(tmp_path: Path) -> None:
    from integrations.process import _validate_command

    omega_script = str(REPO_ROOT / "omega_runtime" / "nightops_workflow.mjs")
    script_file = tmp_path / "helper.py"
    script_file.write_text("print(1)\n", encoding="utf-8")

    # Valid Tirion build command & Omega run command
    valid_tirion = [
        "tirion",
        "--cd",
        str(tmp_path),
        "--mode",
        "build",
        "--access",
        "workspace",
        "--shell-sandbox",
        "required",
        "--no-subagents",
        "--no-memory-auto-save",
        "--allow-tool",
        "read_slice",
        "--deny-tool",
        "shell",
        "--prompt-permission-mode",
        "fail-on-ask",
        "--max-model-requests",
        "4",
        "--timeout",
        "60",
        "--format",
        "result-json",
        "--result-file",
        str(tmp_path / "res.json"),
        "--prompt",
        "@prompt.txt",
    ]
    assert _validate_command(valid_tirion)[0] == "tirion"

    valid_omega = [
        "omega",
        "run",
        "--spec",
        "specs/omega.agent.json",
        "--backend",
        "google",
        "--model",
        "gemini-3.5-flash-lite",
        "--no-mcp",
        "--no-learned-skills",
        "--no-route-policy",
        "--no-context-repair-policy",
        "--input",
        "Analyze task",
    ]
    omega_valid_cmd = _validate_command(valid_omega)
    assert Path(omega_valid_cmd[0]).name == "omega" and omega_valid_cmd[1] == "run"
    assert (
        _validate_command(["git", "-C", str(REPO_ROOT), "rev-parse", "--abbrev-ref", "HEAD"])[-1]
        == "HEAD"
    )
    assert (
        _validate_command(["git", "-C", str(REPO_ROOT), "status", "--porcelain"])[-1]
        == "--porcelain"
    )
    assert _validate_command([sys.executable, str(script_file)]) == [
        sys.executable,
        str(script_file),
    ]
    ruff_with_term = _validate_command(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--fix-only",
            "--no-unsafe-fixes",
            "agents/a.py",
        ]
    )
    assert ruff_with_term[-2:] == ["--", "agents/a.py"]
    assert _validate_command(
        [sys.executable, "-m", "pytest", "-q", f"--cov-report=xml:{tmp_path / 'cov.xml'}"]
    )[1:3] == ["-m", "pytest"]

    tirion_guard = ["--shell-sandbox", "required", "--no-subagents"]
    omega_guard = [
        "--no-mcp",
        "--no-learned-skills",
        "--no-route-policy",
        "--no-context-repair-policy",
    ]
    # Reject invalid sub-branches cleanly
    perm_failures = [
        ["-bad"],
        [sys.executable],
        [sys.executable, "-m", "ruff", "format", "."],
        [sys.executable, "-m", "ruff", "check", "--output-format", "html"],
        [sys.executable, "-m", "ruff", "check", "--select", "bad;rule"],
        [sys.executable, "-m", "pytest", "-q", "--cov=bad/mod"],
        [sys.executable, "-c", "print(1)", "extra"],
        [sys.executable, str(tmp_path / "missing.py")],
        ["git", "-C", "-bad", "status", "--porcelain"],
        ["node"],
        ["node", omega_script, "--unknown"],
        ["node", omega_script, "--mode"],
        ["node", omega_script, "--task-id", "-evil"],
        ["node", omega_script, "--python", "-c"],
        ["node", omega_script, "--description", "-flag"],
        ["tirion", "--badflag", "x"],
        [
            "tirion",
            "--shell-sandbox",
            "disabled",
            "--no-subagents",
            "--prompt-permission-mode",
            "fail-on-ask",
        ],
        ["tirion", *tirion_guard, "--prompt-permission-mode", "auto"],
        ["tirion", *tirion_guard, "--prompt-permission-mode", "fail-on-ask", "--allow-tool", "shell"],
        ["tirion", *tirion_guard, "--prompt-permission-mode", "fail-on-ask", "--mode", "free"],
        ["tirion", *tirion_guard, "--prompt-permission-mode", "fail-on-ask", "--access", "full"],
        ["omega", "chat"],
        ["omega", "run", "--badflag", "1"],
        ["omega", "run", *omega_guard, "--input", "-evil"],
        ["omega", "run", "--no-mcp", "--input", "ok"],
    ]
    for cmd in perm_failures:
        with pytest.raises((PermissionError, ValueError)):
            _validate_command(cmd)

    with pytest.raises(ValueError):
        run_process([sys.executable, "-c", "print(1)"], cwd=tmp_path / "nonexistent_dir")
    with pytest.raises(ValueError):
        _validate_command([sys.executable, "-m", "ruff", "check", "--stdin-filename"])
    with pytest.raises(ValueError):
        _validate_command(["node", omega_script, "--mode", "badmode"])
    with pytest.raises(ValueError):
        _validate_command(["tirion", "--timeout", "abc"])
    with pytest.raises(ValueError):
        _validate_command(["tirion", "--cd"])
    with pytest.raises(ValueError):
        _validate_command(["omega", "run", "--input"])


def test_phase_c_sonar_properties_python_version_and_cloud_workflow() -> None:
    root = Path(__file__).resolve().parent.parent
    props = (root / "sonar-project.properties").read_text(encoding="utf-8")
    assert "sonar.python.version=3.12" in props
    assert "sonar.host.url=http://localhost:9000" in props
    assert "sonar.qualitygate.wait=true" in props
    assert "sonar.qualitygate.timeout=300" in props
    assert "sonar.python.coverage.reportPaths=coverage.xml" in props

    wf = (root / ".github" / "workflows" / "sonarcloud.yml").read_text(encoding="utf-8")
    assert "SonarSource/sonarqube-scan-action@v6" in wf
    assert "-Dsonar.region=us" in wf
    assert "SONAR_HOST_URL" not in wf
