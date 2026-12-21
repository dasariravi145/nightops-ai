"""Offline regression tests for Prompt 11.2 practical DevOps, security, and QA automation."""

from __future__ import annotations

import json
import os
import subprocess
import time
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import pytest

from agents import devops_analyzer, devops_demo
from agents.dashboard_contracts import build_command_center_snapshot
from agents.discovery import run_engineering_discovery
from agents.issue_prioritizer import EngineeringTaskProposal, RiskClassification
from agents.proposals import ProposalLifecycleError, apply_human_decision, load_proposals_index
from agents.quality_pipeline import QualityGatePipeline
from agents.repo_onboarding import RepositoryOnboardingError, onboard_repository
from integrations import process as proc_mod
from run_dashboard import create_dashboard_server


def test_dockerfile_analyzer_distinguishes_root_nonroot_compose_and_unverified(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "df-repo"
    repo.mkdir()

    # 1. Explicit USER root -> confirmed_finding
    df_root = repo / "Dockerfile"
    df_root.write_text("FROM python:3.12-slim\nUSER root\nCMD [\"python\", \"app.py\"]\n", encoding="utf-8")
    f_root = devops_analyzer.analyze_dockerfile(
        repo, df_root, repo_id="df-repo", baseline_commit="abc123"
    )
    assert any(
        f.rule_id == "DEVOPS_DOCKERFILE_ROOT_USER" and f.classification == "confirmed_finding"
        for f in f_root
    )

    # 2. Compose user override suppresses false-positive root finding
    f_compose_ok = devops_analyzer.analyze_dockerfile(
        repo,
        df_root,
        repo_id="df-repo",
        baseline_commit="abc123",
        compose_services={"app": {"user": "1000:1000"}},
    )
    assert not any(f.rule_id == "DEVOPS_DOCKERFILE_ROOT_USER" for f in f_compose_ok)

    # 3. Nonroot distroless base image without USER -> no false vulnerability
    df_distroless = repo / "Dockerfile.nonroot"
    df_distroless.write_text(
        "FROM gcr.io/distroless/python3-debian12:nonroot\nCMD [\"app.py\"]\n",
        encoding="utf-8",
    )
    f_dist = devops_analyzer.analyze_dockerfile(
        repo, df_distroless, repo_id="df-repo", baseline_commit="abc123"
    )
    assert not any(f.classification == "confirmed_finding" for f in f_dist)

    # 4. Unknown custom base without USER -> unverified_suspicion (manual review), NOT confirmed vuln
    df_unknown = repo / "Dockerfile.custom"
    df_unknown.write_text("FROM registry.internal/custom-app:1.2.3\nCMD [\"run\"]\n", encoding="utf-8")
    f_unk = devops_analyzer.analyze_dockerfile(
        repo, df_unknown, repo_id="df-repo", baseline_commit="abc123"
    )
    assert any(
        f.rule_id == "DEVOPS_DOCKERFILE_REVIEW_USER" and f.classification == "unverified_suspicion"
        for f in f_unk
    )

    # 5. Literal Dockerfile secret default redacted in evidence_ref
    df_sec = repo / "Dockerfile.secret"
    df_sec.write_text(
        "FROM gcr.io/distroless/static-debian12:nonroot\nENV API_KEY=super_literal_secret_987654\n",
        encoding="utf-8",
    )
    f_sec = devops_analyzer.analyze_dockerfile(
        repo, df_sec, repo_id="df-repo", baseline_commit="abc123"
    )
    sec_hit = next(f for f in f_sec if f.rule_id == "DEVOPS_DOCKERFILE_SECRET_ARG_ENV")
    assert "super_literal_secret" not in sec_hit.evidence_ref
    assert "[REDACTED]" in sec_hit.evidence_ref


def test_compose_and_cicd_analyzers_detect_risks_and_redacted_secrets(tmp_path: Path) -> None:
    repo = tmp_path / "ops-repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    compose = repo / "compose.yaml"
    compose.write_text(
        """services:
  web:
    image: python:3.12-slim
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "8080:8080"
""",
        encoding="utf-8",
    )
    wf = repo / ".github" / "workflows" / "pr.yml"
    wf.write_text(
        """name: PR Check
permissions: write-all
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
""",
        encoding="utf-8",
    )
    (repo / "app_cfg.py").write_text('LEAK = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")

    c_findings, _ = devops_analyzer.analyze_compose_file(
        repo,
        compose,
        repo_id="ops-repo",
        baseline_commit=None,
        docker_env={"cli_available": False, "compose_available": False, "daemon_available": False},
    )
    c_rules = {f.rule_id for f in c_findings}
    assert {
        "DEVOPS_COMPOSE_PRIVILEGED",
        "DEVOPS_COMPOSE_UNSAFE_MOUNT",
        "DEVOPS_COMPOSE_PUBLIC_PORT",
        "DEVOPS_COMPOSE_CAPABILITIES",
    } <= c_rules

    ci_findings = devops_analyzer.analyze_cicd_workflows(
        repo, repo_id="ops-repo", baseline_commit=None
    )
    ci_rules = {f.rule_id for f in ci_findings}
    assert {
        "CICD_EXCESSIVE_PERMISSIONS",
        "CICD_UNTRUSTED_EXPRESSION",
        "CICD_MISSING_QA_GATES",
    } <= ci_rules

    sec_findings = devops_analyzer.scan_repository_secrets(
        repo, repo_id="ops-repo", baseline_commit=None
    )
    assert len(sec_findings) == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in sec_findings[0].evidence_ref
    assert "[REDACTED]" in sec_findings[0].evidence_ref


def test_onboarding_and_docker_command_validation_enforce_isolation(tmp_path: Path) -> None:
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository("https://github.com/example/repo.git", repo_id="bad-url")
    with pytest.raises(RepositoryOnboardingError):
        onboard_repository(str(tmp_path / ".." / "escape"), repo_id="bad-trav")

    if os.name == "posix":
        from shutil import which

        docker_bin = which("docker")
        if docker_bin:
            cmd = proc_mod._validate_command(
                [docker_bin, "compose", "-f", "compose.yaml", "config", "--quiet"]
            )
            assert cmd[1:] == ["compose", "-f", "compose.yaml", "config", "--quiet"]
            with pytest.raises(PermissionError):
                proc_mod._validate_command([docker_bin, "run", "--privileged", "alpine"])


def test_quality_gate_pipeline_updates_proposals_index_and_diff_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "qp-repo"
    (ws / "agents").mkdir(parents=True)
    (ws / "tests").mkdir()
    (ws / "logs").mkdir()
    (ws / "pyproject.toml").write_text('[project]\nname="qp"\nversion="0.1.0"\n', encoding="utf-8")
    mod = ws / "agents" / "sample.py"
    mod.write_text("VALUE = 1\n", encoding="utf-8")

    class _FakeWorker:
        def run_task(self, request):
            return {
                "status": "implemented",
                "validation": {
                    "valid": True,
                    "changed_files": ["agents/sample.py"],
                    "proposed_contents": {"agents/sample.py": "VALUE = 2\n"},
                    "baseline_hashes": {"agents/sample.py": "basehash"},
                    "proposed_hashes": {"agents/sample.py": "prophash"},
                    "diffs": {"agents/sample.py": "--- a/agents/sample.py\n+++ b/agents/sample.py\n-VALUE = 1\n+VALUE = 2\n"},
                    "diff_summary": {"files_changed": 1},
                    "review": {"status": "review_passed", "findings": []},
                },
            }

    class _FakeTester:
        def run_checks(self, root):
            return {
                "status": "passed",
                "results": {
                    "pytest": {"passed": True, "exit_code": 0},
                    "ruff": {"passed": True, "exit_code": 0},
                },
            }

    class _FakeSonar:
        def analyze(self, token=None):
            return {"status": "passed", "exit_code": 0}

        def fetch_quality_gate(self, token=None):
            return {"status": "passed", "passed": True, "raw_status": "OK", "conditions": []}

    monkeypatch.setattr("agents.quality_pipeline.unified_budget_status", lambda: {"operating_mode": "degraded_deterministic"})
    monkeypatch.setattr("agents.quality_pipeline.record_structured_event", lambda **kw: None)

    pipe = QualityGatePipeline(
        workspace=ws,
        worker=_FakeWorker(),
        tester=_FakeTester(),
        sonar_adapter=_FakeSonar(),
        proposals_dir=ws / "logs" / "change-proposals",
    )
    prop = EngineeringTaskProposal(
        task_id="SONAR-42",
        title="Fix sample constant",
        issue_ids=("ISSUE-42",),
        allowed_files=("agents/sample.py",),
        description_fenced="Fix sample constant in agents/sample.py",
        max_files=1,
        priority_score=80,
        risk=RiskClassification(
            risk_level="low",
            category="lint_defect",
            requires_human_approval=True,
            auto_selectable=True,
            reasons=("test fixture",),
        ),
    )
    out = pipe.run(
        prop,
        session_id="sess-qp-42",
        instructions="Update VALUE to 2",
        apply_changes=False,
        approved_by_human=False,
        run_sonar_scan=True,
    )
    assert out["status"] == "awaiting_human_approval"
    idx = load_proposals_index(ws / "logs" / "proposals-index.json")
    assert idx["proposals"]
    pid = out["stage_results"]["human_review_readiness"]["proposal_id"]
    assert pid in idx["proposals"]
    assert idx["proposals"][pid]["changed_files"] == ["agents/sample.py"]

    snap = build_command_center_snapshot(ws)
    t_row = next(t for t in snap["tasks"] if t["task_id"] == "SONAR-42")
    assert t_row["remediation_source"] == "tirion_isolated"
    assert t_row["finding_id"] == "ISSUE-42"
    assert "agents/sample.py" in t_row["proposal_summary"]["diff_preview"]


def test_isolated_devops_fixture_workflow_approval_binding_and_stale_rejection(
    tmp_path: Path,
) -> None:
    demo_dir = tmp_path / "devops-demo-ws"
    res = devops_demo.run_isolated_devops_demonstration(demo_dir, run_omega=False)

    assert res["is_demonstration_fixture"] is True
    assert "DEVOPS_DOCKERFILE_ROOT_USER" in res["discovered_rule_ids"]
    assert res["proposal_status"] == "awaiting_approval"
    assert res["proposal_indexed"] is True
    assert res["remediation_source"] == "offline_deterministic_fixture"
    assert "USER 1000:1000" in res["unified_diff"]
    assert res["verification_results"]["status"] == "passed"
    assert res["wrong_repo_binding_rejected"] is True
    assert res["original_dockerfile_preserved_as_root"] is True

    # Stale baseline modification must reject approval and mark proposal stale
    df = demo_dir / "Dockerfile"
    df.write_text(df.read_text(encoding="utf-8") + "# drifted\n", encoding="utf-8")
    with pytest.raises(ProposalLifecycleError, match="drifted"):
        apply_human_decision(
            proposal_id=res["proposal_id"],
            decision="approve",
            actor="ravi",
            expected_repo_id="devops-demo-fixture",
            repo_root=demo_dir,
            proposals_dir=demo_dir / "logs" / "change-proposals",
            index_file=demo_dir / "logs" / "proposals-index.json",
            lock_path=demo_dir / "logs" / "proposals.lock",
        )


def test_dashboard_http_serves_devops_findings_and_preserves_readonly_contract(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "dash-devops"
    (ws / ".github" / "workflows").mkdir(parents=True)
    (ws / "logs").mkdir(parents=True)
    (ws / "Dockerfile").write_text("FROM python:3.12-slim\nUSER root\n", encoding="utf-8")
    run_engineering_discovery(
        ws,
        repo_id="dash-devops",
        probe_sonar=False,
        run_fs_checks=False,
        findings_file=ws / "logs" / "findings.json",
        backlog_file=ws / "logs" / "backlog.json",
        lock_path=ws / "logs" / "backlog.lock",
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
        snap = json.loads(resp.read().decode("utf-8"))
        custom = snap["security_and_quality"]["custom_security_checks"]
        assert custom["confirmed_count"] >= 1
        assert snap["security_and_quality"]["sonar_local"]["status"] == "unavailable"
        assert len(snap["morning_report"]["devops_findings"]) >= 1
    finally:
        server.shutdown()
        server.server_close()


def test_dockerfile_env_arg_secret_parser_cases_redaction_and_long_input(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "df-secret-parser"
    repo.mkdir()
    df = repo / "Dockerfile"
    literal_secret = "tok_live_should_never_leak_987654"
    adversarial_name = "A" * 40_000
    adversarial_ws = " " * 20_000
    df.write_text(
        "\n".join(
            [
                "FROM python:3.12-slim",
                "USER 1000:1000",
                # Equals-separated and whitespace-separated sensitive variables
                f"ENV SERVICE_TOKEN={literal_secret}",
                f'ARG db_password = "{literal_secret}"',
                f"env ApI_SeCrEt {literal_secret}",
                f"aRg API-KEY={literal_secret}",
                f"ARG PRIVATE_KEY={literal_secret}",
                # Safe non-sensitive, placeholders, booleans, empty, malformed
                "ENV APP_PORT=8080",
                "ARG LOG_LEVEL info",
                "ENV RUNTIME_TOKEN=$INJECTED_TOKEN",
                "ARG API_KEY=${RUNTIME_API_KEY}",
                "ARG FEATURE_SECRET_MODE=true",
                "ENV ALLOW_TOKEN_AUTH=false",
                "ENV DEBUG_TOKEN=1",
                "ARG EMPTY_SECRET=",
                "ARG UNBOUND_SECRET",
                "ENV =orphaned_equals",
                "ENV   ",
                f"ENV {adversarial_name} foo=bar",
                f"ENV NOT_A_CREDENTIAL{adversarial_ws}plain_value",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    t0 = time.monotonic()
    findings = devops_analyzer.analyze_dockerfile(repo, df, repo_id="df-secret-parser", baseline_commit=None)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0

    secret_findings = [f for f in findings if f.rule_id == "DEVOPS_DOCKERFILE_SECRET_ARG_ENV"]
    assert len(secret_findings) == 5
    serialized = json.dumps([f.to_dict() for f in secret_findings])
    assert literal_secret not in serialized
    assert "[REDACTED]" in serialized


def test_devops_analyzer_docker_environment_and_secret_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(devops_analyzer, "which", lambda _name: None)
    missing = devops_analyzer.check_docker_environment()
    assert missing["cli_available"] is False
    assert missing["status"] == "blocked_by_environment"

    monkeypatch.setattr(devops_analyzer, "which", lambda _name: "/usr/bin/docker")
    monkeypatch.setattr(
        devops_analyzer.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout="", stderr="daemon down"),
    )
    down = devops_analyzer.check_docker_environment()
    assert down["daemon_available"] is False
    assert down["status"] == "blocked_by_environment"

    def _raise_os(*a, **kw):
        raise OSError("no docker")

    monkeypatch.setattr(devops_analyzer.subprocess, "run", _raise_os)
    errored = devops_analyzer.check_docker_environment()
    assert errored["reason"] == "OSError"

    # Scan respects protected paths, oversized files, and redacts raw secret tokens
    repo = tmp_path / "sec-repo"
    (repo / "logs").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)
    fake_aws = "AKIA" + "1234567890ABCDEF"
    (repo / "logs" / "ignored.py").write_text(f"KEY = '{fake_aws}'\n", encoding="utf-8")
    (repo / "src" / "leak.py").write_text(f"AWS_KEY = '{fake_aws}'\n", encoding="utf-8")
    (repo / "src" / "huge.py").write_bytes(b"x" * (devops_analyzer.MAX_SECRET_SCAN_BYTES + 10))

    findings = devops_analyzer.scan_repository_secrets(repo, repo_id="sec-repo", baseline_commit=None)
    assert len(findings) == 1
    assert findings[0].affected_file == "src/leak.py"
    assert fake_aws not in json.dumps(findings[0].to_dict())


def test_devops_demo_container_fixture_docker_check_branches_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = devops_demo.create_container_devops_fixture(tmp_path / "c-demo", init_git=False)
    assert (ws / "Dockerfile").is_file()
    assert (ws / "app.py").is_file()
    assert "USER root" in (ws / "Dockerfile").read_text(encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setattr(devops_demo, "which", lambda _name: None)
        blocked = devops_demo.verify_container_build_and_uid(ws, image_tag="nightops-demo-test:01")
        assert blocked["status"] == "blocked_by_environment"

        mp.setattr(devops_demo, "which", lambda _name: "/usr/bin/docker")
        mp.setattr(
            devops_demo.subprocess,
            "run",
            lambda cmd, **kw: subprocess.CompletedProcess(
                cmd,
                1 if "build" in cmd else 0,
                stdout="",
                stderr="build boom" if "build" in cmd else "",
            ),
        )
        failed = devops_demo.verify_container_build_and_uid(ws, image_tag="nightops-demo-test:02")
        assert failed["status"] == "build_failed"
        assert failed["build_exit_code"] == 1

        def _pass_run(cmd, **kw):
            if "id" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="1000\n", stderr="")
            if "python" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout='{"status":"ok"}', stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        mp.setattr(devops_demo.subprocess, "run", _pass_run)
        passed = devops_demo.verify_container_build_and_uid(ws, image_tag="nightops-demo-test:03")
        assert passed["status"] == "passed"
        assert passed["runtime_uid"] == 1000
        assert passed["non_root_uid"] is True

    scan_res = devops_demo.run_repo_devops_and_security_scan(ws, repo_id="c-demo")
    assert scan_res["findings_count"] >= 1

    cli_dir = tmp_path / "cli-demo"
    assert devops_demo.main(["--demo-dir", str(cli_dir), "--skip-omega"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["repo_id"] == "devops-demo-fixture"
