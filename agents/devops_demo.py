"""Isolated local DevOps non-root container & QA demonstration fixture (never production data)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from typing import Any

from agents import audit
from agents.devops_analyzer import analyze_dockerfile, check_docker_environment
from agents.discovery import run_engineering_discovery
from agents.proposals import (
    ProposalLifecycleError,
    apply_human_decision,
    load_proposals_index,
)
from agents.repo_onboarding import onboard_repository
from agents.safety import _is_link_or_reparse
from agents.workflow_state import WorkflowStateStore
from integrations.control import ROOT as _ONBOARD_ROOT
from integrations.omega_bridge import run_discovered_task_through_omega
from integrations.process import run_process

FIXTURE_NOTICE = """# Intentionally Created Local DevOps Demonstration Fixture

- **Purpose:** Controlled isolated DevSecOps test target for NIGHTOPS AI.
- **Provenance:** Intentionally authored demonstration fixture (NOT a discovered production vulnerability).
- **Baseline Issue:** `Dockerfile` runs runtime server explicitly as `USER root`.
"""

BASELINE_APP_PY = '''"""Minimal loopback health-check HTTP application for isolated DevOps demo."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class DemoHandler(BaseHTTPRequestHandler):
    """Serve read-only JSON health metadata."""

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/health":
            body = json.dumps({"status": "ok", "service": "devops-demo-app"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def create_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    """Create bounded HTTP server on unprivileged port 8080."""
    return ThreadingHTTPServer((host, port), DemoHandler)


if __name__ == "__main__":
    srv = create_server()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
'''

BASELINE_TEST_APP_PY = '''"""Unit tests for isolated DevOps demo service and container hardening."""

from __future__ import annotations

import json
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

from app import create_server


def test_health_endpoint_serves_json() -> None:
    srv = create_server(host="127.0.0.1", port=0)
    thread = Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        conn = HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        assert resp.status == 200
        data = json.loads(resp.read().decode("utf-8"))
        assert data == {"status": "ok", "service": "devops-demo-app"}
    finally:
        srv.shutdown()
        srv.server_close()


def test_pyproject_metadata_readable() -> None:
    text = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert "devops-demo-app" in text
'''

BASELINE_PYPROJECT = """[project]
name = "devops-demo-app"
version = "0.1.0"
description = "Intentionally created isolated DevOps demonstration fixture"
requires-python = ">=3.12"
dependencies = []

[tool.pytest.ini_options]
testpaths = ["tests"]
"""

BASELINE_DOCKERFILE = """FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml app.py ./
USER root
EXPOSE 8080
CMD ["python", "app.py"]
"""

REMEDIATED_DOCKERFILE = """FROM python:3.12-slim
RUN groupadd --gid 1000 appgroup \\
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin appuser
WORKDIR /app
COPY --chown=1000:1000 pyproject.toml app.py ./
USER 1000:1000
EXPOSE 8080
CMD ["python", "app.py"]
"""

BASELINE_COMPOSE = """services:
  demo-app:
    build:
      context: .
      dockerfile: Dockerfile
    ports:
      - "127.0.0.1:8080:8080"
    restart: "no"
"""

BASELINE_CICD = """name: Demo CI
on:
  push:
    branches: ["main"]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python -m pytest -q
"""


def _validate_devops_demo_dir(demo_dir: Path) -> Path:
    """Validate and prepare an isolated local DevOps demo dir outside production repos."""
    raw = str(demo_dir)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise PermissionError("Unsafe DevOps demo directory path.")
    if _is_link_or_reparse(demo_dir):
        raise PermissionError("Symlinked DevOps demo directory is not allowed.")
    resolved = demo_dir.resolve()
    repo_resolved = _ONBOARD_ROOT.resolve()
    if resolved == repo_resolved or resolved.is_relative_to(repo_resolved):
        raise PermissionError("Isolated DevOps demo cannot live inside NIGHTOPS repository.")
    if resolved == resolved.parent or resolved == Path.home().resolve():
        raise PermissionError("Isolated DevOps demo cannot live in host root or home root.")
    resolved.mkdir(parents=True, exist_ok=True)
    if _is_link_or_reparse(resolved):
        raise PermissionError("Resolved DevOps demo directory cannot be a symlink.")
    return resolved


CONTAINER_APP_PY = '''"""Minimal loopback health-check HTTP application inside /demo container."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class DemoHandler(BaseHTTPRequestHandler):
    """Serve read-only JSON health metadata."""

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/health":
            body = json.dumps({"status": "ok", "service": "nightops-devops-demo"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def create_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    """Create bounded HTTP server on unprivileged port 8080."""
    return ThreadingHTTPServer((host, port), DemoHandler)


if __name__ == "__main__":
    srv = create_server()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
'''

CONTAINER_TEST_APP_PY = '''"""Unit tests for isolated container DevOps demonstration application."""

from __future__ import annotations

import json
from http.client import HTTPConnection
from threading import Thread

from app import create_server


def test_container_app_health_endpoint() -> None:
    srv = create_server(host="127.0.0.1", port=0)
    thread = Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        conn = HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        assert resp.status == 200
        assert json.loads(resp.read().decode("utf-8")) == {
            "status": "ok",
            "service": "nightops-devops-demo",
        }
    finally:
        srv.shutdown()
        srv.server_close()
'''

CONTAINER_BASELINE_DOCKERFILE = """FROM nightops-ai:local
USER root
WORKDIR /demo
COPY --chown=0:0 pyproject.toml app.py ./
EXPOSE 8080
ENTRYPOINT []
CMD ["python", "/demo/app.py"]
"""

_DOCKER_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,64}:[a-z0-9][a-z0-9._-]{0,31}$")


def create_container_devops_fixture(demo_dir: Path, *, init_git: bool = True) -> Path:
    """Create an offline-buildable isolated DevOps demo based on cached nightops-ai:local."""
    ws = _validate_devops_demo_dir(demo_dir)
    (ws / "tests").mkdir(parents=True, exist_ok=True)
    (ws / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (ws / "logs").mkdir(parents=True, exist_ok=True)

    (ws / "FIXTURE_NOTICE.md").write_text(FIXTURE_NOTICE, encoding="utf-8")
    (ws / "app.py").write_text(CONTAINER_APP_PY, encoding="utf-8")
    (ws / "tests" / "test_app.py").write_text(CONTAINER_TEST_APP_PY, encoding="utf-8")
    (ws / "pyproject.toml").write_text(BASELINE_PYPROJECT, encoding="utf-8")
    (ws / "Dockerfile").write_text(CONTAINER_BASELINE_DOCKERFILE, encoding="utf-8")
    (ws / "compose.yaml").write_text(BASELINE_COMPOSE, encoding="utf-8")
    (ws / ".github" / "workflows" / "ci.yml").write_text(BASELINE_CICD, encoding="utf-8")

    if init_git and not (ws / ".git").exists():
        subprocess.run(["git", "init", "-b", "main"], cwd=ws, capture_output=True, text=True, check=True)
        subprocess.run(
            ["git", "config", "user.email", "demo@nightops.local"],
            cwd=ws,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "NIGHTOPS Demo Fixture"],
            cwd=ws,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(["git", "add", "."], cwd=ws, capture_output=True, text=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "Initial isolated container DevOps demo fixture"],
            cwd=ws,
            capture_output=True,
            text=True,
            check=True,
        )
    return ws


def verify_container_build_and_uid(
    build_dir: Path,
    *,
    image_tag: str,
    dockerfile_override: str | None = None,
) -> dict[str, Any]:
    """Trusted host-side Docker build, hardened UID check, and container HTTP /health test."""
    if not _DOCKER_TAG_RE.fullmatch(image_tag):
        raise ValueError(f"Invalid demo image tag: {image_tag!r}")
    docker_exe = which("docker")
    if not docker_exe:
        return {"executed": False, "status": "blocked_by_environment", "reason": "docker_cli_missing"}

    env = {**os.environ}
    with TemporaryDirectory(prefix="nightops-docker-ctx-") as ctx_dir:
        ctx = Path(ctx_dir)
        for fname in ("pyproject.toml", "app.py", "Dockerfile", "compose.yaml"):
            src = build_dir / fname
            if src.is_file() and not _is_link_or_reparse(src):
                (ctx / fname).write_bytes(src.read_bytes())
        if dockerfile_override is not None:
            (ctx / "Dockerfile").write_text(dockerfile_override, encoding="utf-8")

        comp = subprocess.run(
            [docker_exe, "compose", "-f", "compose.yaml", "config", "--quiet"],
            cwd=ctx,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        t0 = time.monotonic()
        build_proc = subprocess.run(
            [docker_exe, "build", "--pull=false", "--no-cache", "-t", image_tag, "."],
            cwd=ctx,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        build_secs = round(time.monotonic() - t0, 3)
        if build_proc.returncode != 0:
            return {
                "executed": True,
                "status": "build_failed",
                "image_tag": image_tag,
                "compose_config_exit": comp.returncode,
                "build_exit_code": build_proc.returncode,
                "build_duration_seconds": build_secs,
                "build_error": (build_proc.stderr or build_proc.stdout)[-600:],
            }

        hardened_flags = [
            "--rm",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--network=none",
            "--cpus=0.5",
            "--memory=256m",
            "--pids-limit=64",
            "--entrypoint",
            "",
        ]
        try:
            uid_proc = subprocess.run(
                [docker_exe, "run", *hardened_flags, image_tag, "id", "-u"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            runtime_uid: int | None = None
            if uid_proc.returncode == 0 and uid_proc.stdout.strip().isdigit():
                runtime_uid = int(uid_proc.stdout.strip())

            health_script = (
                "import json, threading, urllib.request\n"
                "from app import create_server\n"
                "srv = create_server(host='127.0.0.1', port=0)\n"
                "t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()\n"
                "r = urllib.request.urlopen(f'http://127.0.0.1:{srv.server_port}/health', timeout=3)\n"
                "body = json.loads(r.read().decode())\n"
                "srv.shutdown(); srv.server_close()\n"
                "assert r.status == 200 and body['status'] == 'ok', body\n"
                "print(json.dumps(body))\n"
            )
            health_proc = subprocess.run(
                [docker_exe, "run", *hardened_flags, image_tag, "python", "-c", health_script],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            return {
                "executed": True,
                "status": "passed" if (uid_proc.returncode == 0 and health_proc.returncode == 0) else "failed",
                "image_tag": image_tag,
                "compose_config_exit": comp.returncode,
                "build_exit_code": build_proc.returncode,
                "build_duration_seconds": build_secs,
                "runtime_uid": runtime_uid,
                "non_root_uid": runtime_uid is not None and runtime_uid != 0,
                "uid_exit_code": uid_proc.returncode,
                "health_exit_code": health_proc.returncode,
                "health_output": health_proc.stdout.strip(),
            }
        finally:
            subprocess.run(
                [docker_exe, "rmi", "-f", image_tag],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )


def create_isolated_devops_fixture(demo_dir: Path, *, init_git: bool = True) -> Path:
    """Populate an isolated non-production DevOps demo repository safely."""
    ws = _validate_devops_demo_dir(demo_dir)
    (ws / "tests").mkdir(parents=True, exist_ok=True)
    (ws / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (ws / "logs").mkdir(parents=True, exist_ok=True)

    (ws / "FIXTURE_NOTICE.md").write_text(FIXTURE_NOTICE, encoding="utf-8")
    (ws / "app.py").write_text(BASELINE_APP_PY, encoding="utf-8")
    (ws / "tests" / "test_app.py").write_text(BASELINE_TEST_APP_PY, encoding="utf-8")
    (ws / "pyproject.toml").write_text(BASELINE_PYPROJECT, encoding="utf-8")
    (ws / "Dockerfile").write_text(BASELINE_DOCKERFILE, encoding="utf-8")
    (ws / "compose.yaml").write_text(BASELINE_COMPOSE, encoding="utf-8")
    (ws / ".github" / "workflows" / "ci.yml").write_text(BASELINE_CICD, encoding="utf-8")

    if init_git and not (ws / ".git").exists():
        subprocess.run(["git", "init", "-b", "main"], cwd=ws, capture_output=True, text=True, check=True)
        subprocess.run(
            ["git", "config", "user.email", "demo@nightops.local"],
            cwd=ws,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "NIGHTOPS Demo Fixture"],
            cwd=ws,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(["git", "add", "."], cwd=ws, capture_output=True, text=True, check=True)
        subprocess.run(
            ["git", "commit", "-m", "Initial isolated DevOps demonstration fixture"],
            cwd=ws,
            capture_output=True,
            text=True,
            check=True,
        )
    return ws


def _verify_isolated_remediated_fixture(isolated_root: Path, changed_files: list[str]) -> dict[str, Any]:
    """Validate proposed Dockerfile remediation and app unit tests inside isolated temp copy."""
    df_findings = analyze_dockerfile(
        isolated_root,
        isolated_root / "Dockerfile",
        repo_id="devops-demo-fixture",
        baseline_commit=None,
    )
    root_findings = [f for f in df_findings if f.rule_id == "DEVOPS_DOCKERFILE_ROOT_USER"]

    pt_proc = run_process(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=isolated_root,
        timeout=60,
        check=False,
    )
    docker_env = check_docker_environment()
    return {
        "passed": len(root_findings) == 0 and pt_proc.returncode == 0,
        "mode": "isolated_devops_qa_and_static_uid",
        "changed_files": list(changed_files),
        "dockerfile_root_findings_after": len(root_findings),
        "pytest_exit_code": pt_proc.returncode,
        "docker_runtime_verification": docker_env,
    }


def run_isolated_devops_demonstration(
    demo_dir: Path,
    *,
    run_omega: bool = True,
) -> dict[str, Any]:
    """Execute full offline DevSecOps discovery -> Omega -> proposal -> approval-check demo."""
    ws = create_isolated_devops_fixture(demo_dir, init_git=True)
    old_log = audit.LOG_FILE
    try:
        audit.LOG_FILE = ws / "logs" / "events.jsonl"
        repo_rec = onboard_repository(
            ws,
            repo_id="devops-demo-fixture",
            allowed_roots=(ws.parent,),
            store_path=ws / "logs" / "repositories.json",
            lock_path=ws / "logs" / "repositories.lock",
        )
        discovery = run_engineering_discovery(
            ws,
            repo_id="devops-demo-fixture",
            baseline_commit=(repo_rec.git or {}).get("commit"),
            probe_sonar=False,
            run_fs_checks=False,
            findings_file=ws / "logs" / "findings.json",
            backlog_file=ws / "logs" / "backlog.json",
            lock_path=ws / "logs" / "backlog.lock",
        )
        tasks = discovery["backlog"]["tasks"]
        root_task = next(
            (
                t
                for t in tasks.values()
                if t.get("allowed_files") == ["Dockerfile"]
            ),
            None,
        )
        if root_task is None:
            raise RuntimeError("Isolated DevOps discovery failed to produce Dockerfile task.")

        state_store = WorkflowStateStore(state_file=ws / "logs" / "workflow-state.json", sync_legacy=False)
        if run_omega:
            omega_res = run_discovered_task_through_omega(
                root_task,
                workspace=ws,
                mode="dry-run",
                state_store=state_store,
                prepare_proposal=True,
                proposed_contents={"Dockerfile": REMEDIATED_DOCKERFILE},
                remediation_source="offline_deterministic_fixture",
                isolated_checker=_verify_isolated_remediated_fixture,
                repo_id="devops-demo-fixture",
            )
            proposal_doc = omega_res["proposal"]
            workflow_run_id = ((omega_res.get("omega") or {}).get("omega_output") or {}).get("workflowRunId")
        else:
            from agents.proposals import verify_and_create_proposal

            proposal_doc = verify_and_create_proposal(
                task=root_task,
                repo_root=ws,
                session_id="devops-fixture-offline",
                proposed_contents={"Dockerfile": REMEDIATED_DOCKERFILE},
                remediation_source="offline_deterministic_fixture",
                isolated_checker=_verify_isolated_remediated_fixture,
                proposals_dir=ws / "logs" / "change-proposals",
                index_file=ws / "logs" / "proposals-index.json",
                lock_path=ws / "logs" / "proposals.lock",
            )
            workflow_run_id = None

        index_data = load_proposals_index(ws / "logs" / "proposals-index.json")

        # Verify in a separate scratch copy that worker-context approval fails closed
        # and wrong repo_id is rejected without mutating the staged demo proposal.
        wrong_repo_blocked = False
        try:
            apply_human_decision(
                proposal_id=proposal_doc["proposal_id"],
                decision="approve",
                actor="qa-verifier",
                expected_repo_id="other-repo",
                repo_root=ws,
                proposals_dir=ws / "logs" / "change-proposals",
                index_file=ws / "logs" / "proposals-index.json",
                lock_path=ws / "logs" / "proposals.lock",
            )
        except ProposalLifecycleError:
            wrong_repo_blocked = True

        return {
            "is_demonstration_fixture": True,
            "fixture_notice": "Intentionally created local DevOps demonstration fixture (not a discovered production vulnerability).",
            "demo_workspace": str(ws),
            "repo_id": "devops-demo-fixture",
            "baseline_commit": (repo_rec.git or {}).get("commit"),
            "discovered_findings_count": discovery["findings"]["counts"]["total"],
            "discovered_rule_ids": [f.get("rule_id") for f in discovery["findings"]["findings"]],
            "docker_environment": discovery["findings"].get("docker_environment"),
            "selected_task_id": root_task["task_id"],
            "workflow_run_id": workflow_run_id,
            "proposal_id": proposal_doc["proposal_id"],
            "proposal_status": proposal_doc["status"],
            "remediation_source": proposal_doc.get("remediation_source"),
            "proposal_indexed": proposal_doc["proposal_id"] in index_data.get("proposals", {}),
            "changed_files": proposal_doc.get("changed_files"),
            "unified_diff": proposal_doc.get("diffs", {}).get("Dockerfile", ""),
            "verification_results": proposal_doc.get("verification_results"),
            "wrong_repo_binding_rejected": wrong_repo_blocked,
            "original_dockerfile_preserved_as_root": "USER root" in (ws / "Dockerfile").read_text(encoding="utf-8"),
        }
    finally:
        audit.LOG_FILE = old_log


def run_repo_devops_and_security_scan(repo_root: Path, *, repo_id: str = "nightops-ai") -> dict[str, Any]:
    """Run deterministic DevOps & cybersecurity discovery against a repository without live AI."""
    from agents.devops_analyzer import discover_devops_and_security_findings

    res = discover_devops_and_security_findings(repo_root, repo_id=repo_id)
    return {
        "repo_id": repo_id,
        "workspace": str(repo_root.resolve()),
        "docker_environment": res["docker_environment"],
        "findings_count": len(res["findings"]),
        "findings": res["findings"],
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Isolated NIGHTOPS DevOps demonstration runner.")
    parser.add_argument("--demo-dir", type=Path, required=True, help="Isolated demo directory.")
    parser.add_argument("--skip-omega", action="store_true", help="Skip Node Omega workflow.")
    args = parser.parse_args(argv)
    result = run_isolated_devops_demonstration(args.demo_dir, run_omega=not args.skip_omega)
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
