"""NIGHTOPS AI automated testing agent."""

import os
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from agents.telemetry import parse_pytest_counts, parse_ruff_findings, read_coverage_summary
from integrations.process import run_process


class Tester:
    """Run predefined project quality checks."""

    def run_checks(self, workspace="."):
        root = Path(workspace).resolve()
        if not root.is_dir():
            raise ValueError("Workspace does not exist.")

        with ExitStack() as stack:
            if not os.access(root, os.W_OK):
                cov_dir = Path(stack.enter_context(TemporaryDirectory(prefix="nightops-cov-")))
                cov_xml_path = cov_dir / "coverage.xml"
                cov_report_arg = f"--cov-report=xml:{cov_xml_path}"
            else:
                cov_xml_path = None
                cov_report_arg = "--cov-report=xml"

            checks = {
                "pytest": [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-q",
                    "--cov=agents",
                    "--cov=integrations",
                    "--cov=main",
                    "--cov=run_workflow",
                    "--cov=run_queue",
                    "--cov=run_scheduler",
                    "--cov=run_dashboard",
                    "--cov=run_onboarding",
                    "--cov=approve_proposal",
                    "--cov=export_run_evidence",
                    "--cov=omega_runtime.python_worker_bridge",
                    cov_report_arg,
                ],
                "ruff": [sys.executable, "-m", "ruff", "check", "."],
            }
            results = {}

            for name, command in checks.items():
                try:
                    result = run_process(
                        command, check=False, cwd=root, capture_output=True, text=True, timeout=120
                    )
                    results[name] = {
                        "passed": result.returncode == 0,
                        "exit_code": result.returncode,
                        "output": result.stdout + result.stderr,
                    }
                except subprocess.TimeoutExpired:
                    results[name] = {
                        "passed": False,
                        "exit_code": None,
                        "output": "Timed out after 120 seconds.",
                    }

            py_res = results.get("pytest") or {}
            rf_res = results.get("ruff") or {}
            py_counts = parse_pytest_counts(str(py_res.get("output") or ""))
            py_counts["status"] = "passed" if py_res.get("passed") else "failed"
            ruff_summary = parse_ruff_findings(
                str(rf_res.get("output") or ""), bool(rf_res.get("passed"))
            )
            cov_summary = read_coverage_summary(root, report_path=cov_xml_path)

        return {
            "agent": "tester",
            "results": results,
            "summary": {
                "tests": py_counts,
                "ruff": ruff_summary,
                "coverage": cov_summary,
            },
            "status": "passed" if all(r["passed"] for r in results.values()) else "failed",
        }
