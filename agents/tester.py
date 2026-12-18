"""NIGHTOPS AI automated testing agent."""

import subprocess
import sys
from pathlib import Path

from integrations.process import run_process


class Tester:
    """Run predefined project quality checks."""

    def run_checks(self, workspace="."):
        root = Path(workspace).resolve()
        if not root.is_dir():
            raise ValueError("Workspace does not exist.")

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
                "--cov-report=xml",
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

        return {
            "agent": "tester",
            "results": results,
            "status": "passed" if all(r["passed"] for r in results.values()) else "failed",
        }
