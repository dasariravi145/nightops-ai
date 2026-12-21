"""Collect real repository metrics without exposing source contents."""

import json
import subprocess
from pathlib import Path

from agents.diagnostics import inspect_coverage, inspect_python
from agents.investigator import Investigator


def collect_evidence(workspace):
    root = Path(workspace).resolve()
    inventory = Investigator().inspect(str(root))

    uncommitted_entries = 0
    git_available = (root / ".git").exists()
    if git_available:
        result = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        uncommitted_entries = len(result.stdout.splitlines())

    files = inventory["files_found"]

    evidence = {
        "total_files": inventory["file_count"],
        "python_files": sum(name.endswith(".py") for name in files),
        "test_files": sum(
            Path(name).as_posix().startswith("tests/test_") for name in files
        ),
        "markdown_files": sum(name.endswith(".md") for name in files),
        "uncommitted_entries": uncommitted_entries,
        "git_available": git_available,
        "readme_exists": (root / "README.md").is_file(),
        "license_exists": (root / "LICENSE").is_file(),
        "sonar_config_exists": (root / "sonar-project.properties").is_file(),
    }

    evidence["syntax"] = inspect_python(root)
    evidence["coverage"] = inspect_coverage(root)
    return json.dumps(evidence, sort_keys=True)
