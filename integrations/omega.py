"""Safe headless Omega integration."""

import json
import os
import subprocess
from pathlib import Path
from shutil import which

ROOT = Path(__file__).resolve().parent.parent


def run_omega(prompt: str) -> dict:
    """Execute a bounded, read-only Omega task."""
    command = [
        "omega", "chat",
        "--backend", "google",
        "--model", "gemini-3.5-flash-lite",
        "--workspace", str(ROOT),
        "--json",
        "--lean",
        "--preaction-deny",
        "--max-turns", "2",
        "--max-retries", "0",
        "--no-learning",
        "--no-memory-blocks",
        "--no-forge-tools",
        "--no-learned-skills",
        "--no-orchestration-scripts",
        "--no-society-auto",
        "--solo",
        "--trust-directory", "reduced",
        prompt,
    ]

    result = subprocess.run(
        command,
        env={k: v for k, v in os.environ.items() if k != "SONAR_TOKEN"},
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )

    return json.loads(result.stdout.strip().splitlines()[-1])


class OmegaAdapter:
    """Controlled interface to Omega."""

    def get_version(self) -> str:
        executable = which("omega")

        if executable is None:
            raise RuntimeError("Omega CLI not found in PATH.")

        result = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        return result.stdout.strip()
