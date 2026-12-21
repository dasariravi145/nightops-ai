"""Safe headless Omega integration."""

import os
import subprocess
from pathlib import Path
from shutil import which

from integrations.budget import reserve
from integrations.process import run_process

ROOT = Path(__file__).resolve().parent.parent


def run_omega(prompt: str) -> dict:
    """Execute a bounded, tool-free Omega task."""
    if os.environ.get("NIGHTSHIFT_OFFLINE_ONLY") == "1":
        raise PermissionError("Live Omega CLI invocation blocked in offline mode.")
    reserve("omega")

    command = [
        "omega",
        "run",
        "--spec",
        str(ROOT / "specs/omega.agent.json"),
        "--backend",
        "google",
        "--model",
        "gemini-3.5-flash-lite",
        "--no-mcp",
        "--no-learned-skills",
        "--no-route-policy",
        "--no-context-repair-policy",
        "--input",
        prompt,
    ]

    result = run_process(
        command,
        env={k: v for k, v in os.environ.items() if k != "SONAR_TOKEN"},
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )

    answer = result.stdout.strip()
    if not answer:
        raise RuntimeError("Omega returned an empty response.")
    return {"status": "ok", "answer": answer}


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
