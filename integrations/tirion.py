"""Tirion CLI integration."""

import os
import subprocess
from pathlib import Path

TIRION = Path(
    "/mnt/c/Users/ADMIN/AppData/Local/Programs/tirion/tirion.exe"
)


class TirionAdapter:
    """Controlled interface to Tirion."""

    def get_version(self) -> str:
        result = subprocess.run(
            [str(TIRION), "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        return result.stdout.strip()


def run_tirion(prompt: str) -> str:
    """Run a bounded Tirion planning task."""
    root = Path(__file__).resolve().parent.parent
    windows_root = subprocess.check_output(
        ["wslpath", "-w", str(root)], text=True
    ).strip()

    command = [
        str(TIRION),
        "--cd", windows_root,
        "--mode", "plan",
        "--access", "manual",
        "--shell-sandbox", "required",
        "--max-model-requests", "2",
        "--no-subagents",
        "--deny-tool", "*",
        "--prompt-permission-mode", "fail-on-ask",
        "--prompt", prompt,
    ]

    result = subprocess.run(
        command,
        env={k: v for k, v in os.environ.items() if k != "SONAR_TOKEN"},
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return result.stdout.strip()
