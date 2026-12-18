"""Local SonarQube integration."""

import os
import subprocess
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
HOST = "http://localhost:9000"


class SonarAdapter:
    """Controlled SonarQube interface."""

    def get_version(self) -> str:
        response = requests.get(
            f"{HOST}/api/system/status", timeout=10
        )
        response.raise_for_status()
        data = response.json()

        if data["status"] != "UP":
            raise RuntimeError("SonarQube is not ready.")

        return data["version"]

    def analyze(self, token: str | None = None) -> dict:
        if token is None:
            token = (Path.home() / ".config/nightops-ai/sonar.token").read_text().strip()

        if not token.strip():
            raise RuntimeError("SonarQube token required.")

        result = subprocess.run(
            ["pysonar"],
            cwd=ROOT,
            env={**os.environ, "SONAR_TOKEN": token},
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )

        passed = (
            result.returncode == 0
            and "QUALITY GATE STATUS: PASSED" in result.stdout
        )

        return {
            "status": "passed" if passed else "blocked",
            "exit_code": result.returncode,
        }
