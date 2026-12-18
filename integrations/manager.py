"""Manage external NIGHTOPS AI integrations."""

import subprocess

from integrations.omega import OmegaAdapter
from integrations.sonar import SonarAdapter
from integrations.tirion import TirionAdapter


class IntegrationManager:
    """Report external tool availability."""

    def get_status(self) -> dict:
        tools = {
            "tirion": TirionAdapter(),
            "omega": OmegaAdapter(),
            "sonarqube": SonarAdapter(),
        }

        results = {}

        for name, adapter in tools.items():
            try:
                results[name] = {
                    "status": "available",
                    "version": adapter.get_version(),
                }
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                results[name] = {
                    "status": "unavailable",
                    "error": str(error),
                }

        return results
