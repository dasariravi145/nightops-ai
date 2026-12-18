"""Future AGI Omega CLI integration."""

import subprocess
from shutil import which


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
