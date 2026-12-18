"""Tirion CLI integration."""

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
