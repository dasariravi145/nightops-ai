"""NIGHTOPS AI repository investigation agent."""

from pathlib import Path

EXCLUDED_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
EXCLUDED_DIRS.update({
    ".omega", ".scannerwork", ".sonar", "logs", ".config"
})
EXCLUDED_FILES = {".env", "coverage.xml", ".coverage"}
EXCLUDED_SUFFIXES = {".key", ".pem", ".token", ".p12", ".pfx"}


class Investigator:
    """Read-only repository inspection."""

    def inspect(self, workspace: str = ".") -> dict:
        root = Path(workspace).resolve()

        if not root.is_dir():
            raise ValueError("Workspace directory does not exist.")

        files = []

        for path in root.rglob("*"):
            if any(part in EXCLUDED_DIRS for part in path.parts):
                continue

            if path.is_symlink() or not path.resolve().is_relative_to(root):
                continue
            if path.name.startswith(".env"):
                continue
            if path.suffix.lower() in EXCLUDED_SUFFIXES:
                continue
            if path.is_file() and path.name not in EXCLUDED_FILES:
                files.append(str(path.relative_to(root)))

        return {
            "agent": "investigator",
            "workspace": str(root),
            "files_found": sorted(files),
            "file_count": len(files),
            "status": "inspection_completed",
        }
